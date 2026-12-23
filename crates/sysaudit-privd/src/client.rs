use nix::unistd::getuid;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sysaudit_protocol::{AuditProfile, AuditReport, ElevationPolicy, IpcEvent, IpcRequest, PrivAction, PrivActionResult, SessionEnv};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("binaire sysaudit-privd introuvable")]
    DaemonNotFound,
    #[error("échec élévation de privilèges (pkexec/sudo annulé ou indisponible): {0}")]
    ElevationFailed(String),
    #[error("délai d'attente dépassé lors de la connexion au socket sysaudit-privd")]
    ConnectTimeout,
    #[error("erreur IO IPC: {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur JSON IPC: {0}")]
    Json(#[from] serde_json::Error),
    #[error("erreur distante sysaudit-privd: {0}")]
    Remote(String),
    #[error("aucun rapport reçu à la fin de l'audit")]
    MissingReport,
}

/// Client persistant gérant la politique Sudo (1 seule fois par session vs à chaque audit).
pub struct PrivdClient {
    socket_path: PathBuf,
    policy: ElevationPolicy,
    privd_binary: PathBuf,
    child: Option<Child>,
    session_alive: Arc<AtomicBool>,
}

fn resolve_private_socket_dir(uid: u32) -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(xdg.trim());
        if !xdg.trim().is_empty() && p.is_absolute() {
            return Some(p.join("sysaudit"));
        }
    }
    let run_user = PathBuf::from(format!("/run/user/{}", uid));
    if run_user.is_dir() {
        return Some(run_user.join("sysaudit"));
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home.trim());
        if !home.trim().is_empty() && p.is_absolute() {
            return Some(p.join(".cache/sysaudit/run"));
        }
    }
    None
}

impl PrivdClient {
    pub fn new(policy: ElevationPolicy) -> Self {
        let uid = getuid().as_raw();
        let pid = std::process::id();
        let socket_path = resolve_private_socket_dir(uid)
            .map(|d| d.join(format!("privd-{}-{}.sock", uid, pid)))
            .unwrap_or_default();
        let privd_binary = locate_privd_binary();

        Self {
            socket_path,
            policy,
            privd_binary,
            child: None,
            session_alive: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn with_socket(socket_path: PathBuf, policy: ElevationPolicy) -> Self {
        Self {
            socket_path,
            policy,
            privd_binary: locate_privd_binary(),
            child: None,
            session_alive: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn session_alive_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.session_alive)
    }

    pub fn is_session_alive_cached(&self) -> bool {
        self.session_alive.load(Ordering::Relaxed)
    }

    pub fn policy(&self) -> ElevationPolicy {
        self.policy
    }

    pub fn set_policy(&mut self, new_policy: ElevationPolicy) {
        if self.policy != new_policy {
            self.policy = new_policy;
            if matches!(new_policy, ElevationPolicy::EveryAudit) {
                self.shutdown_daemon();
            }
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Vérifie si une session privilégiée est déjà vivante et répond au Ping.
    pub fn is_session_alive(&self) -> bool {
        let alive = if self.socket_path.as_os_str().is_empty() || !self.socket_path.exists() {
            false
        } else if let Ok(mut stream) = UnixStream::connect(&self.socket_path) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            if let Ok(line) = serde_json::to_string(&IpcRequest::Ping) {
                if writeln!(stream, "{}", line).is_ok() {
                    let mut reader = BufReader::new(stream);
                    let mut resp = String::new();
                    reader.read_line(&mut resp).is_ok()
                        && matches!(serde_json::from_str(resp.trim()), Ok(IpcEvent::Pong { .. }))
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        };
        self.session_alive.store(alive, Ordering::Relaxed);
        alive
    }

    /// Démarre `sysaudit-privd` via `pkexec` (ou fallback `sudo`) si la session n'est pas encore active.
    pub fn ensure_elevated_session(&mut self) -> Result<(), ClientError> {
        if self.is_session_alive() {
            return Ok(());
        }
        if self.socket_path.as_os_str().is_empty() {
            self.session_alive.store(false, Ordering::Relaxed);
            return Err(ClientError::ElevationFailed(
                "aucun répertoire runtime privé disponible (XDG_RUNTIME_DIR / /run/user / HOME)"
                    .to_string(),
            ));
        }
        if !self.privd_binary.exists() {
            self.session_alive.store(false, Ordering::Relaxed);
            return Err(ClientError::DaemonNotFound);
        }

        if let Some(parent) = self.socket_path.parent() {
            std::fs::create_dir_all(parent)?;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
        if let Some(mut old) = self.child.take() {
            let _ = old.kill();
            let _ = old.wait();
        }

        let uid_str = getuid().as_raw().to_string();
        let ppid_str = std::process::id().to_string();
        let sock_str = self.socket_path.to_string_lossy().to_string();

        let mut args = vec![
            self.privd_binary.to_string_lossy().to_string(),
            "--socket".to_string(),
            sock_str,
            "--allowed-uid".to_string(),
            uid_str,
            "--parent-pid".to_string(),
            ppid_str,
        ];
        if matches!(self.policy, ElevationPolicy::EveryAudit) {
            args.push("--one-shot".to_string());
        }

        let elevator = if Path::new("/usr/bin/pkexec").exists() {
            "pkexec"
        } else {
            "sudo"
        };

        let child = Command::new(elevator)
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                self.session_alive.store(false, Ordering::Relaxed);
                ClientError::ElevationFailed(e.to_string())
            })?;

        self.child = Some(child);

        // Attente active (jusqu'à 30 s pour laisser le temps de saisir le mot de passe pkexec)
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if self.is_session_alive() {
                return Ok(());
            }
            if let Some(ref mut c) = self.child {
                if let Ok(Some(status)) = c.try_wait() {
                    self.child = None;
                    self.session_alive.store(false, Ordering::Relaxed);
                    return Err(ClientError::ElevationFailed(format!(
                        "processus terminé prématurément (code {:?})",
                        status.code()
                    )));
                }
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.session_alive.store(false, Ordering::Relaxed);
        Err(ClientError::ConnectTimeout)
    }

    /// Lance un audit privilégié et relaie chaque `IpcEvent` en temps réel vers la GUI.
    pub fn run_audit_streaming<F>(
        &mut self,
        profile: AuditProfile,
        redact: bool,
        fp_config_path: Option<String>,
        mut on_event: F,
    ) -> Result<AuditReport, ClientError>
    where
        F: FnMut(IpcEvent),
    {
        self.ensure_elevated_session()?;

        let mut stream = UnixStream::connect(&self.socket_path)?;
        let req = IpcRequest::RunAudit {
            profile,
            redact,
            fp_config_path,
            session_env: Some(SessionEnv::from_current_env()),
        };
        let payload = serde_json::to_string(&req)?;
        writeln!(stream, "{}", payload)?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let mut final_report: Option<AuditReport> = None;

        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: IpcEvent = serde_json::from_str(trimmed)?;
            match event {
                IpcEvent::AuditCompleted { report } => {
                    let cloned = (*report).clone();
                    on_event(IpcEvent::AuditCompleted { report });
                    final_report = Some(cloned);
                    break;
                }
                IpcEvent::Error { ref message } => {
                    let msg = message.clone();
                    on_event(event);
                    return Err(ClientError::Remote(msg));
                }
                other => on_event(other),
            }
        }

        if matches!(self.policy, ElevationPolicy::EveryAudit) {
            self.shutdown_daemon();
        }

        final_report.ok_or(ClientError::MissingReport)
    }

    /// Exécute une action privilégiée typée (nettoyage, service, quarantaine, mise à jour) via sysaudit-privd.
    pub fn run_priv_action(&mut self, action: PrivAction) -> Result<PrivActionResult, ClientError> {
        self.ensure_elevated_session()?;

        let mut stream = UnixStream::connect(&self.socket_path)?;
        let req = IpcRequest::RunPrivAction { action };
        let payload = serde_json::to_string(&req)?;
        writeln!(stream, "{}", payload)?;
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let mut out_res: Option<PrivActionResult> = None;

        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let event: IpcEvent = serde_json::from_str(trimmed)?;
            match event {
                IpcEvent::PrivActionCompleted { result } => {
                    out_res = Some(*result);
                    break;
                }
                IpcEvent::Error { message } => {
                    return Err(ClientError::Remote(message));
                }
                _ => {}
            }
        }

        if matches!(self.policy, ElevationPolicy::EveryAudit) {
            self.shutdown_daemon();
        }

        out_res.ok_or(ClientError::MissingReport)
    }

    pub fn shutdown_daemon(&mut self) {
        self.session_alive.store(false, Ordering::Relaxed);
        if !self.socket_path.as_os_str().is_empty() && self.socket_path.exists() {
            if let Ok(mut stream) = UnixStream::connect(&self.socket_path) {
                if let Ok(line) = serde_json::to_string(&IpcRequest::Shutdown) {
                    let _ = writeln!(stream, "{}", line);
                    let _ = stream.flush();
                }
            }
        }
        if let Some(ref mut c) = self.child {
            let _ = c.wait();
        }
        self.child = None;
    }
}

impl Drop for PrivdClient {
    fn drop(&mut self) {
        self.shutdown_daemon();
    }
}

fn locate_privd_binary() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("sysaudit-privd");
            if sibling.exists() {
                return sibling;
            }
        }
    }
    let system_bin = PathBuf::from("/usr/local/bin/sysaudit-privd");
    if system_bin.exists() {
        return system_bin;
    }
    PathBuf::from("/usr/bin/sysaudit-privd")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{run_server, ServerConfig};
    use sysaudit_protocol::ModuleId;

    #[test]
    fn ipc_socket_peercred_and_streaming_audit_works() {
        let uid = getuid().as_raw();
        let sock_dir = std::env::temp_dir().join(format!(
            "sysaudit_ipc_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&sock_dir);
        let sock = sock_dir.join("privd.sock");

        let sock_srv = sock.clone();
        let handle = std::thread::spawn(move || {
            let _ = run_server(ServerConfig {
                socket_path: sock_srv,
                allowed_uid: uid,
                parent_pid: None,
                allow_non_root: true,
                one_shot: true,
            });
        });

        let mut client = PrivdClient::with_socket(sock.clone(), ElevationPolicy::OncePerSession);
        let alive_flag = client.session_alive_flag();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && !client.is_session_alive() {
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(client.is_session_alive_cached());
        assert!(alive_flag.load(Ordering::Relaxed));

        let mut events_seen = 0usize;
        let res = client.run_audit_streaming(
            AuditProfile::Custom(vec![ModuleId::Platform]),
            true,
            None,
            |_ev| {
                events_seen += 1;
            },
        );
        assert!(res.is_ok());
        assert!(events_seen >= 3);

        client.shutdown_daemon();
        assert!(!client.is_session_alive_cached());
        assert!(!alive_flag.load(Ordering::Relaxed));

        let _ = handle.join();
        let _ = std::fs::remove_dir_all(&sock_dir);
    }
}
