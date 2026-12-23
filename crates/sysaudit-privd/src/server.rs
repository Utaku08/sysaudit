use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use nix::unistd::geteuid;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::fs::{lchown, FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use sysaudit_core::history::HistoryStore;
use sysaudit_core::{run_audit_with_events_and_cancel, AuditOptions};
use sysaudit_protocol::{IpcEvent, IpcRequest};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("privilèges root (euid=0) requis pour sysaudit-privd")]
    NotRoot,
    #[error("chemin socket IPC refusé (sécurité): {0}")]
    UnsafeSocketPath(String),
    #[error("erreur IO socket IPC: {0}")]
    Io(#[from] std::io::Error),
}

pub struct ServerConfig {
    pub socket_path: PathBuf,
    pub allowed_uid: u32,
    pub parent_pid: Option<u32>,
    pub allow_non_root: bool,
    pub one_shot: bool,
}

struct RunningAudit {
    cancel: Arc<AtomicBool>,
    completed: Arc<AtomicBool>,
    finished: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

fn send_event(stream: &Arc<Mutex<UnixStream>>, event: &IpcEvent) {
    if let Ok(line) = serde_json::to_string(event) {
        if let Ok(mut guard) = stream.lock() {
            let _ = writeln!(guard, "{}", line);
            let _ = guard.flush();
        }
    }
}

fn verify_peer(stream: &UnixStream, allowed_uid: u32) -> bool {
    match getsockopt(stream, PeerCredentials) {
        Ok(creds) => creds.uid() == allowed_uid,
        Err(_) => false,
    }
}

fn is_shared_dir(dir: &Path) -> bool {
    matches!(
        dir.to_str(),
        Some("/" | "/tmp" | "/var/tmp" | "/dev/shm" | "/run")
    )
}

fn validate_socket_path(socket_path: &Path, allow_non_root: bool) -> Result<PathBuf, ServerError> {
    if socket_path.as_os_str().is_empty() || !socket_path.is_absolute() {
        return Err(ServerError::UnsafeSocketPath(
            "chemin socket vide ou relatif".to_string(),
        ));
    }
    if socket_path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(ServerError::UnsafeSocketPath(
            "composant '..' ou '.' interdit".to_string(),
        ));
    }
    let Some(parent) = socket_path.parent() else {
        return Err(ServerError::UnsafeSocketPath(
            "dossier parent manquant".to_string(),
        ));
    };
    if !allow_non_root && is_shared_dir(parent) {
        return Err(ServerError::UnsafeSocketPath(format!(
            "répertoire partagé interdit pour le socket : {}",
            parent.display()
        )));
    }
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if !meta.file_type().is_dir() {
            return Err(ServerError::UnsafeSocketPath(format!(
                "parent socket non-répertoire ou lien symbolique : {}",
                parent.display()
            )));
        }
    }
    Ok(parent.to_path_buf())
}

fn spawn_parent_watchdog(parent_pid: u32, shutdown_flag: Arc<AtomicBool>, socket_path: PathBuf) {
    let _ = std::thread::Builder::new()
        .name("privd-watchdog".to_string())
        .spawn(move || {
            let proc_dir = PathBuf::from(format!("/proc/{}", parent_pid));
            while !shutdown_flag.load(Ordering::Relaxed) {
                if !proc_dir.exists() {
                    shutdown_flag.store(true, Ordering::SeqCst);
                    let _ = UnixStream::connect(&socket_path);
                    break;
                }
                std::thread::sleep(Duration::from_millis(800));
            }
        });
}

pub fn run_server(cfg: ServerConfig) -> Result<(), ServerError> {
    let euid = geteuid().as_raw();
    if !cfg.allow_non_root && euid != 0 {
        return Err(ServerError::NotRoot);
    }

    let parent = validate_socket_path(&cfg.socket_path, cfg.allow_non_root)?;
    fs::create_dir_all(&parent)?;
    if !is_shared_dir(&parent) {
        if euid == 0 {
            lchown(&parent, Some(cfg.allowed_uid), None)?;
        }
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700))?;
    }

    if let Ok(meta) = fs::symlink_metadata(&cfg.socket_path) {
        if meta.file_type().is_socket() {
            fs::remove_file(&cfg.socket_path)?;
        } else {
            return Err(ServerError::UnsafeSocketPath(
                "le chemin socket cible existe et n'est pas un socket Unix".to_string(),
            ));
        }
    }

    let listener = UnixListener::bind(&cfg.socket_path)?;
    if euid == 0 {
        let _ = lchown(&cfg.socket_path, Some(cfg.allowed_uid), None);
    }
    fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o600))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    if let Some(ppid) = cfg.parent_pid {
        spawn_parent_watchdog(ppid, Arc::clone(&shutdown), cfg.socket_path.clone());
    }

    for incoming in listener.incoming() {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = incoming else {
            continue;
        };

        if !verify_peer(&stream, cfg.allowed_uid) {
            let shared = Arc::new(Mutex::new(stream));
            send_event(
                &shared,
                &IpcEvent::Error {
                    message: "Accès IPC refusé : UID pair non autorisé (SO_PEERCRED)".to_string(),
                },
            );
            continue;
        }

        // Ne s'arrête que sur Shutdown ou après un vrai RunAudit/RunPrivAction en mode one_shot.
        let should_stop = handle_connection(stream, &cfg, &shutdown);
        if should_stop {
            break;
        }
    }

    shutdown.store(true, Ordering::SeqCst);
    let _ = fs::remove_file(&cfg.socket_path);
    Ok(())
}

fn finish_running_audit(active: &mut Option<RunningAudit>, cancel_if_incomplete: bool) {
    if let Some(running) = active.take() {
        if cancel_if_incomplete && !running.completed.load(Ordering::SeqCst) {
            running.cancel.store(true, Ordering::SeqCst);
        }
        let _ = running.handle.join();
    }
}

fn handle_connection(stream: UnixStream, cfg: &ServerConfig, shutdown: &Arc<AtomicBool>) -> bool {
    let Ok(read_clone) = stream.try_clone() else {
        return false;
    };
    let _ = read_clone.set_read_timeout(Some(Duration::from_millis(50)));
    let writer = Arc::new(Mutex::new(stream));
    let mut reader = BufReader::new(read_clone);
    let mut line = String::new();
    let mut active_audit: Option<RunningAudit> = None;
    let mut ran_audit_on_conn = false;

    loop {
        // Vérifie si un audit lancé en arrière-plan vient de se terminer
        if active_audit
            .as_ref()
            .is_some_and(|r| r.finished.load(Ordering::SeqCst))
        {
            finish_running_audit(&mut active_audit, false);
            if cfg.one_shot {
                return true;
            }
        }

        if shutdown.load(Ordering::SeqCst) {
            finish_running_audit(&mut active_audit, true);
            return true;
        }

        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                // Client déconnecté : si AuditCompleted a déjà été envoyé, laisser finir SQLite ;
                // en mode one_shot, arrêter le serveur dès qu'un audit a tourné sur cette connexion.
                finish_running_audit(&mut active_audit, true);
                return cfg.one_shot && ran_audit_on_conn;
            }
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let req: IpcRequest = match serde_json::from_str(trimmed) {
                    Ok(r) => r,
                    Err(e) => {
                        send_event(
                            &writer,
                            &IpcEvent::Error {
                                message: format!("Requête IPC invalide : {}", e),
                            },
                        );
                        continue;
                    }
                };

                match req {
                    IpcRequest::Ping => {
                        send_event(
                            &writer,
                            &IpcEvent::Pong {
                                pid: std::process::id(),
                                euid: geteuid().as_raw(),
                                version: env!("CARGO_PKG_VERSION").to_string(),
                            },
                        );
                    }
                    IpcRequest::RunAudit {
                        profile,
                        redact,
                        fp_config_path,
                        session_env,
                    } => {
                        finish_running_audit(&mut active_audit, true);
                        ran_audit_on_conn = true;

                        let cancel_flag = Arc::new(AtomicBool::new(false));
                        let completed_flag = Arc::new(AtomicBool::new(false));
                        let finished_flag = Arc::new(AtomicBool::new(false));
                        let cancel_worker = Arc::clone(&cancel_flag);
                        let completed_worker = Arc::clone(&completed_flag);
                        let finished_worker = Arc::clone(&finished_flag);
                        let writer_cb = Arc::clone(&writer);

                        let handle = std::thread::spawn(move || {
                            let fp_path = fp_config_path.as_deref().map(Path::new);
                            let cancelled_at_completion = Arc::new(AtomicBool::new(false));
                            let cancelled_cb = Arc::clone(&cancelled_at_completion);
                            let completed_cb = Arc::clone(&completed_worker);
                            let cancel_check = Arc::clone(&cancel_worker);

                            let report = run_audit_with_events_and_cancel(
                                &AuditOptions {
                                    profile,
                                    redact,
                                    fp_config_path: fp_path,
                                    session_env,
                                },
                                Arc::clone(&cancel_worker),
                                move |ev| {
                                    if matches!(ev, IpcEvent::AuditCompleted { .. }) {
                                        cancelled_cb.store(
                                            cancel_check.load(Ordering::Relaxed),
                                            Ordering::SeqCst,
                                        );
                                        completed_cb.store(true, Ordering::SeqCst);
                                    }
                                    send_event(&writer_cb, &ev);
                                },
                            );

                            if !cancelled_at_completion.load(Ordering::SeqCst) {
                                let db_path = HistoryStore::default_path();
                                if let Ok(store) = HistoryStore::open(&db_path) {
                                    let _ = store.record(&report);
                                }
                            }
                            finished_worker.store(true, Ordering::SeqCst);
                        });

                        active_audit = Some(RunningAudit {
                            cancel: cancel_flag,
                            completed: completed_flag,
                            finished: finished_flag,
                            handle,
                        });
                    }
                    IpcRequest::RunPrivAction { action } => {
                        finish_running_audit(&mut active_audit, false);
                        let result = crate::actions::execute_priv_action(action);
                        send_event(
                            &writer,
                            &IpcEvent::PrivActionCompleted {
                                result: Box::new(result),
                            },
                        );
                        if cfg.one_shot {
                            return true;
                        }
                    }
                    IpcRequest::CancelAudit => {
                        if let Some(ref running) = active_audit {
                            running.cancel.store(true, Ordering::SeqCst);
                            send_event(
                                &writer,
                                &IpcEvent::LogLine {
                                    module: sysaudit_protocol::ModuleId::Platform,
                                    level: "WARN".to_string(),
                                    message: "Annulation immédiate de l'audit en cours..."
                                        .to_string(),
                                },
                            );
                        } else {
                            send_event(
                                &writer,
                                &IpcEvent::LogLine {
                                    module: sysaudit_protocol::ModuleId::Platform,
                                    level: "INFO".to_string(),
                                    message: "Aucun audit actif à annuler.".to_string(),
                                },
                            );
                        }
                    }
                    IpcRequest::Shutdown => {
                        finish_running_audit(&mut active_audit, true);
                        shutdown.store(true, Ordering::SeqCst);
                        return true;
                    }
                }
            }
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                continue;
            }
            Err(_) => {
                finish_running_audit(&mut active_audit, true);
                return cfg.one_shot && ran_audit_on_conn;
            }
        }
    }
}
