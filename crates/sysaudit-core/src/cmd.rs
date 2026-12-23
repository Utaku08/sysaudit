use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Plafond de capture mémoire par flux (8 Mio) : au-delà, le flux reste drainé jusqu'à EOF
/// pour éviter tout blocage du processus fils sans saturer la RAM.
const MAX_CAPTURE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct CmdOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub cancelled: bool,
}

fn read_pipe_bounded<R: Read>(mut reader: R) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < MAX_CAPTURE_BYTES {
                    let remaining = MAX_CAPTURE_BYTES - captured.len();
                    let take = n.min(remaining);
                    captured.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    captured
}

fn effective_path() -> String {
    let base = std::env::var("PATH").unwrap_or_default();
    if base.trim().is_empty() {
        return "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string();
    }
    let mut dirs: Vec<&str> = base.split(':').filter(|s| !s.trim().is_empty()).collect();
    for required in ["/usr/sbin", "/sbin"] {
        if !dirs.contains(&required) {
            dirs.push(required);
        }
    }
    dirs.join(":")
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

fn terminate_gracefully(child: &mut Child) {
    let pgid_arg = format!("-{}", child.id());
    let _ = Command::new("kill")
        .args(["-TERM", "--", &pgid_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let grace_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < grace_deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let _ = Command::new("kill")
        .args(["-KILL", "--", &pgid_arg])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// Exécute une commande en lecture seule sans shell (`execve` direct), avec drainage concurrent
/// anti-deadlock (> 64 Ko) et timeout strict.
pub fn run_cmd(program: &str, args: &[&str], timeout_secs: u64) -> Option<CmdOutput> {
    run_cmd_with_cancel(program, args, &[], timeout_secs, None)
}

/// Variante permettant d'injecter des variables d'environnement ciblées (ex. DISPLAY/XAUTHORITY).
pub fn run_cmd_with_env(
    program: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
    timeout_secs: u64,
) -> Option<CmdOutput> {
    run_cmd_with_cancel(program, args, extra_env, timeout_secs, None)
}

/// Variante complète avec drainage concurrent `stdout`/`stderr`, timeout strict et annulation coopérative.
pub fn run_cmd_with_cancel(
    program: &str,
    args: &[&str],
    extra_env: &[(&str, &str)],
    timeout_secs: u64,
    cancel: Option<&AtomicBool>,
) -> Option<CmdOutput> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Some(CmdOutput {
            exit_code: -1,
            stdout: String::new(),
            stderr: "annulé avant exécution".to_string(),
            timed_out: false,
            cancelled: true,
        });
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("LANGUAGE", "C")
        .env("LC_MESSAGES", "C")
        .env("PATH", effective_path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    for (k, v) in extra_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    // Drainage concurrent des deux pipes : empêche tout deadlock sur tampon noyau 64 Ko
    let (out_tx, out_rx) = mpsc::channel();
    let out_handle = stdout_pipe.map(|pipe| {
        std::thread::spawn(move || {
            let data = read_pipe_bounded(pipe);
            let _ = out_tx.send(data);
        })
    });
    let (err_tx, err_rx) = mpsc::channel();
    let err_handle = stderr_pipe.map(|pipe| {
        std::thread::spawn(move || {
            let data = read_pipe_bounded(pipe);
            let _ = err_tx.send(data);
        })
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut exit_code = -1;
    let mut timed_out = false;
    let mut cancelled = false;

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                exit_code = status.code().unwrap_or(-1);
                break;
            }
            Ok(None) => {
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    cancelled = true;
                    terminate_gracefully(&mut child);
                    break;
                }
                if Instant::now() >= deadline {
                    timed_out = true;
                    terminate_gracefully(&mut child);
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                terminate_gracefully(&mut child);
                break;
            }
        }
    }

    let stdout_bytes = if timed_out || cancelled {
        out_rx.recv_timeout(Duration::from_millis(300)).unwrap_or_default()
    } else {
        let bytes = out_rx.recv().unwrap_or_default();
        if let Some(h) = out_handle {
            let _ = h.join();
        }
        bytes
    };
    let stderr_bytes = if timed_out || cancelled {
        err_rx.recv_timeout(Duration::from_millis(300)).unwrap_or_default()
    } else {
        let bytes = err_rx.recv().unwrap_or_default();
        if let Some(h) = err_handle {
            let _ = h.join();
        }
        bytes
    };

    let mut stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    if timed_out && stderr.is_empty() {
        stderr = format!("timeout après {}s", timeout_secs);
    } else if cancelled && stderr.is_empty() {
        stderr = "commande annulée par l'utilisateur".to_string();
    }

    Some(CmdOutput {
        exit_code,
        stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
        stderr,
        timed_out,
        cancelled,
    })
}

pub fn read_trimmed(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn is_root() -> bool {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let parts: Vec<&str> = rest.split_whitespace().collect();
                if let Some(euid) = parts.get(1) {
                    return *euid == "0";
                }
            }
        }
    }
    false
}

pub fn command_exists(program: &str) -> bool {
    if program.contains('/') {
        return is_executable_file(Path::new(program));
    }
    for dir in effective_path().split(':') {
        if dir.trim().is_empty() {
            continue;
        }
        if is_executable_file(&Path::new(dir).join(program)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn run_cmd_drains_output_above_64kib_without_deadlock() {
        // `seq 1 40000` produit ~230 Ko (> 64 Ko tampon pipe Linux)
        let out = run_cmd("seq", &["1", "40000"], 5);
        assert!(out.is_some());
        if let Some(res) = out {
            assert!(!res.timed_out);
            assert!(!res.cancelled);
            assert_eq!(res.exit_code, 0);
            assert!(
                res.stdout.len() > 128 * 1024,
                "Attendu > 128 Ko capturés, reçu {} o",
                res.stdout.len()
            );
        }
    }

    #[test]
    fn run_cmd_with_cancel_terminates_promptly() {
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let handle = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            cancel_bg.store(true, Ordering::SeqCst);
        });

        let start = Instant::now();
        let out = run_cmd_with_cancel("sleep", &["5"], &[], 5, Some(&cancel));
        let _ = handle.join();

        assert!(out.is_some());
        if let Some(res) = out {
            assert!(res.cancelled);
            assert!(!res.timed_out);
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "L'annulation aurait dû stopper sleep en < 2s"
        );
    }

    #[test]
    fn command_exists_checks_executable_bit_and_sbin_path() {
        let tmp = std::env::temp_dir().join(format!("sysaudit_exec_ut_{}.sh", std::process::id()));
        let _ = fs::write(&tmp, "#!/bin/sh\nexit 0\n");
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
        assert!(!command_exists(&tmp.to_string_lossy()));

        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755));
        assert!(command_exists(&tmp.to_string_lossy()));
        let _ = fs::remove_file(&tmp);

        let eff = effective_path();
        assert!(eff.split(':').any(|p| p == "/usr/sbin"));
        assert!(eff.split(':').any(|p| p == "/sbin"));
    }
}
