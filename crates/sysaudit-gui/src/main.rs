mod app;
mod cleaner_ui;
mod guard_ui;
mod i18n;
mod llm;
mod palette;
mod perf_ui;
mod settings;
mod storage_ui;
mod telemetry;
mod themes;
mod ui_kit;

use eframe::egui;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0x10000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0x20000;

struct SingleInstanceGuard {
    path: PathBuf,
    pid: u32,
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        if read_lock_pid(&self.path) == Some(self.pid) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

enum LockOutcome {
    Acquired(SingleInstanceGuard),
    AlreadyRunning,
    Unavailable,
}

fn single_instance_lock_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() && Path::new(trimmed).is_dir() {
            return PathBuf::from(trimmed).join("sysaudit-gui.lock");
        }
    }
    let uid = fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(0);
    std::env::temp_dir().join(format!("sysaudit-gui-{}.lock", uid))
}

fn read_lock_pid(path: &Path) -> Option<u32> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    let mut raw = String::new();
    std::io::Read::read_to_string(&mut file, &mut raw).ok()?;
    raw.trim().parse::<u32>().ok()
}

fn is_live_sysaudit_process(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let stat_path = format!("/proc/{}/stat", pid);
    let Ok(stat) = fs::read_to_string(stat_path) else {
        return false;
    };
    let Some(rparen) = stat.rfind(')') else {
        return false;
    };
    let state = stat
        .get(rparen + 1..)
        .and_then(|rest| rest.trim_start().bytes().next());
    if matches!(state, Some(b'Z' | b'X')) {
        return false;
    }
    let cmdline_path = format!("/proc/{}/cmdline", pid);
    let Ok(bytes) = fs::read(cmdline_path) else {
        return false;
    };
    let cmdline = String::from_utf8_lossy(&bytes).replace('\0', " ");
    cmdline.to_ascii_lowercase().contains("sysaudit")
}

fn try_create_lock_file(path: &Path, pid: u32) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("lock.{}.tmp", pid));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp)?;
    let payload = format!("{}\n", pid);
    if let Err(err) = file.write_all(payload.as_bytes()).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(file);

    let link_res = fs::hard_link(&tmp, path);
    let _ = fs::remove_file(&tmp);
    match link_res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Err(err),
        Err(_) => {
            let mut direct = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(O_NOFOLLOW)
                .open(path)?;
            direct.write_all(payload.as_bytes())?;
            direct.sync_all()
        }
    }
}

fn acquire_single_instance_at(path: &Path) -> LockOutcome {
    let current_pid = std::process::id();
    match try_create_lock_file(path, current_pid) {
        Ok(()) => LockOutcome::Acquired(SingleInstanceGuard {
            path: path.to_path_buf(),
            pid: current_pid,
        }),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            if let Some(existing_pid) = read_lock_pid(path) {
                if existing_pid == current_pid || is_live_sysaudit_process(existing_pid) {
                    return LockOutcome::AlreadyRunning;
                }
            }
            let is_regular = fs::symlink_metadata(path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false);
            if !is_regular {
                return LockOutcome::Unavailable;
            }
            let _ = fs::remove_file(path);
            match try_create_lock_file(path, current_pid) {
                Ok(()) => LockOutcome::Acquired(SingleInstanceGuard {
                    path: path.to_path_buf(),
                    pid: current_pid,
                }),
                Err(err2) if err2.kind() == ErrorKind::AlreadyExists => LockOutcome::AlreadyRunning,
                Err(_) => LockOutcome::Unavailable,
            }
        }
        Err(_) => LockOutcome::Unavailable,
    }
}

fn main() -> eframe::Result<()> {
    let _instance_guard = match acquire_single_instance_at(&single_instance_lock_path()) {
        LockOutcome::Acquired(guard) => Some(guard),
        LockOutcome::AlreadyRunning => {
            eprintln!("SysAudit est déjà en cours d'exécution.");
            return Ok(());
        }
        LockOutcome::Unavailable => None,
    };

    let title = format!(
        "SysAudit v{} — Suite Forensique, Nettoyage & Protection Linux",
        env!("CARGO_PKG_VERSION")
    );
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title.clone())
            .with_app_id("sysaudit-gui")
            .with_decorations(false)
            .with_inner_size([1320.0, 860.0])
            .with_min_inner_size([960.0, 620.0]),
        ..Default::default()
    };

    eframe::run_native(
        &title,
        options,
        Box::new(|cc| Ok(Box::new(app::SysAuditApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_instance_lock_blocks_duplicate_and_cleans_up_on_drop() {
        let dir = std::env::temp_dir().join(format!("sysaudit_lock_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let lock_path = dir.join("sysaudit-gui.lock");

        let first = acquire_single_instance_at(&lock_path);
        assert!(matches!(first, LockOutcome::Acquired(_)));

        let second = acquire_single_instance_at(&lock_path);
        assert!(matches!(second, LockOutcome::AlreadyRunning));

        drop(first);
        assert!(!lock_path.exists());

        let third = acquire_single_instance_at(&lock_path);
        assert!(matches!(third, LockOutcome::Acquired(_)));
        drop(third);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_lock_with_dead_pid_is_reclaimed() {
        let dir = std::env::temp_dir().join(format!("sysaudit_stale_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let lock_path = dir.join("sysaudit-gui.lock");

        let _ = fs::write(&lock_path, "999999999\n");
        let acquired = acquire_single_instance_at(&lock_path);
        assert!(matches!(acquired, LockOutcome::Acquired(_)));
        drop(acquired);

        let _ = fs::remove_dir_all(&dir);
    }
}
