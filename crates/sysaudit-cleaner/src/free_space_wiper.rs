use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use sysaudit_core::cmd;
use thiserror::Error;

/// Réserve minimale absolue laissée libre sur la partition (512 Mio) pour éviter toute saturation.
pub const MIN_RESERVE_BYTES: u64 = 512 * 1024 * 1024;
const BLOCK_SIZE: usize = 1024 * 1024; // 1 Mio
const REPOLL_INTERVAL_BYTES: u64 = 64 * 1024 * 1024; // 64 Mio
const BLOCKED_FS_TYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "ramfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "debugfs",
    "tracefs",
    "securityfs",
    "pstore",
    "efivarfs",
    "squashfs",
    "iso9660",
];

#[derive(Debug, Error)]
pub enum WipeError {
    #[error("répertoire cible interdit ou invalide : {0}")]
    InvalidTarget(String),
    #[error("impossible de lire l'espace libre de {0}")]
    SpaceUnavailable(String),
    #[error("espace libre insuffisant ({avail_mb} Mo) pour respecter la réserve minimale ({reserve_mb} Mo)")]
    InsufficientSpace { avail_mb: u64, reserve_mb: u64 },
    #[error("effacement annulé par l'utilisateur (fichier temporaire nettoyé)")]
    Cancelled,
    #[error("erreur IO wiper : {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct WipeReport {
    pub target_dir: PathBuf,
    pub bytes_written: u64,
    pub duration_ms: u64,
    pub cancelled: bool,
}

/// Garde-fou RAII garantissant la suppression du fichier temporaire de remplissage en toutes circonstances.
struct TempWipeGuard(PathBuf);

impl Drop for TempWipeGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

const VIRTUAL_BLOCKED: &[&str] = &["/proc", "/sys", "/dev", "/run", "/boot"];

fn is_blocked_fs_type(fs_type: &str) -> bool {
    let low = fs_type.trim().to_ascii_lowercase();
    BLOCKED_FS_TYPES.iter().any(|&b| b == low)
}

fn filesystem_type_of(dir: &Path) -> Option<String> {
    let dir_str = dir.to_string_lossy();
    let out = cmd::run_cmd("df", &["-T", "-P", "--", &dir_str], 4)?;
    if out.timed_out || out.cancelled || out.exit_code != 0 {
        return None;
    }
    let line = out.stdout.lines().nth(1)?;
    line.split_whitespace()
        .nth(1)
        .map(|s| s.to_ascii_lowercase())
}

fn resolve_allowed_wipe_dir(dir: &Path) -> Option<PathBuf> {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    let meta = fs::symlink_metadata(dir).ok()?;
    if !meta.file_type().is_dir() {
        return None;
    }
    let canon = fs::canonicalize(dir).ok()?;
    if VIRTUAL_BLOCKED.iter().any(|pre| canon.starts_with(pre)) {
        return None;
    }
    if filesystem_type_of(&canon).is_some_and(|ft| is_blocked_fs_type(&ft)) {
        return None;
    }
    Some(canon)
}

pub fn is_wipe_dir_allowed(dir: &Path) -> bool {
    resolve_allowed_wipe_dir(dir).is_some()
}

/// Retourne les octets disponibles sur la partition contenant `dir` via `df -B1 -P --`.
pub fn available_bytes_on(dir: &Path) -> Option<u64> {
    let dir_str = dir.to_string_lossy();
    let out = cmd::run_cmd("df", &["-B1", "-P", "--", &dir_str], 4)?;
    if out.timed_out || out.cancelled || out.exit_code != 0 {
        return None;
    }
    let line = out.stdout.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    cols.get(3)?.parse::<u64>().ok()
}

/// Calcule le nombre d'octets sûrs à écrire en garantissant `reserve_bytes >= MIN_RESERVE_BYTES`.
pub fn compute_safe_wipe_bytes(
    avail_bytes: u64,
    reserve_bytes: u64,
    max_wipe_bytes: Option<u64>,
) -> Result<u64, WipeError> {
    let effective_reserve = reserve_bytes.max(MIN_RESERVE_BYTES);
    if avail_bytes <= effective_reserve {
        return Err(WipeError::InsufficientSpace {
            avail_mb: avail_bytes / (1024 * 1024),
            reserve_mb: effective_reserve / (1024 * 1024),
        });
    }
    let usable = avail_bytes.saturating_sub(effective_reserve);
    let target = match max_wipe_bytes {
        Some(cap) if cap > 0 => usable.min(cap),
        _ => usable,
    };
    Ok(target)
}

/// Efface l'espace libre de la partition de `target_dir` en écrivant des blocs de zéros
/// dans un fichier temporaire protégé par RAII Drop, tout en préservant au minimum `reserve_mb` Mio (>= 512 Mio).
pub fn wipe_free_space(
    target_dir: &Path,
    reserve_mb: u64,
    max_wipe_mb: Option<u64>,
    cancel: &AtomicBool,
) -> Result<WipeReport, WipeError> {
    let canon_dir = resolve_allowed_wipe_dir(target_dir)
        .ok_or_else(|| WipeError::InvalidTarget(target_dir.display().to_string()))?;
    if cancel.load(Ordering::Relaxed) {
        return Err(WipeError::Cancelled);
    }
    let avail = available_bytes_on(&canon_dir)
        .ok_or_else(|| WipeError::SpaceUnavailable(canon_dir.display().to_string()))?;

    let reserve_bytes = reserve_mb.saturating_mul(1024 * 1024);
    let effective_reserve = reserve_bytes.max(MIN_RESERVE_BYTES);
    let max_bytes = max_wipe_mb.map(|m| m.saturating_mul(1024 * 1024));
    let mut target_bytes = compute_safe_wipe_bytes(avail, reserve_bytes, max_bytes)?;

    let start = Instant::now();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_file = canon_dir.join(format!(
        ".sysaudit_wipe_{}_{}.tmp",
        std::process::id(),
        nanos
    ));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_file)?;
    let _guard = TempWipeGuard(tmp_file);

    let zeros = vec![0u8; BLOCK_SIZE];
    let mut written = 0u64;
    let mut since_repoll = 0u64;
    let mut was_cancelled = false;

    while written < target_bytes {
        if cancel.load(Ordering::Relaxed) {
            was_cancelled = true;
            break;
        }
        if since_repoll >= REPOLL_INTERVAL_BYTES {
            since_repoll = 0;
            if let Some(live_avail) = available_bytes_on(&canon_dir) {
                if live_avail <= effective_reserve {
                    break;
                }
                let live_cap = written.saturating_add(live_avail.saturating_sub(effective_reserve));
                target_bytes = target_bytes.min(live_cap);
                if written >= target_bytes {
                    break;
                }
            }
        }
        let rem = target_bytes.saturating_sub(written);
        let chunk = usize::try_from(rem.min(BLOCK_SIZE as u64)).unwrap_or(BLOCK_SIZE);
        file.write_all(&zeros[..chunk])?;
        let chunk_u64 = chunk as u64;
        written = written.saturating_add(chunk_u64);
        since_repoll = since_repoll.saturating_add(chunk_u64);
    }

    if !was_cancelled {
        let _ = file.sync_all();
    }
    drop(file);
    // `_guard` supprime automatiquement `tmp_file` à la sortie du scope

    if was_cancelled {
        return Err(WipeError::Cancelled);
    }

    Ok(WipeReport {
        target_dir: canon_dir,
        bytes_written: written,
        duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        cancelled: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compute_safe_wipe_enforces_512_mib_reserve() {
        let res_low = compute_safe_wipe_bytes(400 * 1024 * 1024, 100 * 1024 * 1024, None);
        assert!(matches!(res_low, Err(WipeError::InsufficientSpace { .. })));

        let res_ok = compute_safe_wipe_bytes(
            2048 * 1024 * 1024,
            256 * 1024 * 1024,
            Some(100 * 1024 * 1024),
        );
        assert_eq!(res_ok.unwrap_or(0), 100 * 1024 * 1024);

        let res_clamped = compute_safe_wipe_bytes(1024 * 1024 * 1024, 0, None);
        assert_eq!(res_clamped.unwrap_or(0), 512 * 1024 * 1024);
    }

    #[test]
    fn wiper_blocks_virtual_dirs_and_cleans_up_on_cancel() {
        assert!(!is_wipe_dir_allowed(Path::new("/proc")));
        assert!(!is_wipe_dir_allowed(Path::new("/dev")));

        let tmp = std::env::temp_dir().join(format!("sysaudit_wipe_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::create_dir_all(&tmp);
        let cancel = AtomicBool::new(true);
        let res = wipe_free_space(&tmp, 512, Some(2), &cancel);
        assert!(matches!(
            res,
            Err(WipeError::Cancelled)
                | Err(WipeError::InsufficientSpace { .. })
                | Err(WipeError::InvalidTarget(_))
        ));
        if let Ok(rd) = fs::read_dir(&tmp) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                assert!(!name.starts_with(".sysaudit_wipe_"));
            }
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wiper_blocks_symlink_to_boot_and_tmpfs_fs_type() {
        assert!(is_blocked_fs_type("tmpfs"));
        assert!(!is_blocked_fs_type("ext4"));

        let base = std::env::temp_dir().join(format!("sysaudit_wipe_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&base);
        let link = base.join("boot_link");
        let _ = std::os::unix::fs::symlink("/boot", &link);
        assert!(!is_wipe_dir_allowed(&link));
        let _ = fs::remove_dir_all(&base);
    }
}
