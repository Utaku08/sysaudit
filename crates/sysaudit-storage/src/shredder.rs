use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

const O_NOFOLLOW: i32 = 0x20000;
const ELOOP_ERRNO: i32 = 40;
static SHRED_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum ShredError {
    #[error("chemin refusé par la protection système : {0}")]
    ForbiddenPath(String),
    #[error("cible introuvable ou non régulière : {0}")]
    NotAFile(String),
    #[error(
        "fichier lié par {nlink} liens durs (broyage refusé pour éviter de corrompre les autres liens) : {path}"
    )]
    MultipleHardlinks { path: String, nlink: u64 },
    #[error("opération annulée par l'utilisateur")]
    Cancelled,
    #[error("erreur IO broyage : {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShredReport {
    pub bytes_shredded: u64,
    pub passes: u8,
    pub nlink: u64,
    pub fs_type: Option<String>,
    pub is_cow_fs: bool,
    pub is_non_rotational: Option<bool>,
    pub warnings: Vec<String>,
}

const FORBIDDEN_ROOTS: &[&str] = &[
    "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/opt", "/proc", "/root", "/run",
    "/sbin", "/sys", "/usr", "/var",
];

pub fn is_shred_path_allowed(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let s = path.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
    if trimmed.is_empty() {
        return false;
    }
    for root in FORBIDDEN_ROOTS {
        if trimmed == *root || (*root != "/" && trimmed.starts_with(&format!("{}/", root))) {
            return false;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let home_trimmed = home.trim_end_matches('/');
        if !home_trimmed.is_empty() && trimmed == home_trimmed {
            return false;
        }
        if let Ok(canon_home) = fs::canonicalize(&home) {
            let canon_str = canon_home.to_string_lossy();
            if trimmed == canon_str.trim_end_matches('/') {
                return false;
            }
        }
    }
    true
}

fn resolve_safe_shred_path(path: &Path) -> Result<(PathBuf, PathBuf), ShredError> {
    if !is_shred_path_allowed(path) {
        return Err(ShredError::ForbiddenPath(path.display().to_string()));
    }
    let Some(parent) = path.parent() else {
        return Err(ShredError::ForbiddenPath(path.display().to_string()));
    };
    let Some(file_name) = path.file_name() else {
        return Err(ShredError::ForbiddenPath(path.display().to_string()));
    };
    let canon_parent =
        fs::canonicalize(parent).map_err(|_| ShredError::NotAFile(path.display().to_string()))?;
    let resolved = canon_parent.join(file_name);
    if !is_shred_path_allowed(&resolved) {
        return Err(ShredError::ForbiddenPath(resolved.display().to_string()));
    }
    Ok((canon_parent, resolved))
}

fn unescape_mountinfo_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn detect_fs_type_from_mountinfo(canon_dir: &Path, mountinfo: &str) -> Option<String> {
    let mut best_len = 0usize;
    let mut best_fs: Option<String> = None;

    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(raw_mp) = left.split_whitespace().nth(4) else {
            continue;
        };
        let Some(fs_type) = right.split_whitespace().next() else {
            continue;
        };
        let mp = unescape_mountinfo_path(raw_mp);
        let mp_path = Path::new(&mp);
        if canon_dir.starts_with(mp_path) && mp.len() >= best_len {
            best_len = mp.len();
            best_fs = Some(fs_type.to_string());
        }
    }

    best_fs
}

fn is_cow_or_non_inplace_fs(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "btrfs"
            | "zfs"
            | "bcachefs"
            | "f2fs"
            | "xfs"
            | "nilfs2"
            | "overlay"
            | "overlayfs"
            | "tmpfs"
            | "ramfs"
            | "nfs"
            | "nfs4"
            | "cifs"
            | "smb3"
            | "ecryptfs"
    ) || fs_type.starts_with("fuse")
}

fn detect_non_rotational_from_dev(dev: u64) -> Option<bool> {
    let major = ((dev & 0x0000_0000_000f_ff00) >> 8) | ((dev & 0xffff_f000_0000_0000) >> 32);
    let minor = (dev & 0x0000_0000_0000_00ff) | ((dev & 0x0000_0fff_fff0_0000) >> 12);
    if major == 0 {
        return None;
    }

    let direct = format!("/sys/dev/block/{}:{}/queue/rotational", major, minor);
    let parent = format!("/sys/dev/block/{}:{}/../queue/rotational", major, minor);
    let raw = fs::read_to_string(&direct)
        .or_else(|_| fs::read_to_string(&parent))
        .ok()?;
    match raw.trim() {
        "0" => Some(true),
        "1" => Some(false),
        _ => None,
    }
}

fn build_shred_warnings(
    nlink: u64,
    fs_type: Option<&str>,
    is_cow_fs: bool,
    is_non_rotational: Option<bool>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    if nlink > 1 {
        warnings.push(format!(
            "Attention : ce fichier possède {} liens durs (hardlinks) ; les autres entrées pointent vers les mêmes données.",
            nlink
        ));
    }
    if is_cow_fs {
        let fs_label = fs_type.unwrap_or("CoW/FUSE/réseau");
        warnings.push(format!(
            "Système de fichiers '{}' (Copy-on-Write / non-in-place) détecté : les anciennes données ou instantanés (snapshots) peuvent subsister hors-place.",
            fs_label
        ));
    }
    if is_non_rotational == Some(true) {
        warnings.push(
            "Support non-rotatif (SSD/NVMe) détecté : le wear-leveling matériel peut conserver d'anciens blocs jusqu'au TRIM (fstrim)."
                .to_string(),
        );
    } else if !is_cow_fs && is_non_rotational.is_none() {
        warnings.push(
            "Avertissement CoW/SSD : sur SSD/NVMe ou systèmes Copy-on-Write (Btrfs/ZFS), l'écrasement logiciel ne garantit pas l'effacement de tous les blocs physiques."
                .to_string(),
        );
    }
    warnings
}

/// Inspecte les avertissements CoW / SSD / liens durs avant broyage (sans modifier le fichier).
pub fn detect_shred_caveats(path: &Path) -> Vec<String> {
    let Ok((canon_parent, resolved)) = resolve_safe_shred_path(path) else {
        return Vec::new();
    };
    let Ok(meta) = fs::symlink_metadata(&resolved) else {
        return Vec::new();
    };
    let fs_type = fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|mi| detect_fs_type_from_mountinfo(&canon_parent, &mi));
    let is_cow_fs = fs_type.as_deref().is_some_and(is_cow_or_non_inplace_fs);
    let is_non_rotational = detect_non_rotational_from_dev(meta.dev());
    build_shred_warnings(
        meta.nlink(),
        fs_type.as_deref(),
        is_cow_fs,
        is_non_rotational,
    )
}

fn generate_shred_temp_name(urandom: &mut File) -> String {
    let seq = SHRED_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut rnd = [0u8; 16];
    if urandom.read_exact(&mut rnd).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        let mixed = pid.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ seq ^ (nanos as u64);
        rnd[..8].copy_from_slice(&mixed.to_le_bytes());
        rnd[8..].copy_from_slice(&(nanos as u64).to_le_bytes());
    }
    let mut hex = String::with_capacity(32);
    for b in rnd {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    format!(".shred_{}_{:x}.tmp", hex, seq)
}

fn sync_parent_dir(parent: &Path) {
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

fn obfuscate_and_unlink(
    canon_parent: &Path,
    resolved_path: &Path,
    urandom: &mut File,
) -> Result<(), std::io::Error> {
    for _ in 0..16 {
        let obf = canon_parent.join(generate_shred_temp_name(urandom));
        match fs::hard_link(resolved_path, &obf) {
            Ok(()) => {
                if let Err(e) = fs::remove_file(resolved_path) {
                    let _ = fs::remove_file(&obf);
                    return Err(e);
                }
                sync_parent_dir(canon_parent);
                fs::remove_file(&obf)?;
                sync_parent_dir(canon_parent);
                return Ok(());
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(_) => {
                if !matches!(
                    fs::symlink_metadata(&obf),
                    Err(e) if e.kind() == ErrorKind::NotFound
                ) {
                    continue;
                }
                if fs::rename(resolved_path, &obf).is_ok() {
                    sync_parent_dir(canon_parent);
                    fs::remove_file(&obf)?;
                    sync_parent_dir(canon_parent);
                    return Ok(());
                }
                break;
            }
        }
    }
    fs::remove_file(resolved_path)?;
    sync_parent_dir(canon_parent);
    Ok(())
}

/// Broie un fichier en `passes` (1, 3 ou 7) avec `/dev/urandom` + `sync_all` + renommage sûr + suppression.
/// Annulable proprement à chaque bloc via `cancel`.
pub fn shred_file(path: &Path, passes: u8, cancel: &AtomicBool) -> Result<u64, ShredError> {
    shred_file_detailed(path, passes, false, cancel).map(|r| r.bytes_shredded)
}

/// Version détaillée de `shred_file` retournant le type de FS, le statut SSD/CoW et les avertissements.
pub fn shred_file_detailed(
    path: &Path,
    passes: u8,
    allow_hardlinks: bool,
    cancel: &AtomicBool,
) -> Result<ShredReport, ShredError> {
    let (canon_parent, resolved_path) = resolve_safe_shred_path(path)?;
    let pre_meta = fs::symlink_metadata(&resolved_path)
        .map_err(|_| ShredError::NotAFile(resolved_path.display().to_string()))?;
    if !pre_meta.file_type().is_file() {
        return Err(ShredError::NotAFile(resolved_path.display().to_string()));
    }

    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(O_NOFOLLOW)
        .open(&resolved_path)
        .map_err(|e| {
            if e.raw_os_error() == Some(ELOOP_ERRNO) {
                ShredError::NotAFile(resolved_path.display().to_string())
            } else {
                ShredError::Io(e)
            }
        })?;

    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() {
        return Err(ShredError::NotAFile(resolved_path.display().to_string()));
    }

    let nlink = fd_meta.nlink();
    if nlink > 1 && !allow_hardlinks {
        return Err(ShredError::MultipleHardlinks {
            path: resolved_path.display().to_string(),
            nlink,
        });
    }

    let len = fd_meta.len();
    let num_passes = passes.clamp(1, 7);
    let fs_type = fs::read_to_string("/proc/self/mountinfo")
        .ok()
        .and_then(|mi| detect_fs_type_from_mountinfo(&canon_parent, &mi));
    let is_cow_fs = fs_type.as_deref().is_some_and(is_cow_or_non_inplace_fs);
    let is_non_rotational = detect_non_rotational_from_dev(fd_meta.dev());
    let warnings = build_shred_warnings(nlink, fs_type.as_deref(), is_cow_fs, is_non_rotational);

    let mut urandom = File::open("/dev/urandom")?;
    let mut buf = [0u8; 64 * 1024];

    for pass in 0..num_passes {
        if cancel.load(Ordering::Relaxed) {
            return Err(ShredError::Cancelled);
        }
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        let use_zeros = num_passes > 1 && pass + 1 == num_passes;

        while remaining > 0 {
            if cancel.load(Ordering::Relaxed) {
                return Err(ShredError::Cancelled);
            }
            let chunk = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            if use_zeros {
                buf[..chunk].fill(0x00);
            } else {
                urandom.read_exact(&mut buf[..chunk])?;
            }
            file.write_all(&buf[..chunk])?;
            remaining = remaining.saturating_sub(chunk as u64);
        }
        file.sync_all()?;
    }

    drop(file);
    obfuscate_and_unlink(&canon_parent, &resolved_path, &mut urandom)?;

    Ok(ShredReport {
        bytes_shredded: len,
        passes: num_passes,
        nlink,
        fs_type,
        is_cow_fs,
        is_non_rotational,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shredder_rejects_system_paths_and_shreds_temp_file() {
        let cancel = AtomicBool::new(false);
        assert!(matches!(
            shred_file(Path::new("/etc/passwd"), 3, &cancel),
            Err(ShredError::ForbiddenPath(_))
        ));

        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_shred_ut_{}.dat",
            std::process::id()
        ));
        let _ = fs::write(&tmp, vec![0xAAu8; 4096]);
        let res = shred_file(&tmp, 3, &cancel);
        assert!(res.is_ok());
        assert_eq!(res.unwrap_or(0), 4096);
        assert!(!tmp.exists());
    }

    #[test]
    fn shredder_rejects_parent_symlink_escape_and_leaf_symlink() {
        let cancel = AtomicBool::new(false);
        let dir = std::env::temp_dir().join(format!(
            "sysaudit_shred_sym_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);

        let etc_link = dir.join("etc_link");
        let _ = std::os::unix::fs::symlink("/etc", &etc_link);
        assert!(matches!(
            shred_file(&etc_link.join("passwd"), 1, &cancel),
            Err(ShredError::ForbiddenPath(_))
        ));

        let real_file = dir.join("real.dat");
        let leaf_link = dir.join("leaf_link.dat");
        let _ = fs::write(&real_file, b"sensitive");
        let _ = std::os::unix::fs::symlink(&real_file, &leaf_link);
        assert!(matches!(
            shred_file(&leaf_link, 1, &cancel),
            Err(ShredError::NotAFile(_))
        ));
        assert_eq!(fs::read(&real_file).unwrap_or_default(), b"sensitive");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shredder_rejects_hardlinks_and_preserves_preexisting_temp_name() {
        let cancel = AtomicBool::new(false);
        let dir = std::env::temp_dir().join(format!(
            "sysaudit_shred_hl_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);

        let f1 = dir.join("a.dat");
        let f2 = dir.join("b.dat");
        let sentinel = dir.join(format!(".shred_{:x}.tmp", std::process::id()));
        let _ = fs::write(&f1, b"keep-data");
        let _ = fs::write(&sentinel, b"unrelated-user-file");
        let _ = fs::hard_link(&f1, &f2);

        assert!(matches!(
            shred_file(&f1, 1, &cancel),
            Err(ShredError::MultipleHardlinks { nlink: 2, .. })
        ));
        assert_eq!(fs::read(&f1).unwrap_or_default(), b"keep-data");

        let _ = fs::remove_file(&f2);
        let res = shred_file(&f1, 1, &cancel);
        assert!(res.is_ok());
        assert!(!f1.exists());
        assert_eq!(
            fs::read(&sentinel).unwrap_or_default(),
            b"unrelated-user-file"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detect_fs_type_from_mountinfo_identifies_cow_fs() {
        let sample = "\
25 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw\n\
31 25 0:34 / /home/user/My\\040Disk rw,relatime shared:2 - btrfs /dev/sda1 rw\n";
        let btrfs = detect_fs_type_from_mountinfo(
            Path::new("/home/user/My Disk/sub"),
            sample,
        );
        assert_eq!(btrfs.as_deref(), Some("btrfs"));
        assert!(is_cow_or_non_inplace_fs("btrfs"));
        assert!(!is_cow_or_non_inplace_fs("ext4"));
    }
}
