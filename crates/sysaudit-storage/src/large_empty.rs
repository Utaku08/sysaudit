use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub age_days: u64,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmptyDirEntry {
    pub path: PathBuf,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokenSymlinkEntry {
    pub path: PathBuf,
    pub target: String,
    pub selected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroByteFileEntry {
    pub path: PathBuf,
    pub age_days: u64,
    pub selected: bool,
}

#[derive(Debug, Clone, Default)]
pub struct LargeEmptyReport {
    pub large_files: Vec<LargeFileEntry>,
    pub old_downloads: Vec<LargeFileEntry>,
    pub empty_dirs: Vec<EmptyDirEntry>,
    pub broken_symlinks: Vec<BrokenSymlinkEntry>,
    pub zero_byte_files: Vec<ZeroByteFileEntry>,
    pub cancelled: bool,
}

const VIRTUAL_PREFIXES: &[&str] = &["/proc", "/sys", "/dev", "/run"];

fn is_virtual_path(p: &Path) -> bool {
    VIRTUAL_PREFIXES.iter().any(|pre| p.starts_with(pre))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn age_days_of(modified: Option<SystemTime>) -> u64 {
    let Some(mtime) = modified else {
        return 0;
    };
    let elapsed = SystemTime::now()
        .duration_since(mtime)
        .unwrap_or(Duration::ZERO);
    elapsed.as_secs() / 86_400
}

fn scan_old_downloads_in_home(
    home: &Path,
    old_days: u64,
    cancel: Option<&AtomicBool>,
) -> (Vec<LargeFileEntry>, bool) {
    let mut old_downloads = Vec::new();
    let mut seen_dl_dirs: HashSet<PathBuf> = HashSet::new();

    for sub in ["Téléchargements", "Downloads"] {
        if is_cancelled(cancel) {
            return (old_downloads, true);
        }
        let Ok(canon_dl) = fs::canonicalize(home.join(sub)) else {
            continue;
        };
        if !canon_dl.is_dir() || !seen_dl_dirs.insert(canon_dl.clone()) {
            continue;
        }
        for entry in WalkDir::new(&canon_dl)
            .follow_links(false)
            .max_depth(2)
            .into_iter()
            .flatten()
        {
            if is_cancelled(cancel) {
                return (old_downloads, true);
            }
            if !entry.file_type().is_file() {
                continue;
            }
            if let Ok(meta) = entry.metadata() {
                let age = age_days_of(meta.modified().ok());
                if age >= old_days {
                    old_downloads.push(LargeFileEntry {
                        path: entry.path().to_path_buf(),
                        size_bytes: meta.len(),
                        age_days: age,
                        selected: false,
                    });
                }
            }
        }
    }

    old_downloads.sort_by_key(|f| std::cmp::Reverse(f.size_bytes));
    old_downloads.truncate(150);
    (old_downloads, false)
}

/// Scanne les gros fichiers (>= `min_large_mb` Mo), les anciens téléchargements (> `old_days` j),
/// les dossiers vides, les liens symboliques brisés et les fichiers de 0 octet sous `root`.
pub fn scan_large_and_empty(
    root: &Path,
    min_large_mb: u64,
    old_days: u64,
) -> LargeEmptyReport {
    scan_large_and_empty_inner(root, min_large_mb, old_days, None)
}

/// Variante annulable de `scan_large_and_empty`.
pub fn scan_large_and_empty_with_cancel(
    root: &Path,
    min_large_mb: u64,
    old_days: u64,
    cancel: &AtomicBool,
) -> LargeEmptyReport {
    scan_large_and_empty_inner(root, min_large_mb, old_days, Some(cancel))
}

fn scan_large_and_empty_inner(
    root: &Path,
    min_large_mb: u64,
    old_days: u64,
    cancel: Option<&AtomicBool>,
) -> LargeEmptyReport {
    if is_cancelled(cancel) {
        return LargeEmptyReport {
            cancelled: true,
            ..Default::default()
        };
    }

    let min_bytes = min_large_mb.saturating_mul(1024 * 1024).max(1);
    let mut large_files = Vec::new();
    let mut empty_dirs = Vec::new();
    let mut broken_symlinks = Vec::new();
    let mut zero_byte_files = Vec::new();

    if !is_virtual_path(root) {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .same_file_system(true)
            .contents_first(true)
            .into_iter()
            .filter_entry(|e| !is_virtual_path(e.path()))
            .flatten()
        {
            if is_cancelled(cancel) {
                return LargeEmptyReport {
                    large_files,
                    old_downloads: Vec::new(),
                    empty_dirs,
                    broken_symlinks,
                    zero_byte_files,
                    cancelled: true,
                };
            }
            let p = entry.path();
            if p == root {
                continue;
            }
            let ft = entry.file_type();
            if ft.is_symlink() {
                // Ne signale un lien comme brisé que sur `ErrorKind::NotFound` (pas `PermissionDenied`).
                let is_broken = matches!(
                    fs::metadata(p),
                    Err(ref e) if e.kind() == ErrorKind::NotFound
                );
                if is_broken && broken_symlinks.len() < 300 {
                    let target = fs::read_link(p)
                        .map(|t| t.display().to_string())
                        .unwrap_or_else(|_| "(cible illisible)".to_string());
                    broken_symlinks.push(BrokenSymlinkEntry {
                        path: p.to_path_buf(),
                        target,
                        selected: false,
                    });
                }
            } else if ft.is_file() {
                if let Ok(meta) = entry.metadata() {
                    let sz = meta.len();
                    let age = age_days_of(meta.modified().ok());
                    if sz == 0 {
                        if zero_byte_files.len() < 300 {
                            zero_byte_files.push(ZeroByteFileEntry {
                                path: p.to_path_buf(),
                                age_days: age,
                                selected: false,
                            });
                        }
                    } else if sz >= min_bytes {
                        large_files.push(LargeFileEntry {
                            path: p.to_path_buf(),
                            size_bytes: sz,
                            age_days: age,
                            selected: false,
                        });
                    }
                }
            } else if ft.is_dir() {
                if let Ok(mut rd) = fs::read_dir(p) {
                    if rd.next().is_none() {
                        empty_dirs.push(EmptyDirEntry {
                            path: p.to_path_buf(),
                            selected: false,
                        });
                    }
                }
            }
        }
    }

    large_files.sort_by_key(|f| std::cmp::Reverse(f.size_bytes));
    large_files.truncate(200);
    empty_dirs.truncate(200);
    zero_byte_files.sort_by_key(|f| std::cmp::Reverse(f.age_days));

    // Anciens téléchargements (~/Téléchargements et ~/Downloads dédupliqués par chemin canonique)
    let (old_downloads, dl_cancelled) = match std::env::var("HOME") {
        Ok(home) => scan_old_downloads_in_home(Path::new(&home), old_days, cancel),
        Err(_) => (Vec::new(), false),
    };

    LargeEmptyReport {
        large_files,
        old_downloads,
        empty_dirs,
        broken_symlinks,
        zero_byte_files,
        cancelled: dl_cancelled || is_cancelled(cancel),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_broken_symlinks_zero_files_empty_dirs_and_large_files() {
        let dir = std::env::temp_dir().join(format!("sysaudit_large_v14_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let empty = dir.join("dossier_vide");
        let _ = fs::create_dir_all(&empty);
        let big = dir.join("gros.bin");
        let _ = fs::write(&big, vec![0u8; 2 * 1024 * 1024]);
        let zero = dir.join("vide.txt");
        let _ = fs::write(&zero, b"");
        let broken = dir.join("lien_casse");
        let _ = std::os::unix::fs::symlink(dir.join("cible_inexistante"), &broken);

        let rep = scan_large_and_empty(&dir, 1, 365);
        assert_eq!(rep.large_files.len(), 1);
        assert_eq!(rep.empty_dirs.len(), 1);
        assert_eq!(rep.zero_byte_files.len(), 1);
        assert_eq!(rep.broken_symlinks.len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_byte_files_never_spill_into_large_files_when_min_mb_is_zero() {
        let dir = std::env::temp_dir().join(format!("sysaudit_zero_min0_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("empty.txt"), b"");
        let _ = fs::write(dir.join("tiny.txt"), b"x");

        let rep = scan_large_and_empty(&dir, 0, 365);
        assert_eq!(rep.zero_byte_files.len(), 1);
        assert_eq!(rep.large_files.len(), 1);
        assert_eq!(rep.large_files[0].size_bytes, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn downloads_dirs_are_canonical_deduplicated() {
        let home = std::env::temp_dir().join(format!("sysaudit_dl_dedup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        let dl = home.join("Downloads");
        let _ = fs::create_dir_all(&dl);
        let _ = fs::write(dl.join("archive.tar.gz"), vec![1u8; 128]);
        let _ = std::os::unix::fs::symlink(&dl, home.join("Téléchargements"));

        let (entries, cancelled) = scan_old_downloads_in_home(&home, 0, None);
        assert!(!cancelled);
        assert_eq!(entries.len(), 1);

        let _ = fs::remove_dir_all(&home);
    }

    #[test]
    fn scan_large_and_empty_respects_cancel_flag() {
        let dir = std::env::temp_dir().join(format!("sysaudit_le_cancel_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("big.bin"), vec![1u8; 2 * 1024 * 1024]);

        let cancel = AtomicBool::new(true);
        let rep = scan_large_and_empty_with_cancel(&dir, 1, 365, &cancel);
        assert!(rep.cancelled);
        assert!(rep.large_files.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
