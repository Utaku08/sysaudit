use chrono::Utc;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::FimEntry;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o400000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FimChangeKind {
    ModifiedHash,
    Missing,
    ModifiedMode,
    ModifiedOwner,
    ModifiedInode,
    Unreadable,
    Added,
}

impl FimChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::ModifiedHash => "SHA-256 MODIFIÉ",
            Self::Missing => "MANQUANT",
            Self::ModifiedMode => "PERMISSIONS MODIFIÉES",
            Self::ModifiedOwner => "PROPRIÉTAIRE MODIFIÉ",
            Self::ModifiedInode => "INODE MODIFIÉ",
            Self::Unreadable => "ILLISIBLE (EACCES)",
            Self::Added => "NOUVEAU FICHIER",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FimDiffItem {
    pub file_path: String,
    pub kind: FimChangeKind,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct FimVerifyReport {
    pub baseline_count: usize,
    pub intact_count: usize,
    pub modified_hash_count: usize,
    pub modified_mode_count: usize,
    pub modified_owner_count: usize,
    pub modified_inode_count: usize,
    pub missing_count: usize,
    pub unreadable_count: usize,
    pub added_count: usize,
    pub changes: Vec<FimDiffItem>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Default)]
pub struct FimSnapshotResult {
    pub entries: Vec<FimEntry>,
    pub unreadable_paths: Vec<String>,
}

enum SnapOutcome {
    Entry(FimEntry),
    Unreadable(String),
    Skip,
}

const CRITICAL_BINARIES_AND_CONFIGS: &[&str] = &[
    "/usr/bin/sudo",
    "/usr/bin/su",
    "/usr/bin/pkexec",
    "/usr/bin/passwd",
    "/usr/bin/ssh",
    "/usr/bin/systemctl",
    "/usr/bin/login",
    "/usr/bin/mount",
    "/usr/bin/umount",
    "/usr/bin/crontab",
    "/usr/bin/chsh",
    "/usr/bin/newgrp",
    "/usr/bin/gpasswd",
    "/usr/sbin/sshd",
    "/usr/sbin/ufw",
    "/usr/sbin/visudo",
    "/usr/sbin/usermod",
    "/usr/sbin/useradd",
    "/etc/passwd",
    "/etc/group",
    "/etc/hosts",
    "/etc/fstab",
    "/etc/nsswitch.conf",
    "/etc/login.defs",
    "/etc/ssh/sshd_config",
    "/etc/sudoers",
];

/// Construit la liste déterministe des fichiers critiques surveillés par le FIM
/// (binaires privilégiés + `/etc/pam.d/*` + `/etc/sudoers.d/*` si accessibles).
pub fn default_fim_paths() -> Vec<PathBuf> {
    let mut set: BTreeSet<PathBuf> = BTreeSet::new();

    for raw in CRITICAL_BINARIES_AND_CONFIGS {
        let p = PathBuf::from(raw);
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
            set.insert(p);
        }
    }

    for dir in ["/etc/pam.d", "/etc/sudoers.d"] {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                    set.insert(p);
                }
            }
        }
    }

    set.into_iter().collect()
}

fn sha256_open_file(file: &mut fs::File) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    Some(hex)
}

/// Calcule en parallèle (lecture seule, `O_NOFOLLOW` + `fstat` sur descripteur unique)
/// les empreintes SHA-256, inodes, modes, uid/gid et tailles, en distinguant `EACCES`.
pub fn snapshot_paths_local_detailed(paths: &[PathBuf]) -> FimSnapshotResult {
    let now = Utc::now().to_rfc3339();
    let outcomes: Vec<SnapOutcome> = paths
        .par_iter()
        .map(|p| {
            let mut file = match OpenOptions::new()
                .read(true)
                .custom_flags(O_NOFOLLOW)
                .open(p)
            {
                Ok(f) => f,
                Err(e) if e.kind() == ErrorKind::PermissionDenied => {
                    return SnapOutcome::Unreadable(p.to_string_lossy().to_string());
                }
                Err(_) => return SnapOutcome::Skip,
            };

            let Ok(meta) = file.metadata() else {
                return SnapOutcome::Skip;
            };
            if !meta.is_file() {
                return SnapOutcome::Skip;
            }
            let Some(sha256) = sha256_open_file(&mut file) else {
                return SnapOutcome::Skip;
            };

            SnapOutcome::Entry(FimEntry {
                file_path: p.to_string_lossy().to_string(),
                sha256,
                inode: meta.ino(),
                mode: meta.mode() & 0o7777,
                uid: meta.uid(),
                gid: meta.gid(),
                size_bytes: meta.len(),
                recorded_at: now.clone(),
            })
        })
        .collect();

    let mut entries = Vec::new();
    let mut unreadable_set = BTreeSet::new();
    for item in outcomes {
        match item {
            SnapOutcome::Entry(e) => entries.push(e),
            SnapOutcome::Unreadable(p) => {
                unreadable_set.insert(p);
            }
            SnapOutcome::Skip => {}
        }
    }
    entries.sort_by(|a, b| a.file_path.cmp(&b.file_path));

    FimSnapshotResult {
        entries,
        unreadable_paths: unreadable_set.into_iter().collect(),
    }
}

/// Calcule en parallèle (lecture seule) les empreintes SHA-256, inodes, modes, uid/gid et tailles.
pub fn snapshot_paths_local(paths: &[PathBuf]) -> Vec<FimEntry> {
    snapshot_paths_local_detailed(paths).entries
}

/// Désérialise les lignes JSON retournées par `PrivAction::VerifyFileBaseline`.
pub fn parse_privd_fim_entries(details: &[String]) -> Vec<FimEntry> {
    let now = Utc::now().to_rfc3339();
    let mut out = Vec::with_capacity(details.len());
    for line in details {
        if let Ok(mut entry) = serde_json::from_str::<FimEntry>(line) {
            if entry.recorded_at.is_empty() {
                entry.recorded_at = now.clone();
            }
            out.push(entry);
        }
    }
    out.sort_by(|a, b| a.file_path.cmp(&b.file_path));
    out
}

/// Enregistre atomiquement une baseline FIM complète dans SQLite (`fim_baselines`).
pub fn save_baseline(db_path: &Path, entries: &[FimEntry]) -> Result<usize, String> {
    if entries.is_empty() {
        return Err("Refus d'enregistrer une baseline FIM vide".to_string());
    }
    let store = HistoryStore::open(db_path).map_err(|e| e.to_string())?;
    store
        .replace_fim_baseline(entries)
        .map_err(|e| e.to_string())
}

/// Charge la baseline FIM enregistrée dans SQLite.
pub fn load_baseline(db_path: &Path) -> Result<Vec<FimEntry>, String> {
    let store = HistoryStore::open(db_path).map_err(|e| e.to_string())?;
    store.load_fim_baseline().map_err(|e| e.to_string())
}

fn is_path_eacces(path: &str) -> bool {
    matches!(
        OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path),
        Err(e) if e.kind() == ErrorKind::PermissionDenied
    )
}

/// Compare une baseline FIM enregistrée à un instantané courant, en distinguant `EACCES` (`Unreadable`) de `ENOENT` (`Missing`).
pub fn compare_baseline_with_unreadable(
    baseline: &[FimEntry],
    current: &[FimEntry],
    unreadable_paths: &[String],
) -> FimVerifyReport {
    let start = Instant::now();
    let cur_map: BTreeMap<&str, &FimEntry> = current
        .iter()
        .map(|e| (e.file_path.as_str(), e))
        .collect();
    let base_map: BTreeMap<&str, &FimEntry> = baseline
        .iter()
        .map(|e| (e.file_path.as_str(), e))
        .collect();
    let unreadable_set: BTreeSet<&str> = unreadable_paths.iter().map(|s| s.as_str()).collect();

    let mut report = FimVerifyReport {
        baseline_count: baseline.len(),
        ..Default::default()
    };

    for base in baseline {
        let Some(cur) = cur_map.get(base.file_path.as_str()) else {
            if unreadable_set.contains(base.file_path.as_str()) || is_path_eacces(&base.file_path) {
                report.unreadable_count = report.unreadable_count.saturating_add(1);
                report.changes.push(FimDiffItem {
                    file_path: base.file_path.clone(),
                    kind: FimChangeKind::Unreadable,
                    detail: "Permission refusée (EACCES) — exécuter la vérification Sudo (sysaudit-privd)".to_string(),
                });
            } else {
                report.missing_count = report.missing_count.saturating_add(1);
                report.changes.push(FimDiffItem {
                    file_path: base.file_path.clone(),
                    kind: FimChangeKind::Missing,
                    detail: format!(
                        "Fichier absent (ENOENT, baseline SHA-256: {}...)",
                        &base.sha256[..base.sha256.len().min(12)]
                    ),
                });
            }
            continue;
        };

        let mut changed = false;
        if cur.sha256 != base.sha256 {
            changed = true;
            report.modified_hash_count = report.modified_hash_count.saturating_add(1);
            report.changes.push(FimDiffItem {
                file_path: base.file_path.clone(),
                kind: FimChangeKind::ModifiedHash,
                detail: format!(
                    "SHA-256 changé ({}... -> {}... | taille {} -> {} o)",
                    &base.sha256[..base.sha256.len().min(12)],
                    &cur.sha256[..cur.sha256.len().min(12)],
                    base.size_bytes,
                    cur.size_bytes
                ),
            });
        }
        if cur.mode != base.mode {
            changed = true;
            report.modified_mode_count = report.modified_mode_count.saturating_add(1);
            report.changes.push(FimDiffItem {
                file_path: base.file_path.clone(),
                kind: FimChangeKind::ModifiedMode,
                detail: format!("Permissions changées ({:04o} -> {:04o})", base.mode, cur.mode),
            });
        }
        if cur.uid != base.uid || cur.gid != base.gid {
            changed = true;
            report.modified_owner_count = report.modified_owner_count.saturating_add(1);
            report.changes.push(FimDiffItem {
                file_path: base.file_path.clone(),
                kind: FimChangeKind::ModifiedOwner,
                detail: format!(
                    "Propriétaire changé (uid:gid {}:{} -> {}:{})",
                    base.uid, base.gid, cur.uid, cur.gid
                ),
            });
        }
        if cur.inode != base.inode && cur.sha256 == base.sha256 {
            changed = true;
            report.modified_inode_count = report.modified_inode_count.saturating_add(1);
            report.changes.push(FimDiffItem {
                file_path: base.file_path.clone(),
                kind: FimChangeKind::ModifiedInode,
                detail: format!(
                    "Inode remplacé ({} -> {}) avec contenu identique (mise à jour/recréation)",
                    base.inode, cur.inode
                ),
            });
        }
        if !changed {
            report.intact_count = report.intact_count.saturating_add(1);
        }
    }

    for cur in current {
        if !base_map.contains_key(cur.file_path.as_str()) {
            report.added_count = report.added_count.saturating_add(1);
            report.changes.push(FimDiffItem {
                file_path: cur.file_path.clone(),
                kind: FimChangeKind::Added,
                detail: format!(
                    "Nouveau fichier surveillé (mode {:04o}, {} o)",
                    cur.mode, cur.size_bytes
                ),
            });
        }
    }

    report.changes.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.file_path.cmp(&b.file_path))
    });
    report.duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    report
}

/// Compare une baseline FIM enregistrée à un instantané courant.
pub fn compare_baseline(baseline: &[FimEntry], current: &[FimEntry]) -> FimVerifyReport {
    compare_baseline_with_unreadable(baseline, current, &[])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn fim_detects_byte_modification_chmod_deletion_and_addition() {
        let base = std::env::temp_dir().join(format!("sysaudit_fim_ut_{}", std::process::id()));
        let db = std::env::temp_dir().join(format!("sysaudit_fim_ut_{}.db", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_file(&db);
        let _ = fs::create_dir_all(&base);

        let f_ok = base.join("intact.bin");
        let f_mod = base.join("modified.bin");
        let f_perm = base.join("chmoded.bin");
        let f_del = base.join("deleted.bin");
        let f_add = base.join("added.bin");

        let _ = fs::write(&f_ok, b"intact-data");
        let _ = fs::write(&f_mod, b"original-byte");
        let _ = fs::write(&f_perm, b"perm-data");
        let _ = fs::set_permissions(&f_perm, fs::Permissions::from_mode(0o644));
        let _ = fs::write(&f_del, b"will-be-deleted");

        let initial_paths = vec![f_ok.clone(), f_mod.clone(), f_perm.clone(), f_del.clone()];
        let snap1 = snapshot_paths_local(&initial_paths);
        assert_eq!(snap1.len(), 4);
        assert_eq!(save_baseline(&db, &snap1).unwrap_or(0), 4);

        // Refus d'écraser une baseline valide par une liste vide
        assert!(save_baseline(&db, &[]).is_err());

        // Mutations : 1 octet modifié, 1 chmod, 1 suppression, 1 ajout
        let _ = fs::write(&f_mod, b"original-bytE");
        let _ = fs::set_permissions(&f_perm, fs::Permissions::from_mode(0o600));
        let _ = fs::remove_file(&f_del);
        let _ = fs::write(&f_add, b"brand-new");

        let loaded = load_baseline(&db).unwrap_or_default();
        assert_eq!(loaded.len(), 4);
        let verify_paths = vec![f_ok, f_mod, f_perm, f_del, f_add];
        let snap2 = snapshot_paths_local(&verify_paths);

        let diff = compare_baseline(&loaded, &snap2);
        assert_eq!(diff.baseline_count, 4);
        assert_eq!(diff.intact_count, 1);
        assert_eq!(diff.modified_hash_count, 1);
        assert_eq!(diff.modified_mode_count, 1);
        assert_eq!(diff.missing_count, 1);
        assert_eq!(diff.added_count, 1);

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn fim_detects_owner_change_unreadable_and_skips_symlinks() {
        let base = std::env::temp_dir().join(format!("sysaudit_fim_ut_adv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&base);

        let f_real = base.join("real.bin");
        let _ = fs::write(&f_real, b"hello");
        let f_sym = base.join("sym.bin");
        if symlink(&f_real, &f_sym).is_ok() {
            let snap = snapshot_paths_local_detailed(&[f_real.clone(), f_sym]);
            assert_eq!(snap.entries.len(), 1);
        }

        let b1 = FimEntry {
            file_path: "/etc/sudoers".to_string(),
            sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
            inode: 1,
            mode: 0o440,
            uid: 0,
            gid: 0,
            size_bytes: 10,
            recorded_at: String::new(),
        };
        let b2 = FimEntry {
            file_path: "/usr/bin/sudo".to_string(),
            sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            inode: 2,
            mode: 0o4755,
            uid: 0,
            gid: 0,
            size_bytes: 100,
            recorded_at: String::new(),
        };
        let mut c2 = b2.clone();
        c2.uid = 1000;

        let report = compare_baseline_with_unreadable(
            &[b1, b2],
            &[c2],
            &["/etc/sudoers".to_string()],
        );
        assert_eq!(report.unreadable_count, 1);
        assert_eq!(report.missing_count, 0);
        assert_eq!(report.modified_owner_count, 1);

        let _ = fs::remove_dir_all(&base);
    }
}
