use crate::shredder::is_shred_path_allowed;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::HashCacheEntry;
use walkdir::WalkDir;

const O_NOFOLLOW: i32 = 0x20000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFile {
    pub path: PathBuf,
    /// La copie originale (index 0) est verrouillée pour garantir qu'au moins 1 copie subsiste.
    pub keep_locked: bool,
    pub selected_for_delete: bool,
    #[serde(default)]
    pub mtime_secs: Option<i64>,
    #[serde(default)]
    pub mtime_nsec: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub file_size: u64,
    pub files: Vec<DuplicateFile>,
}

impl DuplicateGroup {
    pub fn wasted_bytes(&self) -> u64 {
        self.file_size
            .saturating_mul(self.files.len().saturating_sub(1) as u64)
    }
}

#[derive(Debug, Clone, Default)]
pub struct DuplicateScanResult {
    pub groups: Vec<DuplicateGroup>,
    pub total_wasted_bytes: u64,
    pub files_scanned: usize,
    pub hardlinks_ignored: usize,
    pub cache_hits: usize,
    pub cache_misses: usize,
    pub duration_ms: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DuplicateDeleteReport {
    pub deleted_count: usize,
    pub bytes_freed: u64,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct FileCandidate {
    path: PathBuf,
    dev: u64,
    inode: u64,
    mtime_secs: i64,
    mtime_nsec: i64,
    ctime_secs: i64,
    ctime_nsec: i64,
    size_bytes: u64,
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn open_regular_nofollow(path: &Path) -> Option<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    Some(f)
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total = total.saturating_add(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

/// Pré-hash rapide tête (4 Ko) + queue (4 Ko) (inspiration `czkawka`).
fn sha256_head_tail(path: &Path, file_size: u64) -> Option<[u8; 32]> {
    const CHUNK: usize = 4096;
    let mut f = open_regular_nofollow(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; CHUNK];

    let n_head = read_up_to(&mut f, &mut buf).ok()?;
    hasher.update(&buf[..n_head]);

    if file_size > (CHUNK as u64) * 2 {
        f.seek(SeekFrom::End(-(CHUNK as i64))).ok()?;
        let n_tail = read_up_to(&mut f, &mut buf).ok()?;
        hasher.update(&buf[..n_tail]);
    } else if file_size > CHUNK as u64 {
        let n_rest = read_up_to(&mut f, &mut buf).ok()?;
        hasher.update(&buf[..n_rest]);
    }

    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

fn metadata_matches_candidate(meta: &fs::Metadata, expected: &FileCandidate) -> bool {
    meta.is_file()
        && meta.dev() == expected.dev
        && meta.ino() == expected.inode
        && meta.len() == expected.size_bytes
        && meta.mtime() == expected.mtime_secs
        && meta.mtime_nsec() == expected.mtime_nsec
        && meta.ctime() == expected.ctime_secs
        && meta.ctime_nsec() == expected.ctime_nsec
}

fn sha256_full(
    path: &Path,
    expected: &FileCandidate,
    cancel: Option<&AtomicBool>,
) -> Option<String> {
    let mut f = open_regular_nofollow(path)?;
    let pre_meta = f.metadata().ok()?;
    if !metadata_matches_candidate(&pre_meta, expected) {
        return None;
    }

    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        if is_cancelled(cancel) {
            return None;
        }
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }

    let post_meta = f.metadata().ok()?;
    if !metadata_matches_candidate(&post_meta, expected) {
        return None;
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    Some(hex)
}

/// Détection de doublons en 4 étages (inspiration `czkawka`) :
/// 1. Regroupement par taille exacte (déduplication hardlinks `(dev, ino)`)
/// 2. Pré-hash parallèle tête + queue (4 Ko + 4 Ko)
/// 3. Consultation du cache persistant SQLite `hash_cache` (`(dev, inode, mtime_secs, mtime_nsec, ctime_secs, ctime_nsec, size)`)
/// 4. SHA-256 complet parallèle uniquement sur les cache-miss + mise à jour batch SQLite.
pub fn scan_duplicates(root: &Path, min_size_bytes: u64) -> DuplicateScanResult {
    let default_db = HistoryStore::default_path();
    scan_duplicates_with_db_and_cancel(root, min_size_bytes, Some(&default_db), None)
}

pub fn scan_duplicates_with_cancel(
    root: &Path,
    min_size_bytes: u64,
    cancel: &AtomicBool,
) -> DuplicateScanResult {
    let default_db = HistoryStore::default_path();
    scan_duplicates_with_db_and_cancel(root, min_size_bytes, Some(&default_db), Some(cancel))
}

pub fn scan_duplicates_with_db(
    root: &Path,
    min_size_bytes: u64,
    cache_db: Option<&Path>,
) -> DuplicateScanResult {
    scan_duplicates_with_db_and_cancel(root, min_size_bytes, cache_db, None)
}

pub fn scan_duplicates_with_db_and_cancel(
    root: &Path,
    min_size_bytes: u64,
    cache_db: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> DuplicateScanResult {
    let start = Instant::now();
    let mut by_size: HashMap<u64, Vec<FileCandidate>> = HashMap::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut files_scanned = 0usize;
    let mut hardlinks_ignored = 0usize;

    // Étage 1 : Collecte par taille exacte en excluant les hardlinks identiques
    for entry in WalkDir::new(root).follow_links(false).into_iter().flatten() {
        if is_cancelled(cancel) {
            return DuplicateScanResult {
                files_scanned,
                hardlinks_ignored,
                duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                cancelled: true,
                ..Default::default()
            };
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        files_scanned = files_scanned.saturating_add(1);
        let len = meta.len();
        if len < min_size_bytes {
            continue;
        }
        let dev = meta.dev();
        let inode = meta.ino();
        if meta.nlink() > 1 && !seen_inodes.insert((dev, inode)) {
            hardlinks_ignored = hardlinks_ignored.saturating_add(1);
            continue;
        }
        by_size.entry(len).or_default().push(FileCandidate {
            path: entry.into_path(),
            dev,
            inode,
            mtime_secs: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime_secs: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            size_bytes: len,
        });
    }

    let flat_candidates: Vec<FileCandidate> = by_size
        .into_values()
        .filter(|items| items.len() >= 2)
        .flatten()
        .collect();

    // Étage 2 : Pré-hash tête + queue (4 Ko + 4 Ko) aplati sur tous les fichiers candidats
    let prehashed: Vec<(u64, [u8; 32], FileCandidate)> = flat_candidates
        .into_par_iter()
        .filter_map(|c| {
            if is_cancelled(cancel) {
                return None;
            }
            let pref = sha256_head_tail(&c.path, c.size_bytes)?;
            Some((c.size_bytes, pref, c))
        })
        .collect();

    if is_cancelled(cancel) {
        return DuplicateScanResult {
            files_scanned,
            hardlinks_ignored,
            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            cancelled: true,
            ..Default::default()
        };
    }

    let mut by_size_pre: HashMap<(u64, [u8; 32]), Vec<FileCandidate>> = HashMap::new();
    for (file_size, pref, candidate) in prehashed {
        by_size_pre
            .entry((file_size, pref))
            .or_default()
            .push(candidate);
    }

    let prehash_buckets: Vec<(u64, Vec<FileCandidate>)> = by_size_pre
        .into_iter()
        .filter(|(_, v)| v.len() >= 2)
        .map(|((file_size, _), v)| (file_size, v))
        .collect();

    // Étage 3 : Lookup dans le cache SQLite `hash_cache` (zéro I/O disque sur les fichiers inchangés)
    let store = cache_db.and_then(|p| HistoryStore::open(p).ok());
    let mut cached_map: HashMap<(u64, u64), String> = HashMap::new();
    let mut to_hash: Vec<FileCandidate> = Vec::new();
    let mut queued_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut cache_hits = 0usize;

    for (_, bucket) in &prehash_buckets {
        for c in bucket {
            if is_cancelled(cancel) {
                return DuplicateScanResult {
                    files_scanned,
                    hardlinks_ignored,
                    cache_hits,
                    duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    cancelled: true,
                    ..Default::default()
                };
            }
            let key = (c.dev, c.inode);
            if cached_map.contains_key(&key) {
                continue;
            }
            if let Some(ref st) = store {
                if let Ok(Some(h)) = st.get_cached_hash_exact(
                    c.dev,
                    c.inode,
                    c.mtime_secs,
                    c.mtime_nsec,
                    c.ctime_secs,
                    c.ctime_nsec,
                    c.size_bytes,
                ) {
                    cached_map.insert(key, h);
                    cache_hits = cache_hits.saturating_add(1);
                    continue;
                }
            }
            if queued_inodes.insert(key) {
                to_hash.push(c.clone());
            }
        }
    }

    let cache_misses = to_hash.len();

    // Étage 4 : SHA-256 complet parallèle uniquement sur les cache-miss
    let freshly_hashed: Vec<HashCacheEntry> = to_hash
        .into_par_iter()
        .filter_map(|c| {
            let sha256 = sha256_full(&c.path, &c, cancel)?;
            Some(HashCacheEntry {
                dev: c.dev,
                inode: c.inode,
                mtime_secs: c.mtime_secs,
                mtime_nsec: c.mtime_nsec,
                ctime_secs: c.ctime_secs,
                ctime_nsec: c.ctime_nsec,
                size_bytes: c.size_bytes,
                sha256,
            })
        })
        .collect();

    if is_cancelled(cancel) {
        return DuplicateScanResult {
            files_scanned,
            hardlinks_ignored,
            cache_hits,
            cache_misses,
            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
            cancelled: true,
            ..Default::default()
        };
    }

    if let Some(ref st) = store {
        let _ = st.put_cached_hashes_batch(&freshly_hashed);
    }
    for entry in freshly_hashed {
        cached_map.insert((entry.dev, entry.inode), entry.sha256);
    }

    // Assemblage des groupes finaux
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    for (file_size, bucket) in prehash_buckets {
        let mut by_full: HashMap<String, Vec<FileCandidate>> = HashMap::new();
        for c in bucket {
            if let Some(h) = cached_map.get(&(c.dev, c.inode)) {
                by_full.entry(h.clone()).or_default().push(c);
            }
        }
        for (sha256, mut dup_candidates) in by_full.into_iter().filter(|(_, v)| v.len() >= 2) {
            dup_candidates.sort_by(|a, b| a.path.cmp(&b.path));
            let files: Vec<DuplicateFile> = dup_candidates
                .into_iter()
                .enumerate()
                .map(|(i, c)| DuplicateFile {
                    path: c.path,
                    keep_locked: i == 0,
                    selected_for_delete: i > 0,
                    mtime_secs: Some(c.mtime_secs),
                    mtime_nsec: Some(c.mtime_nsec),
                })
                .collect();
            groups.push(DuplicateGroup {
                sha256,
                file_size,
                files,
            });
        }
    }

    groups.sort_by_key(|g| std::cmp::Reverse(g.wasted_bytes()));
    let total_wasted_bytes = groups
        .iter()
        .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes()));
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    DuplicateScanResult {
        groups,
        total_wasted_bytes,
        files_scanned,
        hardlinks_ignored,
        cache_hits,
        cache_misses,
        duration_ms,
        cancelled: false,
    }
}

fn validate_delete_target_path(path: &Path) -> Result<PathBuf, String> {
    if !is_shred_path_allowed(path) {
        return Err(format!("chemin refusé par la protection système : {}", path.display()));
    }
    let parent = path
        .parent()
        .ok_or_else(|| format!("parent introuvable : {}", path.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("nom de fichier invalide : {}", path.display()))?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("parent inaccessible ({}) : {}", path.display(), e))?;
    let resolved = canon_parent.join(file_name);
    if !is_shred_path_allowed(&resolved) {
        return Err(format!(
            "chemin résolu refusé par la protection système : {}",
            resolved.display()
        ));
    }
    Ok(resolved)
}

fn resolve_canonical_parent_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let file_name = path.file_name()?;
    let canon_parent = fs::canonicalize(parent).ok()?;
    Some(canon_parent.join(file_name))
}

fn verify_unchanged_regular_file(
    path: &Path,
    expected_size: u64,
    mtime_secs: Option<i64>,
    mtime_nsec: Option<i64>,
) -> Result<fs::Metadata, String> {
    let (Some(exp_s), Some(exp_ns)) = (mtime_secs, mtime_nsec) else {
        return Err(format!(
            "horodatage absent pour vérification pré-suppression : {}",
            path.display()
        ));
    };
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("fichier introuvable ({}) : {}", path.display(), e))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "cible non régulière ou lien symbolique refusé : {}",
            path.display()
        ));
    }
    if meta.len() != expected_size || meta.mtime() != exp_s || meta.mtime_nsec() != exp_ns {
        return Err(format!(
            "fichier modifié depuis le scan : {}",
            path.display()
        ));
    }
    Ok(meta)
}

/// Supprime uniquement les doublons sélectionnés, en garantissant qu'au moins 1 copie
/// existante et inchangée sur disque reste intacte pour chaque groupe.
pub fn delete_selected_duplicates(groups: &[DuplicateGroup]) -> DuplicateDeleteReport {
    let mut rep = DuplicateDeleteReport::default();

    for group in groups {
        let surviving: Vec<&DuplicateFile> = group
            .files
            .iter()
            .filter(|f| f.keep_locked || !f.selected_for_delete)
            .collect();

        let mut surviving_resolved: HashSet<PathBuf> = HashSet::new();
        let mut verified_surviving = 0usize;
        for s in &surviving {
            if verify_unchanged_regular_file(&s.path, group.file_size, s.mtime_secs, s.mtime_nsec)
                .is_ok()
            {
                verified_surviving = verified_surviving.saturating_add(1);
                if let Some(resolved) = resolve_canonical_parent_path(&s.path) {
                    surviving_resolved.insert(resolved);
                }
            }
        }

        if verified_surviving == 0 {
            rep.errors.push(format!(
                "Groupe {} ignoré : aucune copie de sauvegarde inchangée détectée (sécurité).",
                &group.sha256[..group.sha256.len().min(12)]
            ));
            continue;
        }

        for f in &group.files {
            if f.keep_locked || !f.selected_for_delete {
                continue;
            }
            let resolved_target = match validate_delete_target_path(&f.path) {
                Ok(p) => p,
                Err(e) => {
                    rep.errors.push(e);
                    continue;
                }
            };
            if surviving_resolved.contains(&resolved_target) {
                rep.errors.push(format!(
                    "Cible ignorée (correspond à une copie conservée) : {}",
                    f.path.display()
                ));
                continue;
            }
            if let Err(e) = verify_unchanged_regular_file(
                &resolved_target,
                group.file_size,
                f.mtime_secs,
                f.mtime_nsec,
            ) {
                rep.errors.push(e);
                continue;
            }

            let still_has_surviving = surviving.iter().any(|s| {
                verify_unchanged_regular_file(&s.path, group.file_size, s.mtime_secs, s.mtime_nsec)
                    .is_ok()
            });
            if !still_has_surviving {
                rep.errors.push(format!(
                    "Groupe {} interrompu : la copie conservée a été modifiée ou supprimée.",
                    &group.sha256[..group.sha256.len().min(12)]
                ));
                break;
            }

            match fs::remove_file(&resolved_target) {
                Ok(()) => {
                    rep.deleted_count = rep.deleted_count.saturating_add(1);
                    rep.bytes_freed = rep.bytes_freed.saturating_add(group.file_size);
                }
                Err(e) => rep
                    .errors
                    .push(format!("Échec suppression {} : {}", f.path.display(), e)),
            }
        }
    }

    rep
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ShortInterruptedReader<'a> {
        data: &'a [u8],
        pos: usize,
        calls: usize,
    }

    impl<'a> Read for ShortInterruptedReader<'a> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.calls = self.calls.saturating_add(1);
            if self.calls % 2 == 1 {
                return Err(std::io::Error::new(
                    ErrorKind::Interrupted,
                    "simulated EINTR",
                ));
            }
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            let n = (self.data.len() - self.pos).min(2).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos = self.pos.saturating_add(n);
            Ok(n)
        }
    }

    #[test]
    fn duplicate_scanner_detects_caches_and_preserves_one_copy() {
        let dir = std::env::temp_dir().join(format!("sysaudit_dup_v14_{}", std::process::id()));
        let db = std::env::temp_dir().join(format!("sysaudit_dup_v14_{}.db", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&db);
        let _ = fs::create_dir_all(&dir);

        let payload = vec![42u8; 12_288];
        let mut tail_diff = payload.clone();
        if let Some(last) = tail_diff.last_mut() {
            *last = 99;
        }

        let f1 = dir.join("a_original.bin");
        let f2 = dir.join("b_copy.bin");
        let f3 = dir.join("c_tail_diff.bin");
        let _ = fs::write(&f1, &payload);
        let _ = fs::write(&f2, &payload);
        let _ = fs::write(&f3, &tail_diff);

        // Premier scan : 2 cache-misses (f3 éliminé dès le pré-hash tête+queue)
        let scan1 = scan_duplicates_with_db(&dir, 1024, Some(&db));
        assert_eq!(scan1.groups.len(), 1);
        assert_eq!(scan1.groups[0].files.len(), 2);
        assert_eq!(scan1.cache_hits, 0);
        assert_eq!(scan1.cache_misses, 2);
        assert!(scan1.groups[0].files[0].keep_locked);
        assert!(!scan1.groups[0].files[0].selected_for_delete);
        assert!(scan1.groups[0].files[1].selected_for_delete);

        // Deuxième scan immédiat : 2 cache-hits, 0 cache-miss !
        let scan2 = scan_duplicates_with_db(&dir, 1024, Some(&db));
        assert_eq!(scan2.groups.len(), 1);
        assert_eq!(scan2.cache_hits, 2);
        assert_eq!(scan2.cache_misses, 0);

        let del = delete_selected_duplicates(&scan2.groups);
        assert_eq!(del.deleted_count, 1);
        assert_eq!(del.bytes_freed, 12_288);
        assert!(f1.exists());
        assert!(!f2.exists());
        assert!(f3.exists());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn read_up_to_handles_short_reads_and_interrupted() {
        let src = b"0123456789abcdef";
        let mut reader = ShortInterruptedReader {
            data: src,
            pos: 0,
            calls: 0,
        };
        let mut out = [0u8; 16];
        let n = read_up_to(&mut reader, &mut out).unwrap_or(0);
        assert_eq!(n, 16);
        assert_eq!(&out, src);
    }

    #[test]
    fn hash_cache_rejects_mtime_nsec_mismatch() {
        let dir = std::env::temp_dir().join(format!("sysaudit_dup_nsec_{}", std::process::id()));
        let db = std::env::temp_dir().join(format!("sysaudit_dup_nsec_{}.db", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&db);
        let _ = fs::create_dir_all(&dir);

        let f1 = dir.join("a.bin");
        let f2 = dir.join("b.bin");
        let _ = fs::write(&f1, vec![7u8; 4096]);
        let _ = fs::write(&f2, vec![7u8; 4096]);

        if let (Ok(m1), Ok(st)) = (fs::metadata(&f1), HistoryStore::open(&db)) {
            let stale = HashCacheEntry {
                dev: m1.dev(),
                inode: m1.ino(),
                mtime_secs: m1.mtime(),
                mtime_nsec: m1.mtime_nsec().saturating_add(1),
                ctime_secs: m1.ctime(),
                ctime_nsec: m1.ctime_nsec(),
                size_bytes: m1.len(),
                sha256: "0000_stale_hash".to_string(),
            };
            let _ = st.put_cached_hash(&stale);
        }

        let scan = scan_duplicates_with_db(&dir, 1024, Some(&db));
        assert_eq!(scan.cache_hits, 0);
        assert_eq!(scan.cache_misses, 2);
        assert_eq!(scan.groups.len(), 1);
        assert_ne!(scan.groups[0].sha256, "0000_stale_hash");

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&db);
    }

    #[test]
    fn delete_selected_duplicates_guards_modified_symlink_and_forbidden_paths() {
        let dir = std::env::temp_dir().join(format!("sysaudit_dup_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);

        let keep = dir.join("keep.bin");
        let mod_target = dir.join("mod_target.bin");
        let sym_target = dir.join("sym_target.bin");
        let _ = fs::write(&keep, vec![1u8; 2048]);
        let _ = fs::write(&mod_target, vec![1u8; 2048]);
        let _ = std::os::unix::fs::symlink(&keep, &sym_target);

        let Ok(m_keep) = fs::metadata(&keep) else {
            return;
        };
        let Ok(m_target) = fs::metadata(&mod_target) else {
            return;
        };

        // Modifie le fichier cible après le scan (mtime_nsec différent)
        let group_mod = DuplicateGroup {
            sha256: "abcdef123456".to_string(),
            file_size: 2048,
            files: vec![
                DuplicateFile {
                    path: keep.clone(),
                    keep_locked: true,
                    selected_for_delete: false,
                    mtime_secs: Some(m_keep.mtime()),
                    mtime_nsec: Some(m_keep.mtime_nsec()),
                },
                DuplicateFile {
                    path: mod_target.clone(),
                    keep_locked: false,
                    selected_for_delete: true,
                    mtime_secs: Some(m_target.mtime()),
                    mtime_nsec: Some(m_target.mtime_nsec().saturating_sub(1)),
                },
                DuplicateFile {
                    path: sym_target.clone(),
                    keep_locked: false,
                    selected_for_delete: true,
                    mtime_secs: Some(m_keep.mtime()),
                    mtime_nsec: Some(m_keep.mtime_nsec()),
                },
                DuplicateFile {
                    path: PathBuf::from("/etc/passwd"),
                    keep_locked: false,
                    selected_for_delete: true,
                    mtime_secs: Some(m_keep.mtime()),
                    mtime_nsec: Some(m_keep.mtime_nsec()),
                },
            ],
        };

        let rep = delete_selected_duplicates(&[group_mod]);
        assert_eq!(rep.deleted_count, 0);
        assert_eq!(rep.errors.len(), 3);
        assert!(mod_target.exists());
        assert!(fs::symlink_metadata(&sym_target).is_ok());

        // Si la copie conservée a été modifiée, le groupe entier est refusé
        let group_keep_changed = DuplicateGroup {
            sha256: "abcdef123456".to_string(),
            file_size: 2048,
            files: vec![
                DuplicateFile {
                    path: keep.clone(),
                    keep_locked: true,
                    selected_for_delete: false,
                    mtime_secs: Some(m_keep.mtime()),
                    mtime_nsec: Some(m_keep.mtime_nsec().saturating_sub(1)),
                },
                DuplicateFile {
                    path: mod_target.clone(),
                    keep_locked: false,
                    selected_for_delete: true,
                    mtime_secs: Some(m_target.mtime()),
                    mtime_nsec: Some(m_target.mtime_nsec()),
                },
            ],
        };
        let rep2 = delete_selected_duplicates(&[group_keep_changed]);
        assert_eq!(rep2.deleted_count, 0);
        assert!(mod_target.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_duplicates_respects_cancel_flag() {
        let dir = std::env::temp_dir().join(format!("sysaudit_dup_cancel_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("a.bin"), vec![9u8; 2048]);
        let _ = fs::write(dir.join("b.bin"), vec![9u8; 2048]);

        let cancel = AtomicBool::new(true);
        let res = scan_duplicates_with_db_and_cancel(&dir, 1024, None, Some(&cancel));
        assert!(res.cancelled);
        assert!(res.groups.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
