use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::RecoveryRecord;

#[cfg(any(target_arch = "aarch64", target_arch = "arm"))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(not(any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o400000;

const EXDEV_ERRNO: i32 = 18;
static QUAR_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub id: String,
    pub original_path: PathBuf,
    pub quarantined_path: PathBuf,
    pub sha256: String,
    pub reason: String,
    pub quarantined_at: String,
    pub size_bytes: u64,
    pub requires_root: bool,
    #[serde(default)]
    pub original_mode: Option<u32>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct QuarantineManifest {
    items: Vec<QuarantineItem>,
}

pub fn default_quarantine_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("sysaudit").join("quarantine");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".local/share/sysaudit/quarantine");
    }
    std::env::temp_dir().join("sysaudit-quarantine")
}

fn manifest_path(qdir: &Path) -> PathBuf {
    qdir.join("manifest.json")
}

fn is_shared_dir(p: &Path) -> bool {
    let trimmed = p.to_string_lossy();
    let trimmed = trimmed.trim_end_matches('/');
    if matches!(
        trimmed,
        "" | "/" | "/tmp" | "/var/tmp" | "/dev/shm" | "/run"
    ) {
        return true;
    }
    let tmp = std::env::temp_dir();
    if p == tmp || trimmed == tmp.to_string_lossy().trim_end_matches('/') {
        return true;
    }
    if let Ok(home) = std::env::var("HOME") {
        let h_trimmed = home.trim_end_matches('/');
        if !h_trimmed.is_empty() && trimmed == h_trimmed {
            return true;
        }
    }
    false
}

fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let meta = fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "Répertoire de quarantaine invalide ou lien symbolique : {}",
            dir.display()
        ));
    }
    if !is_shared_dir(dir) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn open_regular_nofollow(path: &Path) -> Result<(File, fs::Metadata), std::io::Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "La cible n'est pas un fichier régulier",
        ));
    }
    Ok((file, meta))
}

fn sha256_file_handle(file: &mut File) -> Result<String, std::io::Error> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(hex, "{:02x}", b);
    }
    Ok(hex)
}

fn cross_fs_move_file(src: &Path, dst: &Path) -> Result<(), std::io::Error> {
    let (mut src_file, _) = open_regular_nofollow(src)?;
    let mut dst_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)?;

    if let Err(e) = std::io::copy(&mut src_file, &mut dst_file).and_then(|_| dst_file.sync_all()) {
        drop(dst_file);
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    drop(dst_file);
    drop(src_file);

    if let Err(e) = fs::remove_file(src) {
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok(())
}

fn load_manifest(qdir: &Path) -> QuarantineManifest {
    let mp = manifest_path(qdir);
    let Ok(raw) = fs::read_to_string(mp) else {
        return QuarantineManifest::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_manifest(qdir: &Path, manifest: &QuarantineManifest) -> Result<(), String> {
    ensure_private_dir(qdir)?;
    let data = serde_json::to_string_pretty(manifest).map_err(|e| e.to_string())?;
    let mp = manifest_path(qdir);
    let seq = QUAR_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = qdir.join(format!(".manifest.{}.{}.tmp", std::process::id(), seq));

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;

    if let Err(e) = tmp_file
        .write_all(data.as_bytes())
        .and_then(|_| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    drop(tmp_file);

    if let Err(e) = fs::rename(&tmp, &mp) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

pub fn list_quarantined(qdir: &Path) -> Vec<QuarantineItem> {
    let mut items = load_manifest(qdir).items;
    items.retain(|i| fs::symlink_metadata(&i.quarantined_path).is_ok_and(|m| m.is_file()));
    items
}

/// Déplace un fichier utilisateur en quarantaine (mode `0000`, cross-filesystem) et journalise dans Recovery Centre.
pub fn quarantine_user_file(
    source: &Path,
    qdir: &Path,
    reason: &str,
    record_in_db: bool,
) -> Result<QuarantineItem, String> {
    let lmeta = fs::symlink_metadata(source)
        .map_err(|_| format!("Fichier introuvable : {}", source.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(format!(
            "Refus de quarantaine (lien symbolique ou non régulier) : {}",
            source.display()
        ));
    }

    ensure_private_dir(qdir)?;

    let (mut src_file, fd_meta) = open_regular_nofollow(source)
        .map_err(|e| format!("Impossible d'ouvrir la source en toute sécurité : {}", e))?;
    let size_bytes = fd_meta.len();
    let original_mode = Some(fd_meta.permissions().mode() & 0o0777);
    let sha256 = sha256_file_handle(&mut src_file).unwrap_or_default();
    drop(src_file);

    let now = Utc::now();
    let seq = QUAR_SEQ.fetch_add(1, Ordering::Relaxed);
    let id = format!("quar-{}-{}", now.format("%Y%m%d-%H%M%S-%3f"), seq);
    let fname = source
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "suspect".to_string());
    let dest = qdir.join(format!("{}_{}.quarantined", id, fname));

    match fs::rename(source, &dest) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(EXDEV_ERRNO) => {
            cross_fs_move_file(source, &dest)
                .map_err(|err| format!("Échec déplacement quarantaine (EXDEV) : {}", err))?;
        }
        Err(e) => {
            return Err(format!("Échec déplacement quarantaine : {}", e));
        }
    }

    let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o000));

    let item = QuarantineItem {
        id: id.clone(),
        original_path: source.to_path_buf(),
        quarantined_path: dest.clone(),
        sha256,
        reason: reason.to_string(),
        quarantined_at: now.to_rfc3339(),
        size_bytes,
        requires_root: false,
        original_mode,
    };

    let mut manifest = load_manifest(qdir);
    manifest.items.push(item.clone());
    save_manifest(qdir, &manifest)?;

    if record_in_db {
        let db = HistoryStore::default_path();
        if let Ok(store) = HistoryStore::open(&db) {
            let _ = store.record_recovery(&RecoveryRecord {
                record_id: id,
                created_at: now.to_rfc3339(),
                domain: "quarantine".to_string(),
                target: source.display().to_string(),
                previous_state: source.display().to_string(),
                new_state: dest.display().to_string(),
                reversible: true,
                restored: false,
            });
        }
    }

    Ok(item)
}

/// Restaure un fichier depuis la quarantaine vers son emplacement d'origine (permissions d'origine préservées, sans écrasement).
pub fn restore_quarantined_item(
    qdir: &Path,
    item_id: &str,
    update_db: bool,
) -> Result<PathBuf, String> {
    let mut manifest = load_manifest(qdir);
    let Some(pos) = manifest.items.iter().position(|i| i.id == item_id) else {
        return Err(format!("Entrée quarantaine introuvable : {}", item_id));
    };
    let item = manifest.items[pos].clone();

    let qmeta = match fs::symlink_metadata(&item.quarantined_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            manifest.items.remove(pos);
            let _ = save_manifest(qdir, &manifest);
            return Err("Le fichier isolé n'existe plus sur le disque".to_string());
        }
        Err(e) => return Err(format!("Erreur accès fichier isolé : {}", e)),
    };
    if qmeta.file_type().is_symlink() || !qmeta.is_file() {
        return Err("Entrée de quarantaine invalide (lien symbolique)".to_string());
    }

    match fs::symlink_metadata(&item.original_path) {
        Ok(_) => {
            return Err(format!(
                "Refus de restauration : le chemin cible existe déjà ({})",
                item.original_path.display()
            ));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!(
                "Impossible de vérifier le chemin cible ({}): {}",
                item.original_path.display(),
                e
            ));
        }
    }

    if let Some(parent) = item.original_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }

    fs::set_permissions(&item.quarantined_path, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("Échec déverrouillage temporaire : {}", e))?;

    let move_res = match fs::rename(&item.quarantined_path, &item.original_path) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(EXDEV_ERRNO) => {
            cross_fs_move_file(&item.quarantined_path, &item.original_path)
        }
        Err(e) => Err(e),
    };

    if let Err(e) = move_res {
        let _ = fs::set_permissions(&item.quarantined_path, fs::Permissions::from_mode(0o000));
        return Err(format!("Échec restauration : {}", e));
    }

    let restored_mode = item
        .original_mode
        .map(|m| m & 0o0777)
        .filter(|&m| m != 0)
        .unwrap_or(0o600);
    let _ = fs::set_permissions(&item.original_path, fs::Permissions::from_mode(restored_mode));

    manifest.items.remove(pos);
    save_manifest(qdir, &manifest)?;

    if update_db {
        let db = HistoryStore::default_path();
        if let Ok(store) = HistoryStore::open(&db) {
            let _ = store.mark_recovered(item_id);
        }
    }

    Ok(item.original_path)
}

/// Supprime définitivement un fichier déjà placé en quarantaine et met à jour le Recovery Centre si demandé.
pub fn delete_quarantined_item_with_db(
    qdir: &Path,
    item_id: &str,
    update_db: bool,
) -> Result<(), String> {
    let mut manifest = load_manifest(qdir);
    let Some(pos) = manifest.items.iter().position(|i| i.id == item_id) else {
        return Err(format!("Entrée quarantaine introuvable : {}", item_id));
    };
    let item = manifest.items.remove(pos);

    match fs::symlink_metadata(&item.quarantined_path) {
        Ok(meta) => {
            if !meta.file_type().is_symlink() {
                let _ = fs::set_permissions(
                    &item.quarantined_path,
                    fs::Permissions::from_mode(0o600),
                );
            }
            fs::remove_file(&item.quarantined_path).map_err(|e| e.to_string())?;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }

    save_manifest(qdir, &manifest)?;

    if update_db {
        let db = HistoryStore::default_path();
        if let Ok(store) = HistoryStore::open(&db) {
            let _ = store.mark_recovered(item_id);
        }
    }
    Ok(())
}

/// Supprime définitivement un fichier déjà placé en quarantaine (et clôture son entrée Recovery Centre).
pub fn delete_quarantined_item(qdir: &Path, item_id: &str) -> Result<(), String> {
    delete_quarantined_item_with_db(qdir, item_id, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn quarantine_and_restore_roundtrip_preserves_mode() {
        let base = std::env::temp_dir().join(format!(
            "sysaudit_quar_ut_rt_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let qdir = base.join("q");
        let _ = fs::create_dir_all(&base);

        let src = base.join("suspect.sh");
        let _ = fs::write(&src, b"#!/bin/sh\necho hi\n");
        let _ = fs::set_permissions(&src, fs::Permissions::from_mode(0o755));

        let q = quarantine_user_file(&src, &qdir, "test unit", false);
        assert!(q.is_ok());
        assert!(!src.exists());
        let Ok(item) = q else { return };
        assert_eq!(item.original_mode, Some(0o755));
        assert!(item.quarantined_path.exists());

        let restored = restore_quarantined_item(&qdir, &item.id, false);
        assert!(restored.is_ok());
        assert!(src.exists());
        assert!(!item.quarantined_path.exists());
        let restored_mode = fs::symlink_metadata(&src)
            .map(|m| m.permissions().mode() & 0o0777)
            .unwrap_or(0);
        assert_eq!(restored_mode, 0o755);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn quarantine_rejects_symlinks_without_chmod() {
        let base = std::env::temp_dir().join(format!(
            "sysaudit_quar_ut_sym_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let qdir = base.join("q");
        let _ = fs::create_dir_all(&base);

        let target = base.join("real_target.txt");
        let _ = fs::write(&target, b"important");
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o644));

        let link = base.join("link_to_target.txt");
        if symlink(&target, &link).is_err() {
            let _ = fs::remove_dir_all(&base);
            return;
        }

        let res = quarantine_user_file(&link, &qdir, "symlink test", false);
        assert!(res.is_err());
        let target_mode = fs::symlink_metadata(&target)
            .map(|m| m.permissions().mode() & 0o0777)
            .unwrap_or(0);
        assert_eq!(target_mode, 0o644);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn restore_refuses_overwrite_when_destination_exists() {
        let base = std::env::temp_dir().join(format!(
            "sysaudit_quar_ut_ovw_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let qdir = base.join("q");
        let _ = fs::create_dir_all(&base);

        let src = base.join("payload.bin");
        let _ = fs::write(&src, b"quarantined-bytes");
        let Ok(item) = quarantine_user_file(&src, &qdir, "overwrite check", false) else {
            let _ = fs::remove_dir_all(&base);
            return;
        };

        // Simuler un fichier ou symlink créé entre-temps à la destination d'origine
        let _ = fs::write(&src, b"existing-file");
        let res = restore_quarantined_item(&qdir, &item.id, false);
        assert!(res.is_err());
        assert_eq!(fs::read(&src).unwrap_or_default(), b"existing-file");
        assert!(item.quarantined_path.exists());

        assert!(delete_quarantined_item_with_db(&qdir, &item.id, false).is_ok());
        assert!(!item.quarantined_path.exists());
        assert!(list_quarantined(&qdir).is_empty());

        let _ = fs::remove_dir_all(&base);
    }
}
