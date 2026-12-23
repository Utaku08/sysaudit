use rusqlite::{params, Connection, OpenFlags};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use sysaudit_protocol::{AuditReport, CleanupReceipt, FimEntry, HashCacheEntry, RecoveryRecord, StorageSnapshot};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HistoryError {
    #[error("aucun répertoire privé de données disponible (définir XDG_DATA_HOME ou HOME)")]
    NoPrivateDir,
    #[error("erreur SQLite historique: {0}")]
    Sql(#[from] rusqlite::Error),
    #[error("erreur IO répertoire historique: {0}")]
    Io(#[from] std::io::Error),
    #[error("erreur sérialisation JSON historique: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone)]
pub struct HistoryEntry {
    pub report_id: String,
    pub generated_at: String,
    pub hostname: String,
    pub profile: String,
    pub score: u8,
    pub grade: String,
    pub crit_count: usize,
    pub warn_count: usize,
    pub fp_excluded: usize,
    pub max_temp_c: f64,
    pub total_duration_ms: u64,
    pub is_complete: bool,
}

fn u64_to_sql(v: u64) -> i64 {
    i64::from_ne_bytes(v.to_ne_bytes())
}

fn sql_to_u64(v: i64) -> u64 {
    u64::from_ne_bytes(v.to_ne_bytes())
}

fn clamp_limit(limit: usize) -> i64 {
    i64::try_from(limit).unwrap_or(i64::MAX)
}

fn is_protected_shared_dir(path: &Path) -> bool {
    matches!(
        path.to_str(),
        Some("/" | "/tmp" | "/var/tmp" | "/dev/shm" | "/run" | "/home" | "/etc" | "/usr" | "/var" | "/root")
    )
}

#[cfg(unix)]
fn lookup_passwd_by_uid(target_uid: u32) -> Option<(u32, PathBuf)> {
    let raw = fs::read_to_string("/etc/passwd").ok()?;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() < 6 {
            continue;
        }
        if cols[2].parse::<u32>().ok() == Some(target_uid) {
            let gid = cols[3].parse::<u32>().ok()?;
            let home = PathBuf::from(cols[5]);
            if !cols[5].is_empty() && home.is_absolute() {
                return Some((gid, home));
            }
        }
    }
    None
}

#[cfg(unix)]
fn resolve_invoking_user() -> Option<(u32, u32, Option<PathBuf>)> {
    let uid = std::env::var("SUDO_UID")
        .ok()
        .or_else(|| std::env::var("PKEXEC_UID").ok())
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&u| u != 0)?;
    let passwd_info = lookup_passwd_by_uid(uid);
    let gid = std::env::var("SUDO_GID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .or_else(|| passwd_info.as_ref().map(|(g, _)| *g))
        .unwrap_or(uid);
    let home = passwd_info.map(|(_, h)| h);
    Some((uid, gid, home))
}

/// Restaure le propriétaire d'origine (SUDO_UID ou PKEXEC_UID) sans suivre les symlinks.
#[cfg(unix)]
pub fn restore_sudo_owner(path: &Path) {
    if is_protected_shared_dir(path) {
        return;
    }
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return;
    }
    if let Some((uid, gid, _)) = resolve_invoking_user() {
        let _ = std::os::unix::fs::lchown(path, Some(uid), Some(gid));
    }
}

#[cfg(not(unix))]
pub fn restore_sudo_owner(_path: &Path) {}

/// Crée une arborescence et n'applique `restore_sudo_owner` que sur les répertoires nouvellement créés.
pub fn create_dir_all_and_chown_new(dir: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if p.as_os_str().is_empty() || p.exists() {
            break;
        }
        missing.push(p.to_path_buf());
        cur = p.parent();
    }
    fs::create_dir_all(dir)?;
    for p in missing.into_iter().rev() {
        restore_sudo_owner(&p);
    }
    Ok(())
}

fn fix_sqlite_files_owner(db_path: &Path) {
    if fs::symlink_metadata(db_path).is_ok_and(|m| m.file_type().is_file()) {
        restore_sudo_owner(db_path);
    }
    let base = db_path.to_string_lossy();
    for suffix in ["-wal", "-shm", "-journal"] {
        let aux = PathBuf::from(format!("{}{}", base, suffix));
        if fs::symlink_metadata(&aux).is_ok_and(|m| m.file_type().is_file()) {
            restore_sudo_owner(&aux);
        }
    }
}

fn ensure_column(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), HistoryError> {
    let pragma = format!("PRAGMA table_info({});", table);
    let mut stmt = conn.prepare(&pragma)?;
    let mut rows = stmt.query([])?;
    let mut exists = false;
    while let Some(row) = rows.next()? {
        let name: String = row.get(1)?;
        if name == column {
            exists = true;
            break;
        }
    }
    if !exists {
        let alter = format!("ALTER TABLE {} ADD COLUMN {} {};", table, column, definition);
        conn.execute(&alter, [])?;
    }
    Ok(())
}

pub struct HistoryStore {
    conn: Connection,
    path: PathBuf,
}

impl HistoryStore {
    pub fn try_default_path() -> Result<PathBuf, HistoryError> {
        #[cfg(unix)]
        if let Some((_, _, Some(home))) = resolve_invoking_user() {
            return Ok(home.join(".local/share/sysaudit/history.db"));
        }
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            let trimmed = sudo_user.trim();
            if !trimmed.is_empty() && trimmed != "root" {
                return Ok(PathBuf::from("/home")
                    .join(trimmed)
                    .join(".local/share/sysaudit/history.db"));
            }
        }
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            let trimmed = xdg.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join("sysaudit").join("history.db"));
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let trimmed = home.trim();
            if !trimmed.is_empty() {
                return Ok(PathBuf::from(trimmed).join(".local/share/sysaudit/history.db"));
            }
        }
        Err(HistoryError::NoPrivateDir)
    }

    pub fn default_path() -> PathBuf {
        Self::try_default_path().unwrap_or_default()
    }

    pub fn open(path: &Path) -> Result<Self, HistoryError> {
        if path.as_os_str().is_empty() {
            return Err(HistoryError::NoPrivateDir);
        }
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(HistoryError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "lien symbolique interdit pour la base SQLite",
            )));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                create_dir_all_and_chown_new(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = DELETE;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS audit_runs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 report_id TEXT NOT NULL UNIQUE,
                 generated_at TEXT NOT NULL,
                 hostname TEXT NOT NULL,
                 profile TEXT NOT NULL,
                 score INTEGER NOT NULL,
                 grade TEXT NOT NULL,
                 crit_count INTEGER NOT NULL,
                 warn_count INTEGER NOT NULL,
                 fp_excluded INTEGER NOT NULL,
                 max_temp_c REAL NOT NULL,
                 total_duration_ms INTEGER NOT NULL,
                 is_complete INTEGER NOT NULL,
                 json_payload TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_audit_runs_host_date
                 ON audit_runs (hostname, generated_at DESC);

             CREATE TABLE IF NOT EXISTS cleanup_receipts (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 receipt_id TEXT NOT NULL UNIQUE,
                 created_at TEXT NOT NULL,
                 categories_json TEXT NOT NULL,
                 items_deleted INTEGER NOT NULL,
                 bytes_freed INTEGER NOT NULL,
                 duration_ms INTEGER NOT NULL,
                 dry_run INTEGER NOT NULL,
                 notes TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_cleanup_receipts_date
                 ON cleanup_receipts (created_at DESC);

             CREATE TABLE IF NOT EXISTS recovery_log (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 record_id TEXT NOT NULL UNIQUE,
                 created_at TEXT NOT NULL,
                 domain TEXT NOT NULL,
                 target TEXT NOT NULL,
                 previous_state TEXT NOT NULL,
                 new_state TEXT NOT NULL,
                 reversible INTEGER NOT NULL,
                 restored INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS idx_recovery_log_date
                 ON recovery_log (created_at DESC);

             CREATE TABLE IF NOT EXISTS storage_snapshots (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 snapshot_id TEXT NOT NULL UNIQUE,
                 created_at TEXT NOT NULL,
                 mount_point TEXT NOT NULL,
                 total_bytes INTEGER NOT NULL,
                 used_bytes INTEGER NOT NULL,
                 avail_bytes INTEGER NOT NULL,
                 top_dirs_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_storage_snapshots_mount_date
                 ON storage_snapshots (mount_point, created_at DESC);

             CREATE TABLE IF NOT EXISTS fim_baselines (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 file_path TEXT NOT NULL UNIQUE,
                 sha256 TEXT NOT NULL,
                 inode INTEGER NOT NULL,
                 mode INTEGER NOT NULL,
                 uid INTEGER NOT NULL DEFAULT 0,
                 gid INTEGER NOT NULL DEFAULT 0,
                 size_bytes INTEGER NOT NULL,
                 recorded_at TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_fim_baselines_path
                 ON fim_baselines (file_path);

             CREATE TABLE IF NOT EXISTS hash_cache (
                 dev INTEGER NOT NULL,
                 inode INTEGER NOT NULL,
                 mtime_secs INTEGER NOT NULL,
                 mtime_nsec INTEGER NOT NULL DEFAULT 0,
                 ctime_secs INTEGER NOT NULL DEFAULT 0,
                 ctime_nsec INTEGER NOT NULL DEFAULT 0,
                 size_bytes INTEGER NOT NULL,
                 sha256 TEXT NOT NULL,
                 PRIMARY KEY (dev, inode)
             );",
        )?;
        ensure_column(&conn, "fim_baselines", "uid", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "fim_baselines", "gid", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "hash_cache", "mtime_nsec", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "hash_cache", "ctime_secs", "INTEGER NOT NULL DEFAULT 0")?;
        ensure_column(&conn, "hash_cache", "ctime_nsec", "INTEGER NOT NULL DEFAULT 0")?;
        fix_sqlite_files_owner(path);
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn open_readonly(path: &Path) -> Result<Self, HistoryError> {
        if path.as_os_str().is_empty() {
            return Err(HistoryError::NoPrivateDir);
        }
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(HistoryError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "lien symbolique interdit pour la base SQLite",
            )));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        Ok(Self {
            conn,
            path: path.to_path_buf(),
        })
    }

    pub fn record(&self, report: &AuditReport) -> Result<(), HistoryError> {
        let max_temp = report
            .modules
            .iter()
            .find_map(|m| m.metrics.get("max_temp_c").and_then(|v| v.as_f64()))
            .unwrap_or(0.0);

        let profile_str = format!("{:?}", report.profile);
        let json_payload = serde_json::to_string(report)?;

        self.conn.execute(
            "INSERT OR REPLACE INTO audit_runs (
                report_id, generated_at, hostname, profile, score, grade,
                crit_count, warn_count, fp_excluded, max_temp_c,
                total_duration_ms, is_complete, json_payload
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                report.report_id,
                report.generated_at.to_rfc3339(),
                report.hostname,
                profile_str,
                i64::from(report.health.score),
                report.health.grade,
                report.health.crit_count as i64,
                report.health.warn_count as i64,
                report.health.false_positive_excluded as i64,
                max_temp,
                u64_to_sql(report.total_duration_ms),
                if report.completeness.is_complete { 1i64 } else { 0i64 },
                json_payload,
            ],
        )?;
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn previous_score(
        &self,
        hostname: &str,
        exclude_report_id: &str,
    ) -> Result<Option<u8>, HistoryError> {
        let mut stmt = self.conn.prepare(
            "SELECT score FROM audit_runs
             WHERE hostname = ?1 AND report_id != ?2
             ORDER BY generated_at DESC LIMIT 1",
        )?;
        let mut rows = stmt.query(params![hostname, exclude_report_id])?;
        if let Some(row) = rows.next()? {
            let val: i64 = row.get(0)?;
            return Ok(u8::try_from(val).ok());
        }
        Ok(None)
    }

    pub fn recent(&self, limit: usize) -> Result<Vec<HistoryEntry>, HistoryError> {
        let mut stmt = self.conn.prepare(
            "SELECT report_id, generated_at, hostname, profile, score, grade,
                    crit_count, warn_count, fp_excluded, max_temp_c,
                    total_duration_ms, is_complete
             FROM audit_runs
             ORDER BY generated_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamp_limit(limit)], |row| {
            let score_i: i64 = row.get(4)?;
            let crit_i: i64 = row.get(6)?;
            let warn_i: i64 = row.get(7)?;
            let fp_i: i64 = row.get(8)?;
            let dur_i: i64 = row.get(10)?;
            let comp_i: i64 = row.get(11)?;
            Ok(HistoryEntry {
                report_id: row.get(0)?,
                generated_at: row.get(1)?,
                hostname: row.get(2)?,
                profile: row.get(3)?,
                score: u8::try_from(score_i).unwrap_or(0),
                grade: row.get(5)?,
                crit_count: usize::try_from(crit_i).unwrap_or(0),
                warn_count: usize::try_from(warn_i).unwrap_or(0),
                fp_excluded: usize::try_from(fp_i).unwrap_or(0),
                max_temp_c: row.get(9)?,
                total_duration_ms: sql_to_u64(dur_i),
                is_complete: comp_i != 0,
            })
        })?;

        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn load_report(&self, report_id: &str) -> Result<Option<AuditReport>, HistoryError> {
        let mut stmt = self
            .conn
            .prepare("SELECT json_payload FROM audit_runs WHERE report_id = ?1 LIMIT 1")?;
        let mut rows = stmt.query(params![report_id])?;
        if let Some(row) = rows.next()? {
            let payload: String = row.get(0)?;
            let report: AuditReport = serde_json::from_str(&payload)?;
            return Ok(Some(report));
        }
        Ok(None)
    }

    // =========================================================================
    // v13 : Cleanup Receipts, Recovery Log & Storage Snapshots
    // =========================================================================

    pub fn record_cleanup_receipt(&self, receipt: &CleanupReceipt) -> Result<(), HistoryError> {
        let cats_json = serde_json::to_string(&receipt.categories)?;
        self.conn.execute(
            "INSERT OR REPLACE INTO cleanup_receipts (
                receipt_id, created_at, categories_json, items_deleted,
                bytes_freed, duration_ms, dry_run, notes
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                receipt.receipt_id,
                receipt.created_at,
                cats_json,
                receipt.items_deleted as i64,
                u64_to_sql(receipt.bytes_freed),
                u64_to_sql(receipt.duration_ms),
                if receipt.dry_run { 1i64 } else { 0i64 },
                receipt.notes,
            ],
        )?;
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn recent_cleanup_receipts(&self, limit: usize) -> Result<Vec<CleanupReceipt>, HistoryError> {
        let mut stmt = self.conn.prepare(
            "SELECT receipt_id, created_at, categories_json, items_deleted,
                    bytes_freed, duration_ms, dry_run, notes
             FROM cleanup_receipts
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamp_limit(limit)], |row| {
            let cats_raw: String = row.get(2)?;
            let categories: Vec<String> = serde_json::from_str(&cats_raw).unwrap_or_default();
            let items_i: i64 = row.get(3)?;
            let bytes_i: i64 = row.get(4)?;
            let dur_i: i64 = row.get(5)?;
            let dry_i: i64 = row.get(6)?;
            Ok(CleanupReceipt {
                receipt_id: row.get(0)?,
                created_at: row.get(1)?,
                categories,
                items_deleted: usize::try_from(items_i).unwrap_or(0),
                bytes_freed: sql_to_u64(bytes_i),
                duration_ms: sql_to_u64(dur_i),
                dry_run: dry_i != 0,
                notes: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn record_recovery(&self, rec: &RecoveryRecord) -> Result<(), HistoryError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO recovery_log (
                record_id, created_at, domain, target,
                previous_state, new_state, reversible, restored
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                rec.record_id,
                rec.created_at,
                rec.domain,
                rec.target,
                rec.previous_state,
                rec.new_state,
                if rec.reversible { 1i64 } else { 0i64 },
                if rec.restored { 1i64 } else { 0i64 },
            ],
        )?;
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn recent_recovery(&self, limit: usize) -> Result<Vec<RecoveryRecord>, HistoryError> {
        let mut stmt = self.conn.prepare(
            "SELECT record_id, created_at, domain, target,
                    previous_state, new_state, reversible, restored
             FROM recovery_log
             ORDER BY created_at DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![clamp_limit(limit)], |row| {
            let rev_i: i64 = row.get(6)?;
            let res_i: i64 = row.get(7)?;
            Ok(RecoveryRecord {
                record_id: row.get(0)?,
                created_at: row.get(1)?,
                domain: row.get(2)?,
                target: row.get(3)?,
                previous_state: row.get(4)?,
                new_state: row.get(5)?,
                reversible: rev_i != 0,
                restored: res_i != 0,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn mark_recovered(&self, record_id: &str) -> Result<(), HistoryError> {
        self.conn.execute(
            "UPDATE recovery_log SET restored = 1 WHERE record_id = ?1",
            params![record_id],
        )?;
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn record_storage_snapshot(&self, snap: &StorageSnapshot) -> Result<(), HistoryError> {
        self.conn.execute(
            "INSERT OR REPLACE INTO storage_snapshots (
                snapshot_id, created_at, mount_point,
                total_bytes, used_bytes, avail_bytes, top_dirs_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                snap.snapshot_id,
                snap.created_at,
                snap.mount_point,
                u64_to_sql(snap.total_bytes),
                u64_to_sql(snap.used_bytes),
                u64_to_sql(snap.avail_bytes),
                snap.top_dirs_json,
            ],
        )?;
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn recent_storage_snapshots(
        &self,
        mount_point: &str,
        limit: usize,
    ) -> Result<Vec<StorageSnapshot>, HistoryError> {
        let mut stmt = self.conn.prepare(
            "SELECT snapshot_id, created_at, mount_point,
                    total_bytes, used_bytes, avail_bytes, top_dirs_json
             FROM storage_snapshots
             WHERE mount_point = ?1
             ORDER BY created_at DESC
             LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![mount_point, clamp_limit(limit)], |row| {
            let tot_i: i64 = row.get(3)?;
            let used_i: i64 = row.get(4)?;
            let avail_i: i64 = row.get(5)?;
            Ok(StorageSnapshot {
                snapshot_id: row.get(0)?,
                created_at: row.get(1)?,
                mount_point: row.get(2)?,
                total_bytes: sql_to_u64(tot_i),
                used_bytes: sql_to_u64(used_i),
                avail_bytes: sql_to_u64(avail_i),
                top_dirs_json: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    // =========================================================================
    // v14 : FIM Baselines & Persistent Hash Cache (czkawka-like)
    // =========================================================================

    pub fn clear_fim_baseline(&self) -> Result<(), HistoryError> {
        self.conn.execute("DELETE FROM fim_baselines", [])?;
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn replace_fim_baseline(&self, entries: &[FimEntry]) -> Result<usize, HistoryError> {
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<usize, HistoryError> = (|| {
            self.conn.execute("DELETE FROM fim_baselines", [])?;
            let mut stmt = self.conn.prepare(
                "INSERT OR REPLACE INTO fim_baselines (
                    file_path, sha256, inode, mode, uid, gid, size_bytes, recorded_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            let mut count = 0usize;
            for e in entries {
                stmt.execute(params![
                    e.file_path,
                    e.sha256,
                    u64_to_sql(e.inode),
                    i64::from(e.mode),
                    i64::from(e.uid),
                    i64::from(e.gid),
                    u64_to_sql(e.size_bytes),
                    e.recorded_at,
                ])?;
                count = count.saturating_add(1);
            }
            Ok(count)
        })();
        match res {
            Ok(count) => {
                self.conn.execute_batch("COMMIT;")?;
                fix_sqlite_files_owner(&self.path);
                Ok(count)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn upsert_fim_entries(&self, entries: &[FimEntry]) -> Result<usize, HistoryError> {
        if entries.is_empty() {
            return Ok(0);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<usize, HistoryError> = (|| {
            let mut stmt = self.conn.prepare(
                "INSERT OR REPLACE INTO fim_baselines (
                    file_path, sha256, inode, mode, uid, gid, size_bytes, recorded_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            let mut count = 0usize;
            for e in entries {
                stmt.execute(params![
                    e.file_path,
                    e.sha256,
                    u64_to_sql(e.inode),
                    i64::from(e.mode),
                    i64::from(e.uid),
                    i64::from(e.gid),
                    u64_to_sql(e.size_bytes),
                    e.recorded_at,
                ])?;
                count = count.saturating_add(1);
            }
            Ok(count)
        })();
        match res {
            Ok(count) => {
                self.conn.execute_batch("COMMIT;")?;
                fix_sqlite_files_owner(&self.path);
                Ok(count)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn load_fim_baseline(&self) -> Result<Vec<FimEntry>, HistoryError> {
        let mut stmt = self.conn.prepare(
            "SELECT file_path, sha256, inode, mode, uid, gid, size_bytes, recorded_at
             FROM fim_baselines
             ORDER BY file_path ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let ino_i: i64 = row.get(2)?;
            let mode_i: i64 = row.get(3)?;
            let uid_i: i64 = row.get(4)?;
            let gid_i: i64 = row.get(5)?;
            let sz_i: i64 = row.get(6)?;
            Ok(FimEntry {
                file_path: row.get(0)?,
                sha256: row.get(1)?,
                inode: sql_to_u64(ino_i),
                mode: u32::try_from(mode_i).unwrap_or(0),
                uid: u32::try_from(uid_i).unwrap_or(0),
                gid: u32::try_from(gid_i).unwrap_or(0),
                size_bytes: sql_to_u64(sz_i),
                recorded_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_cached_hash(
        &self,
        dev: u64,
        inode: u64,
        mtime_secs: i64,
        size_bytes: u64,
    ) -> Result<Option<String>, HistoryError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT sha256 FROM hash_cache
             WHERE dev = ?1 AND inode = ?2 AND mtime_secs = ?3 AND size_bytes = ?4
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![
            u64_to_sql(dev),
            u64_to_sql(inode),
            mtime_secs,
            u64_to_sql(size_bytes),
        ])?;
        if let Some(row) = rows.next()? {
            let hash: String = row.get(0)?;
            return Ok(Some(hash));
        }
        Ok(None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn get_cached_hash_exact(
        &self,
        dev: u64,
        inode: u64,
        mtime_secs: i64,
        mtime_nsec: i64,
        ctime_secs: i64,
        ctime_nsec: i64,
        size_bytes: u64,
    ) -> Result<Option<String>, HistoryError> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT sha256 FROM hash_cache
             WHERE dev = ?1 AND inode = ?2 AND mtime_secs = ?3 AND mtime_nsec = ?4
               AND ctime_secs = ?5 AND ctime_nsec = ?6 AND size_bytes = ?7
             LIMIT 1",
        )?;
        let mut rows = stmt.query(params![
            u64_to_sql(dev),
            u64_to_sql(inode),
            mtime_secs,
            mtime_nsec,
            ctime_secs,
            ctime_nsec,
            u64_to_sql(size_bytes),
        ])?;
        if let Some(row) = rows.next()? {
            let hash: String = row.get(0)?;
            return Ok(Some(hash));
        }
        Ok(None)
    }

    pub fn put_cached_hash(&self, entry: &HashCacheEntry) -> Result<(), HistoryError> {
        {
            let mut stmt = self.conn.prepare_cached(
                "INSERT OR REPLACE INTO hash_cache (
                    dev, inode, mtime_secs, mtime_nsec, ctime_secs, ctime_nsec, size_bytes, sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            stmt.execute(params![
                u64_to_sql(entry.dev),
                u64_to_sql(entry.inode),
                entry.mtime_secs,
                entry.mtime_nsec,
                entry.ctime_secs,
                entry.ctime_nsec,
                u64_to_sql(entry.size_bytes),
                entry.sha256,
            ])?;
        }
        fix_sqlite_files_owner(&self.path);
        Ok(())
    }

    pub fn put_cached_hashes_batch(&self, entries: &[HashCacheEntry]) -> Result<usize, HistoryError> {
        if entries.is_empty() {
            return Ok(0);
        }
        self.conn.execute_batch("BEGIN IMMEDIATE;")?;
        let res: Result<usize, HistoryError> = (|| {
            let mut stmt = self.conn.prepare_cached(
                "INSERT OR REPLACE INTO hash_cache (
                    dev, inode, mtime_secs, mtime_nsec, ctime_secs, ctime_nsec, size_bytes, sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;
            let mut count = 0usize;
            for e in entries {
                stmt.execute(params![
                    u64_to_sql(e.dev),
                    u64_to_sql(e.inode),
                    e.mtime_secs,
                    e.mtime_nsec,
                    e.ctime_secs,
                    e.ctime_nsec,
                    u64_to_sql(e.size_bytes),
                    e.sha256,
                ])?;
                count = count.saturating_add(1);
            }
            Ok(count)
        })();
        match res {
            Ok(count) => {
                self.conn.execute_batch("COMMIT;")?;
                fix_sqlite_files_owner(&self.path);
                Ok(count)
            }
            Err(err) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(err)
            }
        }
    }

    pub fn count_cached_hashes(&self) -> Result<usize, HistoryError> {
        let mut stmt = self.conn.prepare("SELECT COUNT(*) FROM hash_cache")?;
        let count: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok(usize::try_from(count).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v13_sqlite_tables_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_v13_hist_{}.db",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let Ok(store) = HistoryStore::open(&tmp) else {
            return;
        };

        let receipt = CleanupReceipt {
            receipt_id: "rcpt-001".to_string(),
            created_at: "2026-11-26T09:00:00Z".to_string(),
            categories: vec!["apt".to_string(), "coredumps".to_string()],
            items_deleted: 12,
            bytes_freed: 104_857_600,
            duration_ms: 140,
            dry_run: false,
            notes: "Nettoyage test".to_string(),
        };
        assert!(store.record_cleanup_receipt(&receipt).is_ok());
        let rcpts = store.recent_cleanup_receipts(5).unwrap_or_default();
        assert_eq!(rcpts.len(), 1);
        assert_eq!(rcpts[0].bytes_freed, 104_857_600);

        let rec = RecoveryRecord {
            record_id: "rec-001".to_string(),
            created_at: "2026-11-26T09:00:01Z".to_string(),
            domain: "service".to_string(),
            target: "bluetooth.service".to_string(),
            previous_state: "enabled".to_string(),
            new_state: "disabled".to_string(),
            reversible: true,
            restored: false,
        };
        assert!(store.record_recovery(&rec).is_ok());
        assert!(store.mark_recovered("rec-001").is_ok());
        let recs = store.recent_recovery(5).unwrap_or_default();
        assert_eq!(recs.len(), 1);
        assert!(recs[0].restored);

        let snap = StorageSnapshot {
            snapshot_id: "snap-001".to_string(),
            created_at: "2026-11-26T09:00:02Z".to_string(),
            mount_point: "/".to_string(),
            total_bytes: 80_000_000_000,
            used_bytes: 60_000_000_000,
            avail_bytes: 20_000_000_000,
            top_dirs_json: "[]".to_string(),
        };
        assert!(store.record_storage_snapshot(&snap).is_ok());
        let snaps = store.recent_storage_snapshots("/", 5).unwrap_or_default();
        assert_eq!(snaps.len(), 1);

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn v14_fim_and_hash_cache_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_v14_hist_{}.db",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        let Ok(store) = HistoryStore::open(&tmp) else {
            return;
        };

        let high_bit_inode = (1u64 << 63) | 42_001;
        let fim_items = vec![
            FimEntry {
                file_path: "/usr/bin/sudo".to_string(),
                sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
                inode: high_bit_inode,
                mode: 0o4755,
                uid: 0,
                gid: 0,
                size_bytes: 280_000,
                recorded_at: "2026-11-26T14:00:00Z".to_string(),
            },
            FimEntry {
                file_path: "/etc/pam.d/sudo".to_string(),
                sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
                inode: 42_002,
                mode: 0o0644,
                uid: 0,
                gid: 0,
                size_bytes: 512,
                recorded_at: "2026-11-26T14:00:00Z".to_string(),
            },
        ];
        assert_eq!(store.replace_fim_baseline(&fim_items).unwrap_or(0), 2);
        let loaded = store.load_fim_baseline().unwrap_or_default();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].file_path, "/etc/pam.d/sudo");
        assert_eq!(loaded[1].mode, 0o4755);
        assert_eq!(loaded[1].inode, high_bit_inode);

        assert!(store.clear_fim_baseline().is_ok());
        assert!(store.load_fim_baseline().unwrap_or_default().is_empty());

        let hc = HashCacheEntry {
            dev: 66_306,
            inode: 987_654,
            mtime_secs: 1_764_000_000,
            mtime_nsec: 123_456_789,
            ctime_secs: 1_764_000_000,
            ctime_nsec: 987_654_321,
            size_bytes: 16_384,
            sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                .to_string(),
        };
        assert!(store.put_cached_hash(&hc).is_ok());
        assert_eq!(store.count_cached_hashes().unwrap_or(0), 1);

        // Exact hit
        assert_eq!(
            store
                .get_cached_hash_exact(
                    66_306,
                    987_654,
                    1_764_000_000,
                    123_456_789,
                    1_764_000_000,
                    987_654_321,
                    16_384
                )
                .unwrap_or(None),
            Some(hc.sha256.clone())
        );
        // Miss on mtime_nsec change
        assert_eq!(
            store
                .get_cached_hash_exact(
                    66_306,
                    987_654,
                    1_764_000_000,
                    123_456_790,
                    1_764_000_000,
                    987_654_321,
                    16_384
                )
                .unwrap_or(None),
            None
        );
        // Miss on mtime change
        assert_eq!(
            store
                .get_cached_hash(66_306, 987_654, 1_764_000_001, 16_384)
                .unwrap_or(None),
            None
        );
        // Miss on size change
        assert_eq!(
            store
                .get_cached_hash(66_306, 987_654, 1_764_000_000, 16_385)
                .unwrap_or(None),
            None
        );

        let _ = fs::remove_file(&tmp);
    }
}
