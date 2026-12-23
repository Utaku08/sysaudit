use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use sysaudit_core::history::HistoryStore;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SqliteTarget {
    pub app: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub selected: bool,
}

#[derive(Debug, Clone, Default)]
pub struct VacuumReport {
    pub processed: usize,
    pub bytes_saved: u64,
    pub details: Vec<String>,
    pub skipped: Vec<String>,
    pub cancelled: bool,
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn wal_sibling_path(db_path: &Path) -> PathBuf {
    let mut os: OsString = db_path.as_os_str().to_os_string();
    os.push("-wal");
    PathBuf::from(os)
}

fn db_total_size(path: &Path) -> Option<u64> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut total = meta.len();
    let wal = wal_sibling_path(path);
    if let Ok(wm) = fs::symlink_metadata(&wal) {
        if wm.file_type().is_file() {
            total = total.saturating_add(wm.len());
        }
    }
    Some(total)
}

/// Détecte les bases SQLite des navigateurs et applications locales candidates au VACUUM.
pub fn discover_sqlite_databases() -> Vec<SqliteTarget> {
    discover_sqlite_databases_with_cancel(None)
}

/// Détecte les bases SQLite candidates au VACUUM avec prise en charge d'annulation coopérative.
pub fn discover_sqlite_databases_with_cancel(cancel: Option<&AtomicBool>) -> Vec<SqliteTarget> {
    let Ok(home) = std::env::var("HOME") else {
        return Vec::new();
    };
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let sa_db = HistoryStore::default_path();
    let sa_opt = if sa_db.as_os_str().is_empty() {
        None
    } else {
        Some(sa_db.as_path())
    };
    discover_sqlite_in_home(Path::new(trimmed), sa_opt, cancel)
}

fn discover_sqlite_in_home(
    h: &Path,
    sa_db: Option<&Path>,
    cancel: Option<&AtomicBool>,
) -> Vec<SqliteTarget> {
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let mut found = Vec::new();

    // Firefox / LibreWolf / Thunderbird profils
    type GeckoRoot = (&'static str, &'static str, &'static [&'static str]);
    let gecko_roots: &[GeckoRoot] = &[
        (
            "Firefox",
            ".mozilla/firefox",
            &[
                "places.sqlite",
                "favicons.sqlite",
                "cookies.sqlite",
                "webappsstore.sqlite",
            ],
        ),
        (
            "LibreWolf",
            ".librewolf",
            &["places.sqlite", "favicons.sqlite"],
        ),
        (
            "Thunderbird",
            ".thunderbird",
            &["global-messages-db.sqlite", "places.sqlite"],
        ),
    ];

    for &(app, rel, names) in gecko_roots {
        if is_cancelled(cancel) {
            break;
        }
        let base = h.join(rel);
        if !fs::symlink_metadata(&base).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        for entry in WalkDir::new(&base)
            .follow_links(false)
            .max_depth(2)
            .into_iter()
            .flatten()
        {
            if is_cancelled(cancel) {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            if names.iter().any(|&n| n == fname) {
                if let Some(sz) = db_total_size(entry.path()) {
                    if sz >= 100 * 1024 {
                        found.push(SqliteTarget {
                            app: app.to_string(),
                            path: entry.path().to_path_buf(),
                            size_bytes: sz,
                            selected: true,
                        });
                    }
                }
            }
        }
    }

    // Chromium / Chrome / Brave (Default + Profile *)
    let chromium_bases: &[(&str, &str)] = &[
        ("Google Chrome", ".config/google-chrome"),
        ("Chromium", ".config/chromium"),
        ("Brave", ".config/BraveSoftware/Brave-Browser"),
    ];
    for &(app, rel) in chromium_bases {
        if is_cancelled(cancel) {
            break;
        }
        let browser_dir = h.join(rel);
        if !fs::symlink_metadata(&browser_dir).is_ok_and(|m| m.file_type().is_dir()) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&browser_dir) else {
            continue;
        };
        let mut profile_dirs: Vec<PathBuf> = rd
            .flatten()
            .filter(|e| e.file_type().is_ok_and(|ft| ft.is_dir()))
            .filter(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                name == "Default" || name.starts_with("Profile ")
            })
            .map(|e| e.path())
            .collect();
        profile_dirs.sort();

        for dir in profile_dirs {
            if is_cancelled(cancel) {
                break;
            }
            for fname in ["History", "Favicons", "Web Data", "Top Sites"] {
                if is_cancelled(cancel) {
                    break;
                }
                let p = dir.join(fname);
                if let Some(sz) = db_total_size(&p) {
                    if sz >= 100 * 1024 {
                        found.push(SqliteTarget {
                            app: app.to_string(),
                            path: p,
                            size_bytes: sz,
                            selected: true,
                        });
                    }
                }
            }
        }
    }

    // Base historique SysAudit elle-même
    if !is_cancelled(cancel) {
        if let Some(sa_path) = sa_db {
            if let Some(sz) = db_total_size(sa_path) {
                found.push(SqliteTarget {
                    app: "SysAudit".to_string(),
                    path: sa_path.to_path_buf(),
                    size_bytes: sz,
                    selected: true,
                });
            }
        }
    }

    found.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    found
}

/// Exécute `VACUUM` sur les bases sélectionnées (ignore proprement les bases verrouillées par un navigateur ouvert).
pub fn vacuum_databases(targets: &[SqliteTarget]) -> VacuumReport {
    vacuum_databases_with_cancel(targets, None)
}

/// Exécute `VACUUM` sur les bases sélectionnées avec annulation coopérative.
pub fn vacuum_databases_with_cancel(
    targets: &[SqliteTarget],
    cancel: Option<&AtomicBool>,
) -> VacuumReport {
    let mut report = VacuumReport::default();

    for t in targets.iter().filter(|t| t.selected) {
        if is_cancelled(cancel) {
            report.cancelled = true;
            break;
        }
        let Some(before) = db_total_size(&t.path) else {
            report.skipped.push(format!(
                "{} ignoré (fichier absent ou lien symbolique)",
                t.path.display()
            ));
            continue;
        };
        match vacuum_one(&t.path) {
            Ok(()) => {
                let after = db_total_size(&t.path).unwrap_or(before);
                let saved = before.saturating_sub(after);
                report.processed = report.processed.saturating_add(1);
                report.bytes_saved = report.bytes_saved.saturating_add(saved);
                report.details.push(format!(
                    "{} ({}) : {} o économisés",
                    t.app,
                    t.path
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default(),
                    saved
                ));
            }
            Err(e) => {
                report.skipped.push(format!(
                    "{} ignoré (base probablement ouverte) : {}",
                    t.path.display(),
                    e
                ));
            }
        }
    }

    report
}

fn vacuum_one(path: &Path) -> Result<(), rusqlite::Error> {
    let is_regular = fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file());
    if !is_regular {
        return Err(rusqlite::Error::InvalidPath(path.to_path_buf()));
    }
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(std::time::Duration::from_millis(800))?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    conn.execute_batch("VACUUM;")?;
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_vacuum_works_on_temp_db() {
        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_vac_ut_{}.db",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        if let Ok(conn) = Connection::open(&tmp) {
            let _ = conn.execute_batch(
                "CREATE TABLE t (x TEXT);
                 INSERT INTO t VALUES (zeroblob(65536));
                 DELETE FROM t;",
            );
        }
        let target = SqliteTarget {
            app: "Test".to_string(),
            path: tmp.clone(),
            size_bytes: fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0),
            selected: true,
        };
        let rep = vacuum_databases(&[target]);
        assert_eq!(rep.processed, 1);
        assert!(rep.skipped.is_empty());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn vacuum_does_not_create_missing_db_and_rejects_symlink() {
        let base = std::env::temp_dir().join(format!("sysaudit_vac_bug011_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&base);
        let missing = base.join("missing.db");
        let real = base.join("real.db");
        if let Ok(conn) = Connection::open(&real) {
            let _ = conn.execute_batch("CREATE TABLE t (x INT);");
        }
        let link = base.join("link.db");
        let _ = std::os::unix::fs::symlink(&real, &link);

        let targets = vec![
            SqliteTarget {
                app: "Missing".to_string(),
                path: missing.clone(),
                size_bytes: 1024,
                selected: true,
            },
            SqliteTarget {
                app: "Symlink".to_string(),
                path: link,
                size_bytes: 1024,
                selected: true,
            },
        ];
        let rep = vacuum_databases(&targets);
        assert_eq!(rep.processed, 0);
        assert_eq!(rep.skipped.len(), 2);
        assert!(!missing.exists(), "VACUUM ne doit jamais créer une base absente");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn vacuum_checkpoints_wal_and_reports_delta() {
        let tmp = std::env::temp_dir().join(format!("sysaudit_vac_wal_{}.db", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(wal_sibling_path(&tmp));
        if let Ok(conn) = Connection::open(&tmp) {
            let _ = conn.execute_batch(
                "PRAGMA journal_mode=WAL;
                 CREATE TABLE t (x BLOB);
                 INSERT INTO t VALUES (zeroblob(131072));
                 DELETE FROM t;",
            );
        }
        let before = db_total_size(&tmp).unwrap_or(0);
        let target = SqliteTarget {
            app: "WalTest".to_string(),
            path: tmp.clone(),
            size_bytes: before,
            selected: true,
        };
        let rep = vacuum_databases(&[target]);
        assert_eq!(rep.processed, 1);
        assert!(rep.bytes_saved > 0);

        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(wal_sibling_path(&tmp));
    }

    #[test]
    fn discover_finds_chromium_numbered_profiles_and_respects_cancel() {
        let fake_home =
            std::env::temp_dir().join(format!("sysaudit_vac_prof_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);
        let prof = fake_home.join(".config/chromium/Profile 2");
        let _ = fs::create_dir_all(&prof);
        let hist = prof.join("History");
        let _ = fs::write(&hist, vec![0u8; 120 * 1024]);

        let found = discover_sqlite_in_home(&fake_home, None, None);
        assert!(found.iter().any(|t| t.path == hist));

        let cancel = AtomicBool::new(true);
        let cancelled = discover_sqlite_in_home(&fake_home, None, Some(&cancel));
        assert!(cancelled.is_empty());

        let _ = fs::remove_dir_all(&fake_home);
    }
}
