use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use sysaudit_core::cmd;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResidualEntry {
    pub app_name: String,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub reason: String,
    pub selected: bool,
}

/// Liste blanche stricte des répertoires système/bureau à ne jamais signaler comme résidus.
const SYSTEM_WHITELIST: &[&str] = &[
    "autostart",
    "cinnamon",
    "dconf",
    "fontconfig",
    "glib-2.0",
    "gnome",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "gvfs",
    "ibus",
    "icons",
    "kde",
    "keyrings",
    "linuxmint",
    "menus",
    "mime",
    "nemo",
    "nautilus",
    "pipewire",
    "pulse",
    "qt5ct",
    "qt6ct",
    "session",
    "sounds",
    "sysaudit",
    "systemd",
    "themes",
    "thumbnails",
    "trash",
    "user-dirs",
    "wireplumber",
    "xapps",
    "xfce4",
    "xorg",
    "applications",
    "fonts",
    "icc",
    "locale",
    "flatpak",
    "mesa_shader_cache",
    "mesa_shader_cache_db",
];

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

struct InstalledInventory {
    tokens: HashSet<String>,
    dpkg_ok: bool,
    flatpak_ok: bool,
}

fn parse_installed_outputs(
    dpkg: Option<&cmd::CmdOutput>,
    flatpak: Option<&cmd::CmdOutput>,
) -> InstalledInventory {
    let mut tokens = HashSet::new();
    let mut dpkg_ok = false;
    let mut flatpak_ok = false;

    if let Some(out) = dpkg {
        if !out.timed_out && !out.cancelled && out.exit_code == 0 {
            dpkg_ok = true;
            for line in out.stdout.lines() {
                let pkg = line.trim().to_ascii_lowercase();
                if !pkg.is_empty() {
                    tokens.insert(pkg.clone());
                    for part in pkg.split(['-', '_', '.']) {
                        if part.len() >= 3 {
                            tokens.insert(part.to_string());
                        }
                    }
                }
            }
        }
    }

    if let Some(out) = flatpak {
        if !out.timed_out && !out.cancelled && out.exit_code == 0 {
            flatpak_ok = true;
            for line in out.stdout.lines() {
                let app = line.trim().to_ascii_lowercase();
                if !app.is_empty() {
                    tokens.insert(app.clone());
                    if let Some(last) = app.rsplit('.').next() {
                        if last.len() >= 3 {
                            tokens.insert(last.to_string());
                        }
                    }
                }
            }
        }
    }

    InstalledInventory {
        tokens,
        dpkg_ok,
        flatpak_ok,
    }
}

fn collect_installed_tokens(cancel: Option<&AtomicBool>) -> InstalledInventory {
    let dpkg_out =
        cmd::run_cmd_with_cancel("dpkg-query", &["-f", "${binary:Package}\n", "-W"], &[], 5, cancel);
    let flatpak_out =
        cmd::run_cmd_with_cancel("flatpak", &["list", "--columns=application"], &[], 5, cancel);
    let mut inv = parse_installed_outputs(dpkg_out.as_ref(), flatpak_out.as_ref());

    if is_cancelled(cancel) {
        return inv;
    }

    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':') {
            if is_cancelled(cancel) {
                break;
            }
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                    if name.len() >= 3 {
                        inv.tokens.insert(name);
                    }
                }
            }
        }
    }

    inv
}

fn dir_size(path: &Path, cancel: Option<&AtomicBool>) -> u64 {
    let mut sum = 0u64;
    for e in WalkDir::new(path).follow_links(false).into_iter().flatten() {
        if is_cancelled(cancel) {
            break;
        }
        if e.file_type().is_file() {
            if let Ok(m) = e.metadata() {
                sum = sum.saturating_add(m.len());
            }
        }
    }
    sum
}

/// Détecte en lecture seule les dossiers résiduels potentiels d'applications désinstallées.
/// Ne supprime jamais rien automatiquement (`selected: false` par défaut).
pub fn scan_residuals() -> Vec<ResidualEntry> {
    scan_residuals_with_cancel(None)
}

/// Détecte en lecture seule les dossiers résiduels potentiels avec annulation coopérative.
pub fn scan_residuals_with_cancel(cancel: Option<&AtomicBool>) -> Vec<ResidualEntry> {
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let Ok(home) = std::env::var("HOME") else {
        return Vec::new();
    };
    let h = PathBuf::from(home);
    let inv = collect_installed_tokens(cancel);
    if is_cancelled(cancel) {
        return Vec::new();
    }
    let mut results = Vec::new();

    // 1. Applications Flatpak désinstallées (~/.var/app/<app_id>) — uniquement si flatpak list a réussi
    let var_app = h.join(".var/app");
    if inv.flatpak_ok && fs::symlink_metadata(&var_app).is_ok_and(|m| m.file_type().is_dir()) {
        if let Ok(rd) = fs::read_dir(&var_app) {
            for entry in rd.flatten() {
                if is_cancelled(cancel) {
                    break;
                }
                if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if !inv.tokens.contains(&lower) {
                    let sz = dir_size(&p, cancel);
                    if !is_cancelled(cancel) && sz >= 64 * 1024 {
                        results.push(ResidualEntry {
                            app_name: name,
                            path: p,
                            size_bytes: sz,
                            reason: "Données Flatpak orphelines (application non installée)"
                                .to_string(),
                            selected: false,
                        });
                    }
                }
            }
        }
    }

    // 2. Caches orphelins (~/.cache/<app>) >= 512 Ko — uniquement si dpkg-query a réussi
    let cache_dir = h.join(".cache");
    if inv.dpkg_ok
        && !is_cancelled(cancel)
        && fs::symlink_metadata(&cache_dir).is_ok_and(|m| m.file_type().is_dir())
    {
        if let Ok(rd) = fs::read_dir(&cache_dir) {
            for entry in rd.flatten() {
                if is_cancelled(cancel) {
                    break;
                }
                if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().to_string();
                let lower = name.to_ascii_lowercase();
                if lower.starts_with('.') || SYSTEM_WHITELIST.iter().any(|&w| lower.contains(w)) {
                    continue;
                }
                let norm = lower.replace(['-', '_', ' '], "");
                let matched = inv.tokens.contains(&lower)
                    || inv.tokens.contains(&norm)
                    || lower
                        .split(['-', '_', '.'])
                        .any(|tok| tok.len() >= 4 && inv.tokens.contains(tok));
                if !matched {
                    let sz = dir_size(&p, cancel);
                    if !is_cancelled(cancel) && sz >= 512 * 1024 {
                        results.push(ResidualEntry {
                            app_name: name,
                            path: p,
                            size_bytes: sz,
                            reason: "Cache local sans paquet DEB/Flatpak/binaire correspondant"
                                .to_string(),
                            selected: false,
                        });
                    }
                }
            }
        }
    }

    results.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_or_timed_out_pkg_managers_do_not_mark_inventory_ok() {
        let timed_out = cmd::CmdOutput {
            exit_code: 0,
            stdout: "firefox\n".to_string(),
            stderr: String::new(),
            timed_out: true,
            cancelled: false,
        };
        let failed = cmd::CmdOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "err".to_string(),
            timed_out: false,
            cancelled: false,
        };
        let inv = parse_installed_outputs(Some(&timed_out), Some(&failed));
        assert!(!inv.dpkg_ok);
        assert!(!inv.flatpak_ok);
        assert!(inv.tokens.is_empty());

        let ok_dpkg = cmd::CmdOutput {
            exit_code: 0,
            stdout: "vlc-bin\n".to_string(),
            stderr: String::new(),
            timed_out: false,
            cancelled: false,
        };
        let inv2 = parse_installed_outputs(Some(&ok_dpkg), None);
        assert!(inv2.dpkg_ok);
        assert!(!inv2.flatpak_ok);
        assert!(inv2.tokens.contains("vlc-bin"));
    }

    #[test]
    fn scan_residuals_respects_cancel_flag() {
        let cancel = AtomicBool::new(true);
        assert!(scan_residuals_with_cancel(Some(&cancel)).is_empty());
    }
}
