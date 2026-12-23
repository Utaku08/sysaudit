use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use sysaudit_core::cmd;
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::RecoveryRecord;

static PRIV_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyRuleState {
    pub id: String,
    pub title: String,
    pub description: String,
    pub protected: bool,
    pub requires_root: bool,
    pub detail: String,
    #[serde(default)]
    pub service_unit: Option<String>,
}

const ENV_TELEMETRY_CONTENT: &str = "# Généré par SysAudit Privacy Shield (réversible)\n\
DO_NOT_TRACK=1\n\
DOTNET_CLI_TELEMETRY_OPTOUT=1\n\
POWERSHELL_TELEMETRY_OPTOUT=1\n\
NEXT_TELEMETRY_DISABLED=1\n\
HOMEBREW_NO_ANALYTICS=1\n\
CHECKPOINT_DISABLE=1\n\
GATSBY_TELEMETRY_DISABLED=1\n\
NUXT_TELEMETRY_DISABLED=1\n";

fn try_home_dir() -> Result<PathBuf, String> {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "Variable HOME introuvable".to_string())
}

pub fn telemetry_env_path(home: &Path) -> PathBuf {
    home.join(".config/environment.d/90-sysaudit-privacy.conf")
}

fn gtk3_settings_path(home: &Path) -> PathBuf {
    home.join(".config/gtk-3.0/settings.ini")
}

/// Lit une clé INI strictement à l'intérieur de `section` (en ignorant les commentaires `#`/`;`).
pub fn read_ini_section_key(content: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    let mut found: Option<String> = None;

    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            in_section = t == section;
            continue;
        }
        if in_section {
            if let Some((k, v)) = t.split_once('=') {
                if k.trim() == key {
                    found = Some(v.trim().to_string());
                }
            }
        }
    }
    found
}

/// Met à jour ou insère `key=value` strictement à l'intérieur de `section` sans corrompre les sections suivantes.
pub fn upsert_ini_section_key(content: &str, section: &str, key: &str, value: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_target = false;
    let mut seen_target = false;
    let mut inserted = false;

    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if in_target && !inserted {
                out.push(format!("{}={}", key, value));
                inserted = true;
            }
            in_target = t == section;
            if in_target {
                seen_target = true;
            }
            out.push(line.to_string());
            continue;
        }

        if in_target && !t.starts_with('#') && !t.starts_with(';') {
            if let Some((k, _)) = t.split_once('=') {
                if k.trim() == key {
                    continue;
                }
            }
        }

        out.push(line.to_string());
    }

    if !seen_target {
        if !out.is_empty() && !out.last().is_some_and(|l| l.is_empty()) {
            out.push(String::new());
        }
        out.push(section.to_string());
        out.push(format!("{}={}", key, value));
    } else if !inserted {
        out.push(format!("{}={}", key, value));
    }

    format!("{}\n", out.join("\n"))
}

fn write_file_atomic_mode(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Chemin parent introuvable : {}", path.display()))?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let seq = PRIV_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".priv.{}.{}.tmp", std::process::id(), seq));

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| e.to_string())?;

    if let Err(e) = f.write_all(data).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    drop(f);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

fn check_private_dir_0700(dir: &Path) -> Option<bool> {
    let meta = fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Some(false);
    }
    Some((meta.permissions().mode() & 0o777) == 0o700)
}

fn is_service_active_or_enabled(unit: &str) -> bool {
    let active = cmd::run_cmd("systemctl", &["is-active", unit], 2)
        .is_some_and(|o| !o.timed_out && !o.cancelled && o.stdout.trim() == "active");
    let enabled = cmd::run_cmd("systemctl", &["is-enabled", unit], 2).is_some_and(|o| {
        !o.timed_out
            && !o.cancelled
            && matches!(o.stdout.trim(), "enabled" | "enabled-runtime")
    });
    active || enabled
}

/// Audite en lecture seule l'état des 5 protections Privacy Shield Linux.
pub fn audit_privacy_shield() -> Vec<PrivacyRuleState> {
    let home_opt = try_home_dir().ok();
    let mut rules = Vec::new();

    // 1. Opt-out télémétrie CLI/Dev via systemd environment.d
    let (env_on, env_detail) = match home_opt.as_ref() {
        Some(home) => {
            let env_file = telemetry_env_path(home);
            let on = env_file.is_file();
            let detail = if on {
                format!("Actif ({})", env_file.display())
            } else {
                "Non configuré".to_string()
            };
            (on, detail)
        }
        None => (false, "Variable HOME introuvable".to_string()),
    };
    rules.push(PrivacyRuleState {
        id: "priv-cli-telemetry".to_string(),
        title: "Opt-Out Télémétrie CLI & Outils Dev".to_string(),
        description: "Définit DO_NOT_TRACK=1, DOTNET/PowerShell/Next/Nuxt/Homebrew opt-out dans ~/.config/environment.d/.".to_string(),
        protected: env_on,
        requires_root: false,
        detail: env_detail,
        service_unit: None,
    });

    // 2. Désactivation historique GTK des fichiers récents (section [Settings])
    let (gtk_disabled, gtk_detail) = match home_opt.as_ref() {
        Some(home) => {
            let gtk_file = gtk3_settings_path(home);
            let dis = fs::read_to_string(&gtk_file)
                .ok()
                .and_then(|s| read_ini_section_key(&s, "[Settings]", "gtk-recent-files-enabled"))
                .is_some_and(|v| v == "0");
            let detail = if dis {
                "gtk-recent-files-enabled=0".to_string()
            } else {
                "Enregistrement actif par défaut".to_string()
            };
            (dis, detail)
        }
        None => (false, "Variable HOME introuvable".to_string()),
    };
    rules.push(PrivacyRuleState {
        id: "priv-gtk-recent".to_string(),
        title: "Désactiver l'historique GTK des fichiers récents".to_string(),
        description: "Empêche le bureau GTK3 d'enregistrer chaque fichier ouvert dans recently-used.xbel.".to_string(),
        protected: gtk_disabled,
        requires_root: false,
        detail: gtk_detail,
        service_unit: None,
    });

    // 3. Permissions strictes ~/.ssh et ~/.config/sysaudit
    let (perms_ok, perms_detail) = match home_opt.as_ref() {
        Some(home) => {
            let mut bad_dirs = Vec::new();
            for (label, path) in [
                ("~/.ssh", home.join(".ssh")),
                ("~/.config/sysaudit", home.join(".config/sysaudit")),
            ] {
                if check_private_dir_0700(&path) == Some(false) {
                    bad_dirs.push(label);
                }
            }
            if bad_dirs.is_empty() {
                (true, "Permissions conformes (0700)".to_string())
            } else {
                (
                    false,
                    format!("Permissions trop larges sur {}", bad_dirs.join(", ")),
                )
            }
        }
        None => (false, "Variable HOME introuvable".to_string()),
    };
    rules.push(PrivacyRuleState {
        id: "priv-home-perms".to_string(),
        title: "Durcissement permissions ~/.ssh & ~/.config/sysaudit (0700)".to_string(),
        description: "Restreint l'accès aux clés SSH et au coffre-fort SysAudit au seul propriétaire.".to_string(),
        protected: perms_ok,
        requires_root: false,
        detail: perms_detail,
        service_unit: None,
    });

    // 4. Service télémétrie / crash-report Ubuntu (apport.service)
    let apport_on = is_service_active_or_enabled("apport.service");
    rules.push(PrivacyRuleState {
        id: "priv-apport-service".to_string(),
        title: "Désactiver le rapporteur de crash système (apport.service)".to_string(),
        description: "Stoppe et désactive l'envoi automatique de rapports d'erreurs vers Canonical/Ubuntu (réversible).".to_string(),
        protected: !apport_on,
        requires_root: true,
        detail: if apport_on {
            "apport.service actif ou activé".to_string()
        } else {
            "Inactif et désactivé".to_string()
        },
        service_unit: Some("apport.service".to_string()),
    });

    // 5. Service whoopsie (télémétrie Ubuntu)
    let whoopsie_on = is_service_active_or_enabled("whoopsie.service");
    rules.push(PrivacyRuleState {
        id: "priv-whoopsie-service".to_string(),
        title: "Désactiver le démon télémétrie Whoopsie".to_string(),
        description: "Stoppe et désactive whoopsie.service (soumission automatique de crashs, réversible).".to_string(),
        protected: !whoopsie_on,
        requires_root: true,
        detail: if whoopsie_on {
            "whoopsie.service actif ou activé".to_string()
        } else {
            "Inactif et désactivé".to_string()
        },
        service_unit: Some("whoopsie.service".to_string()),
    });

    rules
}

/// Applique ou annule une protection utilisateur (sans root) et enregistre dans Recovery Centre.
pub fn toggle_user_privacy_rule(
    rule_id: &str,
    enable_protection: bool,
    record_in_db: bool,
) -> Result<String, String> {
    let home = try_home_dir()?;
    toggle_user_privacy_rule_in_home(&home, rule_id, enable_protection, record_in_db)
}

pub fn toggle_user_privacy_rule_in_home(
    home: &Path,
    rule_id: &str,
    enable_protection: bool,
    record_in_db: bool,
) -> Result<String, String> {
    let now = Utc::now();
    let (target, prev, next, msg) = match rule_id {
        "priv-cli-telemetry" => {
            let p = telemetry_env_path(home);
            if enable_protection {
                write_file_atomic_mode(&p, ENV_TELEMETRY_CONTENT.as_bytes(), 0o600)?;
                (
                    p.display().to_string(),
                    "disabled".to_string(),
                    "enabled".to_string(),
                    "Opt-out télémétrie CLI activé (environment.d).".to_string(),
                )
            } else {
                if p.exists() {
                    fs::remove_file(&p).map_err(|e| e.to_string())?;
                }
                (
                    p.display().to_string(),
                    "enabled".to_string(),
                    "disabled".to_string(),
                    "Fichier opt-out télémétrie CLI retiré.".to_string(),
                )
            }
        }
        "priv-gtk-recent" => {
            let p = gtk3_settings_path(home);
            let existing = fs::read_to_string(&p).unwrap_or_else(|_| "[Settings]\n".to_string());
            let new_val = if enable_protection { "0" } else { "1" };
            let updated = upsert_ini_section_key(
                &existing,
                "[Settings]",
                "gtk-recent-files-enabled",
                new_val,
            );
            write_file_atomic_mode(&p, updated.as_bytes(), 0o644)?;
            (
                p.display().to_string(),
                if enable_protection { "1" } else { "0" }.to_string(),
                new_val.to_string(),
                if enable_protection {
                    "Historique fichiers récents GTK3 désactivé.".to_string()
                } else {
                    "Historique fichiers récents GTK3 réactivé.".to_string()
                },
            )
        }
        "priv-home-perms" => {
            for dir in [home.join(".ssh"), home.join(".config/sysaudit")] {
                if let Ok(meta) = fs::symlink_metadata(&dir) {
                    if !meta.file_type().is_symlink() && meta.is_dir() {
                        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                            .map_err(|e| e.to_string())?;
                    }
                }
            }
            (
                home.join(".ssh").display().to_string(),
                "permissive".to_string(),
                "0700".to_string(),
                "Permissions ~/.ssh et ~/.config/sysaudit durcies en 0700.".to_string(),
            )
        }
        _ => return Err(format!("Règle Privacy Shield inconnue : {}", rule_id)),
    };

    if record_in_db {
        let seq = PRIV_SEQ.fetch_add(1, Ordering::Relaxed);
        let db = HistoryStore::default_path();
        if let Ok(store) = HistoryStore::open(&db) {
            let _ = store.record_recovery(&RecoveryRecord {
                record_id: format!("priv-{}-{}-{}", rule_id, now.format("%Y%m%d-%H%M%S-%3f"), seq),
                created_at: now.to_rfc3339(),
                domain: format!("privacy:{}", rule_id),
                target,
                previous_state: prev,
                new_state: next,
                reversible: rule_id != "priv-home-perms",
                restored: false,
            });
        }
    }

    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn privacy_env_rule_apply_and_rollback() {
        let tmp_home = std::env::temp_dir().join(format!(
            "sysaudit_priv_ut_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_home);
        let _ = fs::create_dir_all(&tmp_home);

        let r1 = toggle_user_privacy_rule_in_home(&tmp_home, "priv-cli-telemetry", true, false);
        assert!(r1.is_ok());
        assert!(telemetry_env_path(&tmp_home).is_file());

        let r2 = toggle_user_privacy_rule_in_home(&tmp_home, "priv-cli-telemetry", false, false);
        assert!(r2.is_ok());
        assert!(!telemetry_env_path(&tmp_home).exists());

        let _ = fs::remove_dir_all(&tmp_home);
    }

    #[test]
    fn gtk_ini_edit_preserves_other_sections_and_ignores_comments() {
        let tmp_home = std::env::temp_dir().join(format!(
            "sysaudit_priv_ini_ut_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_home);
        let gtk_path = gtk3_settings_path(&tmp_home);
        let _ = fs::create_dir_all(gtk_path.parent().unwrap_or(&tmp_home));
        let initial = "[Settings]\n#gtk-recent-files-enabled=0\ngtk-theme-name=Mint-Y\n\n[OtherSection]\nfoo=bar\n";
        let _ = fs::write(&gtk_path, initial);

        assert_eq!(
            read_ini_section_key(initial, "[Settings]", "gtk-recent-files-enabled"),
            None
        );

        assert!(toggle_user_privacy_rule_in_home(&tmp_home, "priv-gtk-recent", true, false).is_ok());
        let after = fs::read_to_string(&gtk_path).unwrap_or_default();
        assert_eq!(
            read_ini_section_key(&after, "[Settings]", "gtk-recent-files-enabled").as_deref(),
            Some("0")
        );
        assert_eq!(
            read_ini_section_key(&after, "[OtherSection]", "foo").as_deref(),
            Some("bar")
        );
        let settings_idx = after.find("[Settings]").unwrap_or(usize::MAX);
        let key_idx = after.find("gtk-recent-files-enabled=0").unwrap_or(usize::MAX);
        let other_idx = after.find("[OtherSection]").unwrap_or(0);
        assert!(settings_idx < key_idx && key_idx < other_idx);

        let _ = fs::remove_dir_all(&tmp_home);
    }
}
