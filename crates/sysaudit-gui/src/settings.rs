use crate::i18n::{Language, Translations};
use crate::themes::{TextColorMode, ThemeId};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use sysaudit_protocol::ElevationPolicy;

pub const SETTINGS_FILENAME: &str = "sysaudit-settings.json";
pub const PORTABLE_MARKER_FILENAME: &str = ".portable";
const O_NOFOLLOW: i32 = 0x20000;
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigStorageMode {
    InstallDir,
    UserFallback,
}

#[derive(Debug, Clone)]
pub struct ConfigLocation {
    pub path: PathBuf,
    pub mode: ConfigStorageMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Markdown,
    Json,
    Both,
}

impl ExportFormat {
    pub fn label(self, tr: &Translations) -> &'static str {
        match self {
            Self::Markdown => tr.export_fmt_md,
            Self::Json => tr.export_fmt_json,
            Self::Both => tr.export_fmt_both,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NavLayoutMode {
    #[default]
    LeftRailOnly,
    TopBarOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GuiSettings {
    pub language: Language,
    pub theme: ThemeId,
    pub font_scale: f32,
    pub text_color_mode: TextColorMode,
    pub custom_text_rgb: [u8; 3],
    pub high_contrast_borders: bool,
    #[serde(default)]
    pub nav_layout_mode: NavLayoutMode,
    pub advanced_mode: bool,
    pub elevation_policy: ElevationPolicy,
    pub redact_output: bool,
    pub fp_config_path: String,
    pub export_dir: String,
    pub auto_export: bool,
    pub auto_export_format: ExportFormat,
    pub cleaner_exclusions: Vec<String>,
    pub journal_vacuum_mb: u32,
}

impl Default for GuiSettings {
    fn default() -> Self {
        let export_dir = default_export_dir();
        let fp_config_path = sysaudit_core::resolve_default_fp_config()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();

        Self {
            language: Language::Fr,
            theme: ThemeId::default(),
            font_scale: 1.05,
            text_color_mode: TextColorMode::ThemeDefault,
            custom_text_rgb: [0xF3, 0xF4, 0xF6],
            high_contrast_borders: false,
            nav_layout_mode: NavLayoutMode::LeftRailOnly,
            advanced_mode: true,
            elevation_policy: ElevationPolicy::OncePerSession,
            redact_output: false,
            fp_config_path,
            export_dir,
            auto_export: true,
            auto_export_format: ExportFormat::Both,
            cleaner_exclusions: vec!["KeePass".to_string(), ".ssh".to_string()],
            journal_vacuum_mb: 100,
        }
    }
}

fn default_export_dir() -> String {
    std::env::var("HOME")
        .map(|h| format!("{}/sysaudit-rapports", h))
        .unwrap_or_else(|_| "./rapports".to_string())
}

fn user_config_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("sysaudit");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join(".config/sysaudit");
        }
    }
    std::env::temp_dir().join(format!("sysaudit-cfg-{}", std::process::id()))
}

/// Vérifie de manière non destructive si un répertoire est inscriptible par l'utilisateur courant.
fn is_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let probe = dir.join(format!(".sysaudit_probe_{}_{}.tmp", std::process::id(), seq));
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&probe)
    {
        Ok(f) => {
            drop(f);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn resolve_config_location_with(
    override_dir: Option<&str>,
    portable_env: Option<&str>,
    exe_dir: Option<&Path>,
    user_dir: &Path,
) -> ConfigLocation {
    if let Some(dir) = override_dir.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(dir);
        if (p.is_dir() || fs::create_dir_all(&p).is_ok()) && is_dir_writable(&p) {
            return ConfigLocation {
                path: p.join(SETTINGS_FILENAME),
                mode: ConfigStorageMode::InstallDir,
            };
        }
    }

    let portable_opt_in = portable_env
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    if let Some(install_dir) = exe_dir {
        if (portable_opt_in || install_dir.join(PORTABLE_MARKER_FILENAME).is_file())
            && is_dir_writable(install_dir)
        {
            return ConfigLocation {
                path: install_dir.join(SETTINGS_FILENAME),
                mode: ConfigStorageMode::InstallDir,
            };
        }
    }

    ConfigLocation {
        path: user_dir.join(SETTINGS_FILENAME),
        mode: ConfigStorageMode::UserFallback,
    }
}

/// Détermine l'emplacement actif de `sysaudit-settings.json` :
/// 1. `SYSAUDIT_CONFIG_DIR` si défini et inscriptible.
/// 2. Mode portable explicite (`SYSAUDIT_PORTABLE=1` ou fichier `.portable` à côté du binaire) si inscriptible.
/// 3. Emplacement XDG standard `~/.config/sysaudit/sysaudit-settings.json` par défaut.
pub fn resolve_config_location() -> ConfigLocation {
    let override_dir = std::env::var("SYSAUDIT_CONFIG_DIR").ok();
    let portable_env = std::env::var("SYSAUDIT_PORTABLE").ok();
    let exe_path = std::env::current_exe().ok();
    let exe_dir = exe_path.as_deref().and_then(Path::parent);
    let user_dir = user_config_dir();
    resolve_config_location_with(
        override_dir.as_deref(),
        portable_env.as_deref(),
        exe_dir,
        &user_dir,
    )
}

impl GuiSettings {
    pub fn load_with_location() -> (Self, ConfigLocation) {
        let loc = resolve_config_location();

        // 1. Lecture directe du .json actif
        if let Ok(raw) = fs::read_to_string(&loc.path) {
            if let Ok(mut parsed) = serde_json::from_str::<Self>(&raw) {
                parsed.normalize_defaults();
                return (parsed, loc);
            }
        }

        // 2. Migration automatique zéro régression depuis l'ancien ~/.config/sysaudit/settings.toml
        let legacy_toml = user_config_dir().join("settings.toml");
        if let Ok(raw_toml) = fs::read_to_string(&legacy_toml) {
            if let Ok(mut migrated) = toml::from_str::<Self>(&raw_toml) {
                migrated.normalize_defaults();
                let _ = migrated.save_to(&loc.path);
                return (migrated, loc);
            }
        }

        // 3. Modèle système par défaut (/etc/sysaudit/sysaudit-settings.json, /etc/sysaudit/settings.json ou <exe_dir>)
        let mut template_candidates = vec![
            PathBuf::from("/etc/sysaudit/sysaudit-settings.json"),
            PathBuf::from("/etc/sysaudit/settings.json"),
        ];
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let candidate = dir.join(SETTINGS_FILENAME);
                if candidate != loc.path {
                    template_candidates.insert(0, candidate);
                }
            }
        }
        for tpl in template_candidates {
            if let Ok(raw) = fs::read_to_string(&tpl) {
                if let Ok(mut parsed) = serde_json::from_str::<Self>(&raw) {
                    parsed.normalize_defaults();
                    let _ = parsed.save_to(&loc.path);
                    return (parsed, loc);
                }
            }
        }

        // 4. Défauts natifs + création immédiate du fichier JSON
        let fresh = Self::default();
        let _ = fresh.save_to(&loc.path);
        (fresh, loc)
    }

    fn normalize_defaults(&mut self) {
        self.font_scale = self.font_scale.clamp(0.85, 1.50);
        if self.export_dir.trim().is_empty() {
            self.export_dir = default_export_dir();
        }
        if self.fp_config_path.trim().is_empty() {
            if let Some(p) = sysaudit_core::resolve_default_fp_config() {
                self.fp_config_path = p.to_string_lossy().to_string();
            }
        }
    }

    /// Écriture atomique (création directe en mode 0600 + O_NOFOLLOW + sync_all + rename).
    pub fn save_to(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            let existed = parent.exists();
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            if !existed {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let serialized = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        let payload = format!("{}\n", serialized);
        if let Err(e) = f.write_all(payload.as_bytes()).and_then(|_| f.sync_all()) {
            drop(f);
            let _ = fs::remove_file(&tmp_path);
            return Err(e.to_string());
        }
        drop(f);
        fs::rename(&tmp_path, path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            e.to_string()
        })?;
        Ok(())
    }
}

/// Ouvre une fenêtre système native pour sélectionner un dossier (zenity / kdialog).
pub fn pick_directory_native(initial_dir: &str) -> Result<Option<String>, String> {
    let start = if !initial_dir.trim().is_empty() && PathBuf::from(initial_dir).is_dir() {
        format!("{}/", initial_dir.trim_end_matches('/'))
    } else {
        std::env::var("HOME").unwrap_or_else(|_| "/".to_string())
    };

    if sysaudit_core::cmd::command_exists("zenity") {
        let out = Command::new("zenity")
            .args([
                "--file-selection",
                "--directory",
                "--title=SysAudit",
                &format!("--filename={}", start),
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Échec lancement zenity : {}", e))?;
        if out.status.success() {
            let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(if chosen.is_empty() { None } else { Some(chosen) });
        }
        return Ok(None);
    }

    if sysaudit_core::cmd::command_exists("kdialog") {
        let out = Command::new("kdialog")
            .args(["--getexistingdirectory", &start, "--title", "SysAudit"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Échec lancement kdialog : {}", e))?;
        if out.status.success() {
            let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(if chosen.is_empty() { None } else { Some(chosen) });
        }
        return Ok(None);
    }

    Err("Aucun sélecteur graphique trouvé (installer zenity ou kdialog).".to_string())
}

/// Ouvre une fenêtre système native pour sélectionner un fichier TOML (zenity / kdialog).
pub fn pick_toml_file_native(initial_path: &str) -> Result<Option<String>, String> {
    let start = if !initial_path.trim().is_empty() {
        initial_path.to_string()
    } else {
        "/etc/sysaudit/".to_string()
    };

    if sysaudit_core::cmd::command_exists("zenity") {
        let out = Command::new("zenity")
            .args([
                "--file-selection",
                "--title=SysAudit (.toml)",
                "--file-filter=TOML (*.toml) | *.toml",
                &format!("--filename={}", start),
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Échec lancement zenity : {}", e))?;
        if out.status.success() {
            let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(if chosen.is_empty() { None } else { Some(chosen) });
        }
        return Ok(None);
    }

    if sysaudit_core::cmd::command_exists("kdialog") {
        let out = Command::new("kdialog")
            .args(["--getopenfilename", &start, "*.toml|TOML"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("Échec lancement kdialog : {}", e))?;
        if out.status.success() {
            let chosen = String::from_utf8_lossy(&out.stdout).trim().to_string();
            return Ok(if chosen.is_empty() { None } else { Some(chosen) });
        }
        return Ok(None);
    }

    Err("Aucun sélecteur graphique trouvé (installer zenity ou kdialog).".to_string())
}

/// Ouvre un dossier dans le gestionnaire de fichiers par défaut.
pub fn open_directory_native(dir: &str) {
    let _ = fs::create_dir_all(dir);
    let _ = Command::new("xdg-open")
        .arg(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_settings_atomic_save_and_reload_roundtrip() {
        let dir = std::env::temp_dir().join(format!("sysaudit_cfg_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let file = dir.join(SETTINGS_FILENAME);

        let cfg = GuiSettings {
            language: Language::De,
            theme: ThemeId::AuroraBorealis,
            font_scale: 1.25,
            text_color_mode: TextColorMode::PureWhite,
            high_contrast_borders: true,
            advanced_mode: false,
            journal_vacuum_mb: 250,
            ..GuiSettings::default()
        };

        assert!(cfg.save_to(&file).is_ok());
        assert!(file.is_file());
        let mode = fs::metadata(&file)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o600);

        let raw = fs::read_to_string(&file).unwrap_or_default();
        let parsed: GuiSettings = serde_json::from_str(&raw).unwrap_or_default();
        assert_eq!(parsed.language, Language::De);
        assert_eq!(parsed.theme, ThemeId::AuroraBorealis);
        assert!(!parsed.advanced_mode);
        assert_eq!(parsed.journal_vacuum_mb, 250);
        assert!((parsed.font_scale - 1.25).abs() < 0.01);
        assert_eq!(parsed.text_color_mode, TextColorMode::PureWhite);
        assert!(parsed.high_contrast_borders);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writable_dir_is_detected_cleanly() {
        let dir = std::env::temp_dir().join(format!("sysaudit_probe_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        assert!(is_dir_writable(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_location_prefers_xdg_over_writable_exe_dir() {
        let base = std::env::temp_dir().join(format!("sysaudit_loc_ut_{}", std::process::id()));
        let exe_dir = base.join("bin");
        let user_dir = base.join("xdg");
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&exe_dir);
        let _ = fs::create_dir_all(&user_dir);

        let loc = resolve_config_location_with(None, None, Some(&exe_dir), &user_dir);
        assert_eq!(loc.mode, ConfigStorageMode::UserFallback);
        assert_eq!(loc.path, user_dir.join(SETTINGS_FILENAME));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn portable_marker_and_env_enable_install_dir_mode() {
        let base = std::env::temp_dir().join(format!("sysaudit_port_ut_{}", std::process::id()));
        let exe_dir = base.join("bin");
        let user_dir = base.join("xdg");
        let override_dir = base.join("override");
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&exe_dir);
        let _ = fs::create_dir_all(&user_dir);

        let loc_env = resolve_config_location_with(None, Some("1"), Some(&exe_dir), &user_dir);
        assert_eq!(loc_env.mode, ConfigStorageMode::InstallDir);
        assert_eq!(loc_env.path, exe_dir.join(SETTINGS_FILENAME));

        let _ = fs::write(exe_dir.join(PORTABLE_MARKER_FILENAME), "");
        let loc_marker = resolve_config_location_with(None, None, Some(&exe_dir), &user_dir);
        assert_eq!(loc_marker.mode, ConfigStorageMode::InstallDir);
        assert_eq!(loc_marker.path, exe_dir.join(SETTINGS_FILENAME));

        let loc_override = resolve_config_location_with(
            Some(&override_dir.to_string_lossy()),
            None,
            Some(&exe_dir),
            &user_dir,
        );
        assert_eq!(loc_override.mode, ConfigStorageMode::InstallDir);
        assert_eq!(loc_override.path, override_dir.join(SETTINGS_FILENAME));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn default_settings_use_obsidian_violet_and_deserialize_legacy_themes() {
        let def = GuiSettings::default();
        assert_eq!(def.theme, ThemeId::ObsidianViolet);

        for (raw_theme, expected) in [
            ("obsidian_violet", ThemeId::ObsidianViolet),
            ("pulse_obsidian", ThemeId::PulseObsidian),
            ("kudu_midnight", ThemeId::KuduMidnight),
            ("carbon_gold", ThemeId::CarbonGold),
        ] {
            let json = format!(r#"{{"theme":"{}"}}"#, raw_theme);
            let parsed: GuiSettings = serde_json::from_str(&json).unwrap_or_default();
            assert_eq!(parsed.theme, expected);
        }
    }

    #[test]
    fn nav_layout_mode_defaults_to_left_rail_and_roundtrips() {
        assert_eq!(
            GuiSettings::default().nav_layout_mode,
            NavLayoutMode::LeftRailOnly
        );
        let from_empty: GuiSettings = serde_json::from_str("{}").unwrap_or_default();
        assert_eq!(from_empty.nav_layout_mode, NavLayoutMode::LeftRailOnly);

        let cfg = GuiSettings {
            nav_layout_mode: NavLayoutMode::TopBarOnly,
            ..GuiSettings::default()
        };
        let encoded = serde_json::to_string(&cfg).unwrap_or_default();
        assert!(encoded.contains("\"top_bar_only\""));
        let decoded: GuiSettings = serde_json::from_str(&encoded).unwrap_or_default();
        assert_eq!(decoded.nav_layout_mode, NavLayoutMode::TopBarOnly);
    }
}
