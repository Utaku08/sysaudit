use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use sysaudit_core::cmd;

/// Services non critiques optionnellement mis en pause pendant le Mode Jeu.
pub const OPTIONAL_GAMEMODE_SERVICES: &[(&str, &str)] = &[
    ("cups.service", "Impression CUPS (pause temporaire)"),
    ("avahi-daemon.service", "Découverte réseau mDNS/Avahi"),
    ("apport.service", "Rapporteur de crash Apport"),
];

pub const DEFAULT_THERMAL_CUTOFF_C: f32 = 85.0;

static ACTIVE_INHIBITOR: OnceLock<Mutex<Option<Child>>> = OnceLock::new();
static GM_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InhibitorMetadata {
    pub pid: u32,
    pub boot_id: Option<String>,
    pub starttime: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PowerProfilePreset {
    PowerSaver,
    Balanced,
    Performance,
}

impl PowerProfilePreset {
    pub const ALL: &'static [Self] = &[Self::PowerSaver, Self::Balanced, Self::Performance];

    pub fn label(self) -> &'static str {
        match self {
            Self::PowerSaver => "Économie (Batterie)",
            Self::Balanced => "Équilibré (Recommandé)",
            Self::Performance => "Performance (Boost)",
        }
    }

    /// Sélectionne le gouverneur optimal selon le pilote cpufreq actif
    /// (`schedutil` sur `acpi-cpufreq` / `intel_pstate=passive` pour éviter de brider le CPU).
    pub fn governor_for_driver(
        self,
        scaling_driver: Option<&str>,
        pstate_status: Option<&str>,
        available: &[String],
    ) -> &'static str {
        let is_active_pstate = matches!(scaling_driver, Some("intel_pstate"))
            && !matches!(pstate_status, Some("passive" | "off"))
            || matches!(scaling_driver, Some("amd-pstate-epp"));

        match self {
            Self::Performance => "performance",
            Self::PowerSaver => {
                if available.is_empty() || available.iter().any(|g| g == "powersave") {
                    "powersave"
                } else if available.iter().any(|g| g == "schedutil") {
                    "schedutil"
                } else {
                    "powersave"
                }
            }
            Self::Balanced => {
                if is_active_pstate {
                    "powersave"
                } else if available.is_empty() || available.iter().any(|g| g == "schedutil") {
                    "schedutil"
                } else if available.iter().any(|g| g == "ondemand") {
                    "ondemand"
                } else {
                    "powersave"
                }
            }
        }
    }

    pub fn governor(self) -> &'static str {
        let driver = fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver")
            .ok()
            .map(|s| s.trim().to_string());
        let pstate_status = fs::read_to_string("/sys/devices/system/cpu/intel_pstate/status")
            .ok()
            .map(|s| s.trim().to_string());
        let available = read_available_governors();
        self.governor_for_driver(driver.as_deref(), pstate_status.as_deref(), &available)
    }

    pub fn epp(self) -> &'static str {
        match self {
            Self::PowerSaver => "power",
            Self::Balanced => "balance_performance",
            Self::Performance => "performance",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GameModePersisted {
    pub active: bool,
    pub previous_governor: Option<String>,
    pub previous_epp: Option<String>,
    pub stopped_services: Vec<String>,
    pub activated_at: Option<String>,
    pub inhibit_screensaver: bool,
    pub inhibit_pid: Option<u32>,
    #[serde(default)]
    pub inhibit_boot_id: Option<String>,
    #[serde(default)]
    pub inhibit_starttime: Option<u64>,
    pub thermal_cutoff_enabled: bool,
    pub thermal_cutoff_c: f32,
}

impl Default for GameModePersisted {
    fn default() -> Self {
        Self {
            active: false,
            previous_governor: None,
            previous_epp: None,
            stopped_services: Vec::new(),
            activated_at: None,
            inhibit_screensaver: true,
            inhibit_pid: None,
            inhibit_boot_id: None,
            inhibit_starttime: None,
            thermal_cutoff_enabled: true,
            thermal_cutoff_c: DEFAULT_THERMAL_CUTOFF_C,
        }
    }
}

pub fn default_state_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("sysaudit").join("gamemode.json");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config/sysaudit/gamemode.json");
    }
    std::env::temp_dir().join("sysaudit").join("gamemode.json")
}

pub fn read_current_governor() -> Option<String> {
    fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn read_available_governors() -> Vec<String> {
    fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors")
        .map(|s| s.split_whitespace().map(|w| w.to_string()).collect())
        .unwrap_or_default()
}

/// Calcule la valeur EPP dominante par vote majoritaire (`argmax`) sur un ensemble de politiques CPU.
pub fn dominant_epp_from_samples(samples: &[&str]) -> Option<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for &s in samples {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            *counts.entry(trimmed).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .max_by(|(ka, va), (kb, vb)| va.cmp(vb).then_with(|| kb.cmp(ka)))
        .map(|(k, _)| k.to_string())
}

/// Lit l'EPP dominant (`energy_performance_preference`) par vote majoritaire sur toutes les politiques `cpufreq`.
pub fn read_dominant_epp() -> Option<String> {
    let mut raw_values = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/devices/system/cpu/cpufreq") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("policy") {
                let p = entry.path().join("energy_performance_preference");
                if let Ok(v) = fs::read_to_string(p) {
                    let trimmed = v.trim().to_string();
                    if !trimmed.is_empty() {
                        raw_values.push(trimmed);
                    }
                }
            }
        }
    }
    let refs: Vec<&str> = raw_values.iter().map(|s| s.as_str()).collect();
    dominant_epp_from_samples(&refs)
}

pub fn read_available_epps() -> Vec<String> {
    fs::read_to_string(
        "/sys/devices/system/cpu/cpufreq/policy0/energy_performance_available_preferences",
    )
    .map(|s| s.split_whitespace().map(|w| w.to_string()).collect())
    .unwrap_or_default()
}

/// Détecte l'alimentation secteur (`Some(true)` = AC, `Some(false)` = Batterie, `None` = poste fixe sans sonde).
pub fn read_ac_power_online() -> Option<bool> {
    let rd = fs::read_dir("/sys/class/power_supply").ok()?;
    let mut found_ac = false;
    let mut any_online = false;
    for entry in rd.flatten() {
        let p = entry.path();
        let kind = fs::read_to_string(p.join("type")).unwrap_or_default();
        if kind.trim().eq_ignore_ascii_case("mains") {
            found_ac = true;
            if let Ok(val) = fs::read_to_string(p.join("online")) {
                if val.trim() == "1" {
                    any_online = true;
                }
            }
        }
    }
    if found_ac {
        Some(any_online)
    } else {
        None
    }
}

/// Retourne `true` si la sécurité thermique doit couper le Mode Jeu (avec garde `is_finite()`).
pub fn should_trigger_thermal_cutoff(current_temp_c: f32, threshold_c: f32, enabled: bool) -> bool {
    if !enabled || !current_temp_c.is_finite() || current_temp_c <= 0.0 {
        return false;
    }
    let effective_threshold = if threshold_c.is_finite() {
        threshold_c.clamp(65.0, 98.0)
    } else {
        DEFAULT_THERMAL_CUTOFF_C
    };
    current_temp_c >= effective_threshold
}

pub fn read_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn parse_proc_stat_starttime(stat: &str) -> Option<u64> {
    let rparen = stat.rfind(')')?;
    let after = stat.get(rparen + 1..)?.trim_start();
    // Après "(comm)", le champ 3 (state) est à l'index 0 ; le champ 22 (starttime) est à l'index 19.
    after.split_whitespace().nth(19)?.parse::<u64>().ok()
}

pub fn read_proc_starttime(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    parse_proc_stat_starttime(&raw)
}

pub fn is_sysaudit_inhibitor_cmdline(cmdline_raw: &[u8]) -> bool {
    let args: Vec<String> = cmdline_raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    let has_inhibit = args.iter().any(|a| {
        Path::new(a)
            .file_name()
            .and_then(|n| n.to_str())
            == Some("systemd-inhibit")
    });
    let has_who = args.iter().any(|a| a == "--who=SysAudit");
    has_inhibit && has_who
}

fn reap_child(mut child: Child) {
    // Fermer stdin (pipe EOF vers `cat`) pour arrêt immédiat sans orphelin de 24h.
    drop(child.stdin.take());
    for _ in 0..20 {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Lance un inhibiteur de mise en veille (`systemd-inhibit` + `cat` sur pipe stdin) et conserve le `Child`.
pub fn start_screen_inhibitor_with_meta() -> Option<InhibitorMetadata> {
    if !cmd::command_exists("systemd-inhibit") {
        return None;
    }

    let lock = ACTIVE_INHIBITOR.get_or_init(|| Mutex::new(None));
    if let Ok(mut slot) = lock.lock() {
        if let Some(prev) = slot.take() {
            reap_child(prev);
        }
    }

    let child = Command::new("systemd-inhibit")
        .args([
            "--what=idle:sleep",
            "--who=SysAudit",
            "--why=Mode Jeu Linux actif",
            "--mode=block",
            "cat",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let pid = child.id();
    let boot_id = read_boot_id();
    let starttime = read_proc_starttime(pid);

    if let Ok(mut slot) = lock.lock() {
        *slot = Some(child);
    }

    Some(InhibitorMetadata {
        pid,
        boot_id,
        starttime,
    })
}

/// Lance un inhibiteur de mise en veille écran/système non bloquant (`systemd-inhibit`).
pub fn start_screen_inhibitor() -> Option<u32> {
    start_screen_inhibitor_with_meta().map(|m| m.pid)
}

/// Termine proprement l'inhibiteur actif (récolte `Child` ou vérification stricte `boot_id` + `starttime` + `--who=SysAudit`).
pub fn stop_screen_inhibitor_verified(
    pid: Option<u32>,
    expected_boot_id: Option<&str>,
    expected_starttime: Option<u64>,
) {
    let lock = ACTIVE_INHIBITOR.get_or_init(|| Mutex::new(None));
    if let Ok(mut slot) = lock.lock() {
        if let Some(child) = slot.take() {
            if pid.is_none_or(|p| child.id() == p) {
                reap_child(child);
                return;
            }
            *slot = Some(child);
        }
    }

    let Some(p) = pid else {
        return;
    };
    if let Some(exp_boot) = expected_boot_id {
        if read_boot_id().as_deref() != Some(exp_boot) {
            return;
        }
    }
    if let Some(exp_start) = expected_starttime {
        if read_proc_starttime(p) != Some(exp_start) {
            return;
        }
    }
    let Ok(self_meta) = fs::metadata("/proc/self") else {
        return;
    };
    let Ok(proc_meta) = fs::metadata(format!("/proc/{}", p)) else {
        return;
    };
    if proc_meta.uid() != self_meta.uid() {
        return;
    }

    let cmdline_path = PathBuf::from(format!("/proc/{}/cmdline", p));
    let Ok(raw) = fs::read(&cmdline_path) else {
        return;
    };
    if is_sysaudit_inhibitor_cmdline(&raw) {
        let _ = cmd::run_cmd("kill", &["-TERM", &p.to_string()], 3);
    }
}

/// Termine proprement le processus inhibiteur s'il s'agit bien de notre `systemd-inhibit`.
pub fn stop_screen_inhibitor(pid: Option<u32>) {
    stop_screen_inhibitor_verified(pid, None, None);
}

pub fn load_gamemode_state(path: &Path) -> GameModePersisted {
    let Ok(raw) = fs::read_to_string(path) else {
        return GameModePersisted::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn is_shared_dir(p: &Path) -> bool {
    let s = p.to_string_lossy();
    let trimmed = s.trim_end_matches('/');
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

pub fn save_gamemode_state(path: &Path, state: &GameModePersisted) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "Répertoire parent invalide ou lien symbolique : {}",
            parent.display()
        ));
    }
    if !is_shared_dir(parent) {
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let json = serde_json::to_string_pretty(state).map_err(|e| e.to_string())?;
    let seq = GM_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".gamemode.{}.{}.tmp", std::process::id(), seq));

    let mut tmp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;

    if let Err(e) = tmp_file
        .write_all(json.as_bytes())
        .and_then(|_| tmp_file.sync_all())
    {
        drop(tmp_file);
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    drop(tmp_file);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dominant_epp_uses_majority_vote() {
        let samples = [
            "balance_performance",
            "balance_performance",
            "balance_power",
            "balance_performance",
            "power",
        ];
        assert_eq!(
            dominant_epp_from_samples(&samples).as_deref(),
            Some("balance_performance")
        );
        assert_eq!(dominant_epp_from_samples(&[]), None);
    }

    #[test]
    fn balanced_preset_prefers_schedutil_on_non_active_pstate() {
        let avail = vec!["performance".to_string(), "schedutil".to_string(), "powersave".to_string()];
        assert_eq!(
            PowerProfilePreset::Balanced.governor_for_driver(Some("acpi-cpufreq"), None, &avail),
            "schedutil"
        );
        assert_eq!(
            PowerProfilePreset::Balanced.governor_for_driver(
                Some("intel_pstate"),
                Some("passive"),
                &avail
            ),
            "schedutil"
        );
        assert_eq!(
            PowerProfilePreset::Balanced.governor_for_driver(
                Some("intel_pstate"),
                Some("active"),
                &avail
            ),
            "powersave"
        );
        assert_eq!(
            PowerProfilePreset::Balanced.governor_for_driver(Some("amd-pstate-epp"), None, &avail),
            "powersave"
        );
    }

    #[test]
    fn thermal_cutoff_handles_nan_and_thresholds() {
        assert!(!should_trigger_thermal_cutoff(78.5, 85.0, true));
        assert!(should_trigger_thermal_cutoff(85.0, 85.0, true));
        assert!(should_trigger_thermal_cutoff(91.2, 85.0, true));
        assert!(!should_trigger_thermal_cutoff(91.2, 85.0, false));
        assert!(!should_trigger_thermal_cutoff(0.0, 85.0, true));
        assert!(!should_trigger_thermal_cutoff(f32::NAN, 85.0, true));
        assert!(!should_trigger_thermal_cutoff(f32::INFINITY, 85.0, true));
        assert!(should_trigger_thermal_cutoff(86.0, f32::NAN, true));
        assert!(!should_trigger_thermal_cutoff(80.0, f32::NAN, true));
    }

    #[test]
    fn inhibitor_helpers_validate_proc_stat_and_cmdline() {
        let stat_line = "42123 (my (weird) proc) S 1 42123 42123 0 -1 4194304 10 0 0 0 1 0 0 0 20 0 1 0 987654 1000 100";
        assert_eq!(parse_proc_stat_starttime(stat_line), Some(987654));

        assert!(is_sysaudit_inhibitor_cmdline(
            b"/usr/bin/systemd-inhibit\0--what=idle:sleep\0--who=SysAudit\0cat\0"
        ));
        assert!(!is_sysaudit_inhibitor_cmdline(b"sleep\086400\0"));
        assert!(!is_sysaudit_inhibitor_cmdline(
            b"systemd-inhibit\0--who=OtherApp\0sleep\x0010\0"
        ));
    }

    #[test]
    fn gamemode_state_persistence_roundtrip() {
        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_gm_ut_{}.json",
            std::process::id()
        ));
        let st = GameModePersisted {
            active: true,
            previous_governor: Some("schedutil".to_string()),
            previous_epp: Some("balance_performance".to_string()),
            stopped_services: vec!["cups.service".to_string()],
            activated_at: Some("2026-11-26T10:00:00Z".to_string()),
            inhibit_screensaver: true,
            inhibit_pid: Some(12345),
            inhibit_boot_id: Some("boot-1".to_string()),
            inhibit_starttime: Some(987654),
            thermal_cutoff_enabled: true,
            thermal_cutoff_c: 85.0,
        };
        assert!(save_gamemode_state(&tmp, &st).is_ok());
        let loaded = load_gamemode_state(&tmp);
        assert!(loaded.active);
        assert_eq!(loaded.previous_governor.as_deref(), Some("schedutil"));
        assert_eq!(loaded.previous_epp.as_deref(), Some("balance_performance"));
        assert_eq!(loaded.thermal_cutoff_c, 85.0);
        assert_eq!(loaded.stopped_services, vec!["cups.service"]);
        assert_eq!(loaded.inhibit_boot_id.as_deref(), Some("boot-1"));
        assert_eq!(loaded.inhibit_starttime, Some(987654));
        let _ = fs::remove_file(&tmp);
    }
}
