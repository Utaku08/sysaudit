use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use sysaudit_core::cmd;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleFrequency {
    Daily,
    Weekly,
    Monthly,
}

impl ScheduleFrequency {
    pub const ALL: &'static [Self] = &[Self::Daily, Self::Weekly, Self::Monthly];

    pub fn label(self) -> &'static str {
        match self {
            Self::Daily => "Quotidien (daily)",
            Self::Weekly => "Hebdomadaire (weekly)",
            Self::Monthly => "Mensuel (monthly)",
        }
    }

    pub fn on_calendar(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScheduleConfig {
    pub enabled: bool,
    pub frequency: ScheduleFrequency,
    pub profile: String,
    pub only_on_ac_power: bool,
    pub boot_delay_min: u32,
    pub next_trigger: String,
    pub unit_exists: bool,
}

impl Default for ScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            frequency: ScheduleFrequency::Weekly,
            profile: "smart".to_string(),
            only_on_ac_power: true,
            boot_delay_min: 10,
            next_trigger: "Non planifié".to_string(),
            unit_exists: false,
        }
    }
}

fn user_systemd_dir() -> Result<PathBuf, String> {
    let home = std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .ok_or_else(|| "Variable HOME introuvable".to_string())?;
    Ok(PathBuf::from(home).join(".config/systemd/user"))
}

fn validate_exec_binary_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let Some(s) = path.to_str() else {
        return false;
    };
    !s.is_empty() && !s.chars().any(|c| c.is_control())
}

fn is_executable_regular_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

fn resolve_core_binary() -> Result<String, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("sysaudit-core"));
        }
    }
    candidates.push(PathBuf::from("/usr/bin/sysaudit-core"));
    candidates.push(PathBuf::from("/usr/local/bin/sysaudit-core"));
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            let h = PathBuf::from(home);
            candidates.push(h.join(".local/bin/sysaudit-core"));
            candidates.push(h.join(".cargo/bin/sysaudit-core"));
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in path_var.split(':').filter(|s| !s.trim().is_empty()) {
            candidates.push(Path::new(dir).join("sysaudit-core"));
        }
    }

    for cand in candidates {
        if let Ok(canon) = fs::canonicalize(&cand) {
            if is_executable_regular_file(&canon) && validate_exec_binary_path(&canon) {
                return Ok(canon.to_string_lossy().to_string());
            }
        }
    }
    Err("Binaire absolu sysaudit-core introuvable".to_string())
}

fn format_systemd_exec_path(path: &str) -> String {
    let clean: String = path.chars().filter(|c| !c.is_control()).collect();
    if clean.chars().any(|c| c.is_whitespace() || matches!(c, '"' | '\\' | '%')) {
        let escaped = clean
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%");
        format!("\"{}\"", escaped)
    } else {
        clean
    }
}

pub fn render_service_unit(cfg: &ScheduleConfig, core_bin: &str) -> String {
    let profile = match cfg.profile.as_str() {
        "quick" | "smart" | "full" => cfg.profile.as_str(),
        _ => "smart",
    };
    let ac_line = if cfg.only_on_ac_power {
        "ConditionACPower=true\n"
    } else {
        ""
    };
    let quoted_bin = format_systemd_exec_path(core_bin);
    format!(
        "[Unit]\n\
Description=SysAudit — Audit système planifié ({profile})\n\
{ac_line}\n\
[Service]\n\
Type=oneshot\n\
Nice=15\n\
IOSchedulingClass=idle\n\
ExecStart={quoted_bin} --profile {profile} --format both\n"
    )
}

pub fn render_timer_unit(cfg: &ScheduleConfig) -> String {
    let delay = cfg.boot_delay_min.clamp(1, 120);
    format!(
        "[Unit]\n\
Description=SysAudit — Planificateur automatique\n\n\
[Timer]\n\
OnCalendar={}\n\
RandomizedDelaySec={}m\n\
Persistent=true\n\n\
[Install]\n\
WantedBy=timers.target\n",
        cfg.frequency.on_calendar(),
        delay
    )
}

/// Extrait le délai aléatoire/démarrage en minutes depuis un `.timer` systemd.
pub fn parse_schedule_delay_min(timer_content: &str) -> Option<u32> {
    let mut randomized: Option<u32> = None;
    let mut on_boot: Option<u32> = None;

    for line in timer_content.lines() {
        let t = line.trim();
        if let Some(val) = t.strip_prefix("RandomizedDelaySec=") {
            let ms = crate::startup::parse_systemd_duration_ms(val.trim());
            if ms > 0 {
                let mins = u32::try_from((ms / 60_000).clamp(1, 120)).unwrap_or(120);
                randomized = Some(mins);
            }
        } else if let Some(val) = t.strip_prefix("OnBootSec=") {
            let ms = crate::startup::parse_systemd_duration_ms(val.trim());
            if ms > 0 {
                let mins = u32::try_from((ms / 60_000).clamp(1, 120)).unwrap_or(120);
                on_boot = Some(mins);
            }
        }
    }

    randomized.or(on_boot)
}

/// Inspecte l'état actuel du timer `systemd --user` SysAudit.
pub fn inspect_schedule() -> ScheduleConfig {
    let mut cfg = ScheduleConfig::default();
    if let Ok(dir) = user_systemd_dir() {
        let svc = dir.join("sysaudit-scheduled.service");
        let tmr = dir.join("sysaudit-scheduled.timer");
        cfg.unit_exists = svc.is_file() && tmr.is_file();

        if let Ok(txt) = fs::read_to_string(&svc) {
            cfg.only_on_ac_power = txt.contains("ConditionACPower=true");
            if txt.contains("--profile full") {
                cfg.profile = "full".to_string();
            } else if txt.contains("--profile quick") {
                cfg.profile = "quick".to_string();
            } else {
                cfg.profile = "smart".to_string();
            }
        }
        if let Ok(txt) = fs::read_to_string(&tmr) {
            if txt.contains("OnCalendar=daily") {
                cfg.frequency = ScheduleFrequency::Daily;
            } else if txt.contains("OnCalendar=monthly") {
                cfg.frequency = ScheduleFrequency::Monthly;
            } else {
                cfg.frequency = ScheduleFrequency::Weekly;
            }
            if let Some(mins) = parse_schedule_delay_min(&txt) {
                cfg.boot_delay_min = mins;
            }
        }
    }

    if let Some(out) = cmd::run_cmd(
        "systemctl",
        &["--user", "is-enabled", "sysaudit-scheduled.timer"],
        3,
    ) {
        cfg.enabled = !out.timed_out && !out.cancelled && out.stdout.trim() == "enabled";
    }

    if cfg.enabled {
        if let Some(out) = cmd::run_cmd(
            "systemctl",
            &[
                "--user",
                "list-timers",
                "sysaudit-scheduled.timer",
                "--no-pager",
                "--no-legend",
            ],
            3,
        ) {
            if !out.timed_out && !out.cancelled && out.exit_code == 0 {
                if let Some(line) = out.stdout.lines().next() {
                    let t = line.trim();
                    if !t.is_empty() {
                        cfg.next_trigger = t.to_string();
                    }
                }
            }
        }
    }

    cfg
}

/// Écrit les unités `systemd --user` et active le timer planifié.
pub fn apply_schedule(cfg: &ScheduleConfig) -> Result<String, String> {
    let core_bin = resolve_core_binary()?;
    let dir = user_systemd_dir()?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let svc_path = dir.join("sysaudit-scheduled.service");
    let tmr_path = dir.join("sysaudit-scheduled.timer");

    fs::write(&svc_path, render_service_unit(cfg, &core_bin)).map_err(|e| e.to_string())?;
    fs::write(&tmr_path, render_timer_unit(cfg)).map_err(|e| e.to_string())?;

    let reload = cmd::run_cmd("systemctl", &["--user", "daemon-reload"], 5)
        .ok_or_else(|| "systemctl --user daemon-reload indisponible".to_string())?;
    if reload.timed_out || reload.cancelled || reload.exit_code != 0 {
        return Err(format!(
            "Unités créées mais daemon-reload a échoué : {}",
            reload.stderr.trim()
        ));
    }

    let en = cmd::run_cmd(
        "systemctl",
        &["--user", "enable", "--now", "sysaudit-scheduled.timer"],
        5,
    );
    if en
        .as_ref()
        .is_some_and(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
    {
        Ok(format!(
            "Planificateur activé ({}, profil {}, AC uniquement={}).",
            cfg.frequency.label(),
            cfg.profile,
            cfg.only_on_ac_power
        ))
    } else {
        let err = en
            .map(|o| {
                if o.timed_out {
                    "délai dépassé".to_string()
                } else {
                    o.stderr.trim().to_string()
                }
            })
            .unwrap_or_else(|| "systemctl --user indisponible".to_string());
        Err(format!("Unités créées mais activation échouée : {}", err))
    }
}

/// Désactive et supprime les unités `systemd --user` SysAudit en propageant toute erreur réelle.
pub fn remove_schedule() -> Result<String, String> {
    let dir = user_systemd_dir()?;
    let mut errors = Vec::new();

    match cmd::run_cmd(
        "systemctl",
        &["--user", "disable", "--now", "sysaudit-scheduled.timer"],
        5,
    ) {
        Some(out) if out.timed_out => {
            errors.push("systemctl --user disable a expiré".to_string());
        }
        Some(out) if out.cancelled => {
            errors.push("systemctl --user disable annulé".to_string());
        }
        Some(out) if out.exit_code != 0 => {
            let low = out.stderr.to_ascii_lowercase();
            let absent = low.contains("not loaded")
                || low.contains("does not exist")
                || low.contains("no such file");
            if !absent {
                errors.push(format!(
                    "Échec désactivation timer : {}",
                    out.stderr.trim()
                ));
            }
        }
        None => errors.push("systemctl indisponible".to_string()),
        _ => {}
    }

    for fname in ["sysaudit-scheduled.timer", "sysaudit-scheduled.service"] {
        let p = dir.join(fname);
        if let Err(e) = fs::remove_file(&p) {
            if e.kind() != ErrorKind::NotFound {
                errors.push(format!("Impossible de supprimer {} : {}", p.display(), e));
            }
        }
    }

    if let Some(out) = cmd::run_cmd("systemctl", &["--user", "daemon-reload"], 5) {
        if out.timed_out || out.cancelled || out.exit_code != 0 {
            errors.push(format!(
                "daemon-reload a échoué : {}",
                out.stderr.trim()
            ));
        }
    }

    if errors.is_empty() {
        Ok("Planificateur systemd --user désactivé et supprimé.".to_string())
    } else {
        Err(errors.join(" | "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduler_unit_generation_avoids_onboot_conflict_and_quotes_paths() {
        let cfg = ScheduleConfig {
            enabled: true,
            frequency: ScheduleFrequency::Daily,
            profile: "full".to_string(),
            only_on_ac_power: true,
            boot_delay_min: 15,
            next_trigger: String::new(),
            unit_exists: false,
        };
        let svc = render_service_unit(&cfg, "/opt/My Apps/sysaudit-core");
        assert!(svc.contains("ConditionACPower=true"));
        assert!(svc.contains(
            "ExecStart=\"/opt/My Apps/sysaudit-core\" --profile full --format both"
        ));

        let tmr = render_timer_unit(&cfg);
        assert!(tmr.contains("OnCalendar=daily"));
        assert!(tmr.contains("RandomizedDelaySec=15m"));
        assert!(tmr.contains("Persistent=true"));
        assert!(!tmr.contains("OnBootSec="));

        assert_eq!(parse_schedule_delay_min(&tmr), Some(15));
        assert_eq!(parse_schedule_delay_min("OnBootSec=1h\n"), Some(60));
    }
}
