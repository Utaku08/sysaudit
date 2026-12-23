use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use sysaudit_core::cmd;
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::RecoveryRecord;

static STARTUP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootBlameEntry {
    pub unit: String,
    pub duration_text: String,
    pub duration_ms: u64,
    pub delay_secs: u32,
    pub has_timer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupApp {
    pub name: String,
    pub exec: String,
    pub path: PathBuf,
    pub enabled: bool,
    pub delay_secs: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationKind {
    SafeDelay,
    SafeOptimization,
    WarningFalseBottleneck,
    HardwareFirmware,
}

impl RecommendationKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::SafeDelay => "DÉLAI SÛR",
            Self::SafeOptimization => "OPTIMISATION",
            Self::WarningFalseBottleneck => "INFO / FAUX GOULOT",
            Self::HardwareFirmware => "MATÉRIEL / UEFI",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootRecommendation {
    pub target: String,
    pub kind: RecommendationKind,
    pub title: String,
    pub explanation: String,
    pub action_hint: String,
    pub source_ref: String,
    pub suggested_delay_secs: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct StartupReport {
    pub boot_summary: String,
    pub critical_chain: Vec<String>,
    pub blame: Vec<BootBlameEntry>,
    pub autostart_apps: Vec<StartupApp>,
    pub recommendations: Vec<BootRecommendation>,
}

/// Convertit une durée systemd (ex. `1d 2h 1min 2.345s`, `4.210s`, `312ms`, `850us`) en millisecondes.
pub fn parse_systemd_duration_ms(raw: &str) -> u64 {
    let mut total_ms = 0.0_f64;
    for tok in raw.split_whitespace() {
        let parsed_ms = if let Some(v) = tok
            .strip_suffix("weeks")
            .or_else(|| tok.strip_suffix("week"))
            .or_else(|| tok.strip_suffix('w'))
        {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * 7.0 * 86_400_000.0)
        } else if let Some(v) = tok
            .strip_suffix("days")
            .or_else(|| tok.strip_suffix("day"))
            .or_else(|| tok.strip_suffix('d'))
        {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * 86_400_000.0)
        } else if let Some(v) = tok
            .strip_suffix("hours")
            .or_else(|| tok.strip_suffix("hour"))
            .or_else(|| tok.strip_suffix("hr"))
            .or_else(|| tok.strip_suffix('h'))
        {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * 3_600_000.0)
        } else if let Some(v) = tok.strip_suffix("ms") {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
        } else if let Some(v) = tok.strip_suffix("us").or_else(|| tok.strip_suffix("µs")) {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n / 1000.0)
        } else if let Some(v) = tok.strip_suffix("min").or_else(|| tok.strip_suffix('m')) {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * 60_000.0)
        } else if let Some(v) = tok.strip_suffix("sec").or_else(|| tok.strip_suffix('s')) {
            v.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * 1000.0)
        } else {
            tok.parse::<f64>()
                .ok()
                .filter(|n| n.is_finite() && *n >= 0.0)
                .map(|n| n * 1000.0)
        };

        if let Some(ms) = parsed_ms {
            total_ms += ms;
        }
    }
    if !total_ms.is_finite() || total_ms <= 0.0 {
        return 0;
    }
    total_ms.round() as u64
}

pub fn parse_delay_dropin_value(content: &str) -> u32 {
    let mut delay = 0u32;
    for line in content.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with(';') {
            continue;
        }
        if let Some(rest) = t.strip_prefix("OnBootSec=") {
            let trimmed = rest.trim();
            if trimmed.is_empty() {
                delay = 0;
            } else {
                let ms = parse_systemd_duration_ms(trimmed);
                delay = u32::try_from(ms / 1000).unwrap_or(u32::MAX);
            }
        } else if let Some(rest) = t.strip_prefix("ExecStartPre=") {
            let cleaned = rest
                .trim()
                .trim_start_matches(&['-', '@', '+', '!', ':'][..])
                .trim();
            if cleaned.is_empty() {
                delay = 0;
            } else {
                let mut parts = cleaned.split_whitespace();
                if let Some(cmd_tok) = parts.next() {
                    if cmd_tok == "sleep" || cmd_tok.ends_with("/sleep") {
                        if let Some(arg) = parts.next() {
                            let ms = parse_systemd_duration_ms(arg);
                            delay = u32::try_from(ms / 1000).unwrap_or(u32::MAX);
                        }
                    }
                }
            }
        }
    }
    delay
}

fn find_matching_timer(unit: &str) -> Option<String> {
    let base = unit.strip_suffix(".service")?;
    let mut candidates = vec![format!("{}.timer", base)];
    if base == "fwupd" {
        candidates.push("fwupd-refresh.timer".to_string());
    } else if base == "unattended-upgrades" {
        candidates.push("apt-daily-upgrade.timer".to_string());
    }
    for timer in candidates {
        for dir in [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
        ] {
            if Path::new(dir).join(&timer).exists() {
                return Some(timer);
            }
        }
    }
    None
}

fn parse_systemctl_show_delay(stdout: &str) -> u32 {
    for line in stdout.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("ExecStartPre=") {
            let tokens: Vec<&str> = rest.split_whitespace().collect();
            for pair in tokens.windows(2) {
                let cmd_tok = pair[0].trim_start_matches(&['-', '@', '+', '!', ':'][..]);
                let arg_tok = pair[1].trim_end_matches(';');
                if cmd_tok == "sleep" || cmd_tok.ends_with("/sleep") {
                    let ms = parse_systemd_duration_ms(arg_tok);
                    if ms >= 1000 {
                        return u32::try_from(ms / 1000).unwrap_or(600);
                    }
                }
            }
        }
        if let Some(rest) = t.strip_prefix("TimersMonotonic=") {
            if let Some(idx) = rest.find("OnBootSec=") {
                let after = &rest[idx + "OnBootSec=".len()..];
                let val = after.split([';', '}']).next().unwrap_or("").trim();
                let ms = parse_systemd_duration_ms(val);
                if ms >= 1000 {
                    return u32::try_from(ms / 1000).unwrap_or(600);
                }
            }
        }
        if let Some(rest) = t.strip_prefix("OnBootSec=") {
            let ms = parse_systemd_duration_ms(rest.trim());
            if ms >= 1000 {
                return u32::try_from(ms / 1000).unwrap_or(600);
            }
        }
    }
    0
}

/// Analyse la sortie d'un `systemctl show -p Id -p ExecStartPre -p TimersMonotonic <units...>`.
pub fn parse_batched_systemctl_show(stdout: &str) -> BTreeMap<String, u32> {
    let mut map = BTreeMap::new();
    let mut current_id: Option<String> = None;
    let mut current_lines: Vec<&str> = Vec::new();

    let flush = |id: &mut Option<String>, lines: &mut Vec<&str>, out: &mut BTreeMap<String, u32>| {
        if let Some(unit_id) = id.take() {
            let block = lines.join("\n");
            let delay = parse_systemctl_show_delay(&block);
            out.insert(unit_id, delay);
        }
        lines.clear();
    };

    for line in stdout.lines() {
        let t = line.trim();
        if t.is_empty() {
            flush(&mut current_id, &mut current_lines, &mut map);
            continue;
        }
        if let Some(id_val) = t.strip_prefix("Id=") {
            if current_id.is_some() {
                flush(&mut current_id, &mut current_lines, &mut map);
            }
            current_id = Some(id_val.trim().to_string());
        } else {
            current_lines.push(t);
        }
    }
    flush(&mut current_id, &mut current_lines, &mut map);
    map
}

fn read_dropin_boot_delay(unit: &str, timer_opt: Option<&str>) -> u32 {
    let mut dirs = Vec::new();
    if let Some(t) = timer_opt {
        dirs.push(PathBuf::from("/etc/systemd/system").join(format!("{}.d", t)));
    }
    dirs.push(PathBuf::from("/etc/systemd/system").join(format!("{}.d", unit)));

    for dir in &dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let mut confs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("conf"))
            .collect();
        confs.sort();
        if confs.is_empty() {
            continue;
        }
        let mut combined = String::new();
        for p in confs {
            if let Ok(txt) = fs::read_to_string(&p) {
                combined.push_str(&txt);
                combined.push('\n');
            }
        }
        let v = parse_delay_dropin_value(&combined);
        if v > 0 {
            return v;
        }
    }
    0
}

fn autostart_dir() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".config/autostart"))
}

pub fn scan_startup() -> StartupReport {
    let boot_summary = cmd::run_cmd("systemd-analyze", &["time"], 4)
        .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
        .and_then(|o| o.stdout.lines().next().map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "systemd-analyze indisponible".to_string());

    let mut blame = Vec::new();
    let mut pending_show_units: BTreeSet<String> = BTreeSet::new();
    let mut unit_timers: Vec<Option<String>> = Vec::new();

    if let Some(out) = cmd::run_cmd("systemd-analyze", &["blame", "--no-pager"], 5) {
        if !out.timed_out && !out.cancelled && out.exit_code == 0 {
            for line in out.stdout.lines().take(30) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = trimmed.split_whitespace().collect();
                if parts.len() < 2 {
                    continue;
                }
                let unit = parts[parts.len() - 1].to_string();
                let dur_text = parts[..parts.len() - 1].join(" ");
                let duration_ms = parse_systemd_duration_ms(&dur_text);
                let timer_opt = find_matching_timer(&unit);
                let dropin_delay = read_dropin_boot_delay(&unit, timer_opt.as_deref());
                if dropin_delay == 0 {
                    if let Some(ref t) = timer_opt {
                        pending_show_units.insert(t.clone());
                    }
                    pending_show_units.insert(unit.clone());
                }
                unit_timers.push(timer_opt.clone());
                blame.push(BootBlameEntry {
                    unit,
                    duration_text: dur_text,
                    duration_ms,
                    delay_secs: dropin_delay,
                    has_timer: timer_opt.is_some(),
                });
            }
        }
    }

    if !pending_show_units.is_empty() {
        let mut args: Vec<&str> = vec![
            "show",
            "--no-pager",
            "-p",
            "Id",
            "-p",
            "ExecStartPre",
            "-p",
            "TimersMonotonic",
        ];
        let unit_list: Vec<String> = pending_show_units.into_iter().collect();
        for u in &unit_list {
            args.push(u.as_str());
        }
        if let Some(out) = cmd::run_cmd("systemctl", &args, 5) {
            if !out.timed_out && !out.cancelled && out.exit_code == 0 {
                let show_map = parse_batched_systemctl_show(&out.stdout);
                for (entry, timer_opt) in blame.iter_mut().zip(unit_timers.iter()) {
                    if entry.delay_secs > 0 {
                        continue;
                    }
                    let timer_delay = timer_opt
                        .as_deref()
                        .and_then(|t| show_map.get(t).copied())
                        .unwrap_or(0);
                    let unit_delay = show_map.get(&entry.unit).copied().unwrap_or(0);
                    entry.delay_secs = if timer_delay > 0 {
                        timer_delay
                    } else {
                        unit_delay
                    };
                }
            }
        }
    }

    blame.sort_by_key(|b| std::cmp::Reverse(b.duration_ms));

    let mut autostart_apps = Vec::new();
    if let Some(dir) = autostart_dir() {
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(txt) = fs::read_to_string(&p) else {
                    continue;
                };
                let mut name = entry.file_name().to_string_lossy().to_string();
                let mut exec = String::new();
                let mut hidden = false;
                let mut gnome_enabled = true;
                let mut delay_secs = 0u32;
                let mut in_desktop_entry = false;

                for line in txt.lines() {
                    let t = line.trim();
                    if t.starts_with('[') && t.ends_with(']') {
                        in_desktop_entry = t == "[Desktop Entry]";
                        continue;
                    }
                    if !in_desktop_entry || t.is_empty() || t.starts_with('#') || t.starts_with(';') {
                        continue;
                    }
                    if let Some(v) = t.strip_prefix("Name=") {
                        if !v.is_empty() {
                            name = v.to_string();
                        }
                    } else if let Some(v) = t.strip_prefix("Exec=") {
                        exec = v.to_string();
                    } else if let Some(v) = t.strip_prefix("Hidden=") {
                        hidden = v.eq_ignore_ascii_case("true");
                    } else if let Some(v) = t.strip_prefix("X-GNOME-Autostart-enabled=") {
                        gnome_enabled = !v.eq_ignore_ascii_case("false");
                    } else if let Some(v) = t.strip_prefix("X-GNOME-Autostart-Delay=") {
                        delay_secs = v.trim().parse::<u32>().unwrap_or(0);
                    }
                }

                autostart_apps.push(StartupApp {
                    name,
                    exec,
                    path: p,
                    enabled: !hidden && gnome_enabled,
                    delay_secs,
                });
            }
        }
    }
    autostart_apps.sort_by_cached_key(|a| a.name.to_ascii_lowercase());

    let critical_chain: Vec<String> = cmd::run_cmd(
        "systemd-analyze",
        &["critical-chain", "--no-pager"],
        5,
    )
    .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
    .map(|o| {
        o.stdout
            .lines()
            .map(|l| l.trim_end().to_string())
            .filter(|l| !l.trim().is_empty())
            .take(14)
            .collect()
    })
    .unwrap_or_default();

    let recommendations = build_boot_recommendations(&boot_summary, &blame, &autostart_apps);

    StartupReport {
        boot_summary,
        critical_chain,
        blame,
        autostart_apps,
        recommendations,
    }
}

fn extract_phase_ms(boot_summary: &str, phase_name: &str) -> Option<u64> {
    let needle = format!("({})", phase_name);
    let idx = boot_summary.find(&needle)?;
    let before = boot_summary[..idx].trim_end();
    let last_part = before
        .rsplit(['+', ' '])
        .next()
        .unwrap_or_default();
    let segment = before
        .rsplit('+')
        .next()
        .unwrap_or(last_part)
        .trim()
        .strip_prefix("Startup finished in")
        .map(|s| s.trim())
        .unwrap_or_else(|| before.rsplit('+').next().unwrap_or(last_part).trim());
    let ms = parse_systemd_duration_ms(segment);
    if ms > 0 { Some(ms) } else { None }
}

/// Génère des recommandations factuelles et sourcées (systemd.io, Arch Wiki, Debian/Linux Mint Docs)
/// à partir du résumé de boot, des unités `blame` et des applications `autostart`.
pub fn build_boot_recommendations(
    boot_summary: &str,
    blame: &[BootBlameEntry],
    autostart_apps: &[StartupApp],
) -> Vec<BootRecommendation> {
    let mut recs: Vec<BootRecommendation> = Vec::new();

    if let Some(fw_ms) = extract_phase_ms(boot_summary, "firmware") {
        if fw_ms >= 5_000 {
            recs.push(BootRecommendation {
                target: "UEFI / Firmware".to_string(),
                kind: RecommendationKind::HardwareFirmware,
                title: format!(
                    "Phase firmware UEFI longue ({:.1}s)",
                    fw_ms as f64 / 1000.0
                ),
                explanation: "Ce délai se produit avant le chargement de Linux (POST matériel, initialisation USB/PXE/CSM). Aucun réglage logiciel Linux ne peut réduire cette phase.".to_string(),
                action_hint: "Dans le BIOS/UEFI : activer Fast Boot, désactiver le boot réseau PXE et le mode Legacy/CSM si inutile.".to_string(),
                source_ref: "Arch Wiki — Improving performance/Boot process".to_string(),
                suggested_delay_secs: None,
            });
        }
    }

    if let Some(loader_ms) = extract_phase_ms(boot_summary, "loader") {
        if loader_ms >= 3_500 {
            recs.push(BootRecommendation {
                target: "GRUB / Bootloader".to_string(),
                kind: RecommendationKind::SafeOptimization,
                title: format!(
                    "Temporisation GRUB élevée ({:.1}s)",
                    loader_ms as f64 / 1000.0
                ),
                explanation: "Le chargeur attend plusieurs secondes au menu GRUB avant de lancer le noyau par défaut.".to_string(),
                action_hint: "Si un seul OS est utilisé au quotidien, réduire GRUB_TIMEOUT=1 ou 2 dans /etc/default/grub puis lancer sudo update-grub.".to_string(),
                source_ref: "Debian & Ubuntu GRUB2 Documentation".to_string(),
                suggested_delay_secs: None,
            });
        }
    }

    for b in blame.iter().take(25) {
        let u = b.unit.as_str();
        let low = u.to_ascii_lowercase();

        if (low == "mintupdate-automation-upgrade.service"
            || low == "apt-daily.service"
            || low == "apt-daily-upgrade.service"
            || low == "unattended-upgrades.service")
            && b.duration_ms >= 1_500
            && b.delay_secs == 0
        {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeDelay,
                title: format!(
                    "Retarder la mise à jour automatique {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "Les tâches de mise à jour en arrière-plan saturent le CPU, le réseau et les I/O NVMe juste au démarrage. Les décaler de 120 à 180s via un drop-in timer n'affecte pas la sécurité tout en fluidifiant l'ouverture de session.".to_string(),
                action_hint: "Appliquer un délai réversible de +120s (drop-in OnBootSec=120s sur le timer associé).".to_string(),
                source_ref: "Linux Mint / Debian systemd.timer Best Practices".to_string(),
                suggested_delay_secs: Some(120),
            });
        } else if (low == "networkmanager-wait-online.service"
            || low == "systemd-networkd-wait-online.service")
            && b.duration_ms >= 1_000
        {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeOptimization,
                title: format!(
                    "Attente réseau synchrone {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "Ce service bloque network-online.target jusqu'à ce que toutes les interfaces soient configurées. Sur un poste bureautique sans montage NFS/SMB critique au boot, il ralentit souvent inutilement l'arrivée sur le bureau.".to_string(),
                action_hint: "Vérifier les dépendances via 'systemctl list-dependencies --reverse NetworkManager-wait-online.service'. S'il n'y a aucun montage réseau critique, désactiver dans l'onglet Services Systemd.".to_string(),
                source_ref: "systemd.io (Running Services After the Network Is Up) & Arch Wiki".to_string(),
                suggested_delay_secs: None,
            });
        } else if low == "plymouth-quit-wait.service" && b.duration_ms >= 1_000 {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::WarningFalseBottleneck,
                title: format!(
                    "Faux goulot fréquent : {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "Plymouth attend simplement que le gestionnaire d'affichage (LightDM/GDM) soit prêt. Le masquer n'accélère presque jamais le démarrage réel : la véritable cause est l'unité qui tourne en parallèle dans critical-chain.".to_string(),
                action_hint: "Ne pas toucher à Plymouth en priorité ; inspecter plutôt la section 'Chaîne critique' ci-dessus.".to_string(),
                source_ref: "Arch Wiki — Silent boot & systemd-analyze FAQ".to_string(),
                suggested_delay_secs: None,
            });
        } else if low == "systemd-udev-settle.service" && b.duration_ms >= 1_000 {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeOptimization,
                title: format!(
                    "Service legacy {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "La documentation officielle systemd marque systemd-udev-settle.service comme obsolète (utile uniquement pour d'anciennes configurations RAID/LVM synchrones).".to_string(),
                action_hint: "Vérifier 'systemctl list-dependencies --reverse systemd-udev-settle.service' ; si aucun volume ZFS/LVM ne l'exige, il peut être masqué proprement.".to_string(),
                source_ref: "systemd.io — systemd-udev-settle.service(8)".to_string(),
                suggested_delay_secs: None,
            });
        } else if low == "systemd-journal-flush.service" && b.duration_ms >= 1_200 {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeOptimization,
                title: format!(
                    "Vidage journald lent ({})",
                    b.duration_text
                ),
                explanation: "Un temps élevé sur systemd-journal-flush.service indique généralement un répertoire /var/log/journal trop volumineux (> 200 Mo) ou fragmenté.".to_string(),
                action_hint: "Exécuter le plafonnement Journald (100 Mo) dans l'onglet Nettoyage Système et définir SystemMaxUse=100M dans /etc/systemd/journald.conf.d/.".to_string(),
                source_ref: "Arch Wiki — Systemd/Journal & freedesktop.org".to_string(),
                suggested_delay_secs: None,
            });
        } else if (low == "cups-browsed.service" || low == "cups.service")
            && b.duration_ms >= 1_000
            && b.delay_secs == 0
        {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeDelay,
                title: format!(
                    "Découverte imprimantes {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "CUPS peut attendre la découverte réseau mDNS au démarrage. Le retarder de 45s ou privilégier l'activation par socket (cups.socket) libère le boot sans perdre l'impression.".to_string(),
                action_hint: "Appliquer un délai de +45s (ou activer uniquement cups.socket).".to_string(),
                source_ref: "Arch Wiki — CUPS Socket Activation".to_string(),
                suggested_delay_secs: Some(45),
            });
        } else if low == "modemmanager.service" && b.duration_ms >= 500 {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeOptimization,
                title: format!("ModemManager actif ({})", b.duration_text),
                explanation: "ModemManager ne sert qu'aux modems cellulaires 4G/5G (WWAN) ou clés 3G/4G USB. Il est superflu sur un PC connecté uniquement en Wi-Fi / Ethernet.".to_string(),
                action_hint: "Si vous n'utilisez pas de carte SIM/modem 4G, vous pouvez le désactiver dans Services Systemd (réversible dans Recovery Centre).".to_string(),
                source_ref: "Linux Mint & Arch Wiki — Improving Boot".to_string(),
                suggested_delay_secs: None,
            });
        } else if (low == "fwupd-refresh.service"
            || low == "fwupd.service"
            || low == "man-db.service"
            || low == "plocate-updatedb.service"
            || low == "updatedb.service"
            || low == "fstrim.service"
            || low == "e2scrub_reap.service")
            && b.duration_ms >= 1_500
            && b.delay_secs == 0
        {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeDelay,
                title: format!(
                    "Tâche de maintenance {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "Tâche de maintenance périodique non urgente au moment du login (indexation, TRIM ou métadonnées firmware).".to_string(),
                action_hint: "Appliquer un délai réversible de +180s via drop-in systemd.".to_string(),
                source_ref: "systemd.io — Timer Units & Arch Wiki".to_string(),
                suggested_delay_secs: Some(180),
            });
        } else if (low == "docker.service"
            || low == "containerd.service"
            || low == "libvirtd.service")
            && b.duration_ms >= 1_500
            && b.delay_secs == 0
        {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeOptimization,
                title: format!(
                    "Démon conteneur/VM lourd {} ({})",
                    b.unit, b.duration_text
                ),
                explanation: "Les démons Docker/Libvirt démarrent de nombreux composants réseau au boot. La bonne pratique systemd est l'activation à la demande par socket (docker.socket / libvirtd.socket).".to_string(),
                action_hint: "Passer en socket-activation ('systemctl disable docker.service && systemctl enable docker.socket') ou appliquer un délai de +30s si non requis dès le login.".to_string(),
                source_ref: "Docker Docs & Arch Wiki — Socket Activation".to_string(),
                suggested_delay_secs: Some(30),
            });
        } else if (low == "snapd.service" || low == "snapd.seeded.service")
            && b.duration_ms >= 1_500
        {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeOptimization,
                title: format!("Initialisation Snap {} ({})", b.unit, b.duration_text),
                explanation: "Snapd monte des périphériques loopback squashfs au boot. Si aucune application Snap n'est installée, le service consomme du temps de démarrage pour rien.".to_string(),
                action_hint: "Vérifier 'snap list' ; si vide, désactiver snapd.service et snapd.seeded.service.".to_string(),
                source_ref: "Ubuntu / Linux Mint Community Performance Guide".to_string(),
                suggested_delay_secs: None,
            });
        } else if low == "bluetooth.service" && b.duration_ms >= 1_000 && b.delay_secs == 0 {
            recs.push(BootRecommendation {
                target: b.unit.clone(),
                kind: RecommendationKind::SafeDelay,
                title: format!("Initialisation Bluetooth ({})", b.duration_text),
                explanation: "Si aucun clavier/souris Bluetooth n'est requis sur l'écran de connexion, un léger délai de 15s allège la séquence initiale.".to_string(),
                action_hint: "Appliquer un délai de +15s (ne pas retarder si clavier/souris Bluetooth au login).".to_string(),
                source_ref: "Arch Wiki — Improving performance/Boot process".to_string(),
                suggested_delay_secs: Some(15),
            });
        }
    }

    let active_no_delay = autostart_apps
        .iter()
        .filter(|a| a.enabled && a.delay_secs == 0)
        .count();
    if active_no_delay >= 8 {
        recs.push(BootRecommendation {
            target: "~/.config/autostart".to_string(),
            kind: RecommendationKind::SafeOptimization,
            title: format!(
                "{} applications autostart lancées simultanément (délai 0s)",
                active_no_delay
            ),
            explanation: "Lancer de nombreuses applications bureau au même instant crée un pic CPU et I/O disque juste après la saisie du mot de passe.".to_string(),
            action_hint: "Utiliser les curseurs ci-dessous pour échelonner les outils secondaires (synchronisation, fonds d'écran, plateaux système) à 15–30s.".to_string(),
            source_ref: "Freedesktop XDG Autostart Specification (X-GNOME-Autostart-Delay)".to_string(),
            suggested_delay_secs: None,
        });
    }

    recs.sort_by_key(|r| r.kind);
    recs
}

/// Met à jour/supprime des clés INI strictement à l'intérieur de `target_section`.
pub fn upsert_ini_section_keys(
    content: &str,
    target_section: &str,
    updates: &[(&str, Option<&str>)],
) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut in_target = false;
    let mut seen_target = false;
    let mut inserted = false;

    let emit_updates = |buf: &mut Vec<String>| {
        for &(k, v_opt) in updates {
            if let Some(v) = v_opt {
                buf.push(format!("{}={}", k, v));
            }
        }
    };

    for line in content.lines() {
        let t = line.trim();
        if t.starts_with('[') && t.ends_with(']') {
            if in_target && !inserted {
                emit_updates(&mut out);
                inserted = true;
            }
            in_target = t == target_section;
            if in_target {
                seen_target = true;
            }
            out.push(line.to_string());
            continue;
        }

        if in_target && !t.starts_with('#') && !t.starts_with(';') {
            if let Some((k, _)) = t.split_once('=') {
                let k_trim = k.trim();
                if updates.iter().any(|&(uk, _)| uk == k_trim) {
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
        out.push(target_section.to_string());
        emit_updates(&mut out);
    } else if !inserted {
        emit_updates(&mut out);
    }

    format!("{}\n", out.join("\n"))
}

fn read_ini_section_key(content: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    let mut found = None;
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

fn write_desktop_atomic(path: &Path, content: &str, mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Chemin parent introuvable : {}", path.display()))?;
    let seq = STARTUP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".desktop.{}.{}.tmp", std::process::id(), seq));

    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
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

/// Active ou désactive une application XDG autostart utilisateur et enregistre dans Recovery Centre.
pub fn set_autostart_enabled(
    path: &Path,
    enable: bool,
    record_in_db: bool,
) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| format!("Fichier .desktop introuvable : {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("Fichier .desktop invalide (lien symbolique) : {}", path.display()));
    }
    let mode = meta.permissions().mode() & 0o777;
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;

    let updated = if enable {
        upsert_ini_section_keys(
            &raw,
            "[Desktop Entry]",
            &[
                ("Hidden", Some("false")),
                ("X-GNOME-Autostart-enabled", Some("true")),
            ],
        )
    } else {
        upsert_ini_section_keys(
            &raw,
            "[Desktop Entry]",
            &[
                ("Hidden", Some("true")),
                ("X-GNOME-Autostart-enabled", Some("false")),
            ],
        )
    };

    write_desktop_atomic(path, &updated, mode)?;

    if record_in_db {
        let now = Utc::now();
        let seq = STARTUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let db = HistoryStore::default_path();
        if let Ok(store) = HistoryStore::open(&db) {
            let _ = store.record_recovery(&RecoveryRecord {
                record_id: format!("auto-{}-{}", now.format("%Y%m%d-%H%M%S-%3f"), seq),
                created_at: now.to_rfc3339(),
                domain: "autostart".to_string(),
                target: path.display().to_string(),
                previous_state: if enable { "disabled" } else { "enabled" }.to_string(),
                new_state: if enable { "enabled" } else { "disabled" }.to_string(),
                reversible: true,
                restored: false,
            });
        }
    }

    Ok(format!(
        "Autostart {} : {}",
        if enable { "activé" } else { "désactivé" },
        path.file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default()
    ))
}

/// Définit le délai au démarrage (`X-GNOME-Autostart-Delay`) sur une entrée `~/.config/autostart/*.desktop`.
pub fn set_autostart_delay(
    path: &Path,
    delay_secs: u32,
    record_in_db: bool,
) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|_| format!("Fichier .desktop introuvable : {}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!("Fichier .desktop invalide (lien symbolique) : {}", path.display()));
    }
    let mode = meta.permissions().mode() & 0o777;
    let raw = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let prev_delay = read_ini_section_key(&raw, "[Desktop Entry]", "X-GNOME-Autostart-Delay")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);

    let clamped = delay_secs.min(600);
    let delay_str = clamped.to_string();
    let updated = if clamped > 0 {
        upsert_ini_section_keys(
            &raw,
            "[Desktop Entry]",
            &[("X-GNOME-Autostart-Delay", Some(delay_str.as_str()))],
        )
    } else {
        upsert_ini_section_keys(&raw, "[Desktop Entry]", &[("X-GNOME-Autostart-Delay", None)])
    };

    write_desktop_atomic(path, &updated, mode)?;

    if record_in_db {
        let now = Utc::now();
        let seq = STARTUP_SEQ.fetch_add(1, Ordering::Relaxed);
        let db = HistoryStore::default_path();
        if let Ok(store) = HistoryStore::open(&db) {
            let _ = store.record_recovery(&RecoveryRecord {
                record_id: format!("autodelay-{}-{}", now.format("%Y%m%d-%H%M%S-%3f"), seq),
                created_at: now.to_rfc3339(),
                domain: "autostart_delay".to_string(),
                target: path.display().to_string(),
                previous_state: format!("{}s", prev_delay),
                new_state: format!("{}s", clamped),
                reversible: true,
                restored: false,
            });
        }
    }

    Ok(format!(
        "Délai autostart ({}) : {}s",
        path.file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default(),
        clamped
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_systemd_durations_accurately() {
        assert_eq!(parse_systemd_duration_ms("312ms"), 312);
        assert_eq!(parse_systemd_duration_ms("4.250s"), 4250);
        assert_eq!(parse_systemd_duration_ms("1min 2.500s"), 62_500);
        assert_eq!(parse_systemd_duration_ms("2h 30min"), 9_000_000);
        assert_eq!(parse_systemd_duration_ms("1d 2h"), 93_600_000);
        assert_eq!(parse_systemd_duration_ms("5m"), 300_000);
    }

    #[test]
    fn parse_delay_dropin_extracts_seconds() {
        assert_eq!(parse_delay_dropin_value("[Timer]\nOnBootSec=45s\n"), 45);
        assert_eq!(parse_delay_dropin_value("[Timer]\nOnBootSec=3min\n"), 180);
        assert_eq!(parse_delay_dropin_value("[Timer]\nOnBootSec=500ms\n"), 0);
        assert_eq!(
            parse_delay_dropin_value("[Service]\nExecStartPre=-/usr/bin/sleep 90\n"),
            90
        );
        assert_eq!(
            parse_delay_dropin_value("[Service]\nExecStartPre=/bin/sleep 60\nExecStartPre=\n"),
            0
        );
    }

    #[test]
    fn batched_systemctl_show_parses_timers_monotonic() {
        let sample = "\
Id=apt-daily-upgrade.timer
TimersMonotonic={ OnBootSec=2min ; next_elapse=n/a }

Id=fwupd.service
ExecStartPre={ path=/usr/bin/sleep ; argv[]=/usr/bin/sleep 180 ; ignore_errors=no }
";
        let map = parse_batched_systemctl_show(sample);
        assert_eq!(map.get("apt-daily-upgrade.timer"), Some(&120));
        assert_eq!(map.get("fwupd.service"), Some(&180));
    }

    #[test]
    fn autostart_toggle_and_delay_preserve_subsequent_sections() {
        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_autostart_ut_{}.desktop",
            std::process::id()
        ));
        let _ = fs::write(
            &tmp,
            "[Desktop Entry]\nType=Application\nName=TestApp\nExec=/bin/true\n\n[Desktop Action NewWindow]\nName=New Window\nExec=/bin/true --new\n",
        );

        assert!(set_autostart_enabled(&tmp, false, false).is_ok());
        assert!(set_autostart_delay(&tmp, 45, false).is_ok());
        let txt = fs::read_to_string(&tmp).unwrap_or_default();
        assert!(txt.contains("Hidden=true"));
        assert!(txt.contains("X-GNOME-Autostart-Delay=45"));
        let delay_idx = txt.find("X-GNOME-Autostart-Delay=45").unwrap_or(usize::MAX);
        let action_idx = txt.find("[Desktop Action NewWindow]").unwrap_or(0);
        assert!(delay_idx < action_idx);

        assert!(set_autostart_delay(&tmp, 0, false).is_ok());
        let txt2 = fs::read_to_string(&tmp).unwrap_or_default();
        assert!(!txt2.contains("X-GNOME-Autostart-Delay="));
        assert!(txt2.contains("[Desktop Action NewWindow]\nName=New Window"));

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn boot_recommendations_cover_real_and_false_bottlenecks() {
        let summary = "Startup finished in 6.200s (firmware) + 4.500s (loader) + 2.000s (kernel) + 8.000s (userspace) = 20.700s";
        let blame = vec![
            BootBlameEntry {
                unit: "mintupdate-automation-upgrade.service".to_string(),
                duration_text: "34.200s".to_string(),
                duration_ms: 34_200,
                delay_secs: 0,
                has_timer: true,
            },
            BootBlameEntry {
                unit: "plymouth-quit-wait.service".to_string(),
                duration_text: "4.100s".to_string(),
                duration_ms: 4_100,
                delay_secs: 0,
                has_timer: false,
            },
            BootBlameEntry {
                unit: "NetworkManager-wait-online.service".to_string(),
                duration_text: "3.800s".to_string(),
                duration_ms: 3_800,
                delay_secs: 0,
                has_timer: false,
            },
        ];
        let recs = build_boot_recommendations(summary, &blame, &[]);
        assert!(recs.iter().any(|r| r.target == "mintupdate-automation-upgrade.service"
            && r.suggested_delay_secs == Some(120)));
        assert!(recs.iter().any(|r| r.target == "plymouth-quit-wait.service"
            && r.kind == RecommendationKind::WarningFalseBottleneck));
        assert!(recs
            .iter()
            .any(|r| r.target == "NetworkManager-wait-online.service"));
        assert!(recs
            .iter()
            .any(|r| r.kind == RecommendationKind::HardwareFirmware));

        let delayed_fwupd = vec![BootBlameEntry {
            unit: "fwupd.service".to_string(),
            duration_text: "1.974s".to_string(),
            duration_ms: 1_974,
            delay_secs: 180,
            has_timer: true,
        }];
        let recs_after = build_boot_recommendations("", &delayed_fwupd, &[]);
        assert!(!recs_after.iter().any(|r| r.target == "fwupd.service"));

        assert_eq!(
            parse_systemctl_show_delay(
                "ExecStartPre={ path=/bin/sleep ; argv[]=/bin/sleep 180 ; ignore_errors=no }"
            ),
            180
        );
        assert_eq!(parse_systemctl_show_delay("OnBootSec=3min\n"), 180);
    }
}
