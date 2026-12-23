use super::ModuleBuilder;
use crate::cmd;
use crate::context::AuditContext;
use serde_json::json;
use std::cmp::Ordering;
use std::fs;
use std::path::{Path, PathBuf};
use sysaudit_protocol::{ModuleId, ModuleReport, Severity};

// ============================================================================
// Parseurs purs & testables unitairement (Batterie, efivarfs, Swap, CPU, PCI)
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SwapStats {
    pub zram_total_kb: u64,
    pub zram_used_kb: u64,
    pub zram_devices: Vec<String>,
    pub disk_total_kb: u64,
    pub disk_used_kb: u64,
    pub disk_devices: Vec<String>,
}

impl SwapStats {
    pub fn zram_used_pct(&self) -> Option<u64> {
        self.zram_used_kb
            .saturating_mul(100)
            .checked_div(self.zram_total_kb)
    }

    pub fn disk_used_pct(&self) -> Option<u64> {
        self.disk_used_kb
            .saturating_mul(100)
            .checked_div(self.disk_total_kb)
    }

    pub fn total_used_pct(&self) -> Option<u64> {
        let total = self.zram_total_kb.saturating_add(self.disk_total_kb);
        let used = self.zram_used_kb.saturating_add(self.disk_used_kb);
        used.saturating_mul(100).checked_div(total)
    }
}

/// Sépare strictement `/dev/zram*` et les swaps sur disque dans `/proc/swaps`.
pub fn parse_proc_swaps(raw: &str) -> SwapStats {
    let mut stats = SwapStats::default();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dev = cols[0];
        let size_kb = cols[2].parse::<u64>().unwrap_or(0);
        let used_kb = cols[3].parse::<u64>().unwrap_or(0);
        if size_kb == 0 {
            continue;
        }
        if dev.starts_with("/dev/zram") {
            stats.zram_total_kb = stats.zram_total_kb.saturating_add(size_kb);
            stats.zram_used_kb = stats.zram_used_kb.saturating_add(used_kb);
            stats.zram_devices.push(dev.to_string());
        } else {
            stats.disk_total_kb = stats.disk_total_kb.saturating_add(size_kb);
            stats.disk_used_kb = stats.disk_used_kb.saturating_add(used_kb);
            stats.disk_devices.push(dev.to_string());
        }
    }
    stats
}

/// Parse la variable UEFI `/sys/firmware/efi/efivars/SecureBoot-*` (4 octets d'attributs + 1 octet état).
pub fn parse_efivar_secure_boot(bytes: &[u8]) -> Option<bool> {
    match bytes.get(4).copied() {
        Some(1) => Some(true),
        Some(0) => Some(false),
        _ => None,
    }
}

/// Extrait l'option active entre crochets (ex. `none [integrity] confidentiality` -> `integrity`).
pub fn parse_bracketed_option(raw: &str) -> Option<String> {
    let start = raw.find('[')?;
    let rest = &raw[start + 1..];
    let end = rest.find(']')?;
    let val = rest[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

fn parse_grub_shell_value(raw: &str) -> String {
    let mut out = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for ch in raw.trim().chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                out.push(ch);
            }
        } else if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => out.push(ch),
            }
        } else {
            match ch {
                '\\' => escaped = true,
                '\'' => in_single = true,
                '"' => in_double = true,
                '#' => break,
                _ => out.push(ch),
            }
        }
    }
    out.trim().to_string()
}

fn parse_grub_timeout_config(sources: &[&str]) -> (Option<i64>, Option<String>) {
    let mut timeout = None;
    let mut style = None;
    for src in sources {
        for line in src.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let t_no_export = t.strip_prefix("export ").map(str::trim_start).unwrap_or(t);
            if let Some(rest) = t_no_export.strip_prefix("GRUB_TIMEOUT=") {
                let parsed = parse_grub_shell_value(rest);
                if let Ok(val) = parsed.parse::<i64>() {
                    timeout = Some(val);
                }
            } else if let Some(rest) = t_no_export.strip_prefix("GRUB_TIMEOUT_STYLE=") {
                let parsed = parse_grub_shell_value(rest);
                if !parsed.is_empty() {
                    style = Some(parsed);
                }
            }
        }
    }
    (timeout, style)
}

fn read_grub_timeout_config() -> (Option<i64>, Option<String>) {
    let Ok(grub_txt) = fs::read_to_string("/etc/default/grub") else {
        return (None, None);
    };
    let mut dropin_texts = Vec::new();
    if let Ok(rd) = fs::read_dir("/etc/default/grub.d") {
        let mut cfgs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("cfg") && p.is_file())
            .collect();
        cfgs.sort();
        for cfg in cfgs {
            if let Ok(txt) = fs::read_to_string(&cfg) {
                dropin_texts.push(txt);
            }
        }
    }
    let mut sources: Vec<&str> = Vec::with_capacity(1 + dropin_texts.len());
    sources.push(&grub_txt);
    for d in &dropin_texts {
        sources.push(d.as_str());
    }
    parse_grub_timeout_config(&sources)
}

fn parse_systemd_blame_top(stdout: &str, limit: usize) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    for line in stdout.lines() {
        if entries.len() >= limit {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        if let Some((&unit, dur_parts)) = parts.split_last() {
            let duration = dur_parts.join(" ");
            if !unit.is_empty() && !duration.is_empty() {
                entries.push((unit.to_string(), duration));
            }
        }
    }
    entries
}

/// Calcule la santé batterie (%) à partir de la capacité actuelle et de la capacité d'usine.
pub fn compute_battery_health_pct(full: u64, design: u64) -> Option<u8> {
    let pct = full.saturating_mul(100).checked_div(design)?;
    Some(u8::try_from(pct.min(100)).unwrap_or(100))
}

/// Extrait la variante (flavor) d'une version noyau (ex. `6.8.0-51-generic` -> `generic`).
fn kernel_flavor(ver: &str) -> &str {
    let stripped = ver.strip_prefix("vmlinuz-").unwrap_or(ver);
    stripped.rsplit('-').next().unwrap_or(stripped)
}

fn parse_rc_num(seg: &str) -> Option<u64> {
    let lower = seg.to_ascii_lowercase();
    let rest = lower.strip_prefix("rc")?;
    if rest.is_empty() || !rest.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok()
}

/// Comparaison naturelle de deux versions noyau (tri numérique sur segments `.` / `-` / `_`,
/// avec prise en charge pré-version `-rcN` < version finale).
pub fn compare_kernel_versions(a: &str, b: &str) -> Ordering {
    let sa = a.strip_prefix("vmlinuz-").unwrap_or(a);
    let sb = b.strip_prefix("vmlinuz-").unwrap_or(b);
    let mut ta = sa.split(['.', '-', '_']);
    let mut tb = sb.split(['.', '-', '_']);
    loop {
        match (ta.next(), tb.next()) {
            (Some(pa), Some(pb)) => {
                let ord = match (parse_rc_num(pa), parse_rc_num(pb)) {
                    (Some(ra), Some(rb)) => ra.cmp(&rb),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => match (pa.parse::<u64>(), pb.parse::<u64>()) {
                        (Ok(na), Ok(nb)) => na.cmp(&nb),
                        _ => pa.cmp(pb),
                    },
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(pa), None) => {
                return if parse_rc_num(pa).is_some() {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (None, Some(pb)) => {
                return if parse_rc_num(pb).is_some() {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (None, None) => return Ordering::Equal,
        }
    }
}

/// Classe les entrées `/sys/devices/system/cpu/vulnerabilities/*` en `(vulnérables, mitigées)`.
pub fn classify_cpu_vulnerabilities(entries: &[(&str, &str)]) -> (Vec<String>, Vec<String>) {
    let mut vulnerable = Vec::new();
    let mut ok = Vec::new();
    for &(name, status) in entries {
        let trimmed = status.trim();
        let line = format!("{}: {}", name, trimmed);
        if trimmed.starts_with("Vulnerable") {
            vulnerable.push(line);
        } else {
            ok.push(line);
        }
    }
    vulnerable.sort();
    ok.sort();
    (vulnerable, ok)
}

/// Extrait le code de classe PCI hexadécimal sur 4 chiffres d'une ligne `lspci -nnk`.
/// Exemple : `00:1f.4 SMBus [0c05]: Intel Corporation ... [8086:54a3]` -> `Some("0c05")`.
pub fn extract_pci_class_hex(line: &str) -> Option<&str> {
    let (_, after_bus) = line.split_once(' ')?;
    let (before_vendor, _) = after_bus.split_once("]: ")?;
    let (_, class_hex) = before_vendor.rsplit_once('[')?;
    if class_hex.len() == 4 && class_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(class_hex)
    } else {
        None
    }
}

/// Retourne `true` pour les classes PCI qui n'ont volontairement aucun pilote noyau dédié
/// (`[05xx]` RAM, `[06xx]` Bridges, `[08xx]` System peripheral, `[0c05]` SMBus, `[0c80]` SPI, `[11xx]` Signal).
pub fn is_driverless_pci_class_benign(line: &str) -> bool {
    let Some(hex) = extract_pci_class_hex(line) else {
        return false;
    };
    let low = hex.to_ascii_lowercase();
    low.starts_with("05")
        || low.starts_with("06")
        || low.starts_with("08")
        || low == "0c05"
        || low == "0c80"
        || low.starts_with("11")
}

fn read_efivar_secure_boot() -> Option<(bool, String)> {
    let rd = fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("SecureBoot-") {
            if let Ok(bytes) = fs::read(entry.path()) {
                if let Some(enabled) = parse_efivar_secure_boot(&bytes) {
                    return Some((enabled, format!("efivarfs:{}", name)));
                }
            }
        }
    }
    None
}

// ============================================================================
// Module 1 : platform — OS, DMI, BIOS/UEFI, uptime & Batterie (Laptop)
// ============================================================================

pub fn run_platform_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Platform, ctx);

    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let pretty_os = os_release
        .lines()
        .find_map(|l| l.strip_prefix("PRETTY_NAME="))
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_else(|| "Linux inconnu".into());

    let vendor = cmd::read_trimmed("/sys/class/dmi/id/sys_vendor").unwrap_or_else(|| "N/A".into());
    let product =
        cmd::read_trimmed("/sys/class/dmi/id/product_name").unwrap_or_else(|| "N/A".into());
    let bios_ver =
        cmd::read_trimmed("/sys/class/dmi/id/bios_version").unwrap_or_else(|| "N/A".into());
    let bios_date =
        cmd::read_trimmed("/sys/class/dmi/id/bios_date").unwrap_or_else(|| "N/A".into());
    let kernel_ver = ctx.kernel_release();
    let kernel_display = if kernel_ver.is_empty() {
        "N/A"
    } else {
        kernel_ver
    };

    b.metric("os", json!(pretty_os));
    b.metric("vendor", json!(vendor));
    b.metric("product", json!(product));
    b.metric("bios", json!(format!("{} ({})", bios_ver, bios_date)));
    b.metric("kernel", json!(kernel_display));

    b.add_check(
        "platform_identity",
        "Identité OS & Matériel",
        Severity::Info,
        format!(
            "{} | {} {} | Noyau {}",
            pretty_os, vendor, product, kernel_display
        ),
        vec![
            format!("OS: {}", pretty_os),
            format!("Machine: {} {}", vendor, product),
            format!("BIOS/UEFI: {} ({})", bios_ver, bios_date),
            format!("Noyau: {}", kernel_display),
        ],
        None,
        vec!["platform".into()],
    );

    if let Some(uptime_raw) = cmd::read_trimmed("/proc/uptime") {
        let secs = uptime_raw
            .split_whitespace()
            .next()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(0.0);
        let days = (secs / 86400.0).floor() as u64;
        b.metric("uptime_seconds", json!(secs as u64));
        let sev = if days > 45 {
            Severity::Warn
        } else {
            Severity::Pass
        };
        b.add_check(
            "platform_uptime",
            "Temps de fonctionnement (Uptime)",
            sev,
            format!("Uptime actuel : {} jour(s) ({:.1} h)", days, secs / 3600.0),
            vec![format!("/proc/uptime = {}", uptime_raw)],
            if days > 45 {
                Some("Envisager un redémarrage pour appliquer les mises à jour noyau/microcode.".into())
            } else {
                None
            },
            vec!["uptime".into()],
        );
    }

    // Sonde Batterie & Alimentation (système uniquement, exclut périphériques HID/Bluetooth)
    collect_battery_health(&mut b);

    b.finish()
}

fn collect_battery_health(b: &mut ModuleBuilder) {
    let Ok(rd) = fs::read_dir("/sys/class/power_supply") else {
        return;
    };

    let mut batteries_ev = Vec::new();
    let mut worst_health: Option<u8> = None;
    let mut primary_cap: Option<u8> = None;
    let mut primary_cycles: Option<u64> = None;
    let mut primary_power_w: Option<f64> = None;

    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let kind = cmd::read_trimmed(p.join("type")).unwrap_or_default();
        if !kind.eq_ignore_ascii_case("battery") {
            continue;
        }
        // Ignore les batteries de périphériques externes (souris, claviers, casques)
        if cmd::read_trimmed(p.join("scope"))
            .is_some_and(|s| s.eq_ignore_ascii_case("device"))
        {
            continue;
        }

        let status = cmd::read_trimmed(p.join("status")).unwrap_or_else(|| "Inconnu".into());
        let cap = cmd::read_trimmed(p.join("capacity")).and_then(|v| v.parse::<u8>().ok());
        let cycles = cmd::read_trimmed(p.join("cycle_count"))
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&c| c > 0);

        let full_energy =
            cmd::read_trimmed(p.join("energy_full")).and_then(|v| v.parse::<u64>().ok());
        let design_energy =
            cmd::read_trimmed(p.join("energy_full_design")).and_then(|v| v.parse::<u64>().ok());
        let full_charge =
            cmd::read_trimmed(p.join("charge_full")).and_then(|v| v.parse::<u64>().ok());
        let design_charge =
            cmd::read_trimmed(p.join("charge_full_design")).and_then(|v| v.parse::<u64>().ok());

        let health = match (full_energy, design_energy, full_charge, design_charge) {
            (Some(f), Some(d), _, _) => compute_battery_health_pct(f, d),
            (_, _, Some(f), Some(d)) => compute_battery_health_pct(f, d),
            _ => None,
        };

        let power_w = cmd::read_trimmed(p.join("power_now"))
            .and_then(|v| v.parse::<f64>().ok())
            .map(|uw| uw.abs() / 1_000_000.0)
            .or_else(|| {
                let ua = cmd::read_trimmed(p.join("current_now"))?
                    .parse::<f64>()
                    .ok()?
                    .abs();
                let uv = cmd::read_trimmed(p.join("voltage_now"))?
                    .parse::<f64>()
                    .ok()?
                    .abs();
                Some((ua * uv) / 1_000_000_000_000.0)
            });

        if let Some(h) = health {
            worst_health = Some(worst_health.map_or(h, |cur| cur.min(h)));
        }
        if primary_cap.is_none() {
            primary_cap = cap;
            primary_cycles = cycles;
            primary_power_w = power_w;
        }

        let mut parts = vec![format!("{} ({})", name, status)];
        if let Some(c) = cap {
            parts.push(format!("charge={}%", c));
        }
        if let Some(h) = health {
            parts.push(format!("santé={}%", h));
        }
        if let Some(cy) = cycles {
            parts.push(format!("cycles={}", cy));
        }
        if let Some(w) = power_w {
            parts.push(format!("puissance={:.1}W", w));
        }
        batteries_ev.push(parts.join(" | "));
    }

    if batteries_ev.is_empty() {
        return;
    }

    if let Some(h) = worst_health {
        b.metric("battery_health_pct", json!(h));
    }
    if let Some(c) = primary_cap {
        b.metric("battery_capacity_pct", json!(c));
    }
    if let Some(cy) = primary_cycles {
        b.metric("battery_cycles", json!(cy));
    }
    if let Some(w) = primary_power_w {
        b.metric("battery_power_w", json!((w * 10.0).round() / 10.0));
    }

    let sev = match worst_health {
        Some(h) if h < 50 => Severity::Crit,
        Some(h) if h < 75 => Severity::Warn,
        _ => Severity::Pass,
    };
    let summary = match (worst_health, primary_cap) {
        (Some(h), Some(c)) => format!("Santé batterie : {}% (charge actuelle : {}%)", h, c),
        (Some(h), None) => format!("Santé batterie : {}%", h),
        (None, Some(c)) => format!("Batterie détectée (charge : {}%, usure non exposée)", c),
        (None, None) => "Batterie système détectée".to_string(),
    };

    b.add_check(
        "platform_battery",
        "Santé Batterie & Alimentation",
        sev,
        summary,
        batteries_ev,
        if matches!(sev, Severity::Warn | Severity::Crit) {
            Some("Batterie usée : limiter la charge à 80 % (TLP/EC) ou envisager un remplacement.".into())
        } else {
            None
        },
        vec!["platform".into(), "battery".into(), "power".into()],
    );
}

// ============================================================================
// Module 2 : boot — UEFI, Secure Boot (efivarfs), TPM 2.0, Lockdown, /boot/efi, Noyau
// ============================================================================

pub fn run_boot_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Boot, ctx);

    let is_uefi = Path::new("/sys/firmware/efi").exists();
    b.metric("uefi", json!(is_uefi));
    b.add_check(
        "boot_mode",
        "Mode de démarrage UEFI/BIOS",
        if is_uefi { Severity::Pass } else { Severity::Info },
        if is_uefi {
            "Démarrage en mode UEFI natif"
        } else {
            "Démarrage en mode BIOS Legacy"
        },
        vec![format!("/sys/firmware/efi exists = {}", is_uefi)],
        None,
        vec!["boot".into()],
    );

    // 1. Secure Boot : lecture directe efivarfs (0 processus), fallback mokutil
    let kernel_ver = ctx.kernel_release();
    if is_uefi {
        let sb_result = read_efivar_secure_boot().or_else(|| {
            ctx.run_cmd("mokutil", &["--sb-state"], 3)
                .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
                .map(|o| {
                    let txt = o.stdout.trim().to_string();
                    let en = txt.to_ascii_lowercase().contains("enabled");
                    (en, txt)
                })
        });

        if let Some((enabled, source_ev)) = sb_result {
            b.metric("secure_boot", json!(enabled));
            let mut tags = vec!["secure_boot".into()];
            if kernel_ver.to_ascii_lowercase().contains("xanmod") {
                tags.push("xanmod".into());
            }
            b.add_check(
                if enabled {
                    "secure_boot_enabled"
                } else {
                    "secure_boot_disabled"
                },
                "État Secure Boot",
                if enabled { Severity::Pass } else { Severity::Warn },
                if enabled {
                    "Secure Boot actif"
                } else {
                    "Secure Boot désactivé"
                },
                vec![source_ev, format!("kernel={}", kernel_ver)],
                if enabled {
                    None
                } else {
                    Some("Activer Secure Boot ou signer les modules tiers via MOK si compatible avec le noyau.".into())
                },
                tags,
            );
        } else {
            b.add_skipped(
                "secure_boot_check",
                "État Secure Boot",
                "efivarfs illisible et mokutil indisponible",
            );
        }
    }

    // 2. Détection TPM 2.0 (/sys/class/tpm/tpm0)
    let tpm_major = cmd::read_trimmed("/sys/class/tpm/tpm0/tpm_version_major");
    let tpm_present = tpm_major.is_some()
        || Path::new("/dev/tpmrm0").exists()
        || Path::new("/dev/tpm0").exists();
    let tpm_label = match tpm_major.as_deref() {
        Some("2") => "2.0",
        Some("1") => "1.2",
        Some(other) if !other.is_empty() => other,
        _ if tpm_present => "détecté (version inconnue)",
        _ => "absent",
    };
    b.metric("tpm_version", json!(tpm_label));
    b.add_check(
        "boot_tpm",
        "Module de Plateforme Sécurisée (TPM)",
        if tpm_label == "2.0" {
            Severity::Pass
        } else {
            Severity::Info
        },
        if tpm_present {
            format!("TPM {} détecté", tpm_label)
        } else {
            "Aucun module TPM actif exposé par le firmware".to_string()
        },
        vec![format!("tpm_version={}", tpm_label)],
        None,
        vec!["boot".into(), "security".into(), "tpm".into()],
    );

    // 3. Kernel Lockdown (/sys/kernel/security/lockdown)
    if let Some(raw_ld) = cmd::read_trimmed("/sys/kernel/security/lockdown") {
        let mode = parse_bracketed_option(&raw_ld).unwrap_or_else(|| raw_ld.clone());
        b.metric("kernel_lockdown", json!(mode));
        let is_locked = mode == "integrity" || mode == "confidentiality";
        b.add_check(
            "boot_lockdown",
            "Mode Kernel Lockdown",
            if is_locked {
                Severity::Pass
            } else {
                Severity::Info
            },
            format!("Kernel Lockdown : {}", mode),
            vec![format!("/sys/kernel/security/lockdown = {}", raw_ld)],
            None,
            vec!["boot".into(), "security".into(), "kernel".into()],
        );
    }

    // 4. Espace libre de la partition EFI (/boot/efi, /efi, /boot/EFI)
    if is_uefi {
        let mut esp_reported = false;
        for cand in ["/boot/efi", "/efi", "/boot"] {
            if !Path::new(cand).is_dir() {
                continue;
            }
            if cand == "/boot" && !Path::new("/boot/EFI").is_dir() {
                continue;
            }
            if let Some(out) = ctx.run_cmd("df", &["-B1", "-P", "-T", cand], 3) {
                if !out.timed_out && !out.cancelled && out.exit_code == 0 {
                    if let Some(line) = out.stdout.lines().nth(1) {
                        let cols: Vec<&str> = line.split_whitespace().collect();
                        if cols.len() >= 7 {
                            let fstype = cols[1];
                            let mount = cols[6..].join(" ");
                            if mount == cand && matches!(fstype, "vfat" | "fat32" | "msdos") {
                                let total = cols[2].parse::<u64>().unwrap_or(0);
                                let used = cols[3].parse::<u64>().unwrap_or(0);
                                let avail = cols[4].parse::<u64>().unwrap_or(0);
                                let pct = used.saturating_mul(100).checked_div(total).unwrap_or(0);
                                let avail_mib = avail / (1024 * 1024);
                                b.metric("efi_mount", json!(cand));
                                b.metric("efi_used_pct", json!(pct));
                                b.metric("efi_avail_mib", json!(avail_mib));
                                let sev = if pct >= 95 || avail_mib < 10 {
                                    Severity::Crit
                                } else if pct >= 85 || avail_mib < 25 {
                                    Severity::Warn
                                } else {
                                    Severity::Pass
                                };
                                b.add_check(
                                    "boot_efi_space",
                                    format!("Espace Partition EFI ({})", cand),
                                    sev,
                                    format!(
                                        "{} utilisé à {}% ({} MiB libres / {} MiB)",
                                        cand,
                                        pct,
                                        avail_mib,
                                        total / (1024 * 1024)
                                    ),
                                    vec![line.to_string()],
                                    if sev != Severity::Pass {
                                        Some("Libérer d'anciens chargeurs inutilisés dans EFI/ pour éviter les échecs de mise à jour GRUB/firmware.".into())
                                    } else {
                                        None
                                    },
                                    vec!["boot".into(), "efi".into()],
                                );
                                esp_reported = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
        if !esp_reported {
            b.add_skipped(
                "boot_efi_space",
                "Espace Partition EFI",
                "Aucune partition ESP montée détectée (/boot/efi, /efi, /boot)",
            );
        }
    }

    // 5. Comparaison noyau actif vs dernier vmlinuz-* installé dans /boot
    if !kernel_ver.is_empty() {
        if let Ok(rd) = fs::read_dir("/boot") {
            let mut installed: Vec<String> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter_map(|n| n.strip_prefix("vmlinuz-").map(|v| v.to_string()))
                .collect();
            if !installed.is_empty() {
                installed.sort_by(|a, b| compare_kernel_versions(b, a));
                let running_flavor = kernel_flavor(kernel_ver);
                let newest_same_flavor = installed
                    .iter()
                    .find(|v| kernel_flavor(v) == running_flavor);
                let newest_any = installed.first();

                if let Some(best_same) = newest_same_flavor {
                    if compare_kernel_versions(best_same, kernel_ver) == Ordering::Greater {
                        b.add_check(
                            "boot_kernel_sync",
                            "Synchronisation Noyau Actif vs /boot",
                            Severity::Warn,
                            format!(
                                "Noyau plus récent installé ({}) que le noyau actif ({})",
                                best_same, kernel_ver
                            ),
                            vec![
                                format!("actif={}", kernel_ver),
                                format!("dernier_installé={}", best_same),
                            ],
                            Some("Redémarrer pour charger le dernier noyau installé.".into()),
                            vec!["boot".into(), "kernel".into()],
                        );
                    } else {
                        let note = match newest_any {
                            Some(top)
                                if top != best_same
                                    && compare_kernel_versions(top, kernel_ver)
                                        == Ordering::Greater =>
                            {
                                format!(
                                    "Noyau actif à jour pour sa branche ({}) — autre variante plus récente présente ({})",
                                    kernel_ver, top
                                )
                            }
                            _ => format!("Noyau actif aligné avec le dernier installé ({})", kernel_ver),
                        };
                        b.add_check(
                            "boot_kernel_sync",
                            "Synchronisation Noyau Actif vs /boot",
                            Severity::Pass,
                            note,
                            vec![format!("actif={}", kernel_ver)],
                            None,
                            vec!["boot".into(), "kernel".into()],
                        );
                    }
                }
            }
        }
    }

    // 6. Temps de démarrage via systemd-analyze
    if let Some(out) = ctx.run_cmd("systemd-analyze", &["time"], 5) {
        if !out.timed_out && !out.cancelled && out.exit_code == 0 {
            let line = out.stdout.lines().next().unwrap_or("").trim().to_string();
            b.metric("boot_time_summary", json!(line));
            b.add_check(
                "boot_duration",
                "Durée de démarrage Systemd",
                Severity::Info,
                line.clone(),
                vec![line],
                None,
                vec!["boot".into(), "performance".into()],
            );
        }
    }

    if let Some(out) = ctx.run_cmd("systemd-analyze", &["blame", "--no-pager"], 5) {
        if !out.timed_out && !out.cancelled && out.exit_code == 0 {
            let top_blame: Vec<serde_json::Value> = parse_systemd_blame_top(&out.stdout, 3)
                .into_iter()
                .map(|(unit, duration)| json!({ "unit": unit, "duration": duration }))
                .collect();
            if !top_blame.is_empty() {
                b.metric("boot_top_blame", json!(top_blame));
            }
        }
    }

    let (grub_timeout, grub_timeout_style) = read_grub_timeout_config();
    if let Some(timeout) = grub_timeout {
        b.metric("grub_timeout", json!(timeout));
    }
    if let Some(style) = grub_timeout_style {
        b.metric("grub_timeout_style", json!(style));
    }

    // 7. Paramètres noyau (/proc/cmdline)
    if let Some(cmdline) = cmd::read_trimmed("/proc/cmdline") {
        b.metric("cmdline", json!(cmdline));
        b.add_check(
            "boot_cmdline",
            "Paramètres noyau (/proc/cmdline)",
            Severity::Info,
            "Ligne de commande noyau collectée",
            vec![cmdline],
            None,
            vec!["boot".into(), "kernel".into()],
        );
    }

    b.finish()
}

// ============================================================================
// Module 3 : cpu — Charge, RAM, Swap disque vs ZRAM, Thermique (hwmon + fans),
//            Microcode, Vulnérabilités matérielles & Throttling
// ============================================================================

pub fn run_cpu_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Cpu, ctx);

    // 1. CPU info + microcode
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = cpuinfo
        .lines()
        .find_map(|l| l.strip_prefix("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "CPU inconnu".into());
    let microcode = cpuinfo
        .lines()
        .find_map(|l| l.strip_prefix("microcode"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string());
    let cores = cpuinfo
        .lines()
        .filter(|l| l.starts_with("processor"))
        .count()
        .max(1);
    b.metric("cpu_model", json!(model));
    b.metric("cpu_threads", json!(cores));
    if let Some(ref ucode) = microcode {
        b.metric("cpu_microcode", json!(ucode));
    }

    // 2. Load average
    let loadavg = cmd::read_trimmed("/proc/loadavg").unwrap_or_default();
    let load1 = loadavg
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0);
    let load_sev = if load1 > (cores as f64) * 1.5 {
        Severity::Warn
    } else {
        Severity::Pass
    };
    b.metric("load_1m", json!(load1));
    let mut load_ev = vec![format!("/proc/loadavg: {}", loadavg)];
    if let Some(ref ucode) = microcode {
        load_ev.push(format!("microcode: {}", ucode));
    }
    b.add_check(
        "cpu_load",
        "Charge CPU, Modèle & Microcode",
        load_sev,
        format!(
            "{} ({} threads{}) — load 1m: {:.2}",
            model,
            cores,
            microcode
                .as_deref()
                .map(|u| format!(", ucode {}", u))
                .unwrap_or_default(),
            load1
        ),
        load_ev,
        None,
        vec!["cpu".into()],
    );

    // 3. Mémoire RAM
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let get_kb = |key: &str| -> u64 {
        meminfo
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let mem_total = get_kb("MemTotal:");
    let mem_avail = get_kb("MemAvailable:");

    let ram_used_pct = mem_total
        .saturating_sub(mem_avail)
        .saturating_mul(100)
        .checked_div(mem_total)
        .unwrap_or(0);
    b.metric("ram_total_mib", json!(mem_total / 1024));
    b.metric("ram_used_pct", json!(ram_used_pct));

    let ram_sev = if ram_used_pct >= 92 {
        Severity::Crit
    } else if ram_used_pct >= 82 {
        Severity::Warn
    } else {
        Severity::Pass
    };
    b.add_check(
        "ram_usage",
        "Utilisation Mémoire RAM",
        ram_sev,
        format!(
            "RAM utilisée : {}% ({} MiB disponibles / {} MiB)",
            ram_used_pct,
            mem_avail / 1024,
            mem_total / 1024
        ),
        vec![format!(
            "MemTotal={} kB, MemAvailable={} kB",
            mem_total, mem_avail
        )],
        if ram_used_pct >= 82 {
            Some("Identifier les processus les plus gourmands ou activer ZRAM.".into())
        } else {
            None
        },
        vec!["memory".into()],
    );

    // 4. Séparation stricte ZRAM vs Swap disque (/proc/swaps mutualisé)
    let swaps_raw = ctx.proc_swaps();
    let swaps = parse_proc_swaps(swaps_raw);
    let has_zram = !swaps.zram_devices.is_empty();
    let has_disk_swap = !swaps.disk_devices.is_empty();
    b.metric("has_zram", json!(has_zram));
    if let Some(tot_pct) = swaps.total_used_pct() {
        b.metric("swap_used_pct", json!(tot_pct));
    }
    if let Some(z_pct) = swaps.zram_used_pct() {
        b.metric("zram_used_pct", json!(z_pct));
    }
    if let Some(d_pct) = swaps.disk_used_pct() {
        b.metric("disk_swap_used_pct", json!(d_pct));
    }

    let swap_evidence: Vec<String> = swaps_raw.lines().map(|s| s.to_string()).collect();
    if has_disk_swap {
        let disk_pct = swaps.disk_used_pct().unwrap_or(0);
        let zram_note = swaps
            .zram_used_pct()
            .map(|z| format!(" | ZRAM : {}%", z))
            .unwrap_or_default();
        let (id, sev, rem, tags) = if disk_pct >= 80 {
            (
                "swap_disk_usage_high",
                Severity::Crit,
                Some("Swap disque saturé : pression mémoire critique, libérer la RAM ou augmenter la mémoire.".into()),
                vec!["swap".into(), "disk_swap".into()],
            )
        } else if disk_pct >= 50 {
            (
                "swap_disk_usage_high",
                Severity::Warn,
                Some("Swap disque sollicité : vérifier les processus gourmands en RAM.".into()),
                vec!["swap".into(), "disk_swap".into()],
            )
        } else {
            (
                "swap_usage_ok",
                Severity::Pass,
                None,
                vec!["swap".into(), "disk_swap".into()],
            )
        };
        b.add_check(
            id,
            "Utilisation Swap Disque & ZRAM",
            sev,
            format!("Swap disque utilisé : {}%{}", disk_pct, zram_note),
            swap_evidence,
            rem,
            tags,
        );
    } else if has_zram {
        let z_pct = swaps.zram_used_pct().unwrap_or(0);
        if z_pct >= 90 {
            b.add_check(
                "swap_zram_saturated",
                "Saturation Swap ZRAM",
                Severity::Warn,
                format!(
                    "ZRAM saturé à {}% ({} / {} MiB) sans swap disque de secours",
                    z_pct,
                    swaps.zram_used_kb / 1024,
                    swaps.zram_total_kb / 1024
                ),
                swap_evidence,
                Some("Pression mémoire élevée : fermer des onglets/applications lourdes ou augmenter la taille ZRAM.".into()),
                vec!["swap".into(), "zram_saturated".into()],
            );
        } else {
            b.add_check(
                "swap_usage_ok",
                "Utilisation Swap ZRAM",
                Severity::Pass,
                format!(
                    "ZRAM compressé actif : {}% ({} / {} MiB, aucun swap disque)",
                    z_pct,
                    swaps.zram_used_kb / 1024,
                    swaps.zram_total_kb / 1024
                ),
                swap_evidence,
                None,
                vec!["swap".into(), "zram".into()],
            );
        }
    }

    // 5. Thermique unifiée (/sys/class/thermal + /sys/class/hwmon + ventilateurs)
    collect_unified_thermal(&mut b);

    // 6. Vulnérabilités matérielles CPU (/sys/devices/system/cpu/vulnerabilities/*)
    collect_cpu_vulnerabilities(&mut b);

    // 7. Compteurs de throttling thermique CPU
    collect_thermal_throttling(&mut b);

    if let Some(epp) = ctx.cpu_epp_dominant() {
        b.metric("cpu_epp_dominant", json!(epp));
    }
    if let Some(daemons) = ctx.power_daemons_active() {
        b.metric("power_daemons_active", json!(daemons));
    }

    b.finish()
}

fn collect_unified_thermal(b: &mut ModuleBuilder) {
    let mut max_temp_c = 0.0f64;
    let mut temp_sensors_count = 0usize;
    let mut thermal_ev = Vec::new();
    let mut fan_rpms: Vec<String> = Vec::new();

    if let Ok(entries) = fs::read_dir("/sys/class/thermal") {
        let mut dirs: Vec<_> = entries.flatten().collect();
        dirs.sort_by_key(|e| e.file_name());
        for entry in dirs {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("thermal_zone") {
                continue;
            }
            let ztype = cmd::read_trimmed(p.join("type")).unwrap_or_else(|| name.clone());
            if let Some(milli) = cmd::read_trimmed(p.join("temp")).and_then(|s| s.parse::<i64>().ok())
            {
                let c = (milli as f64) / 1000.0;
                if c > 0.0 && c < 140.0 {
                    temp_sensors_count += 1;
                    if c > max_temp_c {
                        max_temp_c = c;
                    }
                    thermal_ev.push(format!("zone/{}: {:.1}°C", ztype, c));
                }
            }
        }
    }

    // Capteurs hwmon (k10temp AMD Ryzen, coretemp, amdgpu, nvme, ventilateurs EC)
    if let Ok(hwmons) = fs::read_dir("/sys/class/hwmon") {
        let mut hdirs: Vec<_> = hwmons.flatten().collect();
        hdirs.sort_by_key(|e| e.file_name());
        for hdir in hdirs {
            let hp = hdir.path();
            let chip = cmd::read_trimmed(hp.join("name"))
                .unwrap_or_else(|| hdir.file_name().to_string_lossy().to_string());
            let Ok(files) = fs::read_dir(&hp) else {
                continue;
            };
            let mut fnames: Vec<String> = files
                .flatten()
                .map(|f| f.file_name().to_string_lossy().to_string())
                .collect();
            fnames.sort();
            for fname in fnames {
                if fname.starts_with("temp") && fname.ends_with("_input") {
                    if let Some(milli) =
                        cmd::read_trimmed(hp.join(&fname)).and_then(|s| s.parse::<i64>().ok())
                    {
                        let c = (milli as f64) / 1000.0;
                        if c > 0.0 && c < 140.0 {
                            temp_sensors_count += 1;
                            if c > max_temp_c {
                                max_temp_c = c;
                            }
                            let label_name = fname.replace("_input", "_label");
                            let lbl = cmd::read_trimmed(hp.join(label_name))
                                .unwrap_or_else(|| fname.trim_end_matches("_input").to_string());
                            thermal_ev.push(format!("hwmon/{} ({}): {:.1}°C", chip, lbl, c));
                        }
                    }
                } else if fname.starts_with("fan") && fname.ends_with("_input") {
                    if let Some(rpm) =
                        cmd::read_trimmed(hp.join(&fname)).and_then(|s| s.parse::<u32>().ok())
                    {
                        let label_name = fname.replace("_input", "_label");
                        let lbl = cmd::read_trimmed(hp.join(label_name))
                            .unwrap_or_else(|| fname.trim_end_matches("_input").to_string());
                        fan_rpms.push(format!("fan/{} ({}): {} RPM", chip, lbl, rpm));
                    }
                }
            }
        }
    }

    b.metric("temp_sensors_count", json!(temp_sensors_count));
    b.metric("fan_sensors_count", json!(fan_rpms.len()));
    if !fan_rpms.is_empty() {
        b.metric("fan_speeds", json!(fan_rpms));
        thermal_ev.extend(fan_rpms.clone());
    }

    if temp_sensors_count == 0 {
        b.add_skipped(
            "cpu_thermal",
            "Températures & Ventilateurs (thermal_zone + hwmon)",
            "Aucune sonde thermique exposée (VM, conteneur ou pilote absent)",
        );
        return;
    }

    b.metric("max_temp_c", json!((max_temp_c * 10.0).round() / 10.0));
    let therm_sev = if max_temp_c >= 90.0 {
        Severity::Crit
    } else if max_temp_c >= 80.0 {
        Severity::Warn
    } else {
        Severity::Pass
    };
    let fan_note = if fan_rpms.is_empty() {
        String::new()
    } else {
        format!(" | {} sonde(s) ventilateur", fan_rpms.len())
    };
    b.add_check(
        "cpu_thermal",
        "Températures & Ventilateurs (thermal_zone + hwmon)",
        therm_sev,
        format!("Température max relevée : {:.1}°C{}", max_temp_c, fan_note),
        thermal_ev,
        if max_temp_c >= 80.0 {
            Some("Vérifier la courbe ventilation, le dépoussiérage et la pâte thermique.".into())
        } else {
            None
        },
        vec!["thermal".into(), "hwmon".into()],
    );
}

fn collect_cpu_vulnerabilities(b: &mut ModuleBuilder) {
    let Ok(rd) = fs::read_dir("/sys/devices/system/cpu/vulnerabilities") else {
        return;
    };
    let mut raw_pairs: Vec<(String, String)> = Vec::new();
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if let Some(status) = cmd::read_trimmed(&p) {
            raw_pairs.push((name, status));
        }
    }
    if raw_pairs.is_empty() {
        return;
    }

    let refs: Vec<(&str, &str)> = raw_pairs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let (vuln, mitigated) = classify_cpu_vulnerabilities(&refs);
    b.metric("cpu_vulnerable_count", json!(vuln.len()));
    b.metric("cpu_mitigations_total", json!(raw_pairs.len()));

    let mut ev = vuln.clone();
    ev.extend(mitigated.into_iter().take(12));
    b.add_check(
        "cpu_vulnerabilities",
        "Mitigations Matérielles CPU (Spectre/Meltdown/MDS)",
        if vuln.is_empty() {
            Severity::Pass
        } else {
            Severity::Warn
        },
        if vuln.is_empty() {
            format!(
                "Toutes les vulnérabilités CPU connues sont mitigées ou non applicables ({} contrôles)",
                raw_pairs.len()
            )
        } else {
            format!(
                "{} vulnérabilité(s) CPU non mitigée(s) sur {}",
                vuln.len(),
                raw_pairs.len()
            )
        },
        ev,
        if vuln.is_empty() {
            None
        } else {
            Some("Mettre à jour intel-microcode / amd64-microcode et éviter mitigations=off dans GRUB.".into())
        },
        vec!["cpu".into(), "security".into()],
    );
}

fn collect_thermal_throttling(b: &mut ModuleBuilder) {
    let Ok(rd) = fs::read_dir("/sys/devices/system/cpu") else {
        return;
    };
    let mut core_events = 0u64;
    let mut pkg_max_events = 0u64;
    let mut found_sysfs = false;

    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("cpu") || !name[3..].chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let tt = entry.path().join("thermal_throttle");
        if !tt.is_dir() {
            continue;
        }
        found_sysfs = true;
        if let Some(c) =
            cmd::read_trimmed(tt.join("core_throttle_count")).and_then(|v| v.parse::<u64>().ok())
        {
            core_events = core_events.saturating_add(c);
        }
        if let Some(p) = cmd::read_trimmed(tt.join("package_throttle_count"))
            .and_then(|v| v.parse::<u64>().ok())
        {
            pkg_max_events = pkg_max_events.max(p);
        }
    }

    if !found_sysfs {
        return;
    }

    let total_throttle = core_events.saturating_add(pkg_max_events);
    b.metric("cpu_throttle_events", json!(total_throttle));
    b.add_check(
        "cpu_thermal_throttle",
        "Événements de Throttling Thermique CPU",
        if total_throttle > 0 {
            Severity::Warn
        } else {
            Severity::Pass
        },
        if total_throttle > 0 {
            format!(
                "Bridable thermique détecté sur ce boot (core={}, package={})",
                core_events, pkg_max_events
            )
        } else {
            "Aucun événement de throttling thermique CPU depuis le démarrage".to_string()
        },
        vec![
            format!("core_throttle_count_sum={}", core_events),
            format!("package_throttle_count_max={}", pkg_max_events),
        ],
        if total_throttle > 0 {
            Some("Améliorer la ventilation, dépoussiérer le radiateur ou vérifier le profil thermald/EC.".into())
        } else {
            None
        },
        vec!["cpu".into(), "thermal".into()],
    );
}

// ============================================================================
// Module 4 : gpu — Cartes graphiques (lspci mutualisé), DRI, VRAM & Vulkan ICD
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
struct GpuVramReading {
    label: String,
    used_mib: u64,
    total_mib: u64,
    busy_pct: Option<String>,
}

fn parse_nvidia_smi_vram_lines(stdout: &str) -> Vec<GpuVramReading> {
    let mut out = Vec::new();
    for (idx, line) in stdout.lines().enumerate() {
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(used_mib) = cols[1].parse::<u64>() else {
            continue;
        };
        let Ok(total_mib) = cols[2].parse::<u64>() else {
            continue;
        };
        if total_mib == 0 {
            continue;
        }
        let busy_pct = cols
            .get(3)
            .filter(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit()))
            .map(|s| (*s).to_string());
        out.push(GpuVramReading {
            label: format!("nvidia{} ({})", idx, cols[0]),
            used_mib,
            total_mib,
            busy_pct,
        });
    }
    out
}

fn pci_no_driver_check_id(dev_line: &str) -> String {
    let slot = dev_line.split_whitespace().next().unwrap_or("");
    let sanitized: String = slot
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    let trimmed = sanitized.trim_matches('_');
    if trimmed.is_empty() {
        "pci_no_driver".to_string()
    } else {
        format!("pci_no_driver_{}", trimmed)
    }
}

pub fn run_gpu_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Gpu, ctx);

    if let Some(lspci_out) = ctx.lspci_nnk() {
        let mut gpus = Vec::new();
        let lines: Vec<&str> = lspci_out.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if line.contains("VGA compatible controller")
                || line.contains("3D controller")
                || line.contains("Display controller")
            {
                gpus.push((*line).to_string());
                for next in lines.iter().skip(i + 1).take(3) {
                    if next.starts_with('\t') || next.starts_with(' ') {
                        gpus.push(next.trim().to_string());
                    } else {
                        break;
                    }
                }
            }
        }
        b.metric("gpu_lines", json!(gpus.len()));
        b.add_check(
            "gpu_devices",
            "GPU & Pilotes Noyau",
            if gpus.is_empty() {
                Severity::Warn
            } else {
                Severity::Pass
            },
            if gpus.is_empty() {
                "Aucun contrôleur VGA/3D détecté via lspci".into()
            } else {
                gpus.first().cloned().unwrap_or_default()
            },
            gpus,
            None,
            vec!["gpu".into()],
        );
    } else {
        b.add_skipped("gpu_devices", "GPU & Pilotes Noyau", "lspci non installé");
    }

    // Vérification accélération DRI (/dev/dri/renderD*)
    let render_nodes: Vec<String> = fs::read_dir("/dev/dri")
        .ok()
        .map(|rd| {
            let mut list: Vec<String> = rd
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|n| n.starts_with("renderD") || n.starts_with("card"))
                .collect();
            list.sort();
            list
        })
        .unwrap_or_default();
    b.add_check(
        "gpu_dri_nodes",
        "Nœuds DRM/DRI (/dev/dri)",
        if render_nodes.iter().any(|n| n.starts_with("renderD")) {
            Severity::Pass
        } else {
            Severity::Warn
        },
        format!("Nœuds détectés : {}", render_nodes.join(", ")),
        render_nodes,
        None,
        vec!["gpu".into(), "drm".into()],
    );

    // VRAM GPU dédiée (sysfs DRM/amdgpu + fallback nvidia-smi) & pilotes Vulkan ICD
    let mut vram_readings: Vec<GpuVramReading> = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/drm") {
        let mut cards: Vec<_> = rd.flatten().collect();
        cards.sort_by_key(|e| e.file_name());
        for entry in cards {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("card") || name.contains('-') {
                continue;
            }
            let dev_dir = entry.path().join("device");
            let total_b = cmd::read_trimmed(dev_dir.join("mem_info_vram_total"))
                .and_then(|v| v.parse::<u64>().ok());
            let used_b = cmd::read_trimmed(dev_dir.join("mem_info_vram_used"))
                .and_then(|v| v.parse::<u64>().ok());
            let busy_pct = cmd::read_trimmed(dev_dir.join("gpu_busy_percent"));

            if let Some(tot) = total_b {
                if tot > 0 {
                    vram_readings.push(GpuVramReading {
                        label: name,
                        used_mib: used_b.unwrap_or(0) / (1024 * 1024),
                        total_mib: tot / (1024 * 1024),
                        busy_pct,
                    });
                }
            }
        }
    }

    if cmd::command_exists("nvidia-smi") {
        if let Some(out) = ctx.run_cmd(
            "nvidia-smi",
            &[
                "--query-gpu=name,memory.used,memory.total,utilization.gpu",
                "--format=csv,noheader,nounits",
            ],
            3,
        ) {
            if !out.timed_out && !out.cancelled && out.exit_code == 0 {
                vram_readings.extend(parse_nvidia_smi_vram_lines(&out.stdout));
            }
        }
    }

    let mut vram_ev = Vec::new();
    let mut vram_high = false;
    let mut total_vram_mib = 0u64;
    let mut total_used_mib = 0u64;
    for (idx, r) in vram_readings.iter().enumerate() {
        let pct = r.used_mib.saturating_mul(100).checked_div(r.total_mib).unwrap_or(0);
        total_vram_mib = total_vram_mib.saturating_add(r.total_mib);
        total_used_mib = total_used_mib.saturating_add(r.used_mib);
        b.metric(format!("gpu_{}_vram_total_mib", idx), json!(r.total_mib));
        b.metric(format!("gpu_{}_vram_used_mib", idx), json!(r.used_mib));
        if pct >= 92 {
            vram_high = true;
        }
        let busy_note = r
            .busy_pct
            .as_deref()
            .map(|p| format!(" | charge={}%", p))
            .unwrap_or_default();
        vram_ev.push(format!(
            "{}: VRAM {} / {} MiB ({}%){}",
            r.label, r.used_mib, r.total_mib, pct, busy_note
        ));
    }
    if !vram_readings.is_empty() {
        b.metric("gpu_vram_cards_count", json!(vram_readings.len()));
        b.metric("gpu_vram_total_mib", json!(total_vram_mib));
        b.metric("gpu_vram_used_mib", json!(total_used_mib));
    }

    let mut vulkan_icds: Vec<String> = Vec::new();
    for icd_dir in ["/usr/share/vulkan/icd.d", "/etc/vulkan/icd.d"] {
        if let Ok(rd) = fs::read_dir(icd_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.ends_with(".json") && !vulkan_icds.contains(&n) {
                    vulkan_icds.push(n);
                }
            }
        }
    }
    vulkan_icds.sort();
    b.metric("vulkan_icds_count", json!(vulkan_icds.len()));
    let mut gpu_extra_ev = vram_ev.clone();
    if !vulkan_icds.is_empty() {
        gpu_extra_ev.push(format!("Vulkan ICDs : {}", vulkan_icds.join(", ")));
    }
    b.add_check(
        "gpu_vram_vulkan",
        "VRAM GPU & Pile Vulkan",
        if vram_high {
            Severity::Warn
        } else if !vulkan_icds.is_empty() {
            Severity::Pass
        } else {
            Severity::Info
        },
        if !vram_ev.is_empty() {
            format!(
                "{} | {} pilote(s) Vulkan ICD",
                vram_ev.join(" ; "),
                vulkan_icds.len()
            )
        } else {
            format!(
                "VRAM dédiée non exposée (iGPU ou pilote sans métrique sysfs) | {} pilote(s) Vulkan ICD",
                vulkan_icds.len()
            )
        },
        gpu_extra_ev,
        if vram_high {
            Some("VRAM presque saturée : fermer les applications 3D/LLM GPU inactives.".into())
        } else {
            None
        },
        vec!["gpu".into(), "vulkan".into()],
    );

    b.finish()
}

// ============================================================================
// Module 5 : peripherals — PCI (filtrage natif classes hex), USB, Audio & RFKill
// ============================================================================

pub fn run_peripherals_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Peripherals, ctx);

    if let Some(lspci_out) = ctx.lspci_nnk() {
        let mut current_dev = String::new();
        let mut has_driver = false;
        let mut real_no_driver = Vec::new();
        let mut benign_no_driver = Vec::new();

        for line in lspci_out.lines() {
            if !line.starts_with('\t') && !line.starts_with(' ') {
                if !current_dev.is_empty() && !has_driver {
                    if is_driverless_pci_class_benign(&current_dev) {
                        benign_no_driver.push(current_dev.clone());
                    } else {
                        real_no_driver.push(current_dev.clone());
                    }
                }
                current_dev = line.to_string();
                has_driver = false;
            } else if line.contains("Kernel driver in use:") {
                has_driver = true;
            }
        }
        if !current_dev.is_empty() && !has_driver {
            if is_driverless_pci_class_benign(&current_dev) {
                benign_no_driver.push(current_dev);
            } else {
                real_no_driver.push(current_dev);
            }
        }

        b.metric("pci_benign_no_driver_count", json!(benign_no_driver.len()));
        b.metric("pci_missing_driver_count", json!(real_no_driver.len()));

        if real_no_driver.is_empty() {
            b.add_check(
                "pci_drivers_ok",
                "Pilotes PCI (Filtrage Classes Hexadécimales)",
                Severity::Pass,
                format!(
                    "Tous les périphériques PCI fonctionnels disposent d'un pilote actif ({} pont(s)/SMBus/SPI sans pilote attendu)",
                    benign_no_driver.len()
                ),
                benign_no_driver.into_iter().take(10).collect(),
                None,
                vec!["pci".into()],
            );
        } else {
            for dev in real_no_driver {
                let check_id = pci_no_driver_check_id(&dev);
                b.add_check(
                    check_id,
                    "Périphérique PCI sans pilote actif",
                    Severity::Warn,
                    dev.clone(),
                    vec![dev],
                    Some("Vérifier si un module noyau ou firmware (linux-firmware / DKMS) manque pour ce périphérique.".into()),
                    vec!["pci".into()],
                );
            }
        }
    } else {
        b.add_skipped("pci_drivers", "Pilotes PCI", "lspci non installé");
    }

    if let Some(out) = ctx.run_cmd("lsusb", &[], 4) {
        if !out.timed_out && !out.cancelled {
            let usb_list: Vec<String> = out.stdout.lines().map(|l| l.to_string()).collect();
            b.metric("usb_count", json!(usb_list.len()));
            b.add_check(
                "usb_inventory",
                "Inventaire Périphériques USB",
                Severity::Info,
                format!("{} périphérique(s) USB détecté(s)", usb_list.len()),
                usb_list,
                None,
                vec!["usb".into()],
            );
        }
    }

    // Inventaire Audio ALSA & pile PipeWire / PulseAudio
    let mut audio_ev = Vec::new();
    if let Ok(cards) = fs::read_to_string("/proc/asound/cards") {
        for line in cards.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                audio_ev.push(trimmed.to_string());
            }
        }
    }
    let has_pipewire = ctx
        .run_cmd("pgrep", &["-x", "pipewire"], 2)
        .is_some_and(|o| o.exit_code == 0);
    let has_pulse = ctx
        .run_cmd("pgrep", &["-x", "pulseaudio"], 2)
        .is_some_and(|o| o.exit_code == 0);
    let audio_stack = if has_pipewire {
        "PipeWire actif"
    } else if has_pulse {
        "PulseAudio actif"
    } else {
        "ALSA uniquement / serveur audio inactif"
    };
    b.metric("audio_cards_count", json!(audio_ev.len()));
    b.metric("audio_stack", json!(audio_stack));
    b.add_check(
        "peripherals_audio",
        "Cartes Audio & Pile Sonore (ALSA / PipeWire)",
        if audio_ev.is_empty() {
            Severity::Info
        } else {
            Severity::Pass
        },
        format!("{} carte(s) ALSA — {}", audio_ev.len(), audio_stack),
        audio_ev,
        None,
        vec!["audio".into(), "peripherals".into()],
    );

    // État RFKill (Wi-Fi / Bluetooth soft/hard block — 100 % Rust sysfs)
    let mut rfkill_ev = Vec::new();
    let mut hard_blocked = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/rfkill") {
        let mut rdirs: Vec<_> = rd.flatten().collect();
        rdirs.sort_by_key(|e| e.file_name());
        for entry in rdirs {
            let p = entry.path();
            let name = cmd::read_trimmed(p.join("name"))
                .unwrap_or_else(|| entry.file_name().to_string_lossy().to_string());
            let rtype = cmd::read_trimmed(p.join("type")).unwrap_or_else(|| "radio".into());
            let soft = cmd::read_trimmed(p.join("soft")).unwrap_or_else(|| "0".into());
            let hard = cmd::read_trimmed(p.join("hard")).unwrap_or_else(|| "0".into());
            let desc = format!("{} ({}): soft={}, hard={}", name, rtype, soft, hard);
            if hard == "1" {
                hard_blocked.push(desc.clone());
            }
            rfkill_ev.push(desc);
        }
    }
    if !rfkill_ev.is_empty() {
        b.metric("rfkill_hard_blocked", json!(hard_blocked.len()));
        b.add_check(
            "peripherals_rfkill",
            "État Radio Wi-Fi / Bluetooth (RFKill)",
            if hard_blocked.is_empty() {
                Severity::Pass
            } else {
                Severity::Warn
            },
            if hard_blocked.is_empty() {
                format!(
                    "{} interface(s) radio détectée(s), aucun blocage matériel",
                    rfkill_ev.len()
                )
            } else {
                format!(
                    "{} interface(s) radio bloquée(s) matériellement (Hard-Block)",
                    hard_blocked.len()
                )
            },
            rfkill_ev,
            if hard_blocked.is_empty() {
                None
            } else {
                Some("Vérifier l'interrupteur/touche clavier avion ou le BIOS UEFI.".into())
            },
            vec!["peripherals".into(), "rfkill".into()],
        );
    }

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_swaps_separates_zram_and_disk_swap() {
        let sample = "\
Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n\
/dev/zram0                              partition\t4194300\t\t3145725\t\t100\n\
/swapfile                               file\t\t2097148\t\t1258288\t\t-2\n";
        let stats = parse_proc_swaps(sample);
        assert_eq!(stats.zram_devices, vec!["/dev/zram0"]);
        assert_eq!(stats.disk_devices, vec!["/swapfile"]);
        assert_eq!(stats.zram_used_pct(), Some(75));
        assert_eq!(stats.disk_used_pct(), Some(59));
    }

    #[test]
    fn efivar_secure_boot_and_lockdown_parsers_work() {
        assert_eq!(parse_efivar_secure_boot(&[6, 0, 0, 0, 1]), Some(true));
        assert_eq!(parse_efivar_secure_boot(&[6, 0, 0, 0, 0]), Some(false));
        assert_eq!(parse_efivar_secure_boot(&[6, 0, 0]), None);
        assert_eq!(
            parse_bracketed_option("none [integrity] confidentiality").as_deref(),
            Some("integrity")
        );
        assert_eq!(compute_battery_health_pct(36_000_000, 45_000_000), Some(80));
    }

    #[test]
    fn pci_hex_class_filter_excludes_bridges_and_flags_real_devices() {
        assert!(is_driverless_pci_class_benign(
            "00:1f.4 SMBus [0c05]: Intel Corporation Alder Lake PCH-N SMBus [8086:54a3]"
        ));
        assert!(is_driverless_pci_class_benign(
            "00:1f.5 Serial bus controller [0c80]: Intel Corporation SPI [8086:54a4]"
        ));
        assert!(is_driverless_pci_class_benign(
            "00:00.0 Host bridge [0600]: Intel Corporation Device [8086:461c]"
        ));
        assert!(is_driverless_pci_class_benign(
            "00:14.2 RAM memory [0500]: Intel Corporation Shared SRAM [8086:54ef]"
        ));
        assert!(!is_driverless_pci_class_benign(
            "01:00.0 Network controller [0280]: Intel Corporation Wi-Fi 6 [8086:2725]"
        ));
        assert!(!is_driverless_pci_class_benign(
            "00:02.0 VGA compatible controller [0300]: Intel Corporation [UHD Graphics] [8086:46d0]"
        ));
    }

    #[test]
    fn cpu_vulnerabilities_and_kernel_version_compare() {
        let (vuln, ok) = classify_cpu_vulnerabilities(&[
            ("spectre_v2", "Mitigation: Enhanced / Automatic IBRS"),
            ("downfall", "Vulnerable: Clear CPU buffers attempted, no microcode"),
            ("meltdown", "Not affected"),
        ]);
        assert_eq!(vuln.len(), 1);
        assert!(vuln[0].starts_with("downfall:"));
        assert_eq!(ok.len(), 2);

        assert_eq!(
            compare_kernel_versions("7.3.10-x64v3-xanmod1", "7.3.2-x64v3-xanmod1"),
            Ordering::Greater
        );
        assert_eq!(
            compare_kernel_versions("6.8.0-51-generic", "6.8.0-50-generic"),
            Ordering::Greater
        );
        assert_eq!(
            compare_kernel_versions("6.12.0-rc1", "6.12.0"),
            Ordering::Less
        );
        assert_eq!(
            compare_kernel_versions("6.12.0-rc2", "6.12.0-rc10"),
            Ordering::Less
        );
        assert_eq!(
            compare_kernel_versions("6.12.0-rc1-generic", "6.12.0-1-generic"),
            Ordering::Less
        );
    }

    #[test]
    fn nvidia_smi_parser_and_pci_slot_id_work() {
        let smi = "NVIDIA GeForce RTX 4070, 1200, 12288, 15\n";
        let readings = parse_nvidia_smi_vram_lines(smi);
        assert_eq!(readings.len(), 1);
        assert_eq!(readings[0].used_mib, 1200);
        assert_eq!(readings[0].total_mib, 12288);
        assert_eq!(readings[0].busy_pct.as_deref(), Some("15"));

        assert_eq!(
            pci_no_driver_check_id("00:1f.4 SMBus [0c05]: Intel"),
            "pci_no_driver_00_1f_4"
        );
    }

    #[test]
    fn grub_timeout_and_systemd_blame_parsers_work() {
        let base = "GRUB_TIMEOUT=5 # default\nGRUB_TIMEOUT_STYLE=\"menu\"\n";
        let dropin = "export GRUB_TIMEOUT='0'\nGRUB_TIMEOUT_STYLE=hidden\n";
        assert_eq!(
            parse_grub_timeout_config(&[base, dropin]),
            (Some(0), Some("hidden".to_string()))
        );
        assert_eq!(
            parse_grub_timeout_config(&["GRUB_TIMEOUT=-1\n"]),
            (Some(-1), None)
        );

        let blame = "\
1min 2.345s NetworkManager-wait-online.service\n\
842ms systemd-udev-settle.service\n\
410ms plymouth-quit-wait.service\n\
120ms snapd.service\n\
invalid_single_token\n";
        let top3 = parse_systemd_blame_top(blame, 3);
        assert_eq!(
            top3,
            vec![
                (
                    "NetworkManager-wait-online.service".to_string(),
                    "1min 2.345s".to_string()
                ),
                (
                    "systemd-udev-settle.service".to_string(),
                    "842ms".to_string()
                ),
                (
                    "plymouth-quit-wait.service".to_string(),
                    "410ms".to_string()
                ),
            ]
        );
    }
}
