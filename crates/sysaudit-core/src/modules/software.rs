use super::ModuleBuilder;
use crate::cmd;
use crate::context::AuditContext;
use serde_json::json;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use sysaudit_protocol::{ModuleId, ModuleReport, Severity};

/// Module 18 : packages — Paquets cassés dpkg, inventaire DEB/Flatpak/Snap.
pub fn run_packages(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Packages, ctx);

    if cmd::command_exists("dpkg") {
        match ctx.run_cmd("dpkg", &["--audit"], 6) {
            Some(out) if !out.timed_out && !out.cancelled => {
                let broken: Vec<String> = out
                    .stdout
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| l.to_string())
                    .collect();
                if out.exit_code != 0 && broken.is_empty() {
                    b.add_skipped(
                        "packages_dpkg_audit",
                        "Intégrité Base DPKG",
                        "dpkg --audit en erreur",
                    );
                } else {
                    b.add_check(
                        "packages_dpkg_audit",
                        "Intégrité Base DPKG",
                        if broken.is_empty() {
                            Severity::Pass
                        } else {
                            Severity::Crit
                        },
                        if broken.is_empty() {
                            "Aucun paquet cassé ou semi-installé".into()
                        } else {
                            format!("{} anomalie(s) détectée(s) par dpkg --audit", broken.len())
                        },
                        broken.clone(),
                        if broken.is_empty() {
                            None
                        } else {
                            Some("Exécuter : sudo dpkg --configure -a && sudo apt -f install".into())
                        },
                        vec!["packages".into(), "apt".into()],
                    );
                }
            }
            Some(out) => {
                let reason = if out.cancelled {
                    "Vérification annulée"
                } else {
                    "dpkg --audit expiré (timeout)"
                };
                b.add_skipped("packages_dpkg_audit", "Intégrité Base DPKG", reason);
            }
            None => {
                b.add_skipped(
                    "packages_dpkg_audit",
                    "Intégrité Base DPKG",
                    "dpkg indisponible",
                );
            }
        }
    }

    if let Some(out) = ctx.run_cmd("dpkg-query", &["-f", "${binary:Package}\n", "-W"], 5) {
        if !out.timed_out && !out.cancelled && out.exit_code == 0 {
            let count = out.stdout.lines().count();
            b.metric("deb_packages_count", json!(count));
            b.add_check(
                "packages_deb_count",
                "Inventaire Paquets DEB",
                Severity::Info,
                format!("{} paquets DEB installés", count),
                vec![format!("count={}", count)],
                None,
                vec!["packages".into()],
            );
        }
    }

    b.finish()
}

/// Module 19 : apps — Flatpak, Snap, AppImage / binaires utilisateur.
pub fn run_apps(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Apps, ctx);

    if cmd::command_exists("flatpak") {
        match ctx.run_cmd(
            "flatpak",
            &["list", "--app", "--columns=application,version"],
            5,
        ) {
            Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                let apps: Vec<String> = out.stdout.lines().map(|l| l.to_string()).collect();
                b.metric("flatpak_apps", json!(apps.len()));
                b.add_check(
                    "apps_flatpak",
                    "Applications Flatpak",
                    Severity::Info,
                    format!("{} application(s) Flatpak installée(s)", apps.len()),
                    apps,
                    None,
                    vec!["apps".into(), "flatpak".into()],
                );
            }
            Some(out) => {
                let reason = if out.cancelled {
                    "Vérification annulée"
                } else if out.timed_out {
                    "flatpak list expiré (timeout)"
                } else {
                    "flatpak list en erreur"
                };
                b.add_skipped("apps_flatpak", "Applications Flatpak", reason);
            }
            None => {
                b.add_skipped("apps_flatpak", "Applications Flatpak", "flatpak indisponible");
            }
        }
    } else {
        b.add_skipped("apps_flatpak", "Applications Flatpak", "flatpak non installé");
    }

    if cmd::command_exists("snap") {
        match ctx.run_cmd("snap", &["list"], 5) {
            Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                let count = out.stdout.lines().skip(1).count();
                b.metric("snap_apps", json!(count));
                b.add_check(
                    "apps_snap",
                    "Applications Snap",
                    Severity::Info,
                    format!("{} paquet(s) Snap installé(s)", count),
                    out.stdout.lines().take(30).map(|l| l.to_string()).collect(),
                    None,
                    vec!["apps".into(), "snap".into()],
                );
            }
            Some(out) => {
                let reason = if out.cancelled {
                    "Vérification annulée"
                } else if out.timed_out {
                    "snap list expiré (timeout)"
                } else {
                    "snap list en erreur"
                };
                b.add_skipped("apps_snap", "Applications Snap", reason);
            }
            None => {}
        }
    }

    b.finish()
}

fn parse_sysctl_lines(content: &str) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().trim_start_matches('-').to_string();
            let val = v.trim().to_string();
            if !key.is_empty() {
                pairs.push((key, val));
            }
        }
    }
    pairs
}

fn normalize_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<&str>>().join(" ")
}

fn sysctl_key_to_proc_path(key: &str) -> Option<PathBuf> {
    let k = key.trim();
    if k.is_empty() || k.starts_with('/') {
        return None;
    }
    let first_dot = k.find('.');
    let first_slash = k.find('/');
    let slash_sep = match (first_dot, first_slash) {
        (Some(d), Some(s)) => s < d,
        (None, Some(_)) => true,
        _ => false,
    };

    let mut path = PathBuf::from("/proc/sys");
    if slash_sep {
        for seg in k.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return None;
            }
            path.push(seg);
        }
    } else {
        for seg in k.split('.') {
            if seg.is_empty() || seg == "." || seg == ".." {
                return None;
            }
            path.push(seg.replace('/', "."));
        }
    }
    Some(path)
}

fn parse_shell_assignment_value(rhs: &str) -> String {
    let mut out = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in rhs.trim_start().chars() {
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

fn split_grub_cmdline_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                cur.push(ch);
            }
        } else if in_double {
            match ch {
                '\\' => escaped = true,
                '"' => in_double = false,
                _ => cur.push(ch),
            }
        } else {
            match ch {
                '\\' => escaped = true,
                '\'' => in_single = true,
                '"' => in_double = true,
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        tokens.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(ch),
            }
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }

    tokens
        .into_iter()
        .filter(|tok| !tok.starts_with('$') && !tok.contains("${") && !tok.contains("$("))
        .collect()
}

fn extract_grub_default_tokens_from_sources(sources: &[&str]) -> Vec<String> {
    let mut current_val = String::new();
    for src in sources {
        for line in src.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let t_no_export = t.strip_prefix("export ").map(str::trim_start).unwrap_or(t);
            if let Some(rest) = t_no_export.strip_prefix("GRUB_CMDLINE_LINUX_DEFAULT=") {
                let parsed = parse_shell_assignment_value(rest);
                current_val = parsed
                    .replace("${GRUB_CMDLINE_LINUX_DEFAULT}", &current_val)
                    .replace("$GRUB_CMDLINE_LINUX_DEFAULT", &current_val);
            }
        }
    }
    split_grub_cmdline_tokens(&current_val)
}

#[allow(dead_code)]
fn extract_grub_default_tokens(grub_content: &str) -> Vec<String> {
    extract_grub_default_tokens_from_sources(&[grub_content])
}

fn systemd_unit_candidates(unit_name: &str) -> Vec<String> {
    let mut candidates = vec![unit_name.to_string()];
    if let Some((prefix, rest)) = unit_name.split_once('@') {
        if let Some(dot_idx) = rest.rfind('.') {
            let instance = &rest[..dot_idx];
            let suffix = &rest[dot_idx..];
            if !instance.is_empty() {
                candidates.push(format!("{}@{}", prefix, suffix));
            }
        }
    }
    candidates
}

fn unit_exists_anywhere(unit_name: &str) -> bool {
    let candidates = systemd_unit_candidates(unit_name);
    for dir in [
        "/etc/systemd/system",
        "/run/systemd/system",
        "/run/systemd/generator",
        "/run/systemd/generator.early",
        "/run/systemd/generator.late",
        "/run/systemd/transient",
        "/usr/lib/systemd/system",
        "/lib/systemd/system",
    ] {
        let dir_path = Path::new(dir);
        for cand in &candidates {
            if dir_path.join(cand).exists() {
                return true;
            }
        }
    }
    false
}

/// Module 20 : overrides — Lecture & analyse forensique des surcharges système
/// (/etc/sysctl.d, /etc/modprobe.d, /etc/systemd/system/*.d, /etc/udev/rules.d, /etc/default/grub).
pub fn run_overrides(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Overrides, ctx);

    // 1. Inventaire global trié
    let dirs = [
        "/etc/sysctl.d",
        "/etc/modprobe.d",
        "/etc/udev/rules.d",
        "/etc/systemd/system",
    ];
    let mut items = Vec::new();
    for dir in dirs {
        if let Ok(rd) = fs::read_dir(Path::new(dir)) {
            let mut local = Vec::new();
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if !name.starts_with('.') {
                    local.push(format!("{}/{}", dir, name));
                }
            }
            local.sort();
            items.extend(local);
        }
    }
    b.metric("local_overrides_count", json!(items.len()));
    b.add_check(
        "overrides_inventory",
        "Inventaire Surcharges Locales (/etc/{sysctl,modprobe,udev,systemd})",
        Severity::Info,
        format!("{} fichier(s)/unité(s) de configuration locale", items.len()),
        items,
        None,
        vec!["overrides".into()],
    );

    // 2. Analyse des surcharges sysctl (/etc/sysctl.d/*.conf & /etc/sysctl.conf)
    analyze_sysctl_overrides(&mut b);

    // 3. Analyse des surcharges modprobe (/etc/modprobe.d/*.conf)
    analyze_modprobe_overrides(&mut b);

    // 4. Analyse des drop-ins et unités systemd (/etc/systemd/system)
    analyze_systemd_overrides(&mut b);

    // 5. Analyse udev (/etc/udev/rules.d) & cohérence GRUB vs /proc/cmdline
    analyze_udev_and_grub(&mut b);

    b.finish()
}

fn is_net_iface_active_at(net_dir: &Path, iface: &str) -> bool {
    let iface_dir = net_dir.join(iface);
    if !iface_dir.exists() {
        return false;
    }
    if let Some(raw_flags) = cmd::read_trimmed(iface_dir.join("flags")) {
        let hex_str = raw_flags
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X");
        if let Ok(flags) = u32::from_str_radix(hex_str, 16) {
            return (flags & 0x1) != 0;
        }
    }
    cmd::read_trimmed(iface_dir.join("operstate"))
        .is_some_and(|s| !s.trim().eq_ignore_ascii_case("down"))
}

fn is_nordlynx_managed_sysctl_drift(key: &str, live_val: &str) -> bool {
    let norm_key = key.trim().replace('/', ".");
    let norm_live = normalize_ws(live_val);
    matches!(
        (norm_key.as_str(), norm_live.as_str()),
        ("net.core.rmem_max" | "net.core.wmem_max", "7500000")
            | ("net.ipv4.conf.all.rp_filter", "2")
            | (
                "net.ipv6.conf.all.disable_ipv6"
                    | "net.ipv6.conf.default.disable_ipv6"
                    | "net.ipv6.conf.lo.disable_ipv6",
                "1"
            )
    )
}

fn analyze_sysctl_overrides(b: &mut ModuleBuilder) {
    let mut conf_files: Vec<PathBuf> = Vec::new();
    let mut backup_files: Vec<String> = Vec::new();
    let mut seen_canon: HashSet<PathBuf> = HashSet::new();

    if let Ok(rd) = fs::read_dir("/etc/sysctl.d") {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.ends_with(".bak")
                || name.ends_with(".orig")
                || name.ends_with(".disabled")
                || name.ends_with('~')
            {
                backup_files.push(p.display().to_string());
            } else if name.ends_with(".conf") && p.is_file() {
                let canon = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if seen_canon.insert(canon) {
                    conf_files.push(p);
                }
            }
        }
    }
    let main_sysctl = PathBuf::from("/etc/sysctl.conf");
    if main_sysctl.is_file() {
        let canon = fs::canonicalize(&main_sysctl).unwrap_or_else(|_| main_sysctl.clone());
        if seen_canon.insert(canon) {
            conf_files.push(main_sysctl);
        }
    }

    let mut effective: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut conflicts: Vec<String> = Vec::new();
    let mut risky: Vec<String> = Vec::new();
    let mut drifts: Vec<String> = Vec::new();
    let mut vpn_drifts: Vec<String> = Vec::new();
    let mut active_lines: Vec<String> = Vec::new();
    let nordlynx_active = is_net_iface_active_at(Path::new("/sys/class/net"), "nordlynx");

    for path in &conf_files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let src_name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| path.display().to_string());

        for (key, val) in parse_sysctl_lines(&content) {
            if let Some((prev_src, prev_val)) = effective.get(&key) {
                if normalize_ws(prev_val) != normalize_ws(&val) {
                    conflicts.push(format!(
                        "CONFLIT {} : {}='{}' écrasé par {}='{}'",
                        key, prev_src, prev_val, src_name, val
                    ));
                }
            }
            effective.insert(key, (src_name.clone(), val));
        }
    }

    for (key, (src, configured)) in &effective {
        active_lines.push(format!("{} = {} ({})", key, configured, src));

        // Comparaison avec la valeur réelle active du noyau dans /proc/sys
        if let Some(proc_path) = sysctl_key_to_proc_path(key) {
            if let Some(live) = cmd::read_trimmed(&proc_path) {
                if normalize_ws(&live) != normalize_ws(configured) {
                    if nordlynx_active && is_nordlynx_managed_sysctl_drift(key, &live) {
                        vpn_drifts.push(format!(
                            "DÉRIVE VPN (nordlynx) {} : configuré='{}' ({}) != noyau actif='{}' [géré par NordVPN]",
                            key, configured, src, live
                        ));
                    } else {
                        drifts.push(format!(
                            "DÉRIVE {} : configuré='{}' ({}) != noyau actif='{}'",
                            key, configured, src, live
                        ));
                    }
                }
            }
        }

        // Détection de paramètres de sécurité affaiblis
        if key == "kernel.randomize_va_space" && configured != "2" {
            risky.push(format!("RISQUE {}={} ({}) — ASLR affaibli", key, configured, src));
        }
        if (key == "fs.protected_symlinks" || key == "fs.protected_hardlinks") && configured == "0"
        {
            risky.push(format!("RISQUE {}={} ({}) — protection FS désactivée", key, configured, src));
        }
        if key == "kernel.kptr_restrict" && configured == "0" {
            risky.push(format!("RISQUE {}={} ({}) — pointeurs noyau exposés", key, configured, src));
        }
    }

    b.metric("sysctl_active_keys", json!(effective.len()));
    b.metric("sysctl_conflicts", json!(conflicts.len()));
    b.metric("sysctl_drifts", json!(drifts.len()));
    b.metric("sysctl_vpn_drifts", json!(vpn_drifts.len()));
    b.metric("nordlynx_active", json!(nordlynx_active));

    let mut evidence = Vec::new();
    evidence.extend(risky.clone());
    evidence.extend(conflicts.clone());
    evidence.extend(drifts.clone());
    evidence.extend(vpn_drifts.clone());
    for bak in &backup_files {
        evidence.push(format!("BACKUP résiduel ignoré : {}", bak));
    }
    evidence.extend(active_lines);

    let only_vpn_drifts =
        risky.is_empty() && conflicts.is_empty() && drifts.is_empty() && !vpn_drifts.is_empty();

    let sev = if !risky.is_empty() {
        Severity::Crit
    } else if !conflicts.is_empty() || !drifts.is_empty() || only_vpn_drifts {
        Severity::Warn
    } else {
        Severity::Pass
    };

    let summary = if !risky.is_empty() {
        format!("{} réglage(s) sysctl à risque détecté(s)", risky.len())
    } else if !conflicts.is_empty() || !drifts.is_empty() {
        format!(
            "{} clé(s) sysctl actives : {} conflit(s), {} dérive(s) noyau",
            effective.len(),
            conflicts.len(),
            drifts.len()
        )
    } else if only_vpn_drifts {
        format!(
            "{} clé(s) sysctl actives : {} dérive(s) runtime gérée(s) par VPN (nordlynx)",
            effective.len(),
            vpn_drifts.len()
        )
    } else {
        format!(
            "{} surcharge(s) sysctl cohérente(s) avec le noyau actif ({} fichier(s) .bak)",
            effective.len(),
            backup_files.len()
        )
    };

    let mut tags = vec!["overrides".into(), "sysctl".into()];
    if only_vpn_drifts {
        tags.push("nordlynx_vpn_sysctl".into());
    }

    b.add_check(
        "overrides_sysctl_analysis",
        "Analyse Surcharges Sysctl (/etc/sysctl.d vs /proc/sys)",
        sev,
        summary,
        evidence,
        if !risky.is_empty() || !conflicts.is_empty() || !drifts.is_empty() {
            Some("Vérifier les doublons/dérives dans /etc/sysctl.d/ puis recharger : sudo sysctl --system".into())
        } else {
            None
        },
        tags,
    );
}

fn analyze_modprobe_overrides(b: &mut ModuleBuilder) {
    let loaded_modules: HashSet<String> = fs::read_to_string("/proc/modules")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(|m| m.replace('-', "_")))
        .collect();

    let mut blacklisted_but_loaded = Vec::new();
    let mut options_by_mod: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut directives = Vec::new();

    if let Ok(rd) = fs::read_dir("/etc/modprobe.d") {
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for p in files {
            if p.extension().and_then(|e| e.to_str()) != Some("conf") || !p.is_file() {
                continue;
            }
            let Ok(content) = fs::read_to_string(&p) else {
                continue;
            };
            let fname = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();
            for line in content.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let cols: Vec<&str> = t.split_whitespace().collect();
                if cols.len() >= 2 && cols[0] == "blacklist" {
                    let mod_norm = cols[1].replace('-', "_");
                    directives.push(format!("{}: {}", fname, t));
                    if loaded_modules.contains(&mod_norm) {
                        blacklisted_but_loaded.push(format!(
                            "ANOMALIE {} : module '{}' blacklisté dans {} mais chargé dans /proc/modules",
                            fname, cols[1], fname
                        ));
                    }
                } else if cols.len() >= 3 && cols[0] == "options" {
                    let mod_name = cols[1].replace('-', "_");
                    directives.push(format!("{}: {}", fname, t));
                    options_by_mod
                        .entry(mod_name)
                        .or_default()
                        .push(format!("{}: {}", fname, cols[2..].join(" ")));
                }
            }
        }
    }

    let mut dup_opts = Vec::new();
    for (m, defs) in &options_by_mod {
        if defs.len() > 1 {
            dup_opts.push(format!(
                "MULTI-OPTIONS module '{}' : {}",
                m,
                defs.join(" | ")
            ));
        }
    }

    let directives_count = directives.len();
    b.metric("modprobe_directives", json!(directives_count));
    let mut ev = Vec::new();
    ev.extend(blacklisted_but_loaded.clone());
    ev.extend(dup_opts.clone());
    ev.extend(directives);

    let sev = if !blacklisted_but_loaded.is_empty() {
        Severity::Warn
    } else if !dup_opts.is_empty() {
        Severity::Info
    } else {
        Severity::Pass
    };

    b.add_check(
        "overrides_modprobe_analysis",
        "Analyse Surcharges Noyau Modprobe (/etc/modprobe.d)",
        sev,
        if !blacklisted_but_loaded.is_empty() {
            format!(
                "{} module(s) blacklisté(s) mais toujours chargé(s)",
                blacklisted_but_loaded.len()
            )
        } else {
            format!(
                "{} directive(s) modprobe analysée(s) ({} multi-options)",
                directives_count,
                dup_opts.len()
            )
        },
        ev,
        if !blacklisted_but_loaded.is_empty() {
            Some("Régénérer l'initramfs (sudo update-initramfs -u) ou ajouter 'install <mod> /bin/true' si le blocage est voulu.".into())
        } else {
            None
        },
        vec!["overrides".into(), "modprobe".into(), "kernel".into()],
    );
}

fn analyze_systemd_overrides(b: &mut ModuleBuilder) {
    let mut dropins = Vec::new();
    let mut masked = Vec::new();
    let mut issues = Vec::new();

    if let Ok(rd) = fs::read_dir("/etc/systemd/system") {
        let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        entries.sort();
        for p in entries {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_default();

            if let Ok(target) = fs::read_link(&p) {
                if target == Path::new("/dev/null") {
                    masked.push(format!("MASKED : {} -> /dev/null", name));
                    continue;
                }
            }

            if p.is_dir() && name.ends_with(".d") {
                let target_unit = name.trim_end_matches(".d");
                if !target_unit.is_empty()
                    && (target_unit.ends_with(".service") || target_unit.ends_with(".timer"))
                    && !unit_exists_anywhere(target_unit)
                {
                    issues.push(format!(
                        "DROP-IN ORPHELIN : {} (unité '{}' introuvable)",
                        p.display(),
                        target_unit
                    ));
                }

                if let Ok(sub_rd) = fs::read_dir(&p) {
                    let mut sub_files: Vec<PathBuf> = sub_rd.flatten().map(|e| e.path()).collect();
                    sub_files.sort();
                    for cf in sub_files {
                        if cf.extension().and_then(|e| e.to_str()) != Some("conf") || !cf.is_file()
                        {
                            continue;
                        }
                        if let Ok(content) = fs::read_to_string(&cf) {
                            let active: Vec<&str> = content
                                .lines()
                                .map(|l| l.trim())
                                .filter(|l| {
                                    !l.is_empty() && !l.starts_with('#') && !l.starts_with(';')
                                })
                                .collect();
                            let has_section =
                                active.iter().any(|l| l.starts_with('[') && l.ends_with(']'));
                            if !active.is_empty() && !has_section {
                                issues.push(format!(
                                    "SYNTAXE DROP-IN : {} sans en-tête [Unit]/[Service]/[Timer]",
                                    cf.display()
                                ));
                            }
                            let preview = active
                                .iter()
                                .copied()
                                .take(5)
                                .collect::<Vec<&str>>()
                                .join(" ; ");
                            dropins.push(format!("{} -> {}", cf.display(), preview));
                        }
                    }
                }
            }
        }
    }

    b.metric("systemd_dropins_count", json!(dropins.len()));
    b.metric("systemd_masked_count", json!(masked.len()));

    let mut ev = Vec::new();
    ev.extend(issues.clone());
    ev.extend(masked.clone());
    ev.extend(dropins.clone());

    let sev = if issues.is_empty() {
        Severity::Pass
    } else {
        Severity::Warn
    };

    b.add_check(
        "overrides_systemd_dropins",
        "Analyse Drop-ins & Masques Systemd (/etc/systemd/system)",
        sev,
        if issues.is_empty() {
            format!(
                "{} drop-in(s) et {} unité(s) masquée(s) valides",
                dropins.len(),
                masked.len()
            )
        } else {
            format!("{} anomalie(s) dans les drop-ins systemd", issues.len())
        },
        ev,
        if issues.is_empty() {
            None
        } else {
            Some("Corriger ou supprimer les drop-ins orphelins/malformés puis exécuter : sudo systemctl daemon-reload".into())
        },
        vec!["overrides".into(), "systemd".into()],
    );
}

fn analyze_udev_and_grub(b: &mut ModuleBuilder) {
    // Udev rules: vérifier que les scripts RUN+= existent réellement
    let mut udev_issues = Vec::new();
    let mut udev_rules_count = 0usize;
    if let Ok(rd) = fs::read_dir("/etc/udev/rules.d") {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("rules") || !p.is_file() {
                continue;
            }
            udev_rules_count += 1;
            if let Ok(txt) = fs::read_to_string(&p) {
                for line in txt.lines() {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if let Some((_, after_run)) = t.split_once("RUN+=\"") {
                        if let Some((cmd_full, _)) = after_run.split_once('"') {
                            if let Some(bin) = cmd_full.split_whitespace().next() {
                                if bin.starts_with('/') && !Path::new(bin).exists() {
                                    udev_issues.push(format!(
                                        "UDEV BINAIRE MANQUANT : {} appelle '{}'",
                                        p.display(),
                                        bin
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // GRUB vs /proc/cmdline : vérifier si /etc/default/grub (+ grub.d/*.cfg) est synchronisé avec le boot actuel
    let mut grub_drift = Vec::new();
    let mut grub_info = Vec::new();
    if let (Ok(grub_txt), Some(cmdline)) = (
        fs::read_to_string("/etc/default/grub"),
        cmd::read_trimmed("/proc/cmdline"),
    ) {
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

        let grub_tokens = extract_grub_default_tokens_from_sources(&sources);
        let cmdline_tokens = split_grub_cmdline_tokens(&cmdline);
        let cmdline_set: HashSet<&str> = cmdline_tokens.iter().map(String::as_str).collect();
        grub_info.push(format!(
            "GRUB_CMDLINE_LINUX_DEFAULT=\"{}\"",
            grub_tokens.join(" ")
        ));
        for tok in &grub_tokens {
            if !cmdline_set.contains(tok.as_str()) {
                grub_drift.push(format!(
                    "PARAMÈTRE GRUB NON ACTIF : '{}' présent dans /etc/default/grub mais absent de /proc/cmdline",
                    tok
                ));
            }
        }
    }

    let mut ev = Vec::new();
    ev.extend(udev_issues.clone());
    ev.extend(grub_drift.clone());
    ev.extend(grub_info);

    let has_warn = !udev_issues.is_empty() || !grub_drift.is_empty();
    b.add_check(
        "overrides_udev_grub",
        "Cohérence Règles Udev & Paramètres GRUB (/etc/default/grub)",
        if has_warn {
            Severity::Warn
        } else {
            Severity::Pass
        },
        if has_warn {
            format!(
                "{} anomalie(s) udev, {} dérive(s) GRUB vs /proc/cmdline",
                udev_issues.len(),
                grub_drift.len()
            )
        } else {
            format!(
                "{} fichier(s) udev valide(s) et /etc/default/grub synchronisé avec /proc/cmdline",
                udev_rules_count
            )
        },
        ev,
        if has_warn {
            Some("Vérifier les scripts udev manquants ou exécuter 'sudo update-grub' puis redémarrer si /etc/default/grub a été modifié.".into())
        } else {
            None
        },
        vec!["overrides".into(), "udev".into(), "grub".into()],
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sysctl_and_grub_parsers_extract_overrides() {
        let sysctl = "# comment\nvm.swappiness = 150\n-net.ipv4.ip_forward = 0\n";
        let pairs = parse_sysctl_lines(sysctl);
        assert_eq!(pairs.len(), 2);
        assert_eq!(pairs[0], ("vm.swappiness".into(), "150".into()));
        assert_eq!(pairs[1], ("net.ipv4.ip_forward".into(), "0".into()));

        let grub = "GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash nowatchdog\"\n";
        let toks = extract_grub_default_tokens(grub);
        assert_eq!(toks, vec!["quiet", "splash", "nowatchdog"]);

        assert_eq!(
            sysctl_key_to_proc_path("net.ipv4.conf.eth0/100.rp_filter"),
            Some(PathBuf::from("/proc/sys/net/ipv4/conf/eth0.100/rp_filter"))
        );
        assert_eq!(
            sysctl_key_to_proc_path("net/ipv4/conf/eth0.100/rp_filter"),
            Some(PathBuf::from("/proc/sys/net/ipv4/conf/eth0.100/rp_filter"))
        );

        let cands = systemd_unit_candidates("getty@tty1.service");
        assert_eq!(cands, vec!["getty@tty1.service", "getty@.service"]);

        let grub_main = "GRUB_CMDLINE_LINUX_DEFAULT=\"quiet\" # comment\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash $vt_handoff acpi_osi='!Windows 2015'\"\n";
        let grub_dropin = "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT mitigations=auto\"\n";
        let merged = extract_grub_default_tokens_from_sources(&[grub_main, grub_dropin]);
        assert_eq!(
            merged,
            vec!["quiet", "splash", "acpi_osi=!Windows 2015", "mitigations=auto"]
        );
    }

    #[test]
    fn nordlynx_managed_sysctl_drift_matches_exact_vpn_values() {
        assert!(is_nordlynx_managed_sysctl_drift("net.core.rmem_max", "7500000"));
        assert!(is_nordlynx_managed_sysctl_drift("net/core/wmem_max", "7500000"));
        assert!(is_nordlynx_managed_sysctl_drift("net.ipv4.conf.all.rp_filter", "2"));
        assert!(is_nordlynx_managed_sysctl_drift("net.ipv6.conf.all.disable_ipv6", "1"));
        assert!(is_nordlynx_managed_sysctl_drift("net.ipv6.conf.default.disable_ipv6", "1"));
        assert!(is_nordlynx_managed_sysctl_drift("net.ipv6.conf.lo.disable_ipv6", "1"));

        assert!(!is_nordlynx_managed_sysctl_drift("net.core.rmem_max", "1000"));
        assert!(!is_nordlynx_managed_sysctl_drift("net.ipv4.conf.all.rp_filter", "0"));
        assert!(!is_nordlynx_managed_sysctl_drift("net.ipv6.conf.all.disable_ipv6", "0"));
        assert!(!is_nordlynx_managed_sysctl_drift("vm.swappiness", "10"));
    }
}
