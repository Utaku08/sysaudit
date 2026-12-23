use super::ModuleBuilder;
use crate::cmd;
use crate::context::AuditContext;
use serde_json::json;
use std::fs;
use sysaudit_protocol::{ModuleId, ModuleReport, Severity};

/// Bits critiques Linux (`include/linux/panic.h`) : M(4)=MCE, B(5)=bad-page, D(7)=OOPS/die, L(14)=softlockup.
const KERNEL_TAINT_CRITICAL_MASK: u64 = (1 << 4) | (1 << 5) | (1 << 7) | (1 << 14);

const TAINT_TABLE: [(u32, char, &str); 20] = [
    (0, 'P', "proprietary"),
    (1, 'F', "force-load"),
    (2, 'S', "out-of-spec"),
    (3, 'R', "force-unload"),
    (4, 'M', "MCE"),
    (5, 'B', "bad-page"),
    (6, 'U', "user"),
    (7, 'D', "OOPS/die"),
    (8, 'A', "acpi-override"),
    (9, 'W', "warning"),
    (10, 'C', "staging"),
    (11, 'I', "firmware-workaround"),
    (12, 'O', "out-of-tree"),
    (13, 'E', "unsigned"),
    (14, 'L', "softlockup"),
    (15, 'K', "livepatch"),
    (16, 'X', "aux"),
    (17, 'T', "randstruct"),
    (18, 'N', "in-kernel-test"),
    (19, 'J', "fwctl"),
];

fn decode_kernel_taint(taint: u64) -> (String, Vec<String>) {
    let mut letters = String::new();
    let mut labels = Vec::new();
    let mut covered_mask = 0_u64;

    for (bit, ch, name) in TAINT_TABLE {
        let mask = 1_u64 << bit;
        if (taint & mask) != 0 {
            covered_mask |= mask;
            letters.push(ch);
            labels.push(format!("{}({})", ch, name));
        }
    }

    let remaining = taint & !covered_mask;
    if remaining != 0 {
        for bit in 20..64_u32 {
            if (remaining & (1_u64 << bit)) != 0 {
                letters.push('?');
                labels.push(format!("bit{}", bit));
            }
        }
    }

    (letters, labels)
}

/// Module 6 : kernel — Taint noyau (distinction bénin vs critique), sysctl, PSI.
pub fn run_kernel(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Kernel, ctx);

    if let Some(taint_str) = cmd::read_trimmed("/proc/sys/kernel/tainted") {
        let taint = taint_str.parse::<u64>().unwrap_or(0);
        b.metric("kernel_taint", json!(taint));
        let is_critical = (taint & KERNEL_TAINT_CRITICAL_MASK) != 0;

        if taint == 0 {
            b.add_check(
                "kernel_clean",
                "Intégrité Noyau (Taint)",
                Severity::Pass,
                "Noyau non souillé (tainted = 0)",
                vec!["taint=0".into()],
                None,
                vec!["kernel".into()],
            );
        } else {
            let (letters, labels) = decode_kernel_taint(taint);
            b.metric("kernel_taint_flags", json!(letters));
            let mut tags = vec!["kernel".into()];
            if !is_critical {
                tags.push("taint_benign".into());
            }
            b.add_check(
                "kernel_tainted",
                "Drapeau Taint Noyau",
                if is_critical {
                    Severity::Crit
                } else {
                    Severity::Warn
                },
                format!(
                    "Noyau tainted={} [{}] ({})",
                    taint,
                    letters,
                    if is_critical {
                        "indicateur critique MCE/B/D/L"
                    } else {
                        "module tiers/expérimental ou non signé"
                    }
                ),
                vec![
                    format!("taint={}", taint),
                    format!("flags={} ({})", letters, labels.join(", ")),
                ],
                if is_critical {
                    Some("Inspecter dmesg -l err,crit,alert,emerg pour isoler l'erreur matérielle ou noyau.".into())
                } else {
                    None
                },
                tags,
            );
        }
    }

    // PSI (Pressure Stall Information) CPU/Mem/IO
    let mut psi_ev = Vec::new();
    for res in ["cpu", "memory", "io"] {
        if let Some(txt) = cmd::read_trimmed(format!("/proc/pressure/{}", res)) {
            if let Some(first) = txt.lines().next() {
                psi_ev.push(format!("{}: {}", res, first));
            }
        }
    }
    if !psi_ev.is_empty() {
        b.add_check(
            "kernel_psi",
            "Pressure Stall Information (PSI)",
            Severity::Info,
            "Métriques de contention noyau collectées",
            psi_ev,
            None,
            vec!["psi".into(), "performance".into()],
        );
    }

    b.finish()
}

fn classify_timedatectl_status(
    stdout: &str,
    external_ntp_active: bool,
) -> (bool, Severity, &'static str, Option<&'static str>) {
    let synced = stdout.contains("System clock synchronized: yes");
    let ntp_active = stdout.contains("NTP service: active");
    let ntp_na = stdout.contains("NTP service: n/a");

    if synced && ntp_active {
        (
            true,
            Severity::Pass,
            "Horloge système synchronisée via NTP",
            None,
        )
    } else if synced && (external_ntp_active || ntp_na) {
        (
            true,
            Severity::Pass,
            "Horloge système synchronisée (service NTP externe/noyau)",
            None,
        )
    } else if synced {
        (
            true,
            Severity::Warn,
            "Horloge synchronisée mais service NTP systemd inactif",
            Some("Vérifier le démon NTP actif (chrony/ntpd) ou activer : sudo timedatectl set-ntp true"),
        )
    } else {
        (
            false,
            Severity::Warn,
            "Horloge système non synchronisée",
            Some("Activer systemd-timesyncd ou chrony : sudo timedatectl set-ntp true"),
        )
    }
}

fn check_path_has_unsafe_entries(path_val: Option<&str>) -> Option<bool> {
    let p = path_val?;
    if p.is_empty() {
        return None;
    }
    Some(p.split(':').any(|seg| seg.is_empty() || seg == "."))
}

/// Module 7 : clock — Synchronisation NTP / timedatectl.
pub fn run_clock(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Clock, ctx);

    match ctx.run_cmd("timedatectl", &["status"], 4) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            let synced_raw = out.stdout.contains("System clock synchronized: yes");
            let ntp_active = out.stdout.contains("NTP service: active");
            let ntp_na = out.stdout.contains("NTP service: n/a");
            let external_ntp_active = if synced_raw && !ntp_active && !ntp_na {
                ctx.run_cmd(
                    "systemctl",
                    &["is-active", "chrony", "chronyd", "ntp", "ntpd", "ntpsec", "openntpd"],
                    2,
                )
                .is_some_and(|o| {
                    !o.timed_out
                        && !o.cancelled
                        && o.stdout.lines().any(|l| l.trim() == "active")
                })
            } else {
                false
            };

            let (synced, sev, summary, remediation) =
                classify_timedatectl_status(&out.stdout, external_ntp_active);
            b.metric("ntp_synced", json!(synced));
            b.add_check(
                "clock_ntp_sync",
                "Synchronisation Horloge NTP",
                sev,
                summary,
                out.stdout.lines().map(|l| l.trim().to_string()).collect(),
                remediation.map(str::to_string),
                vec!["clock".into(), "ntp".into()],
            );
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "timedatectl expiré (timeout)"
            } else {
                "timedatectl en erreur"
            };
            b.add_skipped("clock_ntp_sync", "Synchronisation Horloge NTP", reason);
        }
        None => {
            b.add_skipped(
                "clock_ntp_sync",
                "Synchronisation Horloge NTP",
                "timedatectl indisponible",
            );
        }
    }

    b.finish()
}

/// Module 8 : env — Session graphique (X11/Wayland), Desktop, Locale, PATH.
pub fn run_env(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Env, ctx);
    let session_env = ctx.session_env.as_ref();

    let session_type = session_env
        .and_then(|s| s.xdg_session_type.clone())
        .or_else(|| std::env::var("XDG_SESSION_TYPE").ok())
        .unwrap_or_else(|| "tty/root".into());
    let desktop = session_env
        .and_then(|s| s.xdg_current_desktop.clone())
        .or_else(|| std::env::var("XDG_CURRENT_DESKTOP").ok())
        .unwrap_or_else(|| "N/A".into());
    let shell = session_env
        .and_then(|s| s.shell.clone())
        .or_else(|| std::env::var("SHELL").ok())
        .unwrap_or_else(|| "N/A".into());
    let delegated_root = ctx.ran_as_root
        && session_env
            .and_then(|s| s.user.as_deref())
            .is_some_and(|u| !u.is_empty() && u != "root");
    let path_env = std::env::var("PATH").ok();
    let unsafe_path = check_path_has_unsafe_entries(path_env.as_deref());

    b.metric("session_type", json!(session_type));
    b.metric("desktop", json!(desktop));

    let sev = match unsafe_path {
        Some(true) => Severity::Warn,
        Some(false) => Severity::Pass,
        None => Severity::Info,
    };
    let path_ev = match unsafe_path {
        Some(flag) => format!("PATH_HAS_DOT={}", flag),
        None => "PATH_UNSET=true".to_string(),
    };

    b.add_check(
        "env_session",
        "Environnement de Session & PATH",
        sev,
        format!("Session={} | Bureau={} | Shell={}", session_type, desktop, shell),
        vec![
            format!("XDG_SESSION_TYPE={}", session_type),
            format!("XDG_CURRENT_DESKTOP={}", desktop),
            if delegated_root {
                "PATH_SCOPE=root (privd)".to_string()
            } else {
                "PATH_SCOPE=session".to_string()
            },
            path_ev,
        ],
        if unsafe_path == Some(true) {
            Some("Retirer '.' ou les entrées vides de la variable PATH.".into())
        } else {
            None
        },
        vec!["env".into()],
    );

    b.finish()
}

/// Module 9 : services — Unités systemd en échec & état global.
pub fn run_services(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Services, ctx);

    match ctx.run_cmd(
        "systemctl",
        &["--failed", "--no-legend", "--no-pager", "--plain"],
        5,
    ) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            let failed: Vec<String> = out
                .stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            b.metric("failed_units_count", json!(failed.len()));
            b.add_check(
                "systemd_failed_units",
                "Unités Systemd en échec",
                if failed.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Crit
                },
                if failed.is_empty() {
                    "Aucune unité systemd en échec".into()
                } else {
                    format!("{} unité(s) systemd en échec", failed.len())
                },
                failed.clone(),
                if failed.is_empty() {
                    None
                } else {
                    Some("Inspecter les journaux avec : journalctl -u <service> -b --no-pager".into())
                },
                vec!["systemd".into(), "services".into()],
            );
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "systemctl --failed expiré (timeout)"
            } else {
                "systemctl --failed en erreur"
            };
            b.add_skipped("systemd_failed_units", "Unités Systemd en échec", reason);
        }
        None => {
            b.add_skipped(
                "systemd_failed_units",
                "Unités Systemd en échec",
                "systemctl indisponible",
            );
        }
    }

    b.finish()
}

/// Module 10 : boost — Gouverneur CPU, swappiness, I/O scheduler, ZRAM/tmpfs.
pub fn run_boost(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Boost, ctx);

    let governor = cmd::read_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .unwrap_or_else(|| "N/A".into());
    let swappiness = cmd::read_trimmed("/proc/sys/vm/swappiness").unwrap_or_else(|| "N/A".into());
    let thp = cmd::read_trimmed("/sys/kernel/mm/transparent_hugepage/enabled")
        .unwrap_or_else(|| "N/A".into());

    b.metric("cpu_governor", json!(governor));
    b.metric("vm_swappiness", json!(swappiness));
    if let Some(epp) = ctx.cpu_epp_dominant() {
        b.metric("cpu_epp_dominant", json!(epp));
    }
    if let Some(daemons) = ctx.power_daemons_active() {
        b.metric("power_daemons_active", json!(daemons));
    }

    b.add_check(
        "boost_tuning_profile",
        "Paramètres de Performance (CPU/VM)",
        Severity::Info,
        format!("Gouverneur={} | vm.swappiness={}", governor, swappiness),
        vec![
            format!("scaling_governor={}", governor),
            format!("vm.swappiness={}", swappiness),
            format!("transparent_hugepage={}", thp),
        ],
        None,
        vec!["performance".into(), "boost".into()],
    );

    b.finish()
}

/// Module 11 : hygiene — Taille journald, coredumps, erreurs critiques dmesg/journal.
pub fn run_hygiene(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Hygiene, ctx);

    match ctx.run_cmd("journalctl", &["--disk-usage"], 4) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            let line = out.stdout.trim().to_string();
            if line.is_empty() {
                b.add_skipped(
                    "hygiene_journal_usage",
                    "Occupation Disque Journald",
                    "Sortie journalctl --disk-usage vide",
                );
            } else {
                b.metric("journal_disk_usage", json!(line));
                b.add_check(
                    "hygiene_journal_usage",
                    "Occupation Disque Journald",
                    Severity::Info,
                    line.clone(),
                    vec![line],
                    None,
                    vec!["hygiene".into(), "logs".into()],
                );
            }
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "journalctl --disk-usage expiré (timeout)"
            } else {
                "journalctl --disk-usage en erreur"
            };
            b.add_skipped("hygiene_journal_usage", "Occupation Disque Journald", reason);
        }
        None => {
            b.add_skipped(
                "hygiene_journal_usage",
                "Occupation Disque Journald",
                "journalctl indisponible",
            );
        }
    }

    match ctx.run_cmd(
        "journalctl",
        &["-b", "-p", "0..3", "--no-pager", "-n", "25", "--output=short"],
        5,
    ) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            let errs: Vec<String> = out
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.starts_with("-- "))
                .map(|l| l.to_string())
                .collect();
            let stderr_lower = out.stderr.to_ascii_lowercase();
            let permission_restricted = errs.is_empty()
                && (stderr_lower.contains("insufficient permissions")
                    || stderr_lower.contains("not seeing messages"));
            if permission_restricted {
                b.add_skipped(
                    "hygiene_boot_errors",
                    "Erreurs Critiques du Démarrage Actuel (journalctl -p 0..3)",
                    "Permissions insuffisantes pour lire les journaux système (privilèges root requis)",
                );
            } else {
                b.metric("boot_critical_log_lines", json!(errs.len()));
                b.add_check(
                    "hygiene_boot_errors",
                    "Erreurs Critiques du Démarrage Actuel (journalctl -p 0..3)",
                    if errs.is_empty() {
                        Severity::Pass
                    } else if errs.len() > 15 {
                        Severity::Warn
                    } else {
                        Severity::Info
                    },
                    format!("{} ligne(s) d'erreur (emerg..err) sur le boot actuel", errs.len()),
                    errs.into_iter().take(15).collect(),
                    None,
                    vec!["hygiene".into(), "journalctl".into()],
                );
            }
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "journalctl -b -p 0..3 expiré (timeout)"
            } else {
                "journalctl -b -p 0..3 en erreur ou accès refusé"
            };
            b.add_skipped(
                "hygiene_boot_errors",
                "Erreurs Critiques du Démarrage Actuel (journalctl -p 0..3)",
                reason,
            );
        }
        None => {
            b.add_skipped(
                "hygiene_boot_errors",
                "Erreurs Critiques du Démarrage Actuel (journalctl -p 0..3)",
                "journalctl indisponible",
            );
        }
    }

    match fs::read_dir("/var/lib/systemd/coredump") {
        Ok(rd) => {
            let coredump_count = rd.flatten().count();
            b.metric("coredumps", json!(coredump_count));
            b.add_check(
                "hygiene_coredumps",
                "Coredumps présents",
                if coredump_count > 5 {
                    Severity::Warn
                } else {
                    Severity::Pass
                },
                format!("{} coredump(s) dans /var/lib/systemd/coredump", coredump_count),
                vec![format!("count={}", coredump_count)],
                None,
                vec!["hygiene".into()],
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            b.add_skipped(
                "hygiene_coredumps",
                "Coredumps présents",
                "Accès refusé à /var/lib/systemd/coredump (privilèges root requis)",
            );
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            b.add_skipped(
                "hygiene_coredumps",
                "Coredumps présents",
                "Répertoire /var/lib/systemd/coredump absent",
            );
        }
        Err(e) => {
            b.add_skipped(
                "hygiene_coredumps",
                "Coredumps présents",
                format!("Lecture impossible de /var/lib/systemd/coredump : {}", e),
            );
        }
    }

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_taint_distinguishes_firmware_workaround_from_softlockup() {
        let fw_workaround = 1_u64 << 11;
        assert_eq!(fw_workaround & KERNEL_TAINT_CRITICAL_MASK, 0);
        let (letters_fw, _) = decode_kernel_taint(fw_workaround);
        assert_eq!(letters_fw, "I");

        let softlockup = 1_u64 << 14;
        assert_ne!(softlockup & KERNEL_TAINT_CRITICAL_MASK, 0);
        let (letters_sl, _) = decode_kernel_taint(softlockup);
        assert_eq!(letters_sl, "L");

        let benign_module = (1_u64 << 12) | (1_u64 << 13);
        assert_eq!(benign_module & KERNEL_TAINT_CRITICAL_MASK, 0);
        let (letters_oe, labels_oe) = decode_kernel_taint(benign_module);
        assert_eq!(letters_oe, "OE");
        assert!(labels_oe.iter().any(|l| l.contains("out-of-tree")));
        assert!(labels_oe.iter().any(|l| l.contains("unsigned")));
    }

    #[test]
    fn clock_classification_handles_chrony_na_and_unsynced() {
        let (_, sev_sd, _, _) = classify_timedatectl_status(
            "System clock synchronized: yes\nNTP service: active\n",
            false,
        );
        assert_eq!(sev_sd, Severity::Pass);

        let (_, sev_chrony, _, _) = classify_timedatectl_status(
            "System clock synchronized: yes\nNTP service: inactive\n",
            true,
        );
        assert_eq!(sev_chrony, Severity::Pass);

        let (_, sev_na, _, _) = classify_timedatectl_status(
            "System clock synchronized: yes\nNTP service: n/a\n",
            false,
        );
        assert_eq!(sev_na, Severity::Pass);

        let (_, sev_warn, _, rem_warn) = classify_timedatectl_status(
            "System clock synchronized: yes\nNTP service: inactive\n",
            false,
        );
        assert_eq!(sev_warn, Severity::Warn);
        assert!(rem_warn.is_some());

        let (synced_no, sev_no, _, rem_no) = classify_timedatectl_status(
            "System clock synchronized: no\nNTP service: inactive\n",
            false,
        );
        assert!(!synced_no);
        assert_eq!(sev_no, Severity::Warn);
        assert!(rem_no.is_some());
    }

    #[test]
    fn env_path_unsafe_entries_handles_unset_empty_and_dots() {
        assert_eq!(check_path_has_unsafe_entries(None), None);
        assert_eq!(check_path_has_unsafe_entries(Some("")), None);
        assert_eq!(check_path_has_unsafe_entries(Some("/usr/bin:/bin")), Some(false));
        assert_eq!(check_path_has_unsafe_entries(Some("/usr/bin:.:/bin")), Some(true));
        assert_eq!(check_path_has_unsafe_entries(Some(":/usr/bin")), Some(true));
        assert_eq!(check_path_has_unsafe_entries(Some("/usr/bin:")), Some(true));
    }
}
