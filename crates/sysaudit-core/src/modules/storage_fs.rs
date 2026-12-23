use super::ModuleBuilder;
use crate::cmd;
use crate::context::AuditContext;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use sysaudit_protocol::{ModuleId, ModuleReport, Severity};

fn is_virtual_block_dev(dev_name: &str) -> bool {
    dev_name.starts_with("zram")
        || dev_name.starts_with("loop")
        || dev_name.starts_with("ram")
        || dev_name.starts_with("dm-")
        || dev_name.starts_with("sr")
}

fn parse_nvme_metric(stdout: &str, prefix: &str) -> Option<u64> {
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let digits: String = rest
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit() || *c == ',' || *c == '_')
                .filter(|c| c.is_ascii_digit())
                .collect();
            if let Ok(val) = digits.parse::<u64>() {
                return Some(val);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LsblkDisk {
    name: String,
    rota: bool,
    line: String,
}

fn parse_lsblk_physical_disks(stdout: &str) -> Vec<LsblkDisk> {
    let mut disks = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[2] == "disk" && !is_virtual_block_dev(cols[0]) {
            disks.push(LsblkDisk {
                name: cols[0].to_string(),
                rota: cols[3] == "1",
                line: line.trim().to_string(),
            });
        }
    }
    disks
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmartHealth {
    Passed,
    Failed,
    Unsupported,
}

fn parse_smart_health(stdout: &str) -> SmartHealth {
    for line in stdout.lines() {
        let t = line.trim();
        if let Some((_, val)) = t.split_once("SMART overall-health self-assessment test result:") {
            let v = val.trim().to_ascii_uppercase();
            if v == "PASSED" {
                return SmartHealth::Passed;
            }
            if v == "FAILED" || v.contains("FAILED") {
                return SmartHealth::Failed;
            }
        } else if let Some((_, val)) = t.split_once("SMART Health Status:") {
            let v = val.trim().to_ascii_uppercase();
            if v == "OK" {
                return SmartHealth::Passed;
            }
            return SmartHealth::Failed;
        }
    }
    SmartHealth::Unsupported
}

fn is_valid_usrmerge_bin_target(target: &str) -> bool {
    let norm = target.trim_end_matches('/');
    norm == "usr/bin" || norm == "/usr/bin"
}

fn parse_io_scheduler(raw: &str) -> Option<String> {
    if let Some(bracketed) = super::hardware::parse_bracketed_option(raw) {
        return Some(bracketed);
    }
    let trimmed = raw.trim();
    if !trimmed.is_empty() && !trimmed.contains(char::is_whitespace) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn read_nvme_io_schedulers(sys_block_dir: &Path) -> BTreeMap<String, String> {
    let mut schedulers = BTreeMap::new();
    let Ok(rd) = fs::read_dir(sys_block_dir) else {
        return schedulers;
    };
    for entry in rd.flatten() {
        let dev_name = entry.file_name().to_string_lossy().to_string();
        if !dev_name.starts_with("nvme") {
            continue;
        }
        if let Some(raw) = cmd::read_trimmed(entry.path().join("queue/scheduler")) {
            if let Some(sched) = parse_io_scheduler(&raw) {
                schedulers.insert(dev_name, sched);
            }
        }
    }
    schedulers
}

fn parse_nvme_apst_latency_us(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok()
}

fn is_virtual_mount_fs(fstype: &str) -> bool {
    matches!(
        fstype,
        "tmpfs"
            | "devtmpfs"
            | "squashfs"
            | "overlay"
            | "efivarfs"
            | "ramfs"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "devpts"
            | "securityfs"
            | "pstore"
            | "debugfs"
            | "tracefs"
            | "configfs"
            | "fusectl"
            | "mqueue"
            | "hugetlbfs"
            | "autofs"
            | "binfmt_misc"
            | "bpf"
            | "nsfs"
            | "rpc_pipefs"
            | "fuse.portal"
            | "fuse.gvfsd-fuse"
    )
}

fn unescape_proc_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn parse_proc_mounts_key_flags(raw: &str) -> BTreeMap<String, Vec<String>> {
    let mut mounts = BTreeMap::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let dev = cols[0];
        let mount_point = unescape_proc_mount_path(cols[1]);
        let fstype = cols[2];
        let opts = cols[3];

        if is_virtual_mount_fs(fstype)
            || dev.starts_with("/dev/loop")
            || dev.starts_with("/dev/zram")
            || (!dev.starts_with('/') && fstype != "zfs")
            || mount_point.starts_with("/sys/firmware/efi/efivars")
        {
            continue;
        }

        let mut flags = Vec::new();
        for opt in opts.split(',') {
            let is_key = opt == "noatime"
                || opt == "lazytime"
                || opt.strip_prefix("commit=").is_some_and(|v| !v.is_empty());
            if is_key && !flags.iter().any(|existing| existing == opt) {
                flags.push(opt.to_string());
            }
        }
        mounts.insert(mount_point, flags);
    }
    mounts
}

/// Module 12 : storage — Disques physiques, NVMe (usure/temp/erreurs), SMART, TRIM.
pub fn run_storage(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Storage, ctx);

    let mut disks: Vec<LsblkDisk> = Vec::new();
    match ctx.run_cmd(
        "lsblk",
        &["-d", "-n", "-o", "NAME,SIZE,TYPE,ROTA,MODEL,TRAN"],
        5,
    ) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            disks = parse_lsblk_physical_disks(&out.stdout);
            let disk_lines: Vec<String> = disks.iter().map(|d| d.line.clone()).collect();
            b.metric("physical_disks", json!(disks.len()));
            b.add_check(
                "storage_inventory",
                "Inventaire Disques Physiques",
                Severity::Info,
                format!("{} disque(s) physique(s) détecté(s)", disks.len()),
                disk_lines,
                None,
                vec!["storage".into()],
            );

            if b.is_root() && cmd::command_exists("smartctl") {
                for disk in &disks {
                    let dev_name = disk.name.as_str();
                    let dev_path = format!("/dev/{}", dev_name);
                    if let Some(sout) = ctx.run_cmd("smartctl", &["-H", &dev_path], 6) {
                        if sout.timed_out || sout.cancelled {
                            b.add_skipped(
                                format!("smart_health_{}", dev_name),
                                format!("Santé SMART {}", dev_path),
                                if sout.cancelled {
                                    "Vérification annulée"
                                } else {
                                    "smartctl expiré (timeout)"
                                },
                            );
                        } else if sout.exit_code != 0 && sout.stdout.trim().is_empty() {
                            b.add_skipped(
                                format!("smart_health_{}", dev_name),
                                format!("Santé SMART {}", dev_path),
                                "smartctl -H en erreur",
                            );
                        } else {
                            let health = parse_smart_health(&sout.stdout);
                            let sev = match health {
                                SmartHealth::Failed => Severity::Crit,
                                SmartHealth::Passed => Severity::Pass,
                                SmartHealth::Unsupported => Severity::Info,
                            };
                            b.add_check(
                                format!("smart_health_{}", dev_name),
                                format!("Santé SMART {}", dev_path),
                                sev,
                                match health {
                                    SmartHealth::Failed => {
                                        format!("ÉCHEC SMART détecté sur {}", dev_path)
                                    }
                                    SmartHealth::Passed => {
                                        format!("SMART PASSED sur {}", dev_path)
                                    }
                                    SmartHealth::Unsupported => {
                                        format!("SMART non supporté ou pont USB sur {}", dev_path)
                                    }
                                },
                                sout.stdout
                                    .lines()
                                    .filter(|l| {
                                        l.contains("SMART")
                                            || l.contains("Health")
                                            || l.contains("result")
                                    })
                                    .map(|l| l.trim().to_string())
                                    .collect(),
                                if health == SmartHealth::Failed {
                                    Some("Sauvegarder immédiatement les données et remplacer le disque.".into())
                                } else {
                                    None
                                },
                                vec!["storage".into(), "smart".into()],
                            );
                        }
                    }

                    if dev_name.starts_with("nvme") {
                        if let Some(aout) = ctx.run_cmd("smartctl", &["-A", &dev_path], 6) {
                            if !aout.timed_out && !aout.cancelled {
                                let wear = parse_nvme_metric(&aout.stdout, "Percentage Used:");
                                let temp = parse_nvme_metric(&aout.stdout, "Temperature:");
                                let media_err = parse_nvme_metric(
                                    &aout.stdout,
                                    "Media and Data Integrity Errors:",
                                );
                                let mut ev = Vec::new();
                                if let Some(w) = wear {
                                    b.metric(format!("{}_wear_pct", dev_name), json!(w));
                                    ev.push(format!("Usure NVMe (Percentage Used) : {}%", w));
                                }
                                if let Some(t) = temp {
                                    b.metric(format!("{}_temp_c", dev_name), json!(t));
                                    ev.push(format!("Température NVMe : {}°C", t));
                                }
                                if let Some(e) = media_err {
                                    b.metric(format!("{}_media_errors", dev_name), json!(e));
                                    ev.push(format!("Media & Data Integrity Errors : {}", e));
                                }

                                if !ev.is_empty() {
                                    let sev = if media_err.unwrap_or(0) > 0
                                        || wear.unwrap_or(0) >= 95
                                        || temp.unwrap_or(0) >= 75
                                    {
                                        Severity::Crit
                                    } else if wear.unwrap_or(0) >= 80 || temp.unwrap_or(0) >= 65 {
                                        Severity::Warn
                                    } else {
                                        Severity::Pass
                                    };
                                    b.add_check(
                                        format!("nvme_telemetry_{}", dev_name),
                                        format!("Télémétrie & Usure NVMe {}", dev_path),
                                        sev,
                                        format!(
                                            "Usure: {}% | Temp: {}°C | Erreurs média: {}",
                                            wear.map(|v| v.to_string()).unwrap_or_else(|| "N/A".into()),
                                            temp.map(|v| v.to_string()).unwrap_or_else(|| "N/A".into()),
                                            media_err.unwrap_or(0)
                                        ),
                                        ev,
                                        if matches!(sev, Severity::Warn | Severity::Crit) {
                                            Some("Planifier une sauvegarde et surveiller le refroidissement / remplacement du SSD NVMe.".into())
                                        } else {
                                            None
                                        },
                                        vec!["storage".into(), "nvme".into()],
                                    );
                                }
                            }
                        }
                    }
                }
            } else if !b.is_root() {
                b.add_skipped(
                    "smart_health",
                    "Santé SMART des disques",
                    "Privilèges root requis pour interroger SMART",
                );
            } else {
                b.add_skipped(
                    "smart_health",
                    "Santé SMART des disques",
                    "smartmontools (smartctl) non installé",
                );
            }
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "lsblk expiré (timeout)"
            } else {
                "lsblk en erreur"
            };
            b.add_skipped("storage_inventory", "Inventaire Disques Physiques", reason);
        }
        None => {
            b.add_skipped(
                "storage_inventory",
                "Inventaire Disques Physiques",
                "lsblk indisponible",
            );
        }
    }

    let has_ssd = disks.iter().any(|d| !d.rota);
    if !disks.is_empty() && !has_ssd {
        b.add_skipped(
            "storage_fstrim_timer",
            "TRIM Périodique SSD (fstrim.timer)",
            "Aucun SSD/NVMe détecté (disques rotatifs uniquement)",
        );
    } else if let Some(out) = ctx.run_cmd("systemctl", &["is-enabled", "fstrim.timer"], 3) {
        if out.timed_out || out.cancelled {
            b.add_skipped(
                "storage_fstrim_timer",
                "TRIM Périodique SSD (fstrim.timer)",
                if out.cancelled {
                    "Vérification annulée"
                } else {
                    "systemctl is-enabled fstrim.timer expiré"
                },
            );
        } else {
            let state = out.stdout.trim().to_string();
            let missing = state.is_empty()
                || state == "not-found"
                || out.stderr.to_ascii_lowercase().contains("no such file");
            if missing {
                b.add_skipped(
                    "storage_fstrim_timer",
                    "TRIM Périodique SSD (fstrim.timer)",
                    "Unité fstrim.timer absente sur ce système",
                );
            } else {
                let enabled = matches!(state.as_str(), "enabled" | "static" | "enabled-runtime");
                b.metric("fstrim_timer", json!(state));
                b.add_check(
                    "storage_fstrim_timer",
                    "TRIM Périodique SSD (fstrim.timer)",
                    if enabled { Severity::Pass } else { Severity::Warn },
                    format!("fstrim.timer : {}", state),
                    vec![format!("systemctl is-enabled fstrim.timer = {}", state)],
                    if enabled {
                        None
                    } else {
                        Some("Activer le TRIM hebdomadaire : sudo systemctl enable --now fstrim.timer".into())
                    },
                    vec!["storage".into(), "trim".into()],
                );
            }
        }
    }

    let nvme_schedulers = read_nvme_io_schedulers(Path::new("/sys/block"));
    if !nvme_schedulers.is_empty() {
        b.metric("nvme_io_scheduler", json!(nvme_schedulers));
    }
    if let Some(apst_raw) =
        cmd::read_trimmed("/sys/module/nvme_core/parameters/default_ps_max_latency_us")
    {
        if let Some(latency_us) = parse_nvme_apst_latency_us(&apst_raw) {
            b.metric("nvme_apst_max_latency_us", json!(latency_us));
        }
    }

    b.finish()
}

/// Module 13 : filesystem — Saturation partitions, montages réels (hors efivarfs), usrmerge.
pub fn run_filesystem(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Filesystem, ctx);

    match ctx.run_cmd(
        "df",
        &[
            "-P",
            "-T",
            "-h",
            "-x",
            "tmpfs",
            "-x",
            "devtmpfs",
            "-x",
            "squashfs",
            "-x",
            "overlay",
            "-x",
            "efivarfs",
            "-x",
            "ramfs",
            "-x",
            "fuse.portal",
        ],
        4,
    ) {
        Some(out) if !out.timed_out && !out.cancelled && (out.exit_code == 0 || out.stdout.lines().count() > 1) => {
            let mut high_usage = Vec::new();
            let mut all_mounts = Vec::new();
            for line in out.stdout.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 7 {
                    let fstype = cols[1];
                    let mount = cols[6..].join(" ");
                    if fstype == "efivarfs" || mount.starts_with("/sys/firmware/efi/efivars") {
                        continue;
                    }
                    let pct_str = cols[5].trim_end_matches('%');
                    let pct = pct_str.parse::<u32>().unwrap_or(0);
                    all_mounts.push(format!(
                        "{} ({}) : {} utilisé sur {}",
                        mount, fstype, cols[5], cols[2]
                    ));
                    if pct >= 85 {
                        high_usage.push((mount, pct));
                    }
                }
            }
            if all_mounts.is_empty() {
                b.add_skipped(
                    "fs_disk_usage",
                    "Occupation des Systèmes de Fichiers",
                    "Aucun montage réel retourné par df",
                );
            } else {
                let max_pct = high_usage.iter().map(|(_, p)| *p).max().unwrap_or(0);
                let sev = if max_pct >= 95 {
                    Severity::Crit
                } else if max_pct >= 85 {
                    Severity::Warn
                } else {
                    Severity::Pass
                };
                b.metric("mounts_count", json!(all_mounts.len()));
                b.add_check(
                    "fs_disk_usage",
                    "Occupation des Systèmes de Fichiers",
                    sev,
                    if high_usage.is_empty() {
                        "Toutes les partitions sont sous le seuil de 85%".to_string()
                    } else {
                        format!("{} partition(s) >= 85% d'occupation", high_usage.len())
                    },
                    all_mounts,
                    if !high_usage.is_empty() {
                        Some("Libérer de l'espace (apt autoremove, journaux, anciens noyaux, caches).".into())
                    } else {
                        None
                    },
                    vec!["filesystem".into()],
                );
            }
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "df expiré (timeout)"
            } else {
                "df en erreur"
            };
            b.add_skipped("fs_disk_usage", "Occupation des Systèmes de Fichiers", reason);
        }
        None => {
            b.add_skipped(
                "fs_disk_usage",
                "Occupation des Systèmes de Fichiers",
                "df indisponible",
            );
        }
    }

    if let Ok(target) = fs::read_link(Path::new("/bin")) {
        let t = target.to_string_lossy().to_string();
        let valid = is_valid_usrmerge_bin_target(&t);
        b.add_check(
            "usrmerge_check",
            "Structure usrmerge (/bin)",
            if valid { Severity::Pass } else { Severity::Warn },
            format!("/bin -> {}", t),
            vec![format!("/bin -> {}", t)],
            if valid {
                None
            } else {
                Some("Lien /bin non standard (attendu usr/bin ou /usr/bin).".into())
            },
            vec!["filesystem".into(), "usrmerge".into()],
        );
    }

    let mount_flags = parse_proc_mounts_key_flags(ctx.proc_mounts());
    if !mount_flags.is_empty() {
        b.metric("fs_mount_flags", json!(mount_flags));
    }

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsblk_filters_exact_disk_type_and_virtual_devices() {
        let sample = "\
sda      931.5G disk    1 SanDisk Ultra    sata\n\
sda1       512M part    1 SanDisk Ultra    sata\n\
nvme0n1  476.9G disk    0 WD Black         nvme\n\
zram0        4G disk    0                  \n";
        let disks = parse_lsblk_physical_disks(sample);
        assert_eq!(disks.len(), 2);
        assert_eq!(disks[0].name, "sda");
        assert!(disks[0].rota);
        assert_eq!(disks[1].name, "nvme0n1");
        assert!(!disks[1].rota);
    }

    #[test]
    fn smart_and_nvme_and_usrmerge_parsers_are_exact() {
        assert_eq!(
            parse_smart_health("SMART overall-health self-assessment test result: PASSED\n"),
            SmartHealth::Passed
        );
        assert_eq!(
            parse_smart_health("SMART overall-health self-assessment test result: FAILED!\n"),
            SmartHealth::Failed
        );
        assert_eq!(
            parse_smart_health("SMART Health Status: OK\n"),
            SmartHealth::Passed
        );
        assert_eq!(
            parse_smart_health("Device model: OK-Drive 1TB\n"),
            SmartHealth::Unsupported
        );

        assert_eq!(
            parse_nvme_metric("Media and Data Integrity Errors:    1,234\n", "Media and Data Integrity Errors:"),
            Some(1234)
        );
        assert!(is_valid_usrmerge_bin_target("usr/bin"));
        assert!(is_valid_usrmerge_bin_target("/usr/bin/"));
        assert!(!is_valid_usrmerge_bin_target("/opt/custom-bin"));
    }

    #[test]
    fn nvme_scheduler_apst_and_mount_flags_parsers_work() {
        assert_eq!(
            parse_io_scheduler("[none] mq-deadline kyber bfq\n").as_deref(),
            Some("none")
        );
        assert_eq!(parse_io_scheduler("none\n").as_deref(), Some("none"));
        assert_eq!(parse_nvme_apst_latency_us(" 5500 \n"), Some(5500));
        assert_eq!(parse_nvme_apst_latency_us("invalid"), None);

        let mounts = "\
/dev/nvme0n1p2 / ext4 rw,noatime,lazytime,commit=60,errors=remount-ro 0 0\n\
/dev/nvme0n1p1 /boot/efi vfat rw,relatime 0 0\n\
tmpfs /run tmpfs rw,nosuid,nodev 0 0\n\
/dev/sda1 /media/My\\040Disk ext4 rw,noatime 0 0\n";
        let parsed = parse_proc_mounts_key_flags(mounts);
        assert_eq!(
            parsed.get("/"),
            Some(&vec![
                "noatime".to_string(),
                "lazytime".to_string(),
                "commit=60".to_string()
            ])
        );
        assert_eq!(parsed.get("/boot/efi"), Some(&Vec::new()));
        assert_eq!(parsed.get("/media/My Disk"), Some(&vec!["noatime".to_string()]));
        assert!(!parsed.contains_key("/run"));
    }
}
