use super::ModuleBuilder;
use crate::cmd;
use crate::context::AuditContext;
use serde_json::json;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use sysaudit_protocol::{ModuleId, ModuleReport, Severity};

fn format_nic_speed(raw: Option<&str>) -> String {
    match raw.and_then(|s| s.trim().parse::<i64>().ok()) {
        Some(v) if v > 0 && v < i64::from(u32::MAX) => format!("{}Mb/s", v),
        _ => "N/A".to_string(),
    }
}

fn parse_iw_power_save(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        if let Some((_, rhs)) = line.split_once(':') {
            let val = rhs.trim().to_ascii_lowercase();
            if matches!(val.as_str(), "on" | "off") {
                return Some(val);
            }
        }
    }
    None
}

/// Module 14 : network — Interfaces, liens UP/DOWN, Wi-Fi, routes, resolv.conf.
pub fn run_network(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Network, ctx);

    let mut ifaces = Vec::new();
    let mut up_count = 0usize;
    let mut up_wlan_ifaces: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            let state = cmd::read_trimmed(entry.path().join("operstate"))
                .unwrap_or_else(|| "unknown".into());
            let speed_raw = cmd::read_trimmed(entry.path().join("speed"));
            let speed = format_nic_speed(speed_raw.as_deref());
            if state == "up" {
                up_count += 1;
                if entry.path().join("wireless").is_dir() || entry.path().join("phy80211").exists() {
                    up_wlan_ifaces.push(name.clone());
                }
            }
            ifaces.push(format!("{}: state={}, speed={}", name, state, speed));
        }
    }
    b.metric("interfaces_up", json!(up_count));
    up_wlan_ifaces.sort();
    let wifi_power_save = up_wlan_ifaces
        .first()
        .filter(|_| cmd::command_exists("iw"))
        .and_then(|iface| ctx.run_cmd("iw", &["dev", iface, "get", "power_save"], 2))
        .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
        .and_then(|o| parse_iw_power_save(&o.stdout))
        .unwrap_or_else(|| "N/A".to_string());
    b.metric("wifi_power_save", json!(wifi_power_save));
    b.add_check(
        "network_interfaces",
        "Interfaces Réseau",
        if up_count > 0 {
            Severity::Pass
        } else {
            Severity::Warn
        },
        format!("{} interface(s) active(s) sur {}", up_count, ifaces.len()),
        ifaces,
        None,
        vec!["network".into()],
    );

    let resolv = ctx.resolv_conf();
    if !resolv.trim().is_empty() {
        let ns: Vec<String> = resolv
            .lines()
            .filter(|l| l.trim_start().starts_with("nameserver"))
            .map(|l| l.trim().to_string())
            .collect();
        b.add_check(
            "network_dns_resolv",
            "Résolveurs DNS (/etc/resolv.conf)",
            if ns.is_empty() {
                Severity::Warn
            } else {
                Severity::Info
            },
            format!("{} serveur(s) DNS configuré(s)", ns.len()),
            ns,
            None,
            vec!["network".into(), "dns".into()],
        );
    }

    b.finish()
}

fn parse_login_defs_value(content: &str, key: &str) -> Option<String> {
    for line in content.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        let mut cols = t.split_whitespace();
        if cols.next() == Some(key) {
            if let Some(val) = cols.next() {
                return Some(val.to_string());
            }
        }
    }
    None
}

fn parse_octal_umask(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if t.is_empty() || !t.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return None;
    }
    u32::from_str_radix(t, 8).ok().filter(|&v| v <= 0o777)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SshdEffectiveConfig {
    permit_root_login: String,
    password_authentication: String,
    evidence: Vec<String>,
}

fn split_sshd_directive(line: &str) -> Option<(String, String)> {
    let stripped = line.split('#').next().unwrap_or("").trim();
    if stripped.is_empty() {
        return None;
    }
    let sep_idx = stripped.find(|c: char| c.is_whitespace() || c == '=')?;
    let key = stripped[..sep_idx].trim().to_ascii_lowercase();
    let rest = stripped[sep_idx..]
        .trim_start_matches(|c: char| c.is_whitespace() || c == '=')
        .trim();
    if key.is_empty() || rest.is_empty() {
        return None;
    }
    let val = rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(rest)
        .to_string();
    Some((key, val))
}

fn apply_sshd_lines(
    content: &str,
    source_label: &str,
    permit_root: &mut Option<String>,
    password_auth: &mut Option<String>,
    evidence: &mut Vec<String>,
    dropins: Option<&[(String, String)]>,
) {
    for line in content.lines() {
        let Some((key, val)) = split_sshd_directive(line) else {
            continue;
        };
        if key == "match" {
            break;
        }
        if key == "include" {
            if let Some(d_list) = dropins {
                if val.contains("sshd_config.d") {
                    for (name, dropin_cfg) in d_list {
                        apply_sshd_lines(
                            dropin_cfg,
                            name,
                            permit_root,
                            password_auth,
                            evidence,
                            None,
                        );
                    }
                }
            }
            continue;
        }
        if key == "permitrootlogin" && permit_root.is_none() {
            let norm = val.to_ascii_lowercase();
            evidence.push(format!("{}: PermitRootLogin {}", source_label, norm));
            *permit_root = Some(norm);
        } else if key == "passwordauthentication" && password_auth.is_none() {
            let norm = val.to_ascii_lowercase();
            evidence.push(format!("{}: PasswordAuthentication {}", source_label, norm));
            *password_auth = Some(norm);
        }
    }
}

fn parse_sshd_config_with_dropins(
    main_cfg: &str,
    dropins: &[(String, String)],
) -> SshdEffectiveConfig {
    let mut permit_root: Option<String> = None;
    let mut password_auth: Option<String> = None;
    let mut evidence = Vec::new();

    apply_sshd_lines(
        main_cfg,
        "sshd_config",
        &mut permit_root,
        &mut password_auth,
        &mut evidence,
        Some(dropins),
    );

    let permit_root_login = permit_root.unwrap_or_else(|| {
        evidence.push("PermitRootLogin prohibit-password (défaut OpenSSH)".to_string());
        "prohibit-password".to_string()
    });
    let password_authentication = password_auth.unwrap_or_else(|| {
        evidence.push("PasswordAuthentication yes (défaut OpenSSH)".to_string());
        "yes".to_string()
    });

    SshdEffectiveConfig {
        permit_root_login,
        password_authentication,
        evidence,
    }
}

fn parse_sshd_t_output(stdout: &str) -> SshdEffectiveConfig {
    let mut permit_root: Option<String> = None;
    let mut password_auth: Option<String> = None;
    let mut evidence = Vec::new();

    for line in stdout.lines() {
        let Some((key, val)) = split_sshd_directive(line) else {
            continue;
        };
        if key == "permitrootlogin" && permit_root.is_none() {
            let norm = val.to_ascii_lowercase();
            evidence.push(format!("sshd -T: permitrootlogin {}", norm));
            permit_root = Some(norm);
        } else if key == "passwordauthentication" && password_auth.is_none() {
            let norm = val.to_ascii_lowercase();
            evidence.push(format!("sshd -T: passwordauthentication {}", norm));
            password_auth = Some(norm);
        }
    }

    SshdEffectiveConfig {
        permit_root_login: permit_root.unwrap_or_else(|| "prohibit-password".to_string()),
        password_authentication: password_auth.unwrap_or_else(|| "yes".to_string()),
        evidence,
    }
}

fn read_sshd_dropins() -> Vec<(String, String)> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir("/etc/ssh/sshd_config.d") {
        for entry in rd.flatten() {
            let path = entry.path();
            let is_conf = path.extension().and_then(|e| e.to_str()) == Some("conf");
            if is_conf && entry.file_type().is_ok_and(|ft| ft.is_file()) {
                paths.push(path);
            }
        }
    }
    paths.sort();
    paths
        .into_iter()
        .filter_map(|p| {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| p.display().to_string());
            fs::read_to_string(&p).ok().map(|c| (name, c))
        })
        .collect()
}

fn compute_lynis_hardening_index(checks: &[(&str, bool)]) -> u8 {
    if checks.is_empty() {
        return 0;
    }
    let passed = checks.iter().filter(|(_, ok)| *ok).count();
    let pct = (passed * 100) / checks.len();
    u8::try_from(pct).unwrap_or(100)
}

/// Module 15 : security — LSM, ASLR, sysctl réseau/noyau, permissions, SSHD & Hardening Index (Lynis-like).
pub fn run_security(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Security, ctx);

    let aslr = cmd::read_trimmed("/proc/sys/kernel/randomize_va_space").unwrap_or_default();
    let ptrace = cmd::read_trimmed("/proc/sys/kernel/yama/ptrace_scope").unwrap_or_default();
    let kptr = cmd::read_trimmed("/proc/sys/kernel/kptr_restrict").unwrap_or_default();
    let dmesg_r = cmd::read_trimmed("/proc/sys/kernel/dmesg_restrict").unwrap_or_default();
    let lsm = cmd::read_trimmed("/sys/kernel/security/lsm").unwrap_or_else(|| "N/A".into());

    b.metric("aslr", json!(aslr));
    b.metric("lsm", json!(lsm));

    b.add_check(
        "security_aslr",
        "Protection ASLR (randomize_va_space)",
        if aslr == "2" {
            Severity::Pass
        } else {
            Severity::Crit
        },
        format!("randomize_va_space = {}", aslr),
        vec![format!("/proc/sys/kernel/randomize_va_space={}", aslr)],
        if aslr != "2" {
            Some("Activer ASLR complet : kernel.randomize_va_space = 2".into())
        } else {
            None
        },
        vec!["security".into(), "sysctl".into()],
    );

    let has_lsm = lsm.contains("apparmor") || lsm.contains("selinux");
    b.add_check(
        "security_lsm",
        "Module de Sécurité Noyau (AppArmor / SELinux)",
        if has_lsm {
            Severity::Pass
        } else {
            Severity::Warn
        },
        format!("LSM actifs : {}", lsm),
        vec![
            format!("lsm={}", lsm),
            format!("ptrace_scope={}", ptrace),
            format!("kptr_restrict={}", kptr),
            format!("dmesg_restrict={}", dmesg_r),
        ],
        None,
        vec!["security".into(), "lsm".into()],
    );

    let mut perm_issues = Vec::new();
    let mut perm_ev = Vec::new();
    let targets: [(&str, u32); 3] = [
        ("/etc/passwd", 0o644),
        ("/etc/shadow", 0o640),
        ("/etc/sudoers", 0o440),
    ];
    for (path, max_mode) in targets {
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.mode() & 0o7777;
            let uid = meta.uid();
            perm_ev.push(format!(
                "{} : {:04o} (max {:04o}, uid={})",
                path, mode, max_mode, uid
            ));
            if (mode & !max_mode) != 0 || uid != 0 {
                perm_issues.push(format!("{} non conforme ({:04o}, uid={})", path, mode, uid));
            }
        }
    }
    let has_perm_issues = !perm_issues.is_empty();
    b.add_check(
        "security_sensitive_perms",
        "Permissions Fichiers Sensibles (/etc/{passwd,shadow,sudoers})",
        if has_perm_issues {
            Severity::Crit
        } else {
            Severity::Pass
        },
        if has_perm_issues {
            format!("{} anomalie(s) de permissions détectée(s)", perm_issues.len())
        } else {
            "Permissions conformes sur /etc/passwd, /etc/shadow et /etc/sudoers".to_string()
        },
        if has_perm_issues { perm_issues } else { perm_ev },
        if has_perm_issues {
            Some("Corriger propriétaire et permissions : chown root /etc/passwd /etc/shadow /etc/sudoers && chmod 0644 /etc/passwd && chmod 0640 /etc/shadow && chmod 0440 /etc/sudoers".into())
        } else {
            None
        },
        vec!["security".into(), "permissions".into()],
    );

    // Sonde Lynis-like 1 : Durcissement réseau sysctl (IPv4 / IPv6)
    let syncookies = cmd::read_trimmed("/proc/sys/net/ipv4/tcp_syncookies").unwrap_or_default();
    let rp_filter = cmd::read_trimmed("/proc/sys/net/ipv4/conf/all/rp_filter").unwrap_or_default();
    let accept_redir4 =
        cmd::read_trimmed("/proc/sys/net/ipv4/conf/all/accept_redirects").unwrap_or_default();
    let accept_src4 =
        cmd::read_trimmed("/proc/sys/net/ipv4/conf/all/accept_source_route").unwrap_or_default();
    let send_redir4 =
        cmd::read_trimmed("/proc/sys/net/ipv4/conf/all/send_redirects").unwrap_or_default();
    let log_martians =
        cmd::read_trimmed("/proc/sys/net/ipv4/conf/all/log_martians").unwrap_or_default();
    let accept_redir6 =
        cmd::read_trimmed("/proc/sys/net/ipv6/conf/all/accept_redirects").unwrap_or_default();

    let syncookies_ok = syncookies == "1";
    let rp_filter_ok = rp_filter == "1" || rp_filter == "2";
    let src_route_ok = accept_src4.is_empty() || accept_src4 == "0";
    let redir_ok = (accept_redir4.is_empty() || accept_redir4 == "0")
        && (accept_redir6.is_empty() || accept_redir6 == "0");
    let net_weak = !syncookies_ok || !src_route_ok;

    b.add_check(
        "security_lynis_network_sysctl",
        "Durcissement Pile Réseau Noyau (Lynis sysctl IPv4/IPv6)",
        if net_weak {
            Severity::Warn
        } else {
            Severity::Pass
        },
        if net_weak {
            format!(
                "Paramètre réseau affaibli (tcp_syncookies={}, accept_source_route={})",
                syncookies, accept_src4
            )
        } else {
            format!(
                "Pile réseau protégée (syncookies={}, rp_filter={}, redirects={}/{})",
                syncookies, rp_filter, accept_redir4, accept_redir6
            )
        },
        vec![
            format!("net.ipv4.tcp_syncookies={}", syncookies),
            format!("net.ipv4.conf.all.rp_filter={}", rp_filter),
            format!("net.ipv4.conf.all.accept_redirects={}", accept_redir4),
            format!("net.ipv4.conf.all.accept_source_route={}", accept_src4),
            format!("net.ipv4.conf.all.send_redirects={}", send_redir4),
            format!("net.ipv4.conf.all.log_martians={}", log_martians),
            format!("net.ipv6.conf.all.accept_redirects={}", accept_redir6),
        ],
        if net_weak {
            Some("Ajouter net.ipv4.tcp_syncookies=1 et net.ipv4.conf.all.accept_source_route=0 dans /etc/sysctl.d/99-hardening.conf puis sudo sysctl --system.".into())
        } else {
            None
        },
        vec!["security".into(), "lynis".into(), "sysctl".into()],
    );

    // Sonde Lynis-like 2 : Politique login.defs (UMASK), accès Cron & bannières
    let login_defs = fs::read_to_string("/etc/login.defs").unwrap_or_default();
    let umask_val =
        parse_login_defs_value(&login_defs, "UMASK").unwrap_or_else(|| "non défini".into());
    let encrypt_method = parse_login_defs_value(&login_defs, "ENCRYPT_METHOD")
        .unwrap_or_else(|| "défaut PAM".into());
    let cron_allow = Path::new("/etc/cron.allow").exists();
    let cron_deny = Path::new("/etc/cron.deny").exists();
    let issue_exists = Path::new("/etc/issue").is_file();

    let mut cron_insecure = false;
    let mut lc_ev = vec![
        format!("login.defs UMASK={}", umask_val),
        format!("login.defs ENCRYPT_METHOD={}", encrypt_method),
        format!(
            "cron.allow={}, cron.deny={}",
            cron_allow, cron_deny
        ),
        format!("/etc/issue présent={}", issue_exists),
    ];
    for cpath in ["/etc/crontab", "/etc/cron.d"] {
        if let Ok(meta) = fs::metadata(cpath) {
            let mode = meta.mode() & 0o7777;
            let uid = meta.uid();
            lc_ev.push(format!("{} : {:04o} (uid={})", cpath, mode, uid));
            if (mode & 0o002) != 0 || uid != 0 {
                cron_insecure = true;
            }
        }
    }
    let umask_octal = parse_octal_umask(&umask_val);
    let umask_ok = umask_octal.is_some_and(|u| (u & 0o022) == 0o022);
    let umask_world_writable = umask_octal.is_some_and(|u| (u & 0o002) == 0);
    let lc_warn = umask_world_writable || cron_insecure;

    b.add_check(
        "security_lynis_login_cron",
        "Durcissement Login/UMASK, Cron & Bannières (Lynis)",
        if lc_warn {
            Severity::Warn
        } else {
            Severity::Pass
        },
        if lc_warn {
            format!(
                "Anomalie UMASK/Cron détectée (UMASK={}, cron non conforme={})",
                umask_val, cron_insecure
            )
        } else {
            format!(
                "UMASK={}, chiffrement={}, permissions cron conformes",
                umask_val, encrypt_method
            )
        },
        lc_ev,
        if lc_warn {
            Some("Définir UMASK 027 dans /etc/login.defs et sécuriser /etc/crontab et /etc/cron.d (chown root, chmod o-w).".into())
        } else {
            None
        },
        vec!["security".into(), "lynis".into(), "cron".into()],
    );

    // Sonde Lynis-like 3 : Indice de Durcissement global (0..100 %, purement informatif)
    let hardening_criteria: [(&str, bool); 12] = [
        ("ASLR=2", aslr == "2"),
        ("LSM (AppArmor/SELinux)", has_lsm),
        ("ptrace_scope>=1", ptrace == "1" || ptrace == "2" || ptrace == "3"),
        ("kptr_restrict>=1", kptr == "1" || kptr == "2"),
        ("dmesg_restrict=1", dmesg_r == "1"),
        ("Permissions /etc/{passwd,shadow,sudoers}", !has_perm_issues),
        ("tcp_syncookies=1", syncookies_ok),
        ("rp_filter>=1", rp_filter_ok),
        ("accept_source_route=0", src_route_ok),
        ("accept_redirects=0 (v4/v6)", redir_ok),
        ("login.defs UMASK (022/027/077)", umask_ok),
        ("Permissions Cron protégées", !cron_insecure),
    ];
    let hardening_index = compute_lynis_hardening_index(&hardening_criteria);
    b.metric("hardening_index", json!(hardening_index));
    let hard_ev: Vec<String> = hardening_criteria
        .iter()
        .map(|(name, ok)| format!("[{}] {}", if *ok { "OK" } else { "AMÉLIORABLE" }, name))
        .collect();
    b.add_check(
        "security_lynis_hardening_index",
        "Indice de Durcissement Système (Lynis-like)",
        Severity::Info,
        format!(
            "Hardening Index : {}% ({}/{} critères noyau & système validés)",
            hardening_index,
            hardening_criteria.iter().filter(|(_, ok)| *ok).count(),
            hardening_criteria.len()
        ),
        hard_ev,
        None,
        vec!["security".into(), "lynis".into(), "hardening".into()],
    );

    let ssh_active = ctx
        .run_cmd("systemctl", &["is-active", "ssh"], 2)
        .is_some_and(|o| !o.timed_out && !o.cancelled && o.stdout.trim() == "active")
        || ctx
            .run_cmd("systemctl", &["is-active", "sshd"], 2)
            .is_some_and(|o| !o.timed_out && !o.cancelled && o.stdout.trim() == "active");
    if ssh_active {
        let ssh_cfg = if b.is_root() && cmd::command_exists("sshd") {
            ctx.run_cmd("sshd", &["-T"], 4)
                .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
                .map(|o| parse_sshd_t_output(&o.stdout))
        } else {
            None
        }
        .or_else(|| {
            fs::read_to_string("/etc/ssh/sshd_config")
                .ok()
                .map(|main_cfg| {
                    let dropins = read_sshd_dropins();
                    parse_sshd_config_with_dropins(&main_cfg, &dropins)
                })
        });

        if let Some(cfg) = ssh_cfg {
            let root_yes = cfg.permit_root_login == "yes";
            let pass_yes = cfg.password_authentication == "yes";
            let sev = if root_yes {
                Severity::Crit
            } else if pass_yes {
                Severity::Warn
            } else {
                Severity::Pass
            };
            b.add_check(
                "security_sshd_config",
                "Durcissement Serveur SSH (sshd actif)",
                sev,
                if root_yes {
                    "PermitRootLogin yes détecté sur sshd actif".to_string()
                } else if pass_yes {
                    "PasswordAuthentication yes actif sur sshd".to_string()
                } else {
                    "Configuration sshd conforme (pas de login root ni auth par mot de passe)"
                        .to_string()
                },
                cfg.evidence,
                if matches!(sev, Severity::Warn | Severity::Crit) {
                    Some("Définir PermitRootLogin no et PasswordAuthentication no dans /etc/ssh/sshd_config.d/99-hardening.conf.".into())
                } else {
                    None
                },
                vec!["security".into(), "ssh".into()],
            );
        } else {
            b.add_skipped(
                "security_sshd_config",
                "Durcissement Serveur SSH (sshd actif)",
                "Configuration sshd illisible (privilèges root requis)",
            );
        }
    }

    b.finish()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UfwAnalysis {
    active: bool,
    default_deny_incoming: bool,
    has_unrestricted_allow_in: bool,
    lan_only: bool,
}

fn analyze_ufw_status(stdout: &str) -> UfwAnalysis {
    let lower = stdout.to_ascii_lowercase();
    let active = lower.contains("status: active")
        || lower.contains("état\u{a0}: actif")
        || lower.contains("état : actif")
        || lower.contains("etat : actif");

    let mut default_deny_incoming = false;
    let mut in_rules = false;
    let mut has_unrestricted_allow_in = false;

    for line in stdout.lines() {
        let trimmed = line.trim();
        let line_lower = trimmed.to_ascii_lowercase();
        if line_lower.starts_with("default:") || line_lower.starts_with("par défaut") {
            if line_lower.contains("deny (incoming)")
                || line_lower.contains("reject (incoming)")
                || line_lower.contains("refuser (incoming)")
                || line_lower.contains("deny (entrant)")
            {
                default_deny_incoming = true;
            }
            continue;
        }
        if trimmed.starts_with("--") {
            in_rules = true;
            continue;
        }
        if !in_rules || trimmed.is_empty() {
            continue;
        }
        if let Some((_, from_part)) = line_lower.split_once("allow in") {
            let from_trimmed = from_part.trim();
            if from_trimmed.contains("anywhere")
                || from_trimmed.contains("0.0.0.0/0")
                || from_trimmed.contains("::/0")
            {
                has_unrestricted_allow_in = true;
            }
        }
    }

    let lan_only = active && default_deny_incoming && !has_unrestricted_allow_in;
    UfwAnalysis {
        active,
        default_deny_incoming,
        has_unrestricted_allow_in,
        lan_only,
    }
}

/// Module 16 : exposure — Pare-feu UFW/firewalld/nftables & ports en écoute (`ss -tulnp`).
pub fn run_exposure(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Exposure, ctx);

    let mut ufw_lan_only = false;
    if b.is_root() {
        let mut ufw_installed_active = false;
        let mut ufw_checked_inactive = false;
        let mut ufw_skip_reason: Option<&'static str> = None;
        let mut ufw_evidence: Vec<String> = Vec::new();

        if cmd::command_exists("ufw") {
            match ctx.run_cmd("ufw", &["status", "verbose"], 4) {
                Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                    let ufw = analyze_ufw_status(&out.stdout);
                    ufw_installed_active = ufw.active;
                    ufw_lan_only = ufw.lan_only;
                    ufw_evidence = out.stdout.lines().take(20).map(|l| l.to_string()).collect();
                    b.metric("ufw_active", json!(ufw.active));
                    b.metric("ufw_lan_only", json!(ufw.lan_only));
                    if ufw.active {
                        b.metric("firewall_backend", json!("ufw"));
                        b.add_check(
                            "exposure_ufw",
                            "Pare-feu UFW",
                            Severity::Pass,
                            "Pare-feu UFW actif",
                            ufw_evidence.clone(),
                            None,
                            vec!["exposure".into(), "firewall".into()],
                        );
                    } else {
                        ufw_checked_inactive = true;
                    }
                }
                Some(out) => {
                    ufw_skip_reason = Some(if out.cancelled {
                        "Vérification UFW annulée"
                    } else if out.timed_out {
                        "ufw status expiré (timeout)"
                    } else {
                        "ufw status en erreur"
                    });
                }
                None => {
                    ufw_skip_reason = Some("ufw indisponible");
                }
            }
        }

        if !ufw_installed_active {
            let firewalld_active = cmd::command_exists("firewall-cmd")
                && ctx
                    .run_cmd("firewall-cmd", &["--state"], 3)
                    .is_some_and(|o| {
                        !o.timed_out
                            && !o.cancelled
                            && o.exit_code == 0
                            && o.stdout.trim() == "running"
                    });
            let nft_out = if !firewalld_active && cmd::command_exists("nft") {
                ctx.run_cmd("nft", &["list", "ruleset"], 4)
                    .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
            } else {
                None
            };
            let nftables_active = nft_out.as_ref().is_some_and(|o| {
                let s = o.stdout.as_str();
                s.contains("table ") && s.contains("chain ")
            });

            if firewalld_active {
                b.metric("firewall_backend", json!("firewalld"));
                b.add_check(
                    "exposure_firewall",
                    "Pare-feu firewalld",
                    Severity::Pass,
                    "Pare-feu firewalld actif",
                    vec!["firewall-cmd --state: running".to_string()],
                    None,
                    vec!["exposure".into(), "firewall".into()],
                );
            } else if nftables_active {
                let ev = nft_out
                    .map(|o| o.stdout.lines().take(20).map(|l| l.to_string()).collect())
                    .unwrap_or_default();
                b.metric("firewall_backend", json!("nftables"));
                b.add_check(
                    "exposure_firewall",
                    "Pare-feu nftables",
                    Severity::Pass,
                    "Pare-feu nftables actif (ruleset chargé)",
                    ev,
                    None,
                    vec!["exposure".into(), "firewall".into()],
                );
            } else if ufw_checked_inactive {
                b.add_check(
                    "exposure_ufw",
                    "Pare-feu UFW",
                    Severity::Warn,
                    "Pare-feu UFW inactif",
                    ufw_evidence,
                    Some("Activer le pare-feu : sudo ufw enable".into()),
                    vec!["exposure".into(), "firewall".into()],
                );
            } else if let Some(reason) = ufw_skip_reason {
                b.add_skipped("exposure_ufw", "Pare-feu UFW", reason);
            } else {
                b.add_check(
                    "exposure_firewall",
                    "Pare-feu Système (UFW/firewalld/nftables)",
                    Severity::Warn,
                    "Aucun pare-feu actif détecté (UFW/firewalld/nftables)",
                    vec!["Aucun backend pare-feu actif".to_string()],
                    Some("Activer un pare-feu (ex. sudo ufw enable, firewalld ou nftables).".into()),
                    vec!["exposure".into(), "firewall".into()],
                );
            }
        }
    } else {
        b.add_skipped(
            "exposure_ufw",
            "Pare-feu (UFW/firewalld/nftables)",
            "Privilèges root requis",
        );
    }

    match ctx.run_cmd("ss", &["-tulnpH"], 4) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            let listeners: Vec<String> = out
                .stdout
                .lines()
                .filter(|l| !l.trim().is_empty())
                .map(|l| l.to_string())
                .collect();
            b.metric("listening_sockets", json!(listeners.len()));

            let mut tags = vec!["exposure".into(), "ports".into()];
            if ufw_lan_only {
                tags.push("ufw_lan_only".into());
            }
            b.add_check(
                "listening_port_summary",
                "Ports Réseau en Écoute (TCP/UDP)",
                Severity::Info,
                format!("{} socket(s) en écoute détecté(s)", listeners.len()),
                listeners.into_iter().take(25).collect(),
                None,
                tags,
            );
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "ss -tulnpH expiré (timeout)"
            } else {
                "ss -tulnpH en erreur"
            };
            b.add_skipped("listening_port_summary", "Ports Réseau en Écoute (TCP/UDP)", reason);
        }
        None => {
            b.add_skipped(
                "listening_port_summary",
                "Ports Réseau en Écoute (TCP/UDP)",
                "ss indisponible",
            );
        }
    }

    b.finish()
}

fn is_active_sudoers_d_filename(name: &str) -> bool {
    !name.is_empty() && !name.ends_with('~') && !name.contains('.')
}

fn strip_sudoers_runas_and_tags<'a>(mut s: &'a str, nopasswd_active: &mut bool) -> &'a str {
    const TAGS: [&str; 16] = [
        "NOPASSWD",
        "PASSWD",
        "NOEXEC",
        "EXEC",
        "SETENV",
        "NOSETENV",
        "LOG_INPUT",
        "NOLOG_INPUT",
        "LOG_OUTPUT",
        "NOLOG_OUTPUT",
        "MAIL",
        "NOMAIL",
        "FOLLOW",
        "NOFOLLOW",
        "INTERCEPT",
        "NOINTERCEPT",
    ];

    loop {
        s = s.trim_start();
        if s.starts_with('(') {
            if let Some(end_paren) = s.find(')') {
                s = &s[end_paren + 1..];
                continue;
            }
        }
        let mut matched_tag = false;
        for tag in TAGS {
            if let Some(after_tag) = s.strip_prefix(tag) {
                let after_ws = after_tag.trim_start();
                if let Some(after_colon) = after_ws.strip_prefix(':') {
                    if tag == "NOPASSWD" {
                        *nopasswd_active = true;
                    } else if tag == "PASSWD" {
                        *nopasswd_active = false;
                    }
                    s = after_colon;
                    matched_tag = true;
                    break;
                }
            }
        }
        if !matched_tag {
            break;
        }
    }

    s.trim()
}

fn sudoers_line_grants_nopasswd_all(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return false;
    }
    let active_part = trimmed.split('#').next().unwrap_or("").trim();
    let Some((lhs, rhs)) = active_part.split_once('=') else {
        return false;
    };
    let lhs_tok = lhs.split_whitespace().next().unwrap_or("");
    if lhs_tok.starts_with("Defaults")
        || matches!(
            lhs_tok,
            "User_Alias" | "Host_Alias" | "Runas_Alias" | "Cmnd_Alias"
        )
    {
        return false;
    }

    let mut nopasswd_active = false;
    for item in rhs.split(',') {
        let cmd_part = strip_sudoers_runas_and_tags(item, &mut nopasswd_active);
        if nopasswd_active && cmd_part == "ALL" {
            return true;
        }
    }
    false
}

/// Module 17 : accounts — Comptes UID 0, mots de passe vides (/etc/shadow), sudoers NOPASSWD, groupes.
pub fn run_accounts(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::Accounts, ctx);

    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let uid0: Vec<String> = passwd
        .lines()
        .filter_map(|l| {
            let parts: Vec<&str> = l.split(':').collect();
            if parts.len() >= 3 && parts[2] == "0" {
                Some(parts[0].to_string())
            } else {
                None
            }
        })
        .collect();

    b.add_check(
        "accounts_uid0",
        "Comptes avec UID 0",
        if uid0.len() == 1 && uid0.first().map(|s| s.as_str()) == Some("root") {
            Severity::Pass
        } else {
            Severity::Crit
        },
        format!("Comptes UID 0 : {}", uid0.join(", ")),
        uid0,
        None,
        vec!["accounts".into(), "security".into()],
    );

    if b.is_root() {
        if let Ok(shadow) = fs::read_to_string("/etc/shadow") {
            let empty_pw: Vec<String> = shadow
                .lines()
                .filter_map(|l| {
                    let parts: Vec<&str> = l.split(':').collect();
                    if parts.len() >= 2 && parts[1].is_empty() {
                        Some(parts[0].to_string())
                    } else {
                        None
                    }
                })
                .collect();
            let has_empty = !empty_pw.is_empty();
            b.add_check(
                "accounts_empty_passwords",
                "Comptes sans mot de passe (/etc/shadow)",
                if has_empty {
                    Severity::Crit
                } else {
                    Severity::Pass
                },
                if has_empty {
                    format!(
                        "{} compte(s) sans mot de passe : {}",
                        empty_pw.len(),
                        empty_pw.join(", ")
                    )
                } else {
                    "Aucun compte avec mot de passe vide".to_string()
                },
                empty_pw,
                if has_empty {
                    Some("Verrouiller ou définir un mot de passe fort : sudo passwd -l <compte>".into())
                } else {
                    None
                },
                vec!["accounts".into(), "security".into()],
            );
        }

        let mut nopasswd_hits = Vec::new();
        let mut sudo_files = vec![Path::new("/etc/sudoers").to_path_buf()];
        if let Ok(rd) = fs::read_dir("/etc/sudoers.d") {
            let mut dropin_paths: Vec<PathBuf> = rd
                .flatten()
                .filter(|e| {
                    e.file_type().is_ok_and(|ft| ft.is_file())
                        && e.file_name()
                            .to_str()
                            .is_some_and(is_active_sudoers_d_filename)
                })
                .map(|e| e.path())
                .collect();
            dropin_paths.sort();
            sudo_files.extend(dropin_paths);
        }
        for sf in sudo_files {
            if let Ok(content) = fs::read_to_string(&sf) {
                for line in content.lines() {
                    if sudoers_line_grants_nopasswd_all(line) {
                        nopasswd_hits.push(format!("{}: {}", sf.display(), line.trim()));
                    }
                }
            }
        }
        let has_nopw = !nopasswd_hits.is_empty();
        b.add_check(
            "accounts_sudoers_nopasswd",
            "Règles Sudoers NOPASSWD: ALL",
            if has_nopw {
                Severity::Warn
            } else {
                Severity::Pass
            },
            if has_nopw {
                format!("{} règle(s) NOPASSWD: ALL détectée(s)", nopasswd_hits.len())
            } else {
                "Aucune règle globale NOPASSWD: ALL détectée".to_string()
            },
            nopasswd_hits,
            if has_nopw {
                Some("Restreindre NOPASSWD aux seules commandes indispensables via visudo.".into())
            } else {
                None
            },
            vec!["accounts".into(), "sudoers".into()],
        );
    }

    let group = fs::read_to_string("/etc/group").unwrap_or_default();
    let sudo_lines: Vec<String> = group
        .lines()
        .filter(|l| l.starts_with("sudo:") || l.starts_with("wheel:") || l.starts_with("adm:"))
        .map(|l| l.to_string())
        .collect();
    b.add_check(
        "accounts_privileged_groups",
        "Groupes Privilégiés (sudo/wheel/adm)",
        Severity::Info,
        format!("{} groupe(s) privilégié(s) recensé(s)", sudo_lines.len()),
        sudo_lines,
        None,
        vec!["accounts".into()],
    );

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lynis_login_defs_and_hardening_index_compute_cleanly() {
        let sample = "# comment\nUMASK\t\t027\nENCRYPT_METHOD SHA512\n";
        assert_eq!(parse_login_defs_value(sample, "UMASK").as_deref(), Some("027"));
        assert_eq!(
            parse_login_defs_value(sample, "ENCRYPT_METHOD").as_deref(),
            Some("SHA512")
        );

        let idx = compute_lynis_hardening_index(&[("a", true), ("b", true), ("c", false), ("d", true)]);
        assert_eq!(idx, 75);
    }

    #[test]
    fn nic_speed_formats_negative_and_valid_values() {
        assert_eq!(format_nic_speed(Some("-1")), "N/A");
        assert_eq!(format_nic_speed(Some("4294967295")), "N/A");
        assert_eq!(format_nic_speed(Some("1000\n")), "1000Mb/s");
        assert_eq!(format_nic_speed(None), "N/A");
    }

    #[test]
    fn octal_umask_parses_three_and_four_digits() {
        assert_eq!(parse_octal_umask("0022"), Some(0o022));
        assert_eq!(parse_octal_umask("027"), Some(0o027));
        assert_eq!(parse_octal_umask("0000"), Some(0));
        assert_eq!(parse_octal_umask("999"), None);
        assert_eq!(parse_octal_umask("non défini"), None);
    }

    #[test]
    fn sshd_parser_handles_defaults_dropins_comments_and_match() {
        let cfg = parse_sshd_config_with_dropins("# PasswordAuthentication no\n", &[]);
        assert_eq!(cfg.permit_root_login, "prohibit-password");
        assert_eq!(cfg.password_authentication, "yes");

        let main = "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes # inline\nMatch User deploy\nPermitRootLogin yes\n";
        let dropins = vec![(
            "50-cloud-init.conf".to_string(),
            "PasswordAuthentication no # hardened\nPermitRootLogin no\n".to_string(),
        )];
        let merged = parse_sshd_config_with_dropins(main, &dropins);
        assert_eq!(merged.password_authentication, "no");
        assert_eq!(merged.permit_root_login, "no");

        let parsed_t = parse_sshd_t_output("permitrootlogin no\npasswordauthentication no\n");
        assert_eq!(parsed_t.permit_root_login, "no");
        assert_eq!(parsed_t.password_authentication, "no");
    }

    #[test]
    fn ufw_analysis_requires_active_default_deny_and_no_anywhere_allow_in() {
        let lan_only_out = "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW IN    192.168.1.0/24\n";
        let a1 = analyze_ufw_status(lan_only_out);
        assert!(a1.active);
        assert!(a1.lan_only);

        let public_allow = "Status: active\nDefault: deny (incoming), allow (outgoing)\n\nTo                         Action      From\n--                         ------      ----\n80/tcp                     ALLOW IN    Anywhere\n";
        let a2 = analyze_ufw_status(public_allow);
        assert!(a2.active);
        assert!(!a2.lan_only);

        let default_allow = "Status: active\nDefault: allow (incoming), allow (outgoing)\n";
        let a3 = analyze_ufw_status(default_allow);
        assert!(a3.active);
        assert!(!a3.lan_only);

        let inactive = "Status: inactive\n";
        let a4 = analyze_ufw_status(inactive);
        assert!(!a4.active);
        assert!(!a4.lan_only);
    }

    #[test]
    fn sudoers_filter_and_nopasswd_tokenizer_work() {
        assert!(is_active_sudoers_d_filename("90-custom"));
        assert!(!is_active_sudoers_d_filename("90-custom.bak"));
        assert!(!is_active_sudoers_d_filename("README.txt"));
        assert!(!is_active_sudoers_d_filename("90-custom~"));
        assert!(!is_active_sudoers_d_filename(".hidden"));

        assert!(sudoers_line_grants_nopasswd_all("alice ALL=(ALL) NOPASSWD: ALL"));
        assert!(sudoers_line_grants_nopasswd_all("alice ALL=(ALL) NOPASSWD:SETENV: ALL"));
        assert!(sudoers_line_grants_nopasswd_all("alice ALL=(ALL) NOPASSWD:SETENV:ALL # note"));
        assert!(sudoers_line_grants_nopasswd_all("alice ALL=(ALL) NOPASSWD: /bin/ls, ALL"));
        assert!(!sudoers_line_grants_nopasswd_all("alice ALL=(ALL) NOPASSWD: /bin/ls # ALL"));
        assert!(!sudoers_line_grants_nopasswd_all("alice ALL=(ALL) NOPASSWD: /bin/ls, PASSWD: ALL"));
        assert!(!sudoers_line_grants_nopasswd_all("Defaults env_reset"));
    }

    #[test]
    fn iw_power_save_parser_handles_on_off_and_invalid() {
        assert_eq!(parse_iw_power_save("Power save: on\n").as_deref(), Some("on"));
        assert_eq!(parse_iw_power_save("Power save: off\n").as_deref(), Some("off"));
        assert_eq!(parse_iw_power_save("Power save: unknown\n"), None);
        assert_eq!(parse_iw_power_save(""), None);
    }
}
