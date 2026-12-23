use super::ModuleBuilder;
use crate::cmd;
use crate::context::AuditContext;
use regex::Regex;
use serde_json::json;
use std::fs;
use std::path::Path;
use sysaudit_protocol::{ModuleId, ModuleReport, Severity};

// ============================================================================
// MODULE 21 : display_drm — Écrans, DRM, Câblage HDMI/DP, EDID & Priorité
// ============================================================================

#[derive(Debug)]
struct EdidSummary {
    manufacturer: String,
    model_name: Option<String>,
    preferred_mode: Option<String>,
    checksum_ok: bool,
}

fn parse_edid(raw: &[u8]) -> Option<EdidSummary> {
    if raw.len() < 128 {
        return None;
    }
    let header: [u8; 8] = [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    if raw.get(0..8) != Some(&header[..]) {
        return None;
    }
    let sum: u8 = raw.iter().take(128).fold(0u8, |acc, &b| acc.wrapping_add(b));
    let checksum_ok = sum == 0;

    // Manufacturer PNP ID (bytes 8..10)
    let mfg_word = u16::from_be_bytes([raw[8], raw[9]]);
    let c1 = (((mfg_word >> 10) & 0x1F) as u8)
        .saturating_add(b'A')
        .saturating_sub(1) as char;
    let c2 = (((mfg_word >> 5) & 0x1F) as u8)
        .saturating_add(b'A')
        .saturating_sub(1) as char;
    let c3 = ((mfg_word & 0x1F) as u8)
        .saturating_add(b'A')
        .saturating_sub(1) as char;
    let manufacturer = format!("{}{}{}", c1, c2, c3);

    // Preferred timing from first DTD (bytes 54..72)
    let preferred_mode = if raw[54] != 0 || raw[55] != 0 {
        let h_active = u16::from(raw[56]) | (u16::from(raw[58] >> 4) << 8);
        let v_active = u16::from(raw[59]) | (u16::from(raw[61] >> 4) << 8);
        if h_active > 0 && v_active > 0 {
            Some(format!("{}x{}", h_active, v_active))
        } else {
            None
        }
    } else {
        None
    };

    // Monitor name descriptor (tag 0xFC) in 4 descriptor slots (54, 72, 90, 108)
    let mut model_name = None;
    for offset in [54usize, 72, 90, 108] {
        if let Some(block) = raw.get(offset..offset + 18) {
            if block[0] == 0 && block[1] == 0 && block[2] == 0 && block[3] == 0xFC {
                let name = String::from_utf8_lossy(&block[5..18])
                    .trim_matches(|c: char| {
                        c == '\n' || c == '\r' || c == '\0' || c.is_whitespace()
                    })
                    .to_string();
                if !name.is_empty() {
                    model_name = Some(name);
                    break;
                }
            }
        }
    }

    Some(EdidSummary {
        manufacturer,
        model_name,
        preferred_mode,
        checksum_ok,
    })
}

#[derive(Debug, Clone)]
pub struct DisplayRefreshInfo {
    pub output: String,
    pub active_mode: String,
    pub active_hz: f64,
    pub max_hz_for_mode: f64,
    pub is_suboptimal: bool,
}

/// Analyse la sortie `xrandr --query` pour détecter les écrans >= 120 Hz bridés à ~60 Hz.
pub fn analyze_xrandr_refresh_rates(stdout: &str) -> Vec<DisplayRefreshInfo> {
    let mut results = Vec::new();
    let mut current_output: Option<String> = None;
    let mut active_mode: Option<String> = None;
    let mut active_hz = 0.0_f64;
    let mut mode_max_hz: std::collections::BTreeMap<String, f64> = std::collections::BTreeMap::new();

    let flush = |out_opt: &mut Option<String>,
                 act_mode: &mut Option<String>,
                 act_hz: &mut f64,
                 map: &mut std::collections::BTreeMap<String, f64>,
                 acc: &mut Vec<DisplayRefreshInfo>| {
        if let (Some(output), Some(mode)) = (out_opt.take(), act_mode.take()) {
            let max_hz = map.get(&mode).copied().unwrap_or(*act_hz);
            let is_suboptimal = *act_hz > 0.0 && *act_hz <= 65.0 && max_hz >= 115.0;
            acc.push(DisplayRefreshInfo {
                output,
                active_mode: mode,
                active_hz: *act_hz,
                max_hz_for_mode: max_hz,
                is_suboptimal,
            });
        }
        *act_hz = 0.0;
        map.clear();
    };

    for line in stdout.lines() {
        if !line.starts_with(' ') && !line.starts_with('\t') {
            flush(
                &mut current_output,
                &mut active_mode,
                &mut active_hz,
                &mut mode_max_hz,
                &mut results,
            );
            if line.contains(" connected ") {
                if let Some(name) = line.split_whitespace().next() {
                    current_output = Some(name.to_string());
                }
            }
            continue;
        }

        if current_output.is_none() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 2 || !cols[0].contains('x') {
            continue;
        }
        let res = cols[0].to_string();
        for tok in &cols[1..] {
            let is_act = tok.contains('*');
            let clean = tok.trim_end_matches(['*', '+']);
            if let Ok(hz) = clean.parse::<f64>() {
                if hz > 0.0 && hz < 1000.0 {
                    let entry = mode_max_hz.entry(res.clone()).or_insert(0.0);
                    if hz > *entry {
                        *entry = hz;
                    }
                    if is_act {
                        active_mode = Some(res.clone());
                        active_hz = hz;
                    }
                }
            }
        }
    }

    flush(
        &mut current_output,
        &mut active_mode,
        &mut active_hz,
        &mut mode_max_hz,
        &mut results,
    );
    results
}

const DRM_KERNEL_ERR_RE: &str = r"(?i)(drm:.*error|link training|edid.*invalid|flip_done timed out|amdgpu.*(error|reset|timeout)|\bxe\b.*error|i915.*(hang|error|fifo underrun))";
const FIRMWARE_WIFI_ERR_RE: &str = r"(?i)(direct firmware load for .* failed|firmware: failed to load|iwlwifi.*(error|microcode sw error|failed)|r8169.*(error|tx timeout|failed)|rtw88.*(failed|timed out))";

fn is_cinnamon_desktop(desktop: Option<&str>) -> bool {
    desktop.is_some_and(|raw| {
        raw.split(':').any(|part| {
            let t = part.trim();
            t.eq_ignore_ascii_case("x-cinnamon") || t.eq_ignore_ascii_case("cinnamon")
        })
    })
}

fn parse_gsettings_bool(stdout: &str) -> Option<bool> {
    match stdout.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn is_safe_posix_username(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !name.starts_with('-')
        && name != "root"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn lookup_passwd_user(
    passwd: &str,
    target_user: Option<&str>,
    target_uid: Option<u32>,
) -> Option<(String, u32)> {
    for line in passwd.lines() {
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() < 4 {
            continue;
        }
        let user = cols[0].trim();
        let Ok(uid) = cols[2].trim().parse::<u32>() else {
            continue;
        };
        if uid == 0 || !is_safe_posix_username(user) {
            continue;
        }
        let matched_user = target_user.is_some_and(|u| u == user);
        let matched_uid = target_uid.is_some_and(|id| id == uid);
        if matched_user || matched_uid {
            return Some((user.to_string(), uid));
        }
    }
    None
}

fn resolve_active_desktop_user(ctx: &AuditContext) -> Option<(String, u32)> {
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    let user_hint = ctx
        .session_env
        .as_ref()
        .and_then(|s| s.user.clone())
        .or_else(|| std::env::var("SUDO_USER").ok())
        .map(|u| u.trim().to_string())
        .filter(|u| is_safe_posix_username(u));
    if let Some(ref u) = user_hint {
        if let Some(found) = lookup_passwd_user(&passwd, Some(u.as_str()), None) {
            return Some(found);
        }
    }
    let uid_hint = ["PKEXEC_UID", "SUDO_UID"]
        .into_iter()
        .filter_map(|k| std::env::var(k).ok())
        .filter_map(|v| v.trim().parse::<u32>().ok())
        .find(|&id| id != 0)?;
    lookup_passwd_user(&passwd, None, Some(uid_hint))
}

fn read_muffin_unredirect_fullscreen(ctx: &AuditContext) -> Option<bool> {
    let desktop = ctx
        .session_env
        .as_ref()
        .and_then(|s| s.xdg_current_desktop.clone())
        .or_else(|| std::env::var("XDG_CURRENT_DESKTOP").ok());
    if !is_cinnamon_desktop(desktop.as_deref()) || !cmd::command_exists("gsettings") {
        return None;
    }

    let out = if !ctx.ran_as_root {
        ctx.run_cmd(
            "gsettings",
            &[
                "get",
                "org.cinnamon.muffin",
                "unredirect-fullscreen-windows",
            ],
            2,
        )?
    } else {
        let (user, uid) = resolve_active_desktop_user(ctx)?;
        let runtime_dir = format!("/run/user/{}", uid);
        let bus_socket = format!("{}/bus", runtime_dir);
        let mut owned_args = Vec::new();
        if Path::new(&runtime_dir).is_dir() {
            owned_args.push(format!("XDG_RUNTIME_DIR={}", runtime_dir));
        }
        if Path::new(&bus_socket).exists() {
            owned_args.push(format!("DBUS_SESSION_BUS_ADDRESS=unix:path={}", bus_socket));
        }

        let (prog, mut args): (&str, Vec<&str>) = if cmd::command_exists("runuser") {
            ("runuser", vec!["-u", user.as_str(), "--", "env"])
        } else if cmd::command_exists("sudo") {
            ("sudo", vec!["-n", "-u", user.as_str(), "--", "env"])
        } else {
            return None;
        };
        for env_kv in &owned_args {
            args.push(env_kv.as_str());
        }
        args.extend([
            "gsettings",
            "get",
            "org.cinnamon.muffin",
            "unredirect-fullscreen-windows",
        ]);
        ctx.run_cmd(prog, &args, 3)?
    };

    if out.timed_out || out.cancelled || out.exit_code != 0 {
        return None;
    }
    parse_gsettings_bool(&out.stdout)
}

pub fn run_display_drm_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::DisplayDrm, ctx);

    let mut connected_ev = Vec::new();
    let mut disconnected_count = 0usize;
    let mut edid_issues = Vec::new();
    let mut disabled_connected = Vec::new();
    let mut hdmi_count = 0usize;
    let mut dp_count = 0usize;

    if let Ok(entries) = fs::read_dir("/sys/class/drm") {
        let mut dirs: Vec<_> = entries.flatten().collect();
        dirs.sort_by_key(|e| e.file_name());

        for entry in dirs {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("card") || !name.contains('-') {
                continue;
            }
            let p = entry.path();
            let status = cmd::read_trimmed(p.join("status")).unwrap_or_else(|| "unknown".into());
            let enabled = cmd::read_trimmed(p.join("enabled")).unwrap_or_else(|| "unknown".into());

            if status != "connected" {
                disconnected_count += 1;
                continue;
            }

            if name.contains("HDMI") {
                hdmi_count += 1;
            } else if name.contains("DP-") || name.contains("eDP-") {
                dp_count += 1;
            }

            if enabled == "disabled" {
                disabled_connected.push(name.clone());
            }

            let top_mode = fs::read_to_string(p.join("modes"))
                .ok()
                .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
                .unwrap_or_else(|| "aucun mode".into());

            let edid_bytes = fs::read(p.join("edid")).unwrap_or_default();
            let edid_desc = if edid_bytes.is_empty() {
                edid_issues.push(format!(
                    "{} : EDID vide (câble HDMI/DP défectueux ou adaptateur passif)",
                    name
                ));
                "EDID=ABSENT".to_string()
            } else if let Some(edid) = parse_edid(&edid_bytes) {
                if !edid.checksum_ok {
                    edid_issues.push(format!("{} : checksum EDID invalide", name));
                }
                format!(
                    "EDID={} ({}) pref={} cksum={}",
                    edid.manufacturer,
                    edid.model_name.as_deref().unwrap_or("N/A"),
                    edid.preferred_mode.as_deref().unwrap_or("N/A"),
                    if edid.checksum_ok { "OK" } else { "ERR" }
                )
            } else {
                edid_issues.push(format!(
                    "{} : en-tête EDID corrompu ({} octets)",
                    name,
                    edid_bytes.len()
                ));
                "EDID=CORROMPU".to_string()
            };

            connected_ev.push(format!(
                "{} | status={} | enabled={} | max_mode={} | {}",
                name, status, enabled, top_mode, edid_desc
            ));
        }
    }

    b.metric("connected_displays", json!(connected_ev.len()));
    b.metric("disconnected_ports", json!(disconnected_count));
    b.metric("hdmi_connected", json!(hdmi_count));
    b.metric("dp_connected", json!(dp_count));
    b.metric("edid_issues", json!(edid_issues.len()));

    let connected_empty = connected_ev.is_empty();
    b.add_check(
        "display_drm_connectors",
        "Connecteurs DRM & Câblage (HDMI / DP / eDP)",
        if connected_empty {
            Severity::Info
        } else if !disabled_connected.is_empty() {
            Severity::Warn
        } else {
            Severity::Pass
        },
        format!(
            "{} écran(s) connecté(s) (DP/eDP: {}, HDMI: {}), {} port(s) libre(s)",
            connected_ev.len(),
            dp_count,
            hdmi_count,
            disconnected_count
        ),
        connected_ev,
        if !disabled_connected.is_empty() {
            Some(format!(
                "Connecteur(s) branché(s) mais désactivé(s) ({}) : vérifier la priorité d'affichage ou le câble.",
                disabled_connected.join(", ")
            ))
        } else {
            None
        },
        vec!["display".into(), "drm".into()],
    );

    if !edid_issues.is_empty() {
        b.add_check(
            "display_edid_integrity",
            "Intégrité EDID des Écrans",
            Severity::Warn,
            format!("{} anomalie(s) EDID détectée(s)", edid_issues.len()),
            edid_issues,
            Some("Tester un câble HDMI 2.0+/DP 1.4 certifié ou éviter les adaptateurs passifs.".into()),
            vec!["display".into(), "edid".into()],
        );
    } else if connected_empty {
        b.add_check(
            "display_edid_integrity",
            "Intégrité EDID des Écrans",
            Severity::Info,
            "Aucun écran connecté détecté via /sys/class/drm (hôte headless ou VM)",
            Vec::new(),
            None,
            vec!["display".into(), "edid".into()],
        );
    } else {
        b.add_check(
            "display_edid_integrity",
            "Intégrité EDID des Écrans",
            Severity::Pass,
            "Tous les écrans connectés exposent un bloc EDID valide",
            Vec::new(),
            None,
            vec!["display".into(), "edid".into()],
        );
    }

    // Priorité d'écran & taux de rafraîchissement : vérifier Wayland AVANT DISPLAY (Xwayland)
    let session_env = ctx.session_env.as_ref();
    let display_val = session_env
        .and_then(|s| s.display.clone())
        .or_else(|| std::env::var("DISPLAY").ok());
    let xauth_val = session_env
        .and_then(|s| s.xauthority.clone())
        .or_else(|| std::env::var("XAUTHORITY").ok());
    let wayland_val = session_env
        .and_then(|s| s.wayland_display.clone())
        .or_else(|| std::env::var("WAYLAND_DISPLAY").ok());
    let xdg_session_type = session_env
        .and_then(|s| s.xdg_session_type.clone())
        .or_else(|| std::env::var("XDG_SESSION_TYPE").ok());
    let is_wayland = wayland_val.as_deref().is_some_and(|w| !w.trim().is_empty())
        || xdg_session_type
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("wayland"));

    if is_wayland {
        let wl_label = wayland_val.as_deref().unwrap_or("wayland");
        b.add_check(
            "display_xrandr_priority",
            "Session Graphique Wayland",
            Severity::Info,
            format!(
                "Session Wayland active ({}) — connecteurs DRM/EDID analysés directement",
                wl_label
            ),
            vec![format!("WAYLAND_DISPLAY={}", wl_label)],
            None,
            vec!["display".into(), "wayland".into()],
        );
    } else if let Some(ref disp) = display_val {
        if cmd::command_exists("xrandr") {
            let mut env_pairs: Vec<(&str, &str)> = vec![("DISPLAY", disp.as_str())];
            if let Some(ref xa) = xauth_val {
                env_pairs.push(("XAUTHORITY", xa.as_str()));
            }
            match ctx.run_cmd_with_env("xrandr", &["--query"], &env_pairs, 4) {
                Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                    let mut primary_line = None;
                    let mut active_lines = Vec::new();
                    for line in out.stdout.lines() {
                        if line.contains(" connected ") {
                            if line.contains(" primary ") {
                                primary_line = Some(line.trim().to_string());
                            }
                            active_lines.push(line.trim().to_string());
                        } else if line.contains('*') {
                            active_lines.push(format!("  mode actif: {}", line.trim()));
                        }
                    }
                    let primary_missing = primary_line.is_none();
                    let active_count = active_lines.len();
                    b.add_check(
                        "display_xrandr_priority",
                        "Priorité d'Affichage (X11)",
                        if !primary_missing || active_count <= 2 {
                            Severity::Pass
                        } else {
                            Severity::Warn
                        },
                        primary_line
                            .unwrap_or_else(|| "Aucun écran marqué 'primary' explicite".into()),
                        active_lines,
                        if primary_missing && active_count > 2 {
                            Some("Définir explicitement l'écran principal dans les paramètres d'affichage ou via xrandr --primary.".into())
                        } else {
                            None
                        },
                        vec!["display".into(), "x11".into()],
                    );

                    // Analyse des taux de rafraîchissement (détection écran >= 120 Hz bridé à 60 Hz)
                    let rates = analyze_xrandr_refresh_rates(&out.stdout);
                    if !rates.is_empty() {
                        let mut rate_ev = Vec::new();
                        let mut suboptimal_cmds = Vec::new();
                        for r in &rates {
                            rate_ev.push(format!(
                                "{} ({}) : actif {:.1} Hz / max dispo {:.1} Hz{}",
                                r.output,
                                r.active_mode,
                                r.active_hz,
                                r.max_hz_for_mode,
                                if r.is_suboptimal {
                                    " [SOUS-OPTIMAL]"
                                } else {
                                    ""
                                }
                            ));
                            if r.is_suboptimal {
                                suboptimal_cmds.push(format!(
                                    "xrandr --output {} --mode {} --rate {:.0}",
                                    r.output, r.active_mode, r.max_hz_for_mode
                                ));
                            }
                        }
                        let sub_count = suboptimal_cmds.len();
                        b.metric("suboptimal_refresh_displays", json!(sub_count));
                        b.add_check(
                            "display_refresh_rate",
                            "Taux de Rafraîchissement Écrans (60 Hz vs 120+ Hz)",
                            if sub_count > 0 {
                                Severity::Warn
                            } else {
                                Severity::Pass
                            },
                            if sub_count > 0 {
                                format!(
                                    "{} écran(s) haute fréquence (>= 120 Hz) actuellement bridé(s) à ~60 Hz",
                                    sub_count
                                )
                            } else {
                                format!(
                                    "Fréquence optimale sur {} écran(s) actif(s)",
                                    rates.len()
                                )
                            },
                            rate_ev,
                            if sub_count > 0 {
                                Some(format!(
                                    "Passer l'écran à sa fréquence native : {}",
                                    suboptimal_cmds.join(" && ")
                                ))
                            } else {
                                None
                            },
                            vec!["display".into(), "refresh_rate".into()],
                        );
                    }
                }
                Some(out) => {
                    let reason = if out.cancelled {
                        "Vérification annulée"
                    } else if out.timed_out {
                        "xrandr --query expiré (timeout)"
                    } else {
                        "xrandr --query en erreur"
                    };
                    b.add_skipped(
                        "display_xrandr_priority",
                        "Priorité d'Affichage & Fréquences (X11)",
                        reason,
                    );
                }
                None => {
                    b.add_skipped(
                        "display_xrandr_priority",
                        "Priorité d'Affichage & Fréquences (X11)",
                        "xrandr indisponible",
                    );
                }
            }
        } else {
            b.add_skipped(
                "display_xrandr_priority",
                "Priorité d'Affichage & Fréquences (X11)",
                "xrandr non installé",
            );
        }
    } else {
        b.add_skipped(
            "display_xrandr_priority",
            "Priorité d'Affichage & Fréquences (X11)",
            "Session X11 (DISPLAY) non exposée dans le contexte root/TTY",
        );
    }

    // Erreurs DRM/GPU dans les logs noyau mutualisés (`AuditContext::kernel_journal`)
    if let Some(klog) = ctx.kernel_journal() {
        let re = Regex::new(DRM_KERNEL_ERR_RE);
        if let Ok(pattern) = re {
            let matches: Vec<String> = klog
                .lines()
                .filter(|l| pattern.is_match(l))
                .map(|l| l.to_string())
                .collect();
            b.metric("drm_kernel_errors", json!(matches.len()));
            b.add_check(
                "display_drm_kernel_errors",
                "Erreurs Noyau DRM / Lien HDMI-DP (journalctl -k)",
                if matches.is_empty() {
                    Severity::Pass
                } else if matches.len() >= 5 {
                    Severity::Crit
                } else {
                    Severity::Warn
                },
                if matches.is_empty() {
                    "Aucune erreur de lien DRM/GPU/EDID détectée sur ce boot".to_string()
                } else {
                    format!(
                        "{} événement(s) d'erreur DRM/GPU/lien détecté(s)",
                        matches.len()
                    )
                },
                matches.iter().take(15).cloned().collect(),
                if matches.is_empty() {
                    None
                } else {
                    Some("Vérifier le câble DP/HDMI, la version du pilote amdgpu/xe et les paramètres noyau.".into())
                },
                vec!["display".into(), "drm".into(), "gpu".into()],
            );
        }
    } else {
        b.add_skipped(
            "display_drm_kernel_errors",
            "Erreurs Noyau DRM / Lien HDMI-DP (journalctl -k)",
            "Journal noyau indisponible ou restreint (privilèges root requis)",
        );
    }

    if let Some(unredirect) = read_muffin_unredirect_fullscreen(ctx) {
        b.metric("compositor_unredirect_fullscreen", json!(unredirect));
    }

    b.finish()
}

// ============================================================================
// MODULE 22 : dns_adguard — AdGuard Home, Port 53, Conflits & VPN
// ============================================================================

fn read_process_rss_mib(pid_str: &str) -> Option<f64> {
    let status = fs::read_to_string(format!("/proc/{}/status", pid_str)).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kb = rest.split_whitespace().next()?.parse::<f64>().ok()?;
            return Some(kb / 1024.0);
        }
    }
    None
}

fn is_vpn_iface_active(operstate: &str, flags_hex: Option<&str>) -> bool {
    if let Some(raw) = flags_hex {
        let hex_str = raw.trim().trim_start_matches("0x").trim_start_matches("0X");
        if let Ok(flags) = u32::from_str_radix(hex_str, 16) {
            return (flags & 0x1) != 0;
        }
    }
    !operstate.trim().eq_ignore_ascii_case("down")
}

fn extract_resolv_nameserver_ips(resolv_conf: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for line in resolv_conf.lines() {
        let stripped = line.split(['#', ';']).next().unwrap_or("").trim();
        let mut cols = stripped.split_whitespace();
        if cols.next() == Some("nameserver") {
            if let Some(ip) = cols.next() {
                ips.push(ip.to_string());
            }
        }
    }
    ips
}

fn host_has_default_route_or_online() -> bool {
    if let Ok(route4) = fs::read_to_string("/proc/net/route") {
        for line in route4.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2 && cols[1] == "00000000" {
                return true;
            }
        }
    }
    if let Ok(route6) = fs::read_to_string("/proc/net/ipv6_route") {
        for line in route6.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 2
                && cols[0] == "00000000000000000000000000000000"
                && cols[1] == "00"
            {
                return true;
            }
        }
    }
    false
}

pub fn run_dns_adguard_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::DnsAdguard, ctx);

    // 1. Détection installation & service AdGuard Home
    let ag_paths = [
        "/opt/AdGuardHome/AdGuardHome",
        "/usr/local/bin/AdGuardHome",
        "/etc/AdGuardHome/AdGuardHome.yaml",
        "/opt/AdGuardHome/AdGuardHome.yaml",
    ];
    let ag_installed = ag_paths.iter().any(|p| Path::new(p).exists());
    let ag_active = ctx
        .run_cmd("systemctl", &["is-active", "AdGuardHome"], 3)
        .map(|o| o.stdout.trim() == "active")
        .unwrap_or(false);

    b.metric("adguard_installed", json!(ag_installed));
    b.metric("adguard_active", json!(ag_active));

    if ag_installed || ag_active {
        let mut ev = vec![format!("installed={}, service_active={}", ag_installed, ag_active)];
        let mut rss_mib = None;
        if let Some(pout) = ctx.run_cmd("pgrep", &["-x", "AdGuardHome"], 3) {
            if let Some(pid) = pout.stdout.lines().next().map(|s| s.trim()) {
                if !pid.is_empty() {
                    rss_mib = read_process_rss_mib(pid);
                    if let Some(mb) = rss_mib {
                        b.metric("adguard_rss_mib", json!((mb * 10.0).round() / 10.0));
                        ev.push(format!("PID={} | VmRSS={:.1} MiB", pid, mb));
                    }
                }
            }
        }
        let high_rss = rss_mib.is_some_and(|mb| mb > 512.0);
        let sev = if !ag_active || high_rss {
            Severity::Warn
        } else {
            Severity::Pass
        };
        let (summary, remediation) = if !ag_active {
            (
                "AdGuard Home installé mais service inactif".to_string(),
                Some("Vérifier : sudo systemctl status AdGuardHome && journalctl -u AdGuardHome -n 30".into()),
            )
        } else if high_rss {
            (
                format!(
                    "AdGuard Home actif mais consommation mémoire élevée (RSS: {:.1} MiB > 512 MiB)",
                    rss_mib.unwrap_or(0.0)
                ),
                Some("Réduire la taille du cache DNS, des listes de filtrage ou de la rétention des journaux dans AdGuard Home.".into()),
            )
        } else {
            (
                format!("AdGuard Home actif (RSS: {:.1} MiB)", rss_mib.unwrap_or(0.0)),
                None,
            )
        };
        b.add_check(
            "adguard_service_health",
            "Service & Mémoire AdGuard Home",
            sev,
            summary,
            ev,
            remediation,
            vec!["dns".into(), "adguard".into()],
        );
    } else {
        b.add_check(
            "adguard_service_health",
            "Service AdGuard Home",
            Severity::Info,
            "AdGuard Home non installé sur cette machine",
            Vec::new(),
            None,
            vec!["dns".into()],
        );
    }

    // 2. Inspection port 53 & conflits systemd-resolved / AdGuardHome
    match ctx.run_cmd("ss", &["-tulnpH", "sport", "=", ":53"], 4) {
        Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
            let listeners: Vec<String> = out
                .stdout
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let has_resolved = listeners.iter().any(|l| l.contains("systemd-resolve"));
            let has_adguard = listeners.iter().any(|l| l.contains("AdGuardHome"));
            let conflict = has_resolved && has_adguard;
            let pids_hidden = !b.is_root()
                && !listeners.is_empty()
                && !listeners.iter().any(|l| l.contains("users:"));

            b.metric("port53_listeners", json!(listeners.len()));
            b.metric("port53_conflict", json!(conflict));

            let (id, sev, summary) = if conflict {
                (
                    "dns_port_53_conflict",
                    Severity::Crit,
                    "Conflit détecté sur le port 53 : systemd-resolved et AdGuardHome écoutent simultanément".to_string(),
                )
            } else if pids_hidden {
                (
                    "dns_port_53_unprivileged",
                    Severity::Info,
                    format!(
                        "{} socket(s) sur le port 53 (noms de processus masqués sans privilèges root)",
                        listeners.len()
                    ),
                )
            } else if has_adguard {
                (
                    "dns_port_53_non_resolved",
                    Severity::Pass,
                    "Port 53 géré proprement par AdGuardHome".to_string(),
                )
            } else if listeners.is_empty() {
                (
                    "dns_port_53_empty",
                    Severity::Info,
                    "Aucun résolveur local en écoute sur le port 53 (DNS externe/DHCP)".to_string(),
                )
            } else {
                (
                    "dns_port_53_ok",
                    Severity::Pass,
                    format!("{} socket(s) en écoute sur le port 53", listeners.len()),
                )
            };

            b.add_check(
                id,
                "Occupation & Conflits Port 53 (DNS)",
                sev,
                summary,
                listeners,
                if conflict {
                    Some("Définir DNSStubListener=no dans /etc/systemd/resolved.conf.d/adguard.conf (désactive le stub listener sur le port 53) puis redémarrer systemd-resolved.".into())
                } else {
                    None
                },
                vec!["dns".into(), "port53".into()],
            );
        }
        Some(out) => {
            let reason = if out.cancelled {
                "Vérification annulée"
            } else if out.timed_out {
                "ss port 53 expiré (timeout)"
            } else {
                "ss port 53 en erreur"
            };
            b.add_skipped(
                "dns_port_53",
                "Occupation & Conflits Port 53 (DNS)",
                reason,
            );
        }
        None => {
            b.add_skipped(
                "dns_port_53",
                "Occupation & Conflits Port 53 (DNS)",
                "ss indisponible",
            );
        }
    }

    // 3. Interfaces VPN (NordVPN / WireGuard) & cohérence /etc/resolv.conf (mutualisé)
    let mut vpn_ifaces = Vec::new();
    let mut active_vpn_ifaces = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("nordlynx")
                || name.starts_with("wg")
                || name.starts_with("tun")
                || name.starts_with("tailscale")
            {
                let state = cmd::read_trimmed(entry.path().join("operstate"))
                    .unwrap_or_else(|| "unknown".into());
                let flags_raw = cmd::read_trimmed(entry.path().join("flags"));
                let active = is_vpn_iface_active(&state, flags_raw.as_deref());
                let desc = format!("{} ({})", name, state);
                if active {
                    active_vpn_ifaces.push(desc.clone());
                }
                vpn_ifaces.push(desc);
            }
        }
    }
    let ns_ips = extract_resolv_nameserver_ips(ctx.resolv_conf());
    let nameservers: Vec<String> = ns_ips
        .iter()
        .map(|ip| format!("nameserver {}", ip))
        .collect();
    let points_local = ns_ips.iter().any(|ip| ip == "127.0.0.1" || ip == "::1");

    let vpn_bypass_warning = ag_active && !active_vpn_ifaces.is_empty() && !points_local;
    let mut vpn_ev = vpn_ifaces.clone();
    vpn_ev.extend(nameservers);

    b.add_check(
        "dns_vpn_coherence",
        "Cohérence Pile VPN (NordLynx/WireGuard) & DNS",
        if vpn_bypass_warning {
            Severity::Warn
        } else {
            Severity::Pass
        },
        if vpn_bypass_warning {
            "VPN actif mais /etc/resolv.conf ne pointe plus vers AdGuard Home local".to_string()
        } else if !active_vpn_ifaces.is_empty() {
            format!(
                "VPN actif ({}) cohérent avec la configuration DNS",
                active_vpn_ifaces.join(", ")
            )
        } else if !vpn_ifaces.is_empty() {
            format!(
                "Interface(s) VPN inactive(s) ({})",
                vpn_ifaces.join(", ")
            )
        } else {
            "Aucun tunnel VPN actif détecté".to_string()
        },
        vpn_ev,
        if vpn_bypass_warning {
            Some("Configurer le DNS personnalisé du VPN (ex: nordvpn set dns 127.0.0.1) si filtrage AdGuard souhaité.".into())
        } else {
            None
        },
        vec!["dns".into(), "vpn".into()],
    );

    // 4. Test passif de résolution DNS (timeout resserré en mode Rapide)
    if cmd::command_exists("getent") {
        let probe_timeout = if ctx.fast_mode { 2 } else { 4 };
        let start = std::time::Instant::now();
        if let Some(out) = ctx.run_cmd("getent", &["ahosts", "deb.debian.org"], probe_timeout) {
            if out.cancelled {
                b.add_skipped(
                    "dns_resolution_probe",
                    "Test de Résolution DNS (deb.debian.org)",
                    "Vérification annulée",
                );
            } else {
                let ms = start.elapsed().as_millis();
                let ok = !out.timed_out && out.exit_code == 0 && !out.stdout.trim().is_empty();
                b.metric("dns_lookup_ms", json!(ms as u64));
                if !ok && (ns_ips.is_empty() || !host_has_default_route_or_online()) {
                    b.add_skipped(
                        "dns_resolution_probe",
                        "Test de Résolution DNS (deb.debian.org)",
                        "Hôte hors-ligne ou sans route par défaut / résolveur DNS",
                    );
                } else {
                    b.add_check(
                        "dns_resolution_probe",
                        "Test de Résolution DNS (deb.debian.org)",
                        if ok { Severity::Pass } else { Severity::Crit },
                        if ok {
                            format!("Résolution opérationnelle en {} ms", ms)
                        } else {
                            "Échec de résolution DNS sur deb.debian.org".to_string()
                        },
                        out.stdout.lines().take(3).map(|l| l.to_string()).collect(),
                        if !ok {
                            Some("Vérifier la connectivité upstream AdGuard Home (DoQ/DoH) et /etc/resolv.conf.".into())
                        } else {
                            None
                        },
                        vec!["dns".into(), "network".into()],
                    );
                }
            }
        }
    }

    b.finish()
}

// ============================================================================
// MODULE 23 : updates_kernel — APT, Flatpak, Firmware, Reboot, DKMS, Wi-Fi
// ============================================================================

pub fn run_updates_kernel_ctx(ctx: &AuditContext) -> ModuleReport {
    let mut b = ModuleBuilder::new_with_ctx(ModuleId::UpdatesKernel, ctx);

    // 1. Mises à jour APT en lecture seule (sans verrouiller ni modifier le cache)
    if cmd::command_exists("apt-get") {
        let apt_timeout = if ctx.fast_mode { 4 } else { 8 };
        match ctx.run_cmd(
            "apt-get",
            &["-s", "-o", "Debug::NoLocking=true", "--with-new-pkgs", "upgrade"],
            apt_timeout,
        ) {
            Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                let mut total_upg = Vec::new();
                let mut sec_upg = Vec::new();
                for line in out.stdout.lines() {
                    if let Some(rest) = line.strip_prefix("Inst ") {
                        total_upg.push(rest.to_string());
                        if rest.to_ascii_lowercase().contains("security") {
                            sec_upg.push(rest.to_string());
                        }
                    }
                }
                b.metric("apt_upgradable_total", json!(total_upg.len()));
                b.metric("apt_upgradable_security", json!(sec_upg.len()));

                let sev = if !sec_upg.is_empty() || total_upg.len() > 25 {
                    Severity::Warn
                } else if total_upg.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Info
                };
                b.add_check(
                    "updates_apt_pending",
                    "Mises à Jour APT Disponibles (Lecture Seule)",
                    sev,
                    format!(
                        "{} paquet(s) à mettre à jour dont {} sécurité",
                        total_upg.len(),
                        sec_upg.len()
                    ),
                    total_upg.into_iter().take(15).collect(),
                    if sev != Severity::Pass {
                        Some("Appliquer les mises à jour : sudo apt update && sudo apt upgrade".into())
                    } else {
                        None
                    },
                    vec!["updates".into(), "apt".into()],
                );
            }
            Some(out) => {
                let reason = if out.cancelled {
                    "Vérification annulée"
                } else if out.timed_out {
                    "apt-get -s expiré (timeout)"
                } else {
                    "apt-get -s en erreur"
                };
                b.add_skipped(
                    "updates_apt_pending",
                    "Mises à Jour APT Disponibles (Lecture Seule)",
                    reason,
                );
            }
            None => {
                b.add_skipped(
                    "updates_apt_pending",
                    "Mises à Jour APT Disponibles (Lecture Seule)",
                    "apt-get indisponible",
                );
            }
        }
    } else {
        b.add_skipped("updates_apt_pending", "Mises à Jour APT", "apt-get indisponible");
    }

    // 2. Redémarrage requis (/var/run/reboot-required)
    let reboot_req = Path::new("/var/run/reboot-required").exists();
    b.metric("reboot_required", json!(reboot_req));
    let reboot_pkgs = fs::read_to_string("/var/run/reboot-required.pkgs")
        .map(|s| s.lines().map(|l| l.to_string()).collect::<Vec<_>>())
        .unwrap_or_default();
    b.add_check(
        "updates_reboot_required",
        "Redémarrage Système Requis",
        if reboot_req { Severity::Warn } else { Severity::Pass },
        if reboot_req {
            "Un redémarrage est requis pour activer un nouveau noyau ou des bibliothèques critiques"
        } else {
            "Aucun redémarrage en attente"
        },
        reboot_pkgs,
        if reboot_req {
            Some("Redémarrer le système dès que possible.".into())
        } else {
            None
        },
        vec!["updates".into(), "kernel".into()],
    );

    // 3. Inventaire des noyaux dans /boot
    let running_k = ctx.kernel_release();
    let mut kernels = Vec::new();
    if let Ok(rd) = fs::read_dir("/boot") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("vmlinuz-") {
                kernels.push(name);
            }
        }
    }
    kernels.sort();
    let kernels_count = kernels.len();
    b.metric("installed_kernels_count", json!(kernels_count));
    b.add_check(
        "updates_boot_kernels",
        "Noyaux Installés dans /boot",
        if kernels_count > 4 {
            Severity::Warn
        } else {
            Severity::Pass
        },
        format!("{} noyau(x) dans /boot (actif : {})", kernels_count, running_k),
        kernels,
        if kernels_count > 4 {
            Some("Plus de 4 noyaux dans /boot : envisager sudo apt autoremove --purge".into())
        } else {
            None
        },
        vec!["kernel".into(), "boot".into()],
    );

    // 4. État DKMS
    if cmd::command_exists("dkms") {
        match ctx.run_cmd("dkms", &["status"], 5) {
            Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                let lines: Vec<String> = out
                    .stdout
                    .lines()
                    .filter(|l| !l.trim().is_empty())
                    .map(|l| l.to_string())
                    .collect();
                let broken: Vec<String> = lines
                    .iter()
                    .filter(|l| !l.contains("installed"))
                    .cloned()
                    .collect();
                b.add_check(
                    "updates_dkms_status",
                    "Modules Noyau DKMS",
                    if broken.is_empty() {
                        Severity::Pass
                    } else {
                        Severity::Warn
                    },
                    if lines.is_empty() {
                        "Aucun module DKMS enregistré".to_string()
                    } else if broken.is_empty() {
                        format!("{} module(s) DKMS compilé(s) et installé(s)", lines.len())
                    } else {
                        format!("{} module(s) DKMS non installé(s)/en erreur", broken.len())
                    },
                    lines,
                    if !broken.is_empty() {
                        Some("Vérifier les en-têtes noyau (linux-headers) et reconstruire via dkms autoinstall.".into())
                    } else {
                        None
                    },
                    vec!["kernel".into(), "dkms".into()],
                );
            }
            Some(out) => {
                let reason = if out.cancelled {
                    "Vérification annulée"
                } else if out.timed_out {
                    "dkms status expiré (timeout)"
                } else {
                    "dkms status en erreur"
                };
                b.add_skipped("updates_dkms_status", "Modules Noyau DKMS", reason);
            }
            None => {}
        }
    }

    // 5. Mises à jour Flatpak (ignoré en mode Rapide pour préserver une exécution < 1,2s hors-réseau)
    if cmd::command_exists("flatpak") {
        if ctx.fast_mode {
            b.add_skipped(
                "updates_flatpak_pending",
                "Mises à Jour Flatpak Disponibles",
                "Ignoré en mode Rapide (sonde réseau distante — actif en Smart et Complet)",
            );
        } else {
            match ctx.run_cmd(
                "flatpak",
                &["remote-ls", "--updates", "--columns=application,branch"],
                6,
            ) {
                Some(out) if !out.timed_out && !out.cancelled && out.exit_code == 0 => {
                    let upds: Vec<String> = out
                        .stdout
                        .lines()
                        .filter(|l| !l.trim().is_empty())
                        .map(|l| l.to_string())
                        .collect();
                    b.metric("flatpak_updates", json!(upds.len()));
                    b.add_check(
                        "updates_flatpak_pending",
                        "Mises à Jour Flatpak Disponibles",
                        if upds.is_empty() {
                            Severity::Pass
                        } else {
                            Severity::Info
                        },
                        format!("{} mise(s) à jour Flatpak en attente", upds.len()),
                        upds.into_iter().take(15).collect(),
                        None,
                        vec!["updates".into(), "flatpak".into()],
                    );
                }
                Some(out) => {
                    let reason = if out.cancelled {
                        "Vérification annulée"
                    } else if out.timed_out {
                        "flatpak remote-ls expiré (réseau/timeout)"
                    } else {
                        "flatpak remote-ls en erreur (hors-ligne ?)"
                    };
                    b.add_skipped(
                        "updates_flatpak_pending",
                        "Mises à Jour Flatpak Disponibles",
                        reason,
                    );
                }
                None => {}
            }
        }
    }

    // 6. Erreurs firmware / Wi-Fi (iwlwifi, rtw88, r8169) sur le buffer noyau mutualisé
    if let Some(klog) = ctx.kernel_journal() {
        let re = Regex::new(FIRMWARE_WIFI_ERR_RE);
        if let Ok(pattern) = re {
            let errs: Vec<String> = klog
                .lines()
                .filter(|l| pattern.is_match(l))
                .map(|l| l.to_string())
                .collect();
            b.metric("firmware_wifi_errors", json!(errs.len()));
            b.add_check(
                "updates_firmware_wifi_health",
                "Intégrité Firmware & Pilotes Wi-Fi/Réseau",
                if errs.is_empty() {
                    Severity::Pass
                } else {
                    Severity::Warn
                },
                if errs.is_empty() {
                    "Aucune erreur de chargement firmware ou Wi-Fi détectée sur ce boot".to_string()
                } else {
                    format!(
                        "{} erreur(s) firmware/Wi-Fi détectée(s) dans le noyau",
                        errs.len()
                    )
                },
                errs.iter().take(12).cloned().collect(),
                if errs.is_empty() {
                    None
                } else {
                    Some("Vérifier que linux-firmware est à jour et compatible avec le noyau actif.".into())
                },
                vec!["firmware".into(), "wifi".into(), "kernel".into()],
            );
        }
    } else {
        b.add_skipped(
            "updates_firmware_wifi_health",
            "Intégrité Firmware & Pilotes Wi-Fi/Réseau",
            "Journal noyau indisponible ou restreint (privilèges root requis)",
        );
    }

    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edid_parser_validates_standard_header() {
        let mut raw = [0u8; 128];
        raw[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        raw[8] = 0x04;
        raw[9] = 0x72;
        raw[54] = 0x01;
        raw[55] = 0x01;
        raw[56] = (2560 & 0xFF) as u8;
        raw[58] = ((2560 >> 8) as u8) << 4;
        raw[59] = (1440 & 0xFF) as u8;
        raw[61] = ((1440 >> 8) as u8) << 4;
        let sum: u8 = raw[0..127].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        raw[127] = 0u8.wrapping_sub(sum);

        let parsed = parse_edid(&raw);
        assert!(parsed.is_some());
        if let Some(e) = parsed {
            assert_eq!(e.manufacturer, "ACR");
            assert_eq!(e.preferred_mode.as_deref(), Some("2560x1440"));
            assert!(e.checksum_ok);
        }
    }

    #[test]
    fn xrandr_parser_detects_60hz_on_high_refresh_display() {
        let sample = "Screen 0: minimum 320 x 200, current 4480 x 1440, maximum 16384 x 16384
DisplayPort-0 connected primary 2560x1440+0+0 (normal left inverted right) 597mm x 336mm
   2560x1440     59.95*+ 144.00   120.00
   1920x1080    144.00    60.00
eDP-1 connected 1920x1080+2560+0 (normal left inverted right) 309mm x 174mm
   1920x1080     60.02*+  48.02
";
        let rates = analyze_xrandr_refresh_rates(sample);
        assert_eq!(rates.len(), 2);
        assert_eq!(rates[0].output, "DisplayPort-0");
        assert!(rates[0].is_suboptimal);
        assert!((rates[0].max_hz_for_mode - 144.0).abs() < 0.1);

        assert_eq!(rates[1].output, "eDP-1");
        assert!(!rates[1].is_suboptimal);
    }

    #[test]
    fn resolv_and_vpn_and_kernel_error_regexes_avoid_false_positives() {
        let resolv = "# Generated\nnameserver 127.0.0.10 # custom\nnameserver 127.0.0.53\nnameserver 127.0.0.1\n";
        let ips = extract_resolv_nameserver_ips(resolv);
        assert_eq!(ips, vec!["127.0.0.10", "127.0.0.53", "127.0.0.1"]);

        assert!(!is_vpn_iface_active("down", Some("0x1002")));
        assert!(is_vpn_iface_active("unknown", Some("0x1091")));

        if let Ok(drm_re) = Regex::new(DRM_KERNEL_ERR_RE) {
            assert!(!drm_re.is_match("systemd[1]: /usr/bin/exe failed with error"));
            assert!(drm_re.is_match("kernel: xe 0000:00:02.0: [drm] *ERROR* flip error"));
        }
        if let Ok(fw_re) = Regex::new(FIRMWARE_WIFI_ERR_RE) {
            assert!(!fw_re.is_match("kernel: r8169 0000:02:00.0 enp2s0: Link is Down"));
            assert!(fw_re.is_match("kernel: r8169 0000:02:00.0 enp2s0: NETDEV WATCHDOG: tx timeout"));
        }
    }

    #[test]
    fn cinnamon_desktop_gsettings_and_passwd_helpers_work() {
        assert!(is_cinnamon_desktop(Some("X-Cinnamon")));
        assert!(is_cinnamon_desktop(Some("ubuntu:X-Cinnamon")));
        assert!(!is_cinnamon_desktop(Some("GNOME")));
        assert!(!is_cinnamon_desktop(None));

        assert_eq!(parse_gsettings_bool("true\n"), Some(true));
        assert_eq!(parse_gsettings_bool("false\n"), Some(false));
        assert_eq!(parse_gsettings_bool("invalid"), None);

        let passwd = "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n";
        assert_eq!(
            lookup_passwd_user(passwd, Some("alice"), None),
            Some(("alice".to_string(), 1000))
        );
        assert_eq!(
            lookup_passwd_user(passwd, None, Some(1000)),
            Some(("alice".to_string(), 1000))
        );
        assert_eq!(lookup_passwd_user(passwd, Some("root"), None), None);
        assert_eq!(lookup_passwd_user(passwd, None, Some(0)), None);
    }
}
