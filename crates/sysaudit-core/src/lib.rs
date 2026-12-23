pub mod cmd;
pub mod context;
pub mod exporter;
pub mod history;
pub mod modules;

pub use context::AuditContext;

use chrono::Utc;
use rayon::prelude::*;
use regex::Regex;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use sysaudit_protocol::fp_engine::FalsePositiveEngine;
use sysaudit_protocol::scoring::compute_health_score;
use sysaudit_protocol::{
    AuditProfile, AuditReport, CheckResult, CheckStatus, HostClass, IpcEvent, ModuleId,
    ModuleReport, SessionEnv, Severity, SCHEMA_VERSION,
};

pub struct AuditOptions<'a> {
    pub profile: AuditProfile,
    pub redact: bool,
    pub fp_config_path: Option<&'a Path>,
    pub session_env: Option<SessionEnv>,
}

/// Résout le fichier de règles anti-faux positifs par défaut (/etc/sysaudit puis config/).
pub fn resolve_default_fp_config() -> Option<std::path::PathBuf> {
    let candidates = [
        Path::new("/etc/sysaudit/false_positives.toml"),
        Path::new("config/false_positives.toml"),
    ];
    for p in candidates {
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub fn detect_host_class() -> HostClass {
    if Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() {
        return HostClass::Container;
    }
    if let Some(chassis) = cmd::read_trimmed("/sys/class/dmi/id/chassis_type") {
        if matches!(chassis.as_str(), "8" | "9" | "10" | "14" | "31" | "32") {
            return HostClass::Laptop;
        }
        if matches!(chassis.as_str(), "17" | "23" | "25") {
            return HostClass::Server;
        }
    }
    if Path::new("/sys/class/power_supply/BAT0").exists()
        || Path::new("/sys/class/power_supply/BAT1").exists()
    {
        return HostClass::Laptop;
    }
    HostClass::Desktop
}

pub fn run_audit(opts: &AuditOptions<'_>) -> AuditReport {
    run_audit_with_events(opts, |_| {})
}

/// Exécute l'audit complet en parallèle tout en diffusant les événements live (pour sysaudit-privd & GUI).
pub fn run_audit_with_events<F>(opts: &AuditOptions<'_>, on_event: F) -> AuditReport
where
    F: Fn(IpcEvent) + Send + Sync,
{
    run_audit_with_events_and_cancel(opts, Arc::new(AtomicBool::new(false)), on_event)
}

/// Variante avec drapeau d'annulation coopérative (`AtomicBool`) partagé entre IPC et modules.
pub fn run_audit_with_events_and_cancel<F>(
    opts: &AuditOptions<'_>,
    cancel: Arc<AtomicBool>,
    on_event: F,
) -> AuditReport
where
    F: Fn(IpcEvent) + Send + Sync,
{
    let start = Instant::now();
    let expected: Vec<ModuleId> = opts.profile.resolve_modules();
    let total = expected.len();
    let host_class = detect_host_class();
    let ctx = AuditContext::new(opts.profile.clone(), opts.session_env.clone(), cancel);
    let ran_as_root = ctx.ran_as_root;

    on_event(IpcEvent::AuditStarted {
        total_modules: total,
        ran_as_root,
    });

    let started_counter = AtomicUsize::new(0);
    let mut results: Vec<(usize, ModuleReport)> = expected
        .par_iter()
        .enumerate()
        .map(|(idx, &module_id)| {
            let order = started_counter.fetch_add(1, Ordering::Relaxed) + 1;
            on_event(IpcEvent::ModuleStarted {
                module: module_id,
                index: order,
                total,
            });
            let report = modules::run_module_with_ctx(module_id, &ctx);
            on_event(IpcEvent::ModuleFinished {
                module: module_id,
                checks_count: report.checks.len(),
                duration_ms: report.duration_ms,
            });
            (idx, report)
        })
        .collect();

    results.sort_by_key(|(idx, _)| *idx);
    let mut module_reports: Vec<ModuleReport> = results.into_iter().map(|(_, r)| r).collect();

    let default_fp = resolve_default_fp_config();
    let effective_fp = opts.fp_config_path.or(default_fp.as_deref());
    match FalsePositiveEngine::load(effective_fp) {
        Ok(fp_engine) => {
            fp_engine.apply(&mut module_reports);
        }
        Err(err) => {
            if let Ok(builtin) = FalsePositiveEngine::load(None) {
                builtin.apply(&mut module_reports);
            }
            if let Some(first_mod) = module_reports.first_mut() {
                let target_path = effective_fp
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "false_positives.toml".to_string());
                first_mod.checks.push(CheckResult {
                    id: "fp_config_parse_error".to_string(),
                    module: first_mod.module,
                    title: "Erreur de syntaxe false_positives.toml".to_string(),
                    severity: Severity::Warn,
                    status: CheckStatus::Active,
                    summary: format!(
                        "Fichier règles FP invalide ({}) — règles intégrées appliquées par repli",
                        target_path
                    ),
                    evidence: vec![err.to_string()],
                    remediation: Some(format!(
                        "Corriger la syntaxe TOML/regex dans {} puis relancer l'audit.",
                        target_path
                    )),
                    tags: vec!["config".into(), "fp".into()],
                });
            }
        }
    }

    let real_hostname = cmd::read_trimmed("/etc/hostname").unwrap_or_else(|| "unknown-host".into());
    let hostname = if opts.redact {
        "REDACTED-HOST".to_string()
    } else {
        real_hostname.clone()
    };

    if opts.redact {
        let user_hint = [
            opts.session_env.as_ref().and_then(|s| s.user.clone()),
            std::env::var("SUDO_USER").ok(),
            std::env::var("USER").ok(),
        ]
        .into_iter()
        .flatten()
        .map(|u| u.trim().to_string())
        .find(|u| u.len() >= 3 && u != "root");
        redact_reports(
            &mut module_reports,
            user_hint.as_deref(),
            Some(real_hostname.as_str()),
        );
    }

    let health = compute_health_score(&module_reports, host_class);
    let completeness = AuditReport::compute_completeness(&opts.profile, &module_reports);
    let total_duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let now = Utc::now();

    let report = AuditReport {
        schema_version: SCHEMA_VERSION,
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        report_id: format!("sysaudit-{}", now.format("%Y%m%d-%H%M%S-%3f")),
        generated_at: now,
        hostname,
        host_class,
        profile: opts.profile.clone(),
        ran_as_root,
        total_duration_ms,
        health,
        completeness,
        modules: module_reports,
    };

    on_event(IpcEvent::AuditCompleted {
        report: Box::new(report.clone()),
    });

    report
}

struct RedactPatterns {
    mac_re: Regex,
    uuid_re: Regex,
    ipv6_mapped_re: Regex,
    ipv4_re: Regex,
    ipv6_full_re: Regex,
    ipv6_comp_re: Regex,
    home_re: Regex,
    user_re: Option<Regex>,
    hostname_re: Option<Regex>,
}

impl RedactPatterns {
    fn build(username: Option<&str>, hostname: Option<&str>) -> Option<Self> {
        let mac_re = Regex::new(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b").ok()?;
        let uuid_re =
            Regex::new(r"(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
                .ok()?;
        let ipv6_mapped_re = Regex::new(
            r"(?i)(^|[^0-9a-f:])(?:(?:[0-9a-f]{1,4}:){1,5}|(?:[0-9a-f]{1,4}:){0,4}::)ffff:(?:\d{1,3}\.){3}\d{1,3}\b",
        )
        .ok()?;
        let ipv4_re = Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").ok()?;
        // IPv6 complet (>= 4 groupes hex séparés par ':', évite les horodatages HH:MM:SS)
        let ipv6_full_re = Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b").ok()?;
        // IPv6 compressé (contient '::', inclut ::1 et 2001:db8::, préserve Debug::NoLocking)
        let ipv6_comp_re = Regex::new(
            r"(?i)(^|[^0-9a-z_:])(?:(?:[0-9a-f]{1,4}:){1,6}:[0-9a-f]{1,4}(?::[0-9a-f]{1,4})*|::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:){1,7}:)($|[^0-9a-z_:])",
        )
        .ok()?;
        let home_re = Regex::new(r"/home/[A-Za-z0-9._-]+").ok()?;
        let user_re = username
            .filter(|u| u.len() >= 3 && *u != "root")
            .and_then(|u| Regex::new(&format!(r"\b{}\b", regex::escape(u))).ok());
        let hostname_re = hostname
            .map(str::trim)
            .filter(|h| h.len() >= 3 && !matches!(*h, "localhost" | "unknown-host"))
            .and_then(|h| Regex::new(&format!(r"(?i)\b{}\b", regex::escape(h))).ok());

        Some(Self {
            mac_re,
            uuid_re,
            ipv6_mapped_re,
            ipv4_re,
            ipv6_full_re,
            ipv6_comp_re,
            home_re,
            user_re,
            hostname_re,
        })
    }

    fn apply_str(&self, input: &str) -> String {
        // Ordre strict : MAC -> UUID -> IPv6-mapped IPv4 -> IPv4 -> IPv6 complet -> IPv6 compressé -> /home -> user -> hostname
        let s1 = self.mac_re.replace_all(input, "[MAC-REDACTED]");
        let s2 = self.uuid_re.replace_all(&s1, "[UUID-REDACTED]");
        let s3 = self
            .ipv6_mapped_re
            .replace_all(&s2, "${1}[IPv6-REDACTED]");
        let s4 = self.ipv4_re.replace_all(&s3, "[IP-REDACTED]");
        let s5 = self.ipv6_full_re.replace_all(&s4, "[IPv6-REDACTED]");
        let s6 = self
            .ipv6_comp_re
            .replace_all(&s5, "${1}[IPv6-REDACTED]${2}");
        let s7 = self
            .ipv6_comp_re
            .replace_all(&s6, "${1}[IPv6-REDACTED]${2}");
        let s8 = self.home_re.replace_all(&s7, "/home/[USER-REDACTED]");
        let s9 = if let Some(ref u_re) = self.user_re {
            u_re.replace_all(&s8, "[USER-REDACTED]").into_owned()
        } else {
            s8.into_owned()
        };
        if let Some(ref h_re) = self.hostname_re {
            h_re.replace_all(&s9, "[HOST-REDACTED]").into_owned()
        } else {
            s9
        }
    }

    fn apply_json(&self, val: &mut serde_json::Value) {
        match val {
            serde_json::Value::String(s) => {
                *s = self.apply_str(s);
            }
            serde_json::Value::Array(arr) => {
                for item in arr {
                    self.apply_json(item);
                }
            }
            serde_json::Value::Object(map) => {
                for v in map.values_mut() {
                    self.apply_json(v);
                }
            }
            _ => {}
        }
    }
}

fn redact_reports(modules: &mut [ModuleReport], username: Option<&str>, hostname: Option<&str>) {
    let Some(pats) = RedactPatterns::build(username, hostname) else {
        return;
    };
    for m in modules {
        if let Some(ref mut err) = m.error {
            *err = pats.apply_str(err);
        }
        for v in m.metrics.values_mut() {
            pats.apply_json(v);
        }
        for c in &mut m.checks {
            c.title = pats.apply_str(&c.title);
            c.summary = pats.apply_str(&c.summary);
            if let Some(ref mut rem) = c.remediation {
                *rem = pats.apply_str(rem);
            }
            for ev in &mut c.evidence {
                *ev = pats.apply_str(ev);
            }
        }
    }
}

/// Anonymise un rapport déjà généré (nom d'hôte, IP, MAC, UUID, `/home/<user>`, utilisateur).
pub fn redact_report(report: &mut AuditReport) {
    let real_hostname = if report.hostname != "REDACTED-HOST" && !report.hostname.trim().is_empty() {
        report.hostname.clone()
    } else {
        cmd::read_trimmed("/etc/hostname").unwrap_or_else(|| "unknown-host".into())
    };
    let user_hint = [
        std::env::var("SUDO_USER").ok(),
        std::env::var("USER").ok(),
    ]
    .into_iter()
    .flatten()
    .map(|u| u.trim().to_string())
    .find(|u| u.len() >= 3 && u != "root");
    report.hostname = "REDACTED-HOST".to_string();
    redact_reports(
        &mut report.modules,
        user_hint.as_deref(),
        Some(real_hostname.as_str()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exporter::{to_json_pretty, to_markdown};
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn full_audit_is_100_percent_complete_and_exports_all_modules() {
        let report = run_audit(&AuditOptions {
            profile: AuditProfile::Full,
            redact: true,
            fp_config_path: None,
            session_env: Some(SessionEnv::from_current_env()),
        });

        assert!(report.completeness.is_complete);
        assert!(report.completeness.missing_modules.is_empty());
        assert_eq!(report.modules.len(), 23);
        assert_eq!(report.hostname, "REDACTED-HOST");

        let md = to_markdown(&report);
        assert!(md.contains("Exhaustivité"));
        assert!(md.contains("COMPLET"));
        for m in ModuleId::ALL {
            assert!(md.contains(m.as_str()));
        }
        assert!(to_json_pretty(&report).is_ok());
    }

    #[test]
    fn redact_masks_ipv4_ipv6_mac_uuid_home_and_metrics_preserving_timestamps() {
        let mut metrics = BTreeMap::new();
        metrics.insert(
            "cmdline".to_string(),
            json!("root=UUID=38b8e2b7-e7d9-440c-a549-ffe132ce285b home=/home/alice"),
        );

        let mut mods = vec![ModuleReport {
            module: ModuleId::Network,
            title: "Réseau".to_string(),
            duration_ms: 5,
            ran_as_root: false,
            checks: vec![CheckResult {
                id: "net_test".to_string(),
                module: ModuleId::Network,
                title: "Test sur workbox-host".to_string(),
                severity: Severity::Info,
                status: CheckStatus::Active,
                summary: "16:55:00 Debug::NoLocking host workbox-host user alice ip 192.168.1.42 ipv6 fe80::1a2b:3c4d mac aa:bb:cc:dd:ee:ff".to_string(),
                evidence: vec![
                    "path=/home/alice/.ssh uuid=38b8e2b7-e7d9-440c-a549-ffe132ce285b".to_string(),
                    "full6=2001:0db8:85a3:0000:0000:8a2e:0370:7334".to_string(),
                    "loop6=::1 mapped=::ffff:192.168.1.42 prefix=2001:db8:abcd::".to_string(),
                ],
                remediation: None,
                tags: Vec::new(),
            }],
            metrics,
            error: Some("échec sur workbox-host".to_string()),
        }];

        redact_reports(&mut mods, Some("alice"), Some("workbox-host"));
        let sum = &mods[0].checks[0].summary;
        assert!(sum.contains("16:55:00"), "L'horodatage ne doit pas être masqué: {}", sum);
        assert!(sum.contains("Debug::NoLocking"), "Les chemins :: ne doivent pas être masqués: {}", sum);
        assert!(sum.contains("[IP-REDACTED]"));
        assert!(sum.contains("[IPv6-REDACTED]"));
        assert!(sum.contains("[MAC-REDACTED]"));
        assert!(sum.contains("[HOST-REDACTED]"));
        assert!(!sum.contains("workbox-host"));
        assert!(!sum.contains("alice"));
        assert!(!mods[0].checks[0].title.contains("workbox-host"));
        assert!(!mods[0].error.as_deref().unwrap_or_default().contains("workbox-host"));

        let ev0 = &mods[0].checks[0].evidence[0];
        assert!(ev0.contains("/home/[USER-REDACTED]/.ssh"));
        assert!(ev0.contains("[UUID-REDACTED]"));
        assert!(mods[0].checks[0].evidence[1].contains("[IPv6-REDACTED]"));
        let ev2 = &mods[0].checks[0].evidence[2];
        assert_eq!(ev2, "loop6=[IPv6-REDACTED] mapped=[IPv6-REDACTED] prefix=[IPv6-REDACTED]");

        let metric_str = mods[0].metrics["cmdline"].as_str().unwrap_or_default();
        assert!(metric_str.contains("[UUID-REDACTED]"));
        assert!(metric_str.contains("/home/[USER-REDACTED]"));
        assert!(!metric_str.contains("alice"));
    }

    #[test]
    fn invalid_fp_config_emits_warning_and_keeps_builtin_rules() {
        let bad_fp = std::env::temp_dir().join(format!(
            "sysaudit_bad_fp_{}.toml",
            std::process::id()
        ));
        let _ = std::fs::write(&bad_fp, "[[rules]\nbroken_toml = ");

        let rep = run_audit(&AuditOptions {
            profile: AuditProfile::Custom(vec![ModuleId::Platform]),
            redact: false,
            fp_config_path: Some(&bad_fp),
            session_env: None,
        });
        let _ = std::fs::remove_file(&bad_fp);

        assert!(rep.modules[0]
            .checks
            .iter()
            .any(|c| c.id == "fp_config_parse_error" && c.severity == Severity::Warn));
    }

    #[test]
    fn cancelled_audit_stops_promptly_without_panicking() {
        let cancel = Arc::new(AtomicBool::new(true));
        let rep = run_audit_with_events_and_cancel(
            &AuditOptions {
                profile: AuditProfile::Quick,
                redact: false,
                fp_config_path: None,
                session_env: None,
            },
            cancel,
            |_| {},
        );
        assert_eq!(rep.modules.len(), ModuleId::QUICK.len());
        assert!(rep.modules.iter().all(|m| {
            m.checks
                .iter()
                .all(|c| matches!(c.status, CheckStatus::Skipped { .. }))
        }));
    }
}
