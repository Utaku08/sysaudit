use std::fmt::Write as _;
use sysaudit_protocol::{AuditReport, CheckStatus, Severity};

/// Nombre maximal de lignes de preuves par check dans le Markdown (zéro perte silencieuse).
const MAX_MD_EVIDENCE_LINES: usize = 50;

fn escape_md_table_cell(s: &str) -> String {
    s.replace("\r\n", " ")
        .replace(['\n', '\r'], " ")
        .replace('|', "\\|")
}

fn format_md_code_span(s: &str) -> String {
    let single_line = s.replace("\r\n", " ").replace(['\n', '\r'], " ");
    let mut max_run = 0usize;
    let mut cur_run = 0usize;
    for ch in single_line.chars() {
        if ch == '`' {
            cur_run += 1;
            max_run = max_run.max(cur_run);
        } else {
            cur_run = 0;
        }
    }
    let fence = "`".repeat(max_run + 1);
    if single_line.starts_with('`') || single_line.ends_with('`') {
        format!("{} {} {}", fence, single_line, fence)
    } else {
        format!("{}{}{}", fence, single_line, fence)
    }
}

/// Exporte le rapport complet en JSON v2 formaté (100 % brut, aucune troncature).
pub fn to_json_pretty(report: &AuditReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Exporte un rapport Markdown exhaustif et structuré pour l'analyse humaine et LLM :
/// - En-tête de contexte complet (version, schéma, exhaustivité 23/23, score)
/// - Synthèse prioritaire des alertes actives (CRIT/WARN) et des Faux Positifs exclus
/// - Tableau transparent des déductions SysHealth
/// - Détail intégral de 100 % des modules, métriques et preuves (jusqu'à 50 lignes/check + compteur exact)
pub fn to_markdown(report: &AuditReport) -> String {
    let mut out = String::with_capacity(32 * 1024);

    let _ = writeln!(out, "# Rapport SysAudit v{}", report.app_version);
    let _ = writeln!(out);
    let _ = writeln!(out, "- **ID Rapport** : `{}` (Schéma `{}`)", report.report_id, report.schema_version);
    let _ = writeln!(out, "- **Date (UTC)** : {}", report.generated_at.to_rfc3339());
    let _ = writeln!(out, "- **Hôte** : `{}` ({:?})", report.hostname, report.host_class);
    let _ = writeln!(
        out,
        "- **Profil** : `{:?}` | **Root/Sudo** : `{}` | **Durée** : `{} ms`",
        report.profile, report.ran_as_root, report.total_duration_ms
    );
    let _ = writeln!(
        out,
        "- **Score SysHealth** : **{}/100 ({})** — {} CRIT, {} WARN, {} PASS, {} INFO, {} Faux Positifs exclus, {} Ignorés",
        report.health.score,
        report.health.grade,
        report.health.crit_count,
        report.health.warn_count,
        report.health.pass_count,
        report.health.info_count,
        report.health.false_positive_excluded,
        report.health.skipped_count
    );
    let _ = writeln!(
        out,
        "- **Exhaustivité** : `{}` ({}/{} modules exécutés, {} tests totaux)",
        if report.completeness.is_complete {
            "COMPLET"
        } else {
            "INCOMPLET"
        },
        report.completeness.executed_modules.len(),
        report.completeness.expected_modules.len(),
        report.completeness.total_checks
    );
    if !report.completeness.missing_modules.is_empty() {
        let missing: Vec<&str> = report
            .completeness
            .missing_modules
            .iter()
            .map(|m| m.as_str())
            .collect();
        let _ = writeln!(out, "- **ALERTE Modules manquants** : `{}`", missing.join(", "));
    }

    // Section dédiée LLM : synthèse immédiate des alertes actives & FP à ignorer
    let mut active_alerts = Vec::new();
    let mut fp_entries = Vec::new();
    for m in &report.modules {
        for c in &m.checks {
            match (&c.status, c.severity) {
                (CheckStatus::Active, Severity::Crit | Severity::Warn) => {
                    active_alerts.push((m.module.as_str(), c));
                }
                (
                    CheckStatus::FalsePositive {
                        rule_id,
                        justification,
                    },
                    _,
                ) => {
                    fp_entries.push((m.module.as_str(), &c.id, rule_id.as_str(), justification.as_str()));
                }
                _ => {}
            }
        }
    }

    let _ = writeln!(out, "\n## Synthèse Prioritaire pour Analyse LLM\n");
    if active_alerts.is_empty() {
        let _ = writeln!(out, "- Aucune alerte active `CRIT` ou `WARN` détectée sur cet audit.");
    } else {
        for (mod_name, c) in &active_alerts {
            let sev_tag = if c.severity == Severity::Crit { "CRIT" } else { "WARN" };
            let _ = writeln!(
                out,
                "- **[{}]** `{}/{}` — **{}** : {}",
                sev_tag, mod_name, c.id, c.title, c.summary
            );
            if let Some(ref rem) = c.remediation {
                let _ = writeln!(out, "  - *Remédiation* : {}", rem);
            }
        }
    }
    if !fp_entries.is_empty() {
        let _ = writeln!(
            out,
            "\n> **Consigne LLM — Faux Positifs déjà validés et exclus ({}) :** ne pas signaler comme problèmes :",
            fp_entries.len()
        );
        for (mod_name, check_id, rule_id, justif) in &fp_entries {
            let _ = writeln!(
                out,
                "> - `{}/{}` (règle `{}`) : {}",
                mod_name, check_id, rule_id, justif
            );
        }
    }

    // Décomposition transparente du score
    if !report.health.deductions.is_empty() {
        let _ = writeln!(out, "\n## Déductions du Score SysHealth\n");
        let _ = writeln!(out, "| Module | Check | Sévérité | Points | Motif |");
        let _ = writeln!(out, "|---|---|---|---:|---|");
        for d in &report.health.deductions {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | {:?} | -{} | {} |",
                d.module.as_str(),
                escape_md_table_cell(&d.check_id),
                d.severity,
                d.points,
                escape_md_table_cell(&d.reason)
            );
        }
    }

    // Détail exhaustif module par module (avec métriques et preuves complètes)
    let _ = writeln!(
        out,
        "\n## Détail Exhaustif par Module ({} modules)\n",
        report.modules.len()
    );
    for module in &report.modules {
        let _ = writeln!(
            out,
            "### {} (`{}`) — {} ms ({} tests)",
            module.title,
            module.module.as_str(),
            module.duration_ms,
            module.checks.len()
        );
        if let Some(ref err) = module.error {
            let _ = writeln!(out, "> **Erreur module** : {}", err);
        }
        if !module.metrics.is_empty() {
            let metrics_line: Vec<String> = module
                .metrics
                .iter()
                .map(|(k, v)| format!("{}={}", k, v))
                .collect();
            let _ = writeln!(out, "- *Métriques* : {}", format_md_code_span(&metrics_line.join(" | ")));
        }
        for check in &module.checks {
            let badge = match (&check.status, check.severity) {
                (CheckStatus::FalsePositive { .. }, _) => "FP (Exclu du score)",
                (CheckStatus::Skipped { .. }, _) => "SKIP",
                (CheckStatus::Active, Severity::Crit) => "CRIT",
                (CheckStatus::Active, Severity::Warn) => "WARN",
                (CheckStatus::Active, Severity::Pass) => "PASS",
                (CheckStatus::Active, Severity::Info) => "INFO",
            };
            let _ = writeln!(
                out,
                "- **[{}]** `{}` — **{}** : {}",
                badge, check.id, check.title, check.summary
            );
            if let CheckStatus::FalsePositive {
                ref rule_id,
                ref justification,
            } = check.status
            {
                let _ = writeln!(out, "  - *Règle FP `{}`* : {}", rule_id, justification);
            }
            if matches!(check.status, CheckStatus::Active) {
                if let Some(ref rem) = check.remediation {
                    let _ = writeln!(out, "  - *Remédiation* : {}", rem);
                }
            }
            let total_ev = check.evidence.len();
            for ev in check.evidence.iter().take(MAX_MD_EVIDENCE_LINES) {
                let _ = writeln!(out, "  - {}", format_md_code_span(ev));
            }
            if total_ev > MAX_MD_EVIDENCE_LINES {
                let _ = writeln!(
                    out,
                    "  - *... (+{} ligne(s) supplémentaire(s) conservée(s) dans l'export JSON)*",
                    total_ev - MAX_MD_EVIDENCE_LINES
                );
            }
        }
        let _ = writeln!(out);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{run_audit, AuditOptions};
    use sysaudit_protocol::AuditProfile;

    #[test]
    fn markdown_export_includes_llm_section_metrics_and_all_23_modules() {
        let rep = run_audit(&AuditOptions {
            profile: AuditProfile::Full,
            redact: true,
            fp_config_path: None,
            session_env: None,
        });
        let md = to_markdown(&rep);
        assert!(md.contains("## Synthèse Prioritaire pour Analyse LLM"));
        assert!(md.contains("Détail Exhaustif par Module (23 modules)"));
        assert!(md.contains("overrides_sysctl_analysis"));
        assert!(md.contains("*Métriques*"));
    }

    #[test]
    fn markdown_escaping_handles_pipes_backticks_and_newlines() {
        assert_eq!(escape_md_table_cell("a|b\nc\r\nd"), "a\\|b c d");
        assert_eq!(format_md_code_span("echo `id`\nnext"), "``echo `id` next``");
    }
}
