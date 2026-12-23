use crate::{CheckStatus, HostClass, ModuleId, ModuleReport, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreDeduction {
    pub check_id: String,
    pub module: ModuleId,
    pub severity: Severity,
    pub points: u32,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScoreBreakdown {
    pub score: u8,
    pub grade: String,
    pub total_deducted: u32,
    pub crit_count: usize,
    pub warn_count: usize,
    pub pass_count: usize,
    pub info_count: usize,
    pub false_positive_excluded: usize,
    pub skipped_count: usize,
    pub deductions: Vec<ScoreDeduction>,
}

pub fn compute_health_score(modules: &[ModuleReport], host_class: HostClass) -> ScoreBreakdown {
    let mut crit_count = 0usize;
    let mut warn_count = 0usize;
    let mut pass_count = 0usize;
    let mut info_count = 0usize;
    let mut fp_excluded = 0usize;
    let mut skipped_count = 0usize;
    let mut deductions = Vec::new();
    let mut total_deducted = 0u32;

    for module in modules {
        for check in &module.checks {
            match &check.status {
                CheckStatus::FalsePositive { .. } => {
                    fp_excluded += 1;
                    continue;
                }
                CheckStatus::Skipped { .. } => {
                    skipped_count += 1;
                    continue;
                }
                CheckStatus::Active => {}
            }

            match check.severity {
                Severity::Pass => pass_count += 1,
                Severity::Info => info_count += 1,
                Severity::Warn => {
                    warn_count += 1;
                    let pts = penalty_points(check.severity, check.module, host_class);
                    total_deducted = total_deducted.saturating_add(pts);
                    deductions.push(ScoreDeduction {
                        check_id: check.id.clone(),
                        module: check.module,
                        severity: check.severity,
                        points: pts,
                        reason: check.title.clone(),
                    });
                }
                Severity::Crit => {
                    crit_count += 1;
                    let pts = penalty_points(check.severity, check.module, host_class);
                    total_deducted = total_deducted.saturating_add(pts);
                    deductions.push(ScoreDeduction {
                        check_id: check.id.clone(),
                        module: check.module,
                        severity: check.severity,
                        points: pts,
                        reason: check.title.clone(),
                    });
                }
            }
        }
    }

    let raw_score = 100u32.saturating_sub(total_deducted);
    let score = u8::try_from(raw_score).unwrap_or(0);
    let grade = match score {
        90..=100 => "A+",
        80..=89 => "A",
        70..=79 => "B",
        55..=69 => "C",
        40..=54 => "D",
        _ => "F",
    }
    .to_string();

    ScoreBreakdown {
        score,
        grade,
        total_deducted,
        crit_count,
        warn_count,
        pass_count,
        info_count,
        false_positive_excluded: fp_excluded,
        skipped_count,
        deductions,
    }
}

fn penalty_points(severity: Severity, module: ModuleId, host_class: HostClass) -> u32 {
    let base = match severity {
        Severity::Crit => 12,
        Severity::Warn => 4,
        Severity::Pass | Severity::Info => 0,
    };

    match (host_class, module, severity) {
        (HostClass::Server, ModuleId::Security | ModuleId::Exposure, Severity::Crit) => base + 4,
        _ => base,
    }
}
