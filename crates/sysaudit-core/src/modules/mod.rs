pub mod advanced;
pub mod hardware;
pub mod network_sec;
pub mod software;
pub mod storage_fs;
pub mod system;

use crate::cmd;
use crate::context::AuditContext;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Instant;
use sysaudit_protocol::{
    AuditProfile, CheckResult, CheckStatus, ModuleId, ModuleReport, SessionEnv, Severity,
};

pub struct ModuleBuilder {
    module: ModuleId,
    start: Instant,
    ran_as_root: bool,
    checks: Vec<CheckResult>,
    metrics: BTreeMap<String, serde_json::Value>,
}

impl ModuleBuilder {
    pub fn new(module: ModuleId) -> Self {
        Self {
            module,
            start: Instant::now(),
            ran_as_root: cmd::is_root(),
            checks: Vec::new(),
            metrics: BTreeMap::new(),
        }
    }

    pub fn new_with_ctx(module: ModuleId, ctx: &AuditContext) -> Self {
        Self {
            module,
            start: Instant::now(),
            ran_as_root: ctx.ran_as_root,
            checks: Vec::new(),
            metrics: BTreeMap::new(),
        }
    }

    pub fn is_root(&self) -> bool {
        self.ran_as_root
    }

    pub fn metric(&mut self, key: impl Into<String>, value: serde_json::Value) {
        self.metrics.insert(key.into(), value);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_check(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        severity: Severity,
        summary: impl Into<String>,
        evidence: Vec<String>,
        remediation: Option<String>,
        tags: Vec<String>,
    ) {
        self.checks.push(CheckResult {
            id: id.into(),
            module: self.module,
            title: title.into(),
            severity,
            status: CheckStatus::Active,
            summary: summary.into(),
            evidence,
            remediation,
            tags,
        });
    }

    pub fn add_skipped(
        &mut self,
        id: impl Into<String>,
        title: impl Into<String>,
        reason: impl Into<String>,
    ) {
        let r = reason.into();
        self.checks.push(CheckResult {
            id: id.into(),
            module: self.module,
            title: title.into(),
            severity: Severity::Info,
            status: CheckStatus::Skipped { reason: r.clone() },
            summary: r,
            evidence: Vec::new(),
            remediation: None,
            tags: vec!["skipped".into()],
        });
    }

    pub fn finish(self) -> ModuleReport {
        let duration_ms = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        ModuleReport {
            module: self.module,
            title: self.module.display_name().to_string(),
            duration_ms,
            ran_as_root: self.ran_as_root,
            checks: self.checks,
            metrics: self.metrics,
            error: None,
        }
    }
}

/// Exécute un module avec le contexte partagé (`AuditContext`) et arrêt anticipé sur annulation.
pub fn run_module_with_ctx(id: ModuleId, ctx: &AuditContext) -> ModuleReport {
    if ctx.is_cancelled() {
        let mut b = ModuleBuilder::new_with_ctx(id, ctx);
        b.add_skipped(
            format!("{}_cancelled", id.as_str()),
            id.display_name(),
            "Audit annulé par l'utilisateur",
        );
        return b.finish();
    }

    match id {
        ModuleId::Platform => hardware::run_platform_ctx(ctx),
        ModuleId::Boot => hardware::run_boot_ctx(ctx),
        ModuleId::Cpu => hardware::run_cpu_ctx(ctx),
        ModuleId::Gpu => hardware::run_gpu_ctx(ctx),
        ModuleId::Peripherals => hardware::run_peripherals_ctx(ctx),
        ModuleId::Kernel => system::run_kernel(ctx),
        ModuleId::Clock => system::run_clock(ctx),
        ModuleId::Env => system::run_env(ctx),
        ModuleId::Services => system::run_services(ctx),
        ModuleId::Boost => system::run_boost(ctx),
        ModuleId::Hygiene => system::run_hygiene(ctx),
        ModuleId::Storage => storage_fs::run_storage(ctx),
        ModuleId::Filesystem => storage_fs::run_filesystem(ctx),
        ModuleId::Network => network_sec::run_network(ctx),
        ModuleId::Security => network_sec::run_security(ctx),
        ModuleId::Exposure => network_sec::run_exposure(ctx),
        ModuleId::Accounts => network_sec::run_accounts(ctx),
        ModuleId::Packages => software::run_packages(ctx),
        ModuleId::Apps => software::run_apps(ctx),
        ModuleId::Overrides => software::run_overrides(ctx),
        ModuleId::DisplayDrm => advanced::run_display_drm_ctx(ctx),
        ModuleId::DnsAdguard => advanced::run_dns_adguard_ctx(ctx),
        ModuleId::UpdatesKernel => advanced::run_updates_kernel_ctx(ctx),
    }
}

/// Rétrocompatibilité pour appels directs hors contexte.
pub fn run_module(id: ModuleId, session_env: Option<&SessionEnv>) -> ModuleReport {
    let ctx = AuditContext::new(
        AuditProfile::Full,
        session_env.cloned(),
        Arc::new(AtomicBool::new(false)),
    );
    run_module_with_ctx(id, &ctx)
}
