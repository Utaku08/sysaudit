use crate::llm::{
    default_model_for, find_provider, is_local_provider, normalize_deprecated_model,
    provider_supports_custom_endpoint, send_report_to_llm, AnalysisMode, PROVIDERS,
};
use crate::i18n::{Language, Translations};
use crate::settings::{
    open_directory_native, pick_directory_native, pick_toml_file_native, ConfigLocation,
    ConfigStorageMode, ExportFormat, GuiSettings, NavLayoutMode,
};
use crate::cleaner_ui::{CleanerState, CleanerSubTab, CleanerWorkerMsg};
use crate::guard_ui::{GuardState, GuardSubTab, GuardWorkerMsg};
use crate::palette::{CommandPaletteState, PaletteCommand};
use crate::perf_ui::{PerfState, PerfSubTab, PerfWorkerMsg};
use egui_extras::{Column, TableBuilder};
use crate::storage_ui::{StorageState, StorageSubTab, StorageWorkerMsg};
use crate::themes::{
    apply_theme_and_visibility, paint_vertical_gradient, resolve_theme_spec, TextColorMode,
    ThemeId, ThemeSpec, CARD_ROUNDING, PILL_ROUNDING,
};
use crate::ui_kit::{
    card_expand_button, custom_window_controls, hatched_bar_chart, paint_icon, paint_icon_in_rect,
    pill_tab, segmented_donut_chart, split_workspace, status_pill, studio_card, studio_card_sized,
    tick_radial_gauge, trend_badge, window_drag_region, window_resize_handles, DonutSlice, UiIcon,
    SPLIT_WORKSPACE_BREAKPOINT_PX,
};
use crate::telemetry::{
    ProcessEntry, TelemetryCollector, TelemetryMetric, TELEMETRY_BUCKET_LABELS,
};
use eframe::egui;
use egui_plot::{Line, LineStyle, Plot, PlotPoints};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use sysaudit_core::exporter::{to_json_pretty, to_markdown};
use sysaudit_core::history::{HistoryEntry, HistoryStore};
use sysaudit_privd::client::PrivdClient;
use sysaudit_privd::vault::{AeadVault, VaultSecrets};
use sysaudit_protocol::{
    AuditProfile, AuditReport, CheckResult, CheckStatus, ElevationPolicy, IpcEvent, ModuleId,
    Severity,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const MAX_TERMINAL_LINES: usize = 5_000;

fn clean_tab_label(raw: &str) -> &str {
    raw.trim_start_matches(|c: char| !c.is_alphanumeric()).trim()
}

fn short_pill_label(raw: &str) -> &str {
    let cleaned = clean_tab_label(raw);
    cleaned.split(" & ").next().unwrap_or(cleaned).trim()
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Dashboard,
    Audits,
    Cleaner,
    Storage,
    Guard,
    Performance,
    Monitoring,
    AiAssistant,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuditSubTab {
    Modules,
    FalsePositives,
    History,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MonitoringSubTab {
    Telemetry,
    Terminal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeverityFilter {
    All,
    Crit,
    Warn,
    Fp,
    Pass,
    Info,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum DashboardTableMode {
    #[default]
    Findings,
    Processes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum DashboardSortCol {
    #[default]
    Primary,
    Module,
    Name,
    Metric,
}

#[derive(Debug, Clone)]
struct DashboardFilter {
    severity: Option<Severity>,
    category: Option<String>,
    selected_module: Option<String>,
    selected_process: Option<String>,
    sort_col: DashboardSortCol,
    sort_asc: bool,
}

impl Default for DashboardFilter {
    fn default() -> Self {
        Self {
            severity: None,
            category: None,
            selected_module: None,
            selected_process: None,
            sort_col: DashboardSortCol::Primary,
            sort_asc: true,
        }
    }
}

impl DashboardFilter {
    fn is_active(&self) -> bool {
        self.severity.is_some()
            || self.category.is_some()
            || self.selected_module.is_some()
            || self.selected_process.is_some()
    }

    fn active_donut_slice(&self) -> Option<usize> {
        if self.category.as_deref() == Some("SKIP") {
            return Some(3);
        }
        match self.severity {
            Some(Severity::Pass) | Some(Severity::Info) => Some(0),
            Some(Severity::Warn) => Some(1),
            Some(Severity::Crit) => Some(2),
            None => None,
        }
    }

    fn toggle_donut_slice(&mut self, idx: usize) {
        if self.active_donut_slice() == Some(idx) {
            self.severity = None;
            if self.category.as_deref() == Some("SKIP") {
                self.category = None;
            }
            return;
        }
        match idx {
            0 => {
                self.severity = Some(Severity::Pass);
                if self.category.as_deref() == Some("SKIP") {
                    self.category = None;
                }
            }
            1 => {
                self.severity = Some(Severity::Warn);
                if self.category.as_deref() == Some("SKIP") {
                    self.category = None;
                }
            }
            2 => {
                self.severity = Some(Severity::Crit);
                if self.category.as_deref() == Some("SKIP") {
                    self.category = None;
                }
            }
            3 => {
                self.severity = None;
                self.category = Some("SKIP".to_string());
            }
            _ => {}
        }
    }

    fn toggle_sort(&mut self, col: DashboardSortCol) {
        if self.sort_col == col {
            self.sort_asc = !self.sort_asc;
        } else {
            self.sort_col = col;
            self.sort_asc = true;
        }
    }

    fn reset(&mut self) {
        self.severity = None;
        self.category = None;
        self.selected_module = None;
        self.selected_process = None;
    }

    fn active_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(sev) = self.severity {
            let lbl = match sev {
                Severity::Pass | Severity::Info => "OK",
                Severity::Warn => "WARN",
                Severity::Crit => "CRIT",
            };
            parts.push(lbl.to_string());
        }
        if let Some(ref cat) = self.category {
            parts.push(cat.clone());
        }
        if let Some(ref module_id) = self.selected_module {
            parts.push(format!("mod:{}", module_id));
        }
        if let Some(ref proc_name) = self.selected_process {
            parts.push(format!("proc:{}", proc_name));
        }
        parts.join(" | ")
    }

    fn matches_check(&self, module_id: &str, check: &CheckResult) -> bool {
        if let Some(ref cat) = self.category {
            if cat == "SKIP" {
                if !matches!(
                    check.status,
                    CheckStatus::Skipped { .. } | CheckStatus::FalsePositive { .. }
                ) {
                    return false;
                }
            } else if !module_id.eq_ignore_ascii_case(cat) {
                return false;
            }
        }
        if let Some(sev) = self.severity {
            if !matches!(check.status, CheckStatus::Active) {
                return false;
            }
            let ok = match sev {
                Severity::Pass => matches!(check.severity, Severity::Pass | Severity::Info),
                other => check.severity == other,
            };
            if !ok {
                return false;
            }
        }
        if let Some(ref mod_filter) = self.selected_module {
            if !module_id.eq_ignore_ascii_case(mod_filter) {
                return false;
            }
        }
        true
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct AuditStatusCounts {
    ok: usize,
    warn: usize,
    crit: usize,
    skip: usize,
    total: usize,
}

fn compute_audit_status_counts(report: Option<&AuditReport>) -> AuditStatusCounts {
    let mut counts = AuditStatusCounts::default();
    let Some(rep) = report else {
        return counts;
    };
    for m in &rep.modules {
        for c in &m.checks {
            counts.total += 1;
            match (&c.status, c.severity) {
                (CheckStatus::Skipped { .. } | CheckStatus::FalsePositive { .. }, _) => {
                    counts.skip += 1;
                }
                (CheckStatus::Active, Severity::Crit) => counts.crit += 1,
                (CheckStatus::Active, Severity::Warn) => counts.warn += 1,
                (CheckStatus::Active, Severity::Pass | Severity::Info) => counts.ok += 1,
            }
        }
    }
    counts
}

#[derive(Debug, Clone)]
struct DashboardFindingRow {
    module_id: String,
    module_title: String,
    check_id: String,
    title: String,
    summary: String,
    #[allow(dead_code)]
    severity: Severity,
    status_badge: &'static str,
    priority_rank: u8,
    remediation: Option<String>,
    evidence_preview: Vec<String>,
    fp_note: Option<String>,
}

#[derive(Default)]
struct DashboardActions {
    reset_filter: bool,
    clicked_donut_slice: Option<usize>,
    open_telemetry_modal: bool,
    open_audit_modal: bool,
    open_ai_modal: bool,
    open_inspector: Option<InspectorTarget>,
    inspect_module: Option<String>,
    open_suite_tab: Option<ActiveTab>,
    select_finding: Option<(String, String)>,
    select_process: Option<(u32, String)>,
    toggle_module_category: Option<String>,
    copy_text: Option<String>,
    export_req: Option<bool>,
    open_export_folder: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum InspectorTarget {
    Finding { module_id: String, check_id: String },
    Process { pid: u32, name: String },
    Telemetry,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum ActiveModal {
    #[default]
    None,
    AuditLauncher,
    SettingsAndThemes,
    AiAssistant,
    ItemInspector(InspectorTarget),
}

fn truncate_ellipsis(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

fn target_tab_for_module(module_id: &str) -> ActiveTab {
    match module_id {
        "hygiene" | "packages" | "apps" => ActiveTab::Cleaner,
        "storage" | "filesystem" => ActiveTab::Storage,
        "security" | "exposure" | "accounts" => ActiveTab::Guard,
        "boost" | "services" | "boot" | "updates_kernel" | "cpu" => ActiveTab::Performance,
        _ => ActiveTab::Cleaner,
    }
}

#[derive(Debug, Clone)]
struct DiffSummary {
    base_id: String,
    target_id: String,
    score_delta: i16,
    base_score: u8,
    target_score: u8,
    new_alerts: Vec<String>,
    resolved_alerts: Vec<String>,
}

enum WorkerMsg {
    Event(IpcEvent),
    Finished(Result<Box<AuditReport>, String>),
    LlmReply(Result<String, String>),
    PickedExportDir(Result<Option<String>, String>),
    PickedFpFile(Result<Option<String>, String>),
    VaultLoaded(Result<Box<VaultSecrets>, String>),
    VaultSaved(Result<(), String>),
    HistoryLoaded(Result<Vec<HistoryEntry>, String>),
    HistoryDiffReady(Result<Box<DiffSummary>, String>),
    SudoOpDone(Result<String, String>),
    ExportDone(Result<String, String>),
}

pub struct SysAuditApp {
    active_tab: ActiveTab,
    audit_sub_tab: AuditSubTab,
    monitoring_sub_tab: MonitoringSubTab,
    settings: GuiSettings,
    config_loc: ConfigLocation,

    privd_client: Arc<Mutex<PrivdClient>>,
    sudo_session_alive: Arc<AtomicBool>,
    sudo_busy: bool,

    audit_running: bool,
    audit_cancel_requested: bool,
    progress_done: usize,
    progress_total: usize,
    current_module_label: String,
    terminal_lines: VecDeque<String>,
    last_error: Option<String>,
    last_notice: Option<String>,

    current_report: Option<AuditReport>,
    search_query: String,
    sev_filter: SeverityFilter,
    expand_override: Option<bool>,

    telemetry: TelemetryCollector,

    history_entries: Vec<HistoryEntry>,
    history_busy: bool,
    diff_base_id: String,
    diff_target_id: String,
    diff_result: Option<DiffSummary>,

    vault_passphrase: String,
    vault_unlocked: bool,
    vault_busy: bool,
    vault_secrets: VaultSecrets,
    custom_endpoints_by_provider: BTreeMap<String, String>,
    ai_auto_redact_cloud: bool,
    ai_mode: AnalysisMode,
    llm_busy: bool,
    llm_response: String,
    ai_custom_prompt: String,
    ai_include_report: bool,
    ai_include_system_summary: bool,
    ai_history: Vec<(String, String)>,

    pending_settings_save: bool,
    export_dir_dirty: bool,
    fp_path_dirty: bool,

    cleaner: CleanerState,
    cleaner_tx: Sender<CleanerWorkerMsg>,
    cleaner_rx: Receiver<CleanerWorkerMsg>,

    storage: StorageState,
    storage_tx: Sender<StorageWorkerMsg>,
    storage_rx: Receiver<StorageWorkerMsg>,

    guard: GuardState,
    guard_tx: Sender<GuardWorkerMsg>,
    guard_rx: Receiver<GuardWorkerMsg>,

    perf: PerfState,
    perf_tx: Sender<PerfWorkerMsg>,
    perf_rx: Receiver<PerfWorkerMsg>,

    palette: CommandPaletteState,
    active_modal: ActiveModal,
    modal_just_opened: bool,
    audit_custom_open: bool,
    audit_custom_modules: BTreeSet<ModuleId>,
    ai_focus_label: Option<String>,
    ai_focus_context: Option<String>,
    ai_use_focused_context: bool,
    dashboard_filter: DashboardFilter,
    dashboard_table_mode: DashboardTableMode,
    dashboard_telemetry_metric: TelemetryMetric,
    dashboard_telemetry_bucket: Option<usize>,
    dashboard_selected_check_id: Option<String>,
    dashboard_selected_pid: Option<u32>,

    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
}

impl SysAuditApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (settings, config_loc) = GuiSettings::load_with_location();
        let init_spec = resolve_theme_spec(
            settings.theme,
            settings.text_color_mode,
            settings.custom_text_rgb,
            settings.high_contrast_borders,
        );
        apply_theme_and_visibility(
            &cc.egui_ctx,
            &init_spec,
            settings.font_scale,
            settings.high_contrast_borders,
        );
        let init_line = format!(
            "SysAudit v{} {} (config: {})",
            env!("CARGO_PKG_VERSION"),
            settings.language.tr().terminal_ready_suffix,
            config_loc.path.display()
        );

        let (tx, rx) = mpsc::channel();
        let (cleaner_tx, cleaner_rx) = mpsc::channel();
        let (storage_tx, storage_rx) = mpsc::channel();
        let (guard_tx, guard_rx) = mpsc::channel();
        let (perf_tx, perf_rx) = mpsc::channel();
        let privd = PrivdClient::new(settings.elevation_policy);
        let sudo_session_alive = privd.session_alive_flag();
        let privd_client = Arc::new(Mutex::new(privd));

        let mut app = Self {
            active_tab: ActiveTab::Dashboard,
            audit_sub_tab: AuditSubTab::Modules,
            monitoring_sub_tab: MonitoringSubTab::Telemetry,
            settings,
            config_loc,
            privd_client,
            sudo_session_alive,
            sudo_busy: false,
            audit_running: false,
            audit_cancel_requested: false,
            progress_done: 0,
            progress_total: 0,
            current_module_label: String::new(),
            terminal_lines: VecDeque::from([init_line]),
            last_error: None,
            last_notice: None,
            current_report: None,
            search_query: String::new(),
            sev_filter: SeverityFilter::All,
            expand_override: None,
            telemetry: TelemetryCollector::new(),
            history_entries: Vec::new(),
            history_busy: false,
            diff_base_id: String::new(),
            diff_target_id: String::new(),
            diff_result: None,
            vault_passphrase: String::new(),
            vault_unlocked: false,
            vault_busy: false,
            vault_secrets: VaultSecrets {
                provider: "gemini".to_string(),
                model: default_model_for("gemini").to_string(),
                api_keys: BTreeMap::new(),
                custom_endpoint: None,
            },
            custom_endpoints_by_provider: BTreeMap::new(),
            ai_auto_redact_cloud: true,
            ai_mode: AnalysisMode::ExecutiveSummary,
            llm_busy: false,
            llm_response: String::new(),
            ai_custom_prompt: String::new(),
            ai_include_report: true,
            ai_include_system_summary: true,
            ai_history: Vec::new(),
            pending_settings_save: false,
            export_dir_dirty: false,
            fp_path_dirty: false,
            cleaner: CleanerState::new(),
            cleaner_tx,
            cleaner_rx,
            storage: StorageState::new(),
            storage_tx,
            storage_rx,
            guard: GuardState::new(),
            guard_tx,
            guard_rx,
            perf: PerfState::new(),
            perf_tx,
            perf_rx,
            palette: CommandPaletteState::default(),
            active_modal: ActiveModal::None,
            modal_just_opened: false,
            audit_custom_open: false,
            audit_custom_modules: ModuleId::QUICK.iter().copied().collect(),
            ai_focus_label: None,
            ai_focus_context: None,
            ai_use_focused_context: true,
            dashboard_filter: DashboardFilter::default(),
            dashboard_table_mode: DashboardTableMode::Findings,
            dashboard_telemetry_metric: TelemetryMetric::Cpu,
            dashboard_telemetry_bucket: None,
            dashboard_selected_check_id: None,
            dashboard_selected_pid: None,
            tx,
            rx,
        };
        app.enforce_mode_bounds();
        app.reload_history();
        app
    }

    fn push_terminal_line(&mut self, line: String) {
        push_bounded_line(&mut self.terminal_lines, line, MAX_TERMINAL_LINES);
    }

    fn enforce_mode_bounds(&mut self) {
        if !self.settings.advanced_mode {
            if self.active_tab == ActiveTab::Monitoring {
                self.active_tab = ActiveTab::Dashboard;
            }
            if matches!(
                self.audit_sub_tab,
                AuditSubTab::FalsePositives | AuditSubTab::History
            ) {
                self.audit_sub_tab = AuditSubTab::Modules;
            }
        }
    }

    fn lock_vault(&mut self) {
        self.vault_passphrase.zeroize();
        self.vault_secrets.zeroize();
        self.vault_secrets.provider = "gemini".to_string();
        self.vault_secrets.model = default_model_for("gemini").to_string();
        self.vault_unlocked = false;
        self.custom_endpoints_by_provider.clear();
        self.last_notice = Some("Coffre-fort verrouillé et secrets effacés de la RAM.".to_string());
        self.last_error = None;
    }

    fn on_provider_changed(&mut self, prev_prov: &str) {
        if provider_supports_custom_endpoint(prev_prov) {
            if let Some(ref ep) = self.vault_secrets.custom_endpoint {
                let trimmed = ep.trim();
                if trimmed.is_empty() {
                    self.custom_endpoints_by_provider.remove(prev_prov);
                } else {
                    self.custom_endpoints_by_provider
                        .insert(prev_prov.to_string(), trimmed.to_string());
                }
            }
        }
        let new_prov = self.vault_secrets.provider.clone();
        self.vault_secrets.model = default_model_for(&new_prov).to_string();
        if provider_supports_custom_endpoint(&new_prov) {
            self.vault_secrets.custom_endpoint =
                self.custom_endpoints_by_provider.get(&new_prov).cloned();
        } else {
            self.vault_secrets.custom_endpoint = None;
        }
    }

    fn persist_settings(&mut self) {
        if let Err(e) = self.settings.save_to(&self.config_loc.path) {
            self.last_error = Some(format!("Sauvegarde JSON impossible : {}", e));
        }
    }

    fn current_theme_spec(&self) -> ThemeSpec {
        resolve_theme_spec(
            self.settings.theme,
            self.settings.text_color_mode,
            self.settings.custom_text_rgb,
            self.settings.high_contrast_borders,
        )
    }

    fn apply_current_visuals(&self, ctx: &egui::Context) {
        let spec = self.current_theme_spec();
        apply_theme_and_visibility(
            ctx,
            &spec,
            self.settings.font_scale,
            self.settings.high_contrast_borders,
        );
    }

    fn execute_palette_command(&mut self, cmd: PaletteCommand, ctx: &egui::Context) {
        match cmd {
            PaletteCommand::OpenDashboard => self.active_tab = ActiveTab::Dashboard,
            PaletteCommand::OpenAuditsModules => {
                self.active_tab = ActiveTab::Audits;
                self.audit_sub_tab = AuditSubTab::Modules;
            }
            PaletteCommand::OpenAuditsFp => {
                if !self.settings.advanced_mode {
                    self.settings.advanced_mode = true;
                    self.persist_settings();
                }
                self.active_tab = ActiveTab::Audits;
                self.audit_sub_tab = AuditSubTab::FalsePositives;
            }
            PaletteCommand::OpenAuditsHistory => {
                if !self.settings.advanced_mode {
                    self.settings.advanced_mode = true;
                    self.persist_settings();
                }
                self.active_tab = ActiveTab::Audits;
                self.audit_sub_tab = AuditSubTab::History;
                self.reload_history();
            }
            PaletteCommand::OpenCleaner => self.active_tab = ActiveTab::Cleaner,
            PaletteCommand::OpenStorage => self.active_tab = ActiveTab::Storage,
            PaletteCommand::OpenGuard => self.active_tab = ActiveTab::Guard,
            PaletteCommand::OpenPerformance => self.active_tab = ActiveTab::Performance,
            PaletteCommand::OpenTelemetry => {
                if !self.settings.advanced_mode {
                    self.settings.advanced_mode = true;
                    self.persist_settings();
                }
                self.active_tab = ActiveTab::Monitoring;
                self.monitoring_sub_tab = MonitoringSubTab::Telemetry;
            }
            PaletteCommand::OpenTerminal => {
                if !self.settings.advanced_mode {
                    self.settings.advanced_mode = true;
                    self.persist_settings();
                }
                self.active_tab = ActiveTab::Monitoring;
                self.monitoring_sub_tab = MonitoringSubTab::Terminal;
            }
            PaletteCommand::OpenAiAssistant => {
                self.sync_ai_focus_from_selection();
                self.active_tab = ActiveTab::AiAssistant;
                self.close_modal();
            }
            PaletteCommand::OpenSettings => {
                self.open_modal(ActiveModal::SettingsAndThemes);
            }
            PaletteCommand::OpenAuditLauncher => {
                self.open_modal(ActiveModal::AuditLauncher);
            }
            PaletteCommand::ResetDashboardFilters => {
                self.dashboard_filter.reset();
                self.active_tab = ActiveTab::Dashboard;
            }
            PaletteCommand::RunAudit(profile) => {
                if !self.audit_running {
                    self.start_audit(profile);
                }
            }
            PaletteCommand::ToggleAdvancedMode => {
                self.settings.advanced_mode = !self.settings.advanced_mode;
                self.enforce_mode_bounds();
                self.persist_settings();
            }
            PaletteCommand::ToggleNavLayoutMode => {
                self.settings.nav_layout_mode = match self.settings.nav_layout_mode {
                    NavLayoutMode::TopBarOnly => NavLayoutMode::LeftRailOnly,
                    NavLayoutMode::LeftRailOnly => NavLayoutMode::TopBarOnly,
                };
                self.persist_settings();
            }
            PaletteCommand::FocusAuditModule(module) => {
                self.active_tab = ActiveTab::Audits;
                self.audit_sub_tab = AuditSubTab::Modules;
                self.sev_filter = SeverityFilter::All;
                self.search_query = module.as_str().to_string();
                self.expand_override = Some(true);
            }
            PaletteCommand::ApplyTheme(theme_id) => {
                self.settings.theme = theme_id;
                self.apply_current_visuals(ctx);
                self.persist_settings();
            }
        }
    }

    fn reload_history(&mut self) {
        if self.history_busy {
            return;
        }
        self.history_busy = true;
        let tx = self.tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-history-load".to_string())
            .spawn(move || {
                let db = HistoryStore::default_path();
                let res = HistoryStore::open_readonly(&db)
                    .and_then(|store| store.recent(40))
                    .map_err(|err| err.to_string());
                let _ = tx.send(WorkerMsg::HistoryLoaded(res));
            })
        {
            self.history_busy = false;
            self.last_error = Some(format!("Impossible de charger l'historique : {}", e));
        }
    }

    fn run_history_diff(&mut self) {
        if self.history_busy {
            return;
        }
        if self.diff_base_id.is_empty() || self.diff_target_id.is_empty() {
            self.last_error = Some("Sélectionnez deux audits distincts à comparer.".to_string());
            return;
        }
        self.history_busy = true;
        let base_id = self.diff_base_id.clone();
        let target_id = self.diff_target_id.clone();
        let tx = self.tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-history-diff".to_string())
            .spawn(move || {
                let res = (|| -> Result<Box<DiffSummary>, String> {
                    let db = HistoryStore::default_path();
                    let store = HistoryStore::open_readonly(&db)
                        .map_err(|_| "Impossible d'ouvrir la base SQLite historique.".to_string())?;
                    let base_opt = store.load_report(&base_id).ok().flatten();
                    let target_opt = store.load_report(&target_id).ok().flatten();
                    let (Some(base), Some(target)) = (base_opt, target_opt) else {
                        return Err("Un des rapports sélectionnés est introuvable.".to_string());
                    };

                    let extract_alerts = |rep: &AuditReport| -> BTreeSet<String> {
                        let mut set = BTreeSet::new();
                        for m in &rep.modules {
                            for c in &m.checks {
                                if matches!(c.status, CheckStatus::Active)
                                    && matches!(c.severity, Severity::Warn | Severity::Crit)
                                {
                                    set.insert(format!(
                                        "[{:?}] {} / {} — {}",
                                        c.severity,
                                        m.module.as_str(),
                                        c.id,
                                        c.title
                                    ));
                                }
                            }
                        }
                        set
                    };

                    let base_alerts = extract_alerts(&base);
                    let target_alerts = extract_alerts(&target);
                    let new_alerts: Vec<String> =
                        target_alerts.difference(&base_alerts).cloned().collect();
                    let resolved_alerts: Vec<String> =
                        base_alerts.difference(&target_alerts).cloned().collect();

                    Ok(Box::new(DiffSummary {
                        base_id: base.report_id,
                        target_id: target.report_id,
                        score_delta: i16::from(target.health.score) - i16::from(base.health.score),
                        base_score: base.health.score,
                        target_score: target.health.score,
                        new_alerts,
                        resolved_alerts,
                    }))
                })();
                let _ = tx.send(WorkerMsg::HistoryDiffReady(res));
            })
        {
            self.history_busy = false;
            self.last_error = Some(format!("Impossible de lancer la comparaison : {}", e));
        }
    }

    fn start_audit(&mut self, profile: AuditProfile) {
        if self.audit_running {
            return;
        }
        self.audit_running = true;
        self.audit_cancel_requested = false;
        self.progress_done = 0;
        self.progress_total = profile.resolve_modules().len();
        self.current_module_label = "Élévation Sudo (sysaudit-privd)...".to_string();
        self.last_error = None;
        self.last_notice = None;
        self.push_terminal_line(format!(
            "[LAUNCH] Profil {:?} ({} modules) — Politique Sudo: {:?}",
            profile, self.progress_total, self.settings.elevation_policy
        ));

        let client_arc = Arc::clone(&self.privd_client);
        let policy = self.settings.elevation_policy;
        let redact = self.settings.redact_output;
        let fp_cfg = if self.settings.fp_config_path.trim().is_empty() {
            None
        } else {
            Some(self.settings.fp_config_path.trim().to_string())
        };
        let tx = self.tx.clone();

        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-worker".to_string())
            .spawn(move || {
                let res = match client_arc.lock() {
                    Ok(mut guard) => {
                        guard.set_policy(policy);
                        let tx_ev = tx.clone();
                        guard
                            .run_audit_streaming(profile, redact, fp_cfg, move |ev| {
                                let _ = tx_ev.send(WorkerMsg::Event(ev));
                            })
                            .map(Box::new)
                            .map_err(|e| e.to_string())
                    }
                    Err(_) => Err("Verrou client IPC corrompu".to_string()),
                };
                let _ = tx.send(WorkerMsg::Finished(res));
            })
        {
            self.audit_running = false;
            self.current_module_label.clear();
            let err_msg = format!("Impossible de démarrer le thread d'audit : {}", e);
            self.last_error = Some(err_msg.clone());
            self.push_terminal_line(format!("[FAIL] {}", err_msg));
        }
    }

    fn auto_export_report(&mut self, report: &AuditReport) {
        if !self.settings.auto_export {
            return;
        }
        let dir = PathBuf::from(self.settings.export_dir.trim());
        if dir.as_os_str().is_empty() {
            return;
        }
        let report_clone = report.clone();
        let format_mode = self.settings.auto_export_format;
        let tx = self.tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-auto-export".to_string())
            .spawn(move || {
                let res = (|| -> Result<String, String> {
                    fs::create_dir_all(&dir)
                        .map_err(|err| format!("Auto-export impossible ({:?}) : {}", dir, err))?;
                    let mut saved = Vec::new();
                    if matches!(format_mode, ExportFormat::Markdown | ExportFormat::Both) {
                        let p = dir.join(format!("{}.md", report_clone.report_id));
                        if fs::write(&p, to_markdown(&report_clone)).is_ok() {
                            saved.push(p.display().to_string());
                        }
                    }
                    if matches!(format_mode, ExportFormat::Json | ExportFormat::Both) {
                        if let Ok(json_str) = to_json_pretty(&report_clone) {
                            let p = dir.join(format!("{}.json", report_clone.report_id));
                            if fs::write(&p, json_str).is_ok() {
                                saved.push(p.display().to_string());
                            }
                        }
                    }
                    if saved.is_empty() {
                        Err("Auto-export : aucun fichier écrit.".to_string())
                    } else {
                        Ok(format!("Export automatique : {}", saved.join(" | ")))
                    }
                })();
                let _ = tx.send(WorkerMsg::ExportDone(res));
            })
        {
            self.last_error = Some(format!("Impossible de lancer l'auto-export : {}", e));
        }
    }

    fn drain_worker_messages(&mut self) {
        while let Ok(cmsg) = self.cleaner_rx.try_recv() {
            self.cleaner.handle_msg(cmsg);
        }
        while let Ok(smsg) = self.storage_rx.try_recv() {
            self.storage.handle_msg(smsg);
        }
        while let Ok(gmsg) = self.guard_rx.try_recv() {
            self.guard.handle_msg(gmsg);
        }
        while let Ok(pmsg) = self.perf_rx.try_recv() {
            self.perf.handle_msg(pmsg);
        }
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::Event(ev) => match ev {
                    IpcEvent::AuditStarted {
                        total_modules,
                        ran_as_root,
                    } => {
                        self.progress_total = total_modules;
                        self.push_terminal_line(format!(
                            "[START] {} modules planifiés | Privilèges root={}",
                            total_modules, ran_as_root
                        ));
                    }
                    IpcEvent::ModuleStarted {
                        module,
                        index,
                        total,
                    } => {
                        self.current_module_label =
                            format!("{} ({}/{})", module.display_name(), index, total);
                        self.push_terminal_line(format!(
                            "  -> [{}/{}] Module {}...",
                            index,
                            total,
                            module.as_str()
                        ));
                    }
                    IpcEvent::ModuleFinished {
                        module,
                        checks_count,
                        duration_ms,
                    } => {
                        self.progress_done = self.progress_done.saturating_add(1);
                        self.push_terminal_line(format!(
                            "  [OK] {} : {} test(s) en {} ms",
                            module.as_str(),
                            checks_count,
                            duration_ms
                        ));
                    }
                    IpcEvent::LogLine {
                        module,
                        level,
                        message,
                    } => {
                        self.push_terminal_line(format!(
                            "[{}:{}] {}",
                            level,
                            module.as_str(),
                            message
                        ));
                    }
                    IpcEvent::Error { message } => {
                        self.push_terminal_line(format!("[ERR] {}", message));
                    }
                    IpcEvent::AuditCompleted { .. }
                    | IpcEvent::Pong { .. }
                    | IpcEvent::PrivActionCompleted { .. } => {}
                },
                WorkerMsg::Finished(result) => {
                    self.audit_running = false;
                    let was_cancelled = self.audit_cancel_requested;
                    self.audit_cancel_requested = false;
                    self.current_module_label.clear();
                    if was_cancelled {
                        self.push_terminal_line(
                            "[CANCEL] Audit ignoré suite à demande d'annulation.".to_string(),
                        );
                        self.last_notice = Some("Audit annulé.".to_string());
                    } else {
                        match result {
                            Ok(report) => {
                                let rep = *report;
                                self.push_terminal_line(format!(
                                    "[DONE] Score {}/100 ({}) | {}/{} modules | {} ms",
                                    rep.health.score,
                                    rep.health.grade,
                                    rep.completeness.executed_modules.len(),
                                    rep.completeness.expected_modules.len(),
                                    rep.total_duration_ms
                                ));
                                self.auto_export_report(&rep);
                                self.current_report = Some(rep);
                                self.reload_history();
                            }
                            Err(err) => {
                                self.last_error = Some(err.clone());
                                self.push_terminal_line(format!("[FAIL] {}", err));
                            }
                        }
                    }
                }
                WorkerMsg::LlmReply(reply) => {
                    self.llm_busy = false;
                    match reply {
                        Ok(text) => {
                            let label = format!(
                                "{} ({}) — {}",
                                chrono::Utc::now().format("%H:%M UTC"),
                                self.vault_secrets.model,
                                self.ai_mode.label(self.settings.language.tr())
                            );
                            self.ai_history.push((label, text.clone()));
                            if self.ai_history.len() > 12 {
                                self.ai_history.remove(0);
                            }
                            self.llm_response = text;
                        }
                        Err(e) => self.llm_response = format!("Erreur IA : {}", e),
                    }
                }
                WorkerMsg::PickedExportDir(res) => match res {
                    Ok(Some(chosen)) => {
                        self.settings.export_dir = chosen;
                        self.export_dir_dirty = false;
                        self.persist_settings();
                        self.last_notice = Some(format!(
                            "Dossier d'export sélectionné : {}",
                            self.settings.export_dir
                        ));
                        self.last_error = None;
                    }
                    Ok(None) => {}
                    Err(e) => self.last_error = Some(e),
                },
                WorkerMsg::PickedFpFile(res) => match res {
                    Ok(Some(chosen)) => {
                        self.settings.fp_config_path = chosen;
                        self.fp_path_dirty = false;
                        self.persist_settings();
                        self.last_notice = Some(format!(
                            "Fichier Faux Positifs sélectionné : {}",
                            self.settings.fp_config_path
                        ));
                        self.last_error = None;
                    }
                    Ok(None) => {}
                    Err(e) => self.last_error = Some(e),
                },
                WorkerMsg::VaultLoaded(res) => {
                    self.vault_busy = false;
                    match res {
                        Ok(boxed_sec) => {
                            let mut sec = *boxed_sec;
                            let normalized = normalize_deprecated_model(&sec.provider, &sec.model);
                            if normalized != sec.model {
                                self.last_notice = Some(format!(
                                    "Coffre-fort déverrouillé (modèle obsolète '{}' migré vers '{}').",
                                    sec.model, normalized
                                ));
                                sec.model = normalized;
                            } else {
                                self.last_notice =
                                    Some("Coffre-fort AEAD déverrouillé.".to_string());
                            }
                            self.custom_endpoints_by_provider.clear();
                            if provider_supports_custom_endpoint(&sec.provider) {
                                if let Some(ref ep) = sec.custom_endpoint {
                                    let trimmed = ep.trim();
                                    if !trimmed.is_empty() {
                                        self.custom_endpoints_by_provider
                                            .insert(sec.provider.clone(), trimmed.to_string());
                                    }
                                }
                            } else {
                                sec.custom_endpoint = None;
                            }
                            self.vault_secrets = sec;
                            self.vault_unlocked = true;
                            self.last_error = None;
                        }
                        Err(e) => self.last_error = Some(e),
                    }
                }
                WorkerMsg::VaultSaved(res) => {
                    self.vault_busy = false;
                    match res {
                        Ok(()) => {
                            self.vault_unlocked = true;
                            self.last_notice =
                                Some("Coffre-fort chiffré (0600) avec succès.".to_string());
                            self.last_error = None;
                        }
                        Err(e) => self.last_error = Some(e),
                    }
                }
                WorkerMsg::HistoryLoaded(res) => {
                    self.history_busy = false;
                    match res {
                        Ok(rows) => {
                            self.history_entries = rows;
                            if self.diff_target_id.is_empty() {
                                if let Some(first) = self.history_entries.first() {
                                    self.diff_target_id = first.report_id.clone();
                                }
                            }
                            if self.diff_base_id.is_empty() {
                                if let Some(second) = self.history_entries.get(1) {
                                    self.diff_base_id = second.report_id.clone();
                                }
                            }
                        }
                        Err(e) => {
                            if !self.history_entries.is_empty() {
                                self.last_error = Some(e);
                            }
                        }
                    }
                }
                WorkerMsg::HistoryDiffReady(res) => {
                    self.history_busy = false;
                    match res {
                        Ok(summary) => {
                            self.diff_result = Some(*summary);
                            self.last_error = None;
                        }
                        Err(e) => self.last_error = Some(e),
                    }
                }
                WorkerMsg::SudoOpDone(res) => {
                    self.sudo_busy = false;
                    match res {
                        Ok(msg) => {
                            if !msg.is_empty() {
                                self.last_notice = Some(msg);
                            }
                            self.last_error = None;
                        }
                        Err(e) => self.last_error = Some(e),
                    }
                }
                WorkerMsg::ExportDone(res) => match res {
                    Ok(msg) => {
                        self.push_terminal_line(format!("[EXPORT] {}", msg));
                        self.last_notice = Some(msg);
                    }
                    Err(e) => self.last_error = Some(e),
                },
            }
        }
    }

    fn export_current_report(&mut self, as_json: bool) {
        let Some(ref report) = self.current_report else {
            return;
        };
        let dir = PathBuf::from(&self.settings.export_dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            self.last_error = Some(format!("Création dossier export impossible : {}", e));
            return;
        }
        let (ext, content_res) = if as_json {
            ("json", to_json_pretty(report).map_err(|e| e.to_string()))
        } else {
            ("md", Ok(to_markdown(report)))
        };
        match content_res {
            Ok(data) => {
                let path = dir.join(format!("{}.{}", report.report_id, ext));
                match fs::write(&path, data) {
                    Ok(()) => {
                        self.last_notice = Some(format!("Rapport exporté : {}", path.display()));
                        self.last_error = None;
                    }
                    Err(e) => self.last_error = Some(format!("Écriture impossible : {}", e)),
                }
            }
            Err(e) => self.last_error = Some(e),
        }
    }

    fn escape_html(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            match ch {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' => out.push_str("&quot;"),
                '\'' => out.push_str("&#39;"),
                _ => out.push(ch),
            }
        }
        out
    }

    fn export_current_report_html(&mut self) {
        let Some(ref report) = self.current_report else {
            return;
        };
        let dir = PathBuf::from(&self.settings.export_dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            self.last_error = Some(format!("Création dossier export impossible : {}", e));
            return;
        }
        let mut html = format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>SysAudit — {}</title>\
            <style>body{{font-family:system-ui,sans-serif;background:#0d0d12;color:#f3f4f6;margin:24px;line-height:1.45;}}\
            h1,h2{{color:#f3f4f6;}} .meta{{color:#9ca3af;margin-bottom:16px;}} .card{{background:#16161e;border:1px solid #252532;border-radius:10px;padding:14px;margin:12px 0;}}\
            table{{width:100%;border-collapse:collapse;}} th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #252532;font-size:13px;}}\
            .crit{{color:#fc8181;font-weight:700;}} .warn{{color:#fbbf24;font-weight:700;}} .pass{{color:#4ade80;font-weight:700;}} .info{{color:#7dd3fc;font-weight:700;}}</style></head><body>",
            Self::escape_html(&report.hostname)
        );
        html.push_str(&format!(
            "<h1>SysAudit — {}</h1><div class=\"meta\">Score: <strong>{}/100 ({})</strong> | Modules: {}/{} | {}</div>",
            Self::escape_html(&report.hostname),
            report.health.score,
            Self::escape_html(&report.health.grade),
            report.completeness.executed_modules.len(),
            report.completeness.expected_modules.len(),
            Self::escape_html(&report.generated_at.format("%Y-%m-%d %H:%M UTC").to_string()),
        ));
        for m in &report.modules {
            html.push_str(&format!(
                "<div class=\"card\"><h2>{} ({}) — {} ms</h2><table><thead><tr><th>Status</th><th>Check</th><th>Summary</th></tr></thead><tbody>",
                Self::escape_html(&m.title),
                Self::escape_html(m.module.as_str()),
                m.duration_ms
            ));
            for c in &m.checks {
                let (cls, lbl) = match (&c.status, c.severity) {
                    (CheckStatus::FalsePositive { .. }, _) => ("info", "FP"),
                    (CheckStatus::Skipped { .. }, _) => ("info", "SKIP"),
                    (CheckStatus::Active, Severity::Crit) => ("crit", "CRIT"),
                    (CheckStatus::Active, Severity::Warn) => ("warn", "WARN"),
                    (CheckStatus::Active, Severity::Pass) => ("pass", "PASS"),
                    (CheckStatus::Active, Severity::Info) => ("info", "INFO"),
                };
                html.push_str(&format!(
                    "<tr><td class=\"{}\">{}</td><td>{}</td><td>{}</td></tr>",
                    cls,
                    lbl,
                    Self::escape_html(&c.title),
                    Self::escape_html(&c.summary),
                ));
            }
            html.push_str("</tbody></table></div>");
        }
        html.push_str("</body></html>");

        let path = dir.join(format!("{}.html", report.report_id));
        match fs::write(&path, html) {
            Ok(()) => {
                self.last_notice = Some(format!("Rapport HTML exporté : {}", path.display()));
                self.last_error = None;
            }
            Err(e) => self.last_error = Some(format!("Écriture impossible : {}", e)),
        }
    }

    fn export_ai_response_md(&mut self) {
        if self.llm_response.trim().is_empty() {
            return;
        }
        let dir = PathBuf::from(&self.settings.export_dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            self.last_error = Some(format!("Création dossier export impossible : {}", e));
            return;
        }
        let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
        let path = dir.join(format!("sysaudit-ai-{}.md", ts));
        match fs::write(&path, &self.llm_response) {
            Ok(()) => {
                self.last_notice = Some(format!("Analyse IA exportée : {}", path.display()));
                self.last_error = None;
            }
            Err(e) => self.last_error = Some(format!("Écriture impossible : {}", e)),
        }
    }

    fn render_formatted_ai_markdown(ui: &mut egui::Ui, spec: &ThemeSpec, text: &str) {
        let mut in_code = false;
        let mut code_buf = String::new();
        for raw_line in text.lines() {
            let trimmed = raw_line.trim_start();
            if trimmed.starts_with("```") {
                if in_code {
                    let block = std::mem::take(&mut code_buf);
                    egui::Frame::none()
                        .fill(spec.card_elevated_bg)
                        .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                        .rounding(egui::Rounding::same(8.0_f32))
                        .inner_margin(egui::Margin::same(10.0_f32))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                egui::RichText::new(block.trim_end())
                                    .monospace()
                                    .size(12.0_f32)
                                    .color(spec.text_primary),
                            );
                        });
                    ui.add_space(4.0_f32);
                    in_code = false;
                } else {
                    in_code = true;
                }
                continue;
            }
            if in_code {
                code_buf.push_str(raw_line);
                code_buf.push('\n');
                continue;
            }
            if trimmed.is_empty() {
                ui.add_space(4.0_f32);
            } else if let Some(h) = trimmed.strip_prefix("### ") {
                ui.add_space(4.0_f32);
                ui.label(
                    egui::RichText::new(h)
                        .size(13.5_f32)
                        .strong()
                        .color(spec.accent_primary),
                );
            } else if let Some(h) = trimmed.strip_prefix("## ") {
                ui.add_space(6.0_f32);
                ui.label(
                    egui::RichText::new(h)
                        .size(15.0_f32)
                        .strong()
                        .color(spec.text_primary),
                );
            } else if let Some(h) = trimmed.strip_prefix("# ") {
                ui.add_space(6.0_f32);
                ui.label(
                    egui::RichText::new(h)
                        .size(16.5_f32)
                        .strong()
                        .color(spec.text_primary),
                );
            } else if let Some(b) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* "))
            {
                ui.horizontal_wrapped(|ui| {
                    ui.add_space(8.0_f32);
                    ui.label(
                        egui::RichText::new("-")
                            .strong()
                            .color(spec.accent_primary),
                    );
                    ui.label(egui::RichText::new(b).color(spec.text_primary));
                });
            } else {
                ui.label(egui::RichText::new(raw_line).color(spec.text_primary));
            }
        }
        if in_code && !code_buf.trim().is_empty() {
            egui::Frame::none()
                .fill(spec.card_elevated_bg)
                .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                .rounding(egui::Rounding::same(8.0_f32))
                .inner_margin(egui::Margin::same(10.0_f32))
                .show(ui, |ui| {
                    ui.label(
                        egui::RichText::new(code_buf.trim_end())
                            .monospace()
                            .size(12.0_f32)
                            .color(spec.text_primary),
                    );
                });
        }
    }

    fn topbar_icon_trigger(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        icon: UiIcon,
        active: bool,
        tooltip: &str,
    ) -> egui::Response {
        let size = 30.0_f32;
        let (rect, resp) = ui.allocate_exact_size(egui::Vec2::splat(size), egui::Sense::click());
        let hovered = resp.hovered();
        let (fill, border, fg) = if active {
            (spec.accent_primary, spec.accent_primary, spec.on_accent)
        } else if hovered {
            (spec.card_elevated_bg, spec.border_active, spec.text_primary)
        } else {
            (spec.card_elevated_bg, spec.border_subtle, spec.text_muted)
        };
        let painter = ui.painter();
        painter.circle_filled(rect.center(), size * 0.5_f32, fill);
        painter.circle_stroke(
            rect.center(),
            size * 0.5_f32 - 0.5_f32,
            egui::Stroke::new(1.0_f32, border),
        );
        paint_icon_in_rect(painter, rect.shrink(7.0_f32), icon, fg);
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp.on_hover_text(tooltip)
    }

    fn active_breadcrumb(&self, tr: &Translations) -> (UiIcon, String, Option<String>) {
        let (icon, tab_lbl, sub_lbl) = match self.active_tab {
            ActiveTab::Dashboard => (
                UiIcon::DashboardGrid,
                clean_tab_label(tr.tab_dashboard).to_string(),
                None,
            ),
            ActiveTab::Audits => {
                let main = short_pill_label(tr.tab_modules).to_string();
                let sub = match self.audit_sub_tab {
                    AuditSubTab::Modules => tr
                        .tab_modules
                        .split(" & ")
                        .nth(1)
                        .map(str::trim)
                        .unwrap_or_else(|| clean_tab_label(tr.tab_modules)),
                    AuditSubTab::FalsePositives => clean_tab_label(tr.tab_fp),
                    AuditSubTab::History => clean_tab_label(tr.tab_history),
                };
                let sub_opt = if sub != main {
                    Some(sub.to_string())
                } else {
                    None
                };
                (UiIcon::AuditShield, main, sub_opt)
            }
            ActiveTab::Cleaner => {
                let sub = match self.cleaner.sub_tab {
                    CleanerSubTab::SystemCleaner => clean_tab_label(tr.cleaner_tab_system),
                    CleanerSubTab::Optimization => clean_tab_label(tr.cleaner_tab_optimization),
                    CleanerSubTab::AptSources => clean_tab_label(tr.cleaner_tab_apt),
                    CleanerSubTab::WiperReceipts => clean_tab_label(tr.cleaner_tab_wiper),
                };
                (
                    UiIcon::CleanerBroom,
                    short_pill_label(tr.tab_cleaner).to_string(),
                    Some(sub.to_string()),
                )
            }
            ActiveTab::Storage => {
                let sub = match self.storage.sub_tab {
                    StorageSubTab::Treemap => clean_tab_label(tr.storage_tab_treemap),
                    StorageSubTab::Duplicates => clean_tab_label(tr.storage_tab_duplicates),
                    StorageSubTab::LargeEmpty => clean_tab_label(tr.storage_tab_large_empty),
                    StorageSubTab::ShredderSnapshots => clean_tab_label(tr.storage_tab_shredder),
                };
                (
                    UiIcon::StorageDisk,
                    short_pill_label(tr.tab_storage).to_string(),
                    Some(sub.to_string()),
                )
            }
            ActiveTab::Guard => {
                let sub = match self.guard.sub_tab {
                    GuardSubTab::ScannerFim => clean_tab_label(tr.guard_tab_scanner_fim),
                    GuardSubTab::PersistenceCargo => clean_tab_label(tr.guard_tab_persistence),
                    GuardSubTab::Quarantine => clean_tab_label(tr.guard_tab_quarantine),
                    GuardSubTab::PrivacyRecovery => clean_tab_label(tr.guard_tab_privacy_recovery),
                };
                (
                    UiIcon::GuardLock,
                    short_pill_label(tr.tab_guard).to_string(),
                    Some(sub.to_string()),
                )
            }
            ActiveTab::Performance => {
                let sub = match self.perf.sub_tab {
                    PerfSubTab::Startup => clean_tab_label(tr.perf_tab_startup),
                    PerfSubTab::Services => clean_tab_label(tr.perf_tab_services),
                    PerfSubTab::GameMode => clean_tab_label(tr.perf_tab_gamemode),
                    PerfSubTab::UpdatesScheduler => clean_tab_label(tr.perf_tab_updates_scheduler),
                };
                (
                    UiIcon::PerfBolt,
                    short_pill_label(tr.tab_performance).to_string(),
                    Some(sub.to_string()),
                )
            }
            ActiveTab::AiAssistant => (
                UiIcon::AiSparkles,
                clean_tab_label(tr.tab_ai).to_string(),
                Some(clean_tab_label(self.ai_mode.label(tr)).to_string()),
            ),
            ActiveTab::Monitoring => {
                let main = clean_tab_label(tr.tab_telemetry).to_string();
                let sub = match self.monitoring_sub_tab {
                    MonitoringSubTab::Telemetry => clean_tab_label(tr.tab_telemetry),
                    MonitoringSubTab::Terminal => clean_tab_label(tr.tab_terminal),
                };
                let sub_opt = if sub != main {
                    Some(sub.to_string())
                } else {
                    None
                };
                (UiIcon::LiveDot, main, sub_opt)
            }
            ActiveTab::Settings => (
                UiIcon::SettingsGear,
                clean_tab_label(tr.tab_settings).to_string(),
                None,
            ),
        };
        (icon, tab_lbl, sub_lbl)
    }

    fn render_top_bar(&mut self, ctx: &egui::Context, spec: &ThemeSpec) {
        egui::TopBottomPanel::top("top_bar")
            .exact_height(54.0_f32)
            .frame(
                egui::Frame::none()
                    .fill(spec.canvas_bg)
                    .inner_margin(egui::Margin::symmetric(12.0_f32, 8.0_f32)),
            )
            .show(ctx, |ui| {
                let panel_rect = ui.max_rect();
                ui.painter().line_segment(
                    [panel_rect.left_bottom(), panel_rect.right_bottom()],
                    egui::Stroke::new(1.0_f32, spec.border_subtle),
                );

                let tr = self.settings.language.tr();
                let full_w = ui.available_width().max(320.0_f32);
                let row_h = 36.0_f32;

                ui.allocate_ui_with_layout(
                    egui::vec2(full_w, row_h),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0_f32;

                        // Left zone: vector squircle logo + bold SysAudit title (draggable)
                        let (logo_rect, _) =
                            ui.allocate_exact_size(egui::Vec2::splat(28.0_f32), egui::Sense::hover());
                        ui.painter().rect_filled(
                            logo_rect,
                            egui::Rounding::same(8.0_f32),
                            spec.accent_primary,
                        );
                        paint_icon_in_rect(
                            ui.painter(),
                            logo_rect.shrink(6.0_f32),
                            UiIcon::AuditShield,
                            spec.on_accent,
                        );
                        let _ = ui.push_id("topbar_drag_logo", |ui| {
                            window_drag_region(ui, ctx, logo_rect)
                        });

                        let title_resp = ui.label(
                            egui::RichText::new("SysAudit")
                                .size(15.0_f32)
                                .strong()
                                .color(spec.text_primary),
                        );
                        let _ = ui.push_id("topbar_drag_title", |ui| {
                            window_drag_region(ui, ctx, title_resp.rect)
                        });

                        // Right-to-left outer container: strictly flushed far-right controls + adaptive center
                        let rem_w = ui.available_width().max(120.0_f32);
                        ui.allocate_ui_with_layout(
                            egui::vec2(rem_w, row_h),
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                ui.spacing_mut().item_spacing.x = 6.0_f32;

                                // 1. Window controls strictly at the right edge (zero trailing gap)
                                ui.allocate_ui_with_layout(
                                    egui::vec2(84.0_f32, 24.0_f32),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                                        custom_window_controls(ui, ctx, spec);
                                    },
                                );

                                // Subtle 1px divider
                                let (div_rect, _) = ui.allocate_exact_size(
                                    egui::vec2(1.0_f32, 18.0_f32),
                                    egui::Sense::hover(),
                                );
                                ui.painter().line_segment(
                                    [div_rect.center_top(), div_rect.center_bottom()],
                                    egui::Stroke::new(1.0_f32, spec.border_subtle),
                                );

                                // 2. Sudo status pill
                                let session_alive = self.sudo_session_alive.load(Ordering::Relaxed);
                                let (sudo_fg, sudo_bg, sudo_tip) = if session_alive {
                                    (spec.ok, spec.ok_pill_bg, tr.sudo_active)
                                } else {
                                    (spec.text_muted, spec.card_elevated_bg, tr.sudo_ready)
                                };
                                let (sudo_rect, sudo_resp) = ui.allocate_exact_size(
                                    egui::vec2(40.0_f32, 26.0_f32),
                                    egui::Sense::click(),
                                );
                                let sudo_border = if sudo_resp.hovered() {
                                    spec.border_active
                                } else {
                                    spec.border_subtle
                                };
                                ui.painter().rect_filled(
                                    sudo_rect,
                                    egui::Rounding::same(PILL_ROUNDING),
                                    sudo_bg,
                                );
                                ui.painter().rect_stroke(
                                    sudo_rect,
                                    egui::Rounding::same(PILL_ROUNDING),
                                    egui::Stroke::new(1.0_f32, sudo_border),
                                );
                                paint_icon_in_rect(
                                    ui.painter(),
                                    egui::Rect::from_center_size(
                                        egui::Pos2::new(
                                            sudo_rect.left() + 13.0_f32,
                                            sudo_rect.center().y,
                                        ),
                                        egui::Vec2::splat(13.0_f32),
                                    ),
                                    UiIcon::SudoKey,
                                    sudo_fg,
                                );
                                paint_icon_in_rect(
                                    ui.painter(),
                                    egui::Rect::from_center_size(
                                        egui::Pos2::new(
                                            sudo_rect.right() - 10.0_f32,
                                            sudo_rect.center().y,
                                        ),
                                        egui::Vec2::splat(9.0_f32),
                                    ),
                                    UiIcon::LiveDot,
                                    sudo_fg,
                                );
                                if sudo_resp.hovered() {
                                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                                }
                                if sudo_resp.on_hover_text(sudo_tip).clicked() {
                                    self.toggle_modal(ActiveModal::SettingsAndThemes);
                                }

                                // 3. Settings gear icon (Settings & Themes)
                                if Self::topbar_icon_trigger(
                                    ui,
                                    spec,
                                    UiIcon::SettingsGear,
                                    self.active_modal == ActiveModal::SettingsAndThemes
                                        || self.active_tab == ActiveTab::Settings,
                                    clean_tab_label(tr.tab_settings),
                                )
                                .clicked()
                                {
                                    self.toggle_modal(ActiveModal::SettingsAndThemes);
                                }

                                // 4. Quick Audit shield icon
                                if Self::topbar_icon_trigger(
                                    ui,
                                    spec,
                                    UiIcon::AuditShield,
                                    self.active_modal == ActiveModal::AuditLauncher
                                        || self.audit_running,
                                    clean_tab_label(tr.btn_full),
                                )
                                .clicked()
                                {
                                    self.toggle_modal(ActiveModal::AuditLauncher);
                                }

                                // 5. Search magnifying glass icon (Ctrl+K)
                                let search_tip = format!("{} (Ctrl+K)", tr.palette_title);
                                if Self::topbar_icon_trigger(
                                    ui,
                                    spec,
                                    UiIcon::SearchGlass,
                                    self.palette.open,
                                    &search_tip,
                                )
                                .clicked()
                                {
                                    self.palette.open_fresh();
                                }

                                // Adaptive center zone (takes all remaining width between title & right cluster)
                                let center_w = ui.available_width().max(60.0_f32);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(center_w, row_h),
                                    egui::Layout::left_to_right(egui::Align::Center),
                                    |ui| {
                                        if self.settings.nav_layout_mode == NavLayoutMode::TopBarOnly
                                        {
                                            let nav_tabs = [
                                                (ActiveTab::Dashboard, tr.tab_dashboard),
                                                (ActiveTab::Audits, tr.tab_modules),
                                                (ActiveTab::Cleaner, tr.tab_cleaner),
                                                (ActiveTab::Storage, tr.tab_storage),
                                                (ActiveTab::Guard, tr.tab_guard),
                                                (ActiveTab::Performance, tr.tab_performance),
                                                (ActiveTab::AiAssistant, tr.tab_ai),
                                            ];
                                            let pill_font = egui::FontId::proportional(12.5_f32);
                                            let mut pills_total_w = 12.0_f32;
                                            for (idx, (_, raw_lbl)) in nav_tabs.iter().enumerate() {
                                                let lbl = short_pill_label(raw_lbl);
                                                let gw = ui
                                                    .painter()
                                                    .layout_no_wrap(
                                                        lbl.to_string(),
                                                        pill_font.clone(),
                                                        spec.text_primary,
                                                    )
                                                    .size()
                                                    .x;
                                                pills_total_w += (gw + 24.0_f32).max(52.0_f32);
                                                if idx > 0 {
                                                    pills_total_w += 4.0_f32;
                                                }
                                            }
                                            let pill_frame = egui::Frame::none()
                                                .fill(spec.card_bg)
                                                .stroke(egui::Stroke::new(
                                                    1.0_f32,
                                                    spec.border_subtle,
                                                ))
                                                .rounding(egui::Rounding::same(PILL_ROUNDING))
                                                .inner_margin(egui::Margin::symmetric(
                                                    5.0_f32, 3.0_f32,
                                                ));

                                            if center_w >= pills_total_w + 8.0_f32 {
                                                let left_pad =
                                                    ((center_w - pills_total_w) * 0.5_f32)
                                                        .max(0.0_f32);
                                                if left_pad > 2.0_f32 {
                                                    let (drag_l, _) = ui.allocate_exact_size(
                                                        egui::vec2(left_pad, row_h),
                                                        egui::Sense::hover(),
                                                    );
                                                    let _ = ui.push_id("topbar_drag_left", |ui| {
                                                        window_drag_region(ui, ctx, drag_l)
                                                    });
                                                }
                                                pill_frame.show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 4.0_f32;
                                                        for (tab, raw_lbl) in nav_tabs {
                                                            if pill_tab(
                                                                ui,
                                                                spec,
                                                                short_pill_label(raw_lbl),
                                                                self.active_tab == tab,
                                                            )
                                                            .clicked()
                                                            {
                                                                if tab == ActiveTab::AiAssistant
                                                                    && self.active_tab
                                                                        != ActiveTab::AiAssistant
                                                                {
                                                                    self.sync_ai_focus_from_selection();
                                                                }
                                                                self.active_tab = tab;
                                                            }
                                                        }
                                                    });
                                                });
                                                let right_pad = ui.available_width().max(0.0_f32);
                                                if right_pad > 2.0_f32 {
                                                    let (drag_r, _) = ui.allocate_exact_size(
                                                        egui::vec2(right_pad, row_h),
                                                        egui::Sense::hover(),
                                                    );
                                                    let _ = ui.push_id("topbar_drag_right", |ui| {
                                                        window_drag_region(ui, ctx, drag_r)
                                                    });
                                                }
                                            } else {
                                                egui::ScrollArea::horizontal()
                                                    .id_salt("topbar_nav_scroll")
                                                    .scroll_bar_visibility(
                                                        egui::scroll_area::ScrollBarVisibility::AlwaysHidden,
                                                    )
                                                    .show(ui, |ui| {
                                                        pill_frame.show(ui, |ui| {
                                                            ui.horizontal(|ui| {
                                                                ui.spacing_mut().item_spacing.x =
                                                                    4.0_f32;
                                                                for (tab, raw_lbl) in nav_tabs {
                                                                    if pill_tab(
                                                                        ui,
                                                                        spec,
                                                                        short_pill_label(raw_lbl),
                                                                        self.active_tab == tab,
                                                                    )
                                                                    .clicked()
                                                                    {
                                                                        if tab
                                                                            == ActiveTab::AiAssistant
                                                                            && self.active_tab
                                                                                != ActiveTab::AiAssistant
                                                                        {
                                                                            self.sync_ai_focus_from_selection();
                                                                        }
                                                                        self.active_tab = tab;
                                                                    }
                                                                }
                                                            });
                                                        });
                                                    });
                                            }
                                        } else {
                                            // LeftRailOnly: contextual breadcrumb + clickable quick-search pill
                                            let (tab_icon, tab_label, sub_label) =
                                                self.active_breadcrumb(tr);
                                            let show_sub =
                                                sub_label.is_some() && center_w >= 380.0_f32;
                                            let search_label = if center_w >= 460.0_f32 {
                                                tr.palette_title
                                            } else {
                                                "Ctrl+K"
                                            };

                                            let font_main = egui::FontId::proportional(12.5_f32);
                                            let tab_gw = ui
                                                .painter()
                                                .layout_no_wrap(
                                                    tab_label.clone(),
                                                    font_main.clone(),
                                                    spec.text_primary,
                                                )
                                                .size()
                                                .x;
                                            let mut crumb_w = 24.0_f32 + 13.0_f32 + 6.0_f32 + tab_gw;
                                            if show_sub {
                                                if let Some(ref sub) = sub_label {
                                                    let sep_gw = ui
                                                        .painter()
                                                        .layout_no_wrap(
                                                            ">".to_string(),
                                                            font_main.clone(),
                                                            spec.text_muted,
                                                        )
                                                        .size()
                                                        .x;
                                                    let sub_gw = ui
                                                        .painter()
                                                        .layout_no_wrap(
                                                            sub.clone(),
                                                            font_main.clone(),
                                                            spec.text_primary,
                                                        )
                                                        .size()
                                                        .x;
                                                    crumb_w += 12.0_f32 + sep_gw + sub_gw;
                                                }
                                            }
                                            let search_gw = ui
                                                .painter()
                                                .layout_no_wrap(
                                                    search_label.to_string(),
                                                    egui::FontId::proportional(12.0_f32),
                                                    spec.text_muted,
                                                )
                                                .size()
                                                .x;
                                            let search_pill_w = (22.0_f32 + 12.0_f32 + 6.0_f32 + search_gw)
                                                .max(82.0_f32);
                                            let group_w = crumb_w + 10.0_f32 + search_pill_w;
                                            let pad_w =
                                                ((center_w - group_w) * 0.5_f32).max(0.0_f32);

                                            if pad_w > 2.0_f32 {
                                                let (drag_l, _) = ui.allocate_exact_size(
                                                    egui::vec2(pad_w, row_h),
                                                    egui::Sense::hover(),
                                                );
                                                let _ = ui.push_id("topbar_drag_left", |ui| {
                                                    window_drag_region(ui, ctx, drag_l)
                                                });
                                            }

                                            egui::Frame::none()
                                                .fill(spec.card_bg)
                                                .stroke(egui::Stroke::new(
                                                    1.0_f32,
                                                    spec.border_subtle,
                                                ))
                                                .rounding(egui::Rounding::same(PILL_ROUNDING))
                                                .inner_margin(egui::Margin::symmetric(
                                                    12.0_f32, 5.0_f32,
                                                ))
                                                .show(ui, |ui| {
                                                    ui.horizontal(|ui| {
                                                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                                                        paint_icon(
                                                            ui,
                                                            tab_icon,
                                                            13.0_f32,
                                                            spec.accent_primary,
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(&tab_label)
                                                                .size(12.5_f32)
                                                                .strong()
                                                                .color(spec.text_primary),
                                                        );
                                                        if show_sub {
                                                            if let Some(ref sub) = sub_label {
                                                                ui.label(
                                                                    egui::RichText::new(">")
                                                                        .size(12.0_f32)
                                                                        .color(spec.text_muted),
                                                                );
                                                                ui.label(
                                                                    egui::RichText::new(sub)
                                                                        .size(12.5_f32)
                                                                        .color(spec.text_muted),
                                                                );
                                                            }
                                                        }
                                                    });
                                                });

                                            let (search_rect, search_resp) = ui
                                                .allocate_exact_size(
                                                    egui::vec2(search_pill_w, 26.0_f32),
                                                    egui::Sense::click(),
                                                );
                                            let search_hover = search_resp.hovered();
                                            let search_border = if search_hover {
                                                spec.border_active
                                            } else {
                                                spec.border_subtle
                                            };
                                            let search_fg = if search_hover {
                                                spec.text_primary
                                            } else {
                                                spec.text_muted
                                            };
                                            ui.painter().rect_filled(
                                                search_rect,
                                                egui::Rounding::same(PILL_ROUNDING),
                                                spec.card_elevated_bg,
                                            );
                                            ui.painter().rect_stroke(
                                                search_rect,
                                                egui::Rounding::same(PILL_ROUNDING),
                                                egui::Stroke::new(1.0_f32, search_border),
                                            );
                                            paint_icon_in_rect(
                                                ui.painter(),
                                                egui::Rect::from_center_size(
                                                    egui::Pos2::new(
                                                        search_rect.left() + 15.0_f32,
                                                        search_rect.center().y,
                                                    ),
                                                    egui::Vec2::splat(12.0_f32),
                                                ),
                                                UiIcon::SearchGlass,
                                                search_fg,
                                            );
                                            ui.painter().text(
                                                egui::Pos2::new(
                                                    search_rect.left() + 26.0_f32,
                                                    search_rect.center().y,
                                                ),
                                                egui::Align2::LEFT_CENTER,
                                                search_label,
                                                egui::FontId::proportional(12.0_f32),
                                                search_fg,
                                            );
                                            if search_hover {
                                                ui.ctx().set_cursor_icon(
                                                    egui::CursorIcon::PointingHand,
                                                );
                                            }
                                            if search_resp.on_hover_text(&search_tip).clicked() {
                                                self.palette.open_fresh();
                                            }

                                            let right_pad = ui.available_width().max(0.0_f32);
                                            if right_pad > 2.0_f32 {
                                                let (drag_r, _) = ui.allocate_exact_size(
                                                    egui::vec2(right_pad, row_h),
                                                    egui::Sense::hover(),
                                                );
                                                let _ = ui.push_id("topbar_drag_right", |ui| {
                                                    window_drag_region(ui, ctx, drag_r)
                                                });
                                            }
                                        }
                                    },
                                );
                            },
                        );
                    },
                );
            });
    }

    fn rail_icon_button(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        icon: UiIcon,
        active: bool,
        accent_override: Option<egui::Color32>,
        tooltip: &str,
    ) -> egui::Response {
        let size = 36.0_f32;
        let (rect, resp) = ui.allocate_exact_size(egui::Vec2::splat(size), egui::Sense::click());
        let hovered = resp.hovered();
        let active_fill = accent_override.unwrap_or(spec.accent_primary);
        let painter = ui.painter();

        if active {
            painter.rect_filled(rect, egui::Rounding::same(PILL_ROUNDING), active_fill);
            paint_icon_in_rect(painter, rect.shrink(9.0_f32), icon, spec.on_accent);
        } else if hovered {
            painter.rect_filled(
                rect,
                egui::Rounding::same(PILL_ROUNDING),
                spec.card_elevated_bg,
            );
            painter.rect_stroke(
                rect,
                egui::Rounding::same(PILL_ROUNDING),
                egui::Stroke::new(1.0_f32, spec.border_subtle),
            );
            paint_icon_in_rect(painter, rect.shrink(9.0_f32), icon, spec.text_primary);
        } else {
            paint_icon_in_rect(
                painter,
                rect.shrink(9.0_f32),
                icon,
                accent_override.unwrap_or(spec.text_muted),
            );
        }

        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp.on_hover_text(tooltip)
    }

    fn rail_exit_button(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tooltip: &str,
    ) -> egui::Response {
        let size = 36.0_f32;
        let (rect, resp) = ui.allocate_exact_size(egui::Vec2::splat(size), egui::Sense::click());
        let hovered = resp.hovered();
        let painter = ui.painter();

        if hovered {
            painter.rect_filled(rect, egui::Rounding::same(PILL_ROUNDING), spec.err_pill_bg);
            painter.rect_stroke(
                rect,
                egui::Rounding::same(PILL_ROUNDING),
                egui::Stroke::new(1.0_f32, spec.err),
            );
        }

        let fg = if hovered { spec.err } else { spec.text_muted };
        paint_icon_in_rect(painter, rect.shrink(9.0_f32), UiIcon::PowerExit, fg);

        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp.on_hover_text(tooltip)
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(56.0_f32)
            .frame(
                egui::Frame::none()
                    .fill(spec.canvas_bg)
                    .inner_margin(egui::Margin::symmetric(6.0_f32, 8.0_f32)),
            )
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(spec.rail_bg)
                    .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                    .rounding(egui::Rounding::same(CARD_ROUNDING))
                    .inner_margin(egui::Margin::symmetric(4.0_f32, 10.0_f32))
                    .show(ui, |ui| {
                        ui.set_min_height((ui.available_height() - 2.0_f32).max(120.0_f32));
                        ui.vertical_centered(|ui| {
                            ui.spacing_mut().item_spacing.y = 6.0_f32;

                            let nav_items: &[(ActiveTab, UiIcon, &str)] = &[
                                (ActiveTab::Dashboard, UiIcon::DashboardGrid, tr.tab_dashboard),
                                (ActiveTab::Audits, UiIcon::AuditShield, tr.tab_modules),
                                (ActiveTab::Cleaner, UiIcon::CleanerBroom, tr.tab_cleaner),
                                (ActiveTab::Storage, UiIcon::StorageDisk, tr.tab_storage),
                                (ActiveTab::Guard, UiIcon::GuardLock, tr.tab_guard),
                                (ActiveTab::Performance, UiIcon::PerfBolt, tr.tab_performance),
                                (ActiveTab::AiAssistant, UiIcon::AiSparkles, tr.tab_ai),
                            ];

                            for &(tab, icon, raw_lbl) in nav_items {
                                if Self::rail_icon_button(
                                    ui,
                                    spec,
                                    icon,
                                    self.active_tab == tab,
                                    None,
                                    clean_tab_label(raw_lbl),
                                )
                                .clicked()
                                {
                                    if tab == ActiveTab::AiAssistant
                                        && self.active_tab != ActiveTab::AiAssistant
                                    {
                                        self.sync_ai_focus_from_selection();
                                    }
                                    self.active_tab = tab;
                                }
                            }

                            ui.with_layout(egui::Layout::bottom_up(egui::Align::Center), |ui| {
                                ui.spacing_mut().item_spacing.y = 6.0_f32;

                                if Self::rail_exit_button(ui, spec, tr.btn_close).clicked() {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }

                                let mode_tip = format!(
                                    "{} — {}",
                                    if self.settings.advanced_mode {
                                        tr.mode_advanced
                                    } else {
                                        tr.mode_simple
                                    },
                                    tr.palette_toggle_mode
                                );
                                if Self::rail_icon_button(
                                    ui,
                                    spec,
                                    UiIcon::ModeSliders,
                                    self.settings.advanced_mode,
                                    None,
                                    &mode_tip,
                                )
                                .clicked()
                                {
                                    self.settings.advanced_mode = !self.settings.advanced_mode;
                                    self.enforce_mode_bounds();
                                    self.persist_settings();
                                }

                                if Self::rail_icon_button(
                                    ui,
                                    spec,
                                    UiIcon::SettingsGear,
                                    self.active_modal == ActiveModal::SettingsAndThemes
                                        || self.active_tab == ActiveTab::Settings,
                                    None,
                                    clean_tab_label(tr.tab_settings),
                                )
                                .clicked()
                                {
                                    self.toggle_modal(ActiveModal::SettingsAndThemes);
                                }
                            });
                        });
                    });
            });
    }

    fn render_status_footer(&self, ctx: &egui::Context, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        egui::TopBottomPanel::bottom("status_footer")
            .min_height(26.0_f32)
            .frame(
                egui::Frame::none()
                    .fill(spec.canvas_bg)
                    .inner_margin(egui::Margin::symmetric(14.0_f32, 4.0_f32)),
            )
            .show(ctx, |ui| {
                let rect = ui.max_rect();
                ui.painter().line_segment(
                    [rect.left_top(), rect.right_top()],
                    egui::Stroke::new(1.0_f32, spec.border_subtle),
                );

                let left_meta = if let Some(ref rep) = self.current_report {
                    format!(
                        "{}  |  {}",
                        rep.hostname,
                        rep.generated_at.format("%Y-%m-%d %H:%M UTC")
                    )
                } else if let Some(last) = self.history_entries.first() {
                    format!("{}  |  {}", last.hostname, last.generated_at)
                } else {
                    tr.no_report_loaded.to_string()
                };

                let any_busy = self.audit_running
                    || self.llm_busy
                    || self.vault_busy
                    || self.history_busy
                    || self.sudo_busy
                    || self.cleaner.busy
                    || self.storage.busy
                    || self.guard.busy
                    || self.perf.busy;

                let (dot_color, status_tip) = if self.audit_running {
                    (spec.warn, tr.status_running)
                } else if any_busy {
                    (spec.warn, tr.status_busy)
                } else if self.last_error.is_some() {
                    (spec.err, tr.status_error)
                } else {
                    (spec.ok, tr.status_ready)
                };

                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(left_meta)
                            .size(11.0_f32)
                            .color(spec.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        paint_icon(ui, UiIcon::LiveDot, 12.0_f32, dot_color)
                            .on_hover_text(status_tip);
                    });
                });
            });
    }

    fn open_modal(&mut self, modal: ActiveModal) {
        self.active_modal = modal;
        self.modal_just_opened = true;
    }

    fn toggle_modal(&mut self, modal: ActiveModal) {
        if self.active_modal == modal {
            self.close_modal();
        } else {
            self.open_modal(modal);
        }
    }

    fn close_modal(&mut self) {
        self.active_modal = ActiveModal::None;
        self.modal_just_opened = false;
    }

    fn sync_ai_focus_from_selection(&mut self) {
        self.ai_focus_label = None;
        self.ai_focus_context = None;

        if let Some(pid) = self.dashboard_selected_pid {
            if let Some(p) = self
                .telemetry
                .latest
                .top_processes
                .iter()
                .find(|p| p.pid == pid)
            {
                let ram_share = if self.telemetry.latest.ram_total_mib > 0 {
                    (p.rss_mib / (self.telemetry.latest.ram_total_mib as f64)) * 100.0
                } else {
                    0.0
                };
                self.ai_focus_label = Some(format!("Process: {} (PID {})", p.name, p.pid));
                self.ai_focus_context = Some(format!(
                    "### Focused Process\n- Name: `{}`\n- PID: `{}`\n- RSS: `{:.1} MiB` ({:.1}% RAM)\n- Threads: `{}`\n- Host CPU: `{:.1}%`, RAM: `{:.1}%`, Temp: `{:.1} C`\n",
                    p.name,
                    p.pid,
                    p.rss_mib,
                    ram_share,
                    p.threads,
                    self.telemetry.latest.cpu_pct,
                    self.telemetry.latest.ram_pct,
                    self.telemetry.latest.max_temp_c
                ));
                self.ai_use_focused_context = true;
                return;
            }
        }

        if let Some(ref rep) = self.current_report {
            let target_check = self
                .dashboard_selected_check_id
                .as_deref()
                .and_then(|cid| {
                    rep.modules
                        .iter()
                        .flat_map(|m| m.checks.iter().map(move |c| (m, c)))
                        .find(|(_, c)| c.id == cid)
                })
                .or_else(|| {
                    self.dashboard_filter
                        .selected_module
                        .as_deref()
                        .and_then(|mid| {
                            rep.modules
                                .iter()
                                .find(|m| m.module.as_str() == mid)
                                .and_then(|m| m.checks.first().map(|c| (m, c)))
                        })
                });

            if let Some((m, c)) = target_check {
                self.ai_focus_label = Some(format!("[{}] {}", m.module.as_str(), c.title));
                let mut ctx_md = format!(
                    "### Focused Finding\n- Module: `{}` ({})\n- Check: `{}` — {}\n- Severity: `{:?}` | Status: `{:?}`\n- Summary: {}\n",
                    m.module.as_str(),
                    m.title,
                    c.id,
                    c.title,
                    c.severity,
                    c.status,
                    c.summary
                );
                if let Some(ref rem) = c.remediation {
                    ctx_md.push_str(&format!("- Remediation: `{}`\n", rem));
                }
                if !c.evidence.is_empty() {
                    ctx_md.push_str("- Evidence:\n");
                    for ev in c.evidence.iter().take(12) {
                        ctx_md.push_str(&format!("  - {}\n", ev));
                    }
                }
                self.ai_focus_context = Some(ctx_md);
                self.ai_use_focused_context = true;
                return;
            }

            if let Some(ref cat) = self.dashboard_filter.category {
                if let Some(m) = rep.modules.iter().find(|m| m.module.as_str() == cat) {
                    self.ai_focus_label = Some(format!("Module: {} ({})", m.title, m.module.as_str()));
                    let mut ctx_md = format!(
                        "### Focused Module\n- Module: `{}` ({})\n- Duration: {} ms | Root: {}\n",
                        m.module.as_str(),
                        m.title,
                        m.duration_ms,
                        m.ran_as_root
                    );
                    for c in m.checks.iter().take(15) {
                        ctx_md.push_str(&format!("- [{:?}] {}: {}\n", c.severity, c.title, c.summary));
                    }
                    self.ai_focus_context = Some(ctx_md);
                    self.ai_use_focused_context = true;
                }
            }
        }
    }

    fn render_theme_gallery_card(
        ui: &mut egui::Ui,
        preview: ThemeSpec,
        selected: bool,
        width: f32,
    ) -> bool {
        let desired = egui::vec2(width.max(185.0_f32), 74.0_f32);
        let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
        let painter = ui.painter();

        let rounding = egui::Rounding::same(CARD_ROUNDING);
        painter.rect_filled(rect, rounding, preview.card_bg);

        let rail_strip = egui::Rect::from_min_max(
            rect.left_top(),
            egui::pos2(rect.left() + 8.0_f32, rect.bottom()),
        );
        painter.rect_filled(rail_strip, egui::Rounding::same(4.0_f32), preview.rail_bg);

        let border_stroke = if selected {
            egui::Stroke::new(2.0_f32, preview.accent_primary)
        } else if resp.hovered() {
            egui::Stroke::new(1.5_f32, preview.accent_secondary)
        } else {
            egui::Stroke::new(1.0_f32, preview.border_subtle)
        };
        painter.rect_stroke(rect, rounding, border_stroke);

        painter.text(
            egui::pos2(rect.left() + 14.0_f32, rect.top() + 8.0_f32),
            egui::Align2::LEFT_TOP,
            preview.name,
            egui::FontId::proportional(13.0_f32),
            preview.text_primary,
        );
        if selected {
            painter.text(
                egui::pos2(rect.right() - 10.0_f32, rect.top() + 9.0_f32),
                egui::Align2::RIGHT_TOP,
                "ACTIVE",
                egui::FontId::monospace(9.5_f32),
                preview.accent_primary,
            );
        }
        painter.text(
            egui::pos2(rect.left() + 14.0_f32, rect.top() + 26.0_f32),
            egui::Align2::LEFT_TOP,
            preview.subtitle,
            egui::FontId::proportional(10.5_f32),
            preview.text_muted,
        );

        let swatch_y = rect.bottom() - 17.0_f32;
        let swatch_w = 18.0_f32;
        let swatch_h = 9.0_f32;
        let x0 = rect.left() + 14.0_f32;
        for (idx, col) in [
            preview.canvas_bg,
            preview.card_bg,
            preview.accent_primary,
            preview.accent_secondary,
        ]
        .into_iter()
        .enumerate()
        {
            let sx = x0 + (idx as f32) * (swatch_w + 6.0_f32);
            let srect = egui::Rect::from_min_size(
                egui::pos2(sx, swatch_y),
                egui::vec2(swatch_w, swatch_h),
            );
            painter.rect_filled(srect, egui::Rounding::same(3.0_f32), col);
            painter.rect_stroke(
                srect,
                egui::Rounding::same(3.0_f32),
                egui::Stroke::new(1.0_f32, preview.border_subtle),
            );
        }

        if resp.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp.clicked()
    }

    fn render_audit_launcher_body(&mut self, ui: &mut egui::Ui, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        let enabled = !self.audit_running;
        let avail = ui.available_width().max(260.0_f32);
        let gap = 10.0_f32;

        let profiles = [
            (
                AuditProfile::Quick,
                clean_tab_label(tr.btn_quick),
                format!("{} modules", ModuleId::QUICK.len()),
                "Hardware, CPU, GPU, Storage, Network, Services & Updates.",
                false,
            ),
            (
                AuditProfile::Smart,
                clean_tab_label(tr.btn_smart),
                format!("{} modules", ModuleId::SMART.len()),
                "Quick + Kernel, Security, Exposure, Accounts, Packages & Hygiene.",
                false,
            ),
            (
                AuditProfile::Full,
                clean_tab_label(tr.btn_full),
                format!("{}/23 modules", ModuleId::ALL.len()),
                "Complete 23-module parallel audit across hardware, kernel & hardening.",
                true,
            ),
        ];

        let cols = if avail >= 460.0_f32 { 3 } else { 1 };
        let card_w = ((avail - gap * ((cols - 1) as f32)) / (cols as f32)).max(150.0_f32);
        let mut launch_profile: Option<AuditProfile> = None;

        if cols == 3 {
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (profile, title, badge, desc, primary) in &profiles {
                    ui.allocate_ui(egui::vec2(card_w, 0.0_f32), |ui| {
                        let border_c = if *primary {
                            spec.accent_primary
                        } else {
                            spec.border_subtle
                        };
                        egui::Frame::none()
                            .fill(spec.card_bg)
                            .stroke(egui::Stroke::new(1.0_f32, border_c))
                            .rounding(egui::Rounding::same(CARD_ROUNDING))
                            .inner_margin(egui::Margin::same(12.0_f32))
                            .show(ui, |ui| {
                                ui.set_min_width((card_w - 24.0_f32).max(120.0_f32));
                                ui.set_min_height(132.0_f32);
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(*title)
                                                .size(13.5_f32)
                                                .strong()
                                                .color(spec.text_primary),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                trend_badge(
                                                    ui,
                                                    badge,
                                                    if *primary { spec.accent_primary } else { spec.info },
                                                    spec.info_pill_bg,
                                                );
                                            },
                                        );
                                    });
                                    ui.add_space(6.0_f32);
                                    ui.label(
                                        egui::RichText::new(*desc)
                                            .size(11.0_f32)
                                            .color(spec.text_muted),
                                    );
                                    ui.add_space(10.0_f32);
                                    if ui
                                        .add_enabled(
                                            enabled,
                                            egui::Button::new(
                                                egui::RichText::new(*title)
                                                    .strong()
                                                    .color(if *primary {
                                                        spec.on_accent
                                                    } else {
                                                        spec.text_primary
                                                    }),
                                            )
                                            .fill(if *primary {
                                                spec.accent_primary
                                            } else {
                                                spec.card_elevated_bg
                                            }),
                                        )
                                        .clicked()
                                    {
                                        launch_profile = Some(profile.clone());
                                    }
                                });
                            });
                    });
                }
            });
        } else {
            for (profile, title, badge, desc, _primary) in &profiles {
                egui::Frame::none()
                    .fill(spec.card_bg)
                    .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                    .rounding(egui::Rounding::same(CARD_ROUNDING))
                    .inner_margin(egui::Margin::same(12.0_f32))
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.strong(*title);
                            trend_badge(ui, badge, spec.info, spec.info_pill_bg);
                            if ui.add_enabled(enabled, egui::Button::new(*title)).clicked() {
                                launch_profile = Some(profile.clone());
                            }
                        });
                        ui.small(*desc);
                    });
                ui.add_space(6.0_f32);
            }
        }

        ui.add_space(10.0_f32);
        let mut settings_dirty = false;
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0_f32;
            if ui
                .checkbox(&mut self.settings.redact_output, tr.redact_cb)
                .changed()
            {
                settings_dirty = true;
            }
            if ui
                .checkbox(&mut self.settings.auto_export, tr.auto_export_cb)
                .changed()
            {
                settings_dirty = true;
            }
            let custom_lbl = format!("Custom ({}/23)", self.audit_custom_modules.len());
            if Self::compact_pill_button(ui, spec, &custom_lbl, self.audit_custom_open).clicked() {
                self.audit_custom_open = !self.audit_custom_open;
            }
        });
        if settings_dirty {
            self.persist_settings();
        }

        if self.audit_custom_open {
            ui.add_space(8.0_f32);
            egui::Frame::none()
                .fill(spec.card_bg)
                .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                .rounding(egui::Rounding::same(CARD_ROUNDING))
                .inner_margin(egui::Margin::same(10.0_f32))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                        if Self::compact_pill_button(ui, spec, "All", false).clicked() {
                            self.audit_custom_modules = ModuleId::ALL.iter().copied().collect();
                        }
                        if Self::compact_pill_button(ui, spec, "Quick", false).clicked() {
                            self.audit_custom_modules = ModuleId::QUICK.iter().copied().collect();
                        }
                        if Self::compact_pill_button(ui, spec, "Smart", false).clicked() {
                            self.audit_custom_modules = ModuleId::SMART.iter().copied().collect();
                        }
                        if Self::compact_pill_button(ui, spec, "Clear", false).clicked() {
                            self.audit_custom_modules.clear();
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let can_custom = enabled && !self.audit_custom_modules.is_empty();
                            if ui
                                .add_enabled(can_custom, egui::Button::new("Run Custom"))
                                .clicked()
                            {
                                let list: Vec<ModuleId> = ModuleId::ALL
                                    .iter()
                                    .copied()
                                    .filter(|m| self.audit_custom_modules.contains(m))
                                    .collect();
                                launch_profile = Some(AuditProfile::Custom(list));
                            }
                        });
                    });
                    ui.add_space(6.0_f32);
                    egui::ScrollArea::vertical()
                        .id_salt("audit_custom_modules_scroll")
                        .max_height(145.0_f32)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            egui::Grid::new("audit_custom_modules_grid")
                                .num_columns(3)
                                .spacing([10.0_f32, 4.0_f32])
                                .show(ui, |ui| {
                                    for (i, &m_id) in ModuleId::ALL.iter().enumerate() {
                                        let mut checked = self.audit_custom_modules.contains(&m_id);
                                        if ui.checkbox(&mut checked, m_id.as_str()).changed() {
                                            if checked {
                                                self.audit_custom_modules.insert(m_id);
                                            } else {
                                                self.audit_custom_modules.remove(&m_id);
                                            }
                                        }
                                        if (i + 1) % 3 == 0 {
                                            ui.end_row();
                                        }
                                    }
                                });
                        });
                });
        }

        if let Some(profile) = launch_profile {
            self.start_audit(profile);
            self.close_modal();
        }

        if self.audit_running {
            ui.add_space(10.0_f32);
            ui.label(
                egui::RichText::new(format!(
                    "{} ({}/{}) {}",
                    tr.status_running,
                    self.progress_done,
                    self.progress_total,
                    self.current_module_label
                ))
                .size(11.5_f32)
                .color(spec.warn),
            );
        }
    }

    fn render_item_inspector_body(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        spec: &ThemeSpec,
        target: &InspectorTarget,
    ) {
        let tr = self.settings.language.tr();
        match target {
            InspectorTarget::Telemetry => {
                self.render_telemetry(ui, spec);
            }
            InspectorTarget::Process { pid, name } => {
                let proc_entry = self
                    .telemetry
                    .latest
                    .top_processes
                    .iter()
                    .find(|p| p.pid == *pid)
                    .cloned();
                let (rss_mib, threads) = proc_entry
                    .as_ref()
                    .map(|p| (p.rss_mib, p.threads))
                    .unwrap_or((0.0, 0));
                let ram_share = if self.telemetry.latest.ram_total_mib > 0 {
                    (rss_mib / (self.telemetry.latest.ram_total_mib as f64)) * 100.0
                } else {
                    0.0
                };
                let ps_cmd = format!("ps -p {} -o pid,ppid,user,%cpu,%mem,cmd", pid);

                ui.horizontal_wrapped(|ui| {
                    trend_badge(ui, &format!("PID {}", pid), spec.info, spec.info_pill_bg);
                    ui.label(
                        egui::RichText::new(name)
                            .size(15.0_f32)
                            .strong()
                            .color(spec.text_primary),
                    );
                });
                ui.add_space(8.0_f32);
                egui::Frame::none()
                    .fill(spec.card_bg)
                    .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                    .rounding(egui::Rounding::same(CARD_ROUNDING))
                    .inner_margin(egui::Margin::same(12.0_f32))
                    .show(ui, |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "RSS: {:.1} MiB ({:.1}% RAM) | Threads: {}",
                                rss_mib, ram_share, threads
                            ))
                            .size(12.5_f32)
                            .monospace()
                            .color(spec.text_primary),
                        );
                        ui.add_space(6.0_f32);
                        ui.horizontal_wrapped(|ui| {
                            ui.monospace(&ps_cmd);
                            if Self::compact_pill_button(ui, spec, "Copy", false).clicked() {
                                ctx.copy_text(ps_cmd.clone());
                                self.last_notice = Some("Copié dans le presse-papiers.".to_string());
                            }
                        });
                    });
                ui.add_space(10.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0_f32;
                    if Self::compact_pill_button(ui, spec, "Ask AI", true).clicked() {
                        self.dashboard_selected_pid = Some(*pid);
                        self.sync_ai_focus_from_selection();
                        self.open_modal(ActiveModal::AiAssistant);
                    }
                    if Self::compact_pill_button(ui, spec, clean_tab_label(tr.tab_telemetry), false)
                        .clicked()
                    {
                        self.open_modal(ActiveModal::ItemInspector(InspectorTarget::Telemetry));
                    }
                    if Self::compact_pill_button(
                        ui,
                        spec,
                        short_pill_label(tr.tab_performance),
                        false,
                    )
                    .clicked()
                    {
                        self.active_tab = ActiveTab::Performance;
                        self.close_modal();
                    }
                });
            }
            InspectorTarget::Finding {
                module_id,
                check_id,
            } => {
                let found = self.current_report.as_ref().and_then(|rep| {
                    rep.modules
                        .iter()
                        .find(|m| m.module.as_str() == module_id)
                        .and_then(|m| {
                            m.checks
                                .iter()
                                .find(|c| c.id == *check_id)
                                .map(|c| (m.clone(), c.clone()))
                        })
                });
                let Some((m, c)) = found else {
                    ui.label(
                        egui::RichText::new(tr.no_report_loaded)
                            .size(12.5_f32)
                            .color(spec.text_muted),
                    );
                    return;
                };

                let (badge, fg, bg) = match (&c.status, c.severity) {
                    (CheckStatus::FalsePositive { .. }, _) => ("FP", spec.info, spec.info_pill_bg),
                    (CheckStatus::Skipped { .. }, _) => {
                        ("SKIP", spec.text_muted, spec.card_bg)
                    }
                    (CheckStatus::Active, Severity::Crit) => ("CRIT", spec.err, spec.err_pill_bg),
                    (CheckStatus::Active, Severity::Warn) => ("WARN", spec.warn, spec.warn_pill_bg),
                    (CheckStatus::Active, Severity::Pass) => ("PASS", spec.ok, spec.ok_pill_bg),
                    (CheckStatus::Active, Severity::Info) => ("INFO", spec.info, spec.info_pill_bg),
                };

                ui.horizontal_wrapped(|ui| {
                    status_pill(ui, badge, fg, bg);
                    trend_badge(ui, m.module.as_str(), spec.info, spec.info_pill_bg);
                    ui.label(
                        egui::RichText::new(format!(
                            "{} | {} ms | root={}",
                            m.title, m.duration_ms, m.ran_as_root
                        ))
                        .size(11.5_f32)
                        .color(spec.text_muted),
                    );
                });
                ui.add_space(6.0_f32);
                ui.label(
                    egui::RichText::new(&c.title)
                        .size(15.0_f32)
                        .strong()
                        .color(spec.text_primary),
                );
                ui.add_space(4.0_f32);
                ui.label(
                    egui::RichText::new(&c.summary)
                        .size(12.5_f32)
                        .color(spec.text_muted),
                );

                match &c.status {
                    CheckStatus::FalsePositive {
                        rule_id,
                        justification,
                    } => {
                        ui.add_space(6.0_f32);
                        ui.colored_label(
                            spec.info,
                            format!("FP ({}): {}", rule_id, justification),
                        );
                    }
                    CheckStatus::Skipped { reason } => {
                        ui.add_space(6.0_f32);
                        ui.colored_label(spec.warn, format!("Skipped: {}", reason));
                    }
                    CheckStatus::Active => {}
                }

                if let Some(ref rem) = c.remediation {
                    ui.add_space(8.0_f32);
                    egui::Frame::none()
                        .fill(spec.card_bg)
                        .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                        .rounding(egui::Rounding::same(CARD_ROUNDING))
                        .inner_margin(egui::Margin::same(10.0_f32))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(rem)
                                        .size(11.5_f32)
                                        .monospace()
                                        .color(spec.text_primary),
                                );
                                if Self::compact_pill_button(ui, spec, "Copy", false).clicked() {
                                    ctx.copy_text(rem.clone());
                                    self.last_notice =
                                        Some("Copié dans le presse-papiers.".to_string());
                                }
                            });
                        });
                }

                if !c.evidence.is_empty() {
                    ui.add_space(8.0_f32);
                    ui.horizontal(|ui| {
                        ui.strong(format!("Evidence ({})", c.evidence.len()));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if Self::compact_pill_button(ui, spec, "Copy evidence", false).clicked()
                            {
                                ctx.copy_text(c.evidence.join("\n"));
                                self.last_notice =
                                    Some("Copié dans le presse-papiers.".to_string());
                            }
                        });
                    });
                    egui::ScrollArea::vertical()
                        .id_salt("inspector_evidence_scroll")
                        .max_height(190.0_f32)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            for ev in &c.evidence {
                                ui.monospace(ev);
                            }
                        });
                }

                if !c.tags.is_empty() {
                    ui.add_space(6.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        for tag in &c.tags {
                            trend_badge(ui, tag, spec.text_muted, spec.card_bg);
                        }
                    });
                }

                ui.add_space(10.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0_f32;
                    if Self::compact_pill_button(ui, spec, "Ask AI", true).clicked() {
                        self.dashboard_selected_check_id = Some(c.id.clone());
                        self.dashboard_filter.selected_module = Some(module_id.clone());
                        self.sync_ai_focus_from_selection();
                        self.open_modal(ActiveModal::AiAssistant);
                    }
                    if Self::compact_pill_button(ui, spec, "Fix / Clean", false).clicked() {
                        self.active_tab = target_tab_for_module(module_id);
                        self.close_modal();
                    }
                    if Self::compact_pill_button(ui, spec, clean_tab_label(tr.tab_modules), false)
                        .clicked()
                    {
                        self.active_tab = ActiveTab::Audits;
                        self.audit_sub_tab = AuditSubTab::Modules;
                        self.sev_filter = SeverityFilter::All;
                        self.search_query = module_id.clone();
                        self.expand_override = Some(true);
                        self.close_modal();
                    }
                });
            }
        }
    }

    fn render_active_modal(&mut self, ctx: &egui::Context, spec: &ThemeSpec) {
        if self.active_modal == ActiveModal::None {
            return;
        }
        if !self.palette.open
            && !ctx.memory(|m| m.any_popup_open())
            && ctx.input(|i| i.key_pressed(egui::Key::Escape))
        {
            self.close_modal();
            return;
        }

        let tr = self.settings.language.tr();
        let screen = ctx.screen_rect();
        let active_modal = self.active_modal.clone();

        let (icon, title, modal_size) = match &active_modal {
            ActiveModal::None => return,
            ActiveModal::AuditLauncher => (
                UiIcon::AuditShield,
                clean_tab_label(tr.tab_modules).to_string(),
                egui::vec2(
                    (screen.width() - 64.0_f32).clamp(440.0_f32, 720.0_f32),
                    (screen.height() - 100.0_f32).clamp(260.0_f32, 460.0_f32),
                ),
            ),
            ActiveModal::SettingsAndThemes => (
                UiIcon::SettingsGear,
                clean_tab_label(tr.tab_settings).to_string(),
                egui::vec2(
                    (screen.width() - 64.0_f32).clamp(520.0_f32, 1040.0_f32),
                    (screen.height() - 80.0_f32).clamp(420.0_f32, 740.0_f32),
                ),
            ),
            ActiveModal::AiAssistant => (
                UiIcon::AiSparkles,
                clean_tab_label(tr.tab_ai).to_string(),
                egui::vec2(
                    (screen.width() - 64.0_f32).clamp(480.0_f32, 800.0_f32),
                    (screen.height() - 80.0_f32).clamp(380.0_f32, 630.0_f32),
                ),
            ),
            ActiveModal::ItemInspector(target) => {
                let (ic, ttl) = match target {
                    InspectorTarget::Finding { module_id, .. } => {
                        (UiIcon::AuditShield, format!("Inspector — {}", module_id))
                    }
                    InspectorTarget::Process { name, .. } => {
                        (UiIcon::PerfBolt, format!("Inspector — {}", name))
                    }
                    InspectorTarget::Telemetry => {
                        (UiIcon::PerfBolt, clean_tab_label(tr.tab_telemetry).to_string())
                    }
                };
                (
                    ic,
                    ttl,
                    egui::vec2(
                        (screen.width() - 64.0_f32).clamp(500.0_f32, 840.0_f32),
                        (screen.height() - 80.0_f32).clamp(380.0_f32, 620.0_f32),
                    ),
                )
            }
        };

        let backdrop_alpha = if spec.dark { 155 } else { 110 };
        let mut clicked_backdrop = false;
        egui::Area::new(egui::Id::new("sysaudit_modal_backdrop"))
            .order(egui::Order::Middle)
            .fixed_pos(screen.min)
            .movable(false)
            .show(ctx, |ui| {
                let (rect, resp) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                ui.painter().rect_filled(
                    rect,
                    egui::Rounding::ZERO,
                    egui::Color32::from_rgba_unmultiplied(0, 0, 0, backdrop_alpha),
                );
                if resp.clicked() {
                    clicked_backdrop = true;
                }
            });

        let mut close_requested = false;
        egui::Area::new(egui::Id::new("sysaudit_modal_card"))
            .order(egui::Order::Middle)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .movable(false)
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(spec.card_elevated_bg)
                    .stroke(egui::Stroke::new(1.0_f32, spec.border_active))
                    .rounding(egui::Rounding::same(16.0_f32))
                    .inner_margin(egui::Margin::same(18.0_f32))
                    .show(ui, |ui| {
                        ui.set_width(modal_size.x);
                        ui.set_max_height(modal_size.y);
                        ui.horizontal(|ui| {
                            paint_icon(ui, icon, 18.0_f32, spec.accent_primary);
                            ui.label(
                                egui::RichText::new(&title)
                                    .size(15.5_f32)
                                    .strong()
                                    .color(spec.text_primary),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if Self::compact_pill_button(ui, spec, tr.btn_close, false)
                                        .clicked()
                                    {
                                        close_requested = true;
                                    }
                                },
                            );
                        });
                        ui.add_space(6.0_f32);
                        ui.separator();
                        ui.add_space(6.0_f32);

                        match &active_modal {
                            ActiveModal::None => {}
                            ActiveModal::AuditLauncher => {
                                self.render_audit_launcher_body(ui, spec);
                            }
                            ActiveModal::SettingsAndThemes => {
                                self.render_settings(ui, ctx, spec);
                            }
                            ActiveModal::AiAssistant => {
                                self.render_ai_assistant(ui, ctx, spec);
                            }
                            ActiveModal::ItemInspector(target) => {
                                self.render_item_inspector_body(ui, ctx, spec, target);
                            }
                        }
                    });
            });

        if close_requested || (clicked_backdrop && !self.modal_just_opened) {
            self.close_modal();
        } else {
            self.modal_just_opened = false;
        }
    }

    fn render_pulse_micro_bar(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        label: &str,
        ratio: f32,
        value_text: &str,
        color: egui::Color32,
        tooltip: &str,
    ) {
        let clamped = if ratio.is_finite() {
            ratio.clamp(0.0_f32, 1.0_f32)
        } else {
            0.0_f32
        };
        let resp = ui
            .vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new(label)
                            .size(11.0_f32)
                            .strong()
                            .color(spec.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(value_text)
                                .size(11.5_f32)
                                .monospace()
                                .strong()
                                .color(spec.text_primary),
                        );
                    });
                });
                ui.add_space(2.0_f32);
                let w = ui.available_width().max(80.0_f32);
                let (track, _) = ui.allocate_exact_size(egui::vec2(w, 5.5_f32), egui::Sense::hover());
                let painter = ui.painter();
                let r = egui::Rounding::same(3.0_f32);
                painter.rect_filled(track, r, spec.card_elevated_bg);
                if clamped > 0.0_f32 {
                    let fill_w = (track.width() * clamped).max(4.0_f32).min(track.width());
                    let fill_rect =
                        egui::Rect::from_min_size(track.min, egui::vec2(fill_w, track.height()));
                    painter.rect_filled(fill_rect, r, color);
                }
                painter.rect_stroke(track, r, egui::Stroke::new(1.0_f32, spec.border_subtle));
            })
            .response;
        if !tooltip.is_empty() {
            resp.on_hover_text(tooltip);
        }
    }

    fn compact_pill_button(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        label: &str,
        active: bool,
    ) -> egui::Response {
        let font = egui::FontId::proportional(11.5_f32);
        let galley = ui.painter().layout_no_wrap(
            label.to_string(),
            font.clone(),
            if active {
                spec.on_accent
            } else {
                spec.text_primary
            },
        );
        let desired = egui::vec2((galley.size().x + 18.0_f32).max(38.0_f32), 24.0_f32);
        let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
        let hovered = resp.hovered();
        let (fill, border, fg) = if active {
            (spec.accent_primary, spec.accent_primary, spec.on_accent)
        } else if hovered {
            (spec.card_elevated_bg, spec.border_active, spec.text_primary)
        } else {
            (spec.card_elevated_bg, spec.border_subtle, spec.text_muted)
        };
        let painter = ui.painter();
        let r = egui::Rounding::same(PILL_ROUNDING);
        painter.rect_filled(rect, r, fill);
        painter.rect_stroke(rect, r, egui::Stroke::new(1.0_f32, border));
        painter.text(rect.center(), egui::Align2::CENTER_CENTER, label, font, fg);
        if hovered {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        resp
    }

    fn render_dashboard_pulse_card(
        &self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        min_height: Option<f32>,
        actions: &mut DashboardActions,
    ) {
        let tr = self.settings.language.tr();
        let s = &self.telemetry.latest;
        let (status_lbl, status_fg, status_bg) =
            if s.cpu_pct >= 88.0 || s.ram_pct >= 90.0 || s.max_temp_c >= 85.0 {
                ("HIGH", spec.err, spec.err_pill_bg)
            } else if s.cpu_pct >= 68.0 || s.ram_pct >= 75.0 || s.max_temp_c >= 72.0 {
                ("WARN", spec.warn, spec.warn_pill_bg)
            } else {
                ("OPTIMAL", spec.ok, spec.ok_pill_bg)
            };

        studio_card_sized(
            ui,
            spec,
            clean_tab_label(tr.tab_telemetry),
            min_height,
            |ui| {
                if card_expand_button(ui, spec, clean_tab_label(tr.tab_telemetry)).clicked() {
                    actions.open_telemetry_modal = true;
                }
                trend_badge(ui, status_lbl, status_fg, status_bg);
            },
            |ui| {
                let cpu_col = if s.cpu_pct >= 85.0 {
                    spec.err
                } else if s.cpu_pct >= 65.0 {
                    spec.warn
                } else {
                    spec.accent_primary
                };
                let ram_col = if s.ram_pct >= 88.0 {
                    spec.err
                } else if s.ram_pct >= 72.0 {
                    spec.warn
                } else {
                    spec.accent_secondary
                };
                let temp_col = if s.max_temp_c >= 80.0 {
                    spec.err
                } else if s.max_temp_c >= 70.0 {
                    spec.warn
                } else {
                    spec.ok
                };
                let swap_col = if s.swap_pct >= 70.0 {
                    spec.warn
                } else {
                    spec.info
                };

                Self::render_pulse_micro_bar(
                    ui,
                    spec,
                    "CPU",
                    (s.cpu_pct / 100.0) as f32,
                    &format!("{:.1}%", s.cpu_pct),
                    cpu_col,
                    &format!("Avg {:.1}% | Peak {:.1}%", self.telemetry.avg_cpu_pct(), self.telemetry.peak_cpu_pct()),
                );
                ui.add_space(6.0_f32);
                Self::render_pulse_micro_bar(
                    ui,
                    spec,
                    "RAM",
                    (s.ram_pct / 100.0) as f32,
                    &format!("{:.1}%", s.ram_pct),
                    ram_col,
                    &format!("{} / {} MiB", s.ram_used_mib, s.ram_total_mib),
                );
                ui.add_space(6.0_f32);
                Self::render_pulse_micro_bar(
                    ui,
                    spec,
                    "TEMP",
                    (s.max_temp_c / 100.0) as f32,
                    &format!("{:.1} C", s.max_temp_c),
                    temp_col,
                    "",
                );
                ui.add_space(6.0_f32);
                Self::render_pulse_micro_bar(
                    ui,
                    spec,
                    "SWAP",
                    (s.swap_pct / 100.0) as f32,
                    &format!("{:.1}%", s.swap_pct),
                    swap_col,
                    &format!("{} / {} MiB", s.swap_used_mib, s.swap_total_mib),
                );
            },
        );
    }

    fn render_dashboard_health_card(
        &self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        min_height: Option<f32>,
        actions: &mut DashboardActions,
    ) {
        let tr = self.settings.language.tr();
        let (ratio, center_big, center_sub, badge_lbl, badge_fg, badge_bg) =
            if let Some(ref rep) = self.current_report {
                let (fg, bg) = match rep.health.score {
                    80..=100 => (spec.ok, spec.ok_pill_bg),
                    60..=79 => (spec.warn, spec.warn_pill_bg),
                    _ => (spec.err, spec.err_pill_bg),
                };
                (
                    f32::from(rep.health.score) / 100.0_f32,
                    format!("{}/100", rep.health.score),
                    format!(
                        "{}/{} modules",
                        rep.completeness.executed_modules.len(),
                        rep.completeness.expected_modules.len()
                    ),
                    rep.health.grade.clone(),
                    fg,
                    bg,
                )
            } else if let Some(last) = self.history_entries.first() {
                let (fg, bg) = match last.score {
                    80..=100 => (spec.ok, spec.ok_pill_bg),
                    60..=79 => (spec.warn, spec.warn_pill_bg),
                    _ => (spec.err, spec.err_pill_bg),
                };
                (
                    f32::from(last.score) / 100.0_f32,
                    format!("{}/100", last.score),
                    format!("{} • {}", last.profile, &last.generated_at[..last.generated_at.len().min(10)]),
                    last.grade.clone(),
                    fg,
                    bg,
                )
            } else {
                (
                    0.0_f32,
                    "--/100".to_string(),
                    "0/23 modules".to_string(),
                    tr.status_idle.to_string(),
                    spec.text_muted,
                    spec.card_elevated_bg,
                )
            };

        let has_report = self.current_report.is_some();
        let audit_running = self.audit_running;
        let mut trigger_audit_hdr = false;
        let mut trigger_audit_body = false;
        let mut trigger_inspect = false;
        studio_card_sized(
            ui,
            spec,
            tr.score_title,
            min_height,
            |ui| {
                if card_expand_button(ui, spec, clean_tab_label(tr.tab_modules)).clicked() {
                    if has_report {
                        trigger_inspect = true;
                    } else {
                        trigger_audit_hdr = true;
                    }
                }
                trend_badge(ui, &badge_lbl, badge_fg, badge_bg);
            },
            |ui| {
                ui.vertical_centered(|ui| {
                    tick_radial_gauge(ui, spec, ratio, &center_big, &center_sub);
                    if !has_report && !audit_running {
                        ui.add_space(4.0_f32);
                        if Self::compact_pill_button(ui, spec, clean_tab_label(tr.btn_full), true)
                            .clicked()
                        {
                            trigger_audit_body = true;
                        }
                    }
                });
            },
        );
        if trigger_inspect {
            actions.inspect_module = Some(String::new());
        }
        if trigger_audit_hdr || trigger_audit_body {
            actions.open_audit_modal = true;
        }
    }

    fn render_dashboard_telemetry_card(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        min_height: Option<f32>,
        actions: &mut DashboardActions,
    ) {
        let tr = self.settings.language.tr();
        let active_metric = self.dashboard_telemetry_metric;

        let mut next_metric: Option<TelemetryMetric> = None;
        let mut next_bucket: Option<Option<usize>> = None;
        studio_card_sized(
            ui,
            spec,
            tr.telemetry_heading,
            min_height,
            |ui| {
                if card_expand_button(ui, spec, clean_tab_label(tr.tab_telemetry)).clicked() {
                    actions.open_telemetry_modal = true;
                }
                for (metric, lbl) in [
                    (TelemetryMetric::Disk, "DISK"),
                    (TelemetryMetric::Net, "NET"),
                    (TelemetryMetric::Ram, "RAM"),
                    (TelemetryMetric::Cpu, "CPU"),
                ] {
                    if Self::compact_pill_button(ui, spec, lbl, active_metric == metric).clicked() {
                        next_metric = Some(metric);
                    }
                }
            },
            |ui| {
                let s = &self.telemetry.latest;
                let (lbl_a, lbl_b, live_summary) = match active_metric {
                    TelemetryMetric::Cpu => (
                        "Avg CPU %",
                        "Peak CPU %",
                        format!(
                            "Now {:.1}% | Avg {:.1}% | Peak {:.1}%",
                            s.cpu_pct,
                            self.telemetry.avg_cpu_pct(),
                            self.telemetry.peak_cpu_pct()
                        ),
                    ),
                    TelemetryMetric::Ram => (
                        "Avg RAM %",
                        "Peak RAM %",
                        format!(
                            "Now {:.1}% ({}/{} MiB) | Peak {:.1}%",
                            s.ram_pct,
                            s.ram_used_mib,
                            s.ram_total_mib,
                            self.telemetry.peak_ram_pct()
                        ),
                    ),
                    TelemetryMetric::Net => (
                        "RX KiB/s",
                        "TX KiB/s",
                        format!("RX {:.1} | TX {:.1} KiB/s", s.net_rx_kibs, s.net_tx_kibs),
                    ),
                    TelemetryMetric::Disk => (
                        "Read KiB/s",
                        "Write KiB/s",
                        format!(
                            "R {:.1} | W {:.1} KiB/s",
                            s.disk_read_kibs, s.disk_write_kibs
                        ),
                    ),
                };

                let (series_a, series_b) = self.telemetry.bucketed_metric_series(active_metric);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0_f32;
                    paint_icon(ui, UiIcon::LiveDot, 10.0_f32, spec.accent_primary);
                    ui.label(
                        egui::RichText::new(lbl_a)
                            .size(11.0_f32)
                            .color(spec.text_muted),
                    );
                    paint_icon(ui, UiIcon::LiveDot, 10.0_f32, spec.accent_secondary);
                    ui.label(
                        egui::RichText::new(lbl_b)
                            .size(11.0_f32)
                            .color(spec.text_muted),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let right_text = if let Some(b_idx) =
                            self.dashboard_telemetry_bucket.filter(|&i| i < TELEMETRY_BUCKET_LABELS.len())
                        {
                            format!(
                                "[{}] {:.1} / {:.1}",
                                TELEMETRY_BUCKET_LABELS[b_idx], series_a[b_idx], series_b[b_idx]
                            )
                        } else {
                            live_summary
                        };
                        ui.label(
                            egui::RichText::new(right_text)
                                .size(11.0_f32)
                                .monospace()
                                .color(spec.text_muted),
                        );
                    });
                });
                ui.add_space(6.0_f32);

                if let Some(clicked_idx) = hatched_bar_chart(
                    ui,
                    spec,
                    &series_a,
                    &series_b,
                    &TELEMETRY_BUCKET_LABELS,
                    self.dashboard_telemetry_bucket,
                ) {
                    if self.dashboard_telemetry_bucket == Some(clicked_idx) {
                        next_bucket = Some(None);
                    } else {
                        next_bucket = Some(Some(clicked_idx));
                    }
                }
            },
        );
        if let Some(metric) = next_metric {
            self.dashboard_telemetry_metric = metric;
            self.dashboard_telemetry_bucket = None;
        }
        if let Some(bucket) = next_bucket {
            self.dashboard_telemetry_bucket = bucket;
        }
    }

    fn sort_header_label(&self, base: &str, col: DashboardSortCol) -> String {
        if self.dashboard_filter.sort_col == col {
            if self.dashboard_filter.sort_asc {
                format!("{} ^", base)
            } else {
                format!("{} v", base)
            }
        } else {
            base.to_string()
        }
    }

    fn collect_dashboard_findings(&self) -> (Vec<DashboardFindingRow>, usize) {
        let Some(ref rep) = self.current_report else {
            return (Vec::new(), 0);
        };
        let mut total_findings = 0usize;
        let mut rows = Vec::new();
        for m in &rep.modules {
            for c in &m.checks {
                total_findings += 1;
                if !self.dashboard_filter.matches_check(m.module.as_str(), c) {
                    continue;
                }
                let (status_badge, priority_rank, fp_note) = match (&c.status, c.severity) {
                    (CheckStatus::FalsePositive { rule_id, justification }, _) => (
                        "FP",
                        4,
                        Some(format!("{}: {}", rule_id, justification)),
                    ),
                    (CheckStatus::Skipped { reason }, _) => ("SKIP", 5, Some(reason.clone())),
                    (CheckStatus::Active, Severity::Crit) => ("CRIT", 0, None),
                    (CheckStatus::Active, Severity::Warn) => ("WARN", 1, None),
                    (CheckStatus::Active, Severity::Pass) => ("PASS", 2, None),
                    (CheckStatus::Active, Severity::Info) => ("INFO", 3, None),
                };
                rows.push(DashboardFindingRow {
                    module_id: m.module.as_str().to_string(),
                    module_title: m.title.clone(),
                    check_id: c.id.clone(),
                    title: c.title.clone(),
                    summary: c.summary.clone(),
                    severity: c.severity,
                    status_badge,
                    priority_rank,
                    remediation: c.remediation.clone(),
                    evidence_preview: c.evidence.iter().take(2).cloned().collect(),
                    fp_note,
                });
            }
        }

        let asc = self.dashboard_filter.sort_asc;
        match self.dashboard_filter.sort_col {
            DashboardSortCol::Primary => {
                rows.sort_by(|a, b| {
                    let ord = a
                        .priority_rank
                        .cmp(&b.priority_rank)
                        .then_with(|| a.module_id.cmp(&b.module_id))
                        .then_with(|| a.title.cmp(&b.title));
                    if asc {
                        ord
                    } else {
                        ord.reverse()
                    }
                });
            }
            DashboardSortCol::Module => {
                rows.sort_by(|a, b| {
                    let ord = a
                        .module_id
                        .cmp(&b.module_id)
                        .then_with(|| a.priority_rank.cmp(&b.priority_rank));
                    if asc {
                        ord
                    } else {
                        ord.reverse()
                    }
                });
            }
            DashboardSortCol::Name => {
                rows.sort_by(|a, b| {
                    let ord = a
                        .title
                        .to_ascii_lowercase()
                        .cmp(&b.title.to_ascii_lowercase());
                    if asc {
                        ord
                    } else {
                        ord.reverse()
                    }
                });
            }
            DashboardSortCol::Metric => {
                rows.sort_by(|a, b| {
                    let ord = b
                        .remediation
                        .is_some()
                        .cmp(&a.remediation.is_some())
                        .then_with(|| a.priority_rank.cmp(&b.priority_rank));
                    if asc {
                        ord
                    } else {
                        ord.reverse()
                    }
                });
            }
        }

        (rows, total_findings)
    }

    fn render_dashboard_table_card(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        rows: &[DashboardFindingRow],
        total_findings: usize,
        min_height: Option<f32>,
        actions: &mut DashboardActions,
    ) {
        let tr = self.settings.language.tr();
        let mode = self.dashboard_table_mode;
        let title = match mode {
            DashboardTableMode::Findings => format!(
                "{} ({}/{})",
                clean_tab_label(tr.tab_modules),
                rows.len(),
                total_findings
            ),
            DashboardTableMode::Processes => format!(
                "{} ({})",
                tr.top_procs_heading,
                self.telemetry.latest.top_processes.len()
            ),
        };

        let selected_mod_for_expand = self
            .dashboard_filter
            .selected_module
            .clone()
            .unwrap_or_default();
        let mut next_table_mode: Option<DashboardTableMode> = None;
        studio_card_sized(
            ui,
            spec,
            &title,
            min_height,
            |ui| {
                let expand_tip = match mode {
                    DashboardTableMode::Findings => clean_tab_label(tr.tab_modules),
                    DashboardTableMode::Processes => clean_tab_label(tr.tab_telemetry),
                };
                if card_expand_button(ui, spec, expand_tip).clicked() {
                    match mode {
                        DashboardTableMode::Findings => {
                            actions.inspect_module = Some(selected_mod_for_expand.clone());
                        }
                        DashboardTableMode::Processes => {
                            actions.open_telemetry_modal = true;
                        }
                    }
                }
                if Self::compact_pill_button(
                    ui,
                    spec,
                    "Processes",
                    mode == DashboardTableMode::Processes,
                )
                .clicked()
                {
                    next_table_mode = Some(DashboardTableMode::Processes);
                }
                if Self::compact_pill_button(
                    ui,
                    spec,
                    "Findings",
                    mode == DashboardTableMode::Findings,
                )
                .clicked()
                {
                    next_table_mode = Some(DashboardTableMode::Findings);
                }
            },
            |ui| {
                match mode {
                    DashboardTableMode::Findings => {
                        if self.current_report.is_none() {
                            ui.label(
                                egui::RichText::new(tr.no_report_loaded)
                                    .size(12.0_f32)
                                    .color(spec.text_muted),
                            );
                            return;
                        }
                        if rows.is_empty() {
                            ui.label(
                                egui::RichText::new("0 matching findings")
                                    .size(12.0_f32)
                                    .color(spec.ok),
                            );
                            return;
                        }
                        let hdr_sev = self.sort_header_label("Sev", DashboardSortCol::Primary);
                        let hdr_mod = self.sort_header_label("Module", DashboardSortCol::Module);
                        let hdr_title = self.sort_header_label("Finding", DashboardSortCol::Name);
                        let hdr_act = self.sort_header_label("Status", DashboardSortCol::Metric);
                        let selected_check = self.dashboard_selected_check_id.clone();

                        let table_max_h = min_height
                            .map(|h| (h - 92.0_f32).max(160.0_f32))
                            .unwrap_or(244.0_f32);
                        let table_min_h = table_max_h.min(180.0_f32);
                        ui.push_id("dashboard_findings_table", |ui| {
                            TableBuilder::new(ui)
                                .striped(true)
                                .resizable(true)
                                .sense(egui::Sense::click())
                                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                                .min_scrolled_height(table_min_h)
                                .max_scroll_height(table_max_h)
                                .column(Column::initial(68.0_f32).at_least(58.0_f32))
                                .column(Column::initial(104.0_f32).at_least(80.0_f32))
                                .column(Column::remainder().at_least(140.0_f32))
                                .column(Column::initial(108.0_f32).at_least(82.0_f32))
                                .header(24.0_f32, |mut header| {
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_sev).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Primary);
                                        }
                                    });
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_mod).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Module);
                                        }
                                    });
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_title).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Name);
                                        }
                                    });
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_act).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Metric);
                                        }
                                    });
                                })
                                .body(|body| {
                                    body.rows(28.0_f32, rows.len(), |mut row| {
                                        let r = &rows[row.index()];
                                        let is_sel = selected_check.as_deref()
                                            == Some(r.check_id.as_str());
                                        row.set_selected(is_sel);
                                        let (fg, bg) = match r.status_badge {
                                            "CRIT" => (spec.err, spec.err_pill_bg),
                                            "WARN" => (spec.warn, spec.warn_pill_bg),
                                            "PASS" => (spec.ok, spec.ok_pill_bg),
                                            _ => (spec.info, spec.info_pill_bg),
                                        };
                                        row.col(|ui| {
                                            status_pill(ui, r.status_badge, fg, bg);
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                egui::RichText::new(truncate_ellipsis(&r.module_id, 14))
                                                    .size(11.5_f32)
                                                    .monospace()
                                                    .color(spec.text_muted),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                egui::RichText::new(truncate_ellipsis(&r.title, 44))
                                                    .size(12.0_f32)
                                                    .color(spec.text_primary),
                                            );
                                        });
                                        row.col(|ui| {
                                            let note = if r.remediation.is_some() {
                                                "Fix avail".to_string()
                                            } else {
                                                truncate_ellipsis(&r.summary, 14)
                                            };
                                            ui.label(
                                                egui::RichText::new(note)
                                                    .size(11.0_f32)
                                                    .color(spec.text_muted),
                                            );
                                        });
                                        if row.response().clicked() {
                                            actions.select_finding =
                                                Some((r.module_id.clone(), r.check_id.clone()));
                                        }
                                    });
                                });
                        });
                    }
                    DashboardTableMode::Processes => {
                        let mut procs: Vec<ProcessEntry> =
                            self.telemetry.latest.top_processes.clone();
                        if procs.is_empty() {
                            ui.label(
                                egui::RichText::new("Collecting /proc processes...")
                                    .size(12.0_f32)
                                    .color(spec.text_muted),
                            );
                            return;
                        }
                        let asc = self.dashboard_filter.sort_asc;
                        match self.dashboard_filter.sort_col {
                            DashboardSortCol::Primary => {
                                procs.sort_by(|a, b| {
                                    let ord = b.rss_mib.total_cmp(&a.rss_mib);
                                    if asc {
                                        ord
                                    } else {
                                        ord.reverse()
                                    }
                                });
                            }
                            DashboardSortCol::Module => {
                                procs.sort_by(|a, b| {
                                    let ord = a.pid.cmp(&b.pid);
                                    if asc {
                                        ord
                                    } else {
                                        ord.reverse()
                                    }
                                });
                            }
                            DashboardSortCol::Name => {
                                procs.sort_by(|a, b| {
                                    let ord = a
                                        .name
                                        .to_ascii_lowercase()
                                        .cmp(&b.name.to_ascii_lowercase());
                                    if asc {
                                        ord
                                    } else {
                                        ord.reverse()
                                    }
                                });
                            }
                            DashboardSortCol::Metric => {
                                procs.sort_by(|a, b| {
                                    let ord = b.threads.cmp(&a.threads);
                                    if asc {
                                        ord
                                    } else {
                                        ord.reverse()
                                    }
                                });
                            }
                        }

                        let hdr_rss = self.sort_header_label("RSS", DashboardSortCol::Primary);
                        let hdr_pid = self.sort_header_label("PID", DashboardSortCol::Module);
                        let hdr_name = self.sort_header_label("Process", DashboardSortCol::Name);
                        let hdr_thr = self.sort_header_label("Threads", DashboardSortCol::Metric);
                        let selected_pid = self.dashboard_selected_pid;

                        let table_max_h = min_height
                            .map(|h| (h - 92.0_f32).max(160.0_f32))
                            .unwrap_or(244.0_f32);
                        let table_min_h = table_max_h.min(180.0_f32);
                        ui.push_id("dashboard_processes_table", |ui| {
                            TableBuilder::new(ui)
                                .striped(true)
                                .resizable(true)
                                .sense(egui::Sense::click())
                                .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                                .min_scrolled_height(table_min_h)
                                .max_scroll_height(table_max_h)
                                .column(Column::initial(92.0_f32).at_least(76.0_f32))
                                .column(Column::initial(68.0_f32).at_least(54.0_f32))
                                .column(Column::remainder().at_least(140.0_f32))
                                .column(Column::initial(74.0_f32).at_least(58.0_f32))
                                .header(24.0_f32, |mut header| {
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_rss).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Primary);
                                        }
                                    });
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_pid).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Module);
                                        }
                                    });
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_name).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Name);
                                        }
                                    });
                                    header.col(|ui| {
                                        if ui.selectable_label(false, &hdr_thr).clicked() {
                                            self.dashboard_filter.toggle_sort(DashboardSortCol::Metric);
                                        }
                                    });
                                })
                                .body(|body| {
                                    body.rows(28.0_f32, procs.len(), |mut row| {
                                        let p = &procs[row.index()];
                                        let is_sel = selected_pid == Some(p.pid);
                                        row.set_selected(is_sel);
                                        row.col(|ui| {
                                            ui.label(
                                                egui::RichText::new(format!("{:.1} MiB", p.rss_mib))
                                                    .size(11.5_f32)
                                                    .monospace()
                                                    .strong()
                                                    .color(spec.accent_primary),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                egui::RichText::new(p.pid.to_string())
                                                    .size(11.5_f32)
                                                    .monospace()
                                                    .color(spec.text_muted),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                egui::RichText::new(truncate_ellipsis(&p.name, 34))
                                                    .size(12.0_f32)
                                                    .color(spec.text_primary),
                                            );
                                        });
                                        row.col(|ui| {
                                            ui.label(
                                                egui::RichText::new(p.threads.to_string())
                                                    .size(11.5_f32)
                                                    .monospace()
                                                    .color(spec.text_muted),
                                            );
                                        });
                                        if row.response().clicked() {
                                            actions.select_process =
                                                Some((p.pid, p.name.clone()));
                                        }
                                    });
                                });
                        });
                    }
                }
            },
        );
        if let Some(next_mode) = next_table_mode {
            self.dashboard_table_mode = next_mode;
        }
    }

    fn render_dashboard_status_donut_card(
        &self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        counts: AuditStatusCounts,
        min_height: Option<f32>,
        actions: &mut DashboardActions,
    ) {
        let tr = self.settings.language.tr();
        let active_slice = self.dashboard_filter.active_donut_slice();
        let slices = [
            DonutSlice {
                value: counts.ok as f32,
                color: spec.ok,
            },
            DonutSlice {
                value: counts.warn as f32,
                color: spec.warn,
            },
            DonutSlice {
                value: counts.crit as f32,
                color: spec.err,
            },
            DonutSlice::hatched(counts.skip as f32, spec.text_muted),
        ];

        studio_card_sized(
            ui,
            spec,
            tr.completeness_title,
            min_height,
            |ui| {
                let badge = if counts.total > 0 {
                    format!("{} checks", counts.total)
                } else {
                    tr.status_idle.to_string()
                };
                trend_badge(ui, &badge, spec.info, spec.info_pill_bg);
            },
            |ui| {
                ui.vertical_centered(|ui| {
                    if let Some(clicked) = segmented_donut_chart(
                        ui,
                        spec,
                        &slices,
                        &counts.total.to_string(),
                        "CHECKS",
                        active_slice,
                    ) {
                        actions.clicked_donut_slice = Some(clicked);
                    }
                });
                ui.add_space(10.0_f32);

                let legend_rows = [
                    (0usize, "OK / PASS", counts.ok, spec.ok),
                    (1usize, "WARN", counts.warn, spec.warn),
                    (2usize, "CRIT", counts.crit, spec.err),
                    (3usize, "SKIP / FP", counts.skip, spec.text_muted),
                ];
                for (idx, lbl, val, color) in legend_rows {
                    let is_active = active_slice == Some(idx);
                    let pct = if counts.total > 0 {
                        (val as f32 / counts.total as f32) * 100.0_f32
                    } else {
                        0.0_f32
                    };
                    let row_w = ui.available_width().max(120.0_f32);
                    let (rect, resp) =
                        ui.allocate_exact_size(egui::vec2(row_w, 24.0_f32), egui::Sense::click());
                    let hovered = resp.hovered();
                    if is_active || hovered {
                        let bg = if is_active {
                            spec.card_elevated_bg
                        } else {
                            egui::Color32::from_rgba_unmultiplied(
                                spec.card_elevated_bg.r(),
                                spec.card_elevated_bg.g(),
                                spec.card_elevated_bg.b(),
                                140,
                            )
                        };
                        let border = if is_active {
                            color
                        } else {
                            spec.border_subtle
                        };
                        ui.painter()
                            .rect_filled(rect, egui::Rounding::same(6.0_f32), bg);
                        ui.painter().rect_stroke(
                            rect,
                            egui::Rounding::same(6.0_f32),
                            egui::Stroke::new(1.0_f32, border),
                        );
                    }
                    let dot_center = egui::pos2(rect.left() + 12.0_f32, rect.center().y);
                    ui.painter().circle_filled(dot_center, 4.5_f32, color);
                    ui.painter().text(
                        egui::pos2(rect.left() + 24.0_f32, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        lbl,
                        egui::FontId::proportional(11.5_f32),
                        spec.text_primary,
                    );
                    ui.painter().text(
                        egui::pos2(rect.right() - 8.0_f32, rect.center().y),
                        egui::Align2::RIGHT_CENTER,
                        format!("{:>3} ({:>2.0}%)", val, pct),
                        egui::FontId::monospace(11.0_f32),
                        spec.text_muted,
                    );
                    if hovered {
                        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                    }
                    if resp.clicked() {
                        actions.clicked_donut_slice = Some(idx);
                    }
                    ui.add_space(4.0_f32);
                }
            },
        );
    }

    fn render_dashboard_spotlight_card(
        &self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        rows: &[DashboardFindingRow],
        min_height: Option<f32>,
        actions: &mut DashboardActions,
    ) {
        let tr = self.settings.language.tr();
        let selected_proc = self
            .dashboard_selected_pid
            .and_then(|pid| {
                self.telemetry
                    .latest
                    .top_processes
                    .iter()
                    .find(|p| p.pid == pid)
            })
            .or_else(|| {
                self.dashboard_filter
                    .selected_process
                    .as_deref()
                    .and_then(|name| {
                        self.telemetry
                            .latest
                            .top_processes
                            .iter()
                            .find(|p| p.name == name)
                    })
            });

        let selected_finding = if selected_proc.is_some() {
            None
        } else {
            self.dashboard_selected_check_id
                .as_deref()
                .and_then(|cid| rows.iter().find(|r| r.check_id == cid))
                .or_else(|| rows.first())
        };

        studio_card_sized(
            ui,
            spec,
            "Spotlight",
            min_height,
            |ui| {
                if let Some(p) = selected_proc {
                    trend_badge(
                        ui,
                        &format!("PID {}", p.pid),
                        spec.info,
                        spec.info_pill_bg,
                    );
                } else if let Some(r) = selected_finding {
                    let (fg, bg) = match r.status_badge {
                        "CRIT" => (spec.err, spec.err_pill_bg),
                        "WARN" => (spec.warn, spec.warn_pill_bg),
                        "PASS" => (spec.ok, spec.ok_pill_bg),
                        _ => (spec.info, spec.info_pill_bg),
                    };
                    trend_badge(ui, r.status_badge, fg, bg);
                } else {
                    trend_badge(ui, tr.status_ready, spec.ok, spec.ok_pill_bg);
                }
            },
            |ui| {
                if let Some(p) = selected_proc {
                    ui.label(
                        egui::RichText::new(&p.name)
                            .size(14.5_f32)
                            .strong()
                            .color(spec.text_primary),
                    );
                    ui.add_space(6.0_f32);
                    ui.label(
                        egui::RichText::new(format!(
                            "RSS: {:.1} MiB | Threads: {} | PID: {}",
                            p.rss_mib, p.threads, p.pid
                        ))
                        .size(12.0_f32)
                        .monospace()
                        .color(spec.text_muted),
                    );
                    ui.add_space(10.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                        if Self::compact_pill_button(ui, spec, "Inspect", true).clicked() {
                            actions.open_inspector = Some(InspectorTarget::Process {
                                pid: p.pid,
                                name: p.name.clone(),
                            });
                        }
                        if Self::compact_pill_button(ui, spec, "Ask AI", false).clicked() {
                            actions.open_ai_modal = true;
                        }
                        if Self::compact_pill_button(
                            ui,
                            spec,
                            short_pill_label(tr.tab_performance),
                            false,
                        )
                        .clicked()
                        {
                            actions.open_suite_tab = Some(ActiveTab::Performance);
                        }
                    });
                } else if let Some(r) = selected_finding {
                    ui.horizontal_wrapped(|ui| {
                        let cat_active =
                            self.dashboard_filter.category.as_deref() == Some(r.module_id.as_str());
                        if Self::compact_pill_button(ui, spec, &r.module_id, cat_active).clicked() {
                            actions.toggle_module_category = Some(r.module_id.clone());
                        }
                        ui.label(
                            egui::RichText::new(&r.module_title)
                                .size(11.0_f32)
                                .color(spec.text_muted),
                        );
                    });
                    ui.add_space(6.0_f32);
                    ui.label(
                        egui::RichText::new(&r.title)
                            .size(13.5_f32)
                            .strong()
                            .color(spec.text_primary),
                    );
                    ui.add_space(4.0_f32);
                    ui.label(
                        egui::RichText::new(&r.summary)
                            .size(12.0_f32)
                            .color(spec.text_muted),
                    );
                    if let Some(ref note) = r.fp_note {
                        ui.add_space(4.0_f32);
                        ui.label(
                            egui::RichText::new(note)
                                .size(11.0_f32)
                                .color(spec.info),
                        );
                    }
                    for ev in &r.evidence_preview {
                        ui.add_space(2.0_f32);
                        ui.label(
                            egui::RichText::new(truncate_ellipsis(ev, 84))
                                .size(10.5_f32)
                                .monospace()
                                .color(spec.text_muted),
                        );
                    }
                    if let Some(ref rem) = r.remediation {
                        ui.add_space(8.0_f32);
                        egui::Frame::none()
                            .fill(spec.card_elevated_bg)
                            .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                            .rounding(egui::Rounding::same(8.0_f32))
                            .inner_margin(egui::Margin::same(8.0_f32))
                            .show(ui, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(rem)
                                            .size(11.0_f32)
                                            .monospace()
                                            .color(spec.text_primary),
                                    );
                                    if Self::compact_pill_button(ui, spec, "Copy", false).clicked()
                                    {
                                        actions.copy_text = Some(rem.clone());
                                    }
                                });
                            });
                    }
                    ui.add_space(10.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                        if Self::compact_pill_button(ui, spec, "Inspect", true).clicked() {
                            actions.open_inspector = Some(InspectorTarget::Finding {
                                module_id: r.module_id.clone(),
                                check_id: r.check_id.clone(),
                            });
                        }
                        if Self::compact_pill_button(ui, spec, "Ask AI", false).clicked() {
                            actions.open_ai_modal = true;
                        }
                        let suite_tab = target_tab_for_module(&r.module_id);
                        if Self::compact_pill_button(ui, spec, "Fix / Clean", false).clicked() {
                            actions.open_suite_tab = Some(suite_tab);
                        }
                    });
                } else {
                    ui.label(
                        egui::RichText::new(tr.welcome_line1)
                            .size(12.0_f32)
                            .color(spec.text_primary),
                    );
                    ui.add_space(4.0_f32);
                    ui.label(
                        egui::RichText::new(tr.welcome_line2)
                            .size(11.0_f32)
                            .color(spec.text_muted),
                    );
                    ui.add_space(10.0_f32);
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.0_f32;
                        if Self::compact_pill_button(
                            ui,
                            spec,
                            clean_tab_label(tr.btn_full),
                            true,
                        )
                        .clicked()
                        {
                            actions.open_audit_modal = true;
                        }
                        if Self::compact_pill_button(ui, spec, "Ask AI", false).clicked() {
                            actions.open_ai_modal = true;
                        }
                    });
                }
            },
        );
    }

    fn render_dashboard(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, spec: &ThemeSpec) {
        let mut actions = DashboardActions::default();

        egui::ScrollArea::vertical()
            .id_salt("dashboard_bento_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if let Some(ref err) = self.last_error {
                    ui.colored_label(spec.err, format!("Erreur : {}", err));
                }
                if let Some(ref note) = self.last_notice {
                    ui.colored_label(spec.ok, note);
                }

                if self.audit_running {
                    let frac = if self.progress_total > 0 {
                        (self.progress_done as f32 / self.progress_total as f32).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .show_percentage()
                            .text(format!(
                                "{} ({}/{})",
                                self.current_module_label, self.progress_done, self.progress_total
                            )),
                    );
                    ui.add_space(8.0_f32);
                }

                if self.dashboard_filter.is_active() {
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0_f32;
                        let summary = self.dashboard_filter.active_summary();
                        trend_badge(ui, &summary, spec.info, spec.info_pill_bg);
                        if Self::compact_pill_button(ui, spec, "Reset filter", true).clicked() {
                            actions.reset_filter = true;
                        }
                    });
                    ui.add_space(8.0_f32);
                }

                let counts = compute_audit_status_counts(self.current_report.as_ref());
                let (rows, total_findings) = self.collect_dashboard_findings();

                let raw_avail = ui.available_size();
                let avail_x = raw_avail.x.max(260.0_f32);
                let avail_y = if raw_avail.y.is_finite() {
                    raw_avail.y.max(480.0_f32)
                } else {
                    680.0_f32
                };
                let avail = egui::vec2(avail_x, avail_y);
                let gap = 12.0_f32;

                if avail.x >= 1020.0_f32 {
                    let left_w = ((avail.x - gap) * 0.65_f32).floor();
                    let right_w = (avail.x - gap - left_w).max(280.0_f32);
                    let row1_h = (avail.y * 0.27_f32).clamp(170.0_f32, 220.0_f32);
                    let row2_h = (avail.y * 0.36_f32).clamp(210.0_f32, 300.0_f32);
                    let row3_h = (avail.y - row1_h - row2_h - 2.0_f32 * gap).max(200.0_f32);
                    let top_h = (avail.y * 0.54_f32).clamp(270.0_f32, 380.0_f32);
                    let bot_h = (avail.y - top_h - gap).max(190.0_f32);

                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.allocate_ui_with_layout(
                            egui::vec2(left_w, avail.y),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_min_width(left_w);
                                ui.set_max_width(left_w);

                                let kpi_w = (left_w - gap) / 2.0_f32;
                                ui.horizontal_top(|ui| {
                                    ui.spacing_mut().item_spacing.x = gap;
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(kpi_w, row1_h),
                                        egui::Layout::top_down(egui::Align::Min),
                                        |ui| {
                                            ui.set_min_width(kpi_w);
                                            ui.set_max_width(kpi_w);
                                            self.render_dashboard_pulse_card(
                                                ui,
                                                spec,
                                                Some(row1_h),
                                                &mut actions,
                                            );
                                        },
                                    );
                                    ui.allocate_ui_with_layout(
                                        egui::vec2(kpi_w, row1_h),
                                        egui::Layout::top_down(egui::Align::Min),
                                        |ui| {
                                            ui.set_min_width(kpi_w);
                                            ui.set_max_width(kpi_w);
                                            self.render_dashboard_health_card(
                                                ui,
                                                spec,
                                                Some(row1_h),
                                                &mut actions,
                                            );
                                        },
                                    );
                                });

                                ui.add_space(gap);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(left_w, row2_h),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_min_width(left_w);
                                        ui.set_max_width(left_w);
                                        self.render_dashboard_telemetry_card(
                                            ui,
                                            spec,
                                            Some(row2_h),
                                            &mut actions,
                                        );
                                    },
                                );

                                ui.add_space(gap);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(left_w, row3_h),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_min_width(left_w);
                                        ui.set_max_width(left_w);
                                        self.render_dashboard_table_card(
                                            ui,
                                            spec,
                                            &rows,
                                            total_findings,
                                            Some(row3_h),
                                            &mut actions,
                                        );
                                    },
                                );
                            },
                        );

                        ui.allocate_ui_with_layout(
                            egui::vec2(right_w, avail.y),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_min_width(right_w);
                                ui.set_max_width(right_w);

                                ui.allocate_ui_with_layout(
                                    egui::vec2(right_w, top_h),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_min_width(right_w);
                                        ui.set_max_width(right_w);
                                        self.render_dashboard_status_donut_card(
                                            ui,
                                            spec,
                                            counts,
                                            Some(top_h),
                                            &mut actions,
                                        );
                                    },
                                );

                                ui.add_space(gap);
                                ui.allocate_ui_with_layout(
                                    egui::vec2(right_w, bot_h),
                                    egui::Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        ui.set_min_width(right_w);
                                        ui.set_max_width(right_w);
                                        self.render_dashboard_spotlight_card(
                                            ui,
                                            spec,
                                            &rows,
                                            Some(bot_h),
                                            &mut actions,
                                        );
                                    },
                                );
                            },
                        );
                    });
                } else {
                    if avail.x >= 680.0_f32 {
                        let kpi_w = (avail.x - gap) / 2.0_f32;
                        let row1_h = (avail.y * 0.27_f32).clamp(170.0_f32, 220.0_f32);
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = gap;
                            ui.allocate_ui_with_layout(
                                egui::vec2(kpi_w, row1_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_min_width(kpi_w);
                                    ui.set_max_width(kpi_w);
                                    self.render_dashboard_pulse_card(
                                        ui,
                                        spec,
                                        Some(row1_h),
                                        &mut actions,
                                    );
                                },
                            );
                            ui.allocate_ui_with_layout(
                                egui::vec2(kpi_w, row1_h),
                                egui::Layout::top_down(egui::Align::Min),
                                |ui| {
                                    ui.set_min_width(kpi_w);
                                    ui.set_max_width(kpi_w);
                                    self.render_dashboard_health_card(
                                        ui,
                                        spec,
                                        Some(row1_h),
                                        &mut actions,
                                    );
                                },
                            );
                        });
                    } else {
                        ui.allocate_ui_with_layout(
                            egui::vec2(avail.x, 0.0_f32),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_min_width(avail.x);
                                ui.set_max_width(avail.x);
                                self.render_dashboard_pulse_card(ui, spec, None, &mut actions);
                            },
                        );
                        ui.add_space(gap);
                        ui.allocate_ui_with_layout(
                            egui::vec2(avail.x, 0.0_f32),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.set_min_width(avail.x);
                                ui.set_max_width(avail.x);
                                self.render_dashboard_health_card(ui, spec, None, &mut actions);
                            },
                        );
                    }
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail.x, 0.0_f32),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(avail.x);
                            ui.set_max_width(avail.x);
                            self.render_dashboard_telemetry_card(ui, spec, None, &mut actions);
                        },
                    );
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail.x, 0.0_f32),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(avail.x);
                            ui.set_max_width(avail.x);
                            self.render_dashboard_status_donut_card(
                                ui,
                                spec,
                                counts,
                                None,
                                &mut actions,
                            );
                        },
                    );
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail.x, 0.0_f32),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(avail.x);
                            ui.set_max_width(avail.x);
                            self.render_dashboard_table_card(
                                ui,
                                spec,
                                &rows,
                                total_findings,
                                None,
                                &mut actions,
                            );
                        },
                    );
                    ui.add_space(gap);
                    ui.allocate_ui_with_layout(
                        egui::vec2(avail.x, 0.0_f32),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_min_width(avail.x);
                            ui.set_max_width(avail.x);
                            self.render_dashboard_spotlight_card(
                                ui,
                                spec,
                                &rows,
                                None,
                                &mut actions,
                            );
                        },
                    );
                }

                let tr = self.settings.language.tr();
                if let Some(ref report) = self.current_report {
                    ui.add_space(gap);
                    studio_card(
                        ui,
                        spec,
                        tr.quick_export_title,
                        |_| {},
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui.button(tr.export_md).clicked() {
                                    actions.export_req = Some(false);
                                }
                                if ui.button(tr.export_json).clicked() {
                                    actions.export_req = Some(true);
                                }
                                if ui.button(tr.copy_md).clicked() {
                                    actions.copy_text = Some(to_markdown(report));
                                }
                                if ui.button(tr.open_folder).clicked() {
                                    actions.open_export_folder = true;
                                }
                            });
                        },
                    );

                    ui.add_space(8.0_f32);
                    let ded_hdr = format!(
                        "{} ({})",
                        tr.score_breakdown,
                        report.health.deductions.len()
                    );
                    egui::CollapsingHeader::new(ded_hdr)
                        .id_salt("dashboard_deductions_collapse")
                        .default_open(false)
                        .show(ui, |ui| {
                            if report.health.deductions.is_empty() {
                                ui.colored_label(spec.ok, tr.no_penalties);
                            } else {
                                egui::Grid::new("deductions_grid")
                                    .striped(true)
                                    .min_col_width(110.0)
                                    .show(ui, |ui| {
                                        ui.strong("Module");
                                        ui.strong("Check");
                                        ui.strong("Sévérité");
                                        ui.strong("Points");
                                        ui.strong("Motif");
                                        ui.end_row();
                                        for d in &report.health.deductions {
                                            ui.label(d.module.as_str());
                                            ui.label(&d.check_id);
                                            ui.label(format!("{:?}", d.severity));
                                            ui.label(format!("-{}", d.points));
                                            ui.label(&d.reason);
                                            ui.end_row();
                                        }
                                    });
                            }
                        });
                }
            });

        if actions.reset_filter {
            self.dashboard_filter.reset();
            self.dashboard_selected_check_id = None;
            self.dashboard_selected_pid = None;
        }
        if let Some(slice_idx) = actions.clicked_donut_slice {
            self.dashboard_filter.toggle_donut_slice(slice_idx);
            self.dashboard_table_mode = DashboardTableMode::Findings;
            self.dashboard_selected_pid = None;
            self.dashboard_filter.selected_process = None;
        }
        if let Some((mod_id, check_id)) = actions.select_finding {
            self.dashboard_selected_check_id = Some(check_id);
            self.dashboard_filter.selected_module = Some(mod_id);
            self.dashboard_selected_pid = None;
            self.dashboard_filter.selected_process = None;
        }
        if let Some((pid, name)) = actions.select_process {
            self.dashboard_selected_pid = Some(pid);
            self.dashboard_filter.selected_process = Some(name);
            self.dashboard_selected_check_id = None;
            self.dashboard_filter.selected_module = None;
        }
        if let Some(cat) = actions.toggle_module_category {
            if self.dashboard_filter.category.as_deref() == Some(cat.as_str()) {
                self.dashboard_filter.category = None;
            } else {
                self.dashboard_filter.category = Some(cat);
            }
        }
        if actions.open_telemetry_modal {
            self.open_modal(ActiveModal::ItemInspector(InspectorTarget::Telemetry));
        }
        if actions.open_audit_modal {
            self.open_modal(ActiveModal::AuditLauncher);
        }
        if actions.open_ai_modal {
            self.sync_ai_focus_from_selection();
            self.open_modal(ActiveModal::AiAssistant);
        }
        if let Some(target) = actions.open_inspector {
            self.open_modal(ActiveModal::ItemInspector(target));
        }
        if let Some(mod_id) = actions.inspect_module {
            self.active_tab = ActiveTab::Audits;
            self.audit_sub_tab = AuditSubTab::Modules;
            self.sev_filter = SeverityFilter::All;
            if !mod_id.is_empty() {
                self.search_query = mod_id;
                self.expand_override = Some(true);
            }
        }
        if let Some(tab) = actions.open_suite_tab {
            self.active_tab = tab;
        }
        if let Some(text) = actions.copy_text {
            ctx.copy_text(text);
            self.last_notice = Some("Copié dans le presse-papiers.".to_string());
        }
        if actions.open_export_folder {
            open_directory_native(&self.settings.export_dir);
        }
        if let Some(as_json) = actions.export_req {
            self.export_current_report(as_json);
        }
    }

    fn render_modules(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, spec: &ThemeSpec) {
        #[derive(Clone, Copy)]
        enum AuditExportAction {
            Md,
            Json,
            Html,
            CopyMd,
            OpenDir,
        }
        struct AuditLeftOut {
            launch_profile: Option<AuditProfile>,
            cancel_clicked: bool,
            export_action: Option<AuditExportAction>,
        }
        struct AuditRightOut {
            launch_profile: Option<AuditProfile>,
            ai_jump: Option<(String, String)>,
        }

        let tr = self.settings.language.tr();
        let report_ref = self.current_report.as_ref();
        let has_report = report_ref.is_some();
        let audit_running = self.audit_running;
        let progress_done = self.progress_done;
        let progress_total = self.progress_total;
        let current_module_label = self.current_module_label.clone();

        let (total_all, cnt_crit, cnt_warn, cnt_fp, cnt_pass, cnt_info) = match report_ref {
            Some(r) => (
                r.completeness.total_checks,
                r.health.crit_count,
                r.health.warn_count,
                r.health.false_positive_excluded,
                r.health.pass_count,
                r.health.info_count,
            ),
            None => (0, 0, 0, 0, 0, 0),
        };

        let mut local_search = self.search_query.clone();
        let mut local_sev = self.sev_filter;
        let mut local_expand = self.expand_override.take();
        let right_search = local_search.clone();
        let right_sev = local_sev;
        let right_expand = local_expand;

        let (left_out, right_out) = split_workspace(
            ui,
            0.36_f32,
            SPLIT_WORKSPACE_BREAKPOINT_PX,
            |ui| {
                let mut out = AuditLeftOut {
                    launch_profile: None,
                    cancel_clicked: false,
                    export_action: None,
                };

                // 1. Audit Control Center card
                studio_card(
                    ui,
                    spec,
                    "Audit Control Center",
                    |ui| {
                        let (lbl, fg, bg) = if audit_running {
                            ("RUNNING", spec.warn, spec.warn_pill_bg)
                        } else {
                            ("READY", spec.ok, spec.ok_pill_bg)
                        };
                        trend_badge(ui, lbl, fg, bg);
                    },
                    |ui| {
                        let profiles = [
                            (
                                AuditProfile::Quick,
                                "Audit Rapide",
                                format!("{} modules", ModuleId::QUICK.len()),
                                "Matériel, CPU, GPU, Stockage, Réseau & Services.",
                                false,
                            ),
                            (
                                AuditProfile::Smart,
                                "Audit Smart",
                                format!("{} modules", ModuleId::SMART.len()),
                                "Rapide + Noyau, Sécurité, Exposition & Hygiène.",
                                false,
                            ),
                            (
                                AuditProfile::Full,
                                "Audit Complet 23/23",
                                format!("{}/23 modules", ModuleId::ALL.len()),
                                "Audit complet parallèle des 23 modules système.",
                                true,
                            ),
                        ];

                        for (profile, title, badge, desc, is_primary) in profiles {
                            let border_c = if is_primary {
                                spec.accent_primary
                            } else {
                                spec.border_subtle
                            };
                            egui::Frame::none()
                                .fill(spec.card_elevated_bg)
                                .stroke(egui::Stroke::new(1.0_f32, border_c))
                                .rounding(egui::Rounding::same(10.0_f32))
                                .inner_margin(egui::Margin::same(10.0_f32))
                                .show(ui, |ui| {
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            egui::RichText::new(title)
                                                .size(13.0_f32)
                                                .strong()
                                                .color(spec.text_primary),
                                        );
                                        ui.with_layout(
                                            egui::Layout::right_to_left(egui::Align::Center),
                                            |ui| {
                                                trend_badge(
                                                    ui,
                                                    &badge,
                                                    if is_primary {
                                                        spec.accent_primary
                                                    } else {
                                                        spec.info
                                                    },
                                                    spec.info_pill_bg,
                                                );
                                            },
                                        );
                                    });
                                    ui.label(
                                        egui::RichText::new(desc)
                                            .size(11.0_f32)
                                            .color(spec.text_muted),
                                    );
                                    ui.add_space(6.0_f32);
                                    let btn = egui::Button::new(
                                        egui::RichText::new(title)
                                            .size(12.0_f32)
                                            .strong()
                                            .color(if is_primary {
                                                spec.on_accent
                                            } else {
                                                spec.text_primary
                                            }),
                                    )
                                    .fill(if is_primary {
                                        spec.accent_primary
                                    } else {
                                        spec.card_bg
                                    })
                                    .stroke(egui::Stroke::new(1.0_f32, border_c))
                                    .rounding(egui::Rounding::same(8.0_f32));
                                    if ui.add_enabled(!audit_running, btn).clicked() {
                                        out.launch_profile = Some(profile);
                                    }
                                });
                            ui.add_space(6.0_f32);
                        }

                        if audit_running {
                            let ratio = if progress_total > 0 {
                                (progress_done as f32 / progress_total as f32).clamp(0.0_f32, 1.0_f32)
                            } else {
                                0.0_f32
                            };
                            ui.add(
                                egui::ProgressBar::new(ratio)
                                    .desired_width(ui.available_width())
                                    .show_percentage(),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} ({}/{}) {}",
                                        tr.status_running,
                                        progress_done,
                                        progress_total,
                                        current_module_label
                                    ))
                                    .size(11.5_f32)
                                    .color(spec.text_muted),
                                );
                                if Self::compact_pill_button(ui, spec, tr.btn_cancel, false)
                                    .clicked()
                                {
                                    out.cancel_clicked = true;
                                }
                            });
                        }
                    },
                );

                ui.add_space(10.0_f32);

                // 2. Filters & Search card
                studio_card(
                    ui,
                    spec,
                    tr.filter_label,
                    |_| {},
                    |ui| {
                        let prev_filter = local_sev;
                        if ui
                            .add(
                                egui::TextEdit::singleline(&mut local_search)
                                    .desired_width(ui.available_width()),
                            )
                            .changed()
                            && !local_search.trim().is_empty()
                        {
                            local_expand = Some(true);
                        }
                        ui.add_space(8.0_f32);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0_f32;
                            ui.spacing_mut().item_spacing.y = 5.0_f32;
                            let filter_items = [
                                (
                                    SeverityFilter::All,
                                    format!("{} ({})", tr.filter_all, total_all),
                                ),
                                (SeverityFilter::Crit, format!("CRIT ({})", cnt_crit)),
                                (SeverityFilter::Warn, format!("WARN ({})", cnt_warn)),
                                (SeverityFilter::Pass, format!("OK ({})", cnt_pass)),
                                (SeverityFilter::Fp, format!("FP ({})", cnt_fp)),
                                (SeverityFilter::Info, format!("INFO ({})", cnt_info)),
                            ];
                            for (f, lbl) in filter_items {
                                if pill_tab(ui, spec, &lbl, local_sev == f).clicked() {
                                    local_sev = f;
                                }
                            }
                        });
                        if local_sev != prev_filter {
                            if local_sev == SeverityFilter::All && local_search.trim().is_empty() {
                                local_expand = Some(false);
                            } else {
                                local_expand = Some(true);
                            }
                        }
                        ui.add_space(8.0_f32);
                        ui.horizontal_wrapped(|ui| {
                            if Self::compact_pill_button(ui, spec, tr.expand_all, false).clicked()
                            {
                                local_expand = Some(true);
                            }
                            if Self::compact_pill_button(ui, spec, tr.collapse_all, false).clicked()
                            {
                                local_expand = Some(false);
                            }
                        });
                    },
                );

                ui.add_space(10.0_f32);

                // 3. Export card
                studio_card(
                    ui,
                    spec,
                    tr.quick_export_title,
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            if ui
                                .add_enabled(has_report, egui::Button::new(tr.export_md))
                                .clicked()
                            {
                                out.export_action = Some(AuditExportAction::Md);
                            }
                            if ui
                                .add_enabled(has_report, egui::Button::new(tr.export_json))
                                .clicked()
                            {
                                out.export_action = Some(AuditExportAction::Json);
                            }
                            if ui
                                .add_enabled(has_report, egui::Button::new("Exporter HTML"))
                                .clicked()
                            {
                                out.export_action = Some(AuditExportAction::Html);
                            }
                            if ui
                                .add_enabled(has_report, egui::Button::new(tr.copy_md))
                                .clicked()
                            {
                                out.export_action = Some(AuditExportAction::CopyMd);
                            }
                            if ui.button(tr.open_folder).clicked() {
                                out.export_action = Some(AuditExportAction::OpenDir);
                            }
                        });
                    },
                );

                out
            },
            |ui| {
                let mut out = AuditRightOut {
                    launch_profile: None,
                    ai_jump: None,
                };

                let Some(report) = report_ref else {
                    studio_card(
                        ui,
                        spec,
                        clean_tab_label(tr.tab_modules),
                        |_| {},
                        |ui| {
                            ui.add_space(24.0_f32);
                            ui.vertical_centered(|ui| {
                                paint_icon(ui, UiIcon::AuditShield, 36.0_f32, spec.accent_primary);
                                ui.add_space(10.0_f32);
                                ui.label(
                                    egui::RichText::new(tr.no_report_loaded)
                                        .size(15.0_f32)
                                        .strong()
                                        .color(spec.text_primary),
                                );
                                ui.add_space(6.0_f32);
                                ui.label(
                                    egui::RichText::new(
                                        "Choisissez un profil dans le centre de contrôle à gauche (Rapide 10, Smart 18 ou Complet 23/23).",
                                    )
                                    .size(12.0_f32)
                                    .color(spec.text_muted),
                                );
                                ui.add_space(14.0_f32);
                                let cta = egui::Button::new(
                                    egui::RichText::new("Audit Complet 23/23")
                                        .strong()
                                        .color(spec.on_accent),
                                )
                                .fill(spec.accent_primary)
                                .rounding(egui::Rounding::same(8.0_f32));
                                if ui.add_enabled(!audit_running, cta).clicked() {
                                    out.launch_profile = Some(AuditProfile::Full);
                                }
                            });
                            ui.add_space(24.0_f32);
                        },
                    );
                    return out;
                };

                let q = right_search.trim().to_ascii_lowercase();
                let is_filtering = right_sev != SeverityFilter::All || !q.is_empty();

                let mut entries: Vec<(usize, u8, Vec<&CheckResult>)> = Vec::new();
                for (idx, m) in report.modules.iter().enumerate() {
                    let mut matched: Vec<&CheckResult> = m
                        .checks
                        .iter()
                        .filter(|c| {
                            check_matches_filter(c, m.module.as_str(), &m.title, right_sev, &q)
                        })
                        .collect();

                    if is_filtering && matched.is_empty() {
                        continue;
                    }
                    matched.sort_by_key(|c| check_priority_rank(c));
                    let best_rank = matched
                        .first()
                        .map(|c| check_priority_rank(c))
                        .unwrap_or(99);
                    entries.push((idx, best_rank, matched));
                }

                if is_filtering {
                    entries
                        .sort_by(|a, b| a.1.cmp(&b.1).then_with(|| b.2.len().cmp(&a.2.len())));
                }

                studio_card(
                    ui,
                    spec,
                    &format!(
                        "{} — {}/{} modules",
                        clean_tab_label(tr.tab_modules),
                        report.completeness.executed_modules.len(),
                        report.completeness.expected_modules.len()
                    ),
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0_f32;
                            trend_badge(
                                ui,
                                &format!("{} ({})", report.health.score, report.health.grade),
                                spec.info,
                                spec.info_pill_bg,
                            );
                            if cnt_crit > 0 {
                                trend_badge(
                                    ui,
                                    &format!("{} CRIT", cnt_crit),
                                    spec.err,
                                    spec.err_pill_bg,
                                );
                            }
                            if cnt_warn > 0 {
                                trend_badge(
                                    ui,
                                    &format!("{} WARN", cnt_warn),
                                    spec.warn,
                                    spec.warn_pill_bg,
                                );
                            }
                        });
                    },
                    |ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "{}  |  {} ms  |  {}",
                                report.hostname,
                                report.total_duration_ms,
                                report.generated_at.format("%Y-%m-%d %H:%M UTC")
                            ))
                            .size(11.5_f32)
                            .color(spec.text_muted),
                        );
                        ui.add_space(8.0_f32);

                        if entries.is_empty() {
                            ui.add_space(12.0_f32);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Aucun constat correspondant au filtre {:?}{} — rien à signaler !",
                                    right_sev,
                                    if q.is_empty() {
                                        String::new()
                                    } else {
                                        format!(" ('{}')", q)
                                    }
                                ))
                                .color(spec.ok),
                            );
                            return;
                        }

                        for (mod_idx, best_rank, checks) in entries {
                            let m = &report.modules[mod_idx];
                            let header = if is_filtering {
                                format!(
                                    "{} ({}) — {}/{} — {} ms",
                                    m.title,
                                    m.module.as_str(),
                                    checks.len(),
                                    m.checks.len(),
                                    m.duration_ms
                                )
                            } else {
                                format!(
                                    "{} ({}) — {} test(s) — {} ms",
                                    m.title,
                                    m.module.as_str(),
                                    m.checks.len(),
                                    m.duration_ms
                                )
                            };

                            ui.horizontal(|ui| {
                                let (st_lbl, st_fg, st_bg) = match best_rank {
                                    0 => ("CRIT", spec.err, spec.err_pill_bg),
                                    1 => ("WARN", spec.warn, spec.warn_pill_bg),
                                    2 => ("FP", spec.info, spec.info_pill_bg),
                                    _ => ("OK", spec.ok, spec.ok_pill_bg),
                                };
                                trend_badge(ui, st_lbl, st_fg, st_bg);
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if Self::compact_pill_button(
                                            ui,
                                            spec,
                                            "Analyse IA",
                                            false,
                                        )
                                        .clicked()
                                        {
                                            let mut ctx_md = format!(
                                                "### Module {} ({})\n",
                                                m.title,
                                                m.module.as_str()
                                            );
                                            for c in &checks {
                                                ctx_md.push_str(&format!(
                                                    "- [{:?}] {}: {}\n",
                                                    c.severity, c.title, c.summary
                                                ));
                                            }
                                            out.ai_jump = Some((
                                                format!("Module: {}", m.module.as_str()),
                                                ctx_md,
                                            ));
                                        }
                                    },
                                );
                            });

                            let mut collapsing = egui::CollapsingHeader::new(
                                egui::RichText::new(header).color(spec.text_primary),
                            )
                            .id_salt(format!("mod_{}_{:?}", m.module.as_str(), right_sev))
                            .default_open(is_filtering);
                            if let Some(open_state) = right_expand {
                                collapsing = collapsing.open(Some(open_state));
                            }

                            collapsing.show(ui, |ui| {
                                for c in &checks {
                                    let (badge, color) = match (&c.status, c.severity) {
                                        (CheckStatus::FalsePositive { .. }, _) => ("FP", spec.info),
                                        (CheckStatus::Skipped { .. }, _) => ("SKIP", spec.text_muted),
                                        (CheckStatus::Active, Severity::Crit) => ("CRIT", spec.err),
                                        (CheckStatus::Active, Severity::Warn) => ("WARN", spec.warn),
                                        (CheckStatus::Active, Severity::Pass) => ("PASS", spec.ok),
                                        (CheckStatus::Active, Severity::Info) => ("INFO", spec.info),
                                    };

                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new(format!("[{}]", badge))
                                                .strong()
                                                .color(color),
                                        );
                                        ui.label(
                                            egui::RichText::new(&c.title)
                                                .strong()
                                                .color(spec.text_primary),
                                        );
                                        ui.label(
                                            egui::RichText::new("—").color(spec.text_muted),
                                        );
                                        ui.label(
                                            egui::RichText::new(&c.summary)
                                                .color(spec.text_muted),
                                        );
                                        if matches!(
                                            (&c.status, c.severity),
                                            (CheckStatus::Active, Severity::Crit | Severity::Warn)
                                        ) && Self::compact_pill_button(ui, spec, "IA", false)
                                            .clicked()
                                        {
                                            let mut ctx_md = format!(
                                                "### Finding: {} ({})\n- Severity: {:?}\n- Summary: {}\n",
                                                c.title,
                                                m.module.as_str(),
                                                c.severity,
                                                c.summary
                                            );
                                            if let Some(ref rem) = c.remediation {
                                                ctx_md.push_str(&format!(
                                                    "- Remediation: {}\n",
                                                    rem
                                                ));
                                            }
                                            for ev in c.evidence.iter().take(12) {
                                                ctx_md.push_str(&format!("  {}\n", ev));
                                            }
                                            out.ai_jump = Some((c.title.clone(), ctx_md));
                                        }
                                    });
                                    if let CheckStatus::FalsePositive {
                                        ref rule_id,
                                        ref justification,
                                    } = c.status
                                    {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "  Règle FP '{}' : {}",
                                                rule_id, justification
                                            ))
                                            .size(11.5_f32)
                                            .color(spec.text_muted),
                                        );
                                    } else if let Some(ref rem) = c.remediation {
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "  Remédiation : {}",
                                                rem
                                            ))
                                            .size(11.5_f32)
                                            .color(spec.text_muted),
                                        );
                                    }
                                    for ev in c.evidence.iter().take(6) {
                                        ui.label(
                                            egui::RichText::new(format!("    {}", ev))
                                                .monospace()
                                                .size(11.5_f32)
                                                .color(spec.text_primary),
                                        );
                                    }
                                }
                            });
                            ui.add_space(4.0_f32);
                        }
                    },
                );

                out
            },
        );

        self.search_query = local_search;
        self.sev_filter = local_sev;
        self.expand_override = local_expand;

        if left_out.cancel_clicked {
            self.audit_cancel_requested = true;
            self.last_notice = Some("Annulation demandée...".to_string());
        }
        if let Some(profile) = left_out.launch_profile.or(right_out.launch_profile) {
            self.start_audit(profile);
        }
        if let Some(act) = left_out.export_action {
            match act {
                AuditExportAction::Md => self.export_current_report(false),
                AuditExportAction::Json => self.export_current_report(true),
                AuditExportAction::Html => self.export_current_report_html(),
                AuditExportAction::CopyMd => {
                    if let Some(ref rep) = self.current_report {
                        ctx.copy_text(to_markdown(rep));
                        self.last_notice =
                            Some("Markdown copié dans le presse-papiers.".to_string());
                    }
                }
                AuditExportAction::OpenDir => {
                    open_directory_native(&self.settings.export_dir);
                }
            }
        }
        if let Some((lbl, ctx_md)) = right_out.ai_jump {
            self.ai_focus_label = Some(lbl);
            self.ai_focus_context = Some(ctx_md);
            self.ai_use_focused_context = true;
            self.active_tab = ActiveTab::AiAssistant;
            self.close_modal();
        }
    }

    fn render_false_positives(&mut self, ui: &mut egui::Ui) {
        let tr = self.settings.language.tr();
        let Some(ref report) = self.current_report else {
            ui.label(tr.no_report_loaded);
            return;
        };
        ui.heading(tr.fp_heading);
        ui.label(tr.fp_subtitle);
        ui.separator();

        let mut found = 0usize;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for m in &report.modules {
                for c in &m.checks {
                    if let CheckStatus::FalsePositive {
                        ref rule_id,
                        ref justification,
                    } = c.status
                    {
                        found += 1;
                        ui.group(|ui| {
                            ui.strong(format!("[{}] {} — {}", m.module.as_str(), c.id, c.title));
                            ui.label(format!("Règle : {}", rule_id));
                            ui.label(format!("Justification : {}", justification));
                            for ev in c.evidence.iter().take(4) {
                                ui.monospace(ev);
                            }
                        });
                    }
                }
            }
            if found == 0 {
                ui.label("Aucun faux positif déclenché sur cet audit.");
            }
        });
    }

    fn render_telemetry(&mut self, ui: &mut egui::Ui, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        ui.heading(tr.telemetry_heading);
        egui::ScrollArea::vertical()
            .id_salt("telemetry_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let s = &self.telemetry.latest;
                ui.horizontal_wrapped(|ui| {
                    ui.group(|ui| {
                        ui.strong(format!("CPU : {:.1}%", s.cpu_pct));
                    });
                    ui.group(|ui| {
                        ui.strong(format!(
                            "RAM : {} / {} MiB ({:.1}%)",
                            s.ram_used_mib, s.ram_total_mib, s.ram_pct
                        ));
                    });
                    ui.group(|ui| {
                        ui.strong(format!(
                            "Swap/ZRAM : {} / {} MiB ({:.1}%)",
                            s.swap_used_mib, s.swap_total_mib, s.swap_pct
                        ));
                    });
                    ui.group(|ui| {
                        ui.strong(format!("Temp Max : {:.1} °C", s.max_temp_c));
                    });
                    ui.group(|ui| {
                        ui.strong(format!(
                            "Réseau : ↓ {:.1} KiB/s | ↑ {:.1} KiB/s",
                            s.net_rx_kibs, s.net_tx_kibs
                        ));
                    });
                    ui.group(|ui| {
                        ui.strong(format!(
                            "Disk : R {:.1} | W {:.1} KiB/s",
                            s.disk_read_kibs, s.disk_write_kibs
                        ));
                    });
                });

                ui.add_space(8.0);
                let cpu_pts = self.telemetry.cpu_plot_points();
                let ram_pts = self.telemetry.ram_plot_points();

                Plot::new("telemetry_cpu_ram")
                    .height(180.0)
                    .include_y(0.0)
                    .include_y(100.0)
                    .allow_scroll(false)
                    .allow_zoom(false)
                    .show(ui, |plot_ui| {
                        plot_ui.line(
                            Line::new(PlotPoints::new(cpu_pts))
                                .name("CPU %")
                                .color(spec.accent_coral)
                                .width(2.0_f32)
                                .fill(0.0_f32),
                        );
                        plot_ui.line(
                            Line::new(PlotPoints::new(ram_pts))
                                .name("RAM %")
                                .color(spec.accent_amber)
                                .width(1.8_f32)
                                .style(LineStyle::Dashed { length: 8.0_f32 }),
                        );
                    });

                ui.add_space(10.0);
                ui.heading(tr.top_procs_heading);
                egui::Grid::new("top_procs")
                    .striped(true)
                    .min_col_width(110.0)
                    .show(ui, |ui| {
                        ui.strong("PID");
                        ui.strong("Processus");
                        ui.strong("RSS (MiB)");
                        ui.strong("Threads");
                        ui.end_row();
                        for p in &self.telemetry.latest.top_processes {
                            ui.label(p.pid.to_string());
                            ui.label(&p.name);
                            ui.label(format!("{:.1}", p.rss_mib));
                            ui.label(p.threads.to_string());
                            ui.end_row();
                        }
                    });
            });
    }

    fn render_terminal(&mut self, ui: &mut egui::Ui) {
        let tr = self.settings.language.tr();
        ui.horizontal_wrapped(|ui| {
            ui.heading(tr.terminal_heading);
            if ui.button(tr.clear_btn).clicked() {
                self.terminal_lines.clear();
            }
            ui.small(format!(
                "({}/{} lignes)",
                self.terminal_lines.len(),
                MAX_TERMINAL_LINES
            ));
        });
        ui.separator();
        let row_h = ui.text_style_height(&egui::TextStyle::Monospace).max(14.0);
        egui::ScrollArea::vertical()
            .id_salt("terminal_lines_scroll")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show_rows(ui, row_h, self.terminal_lines.len(), |ui, row_range| {
                for idx in row_range {
                    if let Some(line) = self.terminal_lines.get(idx) {
                        ui.monospace(line);
                    }
                }
            });
    }

    fn render_history(&mut self, ui: &mut egui::Ui, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        ui.horizontal_wrapped(|ui| {
            ui.heading(tr.history_heading);
            if ui
                .add_enabled(!self.history_busy, egui::Button::new(tr.refresh_btn))
                .clicked()
            {
                self.reload_history();
            }
            if self.history_busy {
                ui.small("Chargement...");
            }
        });
        ui.separator();

        if self.history_entries.is_empty() {
            ui.label("Aucun audit enregistré dans ~/.local/share/sysaudit/history.db.");
            return;
        }

        if self.history_entries.len() >= 2 {
            let mut trigger_diff = false;
            ui.group(|ui| {
                ui.strong("Comparateur d'audits (Diff)");
                ui.horizontal_wrapped(|ui| {
                    ui.label("Base (A) :");
                    egui::ComboBox::from_id_salt("diff_base")
                        .selected_text(&self.diff_base_id)
                        .show_ui(ui, |ui| {
                            for e in &self.history_entries {
                                let lbl = format!("{} (Score {})", e.report_id, e.score);
                                ui.selectable_value(&mut self.diff_base_id, e.report_id.clone(), lbl);
                            }
                        });
                    ui.label("Cible (B) :");
                    egui::ComboBox::from_id_salt("diff_target")
                        .selected_text(&self.diff_target_id)
                        .show_ui(ui, |ui| {
                            for e in &self.history_entries {
                                let lbl = format!("{} (Score {})", e.report_id, e.score);
                                ui.selectable_value(
                                    &mut self.diff_target_id,
                                    e.report_id.clone(),
                                    lbl,
                                );
                            }
                        });
                    if ui
                        .add_enabled(!self.history_busy, egui::Button::new(self.settings.language.tr().history_compare_btn))
                        .clicked()
                    {
                        trigger_diff = true;
                    }
                });

                if let Some(ref d) = self.diff_result {
                    ui.separator();
                    let delta_color = if d.score_delta > 0 {
                        spec.ok
                    } else if d.score_delta < 0 {
                        spec.err
                    } else {
                        spec.text_muted
                    };
                    ui.colored_label(
                        delta_color,
                        format!(
                            "Score : {} -> {} ({:+} pts) | {} vs {}",
                            d.base_score, d.target_score, d.score_delta, d.base_id, d.target_id
                        ),
                    );
                    if d.resolved_alerts.is_empty() && d.new_alerts.is_empty() {
                        ui.small("Aucune différence d'alerte WARN/CRIT entre ces deux audits.");
                    } else {
                        egui::ScrollArea::vertical()
                            .id_salt("history_diff_alerts_scroll")
                            .max_height(160.0)
                            .auto_shrink([false, true])
                            .show(ui, |ui| {
                                if !d.resolved_alerts.is_empty() {
                                    ui.colored_label(
                                        spec.ok,
                                        format!("Résolues ({}) :", d.resolved_alerts.len()),
                                    );
                                    for r in &d.resolved_alerts {
                                        ui.small(format!("  ✓ {}", r));
                                    }
                                }
                                if !d.new_alerts.is_empty() {
                                    ui.colored_label(
                                        spec.warn,
                                        format!("Nouvelles alertes ({}) :", d.new_alerts.len()),
                                    );
                                    for n in &d.new_alerts {
                                        ui.small(format!("  + {}", n));
                                    }
                                }
                            });
                    }
                }
            });
            if trigger_diff {
                self.run_history_diff();
            }
            ui.add_space(6.0);
        }

        let score_pts: Vec<[f64; 2]> = self
            .history_entries
            .iter()
            .rev()
            .enumerate()
            .map(|(i, e)| [i as f64, f64::from(e.score)])
            .collect();
        Plot::new("history_score_plot")
            .height(140.0)
            .include_y(0.0)
            .include_y(100.0)
            .allow_scroll(false)
            .allow_zoom(false)
            .show(ui, |plot_ui| {
                plot_ui.line(
                    Line::new(PlotPoints::new(score_pts))
                        .name("Évolution Score SysHealth")
                        .color(egui::Color32::from_rgb(37, 99, 235)),
                );
            });

        ui.add_space(8.0);
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(155.0).at_least(130.0))
            .column(Column::remainder().at_least(120.0))
            .column(Column::initial(80.0).at_least(65.0))
            .column(Column::initial(95.0).at_least(80.0))
            .column(Column::initial(110.0).at_least(90.0))
            .column(Column::initial(75.0).at_least(60.0))
            .column(Column::initial(85.0).at_least(70.0))
            .header(24.0, |mut header| {
                header.col(|ui| {
                    ui.strong("Date");
                });
                header.col(|ui| {
                    ui.strong("Hôte");
                });
                header.col(|ui| {
                    ui.strong("Profil");
                });
                header.col(|ui| {
                    ui.strong("Score");
                });
                header.col(|ui| {
                    ui.strong("CRIT/WARN/FP");
                });
                header.col(|ui| {
                    ui.strong("Temp");
                });
                header.col(|ui| {
                    ui.strong("Durée");
                });
            })
            .body(|body| {
                body.rows(26.0, self.history_entries.len(), |mut row| {
                    let e = &self.history_entries[row.index()];
                    row.col(|ui| {
                        ui.label(&e.generated_at[..e.generated_at.len().min(19)]);
                    });
                    row.col(|ui| {
                        ui.label(&e.hostname);
                    });
                    row.col(|ui| {
                        ui.label(&e.profile);
                    });
                    row.col(|ui| {
                        ui.label(format!("{}/100 ({})", e.score, e.grade));
                    });
                    row.col(|ui| {
                        ui.label(format!(
                            "{}/{}/{}",
                            e.crit_count, e.warn_count, e.fp_excluded
                        ));
                    });
                    row.col(|ui| {
                        ui.label(format!("{:.1}°C", e.max_temp_c));
                    });
                    row.col(|ui| {
                        ui.label(format!("{} ms", e.total_duration_ms));
                    });
                });
            });
    }

    fn render_ai_assistant(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, theme_spec: &ThemeSpec) {
        struct AiLeftOut {
            unlock_clicked: bool,
            lock_clicked: bool,
            clear_focus: bool,
            send_clicked: bool,
        }
        struct AiRightOut {
            copy_clicked: bool,
            export_clicked: bool,
            clear_session_clicked: bool,
        }

        let tr = self.settings.language.tr();
        let mut local_provider = self.vault_secrets.provider.clone();
        let mut local_model = self.vault_secrets.model.clone();
        let mut local_mode = self.ai_mode;
        let mut local_passphrase = self.vault_passphrase.clone();
        let mut local_auto_redact = self.ai_auto_redact_cloud;
        let mut local_include_report = self.ai_include_report;
        let mut local_include_sys = self.ai_include_system_summary;
        let mut local_use_focus = self.ai_use_focused_context;
        let mut local_custom_prompt = self.ai_custom_prompt.clone();

        let vault_unlocked = self.vault_unlocked;
        let vault_busy = self.vault_busy;
        let llm_busy = self.llm_busy;
        let custom_endpoint = self.vault_secrets.custom_endpoint.clone();
        let focus_label = self.ai_focus_label.clone();
        let has_focus_ctx = self.ai_focus_context.is_some();
        let report_summary = self.current_report.as_ref().map(|r| {
            (
                r.health.score,
                r.health.grade.clone(),
                r.completeness.executed_modules.len(),
                r.hostname == "REDACTED-HOST",
            )
        });
        let llm_response = self.llm_response.clone();
        let ai_history = self.ai_history.clone();

        let (left_out, right_out) = split_workspace(
            ui,
            0.38_f32,
            SPLIT_WORKSPACE_BREAKPOINT_PX,
            |ui| {
                let mut out = AiLeftOut {
                    unlock_clicked: false,
                    lock_clicked: false,
                    clear_focus: false,
                    send_clicked: false,
                };

                let cur_spec = find_provider(&local_provider);
                let is_local = is_local_provider(cur_spec, custom_endpoint.as_deref());
                let ready = vault_unlocked || !cur_spec.requires_key;

                // 1. AI Configuration & Vault card
                studio_card(
                    ui,
                    theme_spec,
                    clean_tab_label(tr.ai_heading),
                    |ui| {
                        let (badge_lbl, badge_fg, badge_bg) = if is_local {
                            ("LOCAL", theme_spec.info, theme_spec.info_pill_bg)
                        } else if ready {
                            ("READY", theme_spec.ok, theme_spec.ok_pill_bg)
                        } else {
                            ("LOCKED", theme_spec.warn, theme_spec.warn_pill_bg)
                        };
                        trend_badge(ui, badge_lbl, badge_fg, badge_bg);
                    },
                    |ui| {
                        if !ready {
                            ui.label(
                                egui::RichText::new(tr.ai_unlock_hint)
                                    .size(11.5_f32)
                                    .color(theme_spec.warn),
                            );
                            ui.add_space(6.0_f32);
                        }

                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(tr.ai_provider_label)
                                    .color(theme_spec.text_primary),
                            );
                            egui::ComboBox::from_id_salt("ai_tab_provider")
                                .selected_text(cur_spec.display_name)
                                .show_ui(ui, |ui| {
                                    for p in PROVIDERS {
                                        ui.selectable_value(
                                            &mut local_provider,
                                            p.id.to_string(),
                                            p.display_name,
                                        );
                                    }
                                });
                        });

                        let cur_spec = find_provider(&local_provider);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(tr.ai_model_label)
                                    .color(theme_spec.text_primary),
                            );
                            egui::ComboBox::from_id_salt("ai_tab_model")
                                .selected_text(&local_model)
                                .show_ui(ui, |ui| {
                                    for &(m_id, m_label) in cur_spec.models {
                                        ui.selectable_value(
                                            &mut local_model,
                                            m_id.to_string(),
                                            m_label,
                                        );
                                    }
                                });
                        });

                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new(tr.ai_mode_label)
                                    .color(theme_spec.text_primary),
                            );
                            egui::ComboBox::from_id_salt("ai_tab_mode")
                                .selected_text(local_mode.label(tr))
                                .show_ui(ui, |ui| {
                                    for &m in AnalysisMode::ALL {
                                        ui.selectable_value(&mut local_mode, m, m.label(tr));
                                    }
                                });
                        });

                        ui.add_space(6.0_f32);
                        if vault_unlocked {
                            if ui
                                .add_enabled(!vault_busy, egui::Button::new(tr.ai_lock_vault_btn))
                                .clicked()
                            {
                                out.lock_clicked = true;
                            }
                        } else if cur_spec.requires_key {
                            ui.horizontal_wrapped(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut local_passphrase)
                                        .password(true)
                                        .desired_width(150.0_f32),
                                );
                                let can_unlock = !vault_busy && !local_passphrase.is_empty();
                                if ui
                                    .add_enabled(can_unlock, egui::Button::new(tr.vault_unlock_btn))
                                    .clicked()
                                {
                                    out.unlock_clicked = true;
                                }
                            });
                        }
                    },
                );

                ui.add_space(10.0_f32);

                // 2. Context & Privacy card
                studio_card(
                    ui,
                    theme_spec,
                    "Contexte & Confidentialité",
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(
                                &mut local_include_report,
                                egui::RichText::new("Rapport d'audit actif")
                                    .color(theme_spec.text_primary),
                            );
                            if let Some((score, ref grade, mods, _)) = report_summary {
                                trend_badge(
                                    ui,
                                    &format!("{}/100 ({}) — {} mod.", score, grade, mods),
                                    theme_spec.info,
                                    theme_spec.info_pill_bg,
                                );
                            } else {
                                ui.label(
                                    egui::RichText::new(tr.no_report_loaded)
                                        .size(11.0_f32)
                                        .color(theme_spec.text_muted),
                                );
                            }
                        });

                        ui.checkbox(
                            &mut local_include_sys,
                            egui::RichText::new("Résumé système temps réel (CPU / RAM / Temp)")
                                .color(theme_spec.text_primary),
                        );

                        if let Some(ref flbl) = focus_label {
                            ui.add_space(4.0_f32);
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(
                                    &mut local_use_focus,
                                    egui::RichText::new("Focus :")
                                        .color(theme_spec.text_primary),
                                );
                                trend_badge(
                                    ui,
                                    flbl,
                                    theme_spec.info,
                                    theme_spec.info_pill_bg,
                                );
                                if Self::compact_pill_button(ui, theme_spec, "Clear", false)
                                    .clicked()
                                {
                                    out.clear_focus = true;
                                }
                            });
                        }

                        ui.add_space(6.0_f32);
                        if !is_local {
                            ui.checkbox(
                                &mut local_auto_redact,
                                egui::RichText::new(tr.ai_auto_redact_cloud)
                                    .color(theme_spec.text_primary),
                            );
                            let report_redacted =
                                report_summary.as_ref().is_some_and(|(_, _, _, r)| *r);
                            if report_summary.is_some() && !report_redacted {
                                if local_auto_redact {
                                    ui.label(
                                        egui::RichText::new(
                                            "Anonymisation active avant envoi cloud.",
                                        )
                                        .size(11.0_f32)
                                        .color(theme_spec.ok),
                                    );
                                } else {
                                    ui.label(
                                        egui::RichText::new(tr.ai_cloud_warning)
                                            .size(11.0_f32)
                                            .color(theme_spec.warn),
                                    );
                                }
                            }
                        } else {
                            ui.label(
                                egui::RichText::new(
                                    "Fournisseur local : aucune donnée transmise vers le cloud.",
                                )
                                .size(11.0_f32)
                                .color(theme_spec.info),
                            );
                        }
                    },
                );

                ui.add_space(10.0_f32);

                // 3. Presets & Custom Prompt card
                studio_card(
                    ui,
                    theme_spec,
                    "Presets & Prompt personnalisé",
                    |_| {},
                    |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0_f32;
                            ui.spacing_mut().item_spacing.y = 5.0_f32;
                            if Self::compact_pill_button(
                                ui,
                                theme_spec,
                                "Synthèse exécutive",
                                local_mode == AnalysisMode::ExecutiveSummary,
                            )
                            .clicked()
                            {
                                local_mode = AnalysisMode::ExecutiveSummary;
                            }
                            if Self::compact_pill_button(
                                ui,
                                theme_spec,
                                "Plan de remédiation",
                                local_mode == AnalysisMode::RemediationPlan,
                            )
                            .clicked()
                            {
                                local_mode = AnalysisMode::RemediationPlan;
                            }
                            if Self::compact_pill_button(
                                ui,
                                theme_spec,
                                "Audit sécurité",
                                local_mode == AnalysisMode::SecurityDeepDive,
                            )
                            .clicked()
                            {
                                local_mode = AnalysisMode::SecurityDeepDive;
                            }
                            if Self::compact_pill_button(ui, theme_spec, "Perf & Boot", false)
                                .clicked()
                            {
                                local_mode = AnalysisMode::RemediationPlan;
                                local_custom_prompt =
                                    "Analyse en priorité les goulots de démarrage, services systemd lents, profil énergétique et pression mémoire."
                                        .to_string();
                            }
                        });
                        ui.add_space(6.0_f32);
                        ui.add(
                            egui::TextEdit::multiline(&mut local_custom_prompt)
                                .desired_rows(4)
                                .desired_width(f32::INFINITY),
                        );
                        ui.add_space(8.0_f32);
                        let has_context = (local_include_report && report_summary.is_some())
                            || local_include_sys
                            || (local_use_focus && has_focus_ctx)
                            || !local_custom_prompt.trim().is_empty();
                        let can_send = ready && has_context && !llm_busy;
                        let send_btn = egui::Button::new(
                            egui::RichText::new(tr.ai_send_btn)
                                .strong()
                                .color(theme_spec.on_accent),
                        )
                        .fill(theme_spec.accent_primary)
                        .rounding(egui::Rounding::same(8.0_f32));
                        if ui.add_enabled(can_send, send_btn).clicked() {
                            out.send_clicked = true;
                        }
                    },
                );

                out
            },
            |ui| {
                let mut out = AiRightOut {
                    copy_clicked: false,
                    export_clicked: false,
                    clear_session_clicked: false,
                };

                studio_card(
                    ui,
                    theme_spec,
                    "Analyse IA & Historique",
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0_f32;
                            if (!llm_response.is_empty() || !ai_history.is_empty())
                                && Self::compact_pill_button(ui, theme_spec, tr.clear_btn, false)
                                    .clicked()
                            {
                                out.clear_session_clicked = true;
                            }
                            if !llm_response.is_empty()
                                && Self::compact_pill_button(ui, theme_spec, tr.export_md, false)
                                    .clicked()
                            {
                                out.export_clicked = true;
                            }
                            if !llm_response.is_empty()
                                && Self::compact_pill_button(ui, theme_spec, tr.ai_copy_btn, false)
                                    .clicked()
                            {
                                out.copy_clicked = true;
                            }
                        });
                    },
                    |ui| {
                        if llm_busy {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(
                                    egui::RichText::new(&llm_response)
                                        .strong()
                                        .color(theme_spec.warn),
                                );
                            });
                            ui.add_space(8.0_f32);
                        } else if llm_response.trim().is_empty() && ai_history.is_empty() {
                            ui.add_space(28.0_f32);
                            ui.vertical_centered(|ui| {
                                paint_icon(
                                    ui,
                                    UiIcon::AiSparkles,
                                    34.0_f32,
                                    theme_spec.accent_primary,
                                );
                                ui.add_space(10.0_f32);
                                ui.label(
                                    egui::RichText::new("Prêt pour l'analyse forensique IA")
                                        .size(15.0_f32)
                                        .strong()
                                        .color(theme_spec.text_primary),
                                );
                                ui.add_space(6.0_f32);
                                ui.label(
                                    egui::RichText::new(
                                        "Sélectionnez un contexte ou un preset à gauche, puis lancez l'analyse.",
                                    )
                                    .size(12.0_f32)
                                    .color(theme_spec.text_muted),
                                );
                            });
                            ui.add_space(28.0_f32);
                        } else {
                            Self::render_formatted_ai_markdown(ui, theme_spec, &llm_response);
                        }

                        if ai_history.len() > 1 {
                            ui.add_space(12.0_f32);
                            ui.separator();
                            ui.add_space(6.0_f32);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Historique de session ({})",
                                    ai_history.len()
                                ))
                                .size(12.5_f32)
                                .strong()
                                .color(theme_spec.text_primary),
                            );
                            ui.add_space(4.0_f32);
                            for (idx, (hdr, body)) in ai_history.iter().rev().skip(1).enumerate() {
                                egui::CollapsingHeader::new(
                                    egui::RichText::new(hdr).color(theme_spec.text_primary),
                                )
                                .id_salt(format!("ai_hist_{}", idx))
                                .default_open(false)
                                .show(ui, |ui| {
                                    Self::render_formatted_ai_markdown(ui, theme_spec, body);
                                });
                            }
                        }
                    },
                );

                out
            },
        );

        let prev_prov = self.vault_secrets.provider.clone();
        if local_provider != prev_prov {
            self.vault_secrets.provider = local_provider;
            self.on_provider_changed(&prev_prov);
        } else {
            self.vault_secrets.model = local_model;
        }
        self.ai_mode = local_mode;
        self.vault_passphrase = local_passphrase;
        self.ai_auto_redact_cloud = local_auto_redact;
        self.ai_include_report = local_include_report;
        self.ai_include_system_summary = local_include_sys;
        self.ai_use_focused_context = local_use_focus;
        self.ai_custom_prompt = local_custom_prompt;

        if left_out.lock_clicked {
            self.lock_vault();
        }
        if left_out.unlock_clicked && !self.vault_busy && !self.vault_passphrase.is_empty() {
            let pass = Zeroizing::new(std::mem::take(&mut self.vault_passphrase));
            let vpath = AeadVault::default_path();
            let tx = self.tx.clone();
            self.vault_busy = true;
            self.last_error = None;
            self.last_notice = Some(tr.vault_decrypting.to_string());
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-vault-load".to_string())
                .spawn(move || {
                    let res = AeadVault::load(&vpath, &pass)
                        .map(Box::new)
                        .map_err(|e| e.to_string());
                    let _ = tx.send(WorkerMsg::VaultLoaded(res));
                })
            {
                self.vault_busy = false;
                self.last_error = Some(format!("Impossible de lancer le déchiffrement : {}", e));
            }
        }
        if left_out.clear_focus {
            self.ai_focus_label = None;
            self.ai_focus_context = None;
            self.ai_use_focused_context = false;
        }
        if right_out.copy_clicked && !self.llm_response.is_empty() {
            ctx.copy_text(self.llm_response.clone());
            self.last_notice = Some("Réponse IA copiée dans le presse-papiers.".to_string());
        }
        if right_out.export_clicked {
            self.export_ai_response_md();
        }
        if right_out.clear_session_clicked {
            self.llm_response.clear();
            self.ai_history.clear();
        }
        if left_out.send_clicked {
            let cur_spec = find_provider(&self.vault_secrets.provider);
            let is_local =
                is_local_provider(cur_spec, self.vault_secrets.custom_endpoint.as_deref());
            let mut payload = String::new();
            if !self.ai_custom_prompt.trim().is_empty() {
                payload.push_str("### User Instruction\n");
                payload.push_str(self.ai_custom_prompt.trim());
                payload.push_str("\n\n---\n\n");
            }
            if self.ai_use_focused_context {
                if let Some(ref fctx) = self.ai_focus_context {
                    payload.push_str(fctx);
                    payload.push_str("\n---\n\n");
                }
            }
            if self.ai_include_system_summary {
                let t = &self.telemetry.latest;
                payload.push_str(&format!(
                    "### Live System Telemetry\n- CPU: {:.1}% | RAM: {:.1}% ({:.1}/{:.1} GiB) | Max Temp: {:.1} C | Swap: {:.1}%\n\n---\n\n",
                    t.cpu_pct,
                    t.ram_pct,
                    t.ram_used_mib as f64 / 1024.0,
                    t.ram_total_mib as f64 / 1024.0,
                    t.max_temp_c,
                    t.swap_pct
                ));
            }
            if self.ai_include_report {
                if let Some(ref rep) = self.current_report {
                    let md = if !is_local
                        && self.ai_auto_redact_cloud
                        && rep.hostname != "REDACTED-HOST"
                    {
                        let mut redacted = rep.clone();
                        sysaudit_core::redact_report(&mut redacted);
                        to_markdown(&redacted)
                    } else {
                        to_markdown(rep)
                    };
                    payload.push_str(&md);
                }
            }

            if !payload.is_empty() {
                let secrets = self.vault_secrets.clone();
                let mode = self.ai_mode;
                let lang = self.settings.language;
                let tx = self.tx.clone();
                self.llm_busy = true;
                self.llm_response = format!(
                    "Analyse en cours via {} ({})...",
                    find_provider(&secrets.provider).display_name,
                    secrets.model
                );
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-llm".to_string())
                    .spawn(move || {
                        let out = send_report_to_llm(&secrets, &payload, mode, lang);
                        let _ = tx.send(WorkerMsg::LlmReply(out));
                    })
                {
                    self.llm_busy = false;
                    self.llm_response =
                        format!("Erreur : impossible de lancer la requête IA ({})", e);
                }
            }
        }
    }

    fn render_settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        ui.label(
            egui::RichText::new(clean_tab_label(tr.settings_heading))
                .size(17.0_f32)
                .strong()
                .color(spec.text_primary),
        );
        if let Some(ref err) = self.last_error {
            ui.label(egui::RichText::new(format!("Erreur : {}", err)).color(spec.err));
        }
        if let Some(ref note) = self.last_notice {
            ui.label(egui::RichText::new(note).color(spec.ok));
        }
        ui.add_space(6.0_f32);

        egui::ScrollArea::vertical()
            .id_salt("settings_bento_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut dirty = false;
                let avail_w = ui.available_width().max(240.0_f32);
                let gap = 12.0_f32;

                if avail_w >= 860.0_f32 {
                    let col_w = ((avail_w - gap) * 0.5_f32).max(260.0_f32);
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.allocate_ui(egui::vec2(col_w, 0.0_f32), |ui| {
                            ui.set_min_width(col_w);
                            ui.set_max_width(col_w);
                            self.render_settings_tile_nav_lang(ui, spec, &mut dirty);
                        });
                        ui.allocate_ui(egui::vec2(col_w, 0.0_f32), |ui| {
                            ui.set_min_width(col_w);
                            ui.set_max_width(col_w);
                            self.render_settings_tile_visibility(ui, ctx, spec, &mut dirty);
                        });
                    });
                    ui.add_space(gap);
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        ui.allocate_ui(egui::vec2(col_w, 0.0_f32), |ui| {
                            ui.set_min_width(col_w);
                            ui.set_max_width(col_w);
                            self.render_settings_tile_sudo_storage(ui, spec, &mut dirty);
                        });
                        ui.allocate_ui(egui::vec2(col_w, 0.0_f32), |ui| {
                            ui.set_min_width(col_w);
                            ui.set_max_width(col_w);
                            self.render_settings_tile_vault_ai(ui, spec);
                        });
                    });
                } else {
                    self.render_settings_tile_nav_lang(ui, spec, &mut dirty);
                    ui.add_space(gap);
                    self.render_settings_tile_visibility(ui, ctx, spec, &mut dirty);
                    ui.add_space(gap);
                    self.render_settings_tile_sudo_storage(ui, spec, &mut dirty);
                    ui.add_space(gap);
                    self.render_settings_tile_vault_ai(ui, spec);
                }

                ui.add_space(gap);
                self.render_settings_tile_themes(ui, ctx, spec, &mut dirty);

                if dirty {
                    self.persist_settings();
                }
            });
    }

    fn render_settings_tile_nav_lang(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        dirty: &mut bool,
    ) {
        let tr = self.settings.language.tr();
        studio_card(
            ui,
            spec,
            "Navigation & Langue",
            |_| {},
            |ui| {
                ui.label(
                    egui::RichText::new("Disposition de navigation")
                        .size(12.5_f32)
                        .strong()
                        .color(spec.text_primary),
                );
                ui.add_space(4.0_f32);
                let nav_choices = [
                    (
                        NavLayoutMode::LeftRailOnly,
                        "Volet latéral",
                        "Barre d'icônes à gauche + fil d'Ariane centré en haut.",
                    ),
                    (
                        NavLayoutMode::TopBarOnly,
                        "Barre supérieure",
                        "Pilules flottantes en haut, sans volet latéral.",
                    ),
                ];
                for (mode, title, desc) in nav_choices {
                    let selected = self.settings.nav_layout_mode == mode;
                    let border_c = if selected {
                        spec.accent_primary
                    } else {
                        spec.border_subtle
                    };
                    let card_resp = egui::Frame::none()
                        .fill(spec.card_elevated_bg)
                        .stroke(egui::Stroke::new(if selected { 1.5_f32 } else { 1.0_f32 }, border_c))
                        .rounding(egui::Rounding::same(10.0_f32))
                        .inner_margin(egui::Margin::same(10.0_f32))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                if ui
                                    .radio(
                                        selected,
                                        egui::RichText::new(title)
                                            .strong()
                                            .color(spec.text_primary),
                                    )
                                    .clicked()
                                {
                                    self.settings.nav_layout_mode = mode;
                                    *dirty = true;
                                }
                            });
                            ui.label(
                                egui::RichText::new(desc)
                                    .size(11.0_f32)
                                    .color(spec.text_muted),
                            );
                        })
                        .response;
                    if card_resp.interact(egui::Sense::click()).clicked() {
                        self.settings.nav_layout_mode = mode;
                        *dirty = true;
                    }
                    ui.add_space(6.0_f32);
                }

                ui.add_space(4.0_f32);
                ui.label(
                    egui::RichText::new(tr.language_section)
                        .size(12.5_f32)
                        .strong()
                        .color(spec.text_primary),
                );
                let prev_lang = self.settings.language;
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.language_label).color(spec.text_primary));
                    egui::ComboBox::from_id_salt("settings_lang_combo")
                        .selected_text(format!(
                            "{} — {}",
                            prev_lang.code(),
                            prev_lang.native_name()
                        ))
                        .width(210.0_f32)
                        .show_ui(ui, |ui| {
                            for &lang in Language::ALL {
                                ui.selectable_value(
                                    &mut self.settings.language,
                                    lang,
                                    format!("{} — {}", lang.code(), lang.native_name()),
                                );
                            }
                        });
                });
                if self.settings.language != prev_lang {
                    *dirty = true;
                }

                ui.add_space(6.0_f32);
                if ui
                    .checkbox(
                        &mut self.settings.advanced_mode,
                        egui::RichText::new(tr.advanced_mode_cb).color(spec.text_primary),
                    )
                    .changed()
                {
                    self.enforce_mode_bounds();
                    *dirty = true;
                }
            },
        );
    }

    fn render_settings_tile_visibility(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        spec: &ThemeSpec,
        dirty: &mut bool,
    ) {
        let tr = self.settings.language.tr();
        studio_card(
            ui,
            spec,
            tr.visibility_section,
            |_| {},
            |ui| {
                let mut vis_apply = false;
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.font_size_label).color(spec.text_primary));
                    let slider_resp = ui.add(
                        egui::Slider::new(&mut self.settings.font_scale, 0.85..=1.50)
                            .custom_formatter(|v, _| format!("{:.0}%", v * 100.0))
                            .step_by(0.05),
                    );
                    if slider_resp.changed() {
                        vis_apply = true;
                    }
                    if slider_resp.drag_stopped() || slider_resp.lost_focus() {
                        *dirty = true;
                    }
                });
                ui.add_space(4.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 5.0_f32;
                    for (lbl, sc) in [
                        ("90%", 0.90_f32),
                        ("100%", 1.00_f32),
                        ("115%", 1.15_f32),
                        ("130%", 1.30_f32),
                    ] {
                        let active = (self.settings.font_scale - sc).abs() < 0.01_f32;
                        if pill_tab(ui, spec, lbl, active).clicked() {
                            self.settings.font_scale = sc;
                            vis_apply = true;
                            *dirty = true;
                        }
                    }
                });
                ui.add_space(8.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.font_color_label).color(spec.text_primary));
                    let prev_cm = self.settings.text_color_mode;
                    egui::ComboBox::from_id_salt("settings_text_color_mode")
                        .selected_text(prev_cm.label(tr))
                        .width(225.0_f32)
                        .show_ui(ui, |ui| {
                            for &cm in TextColorMode::ALL {
                                ui.selectable_value(
                                    &mut self.settings.text_color_mode,
                                    cm,
                                    cm.label(tr),
                                );
                            }
                        });
                    if self.settings.text_color_mode != prev_cm {
                        vis_apply = true;
                        *dirty = true;
                    }
                    if self.settings.text_color_mode == TextColorMode::Custom
                        && ui
                            .color_edit_button_srgb(&mut self.settings.custom_text_rgb)
                            .changed()
                    {
                        vis_apply = true;
                        self.pending_settings_save = true;
                    }
                });
                ui.add_space(6.0_f32);
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut self.settings.high_contrast_borders,
                            egui::RichText::new(tr.high_contrast_borders_cb)
                                .color(spec.text_primary),
                        )
                        .changed()
                    {
                        vis_apply = true;
                        *dirty = true;
                    }
                    if ui.small_button(tr.reset_visibility_btn).clicked() {
                        self.settings.font_scale = 1.05_f32;
                        self.settings.text_color_mode = TextColorMode::ThemeDefault;
                        self.settings.high_contrast_borders = false;
                        vis_apply = true;
                        *dirty = true;
                    }
                });
                if vis_apply {
                    self.apply_current_visuals(ctx);
                }
            },
        );
    }

    fn render_settings_tile_sudo_storage(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        dirty: &mut bool,
    ) {
        let tr = self.settings.language.tr();
        studio_card(
            ui,
            spec,
            "Sécurité Sudo & Stockage JSON",
            |_| {},
            |ui| {
                ui.label(
                    egui::RichText::new(tr.sudo_section)
                        .size(12.5_f32)
                        .strong()
                        .color(spec.text_primary),
                );
                let old_policy = self.settings.elevation_policy;
                ui.radio_value(
                    &mut self.settings.elevation_policy,
                    ElevationPolicy::OncePerSession,
                    egui::RichText::new(tr.sudo_once).color(spec.text_primary),
                );
                ui.radio_value(
                    &mut self.settings.elevation_policy,
                    ElevationPolicy::EveryAudit,
                    egui::RichText::new(tr.sudo_every).color(spec.text_primary),
                );
                if self.settings.elevation_policy != old_policy {
                    *dirty = true;
                    let client_arc = Arc::clone(&self.privd_client);
                    let new_pol = self.settings.elevation_policy;
                    let tx = self.tx.clone();
                    self.sudo_busy = true;
                    if let Err(e) = std::thread::Builder::new()
                        .name("sysaudit-privd-policy".to_string())
                        .spawn(move || {
                            let res = match client_arc.lock() {
                                Ok(mut guard) => {
                                    guard.set_policy(new_pol);
                                    Ok(String::new())
                                }
                                Err(_) => Err("Verrou client IPC corrompu".to_string()),
                            };
                            let _ = tx.send(WorkerMsg::SudoOpDone(res));
                        })
                    {
                        self.sudo_busy = false;
                        self.last_error =
                            Some(format!("Erreur mise à jour politique Sudo : {}", e));
                    }
                }
                if ui
                    .add_enabled(!self.sudo_busy, egui::Button::new(tr.sudo_close_btn))
                    .clicked()
                {
                    let client_arc = Arc::clone(&self.privd_client);
                    let tx = self.tx.clone();
                    self.sudo_busy = true;
                    if let Err(e) = std::thread::Builder::new()
                        .name("sysaudit-privd-stop".to_string())
                        .spawn(move || {
                            let res = match client_arc.lock() {
                                Ok(mut guard) => {
                                    guard.shutdown_daemon();
                                    Ok("Session Sudo fermée.".to_string())
                                }
                                Err(_) => Err("Verrou client IPC corrompu".to_string()),
                            };
                            let _ = tx.send(WorkerMsg::SudoOpDone(res));
                        })
                    {
                        self.sudo_busy = false;
                        self.last_error = Some(format!("Erreur fermeture Sudo : {}", e));
                    }
                }

                ui.add_space(8.0_f32);
                ui.separator();
                ui.add_space(6.0_f32);

                ui.label(
                    egui::RichText::new(tr.config_json_section)
                        .size(12.5_f32)
                        .strong()
                        .color(spec.text_primary),
                );
                let mode_text = match self.config_loc.mode {
                    ConfigStorageMode::InstallDir => tr.config_mode_install,
                    ConfigStorageMode::UserFallback => tr.config_mode_fallback,
                };
                ui.label(
                    egui::RichText::new(mode_text)
                        .size(11.0_f32)
                        .color(spec.text_muted),
                );
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(self.config_loc.path.display().to_string())
                            .monospace()
                            .size(11.5_f32)
                            .color(spec.text_primary),
                    );
                    if ui.button(tr.open_config_dir_btn).clicked() {
                        if let Some(parent) = self.config_loc.path.parent() {
                            open_directory_native(&parent.to_string_lossy());
                        }
                    }
                });

                ui.add_space(6.0_f32);
                if ui
                    .checkbox(
                        &mut self.settings.redact_output,
                        egui::RichText::new(tr.redact_cb).color(spec.text_primary),
                    )
                    .changed()
                {
                    *dirty = true;
                }
                ui.horizontal_wrapped(|ui| {
                    if ui
                        .checkbox(
                            &mut self.settings.auto_export,
                            egui::RichText::new(tr.auto_export_cb).color(spec.text_primary),
                        )
                        .changed()
                    {
                        *dirty = true;
                    }
                    if self.settings.auto_export {
                        let prev_fmt = self.settings.auto_export_format;
                        egui::ComboBox::from_id_salt("auto_export_fmt")
                            .selected_text(self.settings.auto_export_format.label(tr))
                            .show_ui(ui, |ui| {
                                for fmt in [
                                    ExportFormat::Both,
                                    ExportFormat::Markdown,
                                    ExportFormat::Json,
                                ] {
                                    ui.selectable_value(
                                        &mut self.settings.auto_export_format,
                                        fmt,
                                        fmt.label(tr),
                                    );
                                }
                            });
                        if self.settings.auto_export_format != prev_fmt {
                            *dirty = true;
                        }
                    }
                });

                let path_field_w = (ui.available_width() - 150.0_f32).clamp(130.0_f32, 260.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.export_dir_label).color(spec.text_primary));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.settings.export_dir)
                            .desired_width(path_field_w),
                    );
                    if resp.changed() {
                        self.export_dir_dirty = true;
                    }
                    if resp.lost_focus() && self.export_dir_dirty {
                        self.export_dir_dirty = false;
                        *dirty = true;
                    }
                    if ui
                        .button(tr.browse_btn)
                        .on_hover_text(tr.browse_export_dir_hint)
                        .clicked()
                    {
                        let initial = self.settings.export_dir.clone();
                        let tx = self.tx.clone();
                        if let Err(e) = std::thread::Builder::new()
                            .name("sysaudit-pick-dir".to_string())
                            .spawn(move || {
                                let _ = tx.send(WorkerMsg::PickedExportDir(pick_directory_native(
                                    &initial,
                                )));
                            })
                        {
                            self.last_error = Some(format!(
                                "Impossible d'ouvrir le sélecteur de dossier : {}",
                                e
                            ));
                        }
                    }
                    if ui
                        .button(tr.open_folder)
                        .on_hover_text(tr.open_folder_hint)
                        .clicked()
                    {
                        open_directory_native(&self.settings.export_dir);
                    }
                });

                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.fp_file_label).color(spec.text_primary));
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.settings.fp_config_path)
                            .desired_width(path_field_w),
                    );
                    if resp.changed() {
                        self.fp_path_dirty = true;
                    }
                    if resp.lost_focus() && self.fp_path_dirty {
                        self.fp_path_dirty = false;
                        *dirty = true;
                    }
                    if ui
                        .button(tr.browse_btn)
                        .on_hover_text(tr.browse_fp_hint)
                        .clicked()
                    {
                        let initial = self.settings.fp_config_path.clone();
                        let tx = self.tx.clone();
                        if let Err(e) = std::thread::Builder::new()
                            .name("sysaudit-pick-fp".to_string())
                            .spawn(move || {
                                let _ = tx.send(WorkerMsg::PickedFpFile(pick_toml_file_native(
                                    &initial,
                                )));
                            })
                        {
                            self.last_error = Some(format!(
                                "Impossible d'ouvrir le sélecteur de fichier : {}",
                                e
                            ));
                        }
                    }
                });
            },
        );
    }

    fn render_settings_tile_vault_ai(&mut self, ui: &mut egui::Ui, spec: &ThemeSpec) {
        let tr = self.settings.language.tr();
        let vault_unlocked = self.vault_unlocked;
        studio_card(
            ui,
            spec,
            "Coffre-fort & Confidentialité IA",
            |ui| {
                let (lbl, fg, bg) = if vault_unlocked {
                    ("UNLOCKED", spec.ok, spec.ok_pill_bg)
                } else {
                    ("LOCKED", spec.warn, spec.warn_pill_bg)
                };
                trend_badge(ui, lbl, fg, bg);
            },
            |ui| {
                let vault_path = AeadVault::default_path();
                ui.label(
                    egui::RichText::new(format!("{} {}", tr.vault_file_label, vault_path.display()))
                        .size(11.0_f32)
                        .color(spec.text_muted),
                );
                ui.add_space(4.0_f32);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(tr.vault_passphrase_label).color(spec.text_primary),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vault_passphrase)
                            .password(true)
                            .desired_width(180.0_f32),
                    );
                    let can_unlock = !self.vault_busy && !self.vault_passphrase.is_empty();
                    if ui
                        .add_enabled(can_unlock, egui::Button::new(tr.vault_unlock_btn))
                        .clicked()
                    {
                        let pass = Zeroizing::new(std::mem::take(&mut self.vault_passphrase));
                        let vpath = vault_path.clone();
                        let tx = self.tx.clone();
                        self.vault_busy = true;
                        self.last_error = None;
                        self.last_notice = Some(tr.vault_decrypting.to_string());
                        if let Err(e) = std::thread::Builder::new()
                            .name("sysaudit-vault-load".to_string())
                            .spawn(move || {
                                let res = AeadVault::load(&vpath, &pass)
                                    .map(Box::new)
                                    .map_err(|e| e.to_string());
                                let _ = tx.send(WorkerMsg::VaultLoaded(res));
                            })
                        {
                            self.vault_busy = false;
                            self.last_error = Some(format!(
                                "Impossible de lancer le déchiffrement : {}",
                                e
                            ));
                        }
                    }
                    if ui
                        .add_enabled(
                            self.vault_unlocked && !self.vault_busy,
                            egui::Button::new(tr.vault_lock_btn),
                        )
                        .clicked()
                    {
                        self.lock_vault();
                    }
                });

                let cur_spec = find_provider(&self.vault_secrets.provider);
                let prev_prov = self.vault_secrets.provider.clone();
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.vault_provider_label).color(spec.text_primary));
                    egui::ComboBox::from_id_salt("settings_ai_provider")
                        .selected_text(cur_spec.display_name)
                        .width(230.0_f32)
                        .show_ui(ui, |ui| {
                            for p in PROVIDERS {
                                ui.selectable_value(
                                    &mut self.vault_secrets.provider,
                                    p.id.to_string(),
                                    p.display_name,
                                );
                            }
                        });
                });
                if self.vault_secrets.provider != prev_prov {
                    self.on_provider_changed(&prev_prov);
                }

                let cur_spec = find_provider(&self.vault_secrets.provider);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(tr.vault_preset_model_label).color(spec.text_primary),
                    );
                    egui::ComboBox::from_id_salt("settings_ai_model")
                        .selected_text(&self.vault_secrets.model)
                        .width(230.0_f32)
                        .show_ui(ui, |ui| {
                            for &(m_id, m_label) in cur_spec.models {
                                ui.selectable_value(
                                    &mut self.vault_secrets.model,
                                    m_id.to_string(),
                                    m_label,
                                );
                            }
                        });
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(tr.vault_model_id_label).color(spec.text_primary));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vault_secrets.model)
                            .desired_width(220.0_f32),
                    );
                });

                if cur_spec.requires_key || cur_spec.id == "custom" {
                    let entry = self
                        .vault_secrets
                        .api_keys
                        .entry(cur_spec.id.to_string())
                        .or_default();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} ({}) :",
                                tr.vault_api_key_label, cur_spec.id
                            ))
                            .color(spec.text_primary),
                        );
                        ui.add(
                            egui::TextEdit::singleline(entry)
                                .password(true)
                                .desired_width(220.0_f32),
                        );
                    });
                } else {
                    ui.label(
                        egui::RichText::new(tr.vault_ollama_no_key)
                            .size(11.0_f32)
                            .color(spec.text_muted),
                    );
                }

                if provider_supports_custom_endpoint(cur_spec.id) {
                    let ep = self
                        .vault_secrets
                        .custom_endpoint
                        .get_or_insert_with(|| cur_spec.default_endpoint.to_string());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new("URL Endpoint :").color(spec.text_primary),
                        );
                        ui.add(egui::TextEdit::singleline(ep).desired_width(240.0_f32));
                    });
                }

                ui.add_space(4.0_f32);
                ui.checkbox(
                    &mut self.ai_auto_redact_cloud,
                    egui::RichText::new(tr.ai_auto_redact_cloud).color(spec.text_primary),
                );
                ui.add_space(4.0_f32);
                if ui
                    .add_enabled(
                        !self.vault_busy,
                        egui::Button::new(tr.vault_save_encrypt_btn),
                    )
                    .clicked()
                {
                    if self.vault_passphrase.len() < 8 {
                        self.last_error = Some(
                            "La phrase secrète doit contenir au moins 8 caractères.".to_string(),
                        );
                    } else {
                        let pass = Zeroizing::new(std::mem::take(&mut self.vault_passphrase));
                        let mut secrets_to_save = self.vault_secrets.clone();
                        if !provider_supports_custom_endpoint(&secrets_to_save.provider) {
                            secrets_to_save.custom_endpoint = None;
                        }
                        let vpath = vault_path;
                        let tx = self.tx.clone();
                        self.vault_busy = true;
                        self.last_error = None;
                        self.last_notice =
                            Some("Chiffrement du coffre-fort en cours...".to_string());
                        if let Err(e) = std::thread::Builder::new()
                            .name("sysaudit-vault-save".to_string())
                            .spawn(move || {
                                let res = AeadVault::save(&vpath, &pass, &secrets_to_save)
                                    .map_err(|e| e.to_string());
                                let _ = tx.send(WorkerMsg::VaultSaved(res));
                            })
                        {
                            self.vault_busy = false;
                            self.last_error =
                                Some(format!("Impossible de lancer le chiffrement : {}", e));
                        }
                    }
                }
            },
        );
    }

    fn render_settings_tile_themes(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        spec: &ThemeSpec,
        dirty: &mut bool,
    ) {
        let tr = self.settings.language.tr();
        studio_card(
            ui,
            spec,
            tr.themes_section,
            |ui| {
                trend_badge(ui, spec.name, spec.info, spec.info_pill_bg);
            },
            |ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "{} {} — {}",
                        tr.active_theme_prefix, spec.name, spec.subtitle
                    ))
                    .size(11.5_f32)
                    .color(spec.text_muted),
                );
                ui.add_space(8.0_f32);
                let avail_w = ui.available_width().max(200.0_f32);
                let gap = 8.0_f32;
                let cols: usize = if avail_w >= 840.0_f32 {
                    4
                } else if avail_w >= 620.0_f32 {
                    3
                } else if avail_w >= 400.0_f32 {
                    2
                } else {
                    1
                };
                let swatch_w =
                    ((avail_w - gap * (cols.saturating_sub(1) as f32)) / (cols as f32))
                        .max(185.0_f32);
                for chunk in ThemeId::ALL.chunks(cols) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        for &t_id in chunk {
                            let t_spec = t_id.spec();
                            if Self::render_theme_gallery_card(
                                ui,
                                t_spec,
                                self.settings.theme == t_id,
                                swatch_w,
                            ) {
                                self.settings.theme = t_id;
                                self.apply_current_visuals(ctx);
                                *dirty = true;
                            }
                        }
                    });
                    ui.add_space(gap);
                }
            },
        );
    }
}

fn push_bounded_line(buf: &mut VecDeque<String>, line: String, cap: usize) {
    if cap == 0 {
        return;
    }
    while buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(line);
}

fn check_matches_filter(
    c: &CheckResult,
    module_id: &str,
    module_title: &str,
    filter: SeverityFilter,
    q: &str,
) -> bool {
    let sev_ok = match filter {
        SeverityFilter::All => true,
        SeverityFilter::Fp => matches!(c.status, CheckStatus::FalsePositive { .. }),
        SeverityFilter::Crit => {
            matches!(c.status, CheckStatus::Active) && c.severity == Severity::Crit
        }
        SeverityFilter::Warn => {
            matches!(c.status, CheckStatus::Active) && c.severity == Severity::Warn
        }
        SeverityFilter::Pass => {
            matches!(c.status, CheckStatus::Active) && c.severity == Severity::Pass
        }
        SeverityFilter::Info => {
            matches!(c.status, CheckStatus::Active) && c.severity == Severity::Info
        }
    };
    if !sev_ok {
        return false;
    }
    if q.is_empty() {
        return true;
    }
    module_id.to_ascii_lowercase().contains(q)
        || module_title.to_ascii_lowercase().contains(q)
        || c.title.to_ascii_lowercase().contains(q)
        || c.summary.to_ascii_lowercase().contains(q)
        || c.id.to_ascii_lowercase().contains(q)
        || c.evidence
            .iter()
            .any(|e| e.to_ascii_lowercase().contains(q))
}

fn check_priority_rank(c: &CheckResult) -> u8 {
    match (&c.status, c.severity) {
        (CheckStatus::Active, Severity::Crit) => 0,
        (CheckStatus::Active, Severity::Warn) => 1,
        (CheckStatus::FalsePositive { .. }, _) => 2,
        (CheckStatus::Active, Severity::Pass) => 3,
        (CheckStatus::Active, Severity::Info) => 4,
        (CheckStatus::Skipped { .. }, _) => 5,
    }
}

impl Drop for SysAuditApp {
    fn drop(&mut self) {
        self.vault_passphrase.zeroize();
        self.vault_secrets.zeroize();
        self.telemetry.stop();
    }
}

impl ZeroizeOnDrop for SysAuditApp {}

impl eframe::App for SysAuditApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_worker_messages();
        let show_top_procs = self.active_tab == ActiveTab::Dashboard
            || matches!(
                self.active_modal,
                ActiveModal::ItemInspector(
                    InspectorTarget::Telemetry | InspectorTarget::Process { .. }
                )
            )
            || (self.active_tab == ActiveTab::Monitoring
                && self.monitoring_sub_tab == MonitoringSubTab::Telemetry);
        self.telemetry.set_collect_processes(show_top_procs);
        self.telemetry.drain_updates();

        if self.pending_settings_save && !ctx.input(|i| i.pointer.any_down()) {
            self.pending_settings_save = false;
            self.persist_settings();
        }
        if self.active_tab != ActiveTab::Settings
            && self.active_modal != ActiveModal::SettingsAndThemes
            && (self.export_dir_dirty || self.fp_path_dirty)
        {
            self.export_dir_dirty = false;
            self.fp_path_dirty = false;
            self.persist_settings();
        }
        self.enforce_mode_bounds();

        if self.audit_running
            || self.llm_busy
            || self.vault_busy
            || self.history_busy
            || self.sudo_busy
            || self.cleaner.busy
            || self.storage.busy
            || self.guard.busy
            || self.perf.busy
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(33));
        } else {
            ctx.request_repaint_after(std::time::Duration::from_secs(1));
        }

        // Surveillance thermique active Mode Jeu v2 (coupure auto >= seuil configuré)
        self.perf.check_thermal_safety(
            self.telemetry.latest.max_temp_c as f32,
            &self.privd_client,
            self.settings.elevation_policy,
            &self.perf_tx,
        );

        let spec = self.current_theme_spec();
        window_resize_handles(ctx);
        self.render_top_bar(ctx, &spec);
        self.render_status_footer(ctx, &spec);
        if self.settings.nav_layout_mode == NavLayoutMode::LeftRailOnly {
            self.render_sidebar(ctx, &spec);
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().inner_margin(egui::Margin::same(14.0_f32)))
            .show(ctx, |ui| {
                // Arrière-plan dégradé GPU sur tout le panneau central
                let full_rect = ui.max_rect();
                paint_vertical_gradient(ui.painter(), full_rect, spec.bg_top, spec.bg_bottom);
                ui.set_min_width(ui.available_width());

                match self.active_tab {
                    ActiveTab::Dashboard => self.render_dashboard(ui, ctx, &spec),
                    ActiveTab::Audits => {
                        let tr = self.settings.language.tr();
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 6.0_f32;
                            let sub_tabs: &[(AuditSubTab, &str)] = if self.settings.advanced_mode {
                                &[
                                    (AuditSubTab::Modules, tr.tab_modules),
                                    (AuditSubTab::FalsePositives, tr.tab_fp),
                                    (AuditSubTab::History, tr.tab_history),
                                ]
                            } else {
                                &[(AuditSubTab::Modules, tr.tab_modules)]
                            };
                            for &(st, lbl) in sub_tabs {
                                let selected = self.audit_sub_tab == st;
                                if pill_tab(ui, &spec, clean_tab_label(lbl), selected).clicked() {
                                    self.audit_sub_tab = st;
                                    if st == AuditSubTab::History {
                                        self.reload_history();
                                    }
                                }
                            }
                        });
                        ui.add_space(6.0_f32);
                        match self.audit_sub_tab {
                            AuditSubTab::Modules => self.render_modules(ui, ctx, &spec),
                            AuditSubTab::FalsePositives => self.render_false_positives(ui),
                            AuditSubTab::History => self.render_history(ui, &spec),
                        }
                    }
                    ActiveTab::Cleaner => {
                        let tr = self.settings.language.tr();
                        let mut dirty = false;
                        self.cleaner.render(
                            ui,
                            &spec,
                            tr,
                            &mut self.settings.cleaner_exclusions,
                            &mut self.settings.journal_vacuum_mb,
                            &self.privd_client,
                            self.settings.elevation_policy,
                            &self.cleaner_tx,
                            &mut dirty,
                        );
                        if dirty {
                            self.persist_settings();
                        }
                    }
                    ActiveTab::Storage => {
                        let tr = self.settings.language.tr();
                        self.storage.render(ui, &spec, tr, &self.storage_tx);
                    }
                    ActiveTab::Guard => {
                        let tr = self.settings.language.tr();
                        self.guard.render(
                            ui,
                            &spec,
                            tr,
                            &self.privd_client,
                            self.settings.elevation_policy,
                            &self.guard_tx,
                        );
                    }
                    ActiveTab::Performance => {
                        let tr = self.settings.language.tr();
                        self.perf.render(
                            ui,
                            &spec,
                            tr,
                            self.telemetry.latest.max_temp_c as f32,
                            &self.privd_client,
                            self.settings.elevation_policy,
                            &self.perf_tx,
                        );
                    }
                    ActiveTab::Monitoring => {
                        let tr = self.settings.language.tr();
                        ui.horizontal_wrapped(|ui| {
                            let sub_tabs = [
                                (MonitoringSubTab::Telemetry, tr.tab_telemetry),
                                (MonitoringSubTab::Terminal, tr.tab_terminal),
                            ];
                            for (st, lbl) in sub_tabs {
                                let selected = self.monitoring_sub_tab == st;
                                let txt = if selected {
                                    egui::RichText::new(lbl).strong().color(spec.on_accent)
                                } else {
                                    egui::RichText::new(lbl)
                                };
                                if ui.selectable_label(selected, txt).clicked() {
                                    self.monitoring_sub_tab = st;
                                }
                            }
                        });
                        ui.separator();
                        match self.monitoring_sub_tab {
                            MonitoringSubTab::Telemetry => self.render_telemetry(ui, &spec),
                            MonitoringSubTab::Terminal => self.render_terminal(ui),
                        }
                    }
                    ActiveTab::AiAssistant => self.render_ai_assistant(ui, ctx, &spec),
                    ActiveTab::Settings => self.render_settings(ui, ctx, &spec),
                }
            });

        self.render_active_modal(ctx, &spec);

        let tr = self.settings.language.tr();
        if let Some(cmd) = self.palette.show(ctx, &spec, tr) {
            self.execute_palette_command(cmd, ctx);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_matches_filter_matches_module_id_and_title() {
        let check = CheckResult {
            id: "cpu_load".to_string(),
            module: ModuleId::Cpu,
            title: "Charge CPU".to_string(),
            severity: Severity::Pass,
            status: CheckStatus::Active,
            summary: "OK".to_string(),
            evidence: Vec::new(),
            remediation: None,
            tags: Vec::new(),
        };
        assert!(check_matches_filter(
            &check,
            ModuleId::Cpu.as_str(),
            "CPU, Mémoire & Thermique",
            SeverityFilter::All,
            "cpu"
        ));
        assert!(check_matches_filter(
            &check,
            ModuleId::Cpu.as_str(),
            "CPU, Mémoire & Thermique",
            SeverityFilter::All,
            "thermique"
        ));
        assert!(!check_matches_filter(
            &check,
            ModuleId::Cpu.as_str(),
            "CPU, Mémoire & Thermique",
            SeverityFilter::All,
            "network"
        ));
    }

    #[test]
    fn push_bounded_line_caps_buffer_and_drops_oldest() {
        let mut buf = VecDeque::new();
        for i in 0..10 {
            push_bounded_line(&mut buf, format!("line-{}", i), 4);
        }
        assert_eq!(buf.len(), 4);
        assert_eq!(buf.front().map(String::as_str), Some("line-6"));
        assert_eq!(buf.back().map(String::as_str), Some("line-9"));
    }

    #[test]
    fn dashboard_filter_cross_filter_and_reset() {
        let mut f = DashboardFilter::default();
        assert!(!f.is_active());
        assert_eq!(f.active_donut_slice(), None);

        f.toggle_donut_slice(2);
        assert!(f.is_active());
        assert_eq!(f.severity, Some(Severity::Crit));
        assert_eq!(f.active_donut_slice(), Some(2));

        let crit_check = CheckResult {
            id: "c1".to_string(),
            module: ModuleId::Security,
            title: "Crit".to_string(),
            severity: Severity::Crit,
            status: CheckStatus::Active,
            summary: "fail".to_string(),
            evidence: Vec::new(),
            remediation: None,
            tags: Vec::new(),
        };
        let pass_check = CheckResult {
            id: "c2".to_string(),
            module: ModuleId::Cpu,
            title: "Pass".to_string(),
            severity: Severity::Pass,
            status: CheckStatus::Active,
            summary: "ok".to_string(),
            evidence: Vec::new(),
            remediation: None,
            tags: Vec::new(),
        };
        let skip_check = CheckResult {
            id: "c3".to_string(),
            module: ModuleId::Cpu,
            title: "Skip".to_string(),
            severity: Severity::Info,
            status: CheckStatus::Skipped {
                reason: "no perm".to_string(),
            },
            summary: "skip".to_string(),
            evidence: Vec::new(),
            remediation: None,
            tags: Vec::new(),
        };

        assert!(f.matches_check("security", &crit_check));
        assert!(!f.matches_check("cpu", &pass_check));

        f.toggle_donut_slice(2);
        assert_eq!(f.severity, None);
        assert!(!f.is_active());

        f.toggle_donut_slice(3);
        assert_eq!(f.active_donut_slice(), Some(3));
        assert!(f.matches_check("cpu", &skip_check));
        assert!(!f.matches_check("security", &crit_check));

        f.toggle_donut_slice(0);
        assert_eq!(f.active_donut_slice(), Some(0));
        assert!(f.matches_check("cpu", &pass_check));

        f.category = Some("security".to_string());
        f.severity = None;
        assert!(f.matches_check("security", &crit_check));
        assert!(!f.matches_check("cpu", &pass_check));

        f.reset();
        assert!(!f.is_active());
    }

    #[test]
    fn audit_status_counts_partition_all_checks() {
        let empty = compute_audit_status_counts(None);
        assert_eq!(empty.total, 0);
        assert_eq!(empty.ok + empty.warn + empty.crit + empty.skip, 0);

        let report = AuditReport {
            schema_version: 2,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            report_id: "test".to_string(),
            generated_at: chrono::Utc::now(),
            hostname: "host".to_string(),
            host_class: sysaudit_protocol::HostClass::Desktop,
            profile: AuditProfile::Quick,
            ran_as_root: false,
            total_duration_ms: 10,
            health: sysaudit_protocol::scoring::ScoreBreakdown {
                score: 84,
                grade: "A".to_string(),
                total_deducted: 16,
                crit_count: 1,
                warn_count: 1,
                pass_count: 1,
                info_count: 1,
                false_positive_excluded: 1,
                skipped_count: 1,
                deductions: Vec::new(),
            },
            completeness: sysaudit_protocol::CompletenessReport {
                expected_modules: vec![ModuleId::Cpu],
                executed_modules: vec![ModuleId::Cpu],
                missing_modules: Vec::new(),
                total_checks: 6,
                active_checks: 4,
                false_positive_checks: 1,
                skipped_checks: 1,
                is_complete: true,
            },
            modules: vec![sysaudit_protocol::ModuleReport {
                module: ModuleId::Cpu,
                title: "CPU".to_string(),
                duration_ms: 10,
                ran_as_root: false,
                checks: vec![
                    CheckResult {
                        id: "1".to_string(),
                        module: ModuleId::Cpu,
                        title: "p".to_string(),
                        severity: Severity::Pass,
                        status: CheckStatus::Active,
                        summary: String::new(),
                        evidence: Vec::new(),
                        remediation: None,
                        tags: Vec::new(),
                    },
                    CheckResult {
                        id: "2".to_string(),
                        module: ModuleId::Cpu,
                        title: "i".to_string(),
                        severity: Severity::Info,
                        status: CheckStatus::Active,
                        summary: String::new(),
                        evidence: Vec::new(),
                        remediation: None,
                        tags: Vec::new(),
                    },
                    CheckResult {
                        id: "3".to_string(),
                        module: ModuleId::Cpu,
                        title: "w".to_string(),
                        severity: Severity::Warn,
                        status: CheckStatus::Active,
                        summary: String::new(),
                        evidence: Vec::new(),
                        remediation: None,
                        tags: Vec::new(),
                    },
                    CheckResult {
                        id: "4".to_string(),
                        module: ModuleId::Cpu,
                        title: "c".to_string(),
                        severity: Severity::Crit,
                        status: CheckStatus::Active,
                        summary: String::new(),
                        evidence: Vec::new(),
                        remediation: None,
                        tags: Vec::new(),
                    },
                    CheckResult {
                        id: "5".to_string(),
                        module: ModuleId::Cpu,
                        title: "fp".to_string(),
                        severity: Severity::Warn,
                        status: CheckStatus::FalsePositive {
                            rule_id: "r".to_string(),
                            justification: "j".to_string(),
                        },
                        summary: String::new(),
                        evidence: Vec::new(),
                        remediation: None,
                        tags: Vec::new(),
                    },
                    CheckResult {
                        id: "6".to_string(),
                        module: ModuleId::Cpu,
                        title: "sk".to_string(),
                        severity: Severity::Info,
                        status: CheckStatus::Skipped {
                            reason: "skip".to_string(),
                        },
                        summary: String::new(),
                        evidence: Vec::new(),
                        remediation: None,
                        tags: Vec::new(),
                    },
                ],
                metrics: BTreeMap::new(),
                error: None,
            }],
        };

        let c = compute_audit_status_counts(Some(&report));
        assert_eq!(c.ok, 2);
        assert_eq!(c.warn, 1);
        assert_eq!(c.crit, 1);
        assert_eq!(c.skip, 2);
        assert_eq!(c.total, 6);
        assert_eq!(c.ok + c.warn + c.crit + c.skip, c.total);
    }

    #[test]
    fn active_modal_enum_and_inspector_targets_cover_all_variants() {
        let none = ActiveModal::default();
        assert_eq!(none, ActiveModal::None);

        let launcher = ActiveModal::AuditLauncher;
        let settings = ActiveModal::SettingsAndThemes;
        let ai = ActiveModal::AiAssistant;
        let insp_finding = ActiveModal::ItemInspector(InspectorTarget::Finding {
            module_id: "security".to_string(),
            check_id: "security_ufw".to_string(),
        });
        let insp_proc = ActiveModal::ItemInspector(InspectorTarget::Process {
            pid: 42,
            name: "rustc".to_string(),
        });
        let insp_tel = ActiveModal::ItemInspector(InspectorTarget::Telemetry);

        assert_ne!(launcher, settings);
        assert_ne!(ai, insp_finding);
        assert_ne!(insp_proc, insp_tel);
    }
}
