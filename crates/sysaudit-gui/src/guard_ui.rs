use crate::i18n::Translations;
use crate::settings::pick_directory_native;
use crate::themes::{responsive_card_grid, ThemeSpec};
use crate::ui_kit::{
    bento_card, horizontal_metric_bar, pill_tab, split_workspace, status_pill, studio_card,
    trend_badge, SPLIT_WORKSPACE_BREAKPOINT_PX,
};
use chrono::Utc;
use eframe::egui;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use sysaudit_core::history::HistoryStore;
use sysaudit_guard::cargo_audit::{
    discover_and_audit_cargo_locks, AdvisorySeverity, CargoAuditSummary,
};
use sysaudit_guard::fim::{
    compare_baseline, compare_baseline_with_unreadable, default_fim_paths, load_baseline,
    parse_privd_fim_entries, save_baseline, snapshot_paths_local_detailed, FimChangeKind,
    FimVerifyReport,
};
use sysaudit_guard::malware::{
    check_dpkg_integrity, default_quick_scan_roots, scan_paths, DpkgIntegrityFinding,
    MalwareScanResult, ThreatLevel,
};
use sysaudit_guard::persistence::{scan_persistence, PersistenceEntry, PersistenceRisk};
use sysaudit_guard::privacy::{
    audit_privacy_shield, toggle_user_privacy_rule, PrivacyRuleState,
};
use sysaudit_guard::quarantine::{
    default_quarantine_dir, delete_quarantined_item_with_db, list_quarantined,
    quarantine_user_file, restore_quarantined_item, QuarantineItem,
};
use sysaudit_guard::startup::{set_autostart_delay, set_autostart_enabled};
use sysaudit_privd::client::PrivdClient;
use sysaudit_protocol::{ElevationPolicy, PrivAction, RecoveryRecord, ServiceOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardSubTab {
    ScannerFim,
    PersistenceCargo,
    Quarantine,
    PrivacyRecovery,
}

pub enum GuardWorkerMsg {
    PickedDir(Result<Option<String>, String>),
    PickedCargoDir(Result<Option<String>, String>),
    MalwareScanDone(Box<MalwareScanResult>),
    DpkgIntegrityDone(Result<Vec<DpkgIntegrityFinding>, String>),
    FimBaselineUpdated(Result<(usize, String), String>),
    FimVerified(Result<Box<FimVerifyReport>, String>),
    CargoAuditDone(Box<CargoAuditSummary>),
    PersistenceDone(Vec<PersistenceEntry>),
    StateRefreshed {
        quarantine_items: Vec<QuarantineItem>,
        recovery_records: Vec<RecoveryRecord>,
        fim_baseline_count: usize,
        privacy_rules: Vec<PrivacyRuleState>,
    },
    ActionDone {
        result: Result<String, String>,
        quarantine_items: Vec<QuarantineItem>,
        recovery_records: Vec<RecoveryRecord>,
        fim_baseline_count: usize,
        privacy_rules: Vec<PrivacyRuleState>,
    },
}

pub struct GuardState {
    pub sub_tab: GuardSubTab,
    pub busy: bool,
    pub status_msg: String,
    pub last_error: Option<String>,

    // 1. Scanner Malware & dpkg -V
    pub custom_scan_dir: String,
    pub malware_result: Option<MalwareScanResult>,
    pub dpkg_findings: Option<Vec<DpkgIntegrityFinding>>,

    // 1bis. Intégrité FIM (baseline SQLite)
    pub fim_baseline_count: usize,
    pub fim_verify_report: Option<FimVerifyReport>,

    // 1ter. Audit Cargo.lock (RustSec hors-ligne)
    pub cargo_scan_dir: String,
    pub cargo_audit_summary: Option<CargoAuditSummary>,

    // 2. Persistance
    pub persistence_entries: Vec<PersistenceEntry>,
    pub persistence_only_alerts: bool,

    // 3. Quarantaine
    pub quarantine_items: Vec<QuarantineItem>,
    pub quarantined_paths: BTreeSet<PathBuf>,

    // 4. Privacy Shield & Recovery Centre
    pub privacy_rules: Vec<PrivacyRuleState>,
    pub recovery_records: Vec<RecoveryRecord>,
    pub recovery_only_pending: bool,

    state_loaded: bool,
    pending_delete_quarantine: Option<(String, PathBuf)>,
    pending_delete_exec: Option<String>,
}

impl Default for GuardState {
    fn default() -> Self {
        Self::new()
    }
}

fn collect_guard_state_bg(
) -> (
    Vec<QuarantineItem>,
    Vec<RecoveryRecord>,
    usize,
    Vec<PrivacyRuleState>,
) {
    let qdir = default_quarantine_dir();
    let quarantine_items = list_quarantined(&qdir);
    let mut recovery_records = Vec::new();
    let mut fim_baseline_count = 0usize;
    let db = HistoryStore::default_path();
    if let Ok(store) = HistoryStore::open_readonly(&db) {
        if let Ok(rows) = store.recent_recovery(40) {
            recovery_records = rows;
        }
        if let Ok(fim_rows) = store.load_fim_baseline() {
            fim_baseline_count = fim_rows.len();
        }
    }
    let privacy_rules = audit_privacy_shield();
    (
        quarantine_items,
        recovery_records,
        fim_baseline_count,
        privacy_rules,
    )
}

fn primary_coral_button(label: impl Into<String>, spec: &ThemeSpec) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(label.into())
            .strong()
            .color(spec.on_accent),
    )
    .fill(spec.accent_primary)
    .stroke(egui::Stroke::new(1.0_f32, spec.accent_primary))
    .rounding(egui::Rounding::same(8.0_f32))
}

fn secondary_outlined_button(label: impl Into<String>, spec: &ThemeSpec) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label.into()).color(spec.text_primary))
        .fill(spec.card_elevated_bg)
        .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
        .rounding(egui::Rounding::same(8.0_f32))
}

pub fn recovery_service_undo_ops(
    previous_state: &str,
    new_state: &str,
) -> Result<Vec<ServiceOp>, String> {
    let new_low = new_state.trim().to_ascii_lowercase();
    let prev_low = previous_state.trim().to_ascii_lowercase();
    match new_low.as_str() {
        "restart" => Err("L'action Restart n'est pas réversible.".to_string()),
        "stop" => Ok(vec![ServiceOp::Start]),
        "start" => Ok(vec![ServiceOp::Stop]),
        "disable" => Ok(vec![ServiceOp::Enable]),
        "enable" => Ok(vec![ServiceOp::Disable]),
        "disabled" => Ok(vec![ServiceOp::Enable, ServiceOp::Start]),
        "active" => Ok(vec![ServiceOp::Stop, ServiceOp::Disable]),
        _ => match prev_low.as_str() {
            "active" => Ok(vec![ServiceOp::Start]),
            "enabled" => Ok(vec![ServiceOp::Enable]),
            "inactive" | "dead" => Ok(vec![ServiceOp::Stop]),
            "disabled" => Ok(vec![ServiceOp::Disable]),
            _ => Err(format!(
                "État service non réversible ({} -> {}).",
                previous_state, new_state
            )),
        },
    }
}

impl GuardState {
    pub fn new() -> Self {
        let home = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        Self {
            sub_tab: GuardSubTab::ScannerFim,
            busy: false,
            status_msg: "Protection prête : scan rapide zones sensibles, intégrité dpkg -V, persistance, quarantaine et Privacy Shield.".to_string(),
            last_error: None,
            custom_scan_dir: home.clone(),
            malware_result: None,
            dpkg_findings: None,
            fim_baseline_count: 0,
            fim_verify_report: None,
            cargo_scan_dir: home,
            cargo_audit_summary: None,
            persistence_entries: Vec::new(),
            persistence_only_alerts: false,
            quarantine_items: Vec::new(),
            quarantined_paths: BTreeSet::new(),
            privacy_rules: Vec::new(),
            recovery_records: Vec::new(),
            recovery_only_pending: false,
            state_loaded: false,
            pending_delete_quarantine: None,
            pending_delete_exec: None,
        }
    }

    fn request_refresh_state(&mut self, tx: &Sender<GuardWorkerMsg>) {
        let tx_c = tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-guard-refresh".to_string())
            .spawn(move || {
                let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                    collect_guard_state_bg();
                let _ = tx_c.send(GuardWorkerMsg::StateRefreshed {
                    quarantine_items,
                    recovery_records,
                    fim_baseline_count,
                    privacy_rules,
                });
            })
        {
            self.last_error = Some(format!("Erreur rafraîchissement Guard : {}", e));
        }
    }

    fn apply_refreshed_state(
        &mut self,
        quarantine_items: Vec<QuarantineItem>,
        recovery_records: Vec<RecoveryRecord>,
        fim_baseline_count: usize,
        privacy_rules: Vec<PrivacyRuleState>,
    ) {
        self.quarantined_paths = quarantine_items
            .iter()
            .map(|q| q.original_path.clone())
            .collect();
        self.quarantine_items = quarantine_items;
        self.recovery_records = recovery_records;
        self.fim_baseline_count = fim_baseline_count;
        self.privacy_rules = privacy_rules;
        self.state_loaded = true;
    }

    pub fn handle_msg(&mut self, msg: GuardWorkerMsg) {
        self.busy = false;
        match msg {
            GuardWorkerMsg::PickedDir(res) => match res {
                Ok(Some(chosen)) => {
                    self.custom_scan_dir = chosen;
                    self.status_msg = format!("Dossier cible scan : {}", self.custom_scan_dir);
                    self.last_error = None;
                }
                Ok(None) => {}
                Err(e) => self.last_error = Some(e),
            },
            GuardWorkerMsg::PickedCargoDir(res) => match res {
                Ok(Some(chosen)) => {
                    self.cargo_scan_dir = chosen;
                    self.status_msg = format!("Dossier projets Rust : {}", self.cargo_scan_dir);
                    self.last_error = None;
                }
                Ok(None) => {}
                Err(e) => self.last_error = Some(e),
            },
            GuardWorkerMsg::FimBaselineUpdated(res) => match res {
                Ok((count, note)) => {
                    self.fim_baseline_count = count;
                    self.fim_verify_report = None;
                    self.status_msg = note;
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            },
            GuardWorkerMsg::FimVerified(res) => match res {
                Ok(rep) => {
                    self.status_msg = format!(
                        "Vérification FIM ({} ms) : {} intact(s), {} SHA-256 modifié(s), {} permission(s), {} manquant(s), {} ajouté(s).",
                        rep.duration_ms,
                        rep.intact_count,
                        rep.modified_hash_count,
                        rep.modified_mode_count,
                        rep.missing_count,
                        rep.added_count
                    );
                    self.fim_baseline_count = rep.baseline_count;
                    self.fim_verify_report = Some(*rep);
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            },
            GuardWorkerMsg::CargoAuditDone(summary) => {
                self.status_msg = format!(
                    "Audit Cargo.lock ({} ms) : {} projet(s), {} crate(s), {} avis sécurité/maintenance, {} doublon(s).",
                    summary.duration_ms,
                    summary.total_projects,
                    summary.total_packages,
                    summary.total_advisories,
                    summary.total_duplicates
                );
                self.cargo_audit_summary = Some(*summary);
                self.last_error = None;
            },
            GuardWorkerMsg::MalwareScanDone(res) => {
                self.status_msg = format!(
                    "Scan terminé en {} ms : {} fichier(s) inspecté(s), {} détection(s).",
                    res.duration_ms,
                    res.files_scanned,
                    res.findings.len()
                );
                self.malware_result = Some(*res);
                self.last_error = None;
            }
            GuardWorkerMsg::DpkgIntegrityDone(res) => match res {
                Ok(list) => {
                    self.status_msg = format!(
                        "Intégrité dpkg -V terminée : {} divergence(s) hors fichiers de configuration.",
                        list.len()
                    );
                    self.dpkg_findings = Some(list);
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            },
            GuardWorkerMsg::PersistenceDone(list) => {
                let alerts = list
                    .iter()
                    .filter(|e| e.risk != PersistenceRisk::Normal)
                    .count();
                self.status_msg = format!(
                    "Audit persistance : {} entrée(s) recensée(s) dont {} à vérifier.",
                    list.len(),
                    alerts
                );
                self.persistence_entries = list;
                self.last_error = None;
            }
            GuardWorkerMsg::StateRefreshed {
                quarantine_items,
                recovery_records,
                fim_baseline_count,
                privacy_rules,
            } => {
                self.apply_refreshed_state(
                    quarantine_items,
                    recovery_records,
                    fim_baseline_count,
                    privacy_rules,
                );
            }
            GuardWorkerMsg::ActionDone {
                result,
                quarantine_items,
                recovery_records,
                fim_baseline_count,
                privacy_rules,
            } => {
                self.apply_refreshed_state(
                    quarantine_items,
                    recovery_records,
                    fim_baseline_count,
                    privacy_rules,
                );
                match result {
                    Ok(text) => {
                        self.status_msg = text;
                        self.last_error = None;
                    }
                    Err(e) => self.last_error = Some(e),
                }
            }
        }
    }

    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<GuardWorkerMsg>,
    ) {
        if !self.state_loaded {
            self.state_loaded = true;
            self.request_refresh_state(tx);
        }

        ui.heading(egui::RichText::new(tr.guard_heading).color(spec.text_primary));
        ui.horizontal_wrapped(|ui| {
            let (pill_lbl, pill_fg, pill_bg) = if self.busy {
                (tr.status_running, spec.warn, spec.warn_pill_bg)
            } else if self.last_error.is_some() {
                (tr.status_error, spec.err, spec.err_pill_bg)
            } else {
                (tr.status_ready, spec.ok, spec.ok_pill_bg)
            };
            trend_badge(ui, pill_lbl, pill_fg, pill_bg);
            ui.label(egui::RichText::new(&self.status_msg).color(spec.text_muted));
        });
        if let Some(ref err) = self.last_error {
            ui.colored_label(spec.err, format!("{} : {}", tr.status_error, err));
        }
        ui.add_space(6.0);

        ui.horizontal_wrapped(|ui| {
            let tabs = [
                (GuardSubTab::ScannerFim, tr.guard_tab_scanner_fim),
                (GuardSubTab::PersistenceCargo, tr.guard_tab_persistence),
                (
                    GuardSubTab::Quarantine,
                    if self.quarantine_items.is_empty() {
                        tr.guard_tab_quarantine
                    } else {
                        tr.guard_tab_quarantine_active
                    },
                ),
                (GuardSubTab::PrivacyRecovery, tr.guard_tab_privacy_recovery),
            ];
            for (tab, label) in tabs {
                let selected = self.sub_tab == tab;
                if pill_tab(ui, spec, label, selected).clicked() {
                    self.sub_tab = tab;
                    if matches!(
                        tab,
                        GuardSubTab::ScannerFim
                            | GuardSubTab::Quarantine
                            | GuardSubTab::PrivacyRecovery
                    ) {
                        self.request_refresh_state(tx);
                    }
                }
            }
        });
        ui.separator();

        match self.sub_tab {
            GuardSubTab::ScannerFim => {
                self.render_scanner_fim(ui, spec, tr, privd_client, elevation_policy, tx);
            }
            GuardSubTab::PersistenceCargo => {
                self.render_persistence_cargo(ui, spec, tr, tx);
            }
            GuardSubTab::Quarantine => self.render_quarantine(ui, spec, tx),
            GuardSubTab::PrivacyRecovery => {
                self.render_privacy_recovery(ui, spec, privd_client, elevation_policy, tx)
            }
        }

        if let Some((id, orig_path)) = self.pending_delete_quarantine.clone() {
            let mut open = true;
            let modal_frame = egui::Frame::window(&ui.ctx().style())
                .fill(spec.card_elevated_bg)
                .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
                .rounding(egui::Rounding::same(14.0_f32))
                .inner_margin(egui::Margin::same(16.0_f32));
            egui::Window::new(tr.guard_modal_del_quarantine_title)
                .collapsible(false)
                .resizable(false)
                .frame(modal_frame)
                .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
                .open(&mut open)
                .show(ui.ctx(), |ui| {
                    status_pill(ui, tr.status_warning, spec.warn, spec.warn_pill_bg);
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "{} '{}' ?",
                            tr.guard_modal_del_quarantine_body, id
                        ))
                        .color(spec.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(orig_path.display().to_string())
                            .monospace()
                            .small()
                            .color(spec.text_muted),
                    );
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        let del_btn = egui::Button::new(
                            egui::RichText::new(tr.btn_delete).color(spec.err).strong(),
                        )
                        .fill(spec.err_pill_bg)
                        .stroke(egui::Stroke::new(1.0_f32, spec.err))
                        .rounding(egui::Rounding::same(6.0_f32));
                        if ui.add(del_btn).clicked() {
                            self.pending_delete_exec = Some(id);
                            self.pending_delete_quarantine = None;
                        }
                        if ui.add(secondary_outlined_button(tr.btn_cancel, spec)).clicked() {
                            self.pending_delete_quarantine = None;
                        }
                    });
                });
            if !open {
                self.pending_delete_quarantine = None;
            }
        }
    }

    fn render_scanner_fim(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<GuardWorkerMsg>,
    ) {
        let enabled = !self.busy;
        let busy = self.busy;
        let has_base = self.fim_baseline_count > 0;
        let fim_baseline_count = self.fim_baseline_count;
        let status_msg = self.status_msg.clone();
        let last_error = self.last_error.clone();

        let mut do_quick_scan = false;
        let mut do_dpkg_verify = false;
        let mut do_pick_dir = false;
        let mut do_custom_scan = false;
        let mut do_fim_local = false;
        let mut do_fim_sudo = false;
        let mut do_fim_verify = false;
        let mut do_fim_verify_sudo = false;
        let mut quarantine_req: Option<(PathBuf, String)> = None;

        ui.push_id("guard_scanner_fim_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        tr.guard_scanner_header,
                        |ui| {
                            trend_badge(ui, "Heuristique & dpkg -V", spec.info, spec.info_pill_bg);
                        },
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button("Scan Rapide Zones Sensibles", spec),
                                    )
                                    .clicked()
                                {
                                    do_quick_scan = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled,
                                        secondary_outlined_button(
                                            "Intégrité Paquets (dpkg -V)",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_dpkg_verify = true;
                                }
                            });

                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Dossier personnalisé :")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.custom_scan_dir)
                                        .desired_width(220.0),
                                );
                                if ui
                                    .add_enabled(
                                        enabled,
                                        secondary_outlined_button("Parcourir...", spec),
                                    )
                                    .clicked()
                                {
                                    do_pick_dir = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled,
                                        secondary_outlined_button("Scanner ce dossier", spec),
                                    )
                                    .clicked()
                                {
                                    do_custom_scan = true;
                                }
                            });
                        },
                    );

                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        &format!("{} ({})", tr.guard_fim_header, fim_baseline_count),
                        |ui| {
                            let (lbl, fg, bg) = if has_base {
                                ("ACTIVE", spec.ok, spec.ok_pill_bg)
                            } else {
                                ("VIDE", spec.warn, spec.warn_pill_bg)
                            };
                            trend_badge(ui, lbl, fg, bg);
                        },
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button(
                                            "Créer / MAJ Baseline (Rapide)",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_fim_local = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled,
                                        secondary_outlined_button(
                                            "Créer / MAJ Baseline Complète (Sudo)",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_fim_sudo = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled && has_base,
                                        secondary_outlined_button("Vérifier Intégrité", spec),
                                    )
                                    .clicked()
                                {
                                    do_fim_verify = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled && has_base,
                                        secondary_outlined_button(
                                            "Vérifier Intégrité (Sudo)",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_fim_verify_sudo = true;
                                }
                            });
                        },
                    );
                },
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Statut de l'analyse en direct",
                        |ui| {
                            let (pill_lbl, pill_fg, pill_bg) = if busy {
                                (tr.status_running, spec.warn, spec.warn_pill_bg)
                            } else if last_error.is_some() {
                                (tr.status_error, spec.err, spec.err_pill_bg)
                            } else {
                                (tr.status_ready, spec.ok, spec.ok_pill_bg)
                            };
                            trend_badge(ui, pill_lbl, pill_fg, pill_bg);
                        },
                        |ui| {
                            ui.label(egui::RichText::new(&status_msg).color(spec.text_primary));
                            if let Some(ref err) = last_error {
                                ui.add_space(4.0);
                                ui.colored_label(spec.err, err);
                            }
                            if busy {
                                ui.add_space(6.0);
                                ui.add(egui::ProgressBar::new(0.5_f32).animate(true));
                            }
                        },
                    );

                    ui.add_space(8.0);

                    if let Some(ref res) = self.malware_result {
                        studio_card(
                            ui,
                            spec,
                            &format!(
                                "Détections Malware ({} fichier(s) inspecté(s))",
                                res.files_scanned
                            ),
                            |_| {},
                            |ui| {
                                if res.findings.is_empty() {
                                    bento_card(ui, spec, "", None, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            status_pill(ui, "SAIN", spec.ok, spec.ok_pill_bg);
                                            ui.colored_label(
                                                spec.ok,
                                                format!(
                                                    "Aucune menace détectée sur {} fichier(s) inspecté(s).",
                                                    res.files_scanned
                                                ),
                                            );
                                        });
                                    });
                                } else {
                                    egui::ScrollArea::vertical()
                                        .id_salt("guard_malware_scroll")
                                        .max_height(300.0)
                                        .auto_shrink([false, true])
                                        .show_rows(ui, 92.0, res.findings.len(), |ui, range| {
                                            for idx in range {
                                                let f = &res.findings[idx];
                                                bento_card(ui, spec, "", None, |ui| {
                                                    let (col, pill_bg) = match f.level {
                                                        ThreatLevel::Critical => {
                                                            (spec.err, spec.err_pill_bg)
                                                        }
                                                        ThreatLevel::High | ThreatLevel::Medium => {
                                                            (spec.warn, spec.warn_pill_bg)
                                                        }
                                                    };
                                                    ui.horizontal_wrapped(|ui| {
                                                        status_pill(
                                                            ui,
                                                            f.level.label(),
                                                            col,
                                                            pill_bg,
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(&f.rule_id)
                                                                .strong()
                                                                .color(spec.text_primary),
                                                        );
                                                        ui.label(
                                                            egui::RichText::new("—")
                                                                .color(spec.text_muted),
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(&f.reason)
                                                                .color(spec.text_primary),
                                                        );
                                                    });
                                                    ui.label(
                                                        egui::RichText::new(
                                                            f.path.display().to_string(),
                                                        )
                                                        .monospace()
                                                        .small()
                                                        .color(spec.text_muted),
                                                    );
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "SHA-256 : {}",
                                                            f.sha256
                                                        ))
                                                        .small()
                                                        .color(spec.text_muted),
                                                    );
                                                    if self.quarantined_paths.contains(&f.path) {
                                                        status_pill(
                                                            ui,
                                                            "EN QUARANTAINE",
                                                            spec.info,
                                                            spec.info_pill_bg,
                                                        );
                                                    } else if ui
                                                        .add_enabled(
                                                            !busy,
                                                            secondary_outlined_button(
                                                                "Mettre en quarantaine (0000)",
                                                                spec,
                                                            ),
                                                        )
                                                        .clicked()
                                                    {
                                                        quarantine_req = Some((
                                                            f.path.clone(),
                                                            f.reason.clone(),
                                                        ));
                                                    }
                                                });
                                                ui.add_space(4.0);
                                            }
                                        });
                                }
                            },
                        );
                        ui.add_space(8.0);
                    }

                    if let Some(ref dpkg_list) = self.dpkg_findings {
                        studio_card(
                            ui,
                            spec,
                            &format!(
                                "Divergences dpkg -V hors configuration ({})",
                                dpkg_list.len()
                            ),
                            |_| {},
                            |ui| {
                                if dpkg_list.is_empty() {
                                    ui.colored_label(
                                        spec.ok,
                                        "Tous les binaires DEB correspondent à leurs empreintes d'origine.",
                                    );
                                } else {
                                    let row_h = ui
                                        .text_style_height(&egui::TextStyle::Monospace)
                                        .max(16.0)
                                        + 2.0;
                                    egui::ScrollArea::vertical()
                                        .id_salt("guard_dpkg_scroll")
                                        .max_height(220.0)
                                        .auto_shrink([false, true])
                                        .show_rows(ui, row_h, dpkg_list.len(), |ui, range| {
                                            for idx in range {
                                                let d = &dpkg_list[idx];
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.label(
                                                        egui::RichText::new(&d.flags)
                                                            .monospace()
                                                            .color(spec.warn),
                                                    );
                                                    ui.label(
                                                        egui::RichText::new(&d.path)
                                                            .monospace()
                                                            .color(spec.text_primary),
                                                    );
                                                });
                                            }
                                        });
                                }
                            },
                        );
                        ui.add_space(8.0);
                    }

                    if fim_baseline_count == 0 {
                        studio_card(
                            ui,
                            spec,
                            "File Integrity Monitoring (FIM — inspiration AIDE / Rkhunter)",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Aucune baseline enregistrée. Cliquez sur 'Créer / MAJ Baseline' pour mémoriser dans SQLite les empreintes SHA-256, inodes et permissions des binaires critiques (/usr/bin, /usr/sbin, /etc/pam.d, /etc/sudoers.d).")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                    } else if let Some(ref rep) = self.fim_verify_report {
                        let cards = [
                            ("Fichiers intacts", rep.intact_count.to_string()),
                            ("SHA-256 modifiés", rep.modified_hash_count.to_string()),
                            ("Permissions modifiées", rep.modified_mode_count.to_string()),
                            (
                                "Manquants / Ajoutés",
                                format!("{} / {}", rep.missing_count, rep.added_count),
                            ),
                        ];
                        responsive_card_grid(ui, spec, 160.0, 8.0, cards.len(), |ui, idx| {
                            let (title, val) = &cards[idx];
                            ui.label(egui::RichText::new(*title).small().color(spec.text_muted));
                            ui.label(
                                egui::RichText::new(val)
                                    .size(18.0)
                                    .monospace()
                                    .strong()
                                    .color(spec.accent_primary),
                            );
                        });

                        let intact_ratio = if rep.baseline_count > 0 {
                            (rep.intact_count as f32) / (rep.baseline_count as f32)
                        } else {
                            1.0_f32
                        };
                        let fim_bar_col = if rep.changes.is_empty() {
                            spec.ok
                        } else if rep.modified_hash_count > 0 || rep.missing_count > 0 {
                            spec.err
                        } else {
                            spec.warn
                        };
                        ui.add_space(6.0);
                        studio_card(
                            ui,
                            spec,
                            "Couverture d'intégrité FIM",
                            |ui| {
                                trend_badge(
                                    ui,
                                    &format!("{:.0}%", intact_ratio * 100.0),
                                    fim_bar_col,
                                    if rep.changes.is_empty() {
                                        spec.ok_pill_bg
                                    } else if rep.modified_hash_count > 0 || rep.missing_count > 0 {
                                        spec.err_pill_bg
                                    } else {
                                        spec.warn_pill_bg
                                    },
                                );
                            },
                            |ui| {
                                horizontal_metric_bar(
                                    ui,
                                    "Fichiers intacts / Baseline",
                                    intact_ratio,
                                    &format!("{} / {}", rep.intact_count, rep.baseline_count),
                                    fim_bar_col,
                                );
                            },
                        );
                        ui.add_space(6.0);

                        if rep.changes.is_empty() {
                            bento_card(ui, spec, "", None, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    status_pill(ui, "CONFORME", spec.ok, spec.ok_pill_bg);
                                    ui.colored_label(
                                        spec.ok,
                                        format!(
                                            "Intégrité 100 % conforme : les {} fichiers de la baseline sont intacts.",
                                            rep.intact_count
                                        ),
                                    );
                                });
                            });
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("guard_fim_scroll")
                                .max_height(320.0)
                                .auto_shrink([false, true])
                                .show_rows(ui, 64.0, rep.changes.len(), |ui, range| {
                                    for idx in range {
                                        let ch = &rep.changes[idx];
                                        let (col, pill_bg) = match ch.kind {
                                            FimChangeKind::ModifiedHash
                                            | FimChangeKind::Missing
                                            | FimChangeKind::ModifiedOwner => {
                                                (spec.err, spec.err_pill_bg)
                                            }
                                            FimChangeKind::ModifiedMode
                                            | FimChangeKind::ModifiedInode
                                            | FimChangeKind::Added => {
                                                (spec.warn, spec.warn_pill_bg)
                                            }
                                            FimChangeKind::Unreadable => {
                                                (spec.info, spec.info_pill_bg)
                                            }
                                        };
                                        bento_card(ui, spec, "", None, |ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                status_pill(ui, ch.kind.label(), col, pill_bg);
                                                ui.label(
                                                    egui::RichText::new(&ch.file_path)
                                                        .monospace()
                                                        .color(spec.text_primary),
                                                );
                                            });
                                            ui.label(
                                                egui::RichText::new(&ch.detail)
                                                    .small()
                                                    .color(spec.text_muted),
                                            );
                                        });
                                        ui.add_space(4.0);
                                    }
                                });
                        }
                    } else {
                        studio_card(
                            ui,
                            spec,
                            &format!(
                                "Baseline FIM active : {} fichier(s) surveillé(s) dans SQLite",
                                fim_baseline_count
                            ),
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Cliquez sur 'Vérifier Intégrité' pour détecter toute altération silencieuse (modification d'octet SHA-256, changement chmod ou suppression).")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                    }
                },
            );
        });

        if do_quick_scan {
            self.busy = true;
            self.status_msg =
                "Scan heuristique & signatures (/tmp, /dev/shm, autostart, Téléchargements)..."
                    .to_string();
            let roots = default_quick_scan_roots();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-malware-scan".to_string())
                .spawn(move || {
                    let res = scan_paths(&roots);
                    let _ = tx_c.send(GuardWorkerMsg::MalwareScanDone(Box::new(res)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur lancement scan : {}", e));
            }
        }

        if do_dpkg_verify {
            self.busy = true;
            self.status_msg = "Vérification d'intégrité des paquets DEB (dpkg -V)...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-dpkg-verify".to_string())
                .spawn(move || {
                    let res = check_dpkg_integrity();
                    let _ = tx_c.send(GuardWorkerMsg::DpkgIntegrityDone(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur lancement dpkg -V : {}", e));
            }
        }

        if do_pick_dir {
            let init = self.custom_scan_dir.clone();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-guard-pick".to_string())
                .spawn(move || {
                    let _ = tx_c.send(GuardWorkerMsg::PickedDir(pick_directory_native(&init)));
                })
            {
                self.last_error = Some(format!("Erreur sélecteur dossier : {}", e));
            }
        }

        if do_custom_scan {
            self.busy = true;
            let root = PathBuf::from(&self.custom_scan_dir);
            self.status_msg = format!("Scan heuristique en cours sur {}...", root.display());
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-malware-dir".to_string())
                .spawn(move || {
                    let res = scan_paths(&[root]);
                    let _ = tx_c.send(GuardWorkerMsg::MalwareScanDone(Box::new(res)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur lancement scan : {}", e));
            }
        }

        if do_fim_local {
            self.busy = true;
            self.status_msg =
                "Création de la baseline FIM locale (SHA-256 + inode + mode)...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-fim-local".to_string())
                .spawn(move || {
                    let paths = default_fim_paths();
                    let snap = snapshot_paths_local_detailed(&paths);
                    let db = HistoryStore::default_path();
                    let res = save_baseline(&db, &snap.entries).map(|n| {
                        (
                            n,
                            format!(
                                "Baseline FIM enregistrée dans SQLite : {} fichier(s) système surveillé(s).",
                                n
                            ),
                        )
                    });
                    let _ = tx_c.send(GuardWorkerMsg::FimBaselineUpdated(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur baseline FIM : {}", e));
            }
        }

        if do_fim_sudo {
            self.busy = true;
            self.status_msg =
                "Calcul privilégié de la baseline FIM (/usr/bin, /etc/pam.d, /etc/sudoers.d)..."
                    .to_string();
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-fim-sudo".to_string())
                .spawn(move || {
                    let paths: Vec<String> = default_fim_paths()
                        .into_iter()
                        .map(|p| p.to_string_lossy().to_string())
                        .collect();
                    let res = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            match guard.run_priv_action(PrivAction::VerifyFileBaseline { paths }) {
                                Ok(r) if r.ok => {
                                    let entries = parse_privd_fim_entries(&r.details);
                                    let db = HistoryStore::default_path();
                                    save_baseline(&db, &entries).map(|n| {
                                        (
                                            n,
                                            format!(
                                                "Baseline FIM Sudo enregistrée : {} fichier(s) critique(s).",
                                                n
                                            ),
                                        )
                                    })
                                }
                                Ok(r) => Err(r
                                    .error
                                    .unwrap_or_else(|| "Échec calcul baseline Sudo".to_string())),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let _ = tx_c.send(GuardWorkerMsg::FimBaselineUpdated(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur baseline FIM Sudo : {}", e));
            }
        }

        if do_fim_verify {
            self.busy = true;
            self.status_msg =
                "Comparaison SHA-256 / permissions / inodes contre la baseline SQLite...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-fim-verify".to_string())
                .spawn(move || {
                    let db = HistoryStore::default_path();
                    let res = load_baseline(&db).map(|baseline| {
                        let mut paths: Vec<PathBuf> = baseline
                            .iter()
                            .map(|e| PathBuf::from(&e.file_path))
                            .collect();
                        for extra in default_fim_paths() {
                            if !paths.contains(&extra) {
                                paths.push(extra);
                            }
                        }
                        let snap = snapshot_paths_local_detailed(&paths);
                        Box::new(compare_baseline_with_unreadable(
                            &baseline,
                            &snap.entries,
                            &snap.unreadable_paths,
                        ))
                    });
                    let _ = tx_c.send(GuardWorkerMsg::FimVerified(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur vérification FIM : {}", e));
            }
        }

        if do_fim_verify_sudo {
            self.busy = true;
            self.status_msg = "Vérification FIM privilégiée en cours...".to_string();
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-fim-verify-sudo".to_string())
                .spawn(move || {
                    let db = HistoryStore::default_path();
                    let res = load_baseline(&db).and_then(|baseline| {
                        let mut paths: Vec<String> =
                            baseline.iter().map(|e| e.file_path.clone()).collect();
                        for extra in default_fim_paths() {
                            let s = extra.to_string_lossy().to_string();
                            if !paths.contains(&s) {
                                paths.push(s);
                            }
                        }
                        match client_arc.lock() {
                            Ok(mut guard) => {
                                guard.set_policy(elevation_policy);
                                match guard
                                    .run_priv_action(PrivAction::VerifyFileBaseline { paths })
                                {
                                    Ok(r) if r.ok => {
                                        let current = parse_privd_fim_entries(&r.details);
                                        Ok(Box::new(compare_baseline(&baseline, &current)))
                                    }
                                    Ok(r) => Err(r
                                        .error
                                        .unwrap_or_else(|| "Échec vérification FIM Sudo".to_string())),
                                    Err(e) => Err(e.to_string()),
                                }
                            }
                            Err(_) => Err("Verrou IPC indisponible".to_string()),
                        }
                    });
                    let _ = tx_c.send(GuardWorkerMsg::FimVerified(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur vérification FIM Sudo : {}", e));
            }
        }

        if let Some((path, reason)) = quarantine_req {
            self.busy = true;
            self.status_msg = format!("Mise en quarantaine de {}...", path.display());
            let qdir = default_quarantine_dir();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-quarantine-add".to_string())
                .spawn(move || {
                    let result = quarantine_user_file(&path, &qdir, &reason, true)
                        .map(|item| format!("Fichier isolé en quarantaine (0000) : {}", item.id));
                    let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                        collect_guard_state_bg();
                    let _ = tx_c.send(GuardWorkerMsg::ActionDone {
                        result,
                        quarantine_items,
                        recovery_records,
                        fim_baseline_count,
                        privacy_rules,
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur mise en quarantaine : {}", e));
            }
        }
    }

    fn render_persistence_cargo(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        tx: &Sender<GuardWorkerMsg>,
    ) {
        let enabled = !self.busy;
        let busy = self.busy;
        let pers_count = self.persistence_entries.len();
        let pers_alerts = self
            .persistence_entries
            .iter()
            .filter(|e| e.risk != PersistenceRisk::Normal)
            .count();

        let mut do_persistence_scan = false;
        let mut do_pick_cargo_dir = false;
        let mut do_cargo_scan = false;
        let persistence_only_alerts_val = self.persistence_only_alerts;

        ui.push_id("guard_persistence_cargo_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        &format!("{} ({})", tr.guard_persistence_header, pers_count),
                        |ui| {
                            if pers_alerts > 0 {
                                trend_badge(
                                    ui,
                                    &format!("{} alerte(s)", pers_alerts),
                                    spec.warn,
                                    spec.warn_pill_bg,
                                );
                            } else {
                                trend_badge(ui, "Autostart / Cron / SSH", spec.info, spec.info_pill_bg);
                            }
                        },
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button("Auditer la persistance", spec),
                                    )
                                    .clicked()
                                {
                                    do_persistence_scan = true;
                                }
                            });
                            ui.add_space(6.0);
                            ui.checkbox(
                                &mut self.persistence_only_alerts,
                                egui::RichText::new("Afficher uniquement SUSPECT / ATTENTION")
                                    .color(spec.text_primary),
                            );
                        },
                    );

                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        tr.guard_cargo_header,
                        |ui| {
                            trend_badge(ui, "RustSec hors-ligne", spec.info, spec.info_pill_bg);
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new("Dossier projets Rust :")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.horizontal_wrapped(|ui| {
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.cargo_scan_dir)
                                        .desired_width(220.0),
                                );
                                if ui
                                    .add_enabled(
                                        enabled,
                                        secondary_outlined_button("Parcourir...", spec),
                                    )
                                    .clicked()
                                {
                                    do_pick_cargo_dir = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button("Scanner les Cargo.lock", spec),
                                    )
                                    .clicked()
                                {
                                    do_cargo_scan = true;
                                }
                            });

                            if let Some(ref summary) = self.cargo_audit_summary {
                                ui.add_space(8.0);
                                let cards = [
                                    ("Projets Cargo.lock", summary.total_projects.to_string()),
                                    ("Crates recensées", summary.total_packages.to_string()),
                                    ("Avis sécurité / maint.", summary.total_advisories.to_string()),
                                    ("Doublons de versions", summary.total_duplicates.to_string()),
                                ];
                                responsive_card_grid(ui, spec, 130.0, 8.0, cards.len(), |ui, idx| {
                                    let (title, val) = &cards[idx];
                                    ui.label(
                                        egui::RichText::new(*title).small().color(spec.text_muted),
                                    );
                                    ui.label(
                                        egui::RichText::new(val)
                                            .size(18.0)
                                            .monospace()
                                            .strong()
                                            .color(spec.accent_primary),
                                    );
                                });
                                if summary.cargo_audit_cli_available {
                                    ui.add_space(4.0);
                                    ui.label(
                                        egui::RichText::new("Info : binaire externe 'cargo-audit' détecté sur ce système pour audits RustSec en ligne.")
                                            .small()
                                            .color(spec.text_muted),
                                    );
                                }
                            }
                        },
                    );
                },
                |ui| {
                    let filtered_indices: Vec<usize> = self
                        .persistence_entries
                        .iter()
                        .enumerate()
                        .filter(|(_, e)| {
                            !persistence_only_alerts_val || e.risk != PersistenceRisk::Normal
                        })
                        .map(|(i, _)| i)
                        .collect();

                    studio_card(
                        ui,
                        spec,
                        &format!(
                            "{} ({} affichée(s))",
                            tr.guard_persistence_header,
                            filtered_indices.len()
                        ),
                        |_| {},
                        |ui| {
                            if filtered_indices.is_empty() {
                                ui.label(
                                    egui::RichText::new(if self.persistence_entries.is_empty() {
                                        "Lancez « Auditer la persistance » pour inspecter autostart, cron, systemd, SSH et ld.so.preload."
                                    } else {
                                        "Aucune entrée SUSPECT ou ATTENTION détectée."
                                    })
                                    .small()
                                    .color(spec.text_muted),
                                );
                            } else {
                                egui::ScrollArea::vertical()
                                    .id_salt("guard_persistence_scroll")
                                    .max_height(320.0)
                                    .auto_shrink([false, true])
                                    .show_rows(ui, 96.0, filtered_indices.len(), |ui, range| {
                                        for pos in range {
                                            let e =
                                                &self.persistence_entries[filtered_indices[pos]];
                                            bento_card(ui, spec, "", None, |ui| {
                                                let (col, pill_bg) = match e.risk {
                                                    PersistenceRisk::Suspect => {
                                                        (spec.err, spec.err_pill_bg)
                                                    }
                                                    PersistenceRisk::Attention => {
                                                        (spec.warn, spec.warn_pill_bg)
                                                    }
                                                    PersistenceRisk::Normal => {
                                                        (spec.ok, spec.ok_pill_bg)
                                                    }
                                                };
                                                ui.horizontal_wrapped(|ui| {
                                                    status_pill(ui, e.risk.label(), col, pill_bg);
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "{} — {}",
                                                            e.kind, e.name
                                                        ))
                                                        .strong()
                                                        .color(spec.text_primary),
                                                    );
                                                });
                                                ui.label(
                                                    egui::RichText::new(&e.reason)
                                                        .small()
                                                        .color(spec.text_muted),
                                                );
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "Chemin : {}",
                                                        e.path.display()
                                                    ))
                                                    .monospace()
                                                    .small()
                                                    .color(spec.text_muted),
                                                );
                                                if !e.command_preview.is_empty() {
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "Exec : {}",
                                                            e.command_preview
                                                        ))
                                                        .monospace()
                                                        .small()
                                                        .color(spec.text_muted),
                                                    );
                                                }
                                            });
                                            ui.add_space(4.0);
                                        }
                                    });
                            }
                        },
                    );

                    ui.add_space(8.0);

                    if let Some(ref summary) = self.cargo_audit_summary {
                        studio_card(
                            ui,
                            spec,
                            &format!("{} ({} projet(s))", tr.guard_cargo_header, summary.projects.len()),
                            |_| {},
                            |ui| {
                                if summary.projects.is_empty() {
                                    ui.label(
                                        egui::RichText::new("Aucun fichier Cargo.lock trouvé dans ce répertoire (profondeur max 5).")
                                            .small()
                                            .color(spec.text_muted),
                                    );
                                } else {
                                    for proj in &summary.projects {
                                        bento_card(ui, spec, "", None, |ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    egui::RichText::new(&proj.project_name)
                                                        .strong()
                                                        .color(spec.text_primary),
                                                );
                                                status_pill(
                                                    ui,
                                                    &format!("{} crates", proj.total_packages),
                                                    spec.info,
                                                    spec.info_pill_bg,
                                                );
                                                if proj.advisories.is_empty() {
                                                    status_pill(
                                                        ui,
                                                        "0 avis",
                                                        spec.ok,
                                                        spec.ok_pill_bg,
                                                    );
                                                } else {
                                                    status_pill(
                                                        ui,
                                                        &format!("{} avis", proj.advisories.len()),
                                                        spec.err,
                                                        spec.err_pill_bg,
                                                    );
                                                }
                                                if proj.duplicates.is_empty() {
                                                    status_pill(
                                                        ui,
                                                        "0 doublon",
                                                        spec.text_muted,
                                                        spec.card_elevated_bg,
                                                    );
                                                } else {
                                                    status_pill(
                                                        ui,
                                                        &format!(
                                                            "{} doublons",
                                                            proj.duplicates.len()
                                                        ),
                                                        spec.warn,
                                                        spec.warn_pill_bg,
                                                    );
                                                }
                                                if proj.git_sources > 0 {
                                                    status_pill(
                                                        ui,
                                                        &format!("{} git+", proj.git_sources),
                                                        spec.warn,
                                                        spec.warn_pill_bg,
                                                    );
                                                }
                                            });
                                            ui.label(
                                                egui::RichText::new(
                                                    proj.lock_path.display().to_string(),
                                                )
                                                .monospace()
                                                .small()
                                                .color(spec.text_muted),
                                            );

                                            if proj.advisories.is_empty() {
                                                ui.colored_label(
                                                    spec.ok,
                                                    "Aucun avis de sécurité critique hors-ligne détecté.",
                                                );
                                            } else {
                                                for adv in &proj.advisories {
                                                    let (col, pill_bg) = match adv.severity {
                                                        AdvisorySeverity::Critical
                                                        | AdvisorySeverity::High => {
                                                            (spec.err, spec.err_pill_bg)
                                                        }
                                                        AdvisorySeverity::Medium
                                                        | AdvisorySeverity::Unmaintained => {
                                                            (spec.warn, spec.warn_pill_bg)
                                                        }
                                                    };
                                                    ui.horizontal_wrapped(|ui| {
                                                        status_pill(
                                                            ui,
                                                            &format!(
                                                                "{} {}",
                                                                adv.severity.label(),
                                                                adv.advisory_id
                                                            ),
                                                            col,
                                                            pill_bg,
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(format!(
                                                                "{} {}",
                                                                adv.crate_name,
                                                                adv.installed_version
                                                            ))
                                                            .strong()
                                                            .color(spec.text_primary),
                                                        );
                                                        ui.label(
                                                            egui::RichText::new(format!(
                                                                "-> {}",
                                                                adv.fixed_in
                                                            ))
                                                            .small()
                                                            .color(spec.text_muted),
                                                        );
                                                    });
                                                    ui.label(
                                                        egui::RichText::new(&adv.summary)
                                                            .small()
                                                            .color(spec.text_muted),
                                                    );
                                                }
                                            }

                                            if !proj.duplicates.is_empty() {
                                                egui::CollapsingHeader::new(
                                                    egui::RichText::new(format!(
                                                        "Doublons de versions ({})",
                                                        proj.duplicates.len()
                                                    ))
                                                    .color(spec.text_primary),
                                                )
                                                .id_salt(&proj.lock_path)
                                                .default_open(false)
                                                .show(ui, |ui| {
                                                    for d in proj.duplicates.iter().take(25) {
                                                        ui.label(
                                                            egui::RichText::new(format!(
                                                                "{} : {}",
                                                                d.crate_name,
                                                                d.versions.join(", ")
                                                            ))
                                                            .monospace()
                                                            .small()
                                                            .color(spec.text_muted),
                                                        );
                                                    }
                                                });
                                            }
                                        });
                                        ui.add_space(4.0);
                                    }
                                }
                            },
                        );
                    } else {
                        studio_card(
                            ui,
                            spec,
                            "Scanner local Cargo.lock (inspiration cargo-audit / RustSec)",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Détecte automatiquement vos projets Rust, vérifie les avis de sécurité majeurs hors-ligne (chrono, time, regex, h2, hyper, rustls, openssl, atty, crates non maintenues) et repère les doublons de versions dans vos binaires.")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                    }
                },
            );
        });

        let _ = busy;

        if do_persistence_scan {
            self.busy = true;
            self.status_msg =
                "Inspection autostart, cron, systemd, SSH et ld.so.preload...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-persistence".to_string())
                .spawn(move || {
                    let list = scan_persistence();
                    let _ = tx_c.send(GuardWorkerMsg::PersistenceDone(list));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur audit persistance : {}", e));
            }
        }

        if do_pick_cargo_dir {
            let init = self.cargo_scan_dir.clone();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-cargo-pick".to_string())
                .spawn(move || {
                    let _ =
                        tx_c.send(GuardWorkerMsg::PickedCargoDir(pick_directory_native(&init)));
                })
            {
                self.last_error = Some(format!("Erreur sélecteur dossier : {}", e));
            }
        }

        if do_cargo_scan {
            self.busy = true;
            let dir = PathBuf::from(&self.cargo_scan_dir);
            self.status_msg = format!("Audit des Cargo.lock sous {}...", dir.display());
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-cargo-audit".to_string())
                .spawn(move || {
                    let summary = discover_and_audit_cargo_locks(&dir);
                    let _ = tx_c.send(GuardWorkerMsg::CargoAuditDone(Box::new(summary)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur audit Cargo.lock : {}", e));
            }
        }
    }

    fn render_quarantine(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tx: &Sender<GuardWorkerMsg>,
    ) {
        let busy = self.busy;
        let qdir = default_quarantine_dir();
        let items_count = self.quarantine_items.len();

        let mut do_refresh = false;
        let mut restore_id: Option<String> = None;
        let mut delete_req: Option<(String, PathBuf)> = None;

        ui.push_id("guard_quarantine_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Quarantaine sécurisée (chmod 0000)",
                        |ui| {
                            let (lbl, fg, bg) = if items_count == 0 {
                                ("VIDE", spec.ok, spec.ok_pill_bg)
                            } else {
                                (
                                    "ACTIF",
                                    spec.warn,
                                    spec.warn_pill_bg,
                                )
                            };
                            trend_badge(ui, lbl, fg, bg);
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new(format!("Éléments isolés : {}", items_count))
                                    .strong()
                                    .color(spec.text_primary),
                            );
                            ui.label(
                                egui::RichText::new(format!("Dossier : {}", qdir.display()))
                                    .monospace()
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                egui::RichText::new("Les fichiers mis en quarantaine sont neutralisés (permissions 0000) et peuvent être restaurés en 1 clic vers leur chemin d'origine ou supprimés définitivement après confirmation.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(8.0);
                            if ui
                                .add_enabled(!busy, secondary_outlined_button("Rafraîchir", spec))
                                .clicked()
                            {
                                do_refresh = true;
                            }
                        },
                    );
                },
                |ui| {
                    if self.quarantine_items.is_empty() {
                        studio_card(
                            ui,
                            spec,
                            "Éléments en quarantaine",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Aucun fichier actuellement en quarantaine.")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                        return;
                    }

                    egui::ScrollArea::vertical()
                        .id_salt("guard_quarantine_scroll")
                        .auto_shrink([false, false])
                        .show_rows(ui, 120.0, self.quarantine_items.len(), |ui, range| {
                            for idx in range {
                                let item = &self.quarantine_items[idx];
                                bento_card(ui, spec, "", None, |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        status_pill(ui, "0000", spec.info, spec.info_pill_bg);
                                        ui.label(
                                            egui::RichText::new(&item.id)
                                                .strong()
                                                .color(spec.text_primary),
                                        );
                                        ui.label(
                                            egui::RichText::new(
                                                &item.quarantined_at
                                                    [..item.quarantined_at.len().min(19)],
                                            )
                                            .small()
                                            .color(spec.text_muted),
                                        );
                                        ui.label(
                                            egui::RichText::new(&item.reason)
                                                .color(spec.text_primary),
                                        );
                                    });
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "Origine : {}",
                                            item.original_path.display()
                                        ))
                                        .monospace()
                                        .small()
                                        .color(spec.text_muted),
                                    );
                                    ui.label(
                                        egui::RichText::new(format!("SHA-256 : {}", item.sha256))
                                            .small()
                                            .color(spec.text_muted),
                                    );
                                    ui.add_space(4.0);
                                    ui.horizontal(|ui| {
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                primary_coral_button("Restaurer (1 clic)", spec),
                                            )
                                            .clicked()
                                        {
                                            restore_id = Some(item.id.clone());
                                        }
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                secondary_outlined_button(
                                                    "Supprimer définitivement",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            delete_req = Some((
                                                item.id.clone(),
                                                item.original_path.clone(),
                                            ));
                                        }
                                    });
                                });
                                ui.add_space(4.0);
                            }
                        });
                },
            );
        });

        if do_refresh {
            self.request_refresh_state(tx);
        }
        if let Some((id, orig_path)) = delete_req {
            self.pending_delete_quarantine = Some((id, orig_path));
        }

        if let Some(id) = restore_id {
            self.busy = true;
            let qdir = default_quarantine_dir();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-quarantine-restore".to_string())
                .spawn(move || {
                    let result = restore_quarantined_item(&qdir, &id, true)
                        .map(|p| format!("Fichier restauré vers {}", p.display()));
                    let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                        collect_guard_state_bg();
                    let _ = tx_c.send(GuardWorkerMsg::ActionDone {
                        result,
                        quarantine_items,
                        recovery_records,
                        fim_baseline_count,
                        privacy_rules,
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur restauration quarantaine : {}", e));
            }
        }
        if let Some(id) = self.pending_delete_exec.take() {
            if !self.busy {
                self.busy = true;
                let qdir = default_quarantine_dir();
                let tx_c = tx.clone();
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-quarantine-del".to_string())
                    .spawn(move || {
                        let result = delete_quarantined_item_with_db(&qdir, &id, true)
                            .map(|()| format!("Fichier {} supprimé définitivement.", id));
                        let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                            collect_guard_state_bg();
                        let _ = tx_c.send(GuardWorkerMsg::ActionDone {
                            result,
                            quarantine_items,
                            recovery_records,
                            fim_baseline_count,
                            privacy_rules,
                        });
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur suppression quarantaine : {}", e));
                }
            }
        }
    }

    fn render_privacy_recovery(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<GuardWorkerMsg>,
    ) {
        let busy = self.busy;
        let protected_count = self.privacy_rules.iter().filter(|r| r.protected).count();
        let total_rules = self.privacy_rules.len();
        let pending_recovery_count = self.recovery_records.iter().filter(|r| !r.restored).count();

        let mut do_refresh = false;
        let mut toggle_user: Option<(String, bool)> = None;
        let mut toggle_service: Option<(String, bool)> = None;
        let mut recover_item: Option<RecoveryRecord> = None;
        let recovery_only_pending_val = self.recovery_only_pending;

        ui.push_id("guard_privacy_recovery_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Privacy Shield Linux",
                        |ui| {
                            trend_badge(
                                ui,
                                &format!("{}/{} protégé(s)", protected_count, total_rules),
                                if protected_count == total_rules && total_rules > 0 {
                                    spec.ok
                                } else {
                                    spec.warn
                                },
                                if protected_count == total_rules && total_rules > 0 {
                                    spec.ok_pill_bg
                                } else {
                                    spec.warn_pill_bg
                                },
                            );
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new("Durcissement 100 % réversible de la télémétrie utilisateur et des services système.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            if ui
                                .add_enabled(!busy, secondary_outlined_button("Rafraîchir l'état", spec))
                                .clicked()
                            {
                                do_refresh = true;
                            }
                        },
                    );

                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        "Recovery Centre (SQLite)",
                        |ui| {
                            trend_badge(
                                ui,
                                &format!("{} en attente", pending_recovery_count),
                                spec.info,
                                spec.info_pill_bg,
                            );
                        },
                        |ui| {
                            ui.checkbox(
                                &mut self.recovery_only_pending,
                                egui::RichText::new("Afficher uniquement les actions non restaurées")
                                    .color(spec.text_primary),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new("Chaque modification (services, autostart, Privacy Shield, dépôts APT, quarantaine) est journalisée pour restauration en 1 clic.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                        },
                    );
                },
                |ui| {
                    ui.label(
                        egui::RichText::new(
                            "Privacy Shield Linux (Durcissement 100 % réversible)",
                        )
                        .strong()
                        .color(spec.text_primary),
                    );
                    ui.add_space(6.0);

                    let rules_snapshot = self.privacy_rules.clone();
                    responsive_card_grid(ui, spec, 260.0, 8.0, rules_snapshot.len(), |ui, idx| {
                        let r = &rules_snapshot[idx];
                        ui.horizontal_wrapped(|ui| {
                            if r.protected {
                                status_pill(ui, "PROTÉGÉ", spec.ok, spec.ok_pill_bg);
                            } else {
                                status_pill(ui, "EXPOSÉ", spec.warn, spec.warn_pill_bg);
                            }
                            if r.requires_root {
                                status_pill(ui, "SUDO", spec.warn, spec.warn_pill_bg);
                            }
                        });
                        ui.label(egui::RichText::new(&r.title).strong().color(spec.text_primary));
                        ui.label(
                            egui::RichText::new(&r.description)
                                .small()
                                .color(spec.text_muted),
                        );
                        ui.label(egui::RichText::new(&r.detail).small().color(spec.text_muted));
                        ui.add_space(4.0);
                        let btn_lbl = if r.protected {
                            "Annuler / Réactiver"
                        } else {
                            "Activer la protection"
                        };
                        let btn = if r.protected {
                            secondary_outlined_button(btn_lbl, spec)
                        } else {
                            primary_coral_button(btn_lbl, spec)
                        };
                        if ui.add_enabled(!busy, btn).clicked() {
                            if let Some(ref unit) = r.service_unit {
                                toggle_service = Some((unit.clone(), !r.protected));
                            } else if !r.requires_root {
                                toggle_user = Some((r.id.clone(), !r.protected));
                            } else {
                                self.last_error = Some(format!(
                                    "Unité systemd manquante pour la règle '{}'.",
                                    r.id
                                ));
                            }
                        }
                    });

                    ui.separator();
                    ui.label(
                        egui::RichText::new("Recovery Centre — Journal de Restauration (SQLite)")
                            .strong()
                            .color(spec.text_primary),
                    );
                    ui.add_space(4.0);

                    let visible_recs: Vec<&RecoveryRecord> = self
                        .recovery_records
                        .iter()
                        .filter(|rec| !recovery_only_pending_val || !rec.restored)
                        .collect();

                    if visible_recs.is_empty() {
                        ui.label(
                            egui::RichText::new(
                                "Aucune modification enregistrée dans le Recovery Centre.",
                            )
                            .small()
                            .color(spec.text_muted),
                        );
                    } else {
                        for rec in visible_recs {
                            bento_card(ui, spec, "", None, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(&rec.domain)
                                            .strong()
                                            .color(spec.text_primary),
                                    );
                                    ui.label(
                                        egui::RichText::new(
                                            &rec.created_at[..rec.created_at.len().min(19)],
                                        )
                                        .small()
                                        .color(spec.text_muted),
                                    );
                                    if rec.restored {
                                        status_pill(ui, "RESTAURÉ", spec.ok, spec.ok_pill_bg);
                                    } else if rec.reversible
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                secondary_outlined_button("Restaurer", spec),
                                            )
                                            .clicked()
                                    {
                                        recover_item = Some(rec.clone());
                                    }
                                });
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Cible : {} ({} -> {})",
                                        rec.target, rec.previous_state, rec.new_state
                                    ))
                                    .small()
                                    .color(spec.text_muted),
                                );
                            });
                            ui.add_space(4.0);
                        }
                    }
                },
            );
        });

        if do_refresh {
            self.request_refresh_state(tx);
        }

        if let Some((rule_id, enable)) = toggle_user {
            self.busy = true;
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-privacy-user".to_string())
                .spawn(move || {
                    let result = toggle_user_privacy_rule(&rule_id, enable, true);
                    let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                        collect_guard_state_bg();
                    let _ = tx_c.send(GuardWorkerMsg::ActionDone {
                        result,
                        quarantine_items,
                        recovery_records,
                        fim_baseline_count,
                        privacy_rules,
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur Privacy Shield : {}", e));
            }
        }

        if let Some((unit, disable_service)) = toggle_service {
            self.busy = true;
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-privacy-svc".to_string())
                .spawn(move || {
                    let ops = if disable_service {
                        [ServiceOp::Stop, ServiceOp::Disable]
                    } else {
                        [ServiceOp::Enable, ServiceOp::Start]
                    };
                    let result = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            let mut last_err = None;
                            for op in ops {
                                if let Err(e) = guard.run_priv_action(PrivAction::ServiceControl {
                                    unit: unit.clone(),
                                    op,
                                }) {
                                    last_err = Some(e.to_string());
                                }
                            }
                            if let Some(err) = last_err {
                                Err(err)
                            } else {
                                let now = Utc::now();
                                let db = HistoryStore::default_path();
                                if let Ok(store) = HistoryStore::open(&db) {
                                    let _ = store.record_recovery(&RecoveryRecord {
                                        record_id: format!(
                                            "svc-{}-{}",
                                            unit,
                                            now.format("%Y%m%d-%H%M%S-%3f")
                                        ),
                                        created_at: now.to_rfc3339(),
                                        domain: "service".to_string(),
                                        target: unit.clone(),
                                        previous_state: if disable_service {
                                            "active"
                                        } else {
                                            "disabled"
                                        }
                                        .to_string(),
                                        new_state: if disable_service {
                                            "disabled"
                                        } else {
                                            "active"
                                        }
                                        .to_string(),
                                        reversible: true,
                                        restored: false,
                                    });
                                }
                                Ok(format!(
                                    "Service {} {}.",
                                    unit,
                                    if disable_service {
                                        "désactivé"
                                    } else {
                                        "réactivé"
                                    }
                                ))
                            }
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                        collect_guard_state_bg();
                    let _ = tx_c.send(GuardWorkerMsg::ActionDone {
                        result,
                        quarantine_items,
                        recovery_records,
                        fim_baseline_count,
                        privacy_rules,
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur service Privacy Shield : {}", e));
            }
        }

        if let Some(rec) = recover_item {
            self.busy = true;
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-recovery-undo".to_string())
                .spawn(move || {
                    let result = if rec.domain == "quarantine" {
                        let qdir = default_quarantine_dir();
                        restore_quarantined_item(&qdir, &rec.record_id, true)
                            .map(|p| format!("Restauré depuis quarantaine : {}", p.display()))
                    } else if let Some(rule_id) = rec.domain.strip_prefix("privacy:") {
                        let restore_enable =
                            rec.previous_state == "enabled" || rec.previous_state == "0";
                        let r = toggle_user_privacy_rule(rule_id, restore_enable, false);
                        if r.is_ok() {
                            let db = HistoryStore::default_path();
                            if let Ok(store) = HistoryStore::open(&db) {
                                let _ = store.mark_recovered(&rec.record_id);
                            }
                        }
                        r
                    } else if rec.domain == "service" {
                        match recovery_service_undo_ops(&rec.previous_state, &rec.new_state) {
                            Ok(ops) => match client_arc.lock() {
                                Ok(mut guard) => {
                                    guard.set_policy(elevation_policy);
                                    let mut err_msg: Option<String> = None;
                                    for op in &ops {
                                        if let Err(e) =
                                            guard.run_priv_action(PrivAction::ServiceControl {
                                                unit: rec.target.clone(),
                                                op: *op,
                                            })
                                        {
                                            err_msg = Some(e.to_string());
                                            break;
                                        }
                                    }
                                    if let Some(err) = err_msg {
                                        Err(err)
                                    } else {
                                        let db = HistoryStore::default_path();
                                        if let Ok(store) = HistoryStore::open(&db) {
                                            let _ = store.mark_recovered(&rec.record_id);
                                        }
                                        Ok(format!("Service {} restauré ({:?})", rec.target, ops))
                                    }
                                }
                                Err(_) => Err("Verrou IPC indisponible".to_string()),
                            },
                            Err(e) => Err(e),
                        }
                    } else if rec.domain == "autostart" {
                        let restore_enable = rec.previous_state == "enabled";
                        let r = set_autostart_enabled(
                            PathBuf::from(&rec.target).as_path(),
                            restore_enable,
                            false,
                        );
                        if r.is_ok() {
                            let db = HistoryStore::default_path();
                            if let Ok(store) = HistoryStore::open(&db) {
                                let _ = store.mark_recovered(&rec.record_id);
                            }
                        }
                        r
                    } else if rec.domain == "autostart_delay" {
                        let prev_secs = rec
                            .previous_state
                            .trim_end_matches('s')
                            .parse::<u32>()
                            .unwrap_or(0);
                        let r = set_autostart_delay(
                            PathBuf::from(&rec.target).as_path(),
                            prev_secs,
                            false,
                        );
                        if r.is_ok() {
                            let db = HistoryStore::default_path();
                            if let Ok(store) = HistoryStore::open(&db) {
                                let _ = store.mark_recovered(&rec.record_id);
                            }
                        }
                        r
                    } else if rec.domain == "boot_delay" {
                        let prev_secs = rec
                            .previous_state
                            .trim_end_matches('s')
                            .parse::<u32>()
                            .unwrap_or(0);
                        match client_arc.lock() {
                            Ok(mut guard) => {
                                guard.set_policy(elevation_policy);
                                let out = guard
                                    .run_priv_action(PrivAction::SetBootDelay {
                                        unit: rec.target.clone(),
                                        delay_secs: prev_secs,
                                    })
                                    .map(|_| {
                                        format!(
                                            "Délai boot restauré sur {} ({}s)",
                                            rec.target, prev_secs
                                        )
                                    })
                                    .map_err(|e| e.to_string());
                                if out.is_ok() {
                                    let db = HistoryStore::default_path();
                                    if let Ok(store) = HistoryStore::open(&db) {
                                        let _ = store.mark_recovered(&rec.record_id);
                                    }
                                }
                                out
                            }
                            Err(_) => Err("Verrou IPC indisponible".to_string()),
                        }
                    } else if rec.domain == "apt_source" {
                        let restore_enable = rec.previous_state == "enabled";
                        match client_arc.lock() {
                            Ok(mut guard) => {
                                guard.set_policy(elevation_policy);
                                let out = guard
                                    .run_priv_action(PrivAction::ToggleAptSource {
                                        file_path: rec.target.clone(),
                                        enabled: restore_enable,
                                    })
                                    .map(|_| format!("Dépôt APT restauré ({})", rec.target))
                                    .map_err(|e| e.to_string());
                                if out.is_ok() {
                                    let db = HistoryStore::default_path();
                                    if let Ok(store) = HistoryStore::open(&db) {
                                        let _ = store.mark_recovered(&rec.record_id);
                                    }
                                }
                                out
                            }
                            Err(_) => Err("Verrou IPC indisponible".to_string()),
                        }
                    } else {
                        Err(format!("Domaine Recovery non géré : {}", rec.domain))
                    };
                    let (quarantine_items, recovery_records, fim_baseline_count, privacy_rules) =
                        collect_guard_state_bg();
                    let _ = tx_c.send(GuardWorkerMsg::ActionDone {
                        result,
                        quarantine_items,
                        recovery_records,
                        fim_baseline_count,
                        privacy_rules,
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur restauration Recovery : {}", e));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_service_undo_ops_handles_all_variants() {
        assert_eq!(
            recovery_service_undo_ops("active", "stop"),
            Ok(vec![ServiceOp::Start])
        );
        assert_eq!(
            recovery_service_undo_ops("inactive", "start"),
            Ok(vec![ServiceOp::Stop])
        );
        assert_eq!(
            recovery_service_undo_ops("enabled", "disable"),
            Ok(vec![ServiceOp::Enable])
        );
        assert_eq!(
            recovery_service_undo_ops("disabled", "enable"),
            Ok(vec![ServiceOp::Disable])
        );
        assert_eq!(
            recovery_service_undo_ops("active", "disabled"),
            Ok(vec![ServiceOp::Enable, ServiceOp::Start])
        );
        assert_eq!(
            recovery_service_undo_ops("disabled", "active"),
            Ok(vec![ServiceOp::Stop, ServiceOp::Disable])
        );
        assert!(recovery_service_undo_ops("active", "restart").is_err());
    }
}
