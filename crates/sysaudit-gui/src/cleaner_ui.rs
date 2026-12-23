use crate::i18n::Translations;
use crate::settings::pick_directory_native;
use crate::themes::{responsive_card_grid, ThemeSpec};
use crate::ui_kit::{
    bento_card, horizontal_metric_bar, pill_tab, split_workspace, status_pill, studio_card,
    trend_badge, SPLIT_WORKSPACE_BREAKPOINT_PX,
};
use chrono::Utc;
use eframe::egui;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use sysaudit_cleaner::apt_sources::{scan_apt_sources, AptSourcesReport};
use sysaudit_cleaner::free_space_wiper::{available_bytes_on, wipe_free_space, WipeReport};
use sysaudit_cleaner::residuals::{scan_residuals_with_cancel, ResidualEntry};
use sysaudit_cleaner::rules::{is_rule_excluded, CleanerCategory};
use sysaudit_cleaner::scanner::{
    build_priv_actions, clean_user_rules_with_cancel, scan_all_with_cancel, CleanerScanResult,
    ScannedRule,
};
use sysaudit_cleaner::sqlite_vacuum::{
    discover_sqlite_databases_with_cancel, vacuum_databases_with_cancel, SqliteTarget, VacuumReport,
};
use sysaudit_core::history::HistoryStore;
use sysaudit_privd::client::PrivdClient;
use sysaudit_protocol::{format_bytes, CleanupReceipt, ElevationPolicy, PrivAction, RecoveryRecord};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanerSubTab {
    SystemCleaner,
    Optimization,
    AptSources,
    WiperReceipts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanerConfirmAction {
    CleanSelected,
    DeleteResiduals,
    WipeFreeSpace,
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

pub enum CleanerWorkerMsg {
    ScanDone(Box<CleanerScanResult>),
    CleanDone {
        receipt: CleanupReceipt,
        details: Vec<String>,
        errors: Vec<String>,
        receipts: Option<Vec<CleanupReceipt>>,
    },
    SqliteScanned(Vec<SqliteTarget>),
    SqliteDone(VacuumReport),
    ResidualsScanned(Vec<ResidualEntry>),
    ResidualsRemoved {
        freed: u64,
        count: usize,
        errors: Vec<String>,
    },
    DnsFlushed(Result<Vec<String>, String>),
    AptSourcesScanned(Box<AptSourcesReport>),
    AptSourceToggled {
        result: Result<String, String>,
        refreshed: Box<AptSourcesReport>,
    },
    PickedWipeDir {
        res: Result<Option<String>, String>,
        avail: Option<u64>,
    },
    WipeDone {
        res: Result<WipeReport, String>,
        avail: Option<u64>,
    },
    WiperContextLoaded {
        receipts: Vec<CleanupReceipt>,
        wipe_avail: Option<u64>,
    },
}

pub struct CleanerState {
    pub sub_tab: CleanerSubTab,
    pub busy: bool,
    pub status_msg: String,
    pub last_error: Option<String>,
    pub scan_cancel: Arc<AtomicBool>,

    // Nettoyeur 90+ règles
    pub scan_result: Option<CleanerScanResult>,
    pub category_filter: Option<CleanerCategory>,
    pub clean_log: Vec<String>,

    // SQLite VACUUM
    pub sqlite_targets: Vec<SqliteTarget>,
    pub last_vacuum: Option<VacuumReport>,

    // Résidus apps
    pub residuals: Vec<ResidualEntry>,

    // Exclusions
    pub new_exclusion: String,

    // Dépôts APT (.list / DEB822 .sources)
    pub apt_report: Option<AptSourcesReport>,

    // Wiper Espace Libre (annulable + réserve >= 512 Mo)
    pub wipe_dir: String,
    pub wipe_avail_bytes: Option<u64>,
    pub wipe_reserve_mb: u64,
    pub wipe_cap_enabled: bool,
    pub wipe_cap_mb: u64,
    pub wipe_cancel: Arc<AtomicBool>,

    // Reçus SQLite
    pub receipts: Vec<CleanupReceipt>,
    receipts_loaded: bool,
    pending_confirm: Option<CleanerConfirmAction>,
    pending_clean_execute: bool,
    pending_residuals_execute: bool,
    pending_wipe_execute: bool,
}

impl Default for CleanerState {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for CleanerState {
    fn drop(&mut self) {
        self.wipe_cancel.store(true, Ordering::SeqCst);
        self.scan_cancel.store(true, Ordering::SeqCst);
    }
}

impl CleanerState {
    pub fn new() -> Self {
        Self {
            sub_tab: CleanerSubTab::SystemCleaner,
            busy: false,
            status_msg: "Prêt : lancez une analyse (100 % lecture seule) pour prévisualiser l'espace récupérable.".to_string(),
            last_error: None,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_result: None,
            category_filter: None,
            clean_log: Vec::new(),
            sqlite_targets: Vec::new(),
            last_vacuum: None,
            residuals: Vec::new(),
            new_exclusion: String::new(),
            apt_report: None,
            wipe_dir: std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()),
            wipe_avail_bytes: None,
            wipe_reserve_mb: 1024,
            wipe_cap_enabled: true,
            wipe_cap_mb: 512,
            wipe_cancel: Arc::new(AtomicBool::new(false)),
            receipts: Vec::new(),
            receipts_loaded: false,
            pending_confirm: None,
            pending_clean_execute: false,
            pending_residuals_execute: false,
            pending_wipe_execute: false,
        }
    }

    fn request_load_wiper_context(&mut self, tx: &Sender<CleanerWorkerMsg>) {
        let dir = PathBuf::from(&self.wipe_dir);
        let tx_c = tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-cleaner-ctx".to_string())
            .spawn(move || {
                let db = HistoryStore::default_path();
                let receipts = HistoryStore::open_readonly(&db)
                    .and_then(|s| s.recent_cleanup_receipts(30))
                    .unwrap_or_default();
                let wipe_avail = available_bytes_on(&dir);
                let _ = tx_c.send(CleanerWorkerMsg::WiperContextLoaded {
                    receipts,
                    wipe_avail,
                });
            })
        {
            self.last_error = Some(format!("Impossible de charger le contexte Wiper : {}", e));
        }
    }

    pub fn handle_msg(&mut self, msg: CleanerWorkerMsg) {
        self.busy = false;
        match msg {
            CleanerWorkerMsg::ScanDone(res) => {
                let res = *res;
                let toml_suffix = if res.toml_rules_loaded > 0 {
                    format!(" (dont {} règle(s) TOML externe(s))", res.toml_rules_loaded)
                } else {
                    String::new()
                };
                self.status_msg = format!(
                    "Analyse terminée en {} ms : {} catégorie(s) active(s){}, {} fichier(s), {} récupérables.",
                    res.duration_ms,
                    res.items.len(),
                    toml_suffix,
                    res.total_files,
                    format_bytes(res.total_bytes)
                );
                self.scan_result = Some(res);
                self.last_error = None;
            }
            CleanerWorkerMsg::CleanDone {
                receipt,
                details,
                errors,
                receipts,
            } => {
                self.status_msg = format!(
                    "{} : {} élément(s), {} libérés ({} ms).",
                    if receipt.dry_run {
                        "Simulation (Dry-Run)"
                    } else {
                        "Nettoyage terminé"
                    },
                    receipt.items_deleted,
                    format_bytes(receipt.bytes_freed),
                    receipt.duration_ms
                );
                self.clean_log = details;
                self.last_error = if errors.is_empty() {
                    None
                } else {
                    Some(errors.join(" | "))
                };
                if let Some(rows) = receipts {
                    self.receipts = rows;
                    self.receipts_loaded = true;
                }
            }
            CleanerWorkerMsg::SqliteScanned(list) => {
                let total: u64 = list.iter().map(|t| t.size_bytes).sum();
                self.status_msg = format!(
                    "{} base(s) SQLite détectée(s) ({}). Fermez vos navigateurs avant de compacter.",
                    list.len(),
                    format_bytes(total)
                );
                self.sqlite_targets = list;
                self.last_error = None;
            }
            CleanerWorkerMsg::SqliteDone(rep) => {
                self.status_msg = format!(
                    "Compactage VACUUM terminé : {} base(s) compactée(s), {} économisés.",
                    rep.processed,
                    format_bytes(rep.bytes_saved)
                );
                self.last_vacuum = Some(rep);
                self.last_error = None;
            }
            CleanerWorkerMsg::ResidualsScanned(list) => {
                let total: u64 = list.iter().map(|r| r.size_bytes).sum();
                self.status_msg = format!(
                    "{} dossier(s) résiduel(s) potentiel(s) détecté(s) ({}). Cochez manuellement avant suppression.",
                    list.len(),
                    format_bytes(total)
                );
                self.residuals = list;
                self.last_error = None;
            }
            CleanerWorkerMsg::ResidualsRemoved {
                freed,
                count,
                errors,
            } => {
                self.status_msg = format!(
                    "{} dossier(s) résiduel(s) supprimé(s) ({} libérés).",
                    count,
                    format_bytes(freed)
                );
                self.last_error = if errors.is_empty() {
                    None
                } else {
                    Some(errors.join(" | "))
                };
                self.residuals.retain(|r| !r.selected);
            }
            CleanerWorkerMsg::DnsFlushed(res) => match res {
                Ok(lines) => {
                    self.status_msg = lines.join(" | ");
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            },
            CleanerWorkerMsg::AptSourcesScanned(rep) => {
                let rep = *rep;
                self.status_msg = format!(
                    "{} dépôt(s) APT analysé(s) ({} doublon(s) URI, {} HTTP non chiffré).",
                    rep.entries.len(),
                    rep.duplicate_uris.len(),
                    rep.insecure_http_count
                );
                self.apt_report = Some(rep);
                self.last_error = None;
            }
            CleanerWorkerMsg::AptSourceToggled { result, refreshed } => {
                self.apt_report = Some(*refreshed);
                match result {
                    Ok(msg_txt) => {
                        self.status_msg = msg_txt;
                        self.last_error = None;
                    }
                    Err(e) => self.last_error = Some(e),
                }
            }
            CleanerWorkerMsg::PickedWipeDir { res, avail } => match res {
                Ok(Some(chosen)) => {
                    self.wipe_avail_bytes = avail;
                    self.wipe_dir = chosen;
                    self.status_msg = format!("Répertoire cible Wiper : {}", self.wipe_dir);
                    self.last_error = None;
                }
                Ok(None) => {}
                Err(e) => self.last_error = Some(e),
            },
            CleanerWorkerMsg::WipeDone { res, avail } => {
                if avail.is_some() {
                    self.wipe_avail_bytes = avail;
                }
                match res {
                    Ok(rep) => {
                        self.status_msg = format!(
                            "Espace libre effacé avec succès sur {} : {} écrits en {} ms (fichier temporaire détruit).",
                            rep.target_dir.display(),
                            format_bytes(rep.bytes_written),
                            rep.duration_ms
                        );
                        self.last_error = None;
                    }
                    Err(e) => self.last_error = Some(e),
                }
            }
            CleanerWorkerMsg::WiperContextLoaded {
                receipts,
                wipe_avail,
            } => {
                self.receipts = receipts;
                self.receipts_loaded = true;
                self.wipe_avail_bytes = wipe_avail;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        exclusions: &mut Vec<String>,
        journal_vacuum_mb: &mut u32,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<CleanerWorkerMsg>,
        settings_dirty: &mut bool,
    ) {
        ui.heading(egui::RichText::new(tr.cleaner_heading).color(spec.text_primary));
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

        // Sous-navigation simplifiée (4 pôles clairs au lieu de 8)
        ui.horizontal_wrapped(|ui| {
            let tabs = [
                (CleanerSubTab::SystemCleaner, tr.cleaner_tab_system),
                (CleanerSubTab::Optimization, tr.cleaner_tab_optimization),
                (CleanerSubTab::AptSources, tr.cleaner_tab_apt),
                (CleanerSubTab::WiperReceipts, tr.cleaner_tab_wiper),
            ];
            for (tab, label) in tabs {
                let selected = self.sub_tab == tab;
                if pill_tab(ui, spec, label, selected).clicked() {
                    self.sub_tab = tab;
                    if tab == CleanerSubTab::WiperReceipts {
                        self.request_load_wiper_context(tx);
                    }
                }
            }
        });
        ui.separator();

        match self.sub_tab {
            CleanerSubTab::SystemCleaner => {
                self.render_system_cleaner(
                    ui,
                    spec,
                    exclusions,
                    journal_vacuum_mb,
                    privd_client,
                    elevation_policy,
                    tx,
                    settings_dirty,
                );
            }
            CleanerSubTab::Optimization => {
                self.render_optimization(ui, spec, tr, privd_client, elevation_policy, tx);
            }
            CleanerSubTab::AptSources => {
                self.render_apt_sources(ui, spec, privd_client, elevation_policy, tx)
            }
            CleanerSubTab::WiperReceipts => {
                self.render_wiper_and_receipts(ui, spec, tr, tx);
            }
        }

        self.render_confirm_modal(ui.ctx(), spec, tr);
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context, spec: &ThemeSpec, tr: &Translations) {
        let Some(action) = self.pending_confirm else {
            return;
        };
        let (title, body) = match action {
            CleanerConfirmAction::CleanSelected => (
                tr.cleaner_modal_clean_title,
                tr.cleaner_modal_clean_body,
            ),
            CleanerConfirmAction::DeleteResiduals => (
                tr.cleaner_modal_residuals_title,
                tr.cleaner_modal_residuals_body,
            ),
            CleanerConfirmAction::WipeFreeSpace => (
                tr.cleaner_modal_wipe_title,
                tr.cleaner_modal_wipe_body,
            ),
        };
        let mut open = true;
        let modal_frame = egui::Frame::window(&ctx.style())
            .fill(spec.card_elevated_bg)
            .stroke(egui::Stroke::new(1.0_f32, spec.border_subtle))
            .rounding(egui::Rounding::same(14.0_f32))
            .inner_margin(egui::Margin::same(16.0_f32));
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .open(&mut open)
            .show(ctx, |ui| {
                status_pill(ui, tr.status_warning, spec.warn, spec.warn_pill_bg);
                ui.add_space(6.0);
                ui.label(egui::RichText::new(body).color(spec.text_primary));
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let confirm_btn = egui::Button::new(
                        egui::RichText::new(tr.btn_confirm).color(spec.err).strong(),
                    )
                    .fill(spec.err_pill_bg)
                    .stroke(egui::Stroke::new(1.0_f32, spec.err))
                    .rounding(egui::Rounding::same(6.0_f32));
                    if ui.add(confirm_btn).clicked() {
                        match action {
                            CleanerConfirmAction::CleanSelected => self.pending_clean_execute = true,
                            CleanerConfirmAction::DeleteResiduals => {
                                self.pending_residuals_execute = true
                            }
                            CleanerConfirmAction::WipeFreeSpace => self.pending_wipe_execute = true,
                        }
                        self.pending_confirm = None;
                    }
                    if ui.add(secondary_outlined_button(tr.btn_cancel, spec)).clicked() {
                        self.pending_confirm = None;
                    }
                });
            });
        if !open {
            self.pending_confirm = None;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_system_cleaner(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        exclusions: &mut Vec<String>,
        journal_vacuum_mb: &mut u32,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<CleanerWorkerMsg>,
        settings_dirty: &mut bool,
    ) {
        let enabled = !self.busy;
        let has_selected = self
            .scan_result
            .as_ref()
            .is_some_and(|r| r.items.iter().any(|i| i.selected));

        let (has_scan, total_bytes, sel_bytes, sel_count, total_items, total_files, cat_breakdown) =
            if let Some(ref scan) = self.scan_result {
                let sb: u64 = scan
                    .items
                    .iter()
                    .filter(|i| i.selected)
                    .map(|i| i.bytes_found)
                    .sum();
                let sc = scan.items.iter().filter(|i| i.selected).count();
                let mut bd: Vec<(&'static str, u64)> = CleanerCategory::ALL
                    .iter()
                    .filter_map(|&cat| {
                        let bytes: u64 = scan
                            .items
                            .iter()
                            .filter(|i| i.category == cat)
                            .map(|i| i.bytes_found)
                            .sum();
                        if bytes > 0 {
                            Some((cat.short_label(), bytes))
                        } else {
                            None
                        }
                    })
                    .collect();
                bd.sort_by_key(|a| std::cmp::Reverse(a.1));
                (
                    true,
                    scan.total_bytes,
                    sb,
                    sc,
                    scan.items.len(),
                    scan.total_files,
                    bd,
                )
            } else {
                (false, 0, 0, 0, 0, 0, Vec::new())
            };

        let mut do_scan = false;
        let mut launch_clean: Option<bool> = None;
        let mut do_confirm_clean = false;
        let mut do_cancel = false;
        let mut excl_added = false;

        let busy = self.busy;
        let mut new_excl = std::mem::take(&mut self.new_exclusion);
        let mut next_status: Option<String> = None;

        ui.push_id("cleaner_system_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Actions du nettoyeur système",
                        |ui| {
                            trend_badge(ui, "Lecture seule / Dry-Run", spec.info, spec.info_pill_bg);
                        },
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button("Analyser (Lecture seule)", spec),
                                    )
                                    .clicked()
                                {
                                    do_scan = true;
                                }

                                if ui
                                    .add_enabled(
                                        enabled && has_selected,
                                        secondary_outlined_button("Simuler (Dry-Run)", spec),
                                    )
                                    .clicked()
                                {
                                    launch_clean = Some(true);
                                }
                                if ui
                                    .add_enabled(
                                        enabled && has_selected,
                                        secondary_outlined_button("Nettoyer la sélection", spec),
                                    )
                                    .clicked()
                                {
                                    do_confirm_clean = true;
                                }
                                if busy
                                    && ui.add(secondary_outlined_button("Annuler", spec)).clicked()
                                {
                                    do_cancel = true;
                                }
                            });
                        },
                    );

                    ui.add_space(8.0);

                    let summary_cards = [
                        (
                            "Espace détecté",
                            if has_scan {
                                format_bytes(total_bytes)
                            } else {
                                "—".to_string()
                            },
                        ),
                        (
                            "Sélection actuelle",
                            if has_scan {
                                format_bytes(sel_bytes)
                            } else {
                                "—".to_string()
                            },
                        ),
                        (
                            "Règles cochées",
                            format!("{} / {}", sel_count, total_items),
                        ),
                        ("Fichiers analysés", total_files.to_string()),
                    ];
                    responsive_card_grid(ui, spec, 130.0, 8.0, summary_cards.len(), |ui, idx| {
                        let (title, val) = &summary_cards[idx];
                        ui.label(egui::RichText::new(*title).small().color(spec.text_muted));
                        ui.label(
                            egui::RichText::new(val)
                                .size(18.0)
                                .monospace()
                                .strong()
                                .color(spec.accent_primary),
                        );
                    });

                    ui.add_space(8.0);

                    egui::CollapsingHeader::new(
                        egui::RichText::new(format!(
                            "Exclusions globales ({}) & Plafond Journald ({} Mo)",
                            exclusions.len(),
                            *journal_vacuum_mb
                        ))
                        .color(spec.text_primary),
                    )
                    .id_salt("cleaner_exclusions_header")
                    .default_open(false)
                    .show(ui, |ui| {
                        if render_exclusions_panel(
                            ui,
                            spec,
                            &mut new_excl,
                            exclusions,
                            journal_vacuum_mb,
                            settings_dirty,
                            &mut next_status,
                        ) {
                            excl_added = true;
                        }
                    });

                    if !cat_breakdown.is_empty() && total_bytes > 0 {
                        ui.add_space(8.0);
                        studio_card(
                            ui,
                            spec,
                            "Répartition de l'espace récupérable",
                            |ui| {
                                trend_badge(
                                    ui,
                                    &format!("{} au total", format_bytes(total_bytes)),
                                    spec.accent_primary,
                                    spec.info_pill_bg,
                                );
                            },
                            |ui| {
                                for (idx, (cat_lbl, bytes)) in
                                    cat_breakdown.iter().take(6).enumerate()
                                {
                                    let ratio = (*bytes as f32) / (total_bytes as f32);
                                    let color = match idx {
                                        0 => spec.accent_primary,
                                        1 => spec.warn,
                                        2 => spec.accent_secondary,
                                        _ => spec.info,
                                    };
                                    horizontal_metric_bar(
                                        ui,
                                        cat_lbl,
                                        ratio,
                                        &format_bytes(*bytes),
                                        color,
                                    );
                                    ui.add_space(4.0);
                                }
                            },
                        );
                    }
                },
                |ui| {
                    let Some(ref mut scan) = self.scan_result else {
                        studio_card(
                            ui,
                            spec,
                            "Workflow sûr en 3 étapes",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("1. Analyser : scan parallèle 100 % lecture seule des 90+ règles Linux.")
                                        .small()
                                        .color(spec.text_muted),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new("2. Sélectionner : cochez/décochez librement chaque règle (mots de passe, cookies et sessions toujours préservés).")
                                        .small()
                                        .color(spec.text_muted),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new("3. Nettoyer : simulation Dry-Run ou suppression réelle + reçu enregistré dans SQLite.")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                        return;
                    };

                    // Filtre par catégorie
                    ui.horizontal_wrapped(|ui| {
                        if pill_tab(ui, spec, "Toutes", self.category_filter.is_none()).clicked() {
                            self.category_filter = None;
                        }
                        for &cat in CleanerCategory::ALL {
                            let count = scan.items.iter().filter(|i| i.category == cat).count();
                            if count == 0 {
                                continue;
                            }
                            let is_sel = self.category_filter == Some(cat);
                            let lbl = format!("{} ({})", cat.short_label(), count);
                            if pill_tab(ui, spec, &lbl, is_sel).clicked() {
                                self.category_filter = Some(cat);
                            }
                        }
                    });
                    ui.separator();

                    for item in &mut scan.items {
                        if let Some(cat) = self.category_filter {
                            if item.category != cat {
                                continue;
                            }
                        }
                        bento_card(ui, spec, "", None, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(&mut item.selected, "");
                                ui.label(
                                    egui::RichText::new(&item.name)
                                        .strong()
                                        .color(spec.text_primary),
                                );
                                if item.requires_root {
                                    status_pill(ui, "SUDO", spec.warn, spec.warn_pill_bg);
                                }
                                if item.from_toml {
                                    status_pill(ui, "TOML", spec.info, spec.info_pill_bg);
                                }
                                if item.category == CleanerCategory::Privacy {
                                    status_pill(ui, "OPT-IN", spec.warn, spec.warn_pill_bg);
                                }
                                ui.label(
                                    egui::RichText::new(format!(
                                        "— {} ({} fichier(s))",
                                        format_bytes(item.bytes_found),
                                        item.files_found
                                    ))
                                    .color(spec.accent_primary)
                                    .monospace()
                                    .strong(),
                                );
                            });
                            ui.label(
                                egui::RichText::new(&item.description)
                                    .small()
                                    .color(spec.text_muted),
                            );
                        });
                        ui.add_space(4.0);
                    }

                    if !self.clean_log.is_empty() {
                        ui.add_space(8.0);
                        studio_card(
                            ui,
                            spec,
                            "Journal de la dernière opération",
                            |_| {},
                            |ui| {
                                for line in self.clean_log.iter().take(40) {
                                    ui.label(
                                        egui::RichText::new(line)
                                            .monospace()
                                            .small()
                                            .color(spec.text_primary),
                                    );
                                }
                            },
                        );
                    }
                },
            );
        });

        self.new_exclusion = new_excl;
        if let Some(msg) = next_status {
            self.status_msg = msg;
        }
        if excl_added {
            if let Some(ref mut scan) = self.scan_result {
                scan.items.retain(|i| {
                    !is_rule_excluded(&i.id, &i.name, &i.existing_paths, exclusions)
                });
                scan.total_bytes = scan
                    .items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.bytes_found));
                scan.total_files = scan
                    .items
                    .iter()
                    .fold(0usize, |acc, i| acc.saturating_add(i.files_found));
            }
        }

        if do_cancel {
            self.scan_cancel.store(true, Ordering::SeqCst);
        }
        if do_confirm_clean {
            self.pending_confirm = Some(CleanerConfirmAction::CleanSelected);
        }
        if do_scan {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg =
                "Analyse parallèle des 90+ règles Linux en cours...".to_string();
            let excl = exclusions.to_vec();
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-cleaner-scan".to_string())
                .spawn(move || {
                    let res = scan_all_with_cancel(&excl, Some(&cancel));
                    let _ = tx_c.send(CleanerWorkerMsg::ScanDone(Box::new(res)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur lancement analyse : {}", e));
            }
        }

        if self.pending_clean_execute {
            self.pending_clean_execute = false;
            if !self.busy {
                launch_clean = Some(false);
            }
        }

        if let Some(dry_run) = launch_clean {
            if let Some(ref scan) = self.scan_result {
                self.busy = true;
                self.scan_cancel.store(false, Ordering::SeqCst);
                self.status_msg = if dry_run {
                    "Simulation de nettoyage en cours...".to_string()
                } else {
                    "Nettoyage en cours (espace utilisateur + Sudo si coché)...".to_string()
                };
                let items: Vec<ScannedRule> = scan.items.clone();
                let excl = exclusions.to_vec();
                let cancel = Arc::clone(&self.scan_cancel);
                let client_arc = Arc::clone(privd_client);
                let tx_c = tx.clone();
                let journal_vacuum_mb_val = *journal_vacuum_mb;
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-cleaner-clean".to_string())
                    .spawn(move || {
                        let start = Instant::now();
                        let user_rep =
                            clean_user_rules_with_cancel(&items, &excl, dry_run, Some(&cancel));
                        let mut total_bytes = user_rep.bytes_freed;
                        let mut total_items = user_rep.items_deleted;
                        let mut details = user_rep.details;
                        let mut errors = user_rep.errors;

                        let priv_actions = build_priv_actions(&items, journal_vacuum_mb_val);
                        if !priv_actions.is_empty() && !cancel.load(Ordering::SeqCst) {
                            if dry_run {
                                for act in &priv_actions {
                                    details.push(format!("[SIMULATION SUDO] {:?}", act));
                                }
                            } else {
                                match client_arc.lock() {
                                    Ok(mut guard) => {
                                        guard.set_policy(elevation_policy);
                                        for act in priv_actions {
                                            match guard.run_priv_action(act) {
                                                Ok(r) => {
                                                    total_bytes =
                                                        total_bytes.saturating_add(r.bytes_freed);
                                                    total_items = total_items
                                                        .saturating_add(r.items_affected);
                                                    details.extend(r.details);
                                                    if let Some(e) = r.error {
                                                        errors.push(e);
                                                    }
                                                }
                                                Err(e) => errors.push(format!("Sudo action : {}", e)),
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        errors.push(
                                            "Verrou IPC sysaudit-privd indisponible (Mutex empoisonné)"
                                                .to_string(),
                                        );
                                    }
                                }
                            }
                        }

                        let mut cats: Vec<String> = items
                            .iter()
                            .filter(|i| i.selected)
                            .map(|i| i.category.short_label().to_string())
                            .collect();
                        cats.sort();
                        cats.dedup();

                        let now = Utc::now();
                        let receipt = CleanupReceipt {
                            receipt_id: format!("clean-{}", now.format("%Y%m%d-%H%M%S-%3f")),
                            created_at: now.to_rfc3339(),
                            categories: cats,
                            items_deleted: total_items,
                            bytes_freed: total_bytes,
                            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(0),
                            dry_run,
                            notes: if errors.is_empty() {
                                "OK".to_string()
                            } else {
                                format!("{} avertissement(s)", errors.len())
                            },
                        };
                        let db = HistoryStore::default_path();
                        let receipts = match HistoryStore::open(&db) {
                            Ok(store) => {
                                let _ = store.record_cleanup_receipt(&receipt);
                                store.recent_cleanup_receipts(30).ok()
                            }
                            Err(_) => None,
                        };
                        let _ = tx_c.send(CleanerWorkerMsg::CleanDone {
                            receipt,
                            details,
                            errors,
                            receipts,
                        });
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur lancement nettoyage : {}", e));
                }
            }
        }
    }

    fn render_apt_sources(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<CleanerWorkerMsg>,
    ) {
        let mut do_apt_scan = false;
        let mut toggle_req: Option<(PathBuf, bool)> = None;
        let busy = self.busy;
        let entries_snap = self
            .apt_report
            .as_ref()
            .map(|r| r.entries.clone())
            .unwrap_or_default();

        ui.push_id("cleaner_apt_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Audit des dépôts APT",
                        |ui| {
                            trend_badge(ui, ".list & DEB822", spec.info, spec.info_pill_bg);
                        },
                        |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !busy,
                                        primary_coral_button("Analyser les dépôts APT", spec),
                                    )
                                    .clicked()
                                {
                                    do_apt_scan = true;
                                }
                            });
                        },
                    );
                    ui.add_space(8.0);

                    let Some(ref rep) = self.apt_report else {
                        studio_card(
                            ui,
                            spec,
                            "Gestionnaire de Dépôts APT (.list & DEB822 .sources)",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Audite vos dépôts APT, détecte les doublons d'URIs, les liens HTTP non chiffrés et les clés GPG dépréciées (/etc/apt/trusted.gpg), et permet d'activer/désactiver proprement chaque dépôt tiers (réversible dans Recovery Centre).")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                        return;
                    };

                    let active_count = rep.entries.iter().filter(|e| e.enabled).count();
                    studio_card(
                        ui,
                        spec,
                        "Résumé de l'audit APT",
                        |_| {},
                        |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Sources détectées : {} ({} active(s))",
                                    rep.entries.len(),
                                    active_count
                                ))
                                .color(spec.text_primary),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "Doublons URI : {} | HTTP non chiffré : {}",
                                    rep.duplicate_uris.len(),
                                    rep.insecure_http_count
                                ))
                                .small()
                                .color(spec.text_muted),
                            );
                        },
                    );

                    if rep.legacy_trusted_gpg_present {
                        ui.add_space(6.0);
                        bento_card(ui, spec, "", None, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_pill(ui, "AVERTISSEMENT", spec.warn, spec.warn_pill_bg);
                                ui.colored_label(
                                    spec.warn,
                                    "Fichier hérité /etc/apt/trusted.gpg présent : migrer les clés tierces vers /etc/apt/keyrings/ avec Signed-By.",
                                );
                            });
                        });
                    }

                    if !rep.duplicate_uris.is_empty() {
                        ui.add_space(6.0);
                        bento_card(ui, spec, "", None, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_pill(ui, "DOUBLONS", spec.warn, spec.warn_pill_bg);
                                ui.colored_label(
                                    spec.warn,
                                    format!(
                                        "{} URI(s) dupliqué(s) entre dépôts actifs :",
                                        rep.duplicate_uris.len()
                                    ),
                                );
                            });
                            for dup in &rep.duplicate_uris {
                                ui.label(
                                    egui::RichText::new(dup)
                                        .monospace()
                                        .small()
                                        .color(spec.text_muted),
                                );
                            }
                        });
                    }
                },
                |ui| {
                    if self.apt_report.is_none() {
                        studio_card(
                            ui,
                            spec,
                            "Sources APT détectées",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new("Lancez « Analyser les dépôts APT » dans le panneau de gauche pour lister les sources .list et DEB822.")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            },
                        );
                        return;
                    }

                    for e in &entries_snap {
                        bento_card(ui, spec, "", None, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                if e.enabled {
                                    status_pill(ui, "ACTIF", spec.ok, spec.ok_pill_bg);
                                } else {
                                    status_pill(
                                        ui,
                                        "DÉSACTIVÉ",
                                        spec.text_muted,
                                        spec.card_elevated_bg,
                                    );
                                }
                                status_pill(
                                    ui,
                                    e.format.label(),
                                    spec.accent_primary,
                                    spec.info_pill_bg,
                                );
                                ui.label(
                                    egui::RichText::new(&e.file_name)
                                        .strong()
                                        .color(spec.text_primary),
                                );
                                if e.toggleable {
                                    let lbl = if e.enabled {
                                        "Désactiver (Sudo)"
                                    } else {
                                        "Activer (Sudo)"
                                    };
                                    if ui
                                        .add_enabled(!busy, secondary_outlined_button(lbl, spec))
                                        .clicked()
                                    {
                                        toggle_req = Some((e.file_path.clone(), !e.enabled));
                                    }
                                }
                            });
                            if !e.uris.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!("URIs : {}", e.uris.join(", ")))
                                        .monospace()
                                        .small()
                                        .color(spec.text_muted),
                                );
                            }
                            if !e.suites.is_empty() {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Suites : {}",
                                        e.suites.join(", ")
                                    ))
                                    .small()
                                    .color(spec.text_muted),
                                );
                            }
                            if let Some(ref sb) = e.signed_by {
                                ui.label(
                                    egui::RichText::new(format!("Signed-By : {}", sb))
                                        .small()
                                        .color(spec.text_muted),
                                );
                            }
                            for w in &e.warnings {
                                ui.colored_label(spec.warn, format!("! {}", w));
                            }
                        });
                        ui.add_space(4.0);
                    }
                },
            );
        });

        if do_apt_scan {
            self.busy = true;
            self.status_msg =
                "Lecture /etc/apt/sources.list & sources.list.d/ (.list + DEB822)...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-apt-scan".to_string())
                .spawn(move || {
                    let rep = scan_apt_sources();
                    let _ = tx_c.send(CleanerWorkerMsg::AptSourcesScanned(Box::new(rep)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur scan APT : {}", e));
            }
        }

        if let Some((path, enable)) = toggle_req {
            self.busy = true;
            self.status_msg = format!(
                "{} du dépôt {} via sysaudit-privd...",
                if enable { "Activation" } else { "Désactivation" },
                path.display()
            );
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-apt-toggle".to_string())
                .spawn(move || {
                    let raw_path = path.to_string_lossy().to_string();
                    let res = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            match guard.run_priv_action(PrivAction::ToggleAptSource {
                                file_path: raw_path.clone(),
                                enabled: enable,
                            }) {
                                Ok(r) if r.ok => {
                                    let new_path = if enable {
                                        raw_path
                                            .strip_suffix(".disabled")
                                            .unwrap_or(&raw_path)
                                            .to_string()
                                    } else {
                                        format!("{}.disabled", raw_path)
                                    };
                                    let now = Utc::now();
                                    let db = HistoryStore::default_path();
                                    if let Ok(store) = HistoryStore::open(&db) {
                                        let _ = store.record_recovery(&RecoveryRecord {
                                            record_id: format!(
                                                "apt-{}",
                                                now.format("%Y%m%d-%H%M%S-%3f")
                                            ),
                                            created_at: now.to_rfc3339(),
                                            domain: "apt_source".to_string(),
                                            target: new_path,
                                            previous_state: if enable { "disabled" } else { "enabled" }
                                                .to_string(),
                                            new_state: if enable { "enabled" } else { "disabled" }
                                                .to_string(),
                                            reversible: true,
                                            restored: false,
                                        });
                                    }
                                    Ok(r.details.join(" | "))
                                }
                                Ok(r) => Err(r
                                    .error
                                    .unwrap_or_else(|| "Échec bascule dépôt APT".to_string())),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let refreshed = Box::new(scan_apt_sources());
                    let _ = tx_c.send(CleanerWorkerMsg::AptSourceToggled {
                        result: res,
                        refreshed,
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur bascule APT : {}", e));
            }
        }
    }

    fn render_wiper_and_receipts(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        tx: &Sender<CleanerWorkerMsg>,
    ) {
        if !self.receipts_loaded {
            self.receipts_loaded = true;
            self.request_load_wiper_context(tx);
        }

        let mut do_pick_dir = false;
        let mut do_refresh_avail = false;
        let mut do_confirm_wipe = false;
        let mut do_cancel_wipe = false;

        let busy = self.busy;
        let status_msg = self.status_msg.clone();
        let last_error = self.last_error.clone();
        let wipe_avail = self.wipe_avail_bytes;
        let receipts_snap = self.receipts.clone();

        ui.push_id("cleaner_wiper_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Effacement sécurisé de l'espace libre (Free Space Wiper)",
                        |ui| {
                            trend_badge(ui, "Réserve >= 512 Mo", spec.info, spec.info_pill_bg);
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new("Écrit des blocs de zéros sur les secteurs libres puis supprime atomiquement le fichier temporaire. Sur SSD/NVMe moderne, préférer généralement fstrim.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Dossier sur la partition cible :")
                                        .color(spec.text_primary),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.wipe_dir)
                                        .desired_width(240.0),
                                );
                                if ui
                                    .add_enabled(
                                        !busy,
                                        secondary_outlined_button("Parcourir...", spec),
                                    )
                                    .clicked()
                                {
                                    do_pick_dir = true;
                                }
                            });

                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                if let Some(avail) = wipe_avail {
                                    status_pill(
                                        ui,
                                        &format!("Libre : {}", format_bytes(avail)),
                                        spec.info,
                                        spec.info_pill_bg,
                                    );
                                }
                                if ui
                                    .add(secondary_outlined_button(
                                        "Rafraîchir l'espace libre",
                                        spec,
                                    ))
                                    .clicked()
                                {
                                    do_refresh_avail = true;
                                }
                            });

                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Réserve de sécurité minimale conservée :")
                                        .color(spec.text_primary),
                                );
                                ui.add(
                                    egui::Slider::new(&mut self.wipe_reserve_mb, 512..=8192)
                                        .suffix(" Mo")
                                        .step_by(128.0),
                                );
                            });

                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(
                                    &mut self.wipe_cap_enabled,
                                    egui::RichText::new(
                                        "Limiter la taille maximale écrite (recommandé pour test rapide) :",
                                    )
                                    .color(spec.text_primary),
                                );
                                if self.wipe_cap_enabled {
                                    ui.add(
                                        egui::Slider::new(&mut self.wipe_cap_mb, 64..=16384)
                                            .suffix(" Mo")
                                            .step_by(64.0),
                                    );
                                }
                            });

                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !busy && !self.wipe_dir.trim().is_empty(),
                                        primary_coral_button("Effacer l'espace libre", spec),
                                    )
                                    .clicked()
                                {
                                    do_confirm_wipe = true;
                                }
                                if busy
                                    && ui
                                        .add(secondary_outlined_button(
                                            "Annuler immédiatement",
                                            spec,
                                        ))
                                        .clicked()
                                {
                                    do_cancel_wipe = true;
                                }
                            });
                        },
                    );
                },
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Statut & Progression",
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

                    studio_card(
                        ui,
                        spec,
                        &format!("Reçus de Nettoyage SQLite ({})", receipts_snap.len()),
                        |_| {},
                        |ui| {
                            render_receipts_list(ui, spec, &receipts_snap);
                        },
                    );
                },
            );
        });

        if do_pick_dir {
            let init = self.wipe_dir.clone();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-wipe-pick".to_string())
                .spawn(move || {
                    let res = pick_directory_native(&init);
                    let avail = res
                        .as_ref()
                        .ok()
                        .and_then(|opt| opt.as_deref())
                        .and_then(|p| available_bytes_on(std::path::Path::new(p)));
                    let _ = tx_c.send(CleanerWorkerMsg::PickedWipeDir { res, avail });
                })
            {
                self.last_error = Some(format!("Erreur sélecteur Wiper : {}", e));
            }
        }

        if do_refresh_avail {
            self.request_load_wiper_context(tx);
        }

        if do_confirm_wipe {
            self.pending_confirm = Some(CleanerConfirmAction::WipeFreeSpace);
        }

        if do_cancel_wipe {
            self.wipe_cancel.store(true, Ordering::SeqCst);
        }

        if self.pending_wipe_execute {
            self.pending_wipe_execute = false;
            if !self.busy && !self.wipe_dir.trim().is_empty() {
                self.busy = true;
                self.wipe_cancel.store(false, Ordering::SeqCst);
                let dir = PathBuf::from(self.wipe_dir.trim());
                let reserve = self.wipe_reserve_mb;
                let cap = if self.wipe_cap_enabled {
                    Some(self.wipe_cap_mb)
                } else {
                    None
                };
                let cancel = Arc::clone(&self.wipe_cancel);
                let tx_c = tx.clone();
                self.status_msg = format!(
                    "Effacement sécurisé de l'espace libre en cours sur {}...",
                    dir.display()
                );
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-wiper".to_string())
                    .spawn(move || {
                        let res = wipe_free_space(&dir, reserve, cap, &cancel)
                            .map_err(|e| e.to_string());
                        let avail = available_bytes_on(&dir);
                        let _ = tx_c.send(CleanerWorkerMsg::WipeDone { res, avail });
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur lancement Wiper : {}", e));
                }
            }
        }
    }

    fn render_optimization(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<CleanerWorkerMsg>,
    ) {
        let enabled = !self.busy;
        let busy = self.busy;
        let sqlite_count = self.sqlite_targets.len();
        let sqlite_bytes: u64 = self.sqlite_targets.iter().map(|t| t.size_bytes).sum();
        let any_sqlite_sel = self.sqlite_targets.iter().any(|t| t.selected);
        let res_count = self.residuals.len();
        let res_bytes: u64 = self.residuals.iter().map(|r| r.size_bytes).sum();
        let any_res_sel = self.residuals.iter().any(|r| r.selected);

        let mut do_dns_flush = false;
        let mut do_sqlite_scan = false;
        let mut do_sqlite_vacuum = false;
        let mut do_res_scan = false;
        let mut do_res_delete_confirm = false;
        let mut do_cancel = false;

        ui.push_id("cleaner_opt_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        tr.cleaner_opt_dns_header,
                        |_| {},
                        |ui| {
                            ui.label(
                                egui::RichText::new("Exécute resolvectl flush-caches et nscd -i hosts si ces services sont actifs.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            if ui
                                .add_enabled(
                                    enabled,
                                    primary_coral_button("Vider le cache DNS (Sudo)", spec),
                                )
                                .clicked()
                            {
                                do_dns_flush = true;
                            }
                        },
                    );

                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        tr.cleaner_opt_sqlite_header,
                        |ui| {
                            trend_badge(
                                ui,
                                &format!("{} ({})", sqlite_count, format_bytes(sqlite_bytes)),
                                spec.info,
                                spec.info_pill_bg,
                            );
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new("Détecte et compacte (VACUUM) les bases SQLite des navigateurs, Thunderbird et SysAudit.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button("Détecter les bases SQLite", spec),
                                    )
                                    .clicked()
                                {
                                    do_sqlite_scan = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled && any_sqlite_sel,
                                        secondary_outlined_button(
                                            "Compacter (VACUUM) la sélection",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_sqlite_vacuum = true;
                                }
                                if busy
                                    && ui.add(secondary_outlined_button("Annuler", spec)).clicked()
                                {
                                    do_cancel = true;
                                }
                            });
                        },
                    );

                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        tr.cleaner_opt_residuals_header,
                        |ui| {
                            trend_badge(
                                ui,
                                &format!("{} ({})", res_count, format_bytes(res_bytes)),
                                spec.info,
                                spec.info_pill_bg,
                            );
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new("Repère les dossiers orphelins (~/.var/app, ~/.cache) d'applications désinstallées.")
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        enabled,
                                        primary_coral_button("Détecter les résidus d'apps", spec),
                                    )
                                    .clicked()
                                {
                                    do_res_scan = true;
                                }
                                if ui
                                    .add_enabled(
                                        enabled && any_res_sel,
                                        secondary_outlined_button(
                                            "Supprimer les résidus cochés",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_res_delete_confirm = true;
                                }
                                if busy
                                    && ui.add(secondary_outlined_button("Annuler", spec)).clicked()
                                {
                                    do_cancel = true;
                                }
                            });
                        },
                    );
                },
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        &format!(
                            "{} ({})",
                            tr.cleaner_opt_sqlite_header,
                            self.sqlite_targets.len()
                        ),
                        |_| {},
                        |ui| {
                            if self.sqlite_targets.is_empty() {
                                ui.label(
                                    egui::RichText::new("Aucune base SQLite détectée pour l'instant. Lancez « Détecter les bases SQLite ».")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            } else {
                                for t in &mut self.sqlite_targets {
                                    bento_card(ui, spec, "", None, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.checkbox(&mut t.selected, "");
                                            ui.label(
                                                egui::RichText::new(&t.app)
                                                    .strong()
                                                    .color(spec.text_primary),
                                            );
                                            status_pill(
                                                ui,
                                                &format_bytes(t.size_bytes),
                                                spec.accent_primary,
                                                spec.info_pill_bg,
                                            );
                                        });
                                        ui.label(
                                            egui::RichText::new(t.path.display().to_string())
                                                .monospace()
                                                .small()
                                                .color(spec.text_muted),
                                        );
                                    });
                                    ui.add_space(4.0);
                                }
                            }

                            if let Some(ref rep) = self.last_vacuum {
                                ui.add_space(6.0);
                                ui.separator();
                                ui.label(
                                    egui::RichText::new("Résultat du compactage")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                                for d in &rep.details {
                                    ui.colored_label(spec.ok, format!("✓ {}", d));
                                }
                                for s in &rep.skipped {
                                    ui.colored_label(spec.warn, format!("! {}", s));
                                }
                            }
                        },
                    );

                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        &format!(
                            "{} ({})",
                            tr.cleaner_opt_residuals_header,
                            self.residuals.len()
                        ),
                        |_| {},
                        |ui| {
                            if self.residuals.is_empty() {
                                ui.label(
                                    egui::RichText::new("Aucun résidu détecté ou analyse non lancée.")
                                        .small()
                                        .color(spec.text_muted),
                                );
                            } else {
                                for r in &mut self.residuals {
                                    bento_card(ui, spec, "", None, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.checkbox(&mut r.selected, "");
                                            ui.label(
                                                egui::RichText::new(&r.app_name)
                                                    .strong()
                                                    .color(spec.text_primary),
                                            );
                                            status_pill(
                                                ui,
                                                &format_bytes(r.size_bytes),
                                                spec.accent_primary,
                                                spec.info_pill_bg,
                                            );
                                        });
                                        ui.label(
                                            egui::RichText::new(&r.reason)
                                                .small()
                                                .color(spec.text_muted),
                                        );
                                        ui.label(
                                            egui::RichText::new(r.path.display().to_string())
                                                .monospace()
                                                .small()
                                                .color(spec.text_muted),
                                        );
                                    });
                                    ui.add_space(4.0);
                                }
                            }
                        },
                    );
                },
            );
        });

        if do_cancel {
            self.scan_cancel.store(true, Ordering::SeqCst);
        }

        if do_dns_flush {
            self.busy = true;
            self.status_msg = "Vidage des caches DNS en cours...".to_string();
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-dns-flush".to_string())
                .spawn(move || {
                    let res = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            guard
                                .run_priv_action(PrivAction::FlushDnsCache)
                                .map(|r| r.details)
                                .map_err(|e| e.to_string())
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let _ = tx_c.send(CleanerWorkerMsg::DnsFlushed(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur vidage DNS : {}", e));
            }
        }

        if do_sqlite_scan {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg =
                "Recherche des bases SQLite Firefox/Chrome/Thunderbird/SysAudit...".to_string();
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-sqlite-scan".to_string())
                .spawn(move || {
                    let list = discover_sqlite_databases_with_cancel(Some(&cancel));
                    let _ = tx_c.send(CleanerWorkerMsg::SqliteScanned(list));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur scan SQLite : {}", e));
            }
        }

        if do_sqlite_vacuum {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg = "Compactage SQLite VACUUM en cours...".to_string();
            let targets = self.sqlite_targets.clone();
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-sqlite-vacuum".to_string())
                .spawn(move || {
                    let rep = vacuum_databases_with_cancel(&targets, Some(&cancel));
                    let _ = tx_c.send(CleanerWorkerMsg::SqliteDone(rep));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur compactage SQLite : {}", e));
            }
        }

        if do_res_scan {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg = "Analyse des dossiers orphelins (~/.var/app, ~/.cache)...".to_string();
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-residuals-scan".to_string())
                .spawn(move || {
                    let list = scan_residuals_with_cancel(Some(&cancel));
                    let _ = tx_c.send(CleanerWorkerMsg::ResidualsScanned(list));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur scan résidus : {}", e));
            }
        }

        if do_res_delete_confirm {
            self.pending_confirm = Some(CleanerConfirmAction::DeleteResiduals);
        }

        if self.pending_residuals_execute {
            self.pending_residuals_execute = false;
            if !self.busy {
                self.busy = true;
                self.status_msg = "Suppression des dossiers résiduels sélectionnés...".to_string();
                let targets: Vec<ResidualEntry> = self
                    .residuals
                    .iter()
                    .filter(|r| r.selected)
                    .cloned()
                    .collect();
                let tx_c = tx.clone();
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-residuals-del".to_string())
                    .spawn(move || {
                        let mut freed = 0u64;
                        let mut count = 0usize;
                        let mut errors = Vec::new();
                        for r in targets {
                            match fs::remove_dir_all(&r.path) {
                                Ok(()) => {
                                    freed = freed.saturating_add(r.size_bytes);
                                    count = count.saturating_add(1);
                                }
                                Err(e) => errors.push(format!("{} : {}", r.path.display(), e)),
                            }
                        }
                        let _ = tx_c.send(CleanerWorkerMsg::ResidualsRemoved {
                            freed,
                            count,
                            errors,
                        });
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur suppression résidus : {}", e));
                }
            }
        }
    }
}

fn render_exclusions_panel(
    ui: &mut egui::Ui,
    spec: &ThemeSpec,
    new_exclusion: &mut String,
    exclusions: &mut Vec<String>,
    journal_vacuum_mb: &mut u32,
    settings_dirty: &mut bool,
    next_status: &mut Option<String>,
) -> bool {
    let mut excl_added = false;
    studio_card(ui, spec, "Plafond de nettoyage Journald (Mo)", |_| {}, |ui| {
        ui.horizontal(|ui| {
            let resp = ui.add(egui::Slider::new(journal_vacuum_mb, 20..=1000).suffix(" Mo"));
            if resp.drag_stopped() || resp.lost_focus() {
                *settings_dirty = true;
            }
        });
    });
    ui.add_space(8.0);

    studio_card(
        ui,
        spec,
        "Exclusions globales (chemins ou motifs jamais touchés)",
        |_| {},
        |ui| {
            ui.horizontal(|ui| {
                ui.text_edit_singleline(new_exclusion);
                if ui.add(primary_coral_button("Ajouter", spec)).clicked() {
                    let trimmed = new_exclusion.trim().to_string();
                    let already = exclusions
                        .iter()
                        .any(|e| e.eq_ignore_ascii_case(&trimmed));
                    if !trimmed.is_empty() && !already {
                        exclusions.push(trimmed.clone());
                        new_exclusion.clear();
                        *settings_dirty = true;
                        excl_added = true;
                        *next_status = Some(format!(
                            "Exclusion '{}' ajoutée et appliquée immédiatement (insensible à la casse).",
                            trimmed
                        ));
                    }
                }
            });
            ui.add_space(6.0);
            let mut remove_idx: Option<usize> = None;
            for (idx, pat) in exclusions.iter().enumerate() {
                ui.horizontal(|ui| {
                    if ui.small_button("✕").clicked() {
                        remove_idx = Some(idx);
                    }
                    ui.label(
                        egui::RichText::new(pat)
                            .monospace()
                            .color(spec.text_primary),
                    );
                });
            }
            if let Some(i) = remove_idx {
                exclusions.remove(i);
                *settings_dirty = true;
            }
        },
    );
    excl_added
}

fn render_receipts_list(ui: &mut egui::Ui, spec: &ThemeSpec, receipts: &[CleanupReceipt]) {
    if receipts.is_empty() {
        ui.label(
            egui::RichText::new("Aucun reçu de nettoyage enregistré pour le moment.")
                .small()
                .color(spec.text_muted),
        );
        return;
    }
    ui.vertical(|ui| {
        for r in receipts {
            bento_card(ui, spec, "", None, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new(&r.receipt_id)
                            .strong()
                            .color(spec.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(&r.created_at[..r.created_at.len().min(19)])
                            .small()
                            .color(spec.text_muted),
                    );
                    if r.dry_run {
                        status_pill(ui, "SIMULATION", spec.info, spec.info_pill_bg);
                    }
                    status_pill(
                        ui,
                        &format!(
                            "{} ({} éléments, {} ms)",
                            format_bytes(r.bytes_freed),
                            r.items_deleted,
                            r.duration_ms
                        ),
                        spec.accent_primary,
                        spec.ok_pill_bg,
                    );
                });
                ui.label(
                    egui::RichText::new(format!(
                        "Catégories : {} | Statut : {}",
                        r.categories.join(", "),
                        r.notes
                    ))
                    .small()
                    .color(spec.text_muted),
                );
            });
            ui.add_space(4.0);
        }
    });
}
