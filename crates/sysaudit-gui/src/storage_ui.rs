use crate::i18n::Translations;
use crate::settings::pick_directory_native;
use crate::themes::{responsive_card_grid, ThemeSpec};
use crate::ui_kit::{
    bento_card, horizontal_metric_bar, kpi_hero_card, pill_tab, split_workspace, status_pill,
    studio_card, trend_badge, SPLIT_WORKSPACE_BREAKPOINT_PX,
};
use eframe::egui::{self, Color32, Pos2, Rect, Rounding, Stroke, Vec2};
use egui_extras::{Column, TableBuilder};
use egui_plot::{Line, Plot, PlotPoints};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::{format_bytes, StorageSnapshot};
use sysaudit_storage::analyzer::{
    analyze_directory_with_cancel, compute_treemap_layout, DirNode, DiskAnalysis,
};
use sysaudit_storage::duplicates::{
    delete_selected_duplicates, scan_duplicates_with_cancel, DuplicateDeleteReport,
    DuplicateScanResult,
};
use sysaudit_storage::large_empty::{scan_large_and_empty_with_cancel, LargeEmptyReport};
use sysaudit_storage::mounts::{list_real_mounts, MountInfo};
use sysaudit_storage::shredder::{detect_shred_caveats, shred_file_detailed, ShredReport};
use sysaudit_storage::snapshots::capture_mount_snapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageSubTab {
    Treemap,
    Duplicates,
    LargeEmpty,
    ShredderSnapshots,
}

#[derive(Debug, Clone)]
enum StorageConfirmAction {
    DeleteDuplicates,
    DeleteLargeFiles,
    DeleteEmptyDirs,
    ShredFile {
        path: String,
        passes: u8,
        caveats: Vec<String>,
    },
}

pub enum StorageWorkerMsg {
    MountsLoaded(Vec<MountInfo>),
    PickedRoot(Result<Option<String>, String>),
    AnalysisDone(Box<DiskAnalysis>),
    DuplicatesDone(Box<DuplicateScanResult>),
    DuplicatesDeleted(DuplicateDeleteReport),
    LargeEmptyDone(Box<LargeEmptyReport>),
    LargeEmptyDeleted {
        deleted_paths: Vec<PathBuf>,
        deleted_dirs: Vec<PathBuf>,
        count: usize,
        freed: u64,
        errors: Vec<String>,
    },
    ShredDone(Result<(String, ShredReport), String>),
    SnapshotsLoaded(Vec<StorageSnapshot>),
    SnapshotCaptured(Result<(StorageSnapshot, Vec<StorageSnapshot>), String>),
}

const TREEMAP_PALETTE: &[Color32] = &[
    Color32::from_rgb(14, 165, 233),
    Color32::from_rgb(99, 102, 241),
    Color32::from_rgb(16, 185, 129),
    Color32::from_rgb(245, 158, 11),
    Color32::from_rgb(236, 72, 153),
    Color32::from_rgb(139, 92, 246),
    Color32::from_rgb(20, 184, 166),
    Color32::from_rgb(249, 115, 22),
];

fn primary_coral_button(label: impl Into<String>, spec: &ThemeSpec) -> egui::Button<'static> {
    egui::Button::new(
        egui::RichText::new(label.into())
            .strong()
            .color(spec.on_accent),
    )
    .fill(spec.accent_primary)
    .stroke(Stroke::new(1.0_f32, spec.accent_primary))
    .rounding(Rounding::same(8.0_f32))
}

fn secondary_outlined_button(label: impl Into<String>, spec: &ThemeSpec) -> egui::Button<'static> {
    egui::Button::new(egui::RichText::new(label.into()).color(spec.text_primary))
        .fill(spec.card_elevated_bg)
        .stroke(Stroke::new(1.0_f32, spec.border_subtle))
        .rounding(Rounding::same(8.0_f32))
}

pub struct StorageState {
    pub sub_tab: StorageSubTab,
    pub busy: bool,
    pub status_msg: String,
    pub last_error: Option<String>,
    pub scan_cancel: Arc<AtomicBool>,

    // Partitions réelles (style duf)
    pub mounts: Vec<MountInfo>,
    pub show_mounts_bar: bool,
    mounts_loaded: bool,

    // Dossier cible partagé
    pub target_dir: String,

    // 1. Treemap & Types
    pub analysis: Option<DiskAnalysis>,
    pub zoom_trail: Vec<usize>,

    // 2. Doublons SHA-256 (pipeline 4 étages + cache SQLite)
    pub dup_min_kb: u64,
    pub dup_result: Option<DuplicateScanResult>,

    // 3. Gros fichiers, Symlinks brisés, 0 octet & Vides
    pub min_large_mb: u64,
    pub old_days: u64,
    pub large_empty: Option<LargeEmptyReport>,

    // 4. Shredder multi-passes
    pub shred_target: String,
    pub shred_passes: u8,
    pub shred_cancel: Arc<AtomicBool>,
    pub shred_warnings: Vec<String>,

    // 5. Snapshots SQLite
    pub snapshot_mount: String,
    pub snapshots: Vec<StorageSnapshot>,
    snapshots_loaded: bool,

    // Confirmation modale (UX-005)
    pending_confirm: Option<StorageConfirmAction>,
    pending_delete_dups: bool,
    pending_delete_large_files: bool,
    pending_delete_empty_dirs: bool,
    pending_shred_exec: Option<(String, u8)>,
}

impl Default for StorageState {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for StorageState {
    fn drop(&mut self) {
        self.shred_cancel.store(true, Ordering::SeqCst);
        self.scan_cancel.store(true, Ordering::SeqCst);
    }
}

impl StorageState {
    pub fn new() -> Self {
        let default_dir = std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string());
        Self {
            sub_tab: StorageSubTab::Treemap,
            busy: false,
            status_msg: "Sélectionnez une partition ou un dossier puis lancez une analyse (Treemap dédupliqué, Doublons 4 étages ou Gros fichiers/Symlinks).".to_string(),
            last_error: None,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            mounts: Vec::new(),
            show_mounts_bar: true,
            mounts_loaded: false,
            target_dir: default_dir,
            analysis: None,
            zoom_trail: Vec::new(),
            dup_min_kb: 100,
            dup_result: None,
            min_large_mb: 100,
            old_days: 90,
            large_empty: None,
            shred_target: String::new(),
            shred_passes: 3,
            shred_cancel: Arc::new(AtomicBool::new(false)),
            shred_warnings: Vec::new(),
            snapshot_mount: "/".to_string(),
            snapshots: Vec::new(),
            snapshots_loaded: false,
            pending_confirm: None,
            pending_delete_dups: false,
            pending_delete_large_files: false,
            pending_delete_empty_dirs: false,
            pending_shred_exec: None,
        }
    }

    fn request_reload_mounts(&mut self, tx: &Sender<StorageWorkerMsg>) {
        let tx_c = tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-storage-mounts".to_string())
            .spawn(move || {
                let _ = tx_c.send(StorageWorkerMsg::MountsLoaded(list_real_mounts()));
            })
        {
            self.last_error = Some(format!("Erreur chargement partitions : {}", e));
        }
    }

    fn request_reload_snapshots(&mut self, tx: &Sender<StorageWorkerMsg>) {
        let mount = self.snapshot_mount.clone();
        let tx_c = tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-storage-snaps".to_string())
            .spawn(move || {
                let db = HistoryStore::default_path();
                let rows = HistoryStore::open_readonly(&db)
                    .and_then(|s| s.recent_storage_snapshots(&mount, 30))
                    .unwrap_or_default();
                let _ = tx_c.send(StorageWorkerMsg::SnapshotsLoaded(rows));
            })
        {
            self.last_error = Some(format!("Erreur chargement snapshots : {}", e));
        }
    }

    pub fn handle_msg(&mut self, msg: StorageWorkerMsg) {
        self.busy = false;
        match msg {
            StorageWorkerMsg::MountsLoaded(list) => {
                if self.mounts_loaded {
                    self.status_msg = format!("{} partition(s) physique(s) détectée(s).", list.len());
                }
                self.mounts_loaded = true;
                self.mounts = list;
                self.last_error = None;
            }
            StorageWorkerMsg::PickedRoot(res) => match res {
                Ok(Some(chosen)) => {
                    self.target_dir = chosen;
                    self.status_msg = format!("Dossier cible : {}", self.target_dir);
                    self.last_error = None;
                }
                Ok(None) => {}
                Err(e) => self.last_error = Some(e),
            },
            StorageWorkerMsg::AnalysisDone(res) => {
                let hl_info = if res.hardlinks_skipped > 0 {
                    format!(", {} hardlink(s) dédupliqué(s)", res.hardlinks_skipped)
                } else {
                    String::new()
                };
                self.status_msg = format!(
                    "Analyse terminée en {} ms : {} dans {} fichier(s){}.",
                    res.duration_ms,
                    format_bytes(res.total_bytes),
                    res.total_files,
                    hl_info
                );
                self.zoom_trail.clear();
                self.analysis = Some(*res);
                self.last_error = None;
            }
            StorageWorkerMsg::DuplicatesDone(res) => {
                let res = *res;
                self.status_msg = format!(
                    "{} groupe(s) de doublons SHA-256 ({} récupérables, {} fichiers en {} ms | cache SQLite : {} hits, {} calculés, {} hardlinks ignorés).",
                    res.groups.len(),
                    format_bytes(res.total_wasted_bytes),
                    res.files_scanned,
                    res.duration_ms,
                    res.cache_hits,
                    res.cache_misses,
                    res.hardlinks_ignored
                );
                self.dup_result = Some(res);
                self.last_error = None;
            }
            StorageWorkerMsg::DuplicatesDeleted(rep) => {
                self.status_msg = format!(
                    "{} doublon(s) supprimé(s) — {} libérés (1 copie originale préservée par groupe).",
                    rep.deleted_count,
                    format_bytes(rep.bytes_freed)
                );
                self.last_error = if rep.errors.is_empty() {
                    None
                } else {
                    Some(rep.errors.join(" | "))
                };
                self.dup_result = None;
            }
            StorageWorkerMsg::LargeEmptyDone(rep) => {
                let rep = *rep;
                self.status_msg = format!(
                    "{} gros fichier(s), {} ancien(s) DL, {} dossier(s) vide(s), {} lien(s) brisé(s), {} fichier(s) 0 o.",
                    rep.large_files.len(),
                    rep.old_downloads.len(),
                    rep.empty_dirs.len(),
                    rep.broken_symlinks.len(),
                    rep.zero_byte_files.len()
                );
                self.large_empty = Some(rep);
                self.last_error = None;
            }
            StorageWorkerMsg::LargeEmptyDeleted {
                deleted_paths,
                deleted_dirs,
                count,
                freed,
                errors,
            } => {
                if let Some(ref mut rep) = self.large_empty {
                    if !deleted_paths.is_empty() {
                        let del_set: BTreeSet<PathBuf> = deleted_paths.into_iter().collect();
                        rep.large_files.retain(|f| !del_set.contains(&f.path));
                        rep.old_downloads.retain(|f| !del_set.contains(&f.path));
                        rep.broken_symlinks.retain(|s| !del_set.contains(&s.path));
                        rep.zero_byte_files.retain(|z| !del_set.contains(&z.path));
                    }
                    if !deleted_dirs.is_empty() {
                        let dir_set: BTreeSet<PathBuf> = deleted_dirs.into_iter().collect();
                        rep.empty_dirs.retain(|d| !dir_set.contains(&d.path));
                    }
                }
                self.status_msg = if freed > 0 {
                    format!("{} élément(s) supprimé(s) ({}).", count, format_bytes(freed))
                } else {
                    format!("{} élément(s) supprimé(s).", count)
                };
                self.last_error = if errors.is_empty() {
                    None
                } else {
                    Some(errors.join(" | "))
                };
            }
            StorageWorkerMsg::ShredDone(res) => match res {
                Ok((p, rep)) => {
                    self.status_msg = format!(
                        "Fichier broyé et détruit ({} passes) : {} ({}).",
                        rep.passes,
                        p,
                        format_bytes(rep.bytes_shredded)
                    );
                    self.shred_warnings = rep.warnings;
                    self.shred_target.clear();
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            },
            StorageWorkerMsg::SnapshotsLoaded(rows) => {
                self.snapshots_loaded = true;
                self.snapshots = rows;
            }
            StorageWorkerMsg::SnapshotCaptured(res) => match res {
                Ok((snap, rows)) => {
                    self.status_msg = format!(
                        "Snapshot enregistré ({}) : {} utilisés / {}.",
                        snap.mount_point,
                        format_bytes(snap.used_bytes),
                        format_bytes(snap.total_bytes)
                    );
                    self.snapshots = rows;
                    self.snapshots_loaded = true;
                    self.last_error = None;
                }
                Err(e) => self.last_error = Some(e),
            },
        }
    }

    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        tx: &Sender<StorageWorkerMsg>,
    ) {
        if !self.mounts_loaded {
            self.mounts_loaded = true;
            self.request_reload_mounts(tx);
        }

        ui.heading(egui::RichText::new(tr.storage_heading).color(spec.text_primary));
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

        // Sous-onglets simplifiés (4 pôles clairs)
        ui.horizontal_wrapped(|ui| {
            let tabs = [
                (StorageSubTab::Treemap, tr.storage_tab_treemap),
                (StorageSubTab::Duplicates, tr.storage_tab_duplicates),
                (StorageSubTab::LargeEmpty, tr.storage_tab_large_empty),
                (StorageSubTab::ShredderSnapshots, tr.storage_tab_shredder),
            ];
            for (tab, label) in tabs {
                let selected = self.sub_tab == tab;
                if pill_tab(ui, spec, label, selected).clicked() {
                    self.sub_tab = tab;
                    if tab == StorageSubTab::ShredderSnapshots {
                        self.request_reload_snapshots(tx);
                    }
                }
            }
        });
        ui.separator();

        if self.sub_tab == StorageSubTab::ShredderSnapshots && !self.snapshots_loaded {
            self.snapshots_loaded = true;
            self.request_reload_snapshots(tx);
        }

        // En-tête KPI résumé stockage
        let total_cap: u64 = self
            .mounts
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.total_bytes));
        let total_used: u64 = self
            .mounts
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.used_bytes));
        let total_avail: u64 = self
            .mounts
            .iter()
            .fold(0u64, |acc, m| acc.saturating_add(m.avail_bytes));
        let overall_pct = if total_cap > 0 {
            (total_used as f32) / (total_cap as f32)
        } else {
            0.0_f32
        };
        let (pct_fg, pct_bg) = if overall_pct >= 0.90 {
            (spec.err, spec.err_pill_bg)
        } else if overall_pct >= 0.75 {
            (spec.warn, spec.warn_pill_bg)
        } else {
            (spec.ok, spec.ok_pill_bg)
        };
        let pct_label = format!("{:.0}%", overall_pct * 100.0);
        let mounts_val = format!("{} partition(s)", self.mounts.len());
        let used_val = format_bytes(total_used);
        let cap_sub = format!("Sur {} au total", format_bytes(total_cap));
        let avail_val = format_bytes(total_avail);
        let target_sub = format!("Cible : {}", self.target_dir);
        let scan_sub = self
            .analysis
            .as_ref()
            .map(|a| format!("Dernier scan : {}", format_bytes(a.total_bytes)));

        let sub_tab = self.sub_tab;
        let busy = self.busy;
        let has_zoom_trail = !self.zoom_trail.is_empty();
        let any_dup_del = self.dup_result.as_ref().is_some_and(|r| {
            r.groups
                .iter()
                .any(|g| g.files.iter().any(|f| !f.keep_locked && f.selected_for_delete))
        });
        let any_large_file = self.large_empty.as_ref().is_some_and(|rep| {
            rep.large_files.iter().any(|f| f.selected)
                || rep.old_downloads.iter().any(|f| f.selected)
                || rep.broken_symlinks.iter().any(|s| s.selected)
                || rep.zero_byte_files.iter().any(|z| z.selected)
        });
        let any_empty_dir = self
            .large_empty
            .as_ref()
            .is_some_and(|rep| rep.empty_dirs.iter().any(|d| d.selected));
        let mount_choices: Vec<String> = if self.mounts.is_empty() {
            vec!["/".to_string(), "/home".to_string(), "/data".to_string()]
        } else {
            self.mounts.iter().map(|m| m.mount_point.clone()).collect()
        };
        let prev_snap_mount = self.snapshot_mount.clone();

        let mut do_reload_mounts = false;
        let mut do_pick_dir = false;
        let mut pick_mount: Option<String> = None;
        let mut do_treemap_scan = false;
        let mut do_cancel_scan = false;
        let mut do_zoom_pop = false;
        let mut do_zoom_clear = false;
        let mut do_dup_scan = false;
        let mut do_dup_confirm = false;
        let mut do_large_scan = false;
        let mut do_large_del_files_confirm = false;
        let mut do_large_del_dirs_confirm = false;
        let mut do_shred_confirm = false;
        let mut do_cancel_shred = false;
        let mut do_snap_capture = false;

        let mounts_ref = &self.mounts;
        let analysis_ref = &self.analysis;
        let shred_warnings_ref = &self.shred_warnings;
        let snapshots_ref = &self.snapshots;
        let show_mounts_bar = &mut self.show_mounts_bar;
        let target_dir = &mut self.target_dir;
        let zoom_trail = &mut self.zoom_trail;
        let dup_min_kb = &mut self.dup_min_kb;
        let dup_result = &mut self.dup_result;
        let min_large_mb = &mut self.min_large_mb;
        let old_days = &mut self.old_days;
        let large_empty = &mut self.large_empty;
        let shred_target = &mut self.shred_target;
        let shred_passes = &mut self.shred_passes;
        let snapshot_mount = &mut self.snapshot_mount;

        ui.push_id(("storage_split", sub_tab as u8), |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    // Colonne gauche : cible, KPIs et contrôles de scan/shredder/snapshot
                    bento_card(ui, spec, "Dossier cible", None, |ui| {
                        ui.label(
                            egui::RichText::new(tr.storage_target_dir_label)
                                .color(spec.text_primary),
                        );
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(target_dir)
                                    .desired_width(220.0),
                            );
                            if ui
                                .add_enabled(
                                    !busy,
                                    secondary_outlined_button(tr.browse_btn, spec),
                                )
                                .clicked()
                            {
                                do_pick_dir = true;
                            }
                        });
                    });
                    ui.add_space(6.0);

                    kpi_hero_card(
                        ui,
                        spec,
                        "PARTITIONS",
                        &mounts_val,
                        Some(("ACTIVES", spec.ok, spec.ok_pill_bg)),
                        Some(&target_sub),
                    );
                    ui.add_space(4.0);
                    kpi_hero_card(
                        ui,
                        spec,
                        "ESPACE UTILISÉ",
                        &used_val,
                        Some((&pct_label, pct_fg, pct_bg)),
                        Some(&cap_sub),
                    );
                    ui.add_space(4.0);
                    kpi_hero_card(
                        ui,
                        spec,
                        "ESPACE LIBRE",
                        &avail_val,
                        Some(("DISPONIBLE", spec.info, spec.info_pill_bg)),
                        scan_sub.as_deref(),
                    );
                    ui.add_space(8.0);

                    match sub_tab {
                        StorageSubTab::Treemap => {
                            studio_card(
                                ui,
                                spec,
                                "Contrôles Treemap",
                                |ui| {
                                    trend_badge(
                                        ui,
                                        "Hardlinks dédupliqués",
                                        spec.info,
                                        spec.info_pill_bg,
                                    );
                                },
                                |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                primary_coral_button("Analyser le dossier", spec),
                                            )
                                            .clicked()
                                        {
                                            do_treemap_scan = true;
                                        }
                                        if busy
                                            && ui
                                                .add(secondary_outlined_button("Annuler", spec))
                                                .clicked()
                                        {
                                            do_cancel_scan = true;
                                        }
                                    });
                                    if has_zoom_trail {
                                        ui.add_space(4.0);
                                        ui.horizontal_wrapped(|ui| {
                                            if ui
                                                .add(secondary_outlined_button(
                                                    "← Dossier parent",
                                                    spec,
                                                ))
                                                .clicked()
                                            {
                                                do_zoom_pop = true;
                                            }
                                            if ui
                                                .add(secondary_outlined_button("Racine", spec))
                                                .clicked()
                                            {
                                                do_zoom_clear = true;
                                            }
                                        });
                                    }
                                },
                            );
                        }
                        StorageSubTab::Duplicates => {
                            studio_card(
                                ui,
                                spec,
                                "Contrôles Doublons SHA-256",
                                |ui| {
                                    trend_badge(ui, "4 étages + SQLite", spec.info, spec.info_pill_bg);
                                },
                                |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new("Taille minimale :")
                                                .color(spec.text_primary),
                                        );
                                        ui.add(
                                            egui::DragValue::new(dup_min_kb)
                                                .range(1..=1_000_000)
                                                .suffix(" Ko"),
                                        );
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                primary_coral_button(
                                                    "Rechercher doublons SHA-256",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            do_dup_scan = true;
                                        }
                                        if ui
                                            .add_enabled(
                                                !busy && any_dup_del,
                                                secondary_outlined_button(
                                                    "Supprimer les doublons cochés",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            do_dup_confirm = true;
                                        }
                                        if busy
                                            && ui
                                                .add(secondary_outlined_button("Annuler", spec))
                                                .clicked()
                                        {
                                            do_cancel_scan = true;
                                        }
                                    });
                                },
                            );
                        }
                        StorageSubTab::LargeEmpty => {
                            studio_card(
                                ui,
                                spec,
                                "Contrôles Gros fichiers & Vides",
                                |_| {},
                                |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new("Gros fichier >=")
                                                .color(spec.text_primary),
                                        );
                                        ui.add(
                                            egui::DragValue::new(min_large_mb)
                                                .range(1..=100_000)
                                                .suffix(" Mo"),
                                        );
                                    });
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new("Téléchargements >=")
                                                .color(spec.text_primary),
                                        );
                                        ui.add(
                                            egui::DragValue::new(old_days)
                                                .range(1..=3650)
                                                .suffix(" j"),
                                        );
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                primary_coral_button("Analyser", spec),
                                            )
                                            .clicked()
                                        {
                                            do_large_scan = true;
                                        }
                                        if busy
                                            && ui
                                                .add(secondary_outlined_button("Annuler", spec))
                                                .clicked()
                                        {
                                            do_cancel_scan = true;
                                        }
                                    });
                                    ui.add_space(4.0);
                                    ui.horizontal_wrapped(|ui| {
                                        if ui
                                            .add_enabled(
                                                !busy && any_large_file,
                                                secondary_outlined_button(
                                                    "Supprimer fichiers/liens cochés",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            do_large_del_files_confirm = true;
                                        }
                                        if ui
                                            .add_enabled(
                                                !busy && any_empty_dir,
                                                secondary_outlined_button(
                                                    "Supprimer dossiers vides cochés",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            do_large_del_dirs_confirm = true;
                                        }
                                    });
                                },
                            );
                        }
                        StorageSubTab::ShredderSnapshots => {
                            studio_card(
                                ui,
                                spec,
                                "Broyeur de Fichiers Sécurisé (Shredder Multi-Passes)",
                                |ui| {
                                    trend_badge(ui, "CSPRNG", spec.warn, spec.warn_pill_bg);
                                },
                                |ui| {
                                    ui.label(
                                        egui::RichText::new(
                                            "Écrase le contenu avec le CSPRNG OS (/dev/urandom) + sync disque + renommage avant suppression. Les répertoires système sont strictement bloqués.",
                                        )
                                        .small()
                                        .color(spec.text_muted),
                                    );
                                    ui.add_space(4.0);
                                    ui.label(
                                        egui::RichText::new("Chemin absolu du fichier :")
                                            .color(spec.text_primary),
                                    );
                                    ui.add(
                                        egui::TextEdit::singleline(shred_target)
                                            .desired_width(260.0),
                                    );
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new("Passes :")
                                                .color(spec.text_primary),
                                        );
                                        for (passes, lbl) in [
                                            (1u8, tr.storage_shred_1pass),
                                            (3u8, tr.storage_shred_3pass),
                                            (7u8, tr.storage_shred_7pass),
                                        ] {
                                            if pill_tab(ui, spec, lbl, *shred_passes == passes)
                                                .clicked()
                                            {
                                                *shred_passes = passes;
                                            }
                                        }
                                    });
                                    ui.add_space(6.0);
                                    ui.horizontal_wrapped(|ui| {
                                        let can_shred = !busy && !shred_target.trim().is_empty();
                                        if ui
                                            .add_enabled(
                                                can_shred,
                                                primary_coral_button(
                                                    "Broyer définitivement",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            do_shred_confirm = true;
                                        }
                                        if busy
                                            && ui
                                                .add(secondary_outlined_button("Annuler", spec))
                                                .clicked()
                                        {
                                            do_cancel_shred = true;
                                        }
                                    });
                                },
                            );
                            ui.add_space(6.0);
                            studio_card(
                                ui,
                                spec,
                                "Capture de Snapshot SQLite",
                                |_| {},
                                |ui| {
                                    ui.horizontal_wrapped(|ui| {
                                        ui.label(
                                            egui::RichText::new("Point de montage :")
                                                .color(spec.text_primary),
                                        );
                                        egui::ComboBox::from_id_salt("snap_mount")
                                            .selected_text(snapshot_mount.as_str())
                                            .show_ui(ui, |ui| {
                                                for m in &mount_choices {
                                                    ui.selectable_value(
                                                        snapshot_mount,
                                                        m.clone(),
                                                        m,
                                                    );
                                                }
                                            });
                                    });
                                    ui.add_space(4.0);
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            primary_coral_button("Capturer un snapshot", spec),
                                        )
                                        .clicked()
                                    {
                                        do_snap_capture = true;
                                    }
                                },
                            );
                        }
                    }
                },
                |ui| {
                    // Colonne droite : partitions et résultats détaillés
                    ui.horizontal_wrapped(|ui| {
                        let lbl = if *show_mounts_bar {
                            "Masquer partitions"
                        } else {
                            "Afficher partitions"
                        };
                        if ui.add(secondary_outlined_button(lbl, spec)).clicked() {
                            *show_mounts_bar = !*show_mounts_bar;
                        }
                        if ui
                            .add_enabled(
                                !busy,
                                secondary_outlined_button("Actualiser partitions", spec),
                            )
                            .clicked()
                        {
                            do_reload_mounts = true;
                        }
                    });

                    if *show_mounts_bar && !mounts_ref.is_empty() {
                        ui.add_space(4.0);
                        responsive_card_grid(
                            ui,
                            spec,
                            240.0,
                            8.0,
                            mounts_ref.len(),
                            |ui, idx| {
                                let m = &mounts_ref[idx];
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new(&m.mount_point)
                                            .strong()
                                            .color(spec.text_primary),
                                    );
                                    status_pill(ui, &m.fs_type, spec.info, spec.info_pill_bg);
                                    if ui.add(secondary_outlined_button("Cibler", spec)).clicked() {
                                        pick_mount = Some(m.mount_point.clone());
                                    }
                                });
                                ui.add_space(4.0);
                                let bar_col = if m.used_pct >= 0.90 {
                                    spec.err
                                } else if m.used_pct >= 0.75 {
                                    spec.warn
                                } else {
                                    spec.accent_primary
                                };
                                horizontal_metric_bar(
                                    ui,
                                    &format!(
                                        "{} / {}",
                                        format_bytes(m.used_bytes),
                                        format_bytes(m.total_bytes)
                                    ),
                                    m.used_pct,
                                    &format!("{:.0}%", m.used_pct * 100.0),
                                    bar_col,
                                );
                                let ino_txt = if m.inodes_total > 0 {
                                    format!(
                                        "Libre : {} | Inodes : {:.0}%",
                                        format_bytes(m.avail_bytes),
                                        m.inodes_pct * 100.0
                                    )
                                } else {
                                    format!(
                                        "{} {}",
                                        tr.storage_free_prefix,
                                        format_bytes(m.avail_bytes)
                                    )
                                };
                                ui.add_space(2.0);
                                ui.label(
                                    egui::RichText::new(ino_txt).small().color(spec.text_muted),
                                );
                            },
                        );
                    }
                    ui.add_space(8.0);

                    match sub_tab {
                        StorageSubTab::Treemap => {
                            Self::render_treemap_results(ui, spec, analysis_ref, zoom_trail);
                        }
                        StorageSubTab::Duplicates => {
                            Self::render_duplicates_results(ui, spec, dup_result);
                        }
                        StorageSubTab::LargeEmpty => {
                            Self::render_large_empty_results(ui, spec, large_empty);
                        }
                        StorageSubTab::ShredderSnapshots => {
                            if !shred_warnings_ref.is_empty() {
                                bento_card(ui, spec, "Avertissements Shredder", None, |ui| {
                                    for w in shred_warnings_ref {
                                        ui.colored_label(spec.warn, format!("! {}", w));
                                    }
                                });
                                ui.add_space(6.0);
                            }
                            ui.label(
                                egui::RichText::new(
                                    "Historique & Snapshots de Stockage (SQLite)",
                                )
                                .strong()
                                .color(spec.text_primary),
                            );
                            ui.add_space(4.0);
                            Self::render_snapshots_results(
                                ui,
                                spec,
                                prev_snap_mount.as_str(),
                                snapshots_ref,
                            );
                        }
                    }
                },
            );
        });

        if self.snapshot_mount != prev_snap_mount {
            self.request_reload_snapshots(tx);
        }
        if do_reload_mounts {
            self.request_reload_mounts(tx);
        }
        if let Some(mp) = pick_mount {
            self.target_dir = mp.clone();
            self.snapshot_mount = mp;
            self.status_msg = format!("Partition sélectionnée : {}", self.target_dir);
        }
        if do_pick_dir {
            let init = self.target_dir.clone();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-storage-pick".to_string())
                .spawn(move || {
                    let _ = tx_c.send(StorageWorkerMsg::PickedRoot(pick_directory_native(&init)));
                })
            {
                self.last_error = Some(format!("Erreur sélecteur dossier : {}", e));
            }
        }
        if do_zoom_pop {
            self.zoom_trail.pop();
        }
        if do_zoom_clear {
            self.zoom_trail.clear();
        }
        if do_cancel_scan {
            self.scan_cancel.store(true, Ordering::SeqCst);
        }
        if do_cancel_shred {
            self.shred_cancel.store(true, Ordering::SeqCst);
        }
        if do_treemap_scan && !self.busy {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg = format!(
                "Analyse disque (déduplication hardlinks) en cours sur {}...",
                self.target_dir
            );
            let path = PathBuf::from(&self.target_dir);
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-treemap".to_string())
                .spawn(move || {
                    let res = analyze_directory_with_cancel(&path, 3, &cancel);
                    let _ = tx_c.send(StorageWorkerMsg::AnalysisDone(Box::new(res)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur lancement Treemap : {}", e));
            }
        }
        if do_dup_scan && !self.busy {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg =
                "Scan doublons 4 étages (Taille -> Tête/Queue -> Cache SQLite -> SHA-256)..."
                    .to_string();
            let path = PathBuf::from(&self.target_dir);
            let min_bytes = self.dup_min_kb.saturating_mul(1024);
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-dups-scan".to_string())
                .spawn(move || {
                    let res = scan_duplicates_with_cancel(&path, min_bytes, &cancel);
                    let _ = tx_c.send(StorageWorkerMsg::DuplicatesDone(Box::new(res)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur scan doublons : {}", e));
            }
        }
        if do_dup_confirm {
            self.pending_confirm = Some(StorageConfirmAction::DeleteDuplicates);
        }
        if self.pending_delete_dups {
            self.pending_delete_dups = false;
            if !self.busy {
                if let Some(ref res) = self.dup_result {
                    self.busy = true;
                    self.status_msg =
                        "Suppression des doublons sélectionnés (1 copie conservée)...".to_string();
                    let groups = res.groups.clone();
                    let tx_c = tx.clone();
                    if let Err(e) = std::thread::Builder::new()
                        .name("sysaudit-dups-del".to_string())
                        .spawn(move || {
                            let rep = delete_selected_duplicates(&groups);
                            let _ = tx_c.send(StorageWorkerMsg::DuplicatesDeleted(rep));
                        })
                    {
                        self.busy = false;
                        self.last_error = Some(format!("Erreur suppression doublons : {}", e));
                    }
                }
            }
        }
        if do_large_scan && !self.busy {
            self.busy = true;
            self.scan_cancel.store(false, Ordering::SeqCst);
            self.status_msg =
                "Scan gros fichiers, anciens DL, liens brisés, fichiers 0 o et dossiers vides..."
                    .to_string();
            let path = PathBuf::from(&self.target_dir);
            let min_mb = self.min_large_mb;
            let days = self.old_days;
            let cancel = Arc::clone(&self.scan_cancel);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-large-empty".to_string())
                .spawn(move || {
                    let rep = scan_large_and_empty_with_cancel(&path, min_mb, days, &cancel);
                    let _ = tx_c.send(StorageWorkerMsg::LargeEmptyDone(Box::new(rep)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur scan gros/vides : {}", e));
            }
        }
        if do_large_del_files_confirm {
            self.pending_confirm = Some(StorageConfirmAction::DeleteLargeFiles);
        }
        if do_large_del_dirs_confirm {
            self.pending_confirm = Some(StorageConfirmAction::DeleteEmptyDirs);
        }
        let exec_files = self.pending_delete_large_files;
        let exec_dirs = self.pending_delete_empty_dirs;
        self.pending_delete_large_files = false;
        self.pending_delete_empty_dirs = false;
        if exec_files && !self.busy {
            if let Some(ref rep) = self.large_empty {
                let files: Vec<(PathBuf, u64)> = rep
                    .large_files
                    .iter()
                    .chain(rep.old_downloads.iter())
                    .filter(|f| f.selected)
                    .map(|f| (f.path.clone(), f.size_bytes))
                    .collect();
                let links: Vec<PathBuf> = rep
                    .broken_symlinks
                    .iter()
                    .filter(|s| s.selected)
                    .map(|s| s.path.clone())
                    .collect();
                let zeros: Vec<PathBuf> = rep
                    .zero_byte_files
                    .iter()
                    .filter(|z| z.selected)
                    .map(|z| z.path.clone())
                    .collect();
                self.busy = true;
                self.status_msg =
                    "Suppression asynchrone des fichiers/liens sélectionnés...".to_string();
                let tx_c = tx.clone();
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-storage-del".to_string())
                    .spawn(move || {
                        let mut deleted_paths = Vec::new();
                        let mut errors = Vec::new();
                        let mut freed = 0u64;
                        let mut count = 0usize;
                        for (p, sz) in files {
                            match fs::remove_file(&p) {
                                Ok(()) => {
                                    freed = freed.saturating_add(sz);
                                    count = count.saturating_add(1);
                                    deleted_paths.push(p);
                                }
                                Err(e) => errors.push(format!("{} : {}", p.display(), e)),
                            }
                        }
                        for p in links.into_iter().chain(zeros) {
                            match fs::remove_file(&p) {
                                Ok(()) => {
                                    count = count.saturating_add(1);
                                    deleted_paths.push(p);
                                }
                                Err(e) => errors.push(format!("{} : {}", p.display(), e)),
                            }
                        }
                        let _ = tx_c.send(StorageWorkerMsg::LargeEmptyDeleted {
                            deleted_paths,
                            deleted_dirs: Vec::new(),
                            count,
                            freed,
                            errors,
                        });
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur suppression fichiers : {}", e));
                }
            }
        } else if exec_dirs && !self.busy {
            if let Some(ref rep) = self.large_empty {
                let dirs: Vec<PathBuf> = rep
                    .empty_dirs
                    .iter()
                    .filter(|d| d.selected)
                    .map(|d| d.path.clone())
                    .collect();
                self.busy = true;
                self.status_msg =
                    "Suppression asynchrone des dossiers vides sélectionnés...".to_string();
                let tx_c = tx.clone();
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-storage-rmdir".to_string())
                    .spawn(move || {
                        let mut deleted_dirs = Vec::new();
                        let mut errors = Vec::new();
                        let mut count = 0usize;
                        for d in dirs {
                            match fs::remove_dir(&d) {
                                Ok(()) => {
                                    count = count.saturating_add(1);
                                    deleted_dirs.push(d);
                                }
                                Err(e) => errors.push(format!("{} : {}", d.display(), e)),
                            }
                        }
                        let _ = tx_c.send(StorageWorkerMsg::LargeEmptyDeleted {
                            deleted_paths: Vec::new(),
                            deleted_dirs,
                            count,
                            freed: 0,
                            errors,
                        });
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur suppression dossiers : {}", e));
                }
            }
        }
        if do_shred_confirm {
            let target = self.shred_target.trim().to_string();
            let caveats = detect_shred_caveats(PathBuf::from(&target).as_path());
            self.pending_confirm = Some(StorageConfirmAction::ShredFile {
                path: target,
                passes: self.shred_passes,
                caveats,
            });
        }
        if let Some((target, passes)) = self.pending_shred_exec.take() {
            if !self.busy {
                self.busy = true;
                self.shred_cancel.store(false, Ordering::SeqCst);
                let cancel = Arc::clone(&self.shred_cancel);
                let tx_c = tx.clone();
                self.status_msg = format!("Broyage ({} passes) en cours sur {}...", passes, target);
                if let Err(e) = std::thread::Builder::new()
                    .name("sysaudit-shredder".to_string())
                    .spawn(move || {
                        let res = shred_file_detailed(
                            PathBuf::from(&target).as_path(),
                            passes,
                            false,
                            &cancel,
                        )
                        .map(|rep| (target, rep))
                        .map_err(|e| e.to_string());
                        let _ = tx_c.send(StorageWorkerMsg::ShredDone(res));
                    })
                {
                    self.busy = false;
                    self.last_error = Some(format!("Erreur lancement Shredder : {}", e));
                }
            }
        }
        if do_snap_capture && !self.busy {
            self.busy = true;
            let mount = self.snapshot_mount.clone();
            let top_json = self
                .analysis
                .as_ref()
                .and_then(|a| {
                    let tops: Vec<(String, u64)> = a
                        .root
                        .children
                        .iter()
                        .take(5)
                        .map(|c| (c.name.clone(), c.size_bytes))
                        .collect();
                    serde_json::to_string(&tops).ok()
                })
                .unwrap_or_else(|| "[]".to_string());
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-snap-cap".to_string())
                .spawn(move || {
                    let res = capture_mount_snapshot(&mount, top_json).map(|snap| {
                        let db = HistoryStore::default_path();
                        let rows = HistoryStore::open_readonly(&db)
                            .and_then(|s| s.recent_storage_snapshots(&mount, 30))
                            .unwrap_or_default();
                        (snap, rows)
                    });
                    let _ = tx_c.send(StorageWorkerMsg::SnapshotCaptured(res));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur capture snapshot : {}", e));
            }
        }

        self.render_confirm_modal(ui.ctx(), spec, tr);
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context, spec: &ThemeSpec, tr: &Translations) {
        let Some(action) = self.pending_confirm.clone() else {
            return;
        };
        let mut open = true;
        let modal_frame = egui::Frame::window(&ctx.style())
            .fill(spec.card_elevated_bg)
            .stroke(Stroke::new(1.0_f32, spec.border_subtle))
            .rounding(Rounding::same(14.0_f32))
            .inner_margin(egui::Margin::same(16.0_f32));
        egui::Window::new(tr.storage_modal_title)
            .collapsible(false)
            .resizable(false)
            .frame(modal_frame)
            .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
            .open(&mut open)
            .show(ctx, |ui| {
                status_pill(ui, tr.status_warning, spec.warn, spec.warn_pill_bg);
                ui.add_space(6.0);
                match &action {
                    StorageConfirmAction::DeleteDuplicates => {
                        ui.label(
                            egui::RichText::new(tr.storage_modal_del_dups_body)
                                .color(spec.text_primary),
                        );
                    }
                    StorageConfirmAction::DeleteLargeFiles => {
                        ui.label(
                            egui::RichText::new(tr.storage_modal_del_large_body)
                                .color(spec.text_primary),
                        );
                    }
                    StorageConfirmAction::DeleteEmptyDirs => {
                        ui.label(
                            egui::RichText::new(tr.storage_modal_del_empty_body)
                                .color(spec.text_primary),
                        );
                    }
                    StorageConfirmAction::ShredFile {
                        path,
                        passes,
                        caveats,
                    } => {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} ({}):",
                                tr.storage_modal_shred_prefix, passes
                            ))
                            .color(spec.text_primary),
                        );
                        ui.label(
                            egui::RichText::new(path)
                                .monospace()
                                .color(spec.text_primary),
                        );
                        for w in caveats {
                            ui.colored_label(spec.warn, format!("! {}", w));
                        }
                    }
                }
                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let confirm_btn = egui::Button::new(
                        egui::RichText::new(tr.btn_confirm).color(spec.err).strong(),
                    )
                    .fill(spec.err_pill_bg)
                    .stroke(Stroke::new(1.0_f32, spec.err))
                    .rounding(Rounding::same(6.0_f32));
                    if ui.add(confirm_btn).clicked() {
                        match action {
                            StorageConfirmAction::DeleteDuplicates => self.pending_delete_dups = true,
                            StorageConfirmAction::DeleteLargeFiles => {
                                self.pending_delete_large_files = true
                            }
                            StorageConfirmAction::DeleteEmptyDirs => {
                                self.pending_delete_empty_dirs = true
                            }
                            StorageConfirmAction::ShredFile { path, passes, .. } => {
                                self.pending_shred_exec = Some((path, passes));
                            }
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

    fn render_treemap_results(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        analysis: &Option<DiskAnalysis>,
        zoom_trail: &mut Vec<usize>,
    ) {
        let Some(ref analysis) = analysis else {
            studio_card(
                ui,
                spec,
                "Treemap interactif & répartition par types (déduplication hardlinks)",
                |_| {},
                |ui| {
                    ui.label(
                        egui::RichText::new(
                            "Cliquez sur 'Analyser le dossier' pour visualiser les plus gros répertoires sans double-compter les liens physiques (hardlinks). Cliquez sur un bloc du Treemap pour zoomer.",
                        )
                        .small()
                        .color(spec.text_muted),
                    );
                },
            );
            return;
        };

        let mut current: &DirNode = &analysis.root;
        let mut crumbs = vec![current.name.clone()];
        for &idx in zoom_trail.iter() {
            if let Some(child) = current.children.get(idx) {
                current = child;
                crumbs.push(current.name.clone());
            } else {
                break;
            }
        }

        ui.label(
            egui::RichText::new(format!(
                "Emplacement : {} — {} ({} fichiers)",
                crumbs.join(" / "),
                format_bytes(current.size_bytes),
                current.file_count
            ))
            .small()
            .color(spec.text_muted),
        );

        let rects = compute_treemap_layout(&current.children, 28);
        let avail_w = ui.available_width().max(260.0);
        let map_h = 250.0_f32;
        let (canvas_rect, _) =
            ui.allocate_exact_size(Vec2::new(avail_w, map_h), egui::Sense::hover());
        let painter = ui.painter();

        let mut zoom_target: Option<usize> = None;

        for (i, item) in rects.iter().enumerate() {
            let r = Rect::from_min_max(
                Pos2::new(
                    canvas_rect.left() + item.x * avail_w + 1.5,
                    canvas_rect.top() + item.y * map_h + 1.5,
                ),
                Pos2::new(
                    canvas_rect.left() + (item.x + item.w) * avail_w - 1.5,
                    canvas_rect.top() + (item.y + item.h) * map_h - 1.5,
                ),
            );
            if r.width() < 2.0 || r.height() < 2.0 {
                continue;
            }

            let resp = ui.interact(
                r,
                ui.id().with(("tm", i, &item.name)),
                egui::Sense::click(),
            );
            let base_col = TREEMAP_PALETTE[i % TREEMAP_PALETTE.len()];
            let fill = if resp.hovered() {
                Color32::from_rgba_unmultiplied(base_col.r(), base_col.g(), base_col.b(), 235)
            } else {
                Color32::from_rgba_unmultiplied(base_col.r(), base_col.g(), base_col.b(), 185)
            };

            painter.rect_filled(r, Rounding::same(5.0_f32), fill);
            painter.rect_stroke(
                r,
                Rounding::same(5.0_f32),
                Stroke::new(1.0_f32, spec.border_subtle),
            );

            if r.width() > 64.0 && r.height() > 28.0 {
                let pct = if current.size_bytes > 0 {
                    (item.size_bytes as f64 / current.size_bytes as f64) * 100.0
                } else {
                    0.0
                };
                let prefix = if item.is_dir { "▸ " } else { "" };
                let label = format!(
                    "{}{}\n{} ({:.1}%)",
                    prefix,
                    item.name,
                    format_bytes(item.size_bytes),
                    pct
                );
                painter.with_clip_rect(r.shrink(4.0)).text(
                    Pos2::new(r.left() + 6.0, r.top() + 5.0),
                    egui::Align2::LEFT_TOP,
                    label,
                    egui::FontId::proportional(11.5),
                    Color32::WHITE,
                );
            }

            let pct = if current.size_bytes > 0 {
                (item.size_bytes as f64 / current.size_bytes as f64) * 100.0
            } else {
                0.0
            };
            resp.clone().on_hover_text(format!(
                "{}\n{}\n{} ({:.1}%){}",
                item.name,
                item.path.display(),
                format_bytes(item.size_bytes),
                pct,
                if item.is_dir {
                    "\n(Cliquer pour zoomer)"
                } else {
                    ""
                }
            ));

            if resp.clicked() && item.is_dir {
                if let Some(child) = current.children.get(item.index) {
                    if !child.children.is_empty() {
                        zoom_target = Some(item.index);
                    }
                }
            }
        }

        if let Some(idx) = zoom_target {
            zoom_trail.push(idx);
        }

        ui.add_space(10.0);
        studio_card(
            ui,
            spec,
            "Répartition par types de fichiers",
            |ui| {
                trend_badge(
                    ui,
                    &format!("{} fichier(s)", analysis.total_files),
                    spec.info,
                    spec.info_pill_bg,
                );
            },
            |ui| {
                let kinds = &analysis.kinds;
                for (idx, k) in kinds.iter().enumerate() {
                    let ratio = if analysis.total_bytes > 0 {
                        (k.bytes as f32) / (analysis.total_bytes as f32)
                    } else {
                        0.0_f32
                    };
                    let color = match idx {
                        0 => spec.accent_primary,
                        1 => spec.warn,
                        2 => spec.accent_secondary,
                        _ => spec.info,
                    };
                    horizontal_metric_bar(
                        ui,
                        &format!("{} ({} fichier(s))", k.kind.label(), k.files),
                        ratio,
                        &format!("{} ({:.1}%)", format_bytes(k.bytes), ratio * 100.0),
                        color,
                    );
                    ui.add_space(4.0);
                }
            },
        );
    }

    fn render_duplicates_results(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        dup_result: &mut Option<DuplicateScanResult>,
    ) {
        let Some(ref mut res) = dup_result else {
            studio_card(
                ui,
                spec,
                "Détecteur de doublons SHA-256 haute performance (4 étages + cache SQLite)",
                |_| {},
                |ui| {
                    ui.label(
                        egui::RichText::new(
                            "Les hardlinks identiques sont ignorés, les empreintes déjà calculées sont réutilisées depuis SQLite (hash_cache) et la première copie de chaque groupe reste verrouillée [ORIGINAL CONSERVÉ].",
                        )
                        .small()
                        .color(spec.text_muted),
                    );
                },
            );
            return;
        };

        // Aplatissement léger (indices uniquement) pour virtualisation 60 FPS TableBuilder
        let mut flat_rows: Vec<(usize, usize)> = Vec::new();
        for (gi, g) in res.groups.iter().enumerate() {
            for fi in 0..g.files.len() {
                flat_rows.push((gi, fi));
            }
        }

        ui.label(
            egui::RichText::new(format!(
                "Affichage virtualisé 60 FPS : {} groupe(s), {} fichier(s), {} récupérables",
                res.groups.len(),
                flat_rows.len(),
                format_bytes(res.total_wasted_bytes)
            ))
            .small()
            .color(spec.text_muted),
        );
        ui.add_space(4.0);

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(150.0).at_least(130.0))
            .column(Column::initial(125.0).at_least(100.0))
            .column(Column::initial(95.0).at_least(75.0))
            .column(Column::remainder().at_least(220.0))
            .header(24.0, |mut header| {
                header.col(|ui| {
                    ui.label(
                        egui::RichText::new("Statut / Action")
                            .strong()
                            .color(spec.text_primary),
                    );
                });
                header.col(|ui| {
                    ui.label(
                        egui::RichText::new("Groupe (SHA-256)")
                            .strong()
                            .color(spec.text_primary),
                    );
                });
                header.col(|ui| {
                    ui.label(
                        egui::RichText::new("Taille")
                            .strong()
                            .color(spec.text_primary),
                    );
                });
                header.col(|ui| {
                    ui.label(
                        egui::RichText::new("Chemin du fichier")
                            .strong()
                            .color(spec.text_primary),
                    );
                });
            })
            .body(|body| {
                body.rows(28.0, flat_rows.len(), |mut row| {
                    let (gi, fi) = flat_rows[row.index()];
                    let group_size = res.groups[gi].file_size;
                    let sha_prefix = res.groups[gi].sha256[..res.groups[gi].sha256.len().min(10)]
                        .to_string();
                    let f = &mut res.groups[gi].files[fi];

                    row.col(|ui| {
                        if f.keep_locked {
                            ui.colored_label(spec.ok, "[ORIGINAL CONSERVÉ]");
                        } else {
                            ui.checkbox(&mut f.selected_for_delete, "Supprimer");
                        }
                    });
                    row.col(|ui| {
                        ui.label(
                            egui::RichText::new(format!("#{} ({}...)", gi + 1, sha_prefix))
                                .small()
                                .color(spec.text_muted),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            egui::RichText::new(format_bytes(group_size))
                                .color(spec.text_primary),
                        );
                    });
                    row.col(|ui| {
                        ui.label(
                            egui::RichText::new(f.path.display().to_string())
                                .monospace()
                                .color(spec.text_primary),
                        );
                    });
                });
            });
    }

    fn render_large_empty_results(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        large_empty: &mut Option<LargeEmptyReport>,
    ) {
        let Some(ref mut rep) = large_empty else {
            studio_card(
                ui,
                spec,
                "Gros fichiers, anciens téléchargements, liens brisés & dossiers vides",
                |_| {},
                |ui| {
                    ui.label(
                        egui::RichText::new(
                            "Configurez les seuils à gauche puis cliquez sur 'Analyser' pour inspecter le dossier cible.",
                        )
                        .small()
                        .color(spec.text_muted),
                    );
                },
            );
            return;
        };

        let row_h = ui.text_style_height(&egui::TextStyle::Body).max(20.0) + 4.0;
        egui::CollapsingHeader::new(format!("Gros fichiers ({})", rep.large_files.len()))
            .id_salt("storage_large_files_header")
            .default_open(true)
            .show(ui, |ui| {
                let n = rep.large_files.len();
                egui::ScrollArea::vertical()
                    .id_salt("storage_large_files_rows")
                    .max_height(220.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, n, |ui, range| {
                        for idx in range {
                            let f = &mut rep.large_files[idx];
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(&mut f.selected, "");
                                ui.label(
                                    egui::RichText::new(format_bytes(f.size_bytes))
                                        .color(spec.accent_primary)
                                        .strong(),
                                );
                                ui.label(
                                    egui::RichText::new(format!("({} j)", f.age_days))
                                        .small()
                                        .color(spec.text_muted),
                                );
                                ui.label(
                                    egui::RichText::new(f.path.display().to_string())
                                        .monospace()
                                        .color(spec.text_primary),
                                );
                            });
                        }
                    });
            });

        egui::CollapsingHeader::new(format!(
            "Liens symboliques brisés ({})",
            rep.broken_symlinks.len()
        ))
        .id_salt("storage_broken_symlinks_header")
        .default_open(!rep.broken_symlinks.is_empty())
        .show(ui, |ui| {
            let n = rep.broken_symlinks.len();
            egui::ScrollArea::vertical()
                .id_salt("storage_broken_symlinks_rows")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, n, |ui, range| {
                    for idx in range {
                        let s = &mut rep.broken_symlinks[idx];
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut s.selected, "");
                            ui.colored_label(spec.warn, "[BRISÉ]");
                            ui.label(
                                egui::RichText::new(format!("{} -> {}", s.path.display(), s.target))
                                    .monospace()
                                    .color(spec.text_primary),
                            );
                        });
                    }
                });
        });

        egui::CollapsingHeader::new(format!(
            "Fichiers vides 0 octet ({})",
            rep.zero_byte_files.len()
        ))
        .id_salt("storage_zero_byte_header")
        .default_open(false)
        .show(ui, |ui| {
            let n = rep.zero_byte_files.len();
            egui::ScrollArea::vertical()
                .id_salt("storage_zero_byte_rows")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, n, |ui, range| {
                    for idx in range {
                        let z = &mut rep.zero_byte_files[idx];
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut z.selected, "");
                            ui.label(
                                egui::RichText::new(format!("({} j)", z.age_days))
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(z.path.display().to_string())
                                    .monospace()
                                    .color(spec.text_primary),
                            );
                        });
                    }
                });
        });

        egui::CollapsingHeader::new(format!(
            "Anciens téléchargements ({})",
            rep.old_downloads.len()
        ))
        .id_salt("storage_old_downloads_header")
        .default_open(false)
        .show(ui, |ui| {
            let n = rep.old_downloads.len();
            egui::ScrollArea::vertical()
                .id_salt("storage_old_downloads_rows")
                .max_height(220.0)
                .auto_shrink([false, true])
                .show_rows(ui, row_h, n, |ui, range| {
                    for idx in range {
                        let f = &mut rep.old_downloads[idx];
                        ui.horizontal_wrapped(|ui| {
                            ui.checkbox(&mut f.selected, "");
                            ui.label(
                                egui::RichText::new(format_bytes(f.size_bytes))
                                    .color(spec.text_primary),
                            );
                            ui.label(
                                egui::RichText::new(format!("({} j)", f.age_days))
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(f.path.display().to_string())
                                    .monospace()
                                    .color(spec.text_primary),
                            );
                        });
                    }
                });
        });

        egui::CollapsingHeader::new(format!("Dossiers vides ({})", rep.empty_dirs.len()))
            .id_salt("storage_empty_dirs_header")
            .default_open(false)
            .show(ui, |ui| {
                let n = rep.empty_dirs.len();
                egui::ScrollArea::vertical()
                    .id_salt("storage_empty_dirs_rows")
                    .max_height(220.0)
                    .auto_shrink([false, true])
                    .show_rows(ui, row_h, n, |ui, range| {
                        for idx in range {
                            let d = &mut rep.empty_dirs[idx];
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(&mut d.selected, "");
                                ui.label(
                                    egui::RichText::new(d.path.display().to_string())
                                        .monospace()
                                        .color(spec.text_primary),
                                );
                            });
                        }
                    });
            });
    }

    fn render_snapshots_results(
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        snapshot_mount: &str,
        snapshots: &[StorageSnapshot],
    ) {
        if snapshots.is_empty() {
            ui.label(
                egui::RichText::new("Aucun snapshot enregistré pour ce point de montage.")
                    .color(spec.text_muted),
            );
            return;
        }

        let pts: Vec<[f64; 2]> = snapshots
            .iter()
            .rev()
            .enumerate()
            .map(|(i, s)| [i as f64, (s.used_bytes as f64) / (1024.0 * 1024.0 * 1024.0)])
            .collect();
        studio_card(
            ui,
            spec,
            "Évolution de l'espace utilisé (Go)",
            |ui| {
                trend_badge(ui, snapshot_mount, spec.info, spec.info_pill_bg);
            },
            |ui| {
                Plot::new("storage_history_plot")
                    .height(150.0)
                    .allow_scroll(false)
                    .allow_zoom(false)
                    .show(ui, |plot_ui| {
                        plot_ui.line(
                            Line::new(PlotPoints::new(pts))
                                .name("Espace utilisé (Go)")
                                .color(spec.accent_primary),
                        );
                    });
            },
        );

        ui.add_space(6.0);
        ui.vertical(|ui| {
            for s in snapshots {
                let ratio = if s.total_bytes > 0 {
                    (s.used_bytes as f32) / (s.total_bytes as f32)
                } else {
                    0.0_f32
                };
                bento_card(ui, spec, "", None, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            egui::RichText::new(&s.mount_point)
                                .strong()
                                .color(spec.text_primary),
                        );
                        status_pill(
                            ui,
                            &s.created_at[..s.created_at.len().min(19)],
                            spec.text_muted,
                            spec.card_elevated_bg,
                        );
                        status_pill(
                            ui,
                            &format!("Libre : {}", format_bytes(s.avail_bytes)),
                            spec.info,
                            spec.info_pill_bg,
                        );
                    });
                    ui.add_space(4.0);
                    horizontal_metric_bar(
                        ui,
                        &format!(
                            "{} / {}",
                            format_bytes(s.used_bytes),
                            format_bytes(s.total_bytes)
                        ),
                        ratio,
                        &format!("{:.0}%", ratio * 100.0),
                        spec.accent_primary,
                    );
                });
                ui.add_space(4.0);
            }
        });
    }
}
