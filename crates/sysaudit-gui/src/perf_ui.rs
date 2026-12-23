use crate::i18n::Translations;
use crate::themes::{responsive_card_grid, ThemeSpec};
use crate::ui_kit::{
    bento_card, horizontal_metric_bar, pill_tab, split_workspace, status_pill, studio_card,
    trend_badge, SPLIT_WORKSPACE_BREAKPOINT_PX,
};
use chrono::Utc;
use eframe::egui;
use egui_extras::{Column, TableBuilder};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use sysaudit_core::history::HistoryStore;
use sysaudit_guard::gamemode::{
    default_state_path, load_gamemode_state, read_ac_power_online, read_available_epps,
    read_available_governors, read_current_governor, read_dominant_epp, save_gamemode_state,
    should_trigger_thermal_cutoff, start_screen_inhibitor_with_meta, stop_screen_inhibitor_verified,
    GameModePersisted, PowerProfilePreset, OPTIONAL_GAMEMODE_SERVICES,
};
use sysaudit_guard::scheduler::{
    apply_schedule, inspect_schedule, remove_schedule, ScheduleConfig, ScheduleFrequency,
};
use sysaudit_guard::services::{list_systemd_services, ServiceEntry, ServiceRisk};
use sysaudit_guard::startup::{
    scan_startup, set_autostart_delay, set_autostart_enabled, RecommendationKind, StartupReport,
};
use sysaudit_guard::updater::{scan_pending_updates, UpdaterScanResult};
use sysaudit_privd::client::PrivdClient;
use sysaudit_protocol::{ElevationPolicy, PrivAction, RecoveryRecord, ServiceOp};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PerfSubTab {
    Startup,
    Services,
    GameMode,
    UpdatesScheduler,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceRiskFilter {
    All,
    Safe,
    Caution,
    Critical,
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

pub enum PerfWorkerMsg {
    StartupScanned(Box<StartupReport>),
    StartupActionDone {
        result: Result<String, String>,
        refreshed: Box<StartupReport>,
    },
    ServicesListed(Vec<ServiceEntry>),
    ServiceActionDone {
        result: Result<String, String>,
        refreshed: Vec<ServiceEntry>,
    },
    UpdatesScanned(Box<UpdaterScanResult>),
    UpdatesActionDone {
        result: Result<String, String>,
        refreshed: Box<UpdaterScanResult>,
    },
    GameModeUpdated(Result<(GameModePersisted, String, String, String, Option<bool>), String>),
    PowerProfileApplied {
        result: Result<String, String>,
        gov: String,
        epp: String,
        ac_online: Option<bool>,
    },
    CpuStateRefreshed {
        gov: String,
        epp: String,
        ac_online: Option<bool>,
    },
    ScheduleRefreshed(ScheduleConfig),
    ScheduleActionDone {
        result: Result<String, String>,
        refreshed: ScheduleConfig,
    },
}

pub struct PerfState {
    pub sub_tab: PerfSubTab,
    pub busy: bool,
    pub status_msg: String,
    pub last_error: Option<String>,

    // 1. Démarrage & curseurs de délai (secondes)
    pub startup: Option<StartupReport>,
    pub unit_delay_drafts: BTreeMap<String, u32>,
    pub app_delay_drafts: BTreeMap<PathBuf, u32>,

    // 2. Services Systemd
    pub services: Vec<ServiceEntry>,
    pub service_search: String,
    pub service_filter: ServiceRiskFilter,
    pub unlock_critical_services: bool,

    // 3. Software Updater
    pub updates: Option<UpdaterScanResult>,
    pub upd_apt: bool,
    pub upd_flatpak: bool,
    pub upd_fwupd: bool,

    // 4. Mode Jeu v2 & Profils Énergie
    pub gm_state: GameModePersisted,
    pub gm_current_gov: String,
    pub gm_avail_govs: Vec<String>,
    pub gm_current_epp: String,
    pub gm_avail_epps: Vec<String>,
    pub gm_ac_online: Option<bool>,
    pub gm_pause_services: BTreeSet<String>,
    pub thermal_alert_banner: Option<String>,

    // 5. Planificateur systemd --user
    pub sched: ScheduleConfig,
    sched_loaded: bool,
}

impl Default for PerfState {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PerfState {
    fn drop(&mut self) {
        if self.gm_state.inhibit_pid.is_some() {
            stop_screen_inhibitor_verified(
                self.gm_state.inhibit_pid,
                self.gm_state.inhibit_boot_id.as_deref(),
                self.gm_state.inhibit_starttime,
            );
            self.gm_state.inhibit_pid = None;
            self.gm_state.inhibit_boot_id = None;
            self.gm_state.inhibit_starttime = None;
            let _ = save_gamemode_state(&default_state_path(), &self.gm_state);
        }
    }
}

impl PerfState {
    pub fn new() -> Self {
        let gm_path = default_state_path();
        Self {
            sub_tab: PerfSubTab::Startup,
            busy: false,
            status_msg: "Performance & Maintenance : analyse du démarrage, services colorés, mises à jour, Mode Jeu réversible et planificateur.".to_string(),
            last_error: None,
            startup: None,
            unit_delay_drafts: BTreeMap::new(),
            app_delay_drafts: BTreeMap::new(),
            services: Vec::new(),
            service_search: String::new(),
            service_filter: ServiceRiskFilter::All,
            unlock_critical_services: false,
            updates: None,
            upd_apt: true,
            upd_flatpak: true,
            upd_fwupd: false,
            gm_state: load_gamemode_state(&gm_path),
            gm_current_gov: read_current_governor().unwrap_or_else(|| "inconnu".to_string()),
            gm_avail_govs: read_available_governors(),
            gm_current_epp: read_dominant_epp().unwrap_or_else(|| "non exposé".to_string()),
            gm_avail_epps: read_available_epps(),
            gm_ac_online: read_ac_power_online(),
            gm_pause_services: BTreeSet::new(),
            thermal_alert_banner: None,
            sched: ScheduleConfig {
                enabled: false,
                frequency: ScheduleFrequency::Weekly,
                profile: "smart".to_string(),
                only_on_ac_power: true,
                boot_delay_min: 5,
                next_trigger: "Chargement...".to_string(),
                unit_exists: false,
            },
            sched_loaded: false,
        }
    }

    fn request_refresh_cpu_state(&mut self, tx: &Sender<PerfWorkerMsg>) {
        let tx_c = tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-cpu-state".to_string())
            .spawn(move || {
                let gov = read_current_governor().unwrap_or_else(|| "inconnu".to_string());
                let epp = read_dominant_epp().unwrap_or_else(|| "non exposé".to_string());
                let ac_online = read_ac_power_online();
                let _ = tx_c.send(PerfWorkerMsg::CpuStateRefreshed {
                    gov,
                    epp,
                    ac_online,
                });
            })
        {
            self.last_error = Some(format!("Erreur lecture état CPU : {}", e));
        }
    }

    fn request_inspect_schedule(&mut self, tx: &Sender<PerfWorkerMsg>) {
        let tx_c = tx.clone();
        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-sched-inspect".to_string())
            .spawn(move || {
                let cfg = inspect_schedule();
                let _ = tx_c.send(PerfWorkerMsg::ScheduleRefreshed(cfg));
            })
        {
            self.last_error = Some(format!("Erreur lecture planificateur : {}", e));
        }
    }

    pub fn handle_msg(&mut self, msg: PerfWorkerMsg) {
        self.busy = false;
        match msg {
            PerfWorkerMsg::StartupScanned(rep) => {
                for b in &rep.blame {
                    self.unit_delay_drafts.insert(b.unit.clone(), b.delay_secs);
                }
                for a in &rep.autostart_apps {
                    self.app_delay_drafts.insert(a.path.clone(), a.delay_secs);
                }
                self.status_msg = format!(
                    "Démarrage analysé : {} unité(s) boot, {} application(s) autostart, {} recommandation(s).",
                    rep.blame.len(),
                    rep.autostart_apps.len(),
                    rep.recommendations.len()
                );
                self.startup = Some(*rep);
                self.last_error = None;
            }
            PerfWorkerMsg::StartupActionDone { result, refreshed } => {
                for b in &refreshed.blame {
                    self.unit_delay_drafts.insert(b.unit.clone(), b.delay_secs);
                }
                for a in &refreshed.autostart_apps {
                    self.app_delay_drafts.insert(a.path.clone(), a.delay_secs);
                }
                self.startup = Some(*refreshed);
                match result {
                    Ok(msg_txt) => {
                        self.status_msg = msg_txt;
                        self.last_error = None;
                    }
                    Err(err_txt) => {
                        self.last_error = Some(err_txt);
                    }
                }
            }
            PerfWorkerMsg::ServicesListed(list) => {
                let active_n = list.iter().filter(|s| s.active_state == "active").count();
                self.status_msg = format!(
                    "{} service(s) systemd recensé(s) ({} actif(s)).",
                    list.len(),
                    active_n
                );
                self.services = list;
                self.last_error = None;
            }
            PerfWorkerMsg::ServiceActionDone { result, refreshed } => {
                self.services = refreshed;
                match result {
                    Ok(msg_txt) => {
                        self.status_msg = msg_txt;
                        self.last_error = None;
                    }
                    Err(err_txt) => {
                        self.last_error = Some(err_txt);
                    }
                }
            }
            PerfWorkerMsg::UpdatesScanned(res) => {
                self.status_msg = format!(
                    "Mises à jour disponibles : {} APT, {} Flatpak, {} Firmware.",
                    res.apt_count, res.flatpak_count, res.fwupd_count
                );
                self.updates = Some(*res);
                self.last_error = None;
            }
            PerfWorkerMsg::UpdatesActionDone { result, refreshed } => {
                self.updates = Some(*refreshed);
                match result {
                    Ok(msg_txt) => {
                        self.status_msg = msg_txt;
                        self.last_error = None;
                    }
                    Err(err_txt) => {
                        self.last_error = Some(err_txt);
                    }
                }
            }
            PerfWorkerMsg::GameModeUpdated(res) => match res {
                Ok((st, msg_text, gov, epp, ac_online)) => {
                    self.gm_state = st;
                    self.gm_current_gov = gov;
                    self.gm_current_epp = epp;
                    self.gm_ac_online = ac_online;
                    self.status_msg = msg_text;
                    self.last_error = None;
                }
                Err(e) => {
                    self.last_error = Some(e);
                }
            },
            PerfWorkerMsg::PowerProfileApplied {
                result,
                gov,
                epp,
                ac_online,
            } => {
                self.gm_current_gov = gov;
                self.gm_current_epp = epp;
                self.gm_ac_online = ac_online;
                match result {
                    Ok(msg_text) => {
                        self.status_msg = msg_text;
                        self.last_error = None;
                    }
                    Err(e) => self.last_error = Some(e),
                }
            }
            PerfWorkerMsg::CpuStateRefreshed {
                gov,
                epp,
                ac_online,
            } => {
                self.gm_current_gov = gov;
                self.gm_current_epp = epp;
                self.gm_ac_online = ac_online;
            }
            PerfWorkerMsg::ScheduleRefreshed(cfg) => {
                self.sched_loaded = true;
                self.sched = cfg;
            }
            PerfWorkerMsg::ScheduleActionDone { result, refreshed } => {
                self.sched_loaded = true;
                self.sched = refreshed;
                match result {
                    Ok(msg_txt) => {
                        self.status_msg = msg_txt;
                        self.last_error = None;
                    }
                    Err(err_txt) => {
                        self.last_error = Some(err_txt);
                    }
                }
            }
        }
    }


    /// Surveillance thermique active : coupe automatiquement le Mode Jeu si la température CPU dépasse le seuil.
    pub fn check_thermal_safety(
        &mut self,
        current_temp_c: f32,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
    ) {
        if !self.gm_state.active || self.busy {
            return;
        }
        if !should_trigger_thermal_cutoff(
            current_temp_c,
            self.gm_state.thermal_cutoff_c,
            self.gm_state.thermal_cutoff_enabled,
        ) {
            return;
        }
        self.thermal_alert_banner = Some(format!(
            "SÉCURITÉ THERMIQUE DÉCLENCHÉE ({:.1} °C >= {:.0} °C) : retour automatique au profil normal.",
            current_temp_c, self.gm_state.thermal_cutoff_c
        ));
        self.trigger_gamemode_restore(privd_client, elevation_policy, tx, Some(current_temp_c));
    }

    fn trigger_gamemode_restore(
        &mut self,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
        thermal_temp_c: Option<f32>,
    ) {
        self.busy = true;
        let avail_govs = self.gm_avail_govs.clone();
        let restore_gov_opt = self.gm_state.previous_governor.clone();
        let restore_epp_opt = self.gm_state.previous_epp.clone();
        let to_start = self.gm_state.stopped_services.clone();
        let inhibit_pid = self.gm_state.inhibit_pid;
        let inhibit_boot_id = self.gm_state.inhibit_boot_id.clone();
        let inhibit_starttime = self.gm_state.inhibit_starttime;
        let inhibit_pref = self.gm_state.inhibit_screensaver;
        let thermal_en = self.gm_state.thermal_cutoff_enabled;
        let thermal_c = self.gm_state.thermal_cutoff_c;
        let client_arc = Arc::clone(privd_client);
        let tx_c = tx.clone();

        if let Err(e) = std::thread::Builder::new()
            .name("sysaudit-gamemode-restore".to_string())
            .spawn(move || {
                stop_screen_inhibitor_verified(
                    inhibit_pid,
                    inhibit_boot_id.as_deref(),
                    inhibit_starttime,
                );
                let target_gov = restore_gov_opt.clone().unwrap_or_else(|| {
                    PowerProfilePreset::Balanced
                        .governor_for_driver(None, None, &avail_govs)
                        .to_string()
                });
                let res = match client_arc.lock() {
                    Ok(mut guard) => {
                        guard.set_policy(elevation_policy);
                        let _ = guard.run_priv_action(PrivAction::SetCpuGovernor {
                            governor: target_gov.clone(),
                        });
                        if let Some(ref epp) = restore_epp_opt {
                            if !epp.is_empty() {
                                let _ = guard.run_priv_action(PrivAction::SetCpuEpp {
                                    epp: epp.clone(),
                                });
                            }
                        }
                        for u in &to_start {
                            let _ = guard.run_priv_action(PrivAction::ServiceControl {
                                unit: u.clone(),
                                op: ServiceOp::Start,
                            });
                        }
                        let reset_st = GameModePersisted {
                            active: false,
                            previous_governor: restore_gov_opt.clone(),
                            previous_epp: restore_epp_opt.clone(),
                            stopped_services: Vec::new(),
                            activated_at: None,
                            inhibit_screensaver: inhibit_pref,
                            inhibit_pid: None,
                            inhibit_boot_id: None,
                            inhibit_starttime: None,
                            thermal_cutoff_enabled: thermal_en,
                            thermal_cutoff_c: thermal_c,
                        };
                        let _ = save_gamemode_state(&default_state_path(), &reset_st);
                        let gov_now = read_current_governor().unwrap_or_else(|| "inconnu".to_string());
                        let epp_now = read_dominant_epp().unwrap_or_else(|| "non exposé".to_string());
                        let ac_now = read_ac_power_online();
                        let epp_lbl = restore_epp_opt.as_deref().unwrap_or("auto");
                        let msg = if let Some(t) = thermal_temp_c {
                            format!(
                                "Sécurité thermique ({:.1} °C) : Mode Jeu coupé, gouverneur '{}' et EPP '{}' restaurés.",
                                t, target_gov, epp_lbl
                            )
                        } else {
                            format!(
                                "Mode Jeu désactivé : gouverneur '{}', EPP '{}' et {} service(s) restaurés.",
                                target_gov,
                                epp_lbl,
                                to_start.len()
                            )
                        };
                        Ok((reset_st, msg, gov_now, epp_now, ac_now))
                    }
                    Err(_) => Err("Verrou IPC indisponible".to_string()),
                };
                let _ = tx_c.send(PerfWorkerMsg::GameModeUpdated(res));
            })
        {
            self.busy = false;
            self.last_error = Some(format!("Erreur restauration Mode Jeu : {}", e));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        current_temp_c: f32,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
    ) {
        ui.heading(egui::RichText::new(tr.perf_heading).color(spec.text_primary));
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

        if let Some(ref alert) = self.thermal_alert_banner {
            bento_card(ui, spec, "", None, |ui| {
                ui.horizontal_wrapped(|ui| {
                    status_pill(ui, tr.status_warning, spec.warn, spec.warn_pill_bg);
                    ui.colored_label(spec.warn, alert);
                });
            });
            ui.add_space(4.0);
        }

        ui.horizontal_wrapped(|ui| {
            let tabs = [
                (PerfSubTab::Startup, tr.perf_tab_startup),
                (PerfSubTab::Services, tr.perf_tab_services),
                (
                    PerfSubTab::GameMode,
                    if self.gm_state.active {
                        tr.perf_tab_gamemode_active
                    } else {
                        tr.perf_tab_gamemode
                    },
                ),
                (PerfSubTab::UpdatesScheduler, tr.perf_tab_updates_scheduler),
            ];
            for (tab, label) in tabs {
                let selected = self.sub_tab == tab;
                if pill_tab(ui, spec, label, selected).clicked() {
                    self.sub_tab = tab;
                    if tab == PerfSubTab::GameMode {
                        self.request_refresh_cpu_state(tx);
                    } else if tab == PerfSubTab::UpdatesScheduler {
                        self.request_inspect_schedule(tx);
                    }
                }
            }
        });
        ui.separator();

        match self.sub_tab {
            PerfSubTab::Startup => {
                self.render_startup(ui, spec, privd_client, elevation_policy, tx)
            }
            PerfSubTab::Services => {
                self.render_services(ui, spec, tr, privd_client, elevation_policy, tx)
            }
            PerfSubTab::GameMode => {
                self.render_gamemode(ui, spec, current_temp_c, privd_client, elevation_policy, tx)
            }
            PerfSubTab::UpdatesScheduler => {
                if !self.sched_loaded {
                    self.sched_loaded = true;
                    self.request_inspect_schedule(tx);
                }
                self.render_updates_scheduler(ui, spec, privd_client, elevation_policy, tx);
            }
        }
    }

    fn render_startup(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
    ) {
        let mut do_scan_startup = false;
        let mut toggle_app: Option<(PathBuf, bool)> = None;
        let mut delay_app_req: Option<(PathBuf, u32)> = None;
        let mut delay_unit_req: Option<(String, u32, u32)> = None;

        let busy = self.busy;
        let startup_snap = self.startup.clone();
        let unit_delay_drafts = &mut self.unit_delay_drafts;
        let app_delay_drafts = &mut self.app_delay_drafts;

        ui.push_id("perf_startup_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Contrôles & Résumé du Démarrage",
                        |ui| {
                            if let Some(ref rep) = startup_snap {
                                trend_badge(
                                    ui,
                                    &format!("{} unité(s)", rep.blame.len()),
                                    spec.info,
                                    spec.info_pill_bg,
                                );
                            }
                        },
                        |ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    primary_coral_button("Analyser le démarrage", spec),
                                )
                                .clicked()
                            {
                                do_scan_startup = true;
                            }
                            ui.add_space(6.0);
                            if let Some(ref rep) = startup_snap {
                                ui.label(
                                    egui::RichText::new("Temps de démarrage global")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                                ui.label(
                                    egui::RichText::new(&rep.boot_summary)
                                        .monospace()
                                        .color(spec.text_primary),
                                );
                                ui.add_space(6.0);
                                ui.label(
                                    egui::RichText::new(format!(
                                        "Unités boot : {} | Autostart : {} | Recommandations : {}",
                                        rep.blame.len(),
                                        rep.autostart_apps.len(),
                                        rep.recommendations.len()
                                    ))
                                    .small()
                                    .color(spec.text_muted),
                                );
                                if !rep.critical_chain.is_empty() {
                                    ui.add_space(6.0);
                                    egui::CollapsingHeader::new(
                                        "Chaîne critique (systemd-analyze critical-chain)",
                                    )
                                    .id_salt("perf_critical_chain_header")
                                    .default_open(false)
                                    .show(ui, |ui| {
                                        for line in &rep.critical_chain {
                                            ui.label(
                                                egui::RichText::new(line)
                                                    .monospace()
                                                    .color(spec.text_primary),
                                            );
                                        }
                                    });
                                }
                            } else {
                                ui.label(
                                    egui::RichText::new(
                                        "Mesure l'impact de chaque unité systemd au boot, permet de retarder les unités lentes via un curseur en secondes et de gérer vos applications autostart.",
                                    )
                                    .small()
                                    .color(spec.text_muted),
                                );
                            }
                        },
                    );
                },
                |ui| {
                    let Some(ref rep) = startup_snap else {
                        studio_card(
                            ui,
                            spec,
                            "Gestionnaire de démarrage & Retardement intelligent",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "Cliquez sur 'Analyser le démarrage' à gauche pour inspecter systemd-analyze blame et ~/.config/autostart.",
                                    )
                                    .small()
                                    .color(spec.text_muted),
                                );
                            },
                        );
                        return;
                    };

                    let recs_list = &rep.recommendations;
                    let blame_list = &rep.blame;
                    let apps_list = &rep.autostart_apps;

                    ui.label(
                        egui::RichText::new(format!(
                            "Recommandations factuelles de démarrage ({})",
                            recs_list.len()
                        ))
                        .strong()
                        .color(spec.text_primary),
                    );
                    ui.add_space(4.0);
                    if recs_list.is_empty() {
                        bento_card(ui, spec, "", None, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                status_pill(ui, "OPTIMISÉ", spec.ok, spec.ok_pill_bg);
                                ui.colored_label(
                                    spec.ok,
                                    "Démarrage déjà bien optimisé : aucun goulot critique connu détecté.",
                                );
                            });
                        });
                    } else {
                        for rec in recs_list {
                            let (badge_col, pill_bg, kind_lbl) = match rec.kind {
                                RecommendationKind::SafeDelay => {
                                    (spec.ok, spec.ok_pill_bg, rec.kind.label())
                                }
                                RecommendationKind::SafeOptimization => {
                                    (spec.info, spec.info_pill_bg, rec.kind.label())
                                }
                                RecommendationKind::WarningFalseBottleneck => {
                                    (spec.warn, spec.warn_pill_bg, rec.kind.label())
                                }
                                RecommendationKind::HardwareFirmware => {
                                    (spec.warn, spec.warn_pill_bg, rec.kind.label())
                                }
                            };
                            bento_card(ui, spec, "", None, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    status_pill(ui, kind_lbl, badge_col, pill_bg);
                                    ui.label(
                                        egui::RichText::new(&rec.title)
                                            .strong()
                                            .color(spec.text_primary),
                                    );
                                    if let Some(sug_secs) = rec.suggested_delay_secs {
                                        let prev_d = blame_list
                                            .iter()
                                            .find(|b| b.unit == rec.target)
                                            .map(|b| b.delay_secs)
                                            .unwrap_or(0);
                                        if ui
                                            .add_enabled(
                                                !busy,
                                                primary_coral_button(
                                                    format!(
                                                        "Appliquer +{}s recommandé (Sudo)",
                                                        sug_secs
                                                    ),
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                        {
                                            unit_delay_drafts
                                                .insert(rec.target.clone(), sug_secs);
                                            delay_unit_req =
                                                Some((rec.target.clone(), sug_secs, prev_d));
                                        }
                                    }
                                });
                                ui.label(
                                    egui::RichText::new(&rec.explanation)
                                        .small()
                                        .color(spec.text_muted),
                                );
                                ui.label(
                                    egui::RichText::new(format!("Action : {}", rec.action_hint))
                                        .size(12.0)
                                        .color(spec.accent_primary),
                                );
                                ui.label(
                                    egui::RichText::new(format!("Source : {}", rec.source_ref))
                                        .small()
                                        .color(spec.text_muted),
                                );
                            });
                            ui.add_space(4.0);
                        }
                    }
                    ui.add_space(10.0);

                    // 1. Unités systemd lentes avec curseur de délai (0..300s)
                    ui.label(
                        egui::RichText::new(format!(
                            "Unités Systemd au démarrage (Top {} — curseur de délai réversible)",
                            blame_list.len().min(20)
                        ))
                        .strong()
                        .color(spec.text_primary),
                    );
                    ui.label(
                        egui::RichText::new(
                            "Ajustez le curseur en secondes puis cliquez sur 'Appliquer délai' (crée un drop-in réversible dans /etc/systemd/system/*.d/90-sysaudit-delay.conf ; 0s supprime le délai).",
                        )
                        .small()
                        .color(spec.text_muted),
                    );
                    ui.add_space(4.0);

                    let max_ms = blame_list.first().map(|b| b.duration_ms).unwrap_or(1).max(1);
                    for b in blame_list.iter().take(20) {
                        let frac = (b.duration_ms as f32 / max_ms as f32).clamp(0.02, 1.0);
                        let draft = unit_delay_drafts
                            .entry(b.unit.clone())
                            .or_insert(b.delay_secs);
                        let can_delay =
                            b.unit.ends_with(".service") || b.unit.ends_with(".timer");

                        bento_card(ui, spec, "", None, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(&b.unit)
                                        .strong()
                                        .color(spec.text_primary),
                                );
                                if b.has_timer {
                                    status_pill(
                                        ui,
                                        "Timer détecté",
                                        spec.info,
                                        spec.info_pill_bg,
                                    );
                                }
                                if b.delay_secs > 0 {
                                    status_pill(
                                        ui,
                                        &format!("Retardé +{}s", b.delay_secs),
                                        spec.ok,
                                        spec.ok_pill_bg,
                                    );
                                }
                            });
                            ui.add_space(2.0);
                            horizontal_metric_bar(
                                ui,
                                "Durée au boot",
                                frac,
                                &b.duration_text,
                                spec.accent_primary,
                            );
                            if can_delay {
                                ui.add_space(4.0);
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new("Retarder de :")
                                            .color(spec.text_primary),
                                    );
                                    ui.add(
                                        egui::Slider::new(draft, 0..=300)
                                            .suffix(" s")
                                            .step_by(5.0),
                                    );
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            secondary_outlined_button(
                                                "Appliquer délai (Sudo)",
                                                spec,
                                            ),
                                        )
                                        .clicked()
                                    {
                                        delay_unit_req =
                                            Some((b.unit.clone(), *draft, b.delay_secs));
                                    }
                                    if b.delay_secs > 0
                                        && ui
                                            .add_enabled(
                                                !busy,
                                                secondary_outlined_button(
                                                    "Réinitialiser (0s)",
                                                    spec,
                                                ),
                                            )
                                            .clicked()
                                    {
                                        *draft = 0;
                                        delay_unit_req =
                                            Some((b.unit.clone(), 0, b.delay_secs));
                                    }
                                });
                            }
                        });
                        ui.add_space(4.0);
                    }

                    ui.add_space(10.0);
                    ui.label(
                        egui::RichText::new(format!(
                            "Applications au démarrage (~/.config/autostart — {})",
                            apps_list.len()
                        ))
                        .strong()
                        .color(spec.text_primary),
                    );
                    ui.add_space(4.0);
                    if apps_list.is_empty() {
                        ui.label(
                            egui::RichText::new(
                                "Aucune entrée .desktop dans ~/.config/autostart.",
                            )
                            .small()
                            .color(spec.text_muted),
                        );
                    } else {
                        responsive_card_grid(
                            ui,
                            spec,
                            300.0,
                            8.0,
                            apps_list.len(),
                            |ui, idx| {
                                let app = &apps_list[idx];
                                let draft = app_delay_drafts
                                    .entry(app.path.clone())
                                    .or_insert(app.delay_secs);
                                ui.horizontal_wrapped(|ui| {
                                    let badge_col = if app.enabled {
                                        spec.ok
                                    } else {
                                        spec.text_muted
                                    };
                                    ui.colored_label(
                                        badge_col,
                                        if app.enabled { "[ACTIF]" } else { "[DÉSACTIVÉ]" },
                                    );
                                    ui.label(
                                        egui::RichText::new(&app.name)
                                            .strong()
                                            .color(spec.text_primary),
                                    );
                                    let btn_lbl = if app.enabled {
                                        "Désactiver"
                                    } else {
                                        "Activer"
                                    };
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            secondary_outlined_button(btn_lbl, spec),
                                        )
                                        .clicked()
                                    {
                                        toggle_app = Some((app.path.clone(), !app.enabled));
                                    }
                                });
                                if !app.exec.is_empty() {
                                    ui.label(
                                        egui::RichText::new(&app.exec)
                                            .monospace()
                                            .color(spec.text_muted),
                                    );
                                }
                                ui.horizontal_wrapped(|ui| {
                                    ui.label(
                                        egui::RichText::new("Délai :")
                                            .small()
                                            .color(spec.text_muted),
                                    );
                                    ui.add(
                                        egui::Slider::new(draft, 0..=180)
                                            .suffix(" s")
                                            .step_by(5.0),
                                    );
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            secondary_outlined_button("Appliquer", spec),
                                        )
                                        .clicked()
                                    {
                                        delay_app_req = Some((app.path.clone(), *draft));
                                    }
                                });
                            },
                        );
                    }
                },
            );
        });

        if do_scan_startup && !self.busy {
            self.busy = true;
            self.status_msg = "Collecte systemd-analyze blame & ~/.config/autostart...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-startup-scan".to_string())
                .spawn(move || {
                    let rep = scan_startup();
                    let _ = tx_c.send(PerfWorkerMsg::StartupScanned(Box::new(rep)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur analyse démarrage : {}", e));
            }
        }

        if let Some((unit, new_delay, prev_delay)) = delay_unit_req {
            self.busy = true;
            self.status_msg = format!(
                "Configuration du délai {}s sur {} via sysaudit-privd...",
                new_delay, unit
            );
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-boot-delay".to_string())
                .spawn(move || {
                    let res = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            match guard.run_priv_action(PrivAction::SetBootDelay {
                                unit: unit.clone(),
                                delay_secs: new_delay,
                            }) {
                                Ok(r) if r.ok => {
                                    let now = Utc::now();
                                    let db = HistoryStore::default_path();
                                    if let Ok(store) = HistoryStore::open(&db) {
                                        let _ = store.record_recovery(&RecoveryRecord {
                                            record_id: format!(
                                                "delay-{}-{}",
                                                unit,
                                                now.format("%Y%m%d-%H%M%S-%3f")
                                            ),
                                            created_at: now.to_rfc3339(),
                                            domain: "boot_delay".to_string(),
                                            target: unit.clone(),
                                            previous_state: format!("{}s", prev_delay),
                                            new_state: format!("{}s", new_delay),
                                            reversible: true,
                                            restored: false,
                                        });
                                    }
                                    Ok(r.details.join(" | "))
                                }
                                Ok(r) => Err(r
                                    .error
                                    .unwrap_or_else(|| "Échec configuration délai boot".to_string())),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let refreshed = scan_startup();
                    let _ = tx_c.send(PerfWorkerMsg::StartupActionDone {
                        result: res,
                        refreshed: Box::new(refreshed),
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur délai boot : {}", e));
            }
        }

        if let Some((path, delay_secs)) = delay_app_req {
            self.busy = true;
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-autostart-delay".to_string())
                .spawn(move || {
                    let res = set_autostart_delay(&path, delay_secs, true);
                    let refreshed = scan_startup();
                    let _ = tx_c.send(PerfWorkerMsg::StartupActionDone {
                        result: res,
                        refreshed: Box::new(refreshed),
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur délai autostart : {}", e));
            }
        }

        if let Some((path, enable)) = toggle_app {
            self.busy = true;
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-autostart-toggle".to_string())
                .spawn(move || {
                    let res = set_autostart_enabled(&path, enable, true);
                    let refreshed = scan_startup();
                    let _ = tx_c.send(PerfWorkerMsg::StartupActionDone {
                        result: res,
                        refreshed: Box::new(refreshed),
                    });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur autostart : {}", e));
            }
        }
    }

    fn render_services(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        tr: &Translations,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
    ) {
        let q = self.service_search.trim().to_ascii_lowercase();
        let filtered_indices: Vec<usize> = self
            .services
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                let risk_ok = match self.service_filter {
                    ServiceRiskFilter::All => true,
                    ServiceRiskFilter::Safe => s.risk == ServiceRisk::Safe,
                    ServiceRiskFilter::Caution => s.risk == ServiceRisk::Caution,
                    ServiceRiskFilter::Critical => s.risk == ServiceRisk::Critical,
                };
                if !risk_ok {
                    return false;
                }
                q.is_empty()
                    || s.unit.to_ascii_lowercase().contains(&q)
                    || s.description.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect();

        let mut do_list_services = false;
        let mut svc_action: Option<(String, ServiceOp, String)> = None;
        let busy = self.busy;
        let active_count = self
            .services
            .iter()
            .filter(|s| s.active_state == "active")
            .count();
        let total_count = self.services.len();
        let services_ref = &self.services;
        let service_search = &mut self.service_search;
        let service_filter = &mut self.service_filter;
        let unlock_critical = &mut self.unlock_critical_services;
        let unlock_crit_snapshot = *unlock_critical;

        ui.push_id("perf_services_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Contrôle & Filtrage des Services",
                        |ui| {
                            trend_badge(
                                ui,
                                &format!("{} actif(s)", active_count),
                                spec.ok,
                                spec.ok_pill_bg,
                            );
                        },
                        |ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    primary_coral_button("Lister les services", spec),
                                )
                                .clicked()
                            {
                                do_list_services = true;
                            }
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new(tr.filter_label).color(spec.text_primary),
                                );
                                ui.add(
                                    egui::TextEdit::singleline(service_search)
                                        .desired_width(200.0),
                                );
                            });
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                for (filter, lbl) in [
                                    (ServiceRiskFilter::All, tr.perf_filter_all),
                                    (ServiceRiskFilter::Safe, tr.perf_filter_safe),
                                    (ServiceRiskFilter::Caution, tr.perf_filter_caution),
                                    (ServiceRiskFilter::Critical, tr.perf_filter_critical),
                                ] {
                                    if pill_tab(ui, spec, lbl, *service_filter == filter).clicked()
                                    {
                                        *service_filter = filter;
                                    }
                                }
                            });
                            ui.add_space(4.0);
                            ui.checkbox(
                                unlock_critical,
                                "Déverrouiller services critiques",
                            );
                            ui.add_space(4.0);
                            ui.label(
                                egui::RichText::new(format!(
                                    "Affichage virtualisé 60 FPS : {} / {} service(s)",
                                    filtered_indices.len(),
                                    total_count
                                ))
                                .small()
                                .color(spec.text_muted),
                            );
                        },
                    );
                },
                |ui| {
                    if services_ref.is_empty() {
                        studio_card(
                            ui,
                            spec,
                            "Services Systemd",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "Cliquez sur 'Lister les services' à gauche pour charger les unités systemd.",
                                    )
                                    .small()
                                    .color(spec.text_muted),
                                );
                            },
                        );
                        return;
                    }

                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
                        .column(Column::initial(86.0).at_least(72.0))
                        .column(Column::initial(200.0).at_least(130.0))
                        .column(Column::initial(145.0).at_least(105.0))
                        .column(Column::remainder().at_least(120.0))
                        .column(Column::initial(195.0).at_least(160.0))
                        .header(24.0, |mut header| {
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new("Risque")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                            });
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new("Unité Systemd")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                            });
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new("État / Boot")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                            });
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new("Description")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                            });
                            header.col(|ui| {
                                ui.label(
                                    egui::RichText::new("Actions (Sudo)")
                                        .strong()
                                        .color(spec.text_primary),
                                );
                            });
                        })
                        .body(|body| {
                            body.rows(30.0, filtered_indices.len(), |mut row| {
                                let s = &services_ref[filtered_indices[row.index()]];
                                let (risk_col, risk_bg, locked) = match s.risk {
                                    ServiceRisk::Safe => (spec.ok, spec.ok_pill_bg, false),
                                    ServiceRisk::Caution => (spec.warn, spec.warn_pill_bg, false),
                                    ServiceRisk::Critical => {
                                        (spec.err, spec.err_pill_bg, !unlock_crit_snapshot)
                                    }
                                };
                                let can_act = !busy && !locked;

                                row.col(|ui| {
                                    status_pill(ui, s.risk.label(), risk_col, risk_bg);
                                });
                                row.col(|ui| {
                                    ui.label(
                                        egui::RichText::new(&s.unit)
                                            .strong()
                                            .color(spec.text_primary),
                                    );
                                });
                                row.col(|ui| {
                                    let st_col = if s.active_state == "active" {
                                        spec.ok
                                    } else {
                                        spec.text_muted
                                    };
                                    ui.colored_label(
                                        st_col,
                                        format!("{} / {}", s.active_state, s.unit_file_state),
                                    );
                                });
                                row.col(|ui| {
                                    ui.label(
                                        egui::RichText::new(&s.description)
                                            .small()
                                            .color(spec.text_muted),
                                    );
                                });
                                row.col(|ui| {
                                    if locked {
                                        ui.label(
                                            egui::RichText::new("Protégé")
                                                .small()
                                                .color(spec.text_muted),
                                        );
                                    } else {
                                        if s.active_state == "active" {
                                            if ui
                                                .add_enabled(
                                                    can_act,
                                                    secondary_outlined_button("Stop", spec),
                                                )
                                                .clicked()
                                            {
                                                svc_action = Some((
                                                    s.unit.clone(),
                                                    ServiceOp::Stop,
                                                    s.active_state.clone(),
                                                ));
                                            }
                                            if ui
                                                .add_enabled(
                                                    can_act,
                                                    secondary_outlined_button("Rest.", spec),
                                                )
                                                .clicked()
                                            {
                                                svc_action = Some((
                                                    s.unit.clone(),
                                                    ServiceOp::Restart,
                                                    s.active_state.clone(),
                                                ));
                                            }
                                        } else if ui
                                            .add_enabled(
                                                can_act,
                                                secondary_outlined_button("Start", spec),
                                            )
                                            .clicked()
                                        {
                                            svc_action = Some((
                                                s.unit.clone(),
                                                ServiceOp::Start,
                                                s.active_state.clone(),
                                            ));
                                        }
                                        if s.unit_file_state == "enabled" {
                                            if ui
                                                .add_enabled(
                                                    can_act,
                                                    secondary_outlined_button("Dis.", spec),
                                                )
                                                .clicked()
                                            {
                                                svc_action = Some((
                                                    s.unit.clone(),
                                                    ServiceOp::Disable,
                                                    s.unit_file_state.clone(),
                                                ));
                                            }
                                        } else if s.unit_file_state == "disabled"
                                            && ui
                                                .add_enabled(
                                                    can_act,
                                                    secondary_outlined_button("En.", spec),
                                                )
                                                .clicked()
                                        {
                                            svc_action = Some((
                                                s.unit.clone(),
                                                ServiceOp::Enable,
                                                s.unit_file_state.clone(),
                                            ));
                                        }
                                    }
                                });
                            });
                        });
                },
            );
        });

        if do_list_services && !self.busy {
            self.busy = true;
            self.status_msg = "Interrogation des unités systemd...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-services-list".to_string())
                .spawn(move || {
                    let list = list_systemd_services();
                    let _ = tx_c.send(PerfWorkerMsg::ServicesListed(list));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur liste services : {}", e));
            }
        }

        if let Some((unit, op, prev_state)) = svc_action {
            self.busy = true;
            self.status_msg = format!("Exécution systemctl {:?} {} via sysaudit-privd...", op, unit);
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-service-ctrl".to_string())
                .spawn(move || {
                    let result = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            match guard.run_priv_action(PrivAction::ServiceControl {
                                unit: unit.clone(),
                                op,
                            }) {
                                Ok(r) if r.ok => {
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
                                            previous_state: prev_state,
                                            new_state: format!("{:?}", op).to_ascii_lowercase(),
                                            reversible: !matches!(op, ServiceOp::Restart),
                                            restored: false,
                                        });
                                    }
                                    Ok(r.details.join(" | "))
                                }
                                Ok(r) => Err(r.error.unwrap_or_else(|| "Échec systemctl".to_string())),
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let refreshed = list_systemd_services();
                    let _ = tx_c.send(PerfWorkerMsg::ServiceActionDone { result, refreshed });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur contrôle service : {}", e));
            }
        }
    }

    fn render_updates_scheduler(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
    ) {
        let mut do_scan_updates = false;
        let mut do_apply_updates = false;
        let mut do_apply_sched = false;
        let mut do_remove_sched = false;

        let busy = self.busy;
        let updates_snap = self.updates.clone();
        let upd_apt = &mut self.upd_apt;
        let upd_flatpak = &mut self.upd_flatpak;
        let upd_fwupd = &mut self.upd_fwupd;
        let sched = &mut self.sched;
        let sched_snapshot = sched.clone();

        ui.push_id("perf_updates_sched_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "1. Software Updater — Sources & Actions",
                        |_| {},
                        |ui| {
                            if ui
                                .add_enabled(
                                    !busy,
                                    primary_coral_button("Vérifier les mises à jour", spec),
                                )
                                .clicked()
                            {
                                do_scan_updates = true;
                            }
                            ui.add_space(4.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.checkbox(upd_apt, "APT");
                                ui.checkbox(upd_flatpak, "Flatpak");
                                ui.checkbox(upd_fwupd, "fwupdmgr refresh");
                            });
                            let any_src = *upd_apt || *upd_flatpak || *upd_fwupd;
                            ui.add_space(4.0);
                            if ui
                                .add_enabled(
                                    !busy && any_src,
                                    secondary_outlined_button(
                                        "Appliquer les mises à jour (Sudo)",
                                        spec,
                                    ),
                                )
                                .clicked()
                            {
                                do_apply_updates = true;
                            }
                        },
                    );
                    ui.add_space(8.0);
                    studio_card(
                        ui,
                        spec,
                        "2. Planificateur Automatique (systemd --user timer)",
                        |ui| {
                            if sched.enabled {
                                trend_badge(ui, "ACTIF", spec.ok, spec.ok_pill_bg);
                            } else {
                                trend_badge(
                                    ui,
                                    "Inactif",
                                    spec.text_muted,
                                    spec.card_elevated_bg,
                                );
                            }
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Prochaine exécution : {}",
                                    sched.next_trigger
                                ))
                                .small()
                                .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Fréquence :").color(spec.text_primary),
                                );
                                egui::ComboBox::from_id_salt("sched_freq")
                                    .selected_text(sched.frequency.label())
                                    .show_ui(ui, |ui| {
                                        for &f in ScheduleFrequency::ALL {
                                            ui.selectable_value(
                                                &mut sched.frequency,
                                                f,
                                                f.label(),
                                            );
                                        }
                                    });
                            });
                            ui.horizontal_wrapped(|ui| {
                                ui.label(
                                    egui::RichText::new("Profil d'audit :")
                                        .color(spec.text_primary),
                                );
                                egui::ComboBox::from_id_salt("sched_prof")
                                    .selected_text(&sched.profile)
                                    .show_ui(ui, |ui| {
                                        for p in ["quick", "smart", "full"] {
                                            ui.selectable_value(
                                                &mut sched.profile,
                                                p.to_string(),
                                                p,
                                            );
                                        }
                                    });
                            });
                            ui.checkbox(
                                &mut sched.only_on_ac_power,
                                "Exécuter uniquement sur secteur AC (ConditionACPower=true — idéal PC portable)",
                            );
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new("Délai minimum après démarrage :")
                                        .color(spec.text_primary),
                                );
                                ui.add(
                                    egui::Slider::new(&mut sched.boot_delay_min, 1..=60)
                                        .suffix(" min"),
                                );
                            });
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !busy,
                                        primary_coral_button(
                                            "Enregistrer & Activer le timer",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    do_apply_sched = true;
                                }
                                if (sched.enabled || sched.unit_exists)
                                    && ui
                                        .add_enabled(
                                            !busy,
                                            secondary_outlined_button(
                                                "Désactiver & Supprimer",
                                                spec,
                                            ),
                                        )
                                        .clicked()
                                {
                                    do_remove_sched = true;
                                }
                            });
                        },
                    );
                },
                |ui| {
                    if let Some(ref res) = updates_snap {
                        let cards = [
                            ("Paquets APT", res.apt_count.to_string()),
                            ("Applications Flatpak", res.flatpak_count.to_string()),
                            ("Firmware fwupd", res.fwupd_count.to_string()),
                            (
                                "Redémarrage requis",
                                if res.reboot_required { "OUI" } else { "Non" }.to_string(),
                            ),
                        ];
                        responsive_card_grid(ui, spec, 160.0, 8.0, cards.len(), |ui, idx| {
                            let (title, val) = &cards[idx];
                            ui.label(
                                egui::RichText::new(*title)
                                    .small()
                                    .color(spec.text_muted),
                            );
                            ui.label(
                                egui::RichText::new(val)
                                    .size(18.0)
                                    .monospace()
                                    .strong()
                                    .color(spec.accent_primary),
                            );
                        });
                        ui.add_space(6.0);
                        if res.updates.is_empty() {
                            bento_card(ui, spec, "", None, |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    status_pill(ui, "À JOUR", spec.ok, spec.ok_pill_bg);
                                    ui.colored_label(spec.ok, "Système entièrement à jour.");
                                });
                            });
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt("perf_updates_scroll")
                                .max_height(320.0)
                                .auto_shrink([false, true])
                                .show_rows(ui, 54.0, res.updates.len(), |ui, range| {
                                    for idx in range {
                                        let u = &res.updates[idx];
                                        bento_card(ui, spec, "", None, |ui| {
                                            ui.horizontal_wrapped(|ui| {
                                                let (p_col, p_bg) = if u.is_security {
                                                    (spec.warn, spec.warn_pill_bg)
                                                } else {
                                                    (spec.accent_primary, spec.info_pill_bg)
                                                };
                                                status_pill(
                                                    ui,
                                                    &format!(
                                                        "{}{}",
                                                        u.source.label(),
                                                        if u.is_security { " SÉCURITÉ" } else { "" }
                                                    ),
                                                    p_col,
                                                    p_bg,
                                                );
                                                ui.label(
                                                    egui::RichText::new(&u.name)
                                                        .strong()
                                                        .color(spec.text_primary),
                                                );
                                            });
                                            ui.label(
                                                egui::RichText::new(&u.version_info)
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
                            "Software Updater unifié (APT + Flatpak + Firmware)",
                            |_| {},
                            |ui| {
                                ui.label(
                                    egui::RichText::new(
                                        "Vérifie les paquets en attente sans modifier le système, puis applique proprement avec préservation des fichiers de configuration (--force-confold).",
                                    )
                                    .small()
                                    .color(spec.text_muted),
                                );
                            },
                        );
                    }
                    ui.add_space(8.0);
                    studio_card(
                        ui,
                        spec,
                        "État du Planificateur (systemd --user)",
                        |ui| {
                            if sched_snapshot.enabled {
                                trend_badge(ui, "ACTIF", spec.ok, spec.ok_pill_bg);
                            } else {
                                trend_badge(
                                    ui,
                                    "Inactif",
                                    spec.text_muted,
                                    spec.card_elevated_bg,
                                );
                            }
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Fréquence : {} | Profil : {} | Secteur AC requis : {} | Délai boot : {} min",
                                    sched_snapshot.frequency.label(),
                                    sched_snapshot.profile,
                                    if sched_snapshot.only_on_ac_power { "Oui" } else { "Non" },
                                    sched_snapshot.boot_delay_min
                                ))
                                .color(spec.text_primary),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "Prochaine exécution : {}",
                                    sched_snapshot.next_trigger
                                ))
                                .small()
                                .color(spec.text_muted),
                            );
                        },
                    );
                },
            );
        });

        if do_scan_updates && !self.busy {
            self.busy = true;
            self.status_msg =
                "Vérification APT, Flatpak et fwupdmgr (lecture seule)...".to_string();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-updater-scan".to_string())
                .spawn(move || {
                    let res = scan_pending_updates();
                    let _ = tx_c.send(PerfWorkerMsg::UpdatesScanned(Box::new(res)));
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur scan mises à jour : {}", e));
            }
        }
        if do_apply_updates && !self.busy {
            self.busy = true;
            self.status_msg = "Application des mises à jour via sysaudit-privd...".to_string();
            let apt = self.upd_apt;
            let flatpak = self.upd_flatpak;
            let fwupd = self.upd_fwupd;
            let client_arc = Arc::clone(privd_client);
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-updater-apply".to_string())
                .spawn(move || {
                    let result = match client_arc.lock() {
                        Ok(mut guard) => {
                            guard.set_policy(elevation_policy);
                            match guard.run_priv_action(PrivAction::SystemUpdate {
                                apt,
                                flatpak,
                                fwupd,
                            }) {
                                Ok(r) if r.ok => Ok(r.details.join(" | ")),
                                Ok(r) => {
                                    Err(r.error.unwrap_or_else(|| "Erreur mise à jour".to_string()))
                                }
                                Err(e) => Err(e.to_string()),
                            }
                        }
                        Err(_) => Err("Verrou IPC indisponible".to_string()),
                    };
                    let refreshed = Box::new(scan_pending_updates());
                    let _ = tx_c.send(PerfWorkerMsg::UpdatesActionDone { result, refreshed });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur application mises à jour : {}", e));
            }
        }
        if do_apply_sched && !self.busy {
            self.busy = true;
            let cfg = self.sched.clone();
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-sched-apply".to_string())
                .spawn(move || {
                    let result = apply_schedule(&cfg);
                    let refreshed = inspect_schedule();
                    let _ = tx_c.send(PerfWorkerMsg::ScheduleActionDone { result, refreshed });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur planificateur : {}", e));
            }
        }
        if do_remove_sched && !self.busy {
            self.busy = true;
            let tx_c = tx.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sysaudit-sched-remove".to_string())
                .spawn(move || {
                    let result = remove_schedule();
                    let refreshed = inspect_schedule();
                    let _ = tx_c.send(PerfWorkerMsg::ScheduleActionDone { result, refreshed });
                })
            {
                self.busy = false;
                self.last_error = Some(format!("Erreur suppression timer : {}", e));
            }
        }
    }

    fn render_gamemode(
        &mut self,
        ui: &mut egui::Ui,
        spec: &ThemeSpec,
        current_temp_c: f32,
        privd_client: &Arc<Mutex<PrivdClient>>,
        elevation_policy: ElevationPolicy,
        tx: &Sender<PerfWorkerMsg>,
    ) {
        let power_src = match self.gm_ac_online {
            Some(true) => "Secteur (AC)",
            Some(false) => "Batterie",
            None => "Fixe / AC",
        };
        let temp_txt = if current_temp_c > 0.0 {
            format!(
                "{:.1} °C (seuil {:.0} °C)",
                current_temp_c, self.gm_state.thermal_cutoff_c
            )
        } else {
            format!("N/A (seuil {:.0} °C)", self.gm_state.thermal_cutoff_c)
        };

        let gm_cards = [
            (
                "État Mode Jeu v2",
                if self.gm_state.active {
                    "ACTIF (Boost)".to_string()
                } else {
                    "Inactif (Normal)".to_string()
                },
            ),
            (
                "Gouverneur / EPP",
                format!("{} / {}", self.gm_current_gov, self.gm_current_epp),
            ),
            ("Alimentation", power_src.to_string()),
            ("Température CPU", temp_txt),
        ];

        let mut profile_req: Option<PowerProfilePreset> = None;
        let mut activate_gm = false;
        let mut deactivate_gm = false;
        let mut refresh_cpu = false;
        let mut prefs_changed = false;

        let busy = self.busy;
        let gm_active = self.gm_state.active;
        let avail_govs = &self.gm_avail_govs;
        let avail_epps = &self.gm_avail_epps;
        let gm_state = &mut self.gm_state;
        let gm_pause_services = &mut self.gm_pause_services;
        let gm_activated_at = gm_state.activated_at.clone();
        let gm_prev_gov = gm_state.previous_governor.clone();
        let gm_prev_epp = gm_state.previous_epp.clone();
        let gm_inhibit_active = gm_state.inhibit_pid.is_some();

        ui.push_id("perf_gamemode_split", |ui| {
            split_workspace(
                ui,
                0.38_f32,
                SPLIT_WORKSPACE_BREAKPOINT_PX,
                |ui| {
                    responsive_card_grid(ui, spec, 160.0, 8.0, gm_cards.len(), |ui, idx| {
                        let (title, val) = &gm_cards[idx];
                        ui.label(egui::RichText::new(*title).small().color(spec.text_muted));
                        ui.label(
                            egui::RichText::new(val)
                                .size(15.5)
                                .strong()
                                .color(spec.accent_primary),
                        );
                    });
                    ui.add_space(8.0);

                    studio_card(
                        ui,
                        spec,
                        "Mode Jeu Linux v2 (100 % Réversible)",
                        |ui| {
                            if gm_active {
                                trend_badge(ui, "ACTIF", spec.ok, spec.ok_pill_bg);
                            } else {
                                trend_badge(
                                    ui,
                                    "Inactif",
                                    spec.text_muted,
                                    spec.card_elevated_bg,
                                );
                            }
                        },
                        |ui| {
                            if ui
                                .checkbox(
                                    &mut gm_state.inhibit_screensaver,
                                    "Empêcher la mise en veille écran/système (systemd-inhibit)",
                                )
                                .changed()
                            {
                                prefs_changed = true;
                            }
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .checkbox(
                                        &mut gm_state.thermal_cutoff_enabled,
                                        "Sécurité thermique automatique (coupe si CPU >= seuil) :",
                                    )
                                    .changed()
                                {
                                    prefs_changed = true;
                                }
                                let slider_resp = ui.add(
                                    egui::Slider::new(
                                        &mut gm_state.thermal_cutoff_c,
                                        70.0..=95.0,
                                    )
                                    .suffix(" °C")
                                    .step_by(1.0),
                                );
                                if slider_resp.drag_stopped() || slider_resp.lost_focus() {
                                    prefs_changed = true;
                                }
                            });

                            ui.add_space(6.0);
                            if !gm_state.active {
                                ui.label(
                                    egui::RichText::new(
                                        "Services optionnels à suspendre pendant la session de jeu :",
                                    )
                                    .color(spec.text_primary),
                                );
                                for &(unit, desc) in OPTIONAL_GAMEMODE_SERVICES {
                                    let mut checked = gm_pause_services.contains(unit);
                                    if ui
                                        .checkbox(&mut checked, format!("{} — {}", unit, desc))
                                        .changed()
                                    {
                                        if checked {
                                            gm_pause_services.insert(unit.to_string());
                                        } else {
                                            gm_pause_services.remove(unit);
                                        }
                                    }
                                }
                                ui.add_space(6.0);
                                if ui
                                    .add_enabled(
                                        !busy,
                                        primary_coral_button("Activer Mode Jeu v2 (Sudo)", spec),
                                    )
                                    .clicked()
                                {
                                    activate_gm = true;
                                }
                            } else {
                                if ui
                                    .add_enabled(
                                        !busy,
                                        secondary_outlined_button(
                                            "Désactiver Mode Jeu & Restaurer l'état normal (Sudo)",
                                            spec,
                                        ),
                                    )
                                    .clicked()
                                {
                                    deactivate_gm = true;
                                }
                            }
                        },
                    );
                },
                |ui| {
                    studio_card(
                        ui,
                        spec,
                        "Profils Énergétiques Rapides (Gouverneur + EPP cpufreq)",
                        |ui| {
                            if gm_active {
                                trend_badge(ui, "Mode Jeu actif", spec.warn, spec.warn_pill_bg);
                            } else {
                                trend_badge(ui, "Disponible", spec.ok, spec.ok_pill_bg);
                            }
                        },
                        |ui| {
                            ui.label(
                                egui::RichText::new(format!(
                                    "Gouverneurs : {} | EPP disponibles : {}",
                                    if avail_govs.is_empty() {
                                        "non exposés".to_string()
                                    } else {
                                        avail_govs.join(", ")
                                    },
                                    if avail_epps.is_empty() {
                                        "non exposés".to_string()
                                    } else {
                                        avail_epps.join(", ")
                                    }
                                ))
                                .small()
                                .color(spec.text_muted),
                            );
                            ui.add_space(6.0);
                            ui.horizontal_wrapped(|ui| {
                                for &preset in PowerProfilePreset::ALL {
                                    if ui
                                        .add_enabled(
                                            !busy && !gm_active,
                                            secondary_outlined_button(preset.label(), spec),
                                        )
                                        .clicked()
                                    {
                                        profile_req = Some(preset);
                                    }
                                }
                                if ui
                                    .add(secondary_outlined_button("Rafraîchir état CPU", spec))
                                    .clicked()
                                {
                                    refresh_cpu = true;
                                }
                            });
                            if gm_active {
                                ui.add_space(4.0);
                                ui.label(
                                    egui::RichText::new(
                                        "Désactivez le Mode Jeu pour changer manuellement de profil énergétique.",
                                    )
                                    .small()
                                    .color(spec.text_muted),
                                );
                            }
                        },
                    );
                    ui.add_space(8.0);
                    if gm_active {
                        studio_card(
                            ui,
                            spec,
                            "Session Mode Jeu Active",
                            |ui| {
                                trend_badge(ui, "ACTIF", spec.ok, spec.ok_pill_bg);
                            },
                            |ui| {
                                ui.colored_label(
                                    spec.ok,
                                    format!(
                                        "Mode Jeu actif depuis {} (sauvegardé : gov='{}', EPP='{}', inhibiteur={}).",
                                        gm_activated_at.as_deref().unwrap_or("cette session"),
                                        gm_prev_gov.as_deref().unwrap_or("auto"),
                                        gm_prev_epp.as_deref().unwrap_or("non exposé"),
                                        if gm_inhibit_active { "actif" } else { "inactif" }
                                    ),
                                );
                            },
                        );
                    }
                },
            );
        });

        if prefs_changed {
            let _ = save_gamemode_state(&default_state_path(), &self.gm_state);
        }
        if refresh_cpu {
            self.request_refresh_cpu_state(tx);
        }

        if let Some(preset) = profile_req {
                    self.busy = true;
                    self.status_msg = format!("Application du profil '{}' via sysaudit-privd...", preset.label());
                    let client_arc = Arc::clone(privd_client);
                    let tx_c = tx.clone();
                    if let Err(e) = std::thread::Builder::new()
                        .name("sysaudit-power-profile".to_string())
                        .spawn(move || {
                            let result = match client_arc.lock() {
                                Ok(mut guard) => {
                                    guard.set_policy(elevation_policy);
                                    let mut notes = Vec::new();
                                    let mut errs = Vec::new();
                                    match guard.run_priv_action(PrivAction::SetCpuGovernor {
                                        governor: preset.governor().to_string(),
                                    }) {
                                        Ok(r) if r.ok => notes.extend(r.details),
                                        Ok(r) => errs.extend(r.error),
                                        Err(e) => errs.push(e.to_string()),
                                    }
                                    match guard.run_priv_action(PrivAction::SetCpuEpp {
                                        epp: preset.epp().to_string(),
                                    }) {
                                        Ok(r) if r.ok => notes.extend(r.details),
                                        Ok(_) => {}
                                        Err(e) => errs.push(e.to_string()),
                                    }
                                    if !notes.is_empty() {
                                        Ok(format!("{} : {}", preset.label(), notes.join(" | ")))
                                    } else {
                                        Err(errs.join(" | "))
                                    }
                                }
                                Err(_) => Err("Verrou IPC indisponible".to_string()),
                            };
                            let gov = read_current_governor().unwrap_or_else(|| "inconnu".to_string());
                            let epp = read_dominant_epp().unwrap_or_else(|| "non exposé".to_string());
                            let ac_online = read_ac_power_online();
                            let _ = tx_c.send(PerfWorkerMsg::PowerProfileApplied {
                                result,
                                gov,
                                epp,
                                ac_online,
                            });
                        })
                    {
                        self.busy = false;
                        self.last_error = Some(format!("Erreur profil énergie : {}", e));
                    }
                }

                if activate_gm {
                    self.thermal_alert_banner = None;
                    self.busy = true;
                    let prev_gov = read_current_governor().filter(|g| g != "performance");
                    let prev_epp = read_dominant_epp().filter(|e| e != "performance");
                    let inhibit_pref = self.gm_state.inhibit_screensaver;
                    let thermal_en = self.gm_state.thermal_cutoff_enabled;
                    let thermal_c = self.gm_state.thermal_cutoff_c;
                    let to_stop: Vec<String> = self.gm_pause_services.iter().cloned().collect();
                    let client_arc = Arc::clone(privd_client);
                    let tx_c = tx.clone();
                    if let Err(e) = std::thread::Builder::new()
                        .name("sysaudit-gamemode-on".to_string())
                        .spawn(move || {
                            let res = match client_arc.lock() {
                                Ok(mut guard) => {
                                    guard.set_policy(elevation_policy);
                                    let gov_res = guard.run_priv_action(PrivAction::SetCpuGovernor {
                                        governor: "performance".to_string(),
                                    });
                                    match gov_res {
                                        Ok(r) if r.ok => {
                                            let _ = guard.run_priv_action(PrivAction::SetCpuEpp {
                                                epp: "performance".to_string(),
                                            });
                                            let mut stopped = Vec::new();
                                            for u in &to_stop {
                                                if let Ok(sr) = guard.run_priv_action(
                                                    PrivAction::ServiceControl {
                                                        unit: u.clone(),
                                                        op: ServiceOp::Stop,
                                                    },
                                                ) {
                                                    if sr.ok {
                                                        stopped.push(u.clone());
                                                    }
                                                }
                                            }
                                            let meta = if inhibit_pref {
                                                start_screen_inhibitor_with_meta()
                                            } else {
                                                None
                                            };
                                            let new_st = GameModePersisted {
                                                active: true,
                                                previous_governor: prev_gov,
                                                previous_epp: prev_epp,
                                                stopped_services: stopped,
                                                activated_at: Some(Utc::now().to_rfc3339()),
                                                inhibit_screensaver: inhibit_pref,
                                                inhibit_pid: meta.as_ref().map(|m| m.pid),
                                                inhibit_boot_id: meta
                                                    .as_ref()
                                                    .and_then(|m| m.boot_id.clone()),
                                                inhibit_starttime: meta
                                                    .as_ref()
                                                    .and_then(|m| m.starttime),
                                                thermal_cutoff_enabled: thermal_en,
                                                thermal_cutoff_c: thermal_c,
                                            };
                                            let _ = save_gamemode_state(
                                                &default_state_path(),
                                                &new_st,
                                            );
                                            let gov_now = read_current_governor()
                                                .unwrap_or_else(|| "inconnu".to_string());
                                            let epp_now = read_dominant_epp()
                                                .unwrap_or_else(|| "non exposé".to_string());
                                            let ac_now = read_ac_power_online();
                                            Ok((
                                                new_st,
                                                "Mode Jeu v2 activé : gouverneur & EPP 'performance' + protection thermique actifs.".to_string(),
                                                gov_now,
                                                epp_now,
                                                ac_now,
                                            ))
                                        }
                                        Ok(r) => Err(r.error.unwrap_or_else(|| {
                                            "Impossible de passer en mode performance".to_string()
                                        })),
                                        Err(e) => Err(e.to_string()),
                                    }
                                }
                                Err(_) => Err("Verrou IPC indisponible".to_string()),
                            };
                            let _ = tx_c.send(PerfWorkerMsg::GameModeUpdated(res));
                        })
                    {
                        self.busy = false;
                        self.last_error = Some(format!("Erreur activation Mode Jeu : {}", e));
                    }
                }

                if deactivate_gm {
                    self.thermal_alert_banner = None;
                    self.trigger_gamemode_restore(privd_client, elevation_policy, tx, None);
                }
    }
}
