use crate::i18n::Translations;
use crate::themes::{ThemeId, ThemeSpec};
use crate::ui_kit::{paint_icon, paint_icon_in_rect, trend_badge, UiIcon};
use eframe::egui::{self, Color32, Key, Rounding, Stroke};
use sysaudit_protocol::{AuditProfile, ModuleId};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PaletteCommand {
    OpenDashboard,
    OpenAuditsModules,
    OpenAuditsFp,
    OpenAuditsHistory,
    OpenCleaner,
    OpenStorage,
    OpenGuard,
    OpenPerformance,
    OpenTelemetry,
    OpenTerminal,
    OpenAiAssistant,
    OpenSettings,
    OpenAuditLauncher,
    ResetDashboardFilters,
    RunAudit(AuditProfile),
    ToggleAdvancedMode,
    ToggleNavLayoutMode,
    FocusAuditModule(ModuleId),
    ApplyTheme(ThemeId),
}

#[derive(Debug, Clone)]
pub struct PaletteEntry {
    pub category: &'static str,
    pub title: String,
    pub keywords: String,
    pub command: PaletteCommand,
}

#[derive(Default)]
pub struct CommandPaletteState {
    pub open: bool,
    pub query: String,
    pub selected_idx: usize,
    pub focus_input: bool,
    cached_lang_key: String,
    cached_entries: Vec<PaletteEntry>,
    scroll_to_selected: bool,
    just_opened: bool,
}

impl CommandPaletteState {
    pub fn open_fresh(&mut self) {
        self.open = true;
        self.query.clear();
        self.selected_idx = 0;
        self.focus_input = true;
        self.scroll_to_selected = true;
        self.just_opened = true;
    }

    pub fn ensure_cached_entries(&mut self, tr: &Translations) {
        if self.cached_entries.is_empty() || self.cached_lang_key != tr.ai_reply_lang_hint {
            self.cached_entries = Self::build_entries(tr);
            self.cached_lang_key = tr.ai_reply_lang_hint.to_string();
        }
    }

    /// Construit l'index complet des commandes (navigation, actions rapides, 23 modules, 10 thèmes).
    pub fn build_entries(tr: &Translations) -> Vec<PaletteEntry> {
        let mut entries = vec![
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.palette_open_audit_launcher.to_string(),
                keywords: "audit launcher modal quick smart full custom lancer".to_string(),
                command: PaletteCommand::OpenAuditLauncher,
            },
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.palette_reset_filters.to_string(),
                keywords: "reset filter dashboard tableau bord filtre reinitialiser".to_string(),
                command: PaletteCommand::ResetDashboardFilters,
            },
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.btn_quick.to_string(),
                keywords: "audit quick rapide scan sudo 10 modules".to_string(),
                command: PaletteCommand::RunAudit(AuditProfile::Quick),
            },
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.btn_smart.to_string(),
                keywords: "audit smart intelligent scan sudo 16 modules".to_string(),
                command: PaletteCommand::RunAudit(AuditProfile::Smart),
            },
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.btn_full.to_string(),
                keywords: "audit full complet 23/23 forensique sudo".to_string(),
                command: PaletteCommand::RunAudit(AuditProfile::Full),
            },
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.palette_toggle_mode.to_string(),
                keywords: "mode simple avance advanced toggle".to_string(),
                command: PaletteCommand::ToggleAdvancedMode,
            },
            PaletteEntry {
                category: tr.palette_cat_action,
                title: tr.palette_toggle_nav_layout.to_string(),
                keywords: "nav layout top bar left rail barre navigation disposition".to_string(),
                command: PaletteCommand::ToggleNavLayoutMode,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_dashboard.to_string(),
                keywords: "dashboard tableau de bord accueil score syshealth home".to_string(),
                command: PaletteCommand::OpenDashboard,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_modules.to_string(),
                keywords: "audits modules checks tests rapport report".to_string(),
                command: PaletteCommand::OpenAuditsModules,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_fp.to_string(),
                keywords: "faux positifs false positives fp exclusions".to_string(),
                command: PaletteCommand::OpenAuditsFp,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_history.to_string(),
                keywords: "historique history diff sqlite comparaison".to_string(),
                command: PaletteCommand::OpenAuditsHistory,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_cleaner.to_string(),
                keywords: "nettoyage cleaner apt vacuum sqlite wiper dns residus toml".to_string(),
                command: PaletteCommand::OpenCleaner,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_storage.to_string(),
                keywords: "stockage storage treemap doublons sha256 shredder partitions duf symlinks".to_string(),
                command: PaletteCommand::OpenStorage,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_guard.to_string(),
                keywords: "protection guard malware fim integrite cargo.lock quarantaine privacy recovery".to_string(),
                command: PaletteCommand::OpenGuard,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_performance.to_string(),
                keywords: "performance demarrage boot delay services systemd updater gamemode jeu epp energie timer".to_string(),
                command: PaletteCommand::OpenPerformance,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_telemetry.to_string(),
                keywords: "telemetrie telemetry live cpu ram temp processus".to_string(),
                command: PaletteCommand::OpenTelemetry,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_terminal.to_string(),
                keywords: "terminal ipc log privd".to_string(),
                command: PaletteCommand::OpenTerminal,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_ai.to_string(),
                keywords: "analyse ia ai assistant tab onglet llm gemini openai ollama".to_string(),
                command: PaletteCommand::OpenAiAssistant,
            },
            PaletteEntry {
                category: tr.palette_cat_nav,
                title: tr.tab_settings.to_string(),
                keywords: "reglages settings modal langue language police font themes sudo vault json".to_string(),
                command: PaletteCommand::OpenSettings,
            },
        ];

        for &m in ModuleId::ALL {
            entries.push(PaletteEntry {
                category: tr.palette_cat_module,
                title: format!("{} ({})", m.display_name(), m.as_str()),
                keywords: format!(
                    "module audit {} {}",
                    m.as_str(),
                    m.display_name().to_ascii_lowercase()
                ),
                command: PaletteCommand::FocusAuditModule(m),
            });
        }

        for &t in ThemeId::ALL {
            let sp = t.spec();
            entries.push(PaletteEntry {
                category: tr.palette_cat_theme,
                title: format!("{} — {}", sp.name, sp.subtitle),
                keywords: format!("theme couleur gradient {}", sp.name.to_ascii_lowercase()),
                command: PaletteCommand::ApplyTheme(t),
            });
        }

        entries
    }

    pub fn filter_entries(entries: &[PaletteEntry], query: &str) -> Vec<usize> {
        let tokens: Vec<String> = query
            .split_whitespace()
            .map(|s| s.to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        if tokens.is_empty() {
            return (0..entries.len()).take(18).collect();
        }
        let mut scored: Vec<(usize, u8)> = Vec::new();
        for (idx, e) in entries.iter().enumerate() {
            let title_low = e.title.to_ascii_lowercase();
            let hay = format!("{} {} {}", e.category.to_ascii_lowercase(), title_low, e.keywords);
            if tokens.iter().all(|tok| hay.contains(tok)) {
                let rank = if title_low.starts_with(&tokens[0]) {
                    0
                } else if title_low.contains(&tokens[0]) {
                    1
                } else {
                    2
                };
                scored.push((idx, rank));
            }
        }
        scored.sort_by_key(|&(idx, rank)| (rank, idx));
        scored.into_iter().take(20).map(|(idx, _)| idx).collect()
    }

    fn icon_for_command(cmd: &PaletteCommand) -> UiIcon {
        match cmd {
            PaletteCommand::OpenDashboard | PaletteCommand::ResetDashboardFilters => {
                UiIcon::DashboardGrid
            }
            PaletteCommand::OpenAuditsModules
            | PaletteCommand::OpenAuditsFp
            | PaletteCommand::OpenAuditsHistory
            | PaletteCommand::OpenAuditLauncher
            | PaletteCommand::RunAudit(_)
            | PaletteCommand::FocusAuditModule(_) => UiIcon::AuditShield,
            PaletteCommand::OpenCleaner => UiIcon::CleanerSpark,
            PaletteCommand::OpenStorage => UiIcon::StorageDisk,
            PaletteCommand::OpenGuard => UiIcon::GuardLock,
            PaletteCommand::OpenPerformance => UiIcon::PerfBolt,
            PaletteCommand::OpenTelemetry | PaletteCommand::OpenTerminal => UiIcon::LiveDot,
            PaletteCommand::OpenAiAssistant => UiIcon::AiStars,
            PaletteCommand::OpenSettings
            | PaletteCommand::ToggleAdvancedMode
            | PaletteCommand::ToggleNavLayoutMode
            | PaletteCommand::ApplyTheme(_) => UiIcon::SettingsGear,
        }
    }

    /// Capture le raccourci `Ctrl+K` et affiche la fenêtre modale de la palette si ouverte.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        spec: &ThemeSpec,
        tr: &Translations,
    ) -> Option<PaletteCommand> {
        let toggle_shortcut = ctx.input(|i| i.modifiers.command && !i.modifiers.alt && !i.modifiers.shift && i.key_pressed(Key::K));
        if toggle_shortcut {
            if self.open {
                self.open = false;
            } else {
                self.open_fresh();
            }
        }

        if !self.open {
            return None;
        }

        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.open = false;
            return None;
        }

        self.ensure_cached_entries(tr);
        let matches = Self::filter_entries(&self.cached_entries, &self.query);

        if matches.is_empty() {
            self.selected_idx = 0;
        } else if self.selected_idx >= matches.len() {
            self.selected_idx = matches.len() - 1;
        }

        let down = ctx.input(|i| i.key_pressed(Key::ArrowDown));
        let up = ctx.input(|i| i.key_pressed(Key::ArrowUp));
        let enter = ctx.input(|i| i.key_pressed(Key::Enter));

        if !matches.is_empty() {
            if down {
                self.selected_idx = (self.selected_idx + 1) % matches.len();
                self.scroll_to_selected = true;
            } else if up {
                self.selected_idx = if self.selected_idx == 0 {
                    matches.len() - 1
                } else {
                    self.selected_idx - 1
                };
                self.scroll_to_selected = true;
            }
        }

        if enter && !matches.is_empty() {
            let cmd = self.cached_entries[matches[self.selected_idx]].command.clone();
            self.open = false;
            self.just_opened = false;
            return Some(cmd);
        }
        let mut chosen: Option<PaletteCommand> = None;

        let mut still_open = self.open;
        let win_resp = egui::Window::new(tr.palette_title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_TOP, egui::vec2(0.0, 68.0))
            .fixed_size(egui::vec2(580.0, 420.0))
            .frame(
                egui::Frame::none()
                    .fill(spec.card_elevated_bg)
                    .stroke(Stroke::new(1.0_f32, spec.border_subtle))
                    .rounding(Rounding::same(16.0_f32))
                    .inner_margin(egui::Margin::same(16.0_f32)),
            )
            .open(&mut still_open)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    paint_icon(ui, UiIcon::SearchGlass, 16.0_f32, spec.text_muted);
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.query)
                            .desired_width(f32::INFINITY)
                            .hint_text(tr.palette_search_placeholder),
                    );
                    if self.focus_input {
                        edit.request_focus();
                        self.focus_input = false;
                    }
                    if edit.changed() {
                        self.selected_idx = 0;
                        self.scroll_to_selected = true;
                    }
                });

                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    trend_badge(ui, "Ctrl+K", spec.accent_primary, spec.card_bg);
                    trend_badge(ui, "Up / Down", spec.text_primary, spec.card_bg);
                    trend_badge(ui, "Enter", spec.ok, spec.ok_pill_bg);
                    trend_badge(ui, "Esc", spec.text_muted, spec.card_bg);
                    ui.small(egui::RichText::new(tr.palette_hint).color(spec.text_muted));
                });
                ui.add_space(4.0);
                ui.separator();

                egui::ScrollArea::vertical()
                    .id_salt("palette_results_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if matches.is_empty() {
                            ui.label(egui::RichText::new(tr.palette_empty).color(spec.text_muted));
                        } else {
                            for (pos, &entry_idx) in matches.iter().enumerate() {
                                let e = &self.cached_entries[entry_idx];
                                let is_sel = pos == self.selected_idx;
                                let row_w = ui.available_width().max(120.0);
                                let (row_rect, resp) = ui.allocate_exact_size(
                                    egui::vec2(row_w, 32.0),
                                    egui::Sense::click(),
                                );
                                let hovered = resp.hovered();
                                let (fill, stroke, fg) = if is_sel {
                                    (
                                        spec.accent_primary,
                                        Stroke::new(1.0_f32, spec.accent_primary),
                                        spec.on_accent,
                                    )
                                } else if hovered {
                                    (
                                        spec.card_bg,
                                        Stroke::new(1.0_f32, spec.border_subtle),
                                        spec.text_primary,
                                    )
                                } else {
                                    (Color32::TRANSPARENT, Stroke::NONE, spec.text_primary)
                                };
                                let painter = ui.painter();
                                painter.rect_filled(row_rect, Rounding::same(8.0_f32), fill);
                                if stroke != Stroke::NONE {
                                    painter.rect_stroke(row_rect, Rounding::same(8.0_f32), stroke);
                                }
                                let icon_rect = egui::Rect::from_center_size(
                                    egui::pos2(row_rect.left() + 18.0, row_rect.center().y),
                                    egui::vec2(14.0, 14.0),
                                );
                                paint_icon_in_rect(
                                    painter,
                                    icon_rect,
                                    Self::icon_for_command(&e.command),
                                    if is_sel { spec.on_accent } else { spec.accent_primary },
                                );
                                painter.text(
                                    egui::pos2(row_rect.left() + 34.0, row_rect.center().y),
                                    egui::Align2::LEFT_CENTER,
                                    format!("[{}]  {}", e.category, e.title),
                                    egui::FontId::proportional(13.0_f32),
                                    fg,
                                );
                                if is_sel && self.scroll_to_selected {
                                    resp.scroll_to_me(None);
                                    self.scroll_to_selected = false;
                                }
                                if resp.clicked() {
                                    chosen = Some(e.command.clone());
                                }
                            }
                        }
                    });
            });

        if chosen.is_none() && still_open && !self.just_opened && !toggle_shortcut {
            if let Some(inner) = win_resp {
                let clicked_outside = ctx.input(|i| {
                    i.pointer.any_click()
                        && i.pointer
                            .interact_pos()
                            .is_some_and(|p| !inner.response.rect.contains(p))
                });
                if clicked_outside {
                    still_open = false;
                }
            }
        }
        self.just_opened = false;

        if chosen.is_some() {
            self.open = false;
        } else {
            self.open = still_open;
        }

        chosen
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Language;

    #[test]
    fn palette_indexes_all_23_modules_10_themes_and_filters_accurately() {
        let entries = CommandPaletteState::build_entries(Language::Fr.tr());
        assert!(entries.len() >= 45);

        let m_fim = CommandPaletteState::filter_entries(&entries, "fim");
        assert!(!m_fim.is_empty());
        assert!(m_fim
            .iter()
            .any(|&i| entries[i].command == PaletteCommand::OpenGuard));

        let m_theme = CommandPaletteState::filter_entries(&entries, "rubis");
        assert!(!m_theme.is_empty());
        assert!(m_theme
            .iter()
            .any(|&i| entries[i].command == PaletteCommand::ApplyTheme(ThemeId::RubyCrimson)));

        let m_mod = CommandPaletteState::filter_entries(&entries, "overrides");
        assert!(!m_mod.is_empty());
        assert!(m_mod
            .iter()
            .any(|&i| entries[i].command == PaletteCommand::FocusAuditModule(ModuleId::Overrides)));
    }

    #[test]
    fn palette_caches_entries_per_language() {
        let mut st = CommandPaletteState::default();
        st.ensure_cached_entries(Language::Fr.tr());
        let fr_len = st.cached_entries.len();
        assert!(fr_len >= 45);
        assert_eq!(st.cached_lang_key, Language::Fr.tr().ai_reply_lang_hint);

        let fr_title = st.cached_entries[4].title.clone();
        st.ensure_cached_entries(Language::Fr.tr());
        assert_eq!(st.cached_entries.len(), fr_len);

        st.ensure_cached_entries(Language::En.tr());
        assert_eq!(st.cached_lang_key, Language::En.tr().ai_reply_lang_hint);
        assert_ne!(st.cached_entries[4].title, fr_title);
    }
}
