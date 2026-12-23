use crate::i18n::Translations;
use eframe::egui::{self, Color32, Mesh, Pos2, Rect, Rounding, Stroke, Vec2};
use serde::{Deserialize, Serialize};

const SEMANTIC_DARK_OK: Color32 = Color32::from_rgb(74, 222, 128);
const SEMANTIC_DARK_WARN: Color32 = Color32::from_rgb(251, 191, 36);
const SEMANTIC_DARK_ERR: Color32 = Color32::from_rgb(252, 129, 129);
const SEMANTIC_DARK_INFO: Color32 = Color32::from_rgb(125, 211, 252);

const SEMANTIC_DARK_OK_PILL_BG: Color32 = Color32::from_rgb(0x1D, 0x35, 0x2B);
const SEMANTIC_DARK_WARN_PILL_BG: Color32 = Color32::from_rgb(0x38, 0x2B, 0x1E);
const SEMANTIC_DARK_ERR_PILL_BG: Color32 = Color32::from_rgb(0x3B, 0x1E, 0x24);
const SEMANTIC_DARK_INFO_PILL_BG: Color32 = Color32::from_rgb(0x1B, 0x2B, 0x42);

const SEMANTIC_LIGHT_OK: Color32 = Color32::from_rgb(18, 114, 54);
const SEMANTIC_LIGHT_WARN: Color32 = Color32::from_rgb(161, 78, 5);
const SEMANTIC_LIGHT_ERR: Color32 = Color32::from_rgb(185, 28, 28);
const SEMANTIC_LIGHT_INFO: Color32 = Color32::from_rgb(29, 78, 216);

const SEMANTIC_LIGHT_OK_PILL_BG: Color32 = Color32::from_rgb(0xDC, 0xFC, 0xE7);
const SEMANTIC_LIGHT_WARN_PILL_BG: Color32 = Color32::from_rgb(0xFE, 0xF3, 0xC7);
const SEMANTIC_LIGHT_ERR_PILL_BG: Color32 = Color32::from_rgb(0xFE, 0xE2, 0xE2);
const SEMANTIC_LIGHT_INFO_PILL_BG: Color32 = Color32::from_rgb(0xDB, 0xEA, 0xFE);

const STUDIO_CORAL: Color32 = Color32::from_rgb(0xE8, 0x70, 0x61);
const STUDIO_AMBER: Color32 = Color32::from_rgb(0xE5, 0xA9, 0x5C);
const STUDIO_SAND: Color32 = Color32::from_rgb(0xE8, 0xC9, 0x8F);

pub const CARD_ROUNDING: f32 = 14.0_f32;
pub const PILL_ROUNDING: f32 = 999.0_f32;
const CONTROL_ROUNDING: f32 = 10.0_f32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeId {
    #[default]
    ObsidianViolet,
    PulseObsidian,
    KuduMidnight,
    PureMacLight,
    AuroraBorealis,
    SunsetGlow,
    DeepOcean,
    NordicForest,
    CyberpunkNeon,
    SoftLavender,
    CarbonGold,
    RubyCrimson,
}

impl ThemeId {
    pub const ALL: &'static [Self] = &[
        Self::ObsidianViolet,
        Self::PulseObsidian,
        Self::KuduMidnight,
        Self::PureMacLight,
        Self::AuroraBorealis,
        Self::SunsetGlow,
        Self::DeepOcean,
        Self::NordicForest,
        Self::CyberpunkNeon,
        Self::SoftLavender,
        Self::CarbonGold,
        Self::RubyCrimson,
    ];

    pub fn spec(self) -> ThemeSpec {
        match self {
            Self::ObsidianViolet => build_theme_spec(ThemeSeed {
                name: "Obsidian Violet",
                subtitle: "Obsidienne -> Violet & Sarcelle",
                dark: true,
                canvas_bg: Color32::from_rgb(0x0D, 0x0D, 0x12),
                bg_bottom: Color32::from_rgb(0x0D, 0x0D, 0x12),
                rail_bg: Color32::from_rgb(0x11, 0x11, 0x18),
                card_bg: Color32::from_rgb(0x16, 0x16, 0x1E),
                card_elevated_bg: Color32::from_rgb(0x1D, 0x1D, 0x28),
                border_subtle: Color32::from_rgb(0x25, 0x25, 0x32),
                accent_primary: Color32::from_rgb(0x8B, 0x5C, 0xF6),
                accent_secondary: Color32::from_rgb(0x63, 0x66, 0xF1),
                accent_tertiary: Color32::from_rgb(0x2D, 0xD4, 0xBF),
                on_accent: Color32::from_rgb(0x0D, 0x0D, 0x12),
                text_primary: Color32::from_rgb(0xF3, 0xF4, 0xF6),
                text_muted: Color32::from_rgb(0x8E, 0x8E, 0x9E),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::PulseObsidian => build_theme_spec(ThemeSeed {
                name: "Pulse Obsidian",
                subtitle: "Obsidienne studio -> Corail & Ambre",
                dark: true,
                canvas_bg: Color32::from_rgb(0x16, 0x12, 0x1A),
                bg_bottom: Color32::from_rgb(0x16, 0x12, 0x1A),
                rail_bg: Color32::from_rgb(0x1B, 0x16, 0x22),
                card_bg: Color32::from_rgb(0x20, 0x1B, 0x27),
                card_elevated_bg: Color32::from_rgb(0x28, 0x22, 0x31),
                border_subtle: Color32::from_rgb(0x35, 0x2D, 0x40),
                accent_primary: STUDIO_CORAL,
                accent_secondary: STUDIO_AMBER,
                accent_tertiary: STUDIO_SAND,
                on_accent: Color32::from_rgb(0x16, 0x12, 0x1A),
                text_primary: Color32::from_rgb(0xF4, 0xF1, 0xF8),
                text_muted: Color32::from_rgb(0x9E, 0x95, 0xAD),
                ok: Color32::from_rgb(0x6E, 0xE0, 0xA8),
                warn: STUDIO_AMBER,
                err: Color32::from_rgb(0xF0, 0x6A, 0x6A),
                info: Color32::from_rgb(0x86, 0xC5, 0xFF),
            }),
            Self::KuduMidnight => build_theme_spec(ThemeSeed {
                name: "1. Kudu Midnight",
                subtitle: "Noir obsidienne -> Cyan électrique",
                dark: true,
                canvas_bg: Color32::from_rgb(0x0A, 0x0F, 0x1C),
                bg_bottom: Color32::from_rgb(0x0F, 0x18, 0x29),
                rail_bg: Color32::from_rgb(0x0E, 0x15, 0x26),
                card_bg: Color32::from_rgb(0x14, 0x1E, 0x30),
                card_elevated_bg: Color32::from_rgb(0x1C, 0x28, 0x3E),
                border_subtle: Color32::from_rgb(0x24, 0x32, 0x4A),
                accent_primary: Color32::from_rgb(6, 182, 212),
                accent_secondary: Color32::from_rgb(59, 130, 246),
                accent_tertiary: Color32::from_rgb(0x2D, 0xD4, 0xBF),
                on_accent: Color32::from_rgb(8, 15, 28),
                text_primary: Color32::from_rgb(241, 245, 249),
                text_muted: Color32::from_rgb(148, 163, 184),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::PureMacLight => build_theme_spec(ThemeSeed {
                name: "2. PureMac Clair",
                subtitle: "Blanc glacé -> Bleu azur",
                dark: false,
                canvas_bg: Color32::from_rgb(0xF4, 0xF7, 0xFC),
                bg_bottom: Color32::from_rgb(0xEB, 0xF1, 0xFA),
                rail_bg: Color32::from_rgb(0xED, 0xF2, 0xF9),
                card_bg: Color32::WHITE,
                card_elevated_bg: Color32::from_rgb(0xF1, 0xF5, 0xF9),
                border_subtle: Color32::from_rgb(0xDD, 0xE4, 0xEE),
                accent_primary: Color32::from_rgb(37, 99, 235),
                accent_secondary: Color32::from_rgb(14, 165, 233),
                accent_tertiary: Color32::from_rgb(13, 148, 136),
                on_accent: Color32::WHITE,
                text_primary: Color32::from_rgb(15, 23, 42),
                text_muted: Color32::from_rgb(71, 85, 105),
                ok: SEMANTIC_LIGHT_OK,
                warn: SEMANTIC_LIGHT_WARN,
                err: SEMANTIC_LIGHT_ERR,
                info: SEMANTIC_LIGHT_INFO,
            }),
            Self::AuroraBorealis => build_theme_spec(ThemeSeed {
                name: "3. Aurore Boréale",
                subtitle: "Bleu nuit -> Émeraude -> Violet",
                dark: true,
                canvas_bg: Color32::from_rgb(0x0C, 0x18, 0x24),
                bg_bottom: Color32::from_rgb(0x16, 0x14, 0x2B),
                rail_bg: Color32::from_rgb(0x10, 0x1E, 0x2C),
                card_bg: Color32::from_rgb(0x15, 0x26, 0x36),
                card_elevated_bg: Color32::from_rgb(0x1C, 0x30, 0x42),
                border_subtle: Color32::from_rgb(0x25, 0x3A, 0x4C),
                accent_primary: Color32::from_rgb(16, 185, 129),
                accent_secondary: Color32::from_rgb(139, 92, 246),
                accent_tertiary: Color32::from_rgb(56, 189, 248),
                on_accent: Color32::from_rgb(8, 24, 20),
                text_primary: Color32::from_rgb(236, 253, 245),
                text_muted: Color32::from_rgb(0x99, 0xB8, 0xB2),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::SunsetGlow => build_theme_spec(ThemeSeed {
                name: "4. Coucher de Soleil",
                subtitle: "Corail -> Ambre -> Magenta",
                dark: true,
                canvas_bg: Color32::from_rgb(0x1C, 0x10, 0x18),
                bg_bottom: Color32::from_rgb(0x27, 0x14, 0x18),
                rail_bg: Color32::from_rgb(0x22, 0x14, 0x1E),
                card_bg: Color32::from_rgb(0x2A, 0x19, 0x25),
                card_elevated_bg: Color32::from_rgb(0x34, 0x20, 0x2E),
                border_subtle: Color32::from_rgb(0x43, 0x2A, 0x3B),
                accent_primary: Color32::from_rgb(249, 115, 22),
                accent_secondary: Color32::from_rgb(236, 72, 153),
                accent_tertiary: Color32::from_rgb(251, 191, 36),
                on_accent: Color32::from_rgb(28, 10, 14),
                text_primary: Color32::from_rgb(255, 247, 237),
                text_muted: Color32::from_rgb(0xC4, 0xA4, 0x9E),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::DeepOcean => build_theme_spec(ThemeSeed {
                name: "5. Océan Profond",
                subtitle: "Bleu abysse -> Turquoise",
                dark: true,
                canvas_bg: Color32::from_rgb(0x07, 0x16, 0x26),
                bg_bottom: Color32::from_rgb(0x0A, 0x23, 0x34),
                rail_bg: Color32::from_rgb(0x0A, 0x1C, 0x30),
                card_bg: Color32::from_rgb(0x0F, 0x26, 0x3D),
                card_elevated_bg: Color32::from_rgb(0x15, 0x31, 0x4C),
                border_subtle: Color32::from_rgb(0x1E, 0x3E, 0x5B),
                accent_primary: Color32::from_rgb(20, 184, 166),
                accent_secondary: Color32::from_rgb(2, 132, 199),
                accent_tertiary: Color32::from_rgb(56, 189, 248),
                on_accent: Color32::from_rgb(6, 20, 32),
                text_primary: Color32::from_rgb(240, 249, 255),
                text_muted: Color32::from_rgb(0x8F, 0xB4, 0xCE),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::NordicForest => build_theme_spec(ThemeSeed {
                name: "6. Forêt Nordique",
                subtitle: "Ardoise -> Sapin -> Menthe",
                dark: true,
                canvas_bg: Color32::from_rgb(0x10, 0x1A, 0x17),
                bg_bottom: Color32::from_rgb(0x15, 0x24, 0x1E),
                rail_bg: Color32::from_rgb(0x14, 0x21, 0x1D),
                card_bg: Color32::from_rgb(0x1A, 0x2A, 0x24),
                card_elevated_bg: Color32::from_rgb(0x21, 0x34, 0x2D),
                border_subtle: Color32::from_rgb(0x2B, 0x40, 0x38),
                accent_primary: Color32::from_rgb(34, 197, 94),
                accent_secondary: Color32::from_rgb(16, 185, 129),
                accent_tertiary: Color32::from_rgb(52, 211, 153),
                on_accent: Color32::from_rgb(8, 24, 14),
                text_primary: Color32::from_rgb(240, 253, 244),
                text_muted: Color32::from_rgb(0x9A, 0xB5, 0xA6),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::CyberpunkNeon => build_theme_spec(ThemeSeed {
                name: "7. Cyberpunk Néon",
                subtitle: "Indigo sombre -> Rose néon -> Cyan",
                dark: true,
                canvas_bg: Color32::from_rgb(0x10, 0x0A, 0x22),
                bg_bottom: Color32::from_rgb(0x1B, 0x0C, 0x2E),
                rail_bg: Color32::from_rgb(0x15, 0x0E, 0x2B),
                card_bg: Color32::from_rgb(0x1C, 0x13, 0x38),
                card_elevated_bg: Color32::from_rgb(0x25, 0x1A, 0x47),
                border_subtle: Color32::from_rgb(0x33, 0x25, 0x5B),
                accent_primary: Color32::from_rgb(244, 63, 94),
                accent_secondary: Color32::from_rgb(34, 211, 238),
                accent_tertiary: Color32::from_rgb(168, 85, 247),
                on_accent: Color32::from_rgb(16, 10, 34),
                text_primary: Color32::from_rgb(250, 245, 255),
                text_muted: Color32::from_rgb(0xB2, 0xA0, 0xCA),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::SoftLavender => build_theme_spec(ThemeSeed {
                name: "8. Lavande Douce",
                subtitle: "Lilas clair -> Violet pastel",
                dark: false,
                canvas_bg: Color32::from_rgb(0xF7, 0xF4, 0xFE),
                bg_bottom: Color32::from_rgb(0xEE, 0xE8, 0xFC),
                rail_bg: Color32::from_rgb(0xF0, 0xEB, 0xFB),
                card_bg: Color32::WHITE,
                card_elevated_bg: Color32::from_rgb(0xF3, 0xF0, 0xFF),
                border_subtle: Color32::from_rgb(0xE2, 0xDD, 0xF3),
                accent_primary: Color32::from_rgb(124, 58, 237),
                accent_secondary: Color32::from_rgb(192, 38, 211),
                accent_tertiary: Color32::from_rgb(13, 148, 136),
                on_accent: Color32::WHITE,
                text_primary: Color32::from_rgb(30, 27, 75),
                text_muted: Color32::from_rgb(0x52, 0x46, 0x70),
                ok: SEMANTIC_LIGHT_OK,
                warn: SEMANTIC_LIGHT_WARN,
                err: SEMANTIC_LIGHT_ERR,
                info: SEMANTIC_LIGHT_INFO,
            }),
            Self::CarbonGold => build_theme_spec(ThemeSeed {
                name: "9. Carbone & Or",
                subtitle: "Anthracite -> Or ambré",
                dark: true,
                canvas_bg: Color32::from_rgb(0x12, 0x12, 0x15),
                bg_bottom: Color32::from_rgb(0x19, 0x17, 0x16),
                rail_bg: Color32::from_rgb(0x17, 0x17, 0x1B),
                card_bg: Color32::from_rgb(0x1D, 0x1D, 0x22),
                card_elevated_bg: Color32::from_rgb(0x25, 0x25, 0x2B),
                border_subtle: Color32::from_rgb(0x30, 0x30, 0x38),
                accent_primary: Color32::from_rgb(245, 158, 11),
                accent_secondary: Color32::from_rgb(234, 179, 8),
                accent_tertiary: Color32::from_rgb(0xD4, 0xA3, 0x73),
                on_accent: Color32::from_rgb(20, 18, 12),
                text_primary: Color32::from_rgb(0xF7, 0xF5, 0xEE),
                text_muted: Color32::from_rgb(0xA8, 0xA4, 0x9B),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
            Self::RubyCrimson => build_theme_spec(ThemeSeed {
                name: "10. Rouge Rubis",
                subtitle: "Bordeaux profond -> Cramoisi",
                dark: true,
                canvas_bg: Color32::from_rgb(0x19, 0x0B, 0x10),
                bg_bottom: Color32::from_rgb(0x24, 0x0D, 0x15),
                rail_bg: Color32::from_rgb(0x20, 0x0E, 0x15),
                card_bg: Color32::from_rgb(0x29, 0x13, 0x1B),
                card_elevated_bg: Color32::from_rgb(0x34, 0x19, 0x23),
                border_subtle: Color32::from_rgb(0x44, 0x24, 0x30),
                accent_primary: Color32::from_rgb(225, 29, 72),
                accent_secondary: Color32::from_rgb(244, 63, 94),
                accent_tertiary: Color32::from_rgb(251, 146, 60),
                on_accent: Color32::WHITE,
                text_primary: Color32::from_rgb(255, 241, 242),
                text_muted: Color32::from_rgb(0xC4, 0x9D, 0xA6),
                ok: SEMANTIC_DARK_OK,
                warn: SEMANTIC_DARK_WARN,
                err: SEMANTIC_DARK_ERR,
                info: SEMANTIC_DARK_INFO,
            }),
        }
    }
}

struct ThemeSeed {
    name: &'static str,
    subtitle: &'static str,
    dark: bool,
    canvas_bg: Color32,
    bg_bottom: Color32,
    rail_bg: Color32,
    card_bg: Color32,
    card_elevated_bg: Color32,
    border_subtle: Color32,
    accent_primary: Color32,
    accent_secondary: Color32,
    accent_tertiary: Color32,
    on_accent: Color32,
    text_primary: Color32,
    text_muted: Color32,
    ok: Color32,
    warn: Color32,
    err: Color32,
    info: Color32,
}

fn build_theme_spec(seed: ThemeSeed) -> ThemeSpec {
    let (ok_pill_bg, warn_pill_bg, err_pill_bg, info_pill_bg) = if seed.dark {
        (
            SEMANTIC_DARK_OK_PILL_BG,
            SEMANTIC_DARK_WARN_PILL_BG,
            SEMANTIC_DARK_ERR_PILL_BG,
            SEMANTIC_DARK_INFO_PILL_BG,
        )
    } else {
        (
            SEMANTIC_LIGHT_OK_PILL_BG,
            SEMANTIC_LIGHT_WARN_PILL_BG,
            SEMANTIC_LIGHT_ERR_PILL_BG,
            SEMANTIC_LIGHT_INFO_PILL_BG,
        )
    };
    ThemeSpec {
        name: seed.name,
        subtitle: seed.subtitle,
        dark: seed.dark,
        canvas_bg: seed.canvas_bg,
        rail_bg: seed.rail_bg,
        card_bg: seed.card_bg,
        card_elevated_bg: seed.card_elevated_bg,
        border_subtle: seed.border_subtle,
        accent_primary: seed.accent_primary,
        accent_secondary: seed.accent_secondary,
        accent_tertiary: seed.accent_tertiary,
        on_accent: seed.on_accent,
        text_primary: seed.text_primary,
        text_muted: seed.text_muted,
        ok: seed.ok,
        warn: seed.warn,
        err: seed.err,
        info: seed.info,
        ok_pill_bg,
        warn_pill_bg,
        err_pill_bg,
        info_pill_bg,
        // Compatibility aliases derived from semantic tokens
        canvas: seed.canvas_bg,
        bg_top: seed.canvas_bg,
        bg_bottom: seed.bg_bottom,
        sidebar_bg: seed.rail_bg,
        subcard_bg: seed.card_elevated_bg,
        border: seed.border_subtle,
        border_hairline: seed.border_subtle,
        border_active: seed.accent_primary,
        accent_start: seed.accent_primary,
        accent_end: seed.accent_secondary,
        accent_coral: seed.accent_primary,
        accent_amber: seed.warn,
        accent_sand: seed.accent_tertiary,
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ThemeSpec {
    pub name: &'static str,
    pub subtitle: &'static str,
    pub dark: bool,
    pub canvas_bg: Color32,
    pub rail_bg: Color32,
    pub card_bg: Color32,
    pub card_elevated_bg: Color32,
    pub border_subtle: Color32,
    pub accent_primary: Color32,
    pub accent_secondary: Color32,
    pub accent_tertiary: Color32,
    pub on_accent: Color32,
    pub text_primary: Color32,
    pub text_muted: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
    pub info: Color32,
    #[allow(dead_code)]
    pub ok_pill_bg: Color32,
    #[allow(dead_code)]
    pub warn_pill_bg: Color32,
    #[allow(dead_code)]
    pub err_pill_bg: Color32,
    #[allow(dead_code)]
    pub info_pill_bg: Color32,
    // Compatibility tokens for existing views until UI-1B/1C migration
    #[allow(dead_code)]
    pub canvas: Color32,
    pub bg_top: Color32,
    pub bg_bottom: Color32,
    #[allow(dead_code)]
    pub sidebar_bg: Color32,
    #[allow(dead_code)]
    pub subcard_bg: Color32,
    pub border: Color32,
    pub border_hairline: Color32,
    pub border_active: Color32,
    #[allow(dead_code)]
    pub accent_start: Color32,
    #[allow(dead_code)]
    pub accent_end: Color32,
    #[allow(dead_code)]
    pub accent_coral: Color32,
    #[allow(dead_code)]
    pub accent_amber: Color32,
    #[allow(dead_code)]
    pub accent_sand: Color32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TextColorMode {
    #[default]
    ThemeDefault,
    PureWhite,
    WarmCream,
    IceCyan,
    MintLight,
    HighContrastDark,
    Custom,
}

impl TextColorMode {
    pub const ALL: &'static [Self] = &[
        Self::ThemeDefault,
        Self::PureWhite,
        Self::WarmCream,
        Self::IceCyan,
        Self::MintLight,
        Self::HighContrastDark,
        Self::Custom,
    ];

    pub fn label(self, tr: &Translations) -> &'static str {
        match self {
            Self::ThemeDefault => tr.text_color_theme_default,
            Self::PureWhite => tr.text_color_pure_white,
            Self::WarmCream => tr.text_color_warm_cream,
            Self::IceCyan => tr.text_color_ice_cyan,
            Self::MintLight => tr.text_color_mint_light,
            Self::HighContrastDark => tr.text_color_high_contrast_dark,
            Self::Custom => tr.text_color_custom,
        }
    }

    pub fn resolve(self, base_primary: Color32, custom_rgb: [u8; 3]) -> Color32 {
        match self {
            Self::ThemeDefault => base_primary,
            Self::PureWhite => Color32::WHITE,
            Self::WarmCream => Color32::from_rgb(254, 243, 199),
            Self::IceCyan => Color32::from_rgb(224, 242, 254),
            Self::MintLight => Color32::from_rgb(220, 252, 231),
            Self::HighContrastDark => Color32::from_rgb(9, 13, 22),
            Self::Custom => Color32::from_rgb(custom_rgb[0], custom_rgb[1], custom_rgb[2]),
        }
    }
}

/// Résout le `ThemeSpec` effectif en tenant compte de la couleur de police et du contraste choisis.
pub fn resolve_theme_spec(
    theme_id: ThemeId,
    text_color_mode: TextColorMode,
    custom_text_rgb: [u8; 3],
    high_contrast_borders: bool,
) -> ThemeSpec {
    let mut spec = theme_id.spec();
    let effective_card = composite_over(spec.card_bg, spec.bg_bottom);
    let surfaces = [
        effective_card,
        spec.card_elevated_bg,
        spec.canvas_bg,
        spec.bg_bottom,
        spec.rail_bg,
    ];
    let dark_fb = Color32::from_rgb(9, 13, 22);
    let light_fb = Color32::from_rgb(248, 250, 252);

    if text_color_mode != TextColorMode::ThemeDefault {
        let requested = text_color_mode.resolve(spec.text_primary, custom_text_rgb);
        spec.text_primary =
            ensure_contrast_on_surfaces(requested, &surfaces, 4.5_f32, dark_fb, light_fb);
        spec.text_muted = ensure_contrast_on_surfaces(
            blend_color(spec.text_primary, spec.bg_bottom, 0.24_f32),
            &surfaces,
            4.5_f32,
            Color32::from_rgb(30, 41, 59),
            Color32::from_rgb(203, 213, 225),
        );
    } else {
        spec.text_primary =
            ensure_contrast_on_surfaces(spec.text_primary, &surfaces, 4.5_f32, dark_fb, light_fb);
        spec.text_muted = ensure_contrast_on_surfaces(
            spec.text_muted,
            &surfaces,
            4.5_f32,
            Color32::from_rgb(30, 41, 59),
            Color32::from_rgb(203, 213, 225),
        );
    }
    spec.on_accent = ensure_min_contrast(
        spec.on_accent,
        spec.accent_primary,
        4.5_f32,
        dark_fb,
        Color32::WHITE,
    );
    if high_contrast_borders {
        let ratio = if spec.dark { 0.42_f32 } else { 0.48_f32 };
        spec.border_subtle = blend_color(spec.border_subtle, spec.text_primary, ratio);
        spec.border = spec.border_subtle;
        spec.border_hairline = spec.border_subtle;
    }
    spec
}

/// Applique la palette `ThemeSpec`, la taille globale de police et le contraste au contexte `egui`.
pub fn apply_theme_and_visibility(
    ctx: &egui::Context,
    spec: &ThemeSpec,
    font_scale: f32,
    high_contrast_borders: bool,
) {
    let scale = font_scale.clamp(0.85, 1.50);
    let border_w = if high_contrast_borders { 1.5_f32 } else { 1.0_f32 };

    let dark_fb = Color32::from_rgb(9, 13, 22);
    let light_fb = Color32::from_rgb(248, 250, 252);
    let effective_card = composite_over(spec.card_bg, spec.bg_bottom);
    let base_surfaces = [
        effective_card,
        spec.card_elevated_bg,
        spec.canvas_bg,
        spec.bg_bottom,
        spec.rail_bg,
    ];
    let primary_fg =
        ensure_contrast_on_surfaces(spec.text_primary, &base_surfaces, 4.5_f32, dark_fb, light_fb);
    let control_border = if high_contrast_borders {
        spec.border_subtle
    } else {
        blend_color(
            spec.border_subtle,
            spec.text_muted,
            if spec.dark { 0.18_f32 } else { 0.30_f32 },
        )
    };
    let selection_fg = ensure_min_contrast(
        spec.on_accent,
        spec.accent_primary,
        4.5_f32,
        dark_fb,
        Color32::WHITE,
    );

    let mut visuals = if spec.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };

    visuals.panel_fill = spec.canvas_bg;
    visuals.window_fill = spec.card_bg;
    visuals.window_rounding = Rounding::same(CARD_ROUNDING);
    visuals.window_stroke = Stroke::new(border_w, spec.border_subtle);
    visuals.menu_rounding = Rounding::same(CONTROL_ROUNDING);
    visuals.extreme_bg_color = spec.canvas_bg;
    visuals.faint_bg_color = spec.card_elevated_bg;
    visuals.code_bg_color = spec.card_elevated_bg;
    visuals.override_text_color = None;
    visuals.hyperlink_color = spec.info;
    visuals.warn_fg_color = spec.warn;
    visuals.error_fg_color = spec.err;
    visuals.slider_trailing_fill = true;
    visuals.selection.bg_fill = spec.accent_primary;
    visuals.selection.stroke = Stroke::new(1.0_f32, selection_fg);

    visuals.widgets.noninteractive.bg_fill = spec.card_bg;
    visuals.widgets.noninteractive.weak_bg_fill = spec.card_elevated_bg;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(border_w, spec.border_subtle);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, primary_fg);
    visuals.widgets.noninteractive.rounding = Rounding::same(CARD_ROUNDING);

    visuals.widgets.inactive.bg_fill = spec.card_elevated_bg;
    visuals.widgets.inactive.weak_bg_fill = spec.card_elevated_bg;
    visuals.widgets.inactive.bg_stroke = Stroke::new(border_w, control_border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, primary_fg);
    visuals.widgets.inactive.rounding = Rounding::same(CONTROL_ROUNDING);

    let hover_bg = blend_color(
        spec.card_elevated_bg,
        spec.accent_primary,
        if spec.dark { 0.22_f32 } else { 0.14_f32 },
    );
    let hover_fg = ensure_contrast_on_surfaces(
        primary_fg,
        &[
            hover_bg,
            effective_card,
            spec.card_elevated_bg,
            spec.canvas_bg,
            spec.bg_bottom,
            spec.rail_bg,
        ],
        4.5_f32,
        dark_fb,
        light_fb,
    );
    visuals.widgets.hovered.bg_fill = hover_bg;
    visuals.widgets.hovered.weak_bg_fill = hover_bg;
    visuals.widgets.hovered.bg_stroke = Stroke::new(border_w + 0.25_f32, spec.border_active);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.5_f32, hover_fg);
    visuals.widgets.hovered.rounding = Rounding::same(CONTROL_ROUNDING);

    let active_bg = blend_color(
        spec.card_elevated_bg,
        spec.accent_primary,
        if spec.dark { 0.28_f32 } else { 0.20_f32 },
    );
    let active_fg = ensure_contrast_on_surfaces(
        primary_fg,
        &[
            active_bg,
            effective_card,
            spec.card_elevated_bg,
            spec.canvas_bg,
            spec.bg_bottom,
            spec.rail_bg,
        ],
        4.5_f32,
        dark_fb,
        light_fb,
    );
    visuals.widgets.active.bg_fill = active_bg;
    visuals.widgets.active.weak_bg_fill = active_bg;
    visuals.widgets.active.bg_stroke = Stroke::new(border_w + 0.25_f32, spec.accent_secondary);
    visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, active_fg);
    visuals.widgets.active.rounding = Rounding::same(CONTROL_ROUNDING);

    let open_bg = blend_color(
        spec.card_elevated_bg,
        spec.accent_primary,
        if spec.dark { 0.16_f32 } else { 0.10_f32 },
    );
    let open_fg = ensure_contrast_on_surfaces(
        primary_fg,
        &[
            open_bg,
            effective_card,
            spec.card_elevated_bg,
            spec.canvas_bg,
            spec.bg_bottom,
            spec.rail_bg,
        ],
        4.5_f32,
        dark_fb,
        light_fb,
    );
    visuals.widgets.open.bg_fill = open_bg;
    visuals.widgets.open.weak_bg_fill = open_bg;
    visuals.widgets.open.bg_stroke = Stroke::new(border_w, spec.border_active);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, open_fg);
    visuals.widgets.open.rounding = Rounding::same(CONTROL_ROUNDING);

    ctx.set_visuals(visuals);

    // Mise à l'échelle typographique globale (sans altérer le DPI ni les coordonnées fenêtre)
    ctx.style_mut(|style| {
        use egui::{FontFamily, FontId, TextStyle};
        style
            .text_styles
            .insert(TextStyle::Small, FontId::new(12.0 * scale, FontFamily::Proportional));
        style
            .text_styles
            .insert(TextStyle::Body, FontId::new(14.0 * scale, FontFamily::Proportional));
        style
            .text_styles
            .insert(TextStyle::Button, FontId::new(14.0 * scale, FontFamily::Proportional));
        style
            .text_styles
            .insert(TextStyle::Heading, FontId::new(20.0 * scale, FontFamily::Proportional));
        style
            .text_styles
            .insert(TextStyle::Monospace, FontId::new(13.0 * scale, FontFamily::Monospace));
    });
}

pub fn paint_vertical_gradient(painter: &egui::Painter, rect: Rect, top: Color32, bottom: Color32) {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), top);
    mesh.colored_vertex(rect.right_top(), top);
    mesh.colored_vertex(rect.right_bottom(), bottom);
    mesh.colored_vertex(rect.left_bottom(), bottom);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(mesh));
}

#[allow(dead_code)]
pub fn paint_horizontal_gradient(painter: &egui::Painter, rect: Rect, left: Color32, right: Color32) {
    let mut mesh = Mesh::default();
    mesh.colored_vertex(rect.left_top(), left);
    mesh.colored_vertex(rect.right_top(), right);
    mesh.colored_vertex(rect.right_bottom(), right);
    mesh.colored_vertex(rect.left_bottom(), left);
    mesh.add_triangle(0, 1, 2);
    mesh.add_triangle(0, 2, 3);
    painter.add(egui::Shape::mesh(mesh));
}

/// Carte moderne à largeur contrainte et mise en page verticale interne.
pub fn kudu_card_sized<R>(
    ui: &mut egui::Ui,
    spec: &ThemeSpec,
    width: f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> egui::InnerResponse<R> {
    egui::Frame::none()
        .fill(spec.card_bg)
        .stroke(Stroke::new(1.0_f32, spec.border_subtle))
        .rounding(Rounding::same(CARD_ROUNDING))
        .inner_margin(egui::Margin::same(14.0_f32))
        .show(ui, |ui| {
            ui.set_width((width - 28.0).max(120.0));
            ui.vertical(add_contents).inner
        })
}

/// Grille responsive qui adapte automatiquement le nombre de colonnes et la largeur
/// des cartes à `ui.available_width()` sans jamais déborder de la fenêtre.
pub fn responsive_card_grid(
    ui: &mut egui::Ui,
    spec: &ThemeSpec,
    min_card_width: f32,
    gap: f32,
    count: usize,
    mut render_card: impl FnMut(&mut egui::Ui, usize),
) {
    if count == 0 {
        return;
    }
    let avail = ui.available_width().max(180.0);
    let cols = (((avail + gap) / (min_card_width + gap)).floor() as usize)
        .max(1)
        .min(count);
    let card_w = ((avail - gap * (cols.saturating_sub(1) as f32)) / (cols as f32)).max(150.0);

    let mut idx = 0usize;
    while idx < count {
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for _ in 0..cols {
                if idx >= count {
                    break;
                }
                let current = idx;
                kudu_card_sized(ui, spec, card_w, |ui| {
                    render_card(ui, current);
                });
                idx += 1;
            }
        });
        ui.add_space(gap);
    }
}

/// Pastille d'aperçu cliquable à largeur responsive pour la galerie des thèmes.
#[allow(dead_code)]
pub fn theme_swatch_card(ui: &mut egui::Ui, spec: ThemeSpec, selected: bool, width: f32) -> bool {
    let desired = Vec2::new(width.max(180.0), 62.0);
    let (rect, resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    let painter = ui.painter();

    let rounding = Rounding::same(CARD_ROUNDING);
    painter.rect_filled(rect, rounding, spec.card_bg);

    let rail_strip = Rect::from_min_max(rect.left_top(), Pos2::new(rect.left() + 8.0, rect.bottom()));
    painter.rect_filled(rail_strip, Rounding::same(4.0_f32), spec.rail_bg);

    let pill_y_min = rect.bottom() - 10.0;
    let pill_y_max = rect.bottom() - 5.0;
    let total_w = (rect.width() - 24.0).max(48.0);
    let seg_w = (total_w - 8.0) / 3.0;
    let x0 = rect.left() + 14.0;
    for (idx, color) in [
        spec.accent_primary,
        spec.accent_secondary,
        spec.accent_tertiary,
    ]
    .into_iter()
    .enumerate()
    {
        let sx = x0 + (idx as f32) * (seg_w + 4.0);
        let seg_rect = Rect::from_min_max(Pos2::new(sx, pill_y_min), Pos2::new(sx + seg_w, pill_y_max));
        painter.rect_filled(seg_rect, Rounding::same(PILL_ROUNDING), color);
    }

    let border_stroke = if selected {
        Stroke::new(2.0_f32, spec.accent_primary)
    } else if resp.hovered() {
        Stroke::new(1.5_f32, spec.accent_secondary)
    } else {
        Stroke::new(1.0_f32, spec.border_subtle)
    };
    painter.rect_stroke(rect, rounding, border_stroke);

    painter.text(
        Pos2::new(rect.left() + 14.0, rect.top() + 8.0),
        egui::Align2::LEFT_TOP,
        spec.name,
        egui::FontId::proportional(13.5),
        spec.text_primary,
    );
    painter.text(
        Pos2::new(rect.left() + 14.0, rect.top() + 27.0),
        egui::Align2::LEFT_TOP,
        spec.subtitle,
        egui::FontId::proportional(11.0),
        spec.text_muted,
    );

    resp.clicked()
}

fn blend_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let inv = 1.0 - t;
    Color32::from_rgba_unmultiplied(
        (f32::from(a.r()) * inv + f32::from(b.r()) * t) as u8,
        (f32::from(a.g()) * inv + f32::from(b.g()) * t) as u8,
        (f32::from(a.b()) * inv + f32::from(b.b()) * t) as u8,
        a.a(),
    )
}

fn composite_over(fg: Color32, bg: Color32) -> Color32 {
    let alpha = f32::from(fg.a()) / 255.0;
    let inv = 1.0 - alpha;
    Color32::from_rgb(
        (f32::from(fg.r()) * alpha + f32::from(bg.r()) * inv) as u8,
        (f32::from(fg.g()) * alpha + f32::from(bg.g()) * inv) as u8,
        (f32::from(fg.b()) * alpha + f32::from(bg.b()) * inv) as u8,
    )
}

fn srgb_to_linear(channel: u8) -> f32 {
    let c = f32::from(channel) / 255.0;
    if c <= 0.03928 {
        c / 12.92
    } else {
        ((c + 0.055) / 1.055).powf(2.4)
    }
}

pub fn relative_luminance(c: Color32) -> f32 {
    0.2126 * srgb_to_linear(c.r()) + 0.7152 * srgb_to_linear(c.g()) + 0.0722 * srgb_to_linear(c.b())
}

pub fn contrast_ratio(a: Color32, b: Color32) -> f32 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (l_max, l_min) = if la >= lb { (la, lb) } else { (lb, la) };
    (l_max + 0.05) / (l_min + 0.05)
}

pub fn ensure_min_contrast(
    fg: Color32,
    bg: Color32,
    min_ratio: f32,
    fallback_dark: Color32,
    fallback_light: Color32,
) -> Color32 {
    let opaque_fg = Color32::from_rgb(fg.r(), fg.g(), fg.b());
    if contrast_ratio(opaque_fg, bg) >= min_ratio {
        return opaque_fg;
    }
    let target = if contrast_ratio(fallback_dark, bg) >= contrast_ratio(fallback_light, bg) {
        fallback_dark
    } else {
        fallback_light
    };
    for t in [0.25_f32, 0.50, 0.75, 0.90, 1.0] {
        let candidate = blend_color(opaque_fg, target, t);
        if contrast_ratio(candidate, bg) >= min_ratio {
            return candidate;
        }
    }
    target
}

fn ensure_contrast_on_surfaces(
    fg: Color32,
    surfaces: &[Color32],
    min_ratio: f32,
    fallback_dark: Color32,
    fallback_light: Color32,
) -> Color32 {
    let opaque_fg = Color32::from_rgb(fg.r(), fg.g(), fg.b());
    let min_contrast_for = |c: Color32| {
        surfaces
            .iter()
            .map(|&bg| contrast_ratio(c, bg))
            .fold(f32::INFINITY, f32::min)
    };
    if min_contrast_for(opaque_fg) >= min_ratio {
        return opaque_fg;
    }
    let target = if min_contrast_for(fallback_dark) >= min_contrast_for(fallback_light) {
        fallback_dark
    } else {
        fallback_light
    };
    for t in [0.25_f32, 0.50_f32, 0.75_f32, 0.90_f32, 1.0_f32] {
        let candidate = blend_color(opaque_fg, target, t);
        if min_contrast_for(candidate) >= min_ratio {
            return candidate;
        }
    }
    target
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_12_themes_meet_wcag_aa_contrast() {
        for &id in ThemeId::ALL {
            let spec = id.spec();
            let card = composite_over(spec.card_bg, spec.bg_bottom);
            let elevated = composite_over(spec.card_elevated_bg, spec.canvas_bg);
            for fg in [
                spec.text_primary,
                spec.text_muted,
                spec.ok,
                spec.warn,
                spec.err,
                spec.info,
            ] {
                assert!(
                    contrast_ratio(fg, card) >= 4.5,
                    "theme {} failed card contrast: {}",
                    spec.name,
                    contrast_ratio(fg, card)
                );
                assert!(
                    contrast_ratio(fg, elevated) >= 4.5,
                    "theme {} failed card_elevated_bg contrast: {}",
                    spec.name,
                    contrast_ratio(fg, elevated)
                );
                assert!(
                    contrast_ratio(fg, spec.rail_bg) >= 4.5,
                    "theme {} failed rail_bg contrast: {}",
                    spec.name,
                    contrast_ratio(fg, spec.rail_bg)
                );
                assert!(
                    contrast_ratio(fg, spec.bg_bottom) >= 4.5,
                    "theme {} failed bg_bottom contrast: {}",
                    spec.name,
                    contrast_ratio(fg, spec.bg_bottom)
                );
                assert!(
                    contrast_ratio(fg, spec.canvas_bg) >= 4.5,
                    "theme {} failed canvas_bg contrast: {}",
                    spec.name,
                    contrast_ratio(fg, spec.canvas_bg)
                );
            }
            for (fg, pill_bg) in [
                (spec.ok, spec.ok_pill_bg),
                (spec.warn, spec.warn_pill_bg),
                (spec.err, spec.err_pill_bg),
                (spec.info, spec.info_pill_bg),
            ] {
                assert!(
                    contrast_ratio(fg, pill_bg) >= 4.5,
                    "theme {} failed pill contrast: {}",
                    spec.name,
                    contrast_ratio(fg, pill_bg)
                );
            }
            assert!(
                contrast_ratio(spec.on_accent, spec.accent_primary) >= 4.5,
                "theme {} failed on_accent contrast: {}",
                spec.name,
                contrast_ratio(spec.on_accent, spec.accent_primary)
            );
        }
    }

    #[test]
    fn default_theme_is_obsidian_violet() {
        assert_eq!(ThemeId::default(), ThemeId::ObsidianViolet);
        let spec = ThemeId::ObsidianViolet.spec();
        assert!(spec.dark);
        assert_eq!(spec.canvas_bg, Color32::from_rgb(0x0D, 0x0D, 0x12));
        assert_eq!(spec.card_bg, Color32::from_rgb(0x16, 0x16, 0x1E));
        assert_eq!(spec.border_subtle, Color32::from_rgb(0x25, 0x25, 0x32));
        assert_eq!(spec.accent_primary, Color32::from_rgb(0x8B, 0x5C, 0xF6));
        assert_eq!(spec.accent_secondary, Color32::from_rgb(0x63, 0x66, 0xF1));
        assert_eq!(spec.accent_tertiary, Color32::from_rgb(0x2D, 0xD4, 0xBF));
        assert_eq!(spec.text_primary, Color32::from_rgb(0xF3, 0xF4, 0xF6));
        assert_eq!(spec.text_muted, Color32::from_rgb(0x8E, 0x8E, 0x9E));
        assert_eq!(spec.ok_pill_bg, Color32::from_rgb(0x1D, 0x35, 0x2B));
        assert_eq!(spec.warn_pill_bg, Color32::from_rgb(0x38, 0x2B, 0x1E));
        assert_eq!(spec.err_pill_bg, Color32::from_rgb(0x3B, 0x1E, 0x24));
    }

    #[test]
    fn low_contrast_text_color_modes_are_clamped() {
        let cases = [
            (ThemeId::PureMacLight, TextColorMode::PureWhite, [255, 255, 255]),
            (ThemeId::SoftLavender, TextColorMode::WarmCream, [255, 255, 255]),
            (ThemeId::KuduMidnight, TextColorMode::HighContrastDark, [0, 0, 0]),
            (ThemeId::PureMacLight, TextColorMode::Custom, [245, 245, 245]),
        ];
        for (theme, mode, rgb) in cases {
            let spec = resolve_theme_spec(theme, mode, rgb, false);
            let card = composite_over(spec.card_bg, spec.bg_bottom);
            assert!(contrast_ratio(spec.text_primary, card) >= 4.5);
            assert!(contrast_ratio(spec.text_primary, spec.bg_bottom) >= 4.5);
            assert!(contrast_ratio(spec.text_muted, card) >= 4.5);
            assert!(contrast_ratio(spec.text_muted, spec.bg_bottom) >= 4.5);
        }
    }

    #[test]
    fn apply_theme_does_not_force_global_override_text_color() {
        let ctx = egui::Context::default();
        apply_theme_and_visibility(&ctx, &ThemeId::KuduMidnight.spec(), 1.0, false);
        let visuals = &ctx.style().visuals;
        assert!(visuals.override_text_color.is_none());
        assert_eq!(visuals.window_rounding, Rounding::same(CARD_ROUNDING));
    }

    #[test]
    fn apply_theme_guarantees_wcag_widget_and_strong_text_contrast() {
        let ctx = egui::Context::default();
        for &theme in ThemeId::ALL {
            for &mode in TextColorMode::ALL {
                let custom_cases: &[[u8; 3]] = if mode == TextColorMode::Custom {
                    &[[0, 0, 0], [255, 255, 255]]
                } else {
                    &[[243, 244, 246]]
                };
                for &rgb in custom_cases {
                    let spec = resolve_theme_spec(theme, mode, rgb, false);
                    apply_theme_and_visibility(&ctx, &spec, 1.0_f32, false);
                    let visuals = &ctx.style().visuals;
                    let card = composite_over(spec.card_bg, spec.bg_bottom);

                    for text_fg in [visuals.text_color(), visuals.strong_text_color()] {
                        assert!(
                            contrast_ratio(text_fg, card) >= 4.5_f32,
                            "theme {} mode {:?} failed card text contrast",
                            spec.name,
                            mode
                        );
                        assert!(
                            contrast_ratio(text_fg, spec.card_elevated_bg) >= 4.5_f32,
                            "theme {} mode {:?} failed elevated text contrast",
                            spec.name,
                            mode
                        );
                        assert!(
                            contrast_ratio(text_fg, spec.canvas_bg) >= 4.5_f32,
                            "theme {} mode {:?} failed canvas text contrast",
                            spec.name,
                            mode
                        );
                    }

                    for w in [
                        &visuals.widgets.noninteractive,
                        &visuals.widgets.inactive,
                        &visuals.widgets.hovered,
                        &visuals.widgets.active,
                        &visuals.widgets.open,
                    ] {
                        assert!(
                            contrast_ratio(w.fg_stroke.color, w.bg_fill) >= 4.5_f32,
                            "theme {} mode {:?} failed widget own bg contrast",
                            spec.name,
                            mode
                        );
                        assert!(
                            contrast_ratio(w.fg_stroke.color, card) >= 4.5_f32,
                            "theme {} mode {:?} failed widget card contrast",
                            spec.name,
                            mode
                        );
                    }

                    assert!(
                        contrast_ratio(visuals.selection.stroke.color, visuals.selection.bg_fill)
                            >= 4.5_f32,
                        "theme {} mode {:?} failed selection contrast",
                        spec.name,
                        mode
                    );
                }
            }
        }
    }
}
