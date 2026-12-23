use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanerCategory {
    Browsers,
    Apps,
    Dev,
    Gaming,
    System,
    Privacy,
}

impl CleanerCategory {
    pub const ALL: &'static [Self] = &[
        Self::Browsers,
        Self::Apps,
        Self::Dev,
        Self::Gaming,
        Self::System,
        Self::Privacy,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Browsers => "Navigateurs (Caches uniquement)",
            Self::Apps => "Applications & Bureautique",
            Self::Dev => "Développement & Compilateurs",
            Self::Gaming => "Jeux & Shaders GPU",
            Self::System => "Système, APT, Journaux & Corbeille",
            Self::Privacy => "Traces Privées (Opt-in)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Browsers => "Navigateurs",
            Self::Apps => "Applications",
            Self::Dev => "Dév & Build",
            Self::Gaming => "Jeux & GPU",
            Self::System => "Système",
            Self::Privacy => "Confidentialité",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleActionKind {
    /// Suppression directe dans l'espace utilisateur (contenu d'un dossier ou fichier).
    UserRemoveContents,
    /// Suppression d'un fichier spécifique utilisateur (ex. trace opt-in).
    UserRemoveFile,
    /// Cache APT (/var/cache/apt/archives) via sysaudit-privd.
    PrivAptClean,
    /// Plafonnement journaux systemd via sysaudit-privd.
    PrivJournalVacuum,
    /// Purge des coredumps (/var/lib/systemd/coredump) via sysaudit-privd.
    PrivPurgeCoredumps,
}

#[derive(Debug, Clone)]
pub struct CleanupRule {
    pub id: String,
    pub name: String,
    pub category: CleanerCategory,
    pub description: String,
    pub paths: Vec<PathBuf>,
    pub file_regex: Option<String>,
    pub action: RuleActionKind,
    pub requires_root: bool,
    pub default_selected: bool,
    pub from_toml: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct TomlRuleFile {
    #[serde(default)]
    rules: Vec<TomlRuleDef>,
}

#[derive(Debug, Clone, Deserialize)]
struct TomlRuleDef {
    id: String,
    name: String,
    category: CleanerCategory,
    #[serde(default)]
    description: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    file_regex: Option<String>,
    #[serde(default = "default_toml_action")]
    action: RuleActionKind,
    #[serde(default)]
    default_selected: bool,
}

fn default_toml_action() -> RuleActionKind {
    RuleActionKind::UserRemoveContents
}

fn user_home() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home);
        }
    }
    PathBuf::from("/tmp")
}

/// Construit le catalogue complet (90+ règles Linux sûres — ne touche jamais aux mots de passe/signets/sessions).
type DirSpec = (&'static str, &'static str, &'static [&'static str]);
type DirOptSpec = (&'static str, &'static str, &'static [&'static str], bool);

#[allow(clippy::too_many_arguments)]
fn push_dir_rule(
    rules: &mut Vec<CleanupRule>,
    home: &Path,
    id: &str,
    name: &str,
    category: CleanerCategory,
    desc: &str,
    rel_paths: &[&str],
    default_selected: bool,
) {
    let paths = rel_paths.iter().map(|r| home.join(r)).collect();
    rules.push(CleanupRule {
        id: id.to_string(),
        name: name.to_string(),
        category,
        description: desc.to_string(),
        paths,
        file_regex: None,
        action: RuleActionKind::UserRemoveContents,
        requires_root: false,
        default_selected,
        from_toml: false,
    });
}

pub fn build_linux_rules() -> Vec<CleanupRule> {
    let home = user_home();
    let mut rules: Vec<CleanupRule> = Vec::with_capacity(110);

    // -------------------------------------------------------------------------
    // 1. NAVIGATEURS (Caches HTTP/GPU/Code uniquement — jamais mots de passe/cookies)
    // -------------------------------------------------------------------------
    let browser_dirs: &[DirSpec] = &[
        ("br-firefox-cache", "Firefox — Cache HTTP/Media", &[".cache/mozilla/firefox"]),
        ("br-librewolf-cache", "LibreWolf — Cache", &[".cache/librewolf"]),
        ("br-floorp-cache", "Floorp — Cache", &[".cache/floorp"]),
        ("br-waterfox-cache", "Waterfox — Cache", &[".cache/waterfox"]),
        ("br-zen-cache", "Zen Browser — Cache", &[".cache/zen"]),
        ("br-chrome-cache", "Google Chrome — Cache & Code Cache", &[".cache/google-chrome", ".config/google-chrome/Default/Code Cache", ".config/google-chrome/Default/GPUCache", ".config/google-chrome/ShaderCache"]),
        ("br-chromium-cache", "Chromium — Cache & GPUCache", &[".cache/chromium", ".config/chromium/Default/Code Cache", ".config/chromium/Default/GPUCache"]),
        ("br-brave-cache", "Brave — Cache & GPUCache", &[".cache/BraveSoftware/Brave-Browser", ".config/BraveSoftware/Brave-Browser/Default/Code Cache", ".config/BraveSoftware/Brave-Browser/Default/GPUCache"]),
        ("br-vivaldi-cache", "Vivaldi — Cache & GPUCache", &[".cache/vivaldi", ".config/vivaldi/Default/Code Cache", ".config/vivaldi/Default/GPUCache"]),
        ("br-edge-cache", "Microsoft Edge — Cache", &[".cache/microsoft-edge", ".config/microsoft-edge/Default/Code Cache", ".config/microsoft-edge/Default/GPUCache"]),
        ("br-opera-cache", "Opera — Cache", &[".cache/opera", ".config/opera/GPUCache"]),
        ("br-epiphany-cache", "GNOME Web (Epiphany) — Cache", &[".cache/epiphany"]),
        ("br-falkon-cache", "Falkon — Cache", &[".cache/falkon"]),
        ("br-midori-cache", "Midori — Cache", &[".cache/midori"]),
        ("br-tor-cache", "Tor Browser — Cache", &[".cache/torbrowser"]),
    ];
    for &(id, name, rels) in browser_dirs {
        push_dir_rule(
            &mut rules,
            &home,
            id,
            name,
            CleanerCategory::Browsers,
            "Caches temporaires navigateur (signets, mots de passe et sessions préservés).",
            rels,
            true,
        );
    }

    // -------------------------------------------------------------------------
    // 2. APPLICATIONS & BUREAUTIQUE (35+ règles)
    // -------------------------------------------------------------------------
    let app_dirs: &[DirSpec] = &[
        ("app-thunderbird", "Thunderbird — Cache", &[".cache/thunderbird"]),
        ("app-evolution", "GNOME Evolution — Cache", &[".cache/evolution"]),
        ("app-discord", "Discord — Cache & GPUCache", &[".config/discord/Cache", ".config/discord/Code Cache", ".config/discord/GPUCache"]),
        ("app-vesktop", "Vesktop — Cache", &[".config/vesktop/Cache", ".config/vesktop/Code Cache", ".config/vesktop/GPUCache"]),
        ("app-slack", "Slack — Cache", &[".config/Slack/Cache", ".config/Slack/Code Cache", ".config/Slack/GPUCache"]),
        ("app-teams", "Teams for Linux — Cache", &[".config/teams-for-linux/Cache", ".config/teams-for-linux/GPUCache"]),
        ("app-element", "Element Matrix — Cache", &[".config/Element/Cache", ".config/Element/GPUCache"]),
        ("app-telegram", "Telegram Desktop — Cache médias", &[".local/share/TelegramDesktop/tdata/user_data/cache"]),
        ("app-signal", "Signal Desktop — Cache", &[".config/Signal/Cache", ".config/Signal/GPUCache"]),
        ("app-spotify", "Spotify — Cache audio/images", &[".cache/spotify"]),
        ("app-vlc", "VLC — Cache pochettes & miniatures", &[".cache/vlc"]),
        ("app-mpv", "MPV — Cache shaders/watch", &[".cache/mpv"]),
        ("app-gimp", "GIMP — Cache & swap temporaire", &[".cache/gimp"]),
        ("app-inkscape", "Inkscape — Cache", &[".cache/inkscape"]),
        ("app-krita", "Krita — Cache", &[".cache/krita"]),
        ("app-blender", "Blender — Cache rendus", &[".cache/blender"]),
        ("app-kdenlive", "Kdenlive — Cache proxy/aperçus", &[".cache/kdenlive/audiothumbs", ".cache/kdenlive/videothumbs"]),
        ("app-obs", "OBS Studio — Logs & cache", &[".config/obs-studio/logs", ".cache/obs-studio"]),
        ("app-libreoffice", "LibreOffice — Cache & crash", &[".cache/libreoffice"]),
        ("app-onlyoffice", "ONLYOFFICE — Cache", &[".cache/onlyoffice", ".local/share/onlyoffice/desktopeditors/data/cache"]),
        ("app-calibre", "Calibre — Cache métadonnées", &[".cache/calibre"]),
        ("app-gstreamer", "GStreamer — Cache registre", &[".cache/gstreamer-1.0"]),
        ("app-fontconfig", "Fontconfig — Cache polices", &[".cache/fontconfig"]),
        ("app-webkit", "WebKitGTK — Cache", &[".cache/webkitgtk"]),
        ("app-qtshadercache", "Qt / PySide — Shader & QML Cache", &[".cache/qtshadercache-x86_64-little_endian-lp64", ".cache/qmlcache"]),
        ("app-nemo", "Nemo — Cache", &[".cache/nemo"]),
        ("app-tracker", "Tracker / Baloo — Cache", &[".cache/tracker3"]),
        ("app-electron", "Electron — Cache générique", &[".cache/electron"]),
        ("app-zoom", "Zoom — Cache & logs", &[".zoom/logs", ".cache/zoom"]),
        ("app-obsidian", "Obsidian — Cache", &[".config/obsidian/Cache", ".config/obsidian/GPUCache"]),
        ("app-notion", "Notion / WebApps — Cache", &[".cache/notion-app-enhanced"]),
        ("app-bitwarden", "Bitwarden — Cache UI (coffre préservé)", &[".config/Bitwarden/Cache", ".config/Bitwarden/GPUCache"]),
        ("app-rustdesk", "RustDesk — Logs temporaires", &[".local/share/logs/RustDesk"]),
        ("app-syncthing", "Syncthing — Cache index temp", &[".cache/syncthing"]),
    ];
    for &(id, name, rels) in app_dirs {
        push_dir_rule(
            &mut rules,
            &home,
            id,
            name,
            CleanerCategory::Apps,
            "Fichiers cache et journaux applicatifs régénérables automatiquement.",
            rels,
            true,
        );
    }

    rules.push(CleanupRule {
        id: "app-icon-cache".to_string(),
        name: "Cache icônes utilisateur".to_string(),
        category: CleanerCategory::Apps,
        description: "Fichier cache d'icônes utilisateur régénérable automatiquement.".to_string(),
        paths: vec![home.join(".cache/icon-cache.kcache")],
        file_regex: None,
        action: RuleActionKind::UserRemoveFile,
        requires_root: false,
        default_selected: true,
        from_toml: false,
    });

    // Règle dynamique : caches de toutes les applications Flatpak (~/.var/app/*/cache)
    let flatpak_var = home.join(".var/app");
    if fs::symlink_metadata(&flatpak_var).is_ok_and(|m| m.file_type().is_dir()) {
        if let Ok(rd) = fs::read_dir(&flatpak_var) {
            let mut flatpak_caches = Vec::new();
            for entry in rd.flatten() {
                if entry.file_name() == "com.usebottles.bottles" {
                    continue;
                }
                if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    continue;
                }
                let c = entry.path().join("cache");
                if fs::symlink_metadata(&c).is_ok_and(|m| m.file_type().is_dir()) {
                    flatpak_caches.push(c);
                }
            }
            flatpak_caches.sort();
            if !flatpak_caches.is_empty() {
                rules.push(CleanupRule {
                    id: "app-flatpak-caches".to_string(),
                    name: "Flatpak — Caches applications (~/.var/app/*/cache)".to_string(),
                    category: CleanerCategory::Apps,
                    description: "Caches internes des applications Flatpak (données utilisateur préservées).".to_string(),
                    paths: flatpak_caches,
                    action: RuleActionKind::UserRemoveContents,
                    requires_root: false,
                    file_regex: None,
                    default_selected: true,
                    from_toml: false,
                });
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. DÉVELOPPEMENT & COMPILATEURS (24 règles)
    // -------------------------------------------------------------------------
    let dev_dirs: &[DirOptSpec] = &[
        ("dev-cargo-cache", "Rust Cargo — Cache archives (.crate)", &[".cargo/registry/cache"], false),
        ("dev-cargo-src", "Rust Cargo — Sources extraites (registry/src)", &[".cargo/registry/src"], false),
        ("dev-pip", "Python pip — Cache wheels", &[".cache/pip"], true),
        ("dev-uv", "Python uv — Cache paquets", &[".cache/uv"], true),
        ("dev-poetry", "Python Poetry — Cache", &[".cache/pypoetry"], true),
        ("dev-pyinstaller", "PyInstaller — Cache", &[".cache/pyinstaller"], true),
        ("dev-npm", "Node.js npm — Cache", &[".npm/_cacache", ".cache/npm"], true),
        ("dev-yarn", "Yarn — Cache", &[".cache/yarn"], true),
        ("dev-pnpm", "pnpm — Cache store", &[".cache/pnpm"], true),
        ("dev-bun", "Bun — Cache", &[".bun/install/cache"], true),
        ("dev-deno", "Deno — Cache", &[".cache/deno"], true),
        ("dev-go-build", "Go — Cache de compilation (go-build)", &[".cache/go-build"], true),
        ("dev-gradle", "Gradle — Caches", &[".gradle/caches"], false),
        ("dev-maven", "Maven — Dépôt cache local", &[".m2/repository"], false),
        ("dev-ccache", "ccache — Cache compilation C/C++", &[".cache/ccache", ".ccache"], true),
        ("dev-sccache", "sccache — Cache compilation Rust/C++", &[".cache/sccache"], true),
        ("dev-vscode", "VS Code — Cache & CachedData", &[".config/Code/Cache", ".config/Code/CachedData", ".config/Code/GPUCache", ".config/Code/logs"], true),
        ("dev-vscodium", "VSCodium — Cache & CachedData", &[".config/VSCodium/Cache", ".config/VSCodium/CachedData", ".config/VSCodium/GPUCache"], true),
        ("dev-jetbrains", "JetBrains IDEs — Caches & logs", &[".cache/JetBrains"], true),
        ("dev-composer", "PHP Composer — Cache", &[".cache/composer"], true),
        ("dev-nuget", "DotNet NuGet — Cache HTTP", &[".local/share/NuGet/v3-cache"], true),
        ("dev-bazel", "Bazel — Cache", &[".cache/bazel"], false),
        ("dev-clangd", "clangd — Cache indexation", &[".cache/clangd"], true),
        ("dev-mypy-ruff", "Ruff / Pre-commit — Caches", &[".cache/ruff", ".cache/pre-commit"], true),
    ];
    for &(id, name, rels, def_sel) in dev_dirs {
        push_dir_rule(
            &mut rules,
            &home,
            id,
            name,
            CleanerCategory::Dev,
            "Caches d'outils de développement et gestionnaires de paquets.",
            rels,
            def_sel,
        );
    }

    // -------------------------------------------------------------------------
    // 4. JEUX & SHADERS GPU (10 règles)
    // -------------------------------------------------------------------------
    let gaming_dirs: &[DirOptSpec] = &[
        ("game-mesa-shaders", "Mesa — Cache Shaders GPU (AMD/Intel)", &[".cache/mesa_shader_cache", ".cache/mesa_shader_cache_db"], true),
        ("game-nvidia-shaders", "NVIDIA — Cache Shaders OpenGL/Vulkan", &[".cache/nvidia/GLCache", ".nv/ComputeCache"], true),
        ("game-amd-shaders", "AMD — Cache Shaders Vulkan", &[".cache/AMD"], true),
        ("game-steam-html", "Steam — Cache navigateur & logs", &[".local/share/Steam/config/htmlcache", ".local/share/Steam/logs", ".local/share/Steam/appcache/httpcache"], true),
        ("game-steam-dumps", "Steam — Crash dumps", &[".local/share/Steam/dumps"], true),
        ("game-heroic", "Heroic Games Launcher — Cache & logs", &[".config/heroic/Cache", ".config/heroic/GPUCache", ".config/heroic/logs"], true),
        ("game-lutris", "Lutris — Cache installeurs", &[".cache/lutris"], true),
        ("game-prism-logs", "Prism Launcher (Minecraft) — Logs & crash-reports", &[".local/share/PrismLauncher/logs"], true),
        ("game-wine-cache", "Wine / Winetricks — Cache téléchargements", &[".cache/winetricks", ".cache/wine"], false),
        ("game-bottles", "Bottles — Cache temporaire", &[".var/app/com.usebottles.bottles/cache"], true),
    ];
    for &(id, name, rels, def_sel) in gaming_dirs {
        push_dir_rule(
            &mut rules,
            &home,
            id,
            name,
            CleanerCategory::Gaming,
            "Caches de shaders GPU et journaux de lanceurs de jeux (sauvegardes préservées).",
            rels,
            def_sel,
        );
    }

    // -------------------------------------------------------------------------
    // 5. SYSTÈME, APT, JOURNAUX & CORBEILLE (7 règles)
    // -------------------------------------------------------------------------
    push_dir_rule(
        &mut rules,
        &home,
        "sys-thumbnails",
        "Miniatures bureau (~/.cache/thumbnails)",
        CleanerCategory::System,
        "Miniatures d'images et vidéos générées par le gestionnaire de fichiers.",
        &[
            ".cache/thumbnails/normal",
            ".cache/thumbnails/large",
            ".cache/thumbnails/x-large",
            ".cache/thumbnails/xx-large",
        ],
        true,
    );
    push_dir_rule(
        &mut rules,
        &home,
        "sys-trash",
        "Corbeille utilisateur (~/.local/share/Trash)",
        CleanerCategory::System,
        "Fichiers déjà placés dans la corbeille.",
        &[".local/share/Trash/files", ".local/share/Trash/info"],
        false,
    );
    push_dir_rule(
        &mut rules,
        &home,
        "sys-xsession-err",
        "Cache temporaire utilisateur (~/.cache/tmp)",
        CleanerCategory::System,
        "Fichiers temporaires résiduels de session.",
        &[".cache/tmp"],
        false,
    );

    // Règles système privilégiées (via sysaudit-privd)
    rules.push(CleanupRule {
        id: "sys-apt-cache".to_string(),
        name: "Cache paquets APT (/var/cache/apt/archives)".to_string(),
        category: CleanerCategory::System,
        description: "Archives .deb déjà installées (exécute apt-get clean via Sudo).".to_string(),
        paths: vec![PathBuf::from("/var/cache/apt/archives")],
        action: RuleActionKind::PrivAptClean,
        requires_root: true,
        file_regex: None,
        default_selected: true,
        from_toml: false,
    });
    rules.push(CleanupRule {
        id: "sys-coredumps".to_string(),
        name: "Coredumps système (/var/lib/systemd/coredump)".to_string(),
        category: CleanerCategory::System,
        description: "Fichiers de débogage post-crash accumulés sur la partition racine.".to_string(),
        paths: vec![PathBuf::from("/var/lib/systemd/coredump")],
        action: RuleActionKind::PrivPurgeCoredumps,
        requires_root: true,
        file_regex: None,
        default_selected: true,
        from_toml: false,
    });
    rules.push(CleanupRule {
        id: "sys-journald".to_string(),
        name: "Journaux Systemd (/var/log/journal)".to_string(),
        category: CleanerCategory::System,
        description: "Plafonne les journaux via journalctl --vacuum-size (configurable dans Réglages).".to_string(),
        paths: vec![PathBuf::from("/var/log/journal")],
        action: RuleActionKind::PrivJournalVacuum,
        requires_root: true,
        file_regex: None,
        default_selected: true,
        from_toml: false,
    });

    // -------------------------------------------------------------------------
    // 6. TRACES DE CONFIDENTIALITÉ (Opt-in explicite : décochées par défaut)
    // -------------------------------------------------------------------------
    let privacy_files: &[(&str, &str, &str)] = &[
        ("priv-recently-used", "Fichiers récemment ouverts (GTK)", ".local/share/recently-used.xbel"),
        ("priv-bash-history", "Historique shell Bash (~/.bash_history)", ".bash_history"),
        ("priv-zsh-history", "Historique shell Zsh (~/.zsh_history)", ".zsh_history"),
        ("priv-fish-history", "Historique shell Fish", ".local/share/fish/fish_history"),
        ("priv-python-history", "Historique REPL Python (~/.python_history)", ".python_history"),
        ("priv-less-history", "Historique pager less (~/.lesshst)", ".lesshst"),
        ("priv-wget-hsts", "Historique HSTS wget (~/.wget-hsts)", ".wget-hsts"),
    ];
    for &(id, name, rel) in privacy_files {
        rules.push(CleanupRule {
            id: id.to_string(),
            name: name.to_string(),
            category: CleanerCategory::Privacy,
            description: "Trace de confidentialité locale (opt-in explicite, décoché par défaut).".to_string(),
            paths: vec![home.join(rel)],
            action: RuleActionKind::UserRemoveFile,
            requires_root: false,
            file_regex: None,
            default_selected: false,
            from_toml: false,
        });
    }

    rules
}

/// Vérifie de manière insensible à la casse si un texte correspond à une exclusion.
pub fn matches_exclusion_text(text: &str, exclusions: &[String]) -> bool {
    let lower = text.to_ascii_lowercase();
    exclusions
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .any(|pat| lower.contains(&pat))
}

/// Vérifie si un chemin correspond à une des règles d'exclusion globale (insensible à la casse).
pub fn is_excluded(path: &Path, exclusions: &[String]) -> bool {
    let text = path.to_string_lossy();
    matches_exclusion_text(&text, exclusions)
}

/// Vérifie si une règle complète (ID, nom affiché ou ensemble de ses chemins) correspond aux exclusions.
pub fn is_rule_excluded(
    rule_id: &str,
    rule_name: &str,
    paths: &[PathBuf],
    exclusions: &[String],
) -> bool {
    if matches_exclusion_text(rule_id, exclusions) || matches_exclusion_text(rule_name, exclusions) {
        return true;
    }
    !paths.is_empty() && paths.iter().all(|p| is_excluded(p, exclusions))
}

/// Filtre les chemins individuels d'une règle en retirant ceux couverts par les exclusions.
pub fn filter_non_excluded_paths(paths: &[PathBuf], exclusions: &[String]) -> Vec<PathBuf> {
    paths
        .iter()
        .filter(|p| !is_excluded(p, exclusions))
        .cloned()
        .collect()
}

fn validate_path_inside_home(resolved: &Path, home: &Path) -> Option<PathBuf> {
    if !resolved.is_absolute()
        || resolved.components().any(|c| matches!(c, Component::ParentDir))
        || !resolved.starts_with(home)
        || resolved == home
    {
        return None;
    }

    let mut deepest_existing: Option<&Path> = None;
    let mut cur: Option<&Path> = Some(resolved);
    while let Some(anc) = cur {
        if anc == home || !anc.starts_with(home) {
            break;
        }
        match fs::symlink_metadata(anc) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return None;
                }
                if deepest_existing.is_none() {
                    deepest_existing = Some(anc);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        cur = anc.parent();
    }

    if let Ok(canon_home) = fs::canonicalize(home) {
        let check_anc = deepest_existing.unwrap_or(home);
        let Ok(canon_anc) = fs::canonicalize(check_anc) else {
            return None;
        };
        if !canon_anc.starts_with(&canon_home) {
            return None;
        }
        if deepest_existing.is_some() && canon_anc == canon_home {
            return None;
        }
    }

    Some(resolved.to_path_buf())
}

fn expand_toml_paths(raw: &str, home: &Path) -> Vec<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || Path::new(trimmed)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Vec::new();
    }

    if !trimmed.contains('*') {
        let resolved = if let Some(rest) = trimmed.strip_prefix("~/") {
            home.join(rest)
        } else {
            PathBuf::from(trimmed)
        };
        return validate_path_inside_home(&resolved, home)
            .into_iter()
            .collect();
    }

    let Some((prefix_raw, suffix_raw)) = trimmed.split_once("/*/") else {
        return Vec::new();
    };
    if prefix_raw.contains('*')
        || suffix_raw.contains('*')
        || suffix_raw.is_empty()
        || prefix_raw == "~"
    {
        return Vec::new();
    }
    let suffix_path = Path::new(suffix_raw);
    if suffix_path.is_absolute()
        || suffix_path
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Vec::new();
    }

    let prefix_path = if let Some(rest) = prefix_raw.strip_prefix("~/") {
        if rest.is_empty() {
            return Vec::new();
        }
        home.join(rest)
    } else {
        PathBuf::from(prefix_raw)
    };
    let Some(valid_prefix) = validate_path_inside_home(&prefix_path, home) else {
        return Vec::new();
    };
    if !fs::symlink_metadata(&valid_prefix).is_ok_and(|m| m.file_type().is_dir()) {
        return Vec::new();
    }
    let Ok(rd) = fs::read_dir(&valid_prefix) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for entry in rd.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_dir()) {
            continue;
        }
        let cand = entry.path().join(suffix_path);
        if let Some(valid) = validate_path_inside_home(&cand, home) {
            out.push(valid);
        }
    }
    out.sort();
    out
}

/// Charge un fichier TOML de règles externes (strictement borné à l'espace utilisateur).
pub fn load_toml_rules_from_file(path: &Path, home: &Path) -> Vec<CleanupRule> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let Ok(parsed) = toml::from_str::<TomlRuleFile>(&raw) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for def in parsed.rules {
        if def.id.trim().is_empty() || def.name.trim().is_empty() {
            continue;
        }
        // Par sécurité, les règles TOML externes ne peuvent exécuter que des actions utilisateur
        if !matches!(
            def.action,
            RuleActionKind::UserRemoveContents | RuleActionKind::UserRemoveFile
        ) {
            continue;
        }
        if let Some(ref rx) = def.file_regex {
            if regex::Regex::new(rx).is_err() {
                continue;
            }
        }
        let paths: Vec<PathBuf> = def
            .paths
            .iter()
            .flat_map(|p| expand_toml_paths(p, home))
            .collect();
        if paths.is_empty() {
            continue;
        }
        out.push(CleanupRule {
            id: def.id.trim().to_string(),
            name: def.name.trim().to_string(),
            category: def.category,
            description: if def.description.trim().is_empty() {
                "Règle externe TOML".to_string()
            } else {
                def.description.trim().to_string()
            },
            paths,
            file_regex: def.file_regex,
            action: def.action,
            requires_root: false,
            default_selected: def.default_selected,
            from_toml: true,
        });
    }
    out
}

fn push_unique_abs(paths: &mut Vec<PathBuf>, candidate: PathBuf) {
    if candidate.is_absolute() && !paths.contains(&candidate) {
        paths.push(candidate);
    }
}

/// Retourne les emplacements standards de `cleaner_rules.toml` (système -> exécutable -> admin -> utilisateur),
/// sans jamais dépendre du répertoire de travail courant (CWD).
pub fn default_toml_rule_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    push_unique_abs(
        &mut paths,
        PathBuf::from("/usr/share/sysaudit/cleaner_rules.toml"),
    );

    if let Ok(exe) = std::env::current_exe() {
        let exe_resolved = fs::canonicalize(&exe).unwrap_or(exe);
        if let Some(exe_dir) = exe_resolved.parent() {
            if let Some(prefix_dir) = exe_dir.parent() {
                push_unique_abs(
                    &mut paths,
                    prefix_dir.join("share/sysaudit/cleaner_rules.toml"),
                );
            }
            push_unique_abs(&mut paths, exe_dir.join("config/cleaner_rules.toml"));
        }
    }

    push_unique_abs(&mut paths, PathBuf::from("/etc/sysaudit/cleaner_rules.toml"));

    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                push_unique_abs(&mut paths, p.join("sysaudit/cleaner_rules.toml"));
                return paths;
            }
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                push_unique_abs(&mut paths, p.join(".config/sysaudit/cleaner_rules.toml"));
            }
        }
    }
    paths
}

/// Construit le catalogue complet fusionnant les 90+ règles compilées et les règles TOML externes.
/// Retourne `(catalogue_fusionné, nombre_de_règles_toml_chargées)`.
pub fn build_all_rules_with_toml() -> (Vec<CleanupRule>, usize) {
    let home = user_home();
    let base = build_linux_rules();
    let extra_files = default_toml_rule_paths();
    merge_rules_with_toml_files(base, &extra_files, &home)
}

pub fn merge_rules_with_toml_files(
    mut base: Vec<CleanupRule>,
    toml_files: &[PathBuf],
    home: &Path,
) -> (Vec<CleanupRule>, usize) {
    let mut toml_count = 0usize;
    for tf in toml_files {
        if !tf.is_file() {
            continue;
        }
        let loaded = load_toml_rules_from_file(tf, home);
        for rule in loaded {
            toml_count = toml_count.saturating_add(1);
            if let Some(existing) = base.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                base.push(rule);
            }
        }
    }
    (base, toml_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_at_least_90_linux_rules() {
        let rules = build_linux_rules();
        assert!(
            rules.len() >= 90,
            "Attendu >= 90 règles Linux, obtenu {}",
            rules.len()
        );
    }

    #[test]
    fn privacy_rules_are_opt_in_by_default() {
        let rules = build_linux_rules();
        for r in rules.iter().filter(|r| r.category == CleanerCategory::Privacy) {
            assert!(!r.default_selected, "La règle {} doit être opt-in", r.id);
        }
    }

    #[test]
    fn exclusion_matches_firefox_case_insensitively() {
        let excl = vec!["Firefox".to_string()];
        assert!(is_rule_excluded(
            "br-firefox-cache",
            "Firefox — Cache HTTP/Media",
            &[PathBuf::from("/home/user/.cache/mozilla/firefox")],
            &excl
        ));
        assert!(is_excluded(
            Path::new("/home/user/.cache/mozilla/firefox/profile"),
            &excl
        ));
        assert!(!is_rule_excluded(
            "app-vlc",
            "VLC — Cache",
            &[PathBuf::from("/home/user/.cache/vlc")],
            &excl
        ));
    }

    #[test]
    fn toml_external_rules_merge_and_block_unsafe_paths() {
        let fake_home = std::env::temp_dir().join(format!("sysaudit_toml_h_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_home);
        let _ = fs::create_dir_all(&fake_home);
        let toml_file = fake_home.join("custom.toml");

        let content = r#"
[[rules]]
id = "toml-custom-logs"
name = "Mes logs personnalisés"
category = "dev"
description = "Uniquement les fichiers .log"
paths = ["~/.cache/myapp"]
file_regex = '(?i)\.log$'
default_selected = true

[[rules]]
id = "toml-evil-root"
name = "Tentative /etc"
category = "system"
paths = ["/etc/passwd", "~/../etc"]
default_selected = true
"#;
        let _ = fs::write(&toml_file, content);

        let (merged, count) =
            merge_rules_with_toml_files(Vec::new(), std::slice::from_ref(&toml_file), &fake_home);
        assert_eq!(count, 1);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "toml-custom-logs");
        assert!(merged[0].from_toml);
        assert_eq!(merged[0].file_regex.as_deref(), Some(r"(?i)\.log$"));

        let _ = fs::remove_dir_all(&fake_home);
    }

    #[test]
    fn app_icon_cache_uses_user_remove_file() {
        let rules = build_linux_rules();
        let found = rules.iter().find(|r| r.id == "app-icon-cache");
        assert!(found.is_some());
        if let Some(rule) = found {
            assert_eq!(rule.action, RuleActionKind::UserRemoveFile);
        }
    }

    #[test]
    fn default_toml_rule_paths_are_all_absolute_and_non_cwd() {
        let paths = default_toml_rule_paths();
        assert!(!paths.is_empty());
        for p in &paths {
            assert!(p.is_absolute(), "Chemin non absolu: {}", p.display());
            assert_ne!(p, Path::new("config/cleaner_rules.toml"));
        }
    }

    #[test]
    fn multi_path_rule_exclusion_filters_per_path() {
        let paths = vec![
            PathBuf::from("/home/user/.cache/keep-me"),
            PathBuf::from("/home/user/.cache/clean-me"),
        ];
        let excl = vec!["keep-me".to_string()];
        assert!(!is_rule_excluded("test-rule", "Test Rule", &paths, &excl));
        let filtered = filter_non_excluded_paths(&paths, &excl);
        assert_eq!(filtered, vec![PathBuf::from("/home/user/.cache/clean-me")]);
        let excl_all = vec!["keep-me".to_string(), "clean-me".to_string()];
        assert!(is_rule_excluded(
            "test-rule",
            "Test Rule",
            &paths,
            &excl_all
        ));
    }

    #[test]
    fn toml_blocks_symlink_escape_and_expands_snap_wildcard() {
        let base = std::env::temp_dir().join(format!("sysaudit_toml_sec10_{}", std::process::id()));
        let fake_home = base.join("home");
        let outside = base.join("outside");
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(fake_home.join("snap/firefox/common/.cache"));
        let _ = fs::create_dir_all(&outside);
        let link_in_home = fake_home.join(".cache_escape");
        let _ = std::os::unix::fs::symlink(&outside, &link_in_home);

        let toml_file = base.join("rules.toml");
        let content = r#"
[[rules]]
id = "toml-snap-test"
name = "Snap cache"
category = "apps"
paths = ["~/snap/*/common/.cache"]
default_selected = true

[[rules]]
id = "toml-symlink-escape"
name = "Escape"
category = "apps"
paths = ["~/.cache_escape/sub"]
default_selected = true
"#;
        let _ = fs::write(&toml_file, content);

        let (merged, count) =
            merge_rules_with_toml_files(Vec::new(), std::slice::from_ref(&toml_file), &fake_home);
        assert_eq!(count, 1);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].id, "toml-snap-test");
        assert_eq!(
            merged[0].paths,
            vec![fake_home.join("snap/firefox/common/.cache")]
        );

        let _ = fs::remove_dir_all(&base);
    }
}
