pub mod fp_engine;
pub mod scoring;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const SCHEMA_VERSION: u32 = 2;

/// Formate une taille en octets en chaîne lisible (Ko, Mo, Go).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} Go", b / GIB)
    } else if b >= MIB {
        format!("{:.1} Mo", b / MIB)
    } else if b >= KIB {
        format!("{:.1} Ko", b / KIB)
    } else {
        format!("{} o", bytes)
    }
}

/// Profil matériel détecté automatiquement pour ajuster la pondération.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostClass {
    Desktop,
    Laptop,
    Server,
    Container,
}

/// Profil d'audit sélectionnable (CLI ou GUI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditProfile {
    Quick,
    Smart,
    Full,
    Custom(Vec<ModuleId>),
}

/// Politique d'élévation Sudo sélectionnable dans les réglages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ElevationPolicy {
    OncePerSession,
    EveryAudit,
}

/// Registre exhaustif des 23 modules (20 historiques + 3 nouveaux lecture seule).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleId {
    Platform,
    Boot,
    Cpu,
    Gpu,
    Security,
    Clock,
    Env,
    Kernel,
    Storage,
    Network,
    Services,
    Packages,
    Apps,
    Overrides,
    Peripherals,
    Boost,
    Accounts,
    Filesystem,
    Exposure,
    Hygiene,
    DisplayDrm,
    DnsAdguard,
    UpdatesKernel,
}

impl ModuleId {
    pub const ALL: &'static [ModuleId] = &[
        Self::Platform,
        Self::Boot,
        Self::Cpu,
        Self::Gpu,
        Self::DisplayDrm,
        Self::Kernel,
        Self::Storage,
        Self::Filesystem,
        Self::Network,
        Self::DnsAdguard,
        Self::Services,
        Self::Security,
        Self::Exposure,
        Self::UpdatesKernel,
        Self::Packages,
        Self::Apps,
        Self::Accounts,
        Self::Clock,
        Self::Env,
        Self::Overrides,
        Self::Peripherals,
        Self::Boost,
        Self::Hygiene,
    ];

    pub const QUICK: &'static [ModuleId] = &[
        Self::Platform,
        Self::Boot,
        Self::Cpu,
        Self::Gpu,
        Self::DisplayDrm,
        Self::Storage,
        Self::Network,
        Self::DnsAdguard,
        Self::Services,
        Self::UpdatesKernel,
    ];

    pub const SMART: &'static [ModuleId] = &[
        Self::Platform,
        Self::Boot,
        Self::Cpu,
        Self::Gpu,
        Self::DisplayDrm,
        Self::Kernel,
        Self::Storage,
        Self::Filesystem,
        Self::Network,
        Self::DnsAdguard,
        Self::Services,
        Self::Security,
        Self::Exposure,
        Self::UpdatesKernel,
        Self::Packages,
        Self::Accounts,
        Self::Overrides,
        Self::Hygiene,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Boot => "boot",
            Self::Cpu => "cpu",
            Self::Gpu => "gpu",
            Self::Security => "security",
            Self::Clock => "clock",
            Self::Env => "env",
            Self::Kernel => "kernel",
            Self::Storage => "storage",
            Self::Network => "network",
            Self::Services => "services",
            Self::Packages => "packages",
            Self::Apps => "apps",
            Self::Overrides => "overrides",
            Self::Peripherals => "peripherals",
            Self::Boost => "boost",
            Self::Accounts => "accounts",
            Self::Filesystem => "filesystem",
            Self::Exposure => "exposure",
            Self::Hygiene => "hygiene",
            Self::DisplayDrm => "display_drm",
            Self::DnsAdguard => "dns_adguard",
            Self::UpdatesKernel => "updates_kernel",
        }
    }

    pub fn from_str_id(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "platform" => Some(Self::Platform),
            "boot" => Some(Self::Boot),
            "cpu" => Some(Self::Cpu),
            "gpu" => Some(Self::Gpu),
            "security" => Some(Self::Security),
            "clock" => Some(Self::Clock),
            "env" => Some(Self::Env),
            "kernel" => Some(Self::Kernel),
            "storage" => Some(Self::Storage),
            "network" => Some(Self::Network),
            "services" => Some(Self::Services),
            "packages" => Some(Self::Packages),
            "apps" => Some(Self::Apps),
            "overrides" => Some(Self::Overrides),
            "peripherals" => Some(Self::Peripherals),
            "boost" => Some(Self::Boost),
            "accounts" => Some(Self::Accounts),
            "filesystem" => Some(Self::Filesystem),
            "exposure" => Some(Self::Exposure),
            "hygiene" => Some(Self::Hygiene),
            "display_drm" => Some(Self::DisplayDrm),
            "dns_adguard" => Some(Self::DnsAdguard),
            "updates_kernel" => Some(Self::UpdatesKernel),
            _ => None,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Platform => "Plateforme & Matériel",
            Self::Boot => "Démarrage & EFI/GRUB",
            Self::Cpu => "CPU, Mémoire & Thermique",
            Self::Gpu => "GPU & Pilotes Graphiques",
            Self::Security => "Sécurité & Durcissement",
            Self::Clock => "Horloge & NTP",
            Self::Env => "Environnement & Session",
            Self::Kernel => "Noyau, Sysctl & PSI",
            Self::Storage => "Stockage, NVMe & SMART",
            Self::Network => "Réseau, Wi-Fi & Interfaces",
            Self::Services => "Services Systemd",
            Self::Packages => "Paquets & Intégrité APT/Flatpak",
            Self::Apps => "Applications & Binaires Utilisateur",
            Self::Overrides => "Surcharges & Configurations Locales",
            Self::Peripherals => "Périphériques USB/PCI/Audio",
            Self::Boost => "Optimisations & Performance",
            Self::Accounts => "Comptes, Sudoers & Groupes",
            Self::Filesystem => "Systèmes de Fichiers & Montages",
            Self::Exposure => "Exposition Réseau, Ports & UFW",
            Self::Hygiene => "Hygiène, Logs & Journaux",
            Self::DisplayDrm => "Écrans, DRM & Câblage HDMI/DP",
            Self::DnsAdguard => "AdGuard Home, DNS & VPN",
            Self::UpdatesKernel => "Mises à Jour & Cycle Noyau",
        }
    }
}

impl AuditProfile {
    pub fn is_fast_mode(&self) -> bool {
        matches!(self, Self::Quick)
    }

    pub fn resolve_modules(&self) -> Vec<ModuleId> {
        match self {
            Self::Quick => ModuleId::QUICK.to_vec(),
            Self::Smart => ModuleId::SMART.to_vec(),
            Self::Full => ModuleId::ALL.to_vec(),
            Self::Custom(list) => {
                let mut seen = BTreeSet::new();
                list.iter().copied().filter(|m| seen.insert(*m)).collect()
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Pass,
    Info,
    Warn,
    Crit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum CheckStatus {
    Active,
    FalsePositive {
        rule_id: String,
        justification: String,
    },
    Skipped {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    pub id: String,
    pub module: ModuleId,
    pub title: String,
    pub severity: Severity,
    pub status: CheckStatus,
    pub summary: String,
    pub evidence: Vec<String>,
    pub remediation: Option<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleReport {
    pub module: ModuleId,
    pub title: String,
    pub duration_ms: u64,
    pub ran_as_root: bool,
    pub checks: Vec<CheckResult>,
    pub metrics: BTreeMap<String, serde_json::Value>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletenessReport {
    pub expected_modules: Vec<ModuleId>,
    pub executed_modules: Vec<ModuleId>,
    pub missing_modules: Vec<ModuleId>,
    pub total_checks: usize,
    pub active_checks: usize,
    pub false_positive_checks: usize,
    pub skipped_checks: usize,
    pub is_complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema_version: u32,
    pub app_version: String,
    pub report_id: String,
    pub generated_at: DateTime<Utc>,
    pub hostname: String,
    pub host_class: HostClass,
    pub profile: AuditProfile,
    pub ran_as_root: bool,
    pub total_duration_ms: u64,
    pub health: scoring::ScoreBreakdown,
    pub completeness: CompletenessReport,
    pub modules: Vec<ModuleReport>,
}

impl AuditReport {
    pub fn compute_completeness(
        profile: &AuditProfile,
        modules: &[ModuleReport],
    ) -> CompletenessReport {
        let expected = profile.resolve_modules();
        let executed_set: BTreeSet<ModuleId> = modules.iter().map(|m| m.module).collect();
        let executed_modules: Vec<ModuleId> = expected
            .iter()
            .copied()
            .filter(|m| executed_set.contains(m))
            .collect();
        let missing_modules: Vec<ModuleId> = expected
            .iter()
            .copied()
            .filter(|m| !executed_set.contains(m))
            .collect();

        let mut total_checks = 0usize;
        let mut active_checks = 0usize;
        let mut false_positive_checks = 0usize;
        let mut skipped_checks = 0usize;

        for m in modules {
            for c in &m.checks {
                total_checks += 1;
                match &c.status {
                    CheckStatus::Active => active_checks += 1,
                    CheckStatus::FalsePositive { .. } => false_positive_checks += 1,
                    CheckStatus::Skipped { .. } => skipped_checks += 1,
                }
            }
        }

        CompletenessReport {
            is_complete: missing_modules.is_empty(),
            expected_modules: expected,
            executed_modules,
            missing_modules,
            total_checks,
            active_checks,
            false_positive_checks,
            skipped_checks,
        }
    }
}

/// Contexte de session graphique utilisateur transmis au démon root (pkexec purge l'env).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SessionEnv {
    pub display: Option<String>,
    pub xauthority: Option<String>,
    pub wayland_display: Option<String>,
    pub xdg_session_type: Option<String>,
    pub xdg_current_desktop: Option<String>,
    pub shell: Option<String>,
    pub user: Option<String>,
}

impl SessionEnv {
    pub fn from_current_env() -> Self {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            display: get("DISPLAY"),
            xauthority: get("XAUTHORITY"),
            wayland_display: get("WAYLAND_DISPLAY"),
            xdg_session_type: get("XDG_SESSION_TYPE"),
            xdg_current_desktop: get("XDG_CURRENT_DESKTOP"),
            shell: get("SHELL"),
            user: get("USER"),
        }
    }
}

/// Opérations autorisées sur une unité systemd via sysaudit-privd.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceOp {
    Start,
    Stop,
    Restart,
    Enable,
    Disable,
}

impl ServiceOp {
    pub fn as_systemctl_arg(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }
}

/// Actions privilégiées typées et strictement bornées (aucun shell arbitraire).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum PrivAction {
    /// Nettoyage ciblé de fichiers/dossiers (validation anti-chemin critique côté démon).
    CleanPaths {
        paths: Vec<String>,
        dry_run: bool,
    },
    /// Purge du cache APT (`apt-get clean`) et éventuellement `autoremove --purge`.
    AptClean {
        autoremove: bool,
    },
    /// Plafonnement journald (`journalctl --vacuum-size=<N>M`).
    JournalVacuum {
        max_size_mb: u32,
    },
    /// Purge des coredumps dans `/var/lib/systemd/coredump`.
    PurgeCoredumps,
    /// Vidage caches DNS locaux (systemd-resolved / nscd si présents).
    FlushDnsCache,
    /// Action sur un service systemd (nom d'unité validé par liste blanche de caractères).
    ServiceControl {
        unit: String,
        op: ServiceOp,
    },
    /// Mise à jour logicielle (APT / Flatpak / fwupdmgr).
    SystemUpdate {
        apt: bool,
        flatpak: bool,
        fwupd: bool,
    },
    /// Changement du gouverneur CPU pour le Mode Jeu Linux (réversible).
    SetCpuGovernor {
        governor: String,
    },
    /// Déplacement atomique d'un fichier suspect vers la quarantaine (0000).
    QuarantineFile {
        source: String,
        quarantine_dir: String,
    },
    /// Restauration d'un fichier depuis la quarantaine vers son chemin d'origine.
    RestoreQuarantine {
        quarantined: String,
        original: String,
    },
    /// Retarde un service/timer systemd au démarrage via drop-in réversible (0 = supprimer délai).
    SetBootDelay {
        unit: String,
        delay_secs: u32,
    },
    /// Configure la préférence énergie/performance CPU (EPP) sur les politiques cpufreq.
    SetCpuEpp {
        epp: String,
    },
    /// Active ou désactive un dépôt APT dans `/etc/apt/sources.list.d/` (.list ou .sources).
    ToggleAptSource {
        file_path: String,
        enabled: bool,
    },
    /// Calcule en lecture seule les empreintes FIM (SHA-256, inode, mode, taille) de fichiers système.
    VerifyFileBaseline {
        paths: Vec<String>,
    },
}

/// Résultat structuré d'une action privilégiée exécutée par `sysaudit-privd`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivActionResult {
    pub ok: bool,
    pub action_name: String,
    pub bytes_freed: u64,
    pub items_affected: usize,
    pub details: Vec<String>,
    pub error: Option<String>,
}

/// Reçu détaillé d'une opération de nettoyage (persisté dans SQLite `cleanup_receipts`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupReceipt {
    pub receipt_id: String,
    pub created_at: String,
    pub categories: Vec<String>,
    pub items_deleted: usize,
    pub bytes_freed: u64,
    pub duration_ms: u64,
    pub dry_run: bool,
    pub notes: String,
}

/// Entrée du Centre de Récupération (persistée dans SQLite `recovery_log`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryRecord {
    pub record_id: String,
    pub created_at: String,
    pub domain: String,
    pub target: String,
    pub previous_state: String,
    pub new_state: String,
    pub reversible: bool,
    pub restored: bool,
}

/// Instantané d'utilisation disque (persisté dans SQLite `storage_snapshots`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSnapshot {
    pub snapshot_id: String,
    pub created_at: String,
    pub mount_point: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub top_dirs_json: String,
}

/// Entrée de baseline FIM (File Integrity Monitoring, persistée dans SQLite `fim_baselines`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FimEntry {
    pub file_path: String,
    pub sha256: String,
    pub inode: u64,
    pub mode: u32,
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
    pub size_bytes: u64,
    pub recorded_at: String,
}

/// Entrée du cache persistant d'empreintes SHA-256 (persistée dans SQLite `hash_cache`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashCacheEntry {
    pub dev: u64,
    pub inode: u64,
    pub mtime_secs: i64,
    #[serde(default)]
    pub mtime_nsec: i64,
    #[serde(default)]
    pub ctime_secs: i64,
    #[serde(default)]
    pub ctime_nsec: i64,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcRequest {
    Ping,
    RunAudit {
        profile: AuditProfile,
        redact: bool,
        fp_config_path: Option<String>,
        #[serde(default)]
        session_env: Option<SessionEnv>,
    },
    RunPrivAction {
        action: PrivAction,
    },
    CancelAudit,
    Shutdown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum IpcEvent {
    Pong {
        pid: u32,
        euid: u32,
        version: String,
    },
    AuditStarted {
        total_modules: usize,
        ran_as_root: bool,
    },
    ModuleStarted {
        module: ModuleId,
        index: usize,
        total: usize,
    },
    LogLine {
        module: ModuleId,
        level: String,
        message: String,
    },
    ModuleFinished {
        module: ModuleId,
        checks_count: usize,
        duration_ms: u64,
    },
    AuditCompleted {
        report: Box<AuditReport>,
    },
    PrivActionCompleted {
        result: Box<PrivActionResult>,
    },
    Error {
        message: String,
    },
}
