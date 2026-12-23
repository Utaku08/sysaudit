use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use sysaudit_core::cmd;
use walkdir::WalkDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdvisorySeverity {
    Critical,
    High,
    Medium,
    Unmaintained,
}

impl AdvisorySeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITIQUE",
            Self::High => "ÉLEVÉ",
            Self::Medium => "MOYEN",
            Self::Unmaintained => "NON MAINTENU",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CargoAdvisoryHit {
    pub crate_name: String,
    pub installed_version: String,
    pub advisory_id: String,
    pub severity: AdvisorySeverity,
    pub summary: String,
    pub fixed_in: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateCrateVersion {
    pub crate_name: String,
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CargoLockReport {
    pub lock_path: PathBuf,
    pub project_name: String,
    pub total_packages: usize,
    pub git_sources: usize,
    pub advisories: Vec<CargoAdvisoryHit>,
    pub duplicates: Vec<DuplicateCrateVersion>,
}

#[derive(Debug, Clone, Default)]
pub struct CargoAuditSummary {
    pub projects: Vec<CargoLockReport>,
    pub total_projects: usize,
    pub total_packages: usize,
    pub total_advisories: usize,
    pub total_duplicates: usize,
    pub cargo_audit_cli_available: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Deserialize)]
struct RawCargoLock {
    #[serde(default)]
    package: Vec<RawCargoPackage>,
}

#[derive(Debug, Deserialize)]
struct RawCargoPackage {
    name: String,
    version: String,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    pub fn release(major: u64, minor: u64, patch: u64) -> Self {
        Self {
            major,
            minor,
            patch,
            pre: None,
        }
    }
}

fn compare_prerelease(a: &str, b: &str) -> Ordering {
    let mut it_a = a.split('.');
    let mut it_b = b.split('.');
    loop {
        match (it_a.next(), it_b.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(pa), Some(pb)) => {
                let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => Ordering::Less,
                    (Err(_), Ok(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => pa.cmp(pb),
                };
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (Some(pa), Some(pb)) => compare_prerelease(pa, pb),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Copy)]
struct VersionRange {
    min_inclusive: Option<(u64, u64, u64)>,
    max_exclusive: Option<(u64, u64, u64)>,
}

impl VersionRange {
    fn contains(self, v: &SemVer) -> bool {
        let min_ok = self
            .min_inclusive
            .is_none_or(|(maj, min, pat)| v >= &SemVer::release(maj, min, pat));
        let max_ok = self
            .max_exclusive
            .is_none_or(|(maj, min, pat)| v < &SemVer::release(maj, min, pat));
        min_ok && max_ok
    }
}

struct KnownAdvisory {
    crate_name: &'static str,
    affected_ranges: &'static [VersionRange],
    advisory_id: &'static str,
    severity: AdvisorySeverity,
    summary: &'static str,
    fixed_in: &'static str,
}

/// Base hors-ligne d'avis RustSec majeurs et crates dépréciées/unsound fréquentes.
const KNOWN_ADVISORIES: &[KnownAdvisory] = &[
    KnownAdvisory {
        crate_name: "chrono",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((0, 4, 20)),
        }],
        advisory_id: "RUSTSEC-2020-0159",
        severity: AdvisorySeverity::High,
        summary: "Potentiel segfault via localtime_r sur Unix multi-thread",
        fixed_in: ">= 0.4.20",
    },
    KnownAdvisory {
        crate_name: "time",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((0, 3, 17)),
        }],
        advisory_id: "RUSTSEC-2020-0071",
        severity: AdvisorySeverity::High,
        summary: "Accès concurrent non sûr à l'environnement via localtime_r",
        fixed_in: ">= 0.3.17",
    },
    KnownAdvisory {
        crate_name: "regex",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((1, 5, 5)),
        }],
        advisory_id: "RUSTSEC-2022-0013",
        severity: AdvisorySeverity::High,
        summary: "Déni de service (ReDoS) lors de la compilation d'expressions régulières non fiables",
        fixed_in: ">= 1.5.5",
    },
    KnownAdvisory {
        crate_name: "h2",
        affected_ranges: &[
            VersionRange {
                min_inclusive: None,
                max_exclusive: Some((0, 3, 26)),
            },
            VersionRange {
                min_inclusive: Some((0, 4, 0)),
                max_exclusive: Some((0, 4, 4)),
            },
        ],
        advisory_id: "RUSTSEC-2024-0332",
        severity: AdvisorySeverity::High,
        summary: "Saturation CPU/mémoire via flood de trames HTTP/2 CONTINUATION",
        fixed_in: ">= 0.3.26, < 0.4.0 | >= 0.4.4",
    },
    KnownAdvisory {
        crate_name: "hyper",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((0, 14, 27)),
        }],
        advisory_id: "RUSTSEC-2023-0034",
        severity: AdvisorySeverity::Medium,
        summary: "Risque de HTTP request smuggling sur certains en-têtes malformés",
        fixed_in: ">= 0.14.27",
    },
    KnownAdvisory {
        crate_name: "openssl",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((0, 10, 55)),
        }],
        advisory_id: "RUSTSEC-2023-0044",
        severity: AdvisorySeverity::High,
        summary: "Ancien binding OpenSSL exposé à plusieurs CVE de validation certificats",
        fixed_in: ">= 0.10.55",
    },
    KnownAdvisory {
        crate_name: "rustls",
        affected_ranges: &[
            VersionRange {
                min_inclusive: None,
                max_exclusive: Some((0, 21, 11)),
            },
            VersionRange {
                min_inclusive: Some((0, 22, 0)),
                max_exclusive: Some((0, 22, 4)),
            },
            VersionRange {
                min_inclusive: Some((0, 23, 0)),
                max_exclusive: Some((0, 23, 5)),
            },
        ],
        advisory_id: "RUSTSEC-2024-0336",
        severity: AdvisorySeverity::High,
        summary: "Boucle infinie DoS sur réception de paquets TLS close_notify spécifiques",
        fixed_in: ">= 0.21.11 | >= 0.22.4 | >= 0.23.5",
    },
    KnownAdvisory {
        crate_name: "ring",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((0, 16, 20)),
        }],
        advisory_id: "RUSTSEC-2021-0028",
        severity: AdvisorySeverity::High,
        summary: "Ancienne version cryptographique ring obsolète",
        fixed_in: ">= 0.16.20",
    },
    KnownAdvisory {
        crate_name: "tokio",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((1, 24, 2)),
        }],
        advisory_id: "RUSTSEC-2023-0001",
        severity: AdvisorySeverity::Medium,
        summary: "Ancienne version runtime Tokio avec vulnérabilité IPC corrigée",
        fixed_in: ">= 1.24.2",
    },
    KnownAdvisory {
        crate_name: "mio",
        affected_ranges: &[VersionRange {
            min_inclusive: None,
            max_exclusive: Some((0, 8, 11)),
        }],
        advisory_id: "RUSTSEC-2024-0019",
        severity: AdvisorySeverity::Medium,
        summary: "Anomalie de gestion de tokens d'événements poll",
        fixed_in: ">= 0.8.11",
    },
    KnownAdvisory {
        crate_name: "atty",
        affected_ranges: &[],
        advisory_id: "RUSTSEC-2021-0145",
        severity: AdvisorySeverity::High,
        summary: "Lecture mémoire non alignée (unsound) — remplacer par std::io::IsTerminal",
        fixed_in: "std::io::IsTerminal",
    },
    KnownAdvisory {
        crate_name: "serde_yaml",
        affected_ranges: &[],
        advisory_id: "RUSTSEC-2024-0320",
        severity: AdvisorySeverity::Unmaintained,
        summary: "Crate archivée et non maintenue par son auteur",
        fixed_in: "serde_yml / yaml-rust2",
    },
    KnownAdvisory {
        crate_name: "ansi_term",
        affected_ranges: &[],
        advisory_id: "RUSTSEC-2021-0139",
        severity: AdvisorySeverity::Unmaintained,
        summary: "Crate non maintenue — remplacer par anstyle / nu-ansi-term",
        fixed_in: "anstyle / nu-ansi-term",
    },
    KnownAdvisory {
        crate_name: "fxhash",
        affected_ranges: &[],
        advisory_id: "RUSTSEC-2025-0001",
        severity: AdvisorySeverity::Unmaintained,
        summary: "Crate non maintenue — préférer rustc-hash",
        fixed_in: "rustc-hash",
    },
];

pub fn parse_semver(version: &str) -> Option<SemVer> {
    let without_build = version.trim().split('+').next()?;
    let (core, pre) = match without_build.split_once('-') {
        Some((c, p)) => {
            if p.trim().is_empty() {
                return None;
            }
            (c, Some(p.to_string()))
        }
        None => (without_build, None),
    };

    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() < 2 || parts.len() > 3 {
        return None;
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = if parts.len() == 3 {
        parts[2].parse::<u64>().ok()?
    } else {
        0
    };
    Some(SemVer {
        major,
        minor,
        patch,
        pre,
    })
}

pub fn parse_semver_triple(version: &str) -> Option<(u64, u64, u64)> {
    parse_semver(version).map(|v| (v.major, v.minor, v.patch))
}

fn match_advisories(name: &str, version: &str) -> Vec<CargoAdvisoryHit> {
    let parsed_ver = parse_semver(version);
    let mut hits = Vec::new();
    for adv in KNOWN_ADVISORIES {
        if adv.crate_name != name {
            continue;
        }
        let affected = if adv.affected_ranges.is_empty() {
            true
        } else if let Some(ref v) = parsed_ver {
            adv.affected_ranges.iter().any(|r| r.contains(v))
        } else {
            false
        };
        if affected {
            hits.push(CargoAdvisoryHit {
                crate_name: name.to_string(),
                installed_version: version.to_string(),
                advisory_id: adv.advisory_id.to_string(),
                severity: adv.severity,
                summary: adv.summary.to_string(),
                fixed_in: adv.fixed_in.to_string(),
            });
        }
    }
    hits
}

/// Audite un fichier `Cargo.lock` unique.
pub fn audit_cargo_lock_file(lock_path: &Path) -> Result<CargoLockReport, String> {
    let raw = fs::read_to_string(lock_path).map_err(|e| e.to_string())?;
    let parsed: RawCargoLock = toml::from_str(&raw).map_err(|e| e.to_string())?;

    let project_name = lock_path
        .parent()
        .and_then(|p| p.file_name())
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| lock_path.display().to_string());

    let mut versions_by_name: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut advisories = Vec::new();
    let mut git_sources = 0usize;

    for pkg in &parsed.package {
        if pkg
            .source
            .as_deref()
            .is_some_and(|s| s.starts_with("git+"))
        {
            git_sources = git_sources.saturating_add(1);
        }
        let vers = versions_by_name.entry(pkg.name.clone()).or_default();
        if !vers.contains(&pkg.version) {
            vers.push(pkg.version.clone());
        }
        advisories.extend(match_advisories(&pkg.name, &pkg.version));
    }

    advisories.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.crate_name.cmp(&b.crate_name))
    });

    let mut duplicates: Vec<DuplicateCrateVersion> = versions_by_name
        .into_iter()
        .filter(|(_, vers)| vers.len() >= 2)
        .map(|(crate_name, mut versions)| {
            versions.sort();
            DuplicateCrateVersion {
                crate_name,
                versions,
            }
        })
        .collect();
    duplicates.sort_by_key(|d| std::cmp::Reverse(d.versions.len()));

    Ok(CargoLockReport {
        lock_path: lock_path.to_path_buf(),
        project_name,
        total_packages: parsed.package.len(),
        git_sources,
        advisories,
        duplicates,
    })
}

fn is_skipped_search_dir(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    matches!(
        name,
        ".git" | "target" | "node_modules" | ".cargo" | ".cache" | ".local" | "dist"
    )
}

/// Recherche et audite tous les fichiers `Cargo.lock` sous `root` (profondeur max 5).
pub fn discover_and_audit_cargo_locks(root: &Path) -> CargoAuditSummary {
    let start = Instant::now();
    let mut projects = Vec::new();

    if root.is_file() && root.file_name().and_then(|s| s.to_str()) == Some("Cargo.lock") {
        if let Ok(rep) = audit_cargo_lock_file(root) {
            projects.push(rep);
        }
    } else if root.is_dir() {
        for entry in WalkDir::new(root)
            .follow_links(false)
            .max_depth(5)
            .into_iter()
            .filter_entry(|e| !e.file_type().is_dir() || !is_skipped_search_dir(e.path()))
            .flatten()
        {
            if entry.file_type().is_file()
                && entry.file_name().to_string_lossy() == "Cargo.lock"
            {
                if let Ok(rep) = audit_cargo_lock_file(entry.path()) {
                    projects.push(rep);
                }
            }
        }
    }

    projects.sort_by(|a, b| {
        b.advisories
            .len()
            .cmp(&a.advisories.len())
            .then_with(|| a.project_name.cmp(&b.project_name))
    });

    let total_projects = projects.len();
    let total_packages = projects
        .iter()
        .fold(0usize, |acc, p| acc.saturating_add(p.total_packages));
    let total_advisories = projects
        .iter()
        .fold(0usize, |acc, p| acc.saturating_add(p.advisories.len()));
    let total_duplicates = projects
        .iter()
        .fold(0usize, |acc, p| acc.saturating_add(p.duplicates.len()));
    let cargo_audit_cli_available = cmd::command_exists("cargo-audit");
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    CargoAuditSummary {
        projects,
        total_projects,
        total_packages,
        total_advisories,
        total_duplicates,
        cargo_audit_cli_available,
        duration_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_prerelease_and_multibranch_advisories_match_accurately() {
        assert!(parse_semver("1.foo.0").is_none());
        let a1 = parse_semver("1.5.5-alpha.1");
        let a2 = parse_semver("1.5.5-alpha.2");
        let a10 = parse_semver("1.5.5-alpha.10");
        let b1 = parse_semver("1.5.5-beta.1");
        let rel = parse_semver("1.5.5");
        assert!(a1 < a2 && a2 < a10 && a10 < b1 && b1 < rel);

        assert!(!match_advisories("regex", "1.5.5-alpha.1").is_empty());
        assert!(match_advisories("regex", "1.5.5").is_empty());

        assert!(!match_advisories("h2", "0.4.3").is_empty());
        assert!(match_advisories("h2", "0.4.4").is_empty());
        assert!(match_advisories("h2", "0.3.26").is_empty());

        assert!(!match_advisories("rustls", "0.22.3").is_empty());
        assert!(match_advisories("rustls", "0.22.4").is_empty());
        assert!(!match_advisories("rustls", "0.23.4").is_empty());
        assert!(match_advisories("rustls", "0.23.5").is_empty());
    }

    #[test]
    fn cargo_lock_audit_detects_advisories_and_duplicate_versions() {
        let dir = std::env::temp_dir().join(format!("sysaudit_ca_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);

        let lock_file = dir.join("Cargo.lock");
        let sample = r#"
version = 3

[[package]]
name = "chrono"
version = "0.4.19"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "atty"
version = "0.2.14"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "syn"
version = "2.0.70"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde"
version = "1.0.210"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let _ = fs::write(&lock_file, sample);

        let summary = discover_and_audit_cargo_locks(&dir);
        assert_eq!(summary.total_projects, 1);
        assert_eq!(summary.total_packages, 5);
        assert_eq!(summary.total_advisories, 2);
        assert_eq!(summary.total_duplicates, 1);
        assert_eq!(summary.projects[0].duplicates[0].crate_name, "syn");
        assert!(summary.projects[0]
            .advisories
            .iter()
            .any(|a| a.advisory_id == "RUSTSEC-2020-0159"));
        assert!(summary.projects[0]
            .advisories
            .iter()
            .any(|a| a.advisory_id == "RUSTSEC-2021-0145"));

        let _ = fs::remove_dir_all(&dir);
    }
}
