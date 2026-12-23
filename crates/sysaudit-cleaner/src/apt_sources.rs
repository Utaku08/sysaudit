use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AptSourceFormat {
    LegacyList,
    Deb822,
}

impl AptSourceFormat {
    pub fn label(self) -> &'static str {
        match self {
            Self::LegacyList => "LIST",
            Self::Deb822 => "DEB822",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AptSourceEntry {
    pub file_path: PathBuf,
    pub file_name: String,
    pub format: AptSourceFormat,
    pub enabled: bool,
    pub toggleable: bool,
    pub uris: Vec<String>,
    pub suites: Vec<String>,
    pub signed_by: Option<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AptSourcesReport {
    pub entries: Vec<AptSourceEntry>,
    pub legacy_trusted_gpg_present: bool,
    pub duplicate_uris: Vec<String>,
    pub insecure_http_count: usize,
}

fn is_insecure_remote_http(uri: &str) -> bool {
    let low = uri.to_ascii_lowercase();
    let Some(rest) = low.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if host_port.starts_with('[') {
        host_port
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    !matches!(host, "localhost" | "127.0.0.1" | "::1")
}

fn is_known_distro_repo_filename(fname: &str) -> bool {
    let base = fname.strip_suffix(".disabled").unwrap_or(fname);
    let stem = base
        .strip_suffix(".list")
        .or_else(|| base.strip_suffix(".sources"))
        .unwrap_or(base)
        .to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "ubuntu"
            | "debian"
            | "official-package-repositories"
            | "official-dbgsym-repositories"
            | "official-source-repositories"
            | "raspi"
            | "pop-os-apps"
            | "pop-os-release"
    )
}

fn push_unique_str(vec: &mut Vec<String>, val: &str) {
    if !val.is_empty() && !vec.iter().any(|x| x == val) {
        vec.push(val.to_string());
    }
}

pub fn parse_legacy_list(content: &str) -> (Vec<String>, Vec<String>, Option<String>) {
    let mut uris = Vec::new();
    let mut suites = Vec::new();
    let mut signed_by: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let Some(first_tok) = line.split_whitespace().next() else {
            continue;
        };
        if first_tok != "deb" && first_tok != "deb-src" {
            continue;
        }
        let after_type = line[first_tok.len()..].trim_start();
        let rest = if after_type.starts_with('[') {
            if let Some(close_idx) = after_type.find(']') {
                let opts = &after_type[1..close_idx];
                for opt in opts.split_whitespace() {
                    if let Some(v) = opt.strip_prefix("signed-by=") {
                        let cleaned = v.trim_matches(|c| c == '"' || c == '\'');
                        if !cleaned.is_empty() {
                            signed_by = Some(cleaned.to_string());
                        }
                    }
                }
                after_type[close_idx + 1..].trim_start()
            } else {
                continue;
            }
        } else {
            after_type
        };

        let cols: Vec<&str> = rest.split_whitespace().collect();
        if let Some(&uri) = cols.first() {
            push_unique_str(&mut uris, uri);
        }
        if let Some(&suite) = cols.get(1) {
            push_unique_str(&mut suites, suite);
        }
    }

    (uris, suites, signed_by)
}

#[derive(Debug, Clone)]
struct Deb822Stanza {
    uris: Vec<String>,
    suites: Vec<String>,
    signed_by: Option<String>,
    enabled: bool,
    has_fields: bool,
}

impl Default for Deb822Stanza {
    fn default() -> Self {
        Self {
            uris: Vec::new(),
            suites: Vec::new(),
            signed_by: None,
            enabled: true,
            has_fields: false,
        }
    }
}

fn parse_deb822_stanzas(content: &str) -> Vec<Deb822Stanza> {
    let mut stanzas = Vec::new();
    let mut current = Deb822Stanza::default();
    let mut current_key: Option<String> = None;

    for raw_line in content.lines() {
        let trimmed_start = raw_line.trim_start();
        if trimmed_start.starts_with('#') {
            continue;
        }
        if raw_line.trim().is_empty() {
            if current.has_fields {
                stanzas.push(current);
                current = Deb822Stanza::default();
            }
            current_key = None;
            continue;
        }

        if raw_line.starts_with(' ') || raw_line.starts_with('\t') {
            let cont = raw_line.trim();
            if let Some(ref key) = current_key {
                match key.as_str() {
                    "uris" => {
                        for u in cont.split_whitespace() {
                            push_unique_str(&mut current.uris, u);
                        }
                    }
                    "suites" => {
                        for s in cont.split_whitespace() {
                            push_unique_str(&mut current.suites, s);
                        }
                    }
                    "signed-by" if current.signed_by.is_none() => {
                        if cont.contains("BEGIN PGP PUBLIC KEY BLOCK") {
                            current.signed_by = Some("(clé PGP intégrée)".to_string());
                        } else if !cont.is_empty() && cont != "." {
                            current.signed_by = Some(cont.to_string());
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }

        if let Some((k, v)) = raw_line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            current.has_fields = true;
            current_key = Some(key.clone());
            match key.as_str() {
                "uris" => {
                    for u in val.split_whitespace() {
                        push_unique_str(&mut current.uris, u);
                    }
                }
                "suites" => {
                    for s in val.split_whitespace() {
                        push_unique_str(&mut current.suites, s);
                    }
                }
                "signed-by" if !val.is_empty() => {
                    current.signed_by = Some(val.to_string());
                }
                "enabled" => {
                    if val.eq_ignore_ascii_case("no")
                        || val.eq_ignore_ascii_case("false")
                        || val == "0"
                    {
                        current.enabled = false;
                    } else if val.eq_ignore_ascii_case("yes")
                        || val.eq_ignore_ascii_case("true")
                        || val == "1"
                    {
                        current.enabled = true;
                    }
                }
                _ => {}
            }
        }
    }

    if current.has_fields {
        stanzas.push(current);
    }
    stanzas
}

pub fn parse_deb822_sources(content: &str) -> (Vec<String>, Vec<String>, Option<String>, bool) {
    let stanzas = parse_deb822_stanzas(content);
    if stanzas.is_empty() {
        return (Vec::new(), Vec::new(), None, true);
    }
    let any_enabled = stanzas.iter().any(|s| s.enabled);
    let chosen: Vec<&Deb822Stanza> = if any_enabled {
        stanzas.iter().filter(|s| s.enabled).collect()
    } else {
        stanzas.iter().collect()
    };

    let mut uris = Vec::new();
    let mut suites = Vec::new();
    for st in &chosen {
        for u in &st.uris {
            push_unique_str(&mut uris, u);
        }
        for s in &st.suites {
            push_unique_str(&mut suites, s);
        }
    }

    let signed_by = if chosen.iter().all(|s| s.signed_by.is_some()) {
        chosen.first().and_then(|s| s.signed_by.clone())
    } else {
        None
    };

    (uris, suites, signed_by, any_enabled)
}

/// Scanne les dépôts APT du système (`/etc/apt/sources.list` et `/etc/apt/sources.list.d/`).
pub fn scan_apt_sources() -> AptSourcesReport {
    scan_apt_sources_in_dir(
        Path::new("/etc/apt/sources.list"),
        Path::new("/etc/apt/sources.list.d"),
        Path::new("/etc/apt/trusted.gpg"),
    )
}

pub fn scan_apt_sources_in_dir(
    main_list: &Path,
    sources_dir: &Path,
    legacy_trusted_gpg: &Path,
) -> AptSourcesReport {
    let mut entries = Vec::new();

    if main_list.is_file() {
        if let Ok(content) = fs::read_to_string(main_list) {
            let (uris, suites, signed_by) = parse_legacy_list(&content);
            if !uris.is_empty() {
                let mut warnings = Vec::new();
                if uris.iter().any(|u| is_insecure_remote_http(u)) {
                    warnings.push("URI HTTP non chiffré détecté".to_string());
                }
                entries.push(AptSourceEntry {
                    file_path: main_list.to_path_buf(),
                    file_name: "sources.list (système)".to_string(),
                    format: AptSourceFormat::LegacyList,
                    enabled: true,
                    toggleable: false,
                    uris,
                    suites,
                    signed_by,
                    warnings,
                });
            }
        }
    }

    if let Ok(rd) = fs::read_dir(sources_dir) {
        let mut paths: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        paths.sort();

        for p in paths {
            if !p.is_file() {
                continue;
            }
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            if fname.starts_with('.') {
                continue;
            }

            let (format, file_enabled) = if fname.ends_with(".list") {
                (AptSourceFormat::LegacyList, true)
            } else if fname.ends_with(".list.disabled") {
                (AptSourceFormat::LegacyList, false)
            } else if fname.ends_with(".sources") {
                (AptSourceFormat::Deb822, true)
            } else if fname.ends_with(".sources.disabled") {
                (AptSourceFormat::Deb822, false)
            } else {
                continue;
            };

            let Ok(content) = fs::read_to_string(&p) else {
                continue;
            };

            let (uris, suites, signed_by, stanza_enabled, all_signed_keys) = match format {
                AptSourceFormat::LegacyList => {
                    let (u, s, sb) = parse_legacy_list(&content);
                    let keys = sb.iter().cloned().collect::<Vec<_>>();
                    (u, s, sb, true, keys)
                }
                AptSourceFormat::Deb822 => {
                    let (u, s, sb, en) = parse_deb822_sources(&content);
                    let stanzas = parse_deb822_stanzas(&content);
                    let mut keys = Vec::new();
                    for st in stanzas.iter().filter(|st| !en || st.enabled) {
                        if let Some(ref k) = st.signed_by {
                            push_unique_str(&mut keys, k);
                        }
                    }
                    (u, s, sb, en, keys)
                }
            };

            let enabled = file_enabled && stanza_enabled;
            let mut warnings = Vec::new();
            if enabled && uris.iter().any(|u| is_insecure_remote_http(u)) {
                warnings.push("URI HTTP non chiffré (préférer HTTPS si supporté)".to_string());
            }
            if enabled && signed_by.is_none() && !is_known_distro_repo_filename(&fname) {
                warnings.push("Aucun champ signed-by explicite (vérifier /etc/apt/keyrings/)".to_string());
            }
            for sb in &all_signed_keys {
                if sb.starts_with('/') && !Path::new(sb).exists() {
                    warnings.push(format!("Clé GPG introuvable : {}", sb));
                }
            }

            entries.push(AptSourceEntry {
                file_path: p,
                file_name: fname,
                format,
                enabled,
                toggleable: true,
                uris,
                suites,
                signed_by,
                warnings,
            });
        }
    }

    // Détection des URIs dupliqués parmi les dépôts actifs
    let mut uri_owners: HashMap<String, Vec<String>> = HashMap::new();
    let mut insecure_http_count = 0usize;
    for e in &entries {
        if !e.enabled {
            continue;
        }
        if e.uris.iter().any(|u| is_insecure_remote_http(u)) {
            insecure_http_count = insecure_http_count.saturating_add(1);
        }
        for u in &e.uris {
            let norm = u.trim_end_matches('/').to_ascii_lowercase();
            let owners = uri_owners.entry(norm).or_default();
            if !owners.contains(&e.file_name) {
                owners.push(e.file_name.clone());
            }
        }
    }

    let mut duplicate_uris = Vec::new();
    let mut duplicate_uri_set = HashSet::new();
    for (uri, files) in uri_owners {
        if files.len() >= 2 {
            duplicate_uri_set.insert(uri.clone());
            duplicate_uris.push(format!("{} ({})", uri, files.join(", ")));
        }
    }
    duplicate_uris.sort();

    for e in &mut entries {
        if e.enabled
            && e.uris.iter().any(|u| {
                let norm = u.trim_end_matches('/').to_ascii_lowercase();
                duplicate_uri_set.contains(&norm)
            })
        {
            e.warnings
                .push("URI dupliqué dans un autre fichier dépôt actif".to_string());
        }
    }

    let legacy_trusted_gpg_present = legacy_trusted_gpg.is_file()
        && fs::metadata(legacy_trusted_gpg)
            .map(|m| m.len() > 0)
            .unwrap_or(false);

    AptSourcesReport {
        entries,
        legacy_trusted_gpg_present,
        duplicate_uris,
        insecure_http_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_list_and_deb822_and_detects_duplicates() {
        let base = std::env::temp_dir().join(format!("sysaudit_apt_scan_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("sources.list.d");
        let _ = fs::create_dir_all(&dir);

        let f1 = dir.join("repo_a.list");
        let _ = fs::write(
            &f1,
            "deb [arch=amd64 signed-by=/usr/share/keyrings/test.gpg] http://example.org/repo noble main\n",
        );

        let f2 = dir.join("repo_b.sources");
        let _ = fs::write(
            &f2,
            "Types: deb\nURIs: http://example.org/repo/\nSuites: noble\nComponents: main\nSigned-By: /usr/share/keyrings/test.gpg\n",
        );

        let f3 = dir.join("old.list.disabled");
        let _ = fs::write(&f3, "deb https://disabled.example/apt stable main\n");

        let rep = scan_apt_sources_in_dir(
            &base.join("sources.list"),
            &dir,
            &base.join("trusted.gpg"),
        );
        assert_eq!(rep.entries.len(), 3);
        assert_eq!(rep.duplicate_uris.len(), 1);
        assert_eq!(rep.insecure_http_count, 2);
        assert!(rep.entries.iter().any(|e| e.format == AptSourceFormat::Deb822 && e.enabled));
        assert!(rep.entries.iter().any(|e| !e.enabled && e.file_name == "old.list.disabled"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn deb822_parses_multiple_stanzas_and_continuation_lines() {
        let content = "\
Types: deb
URIs:
 https://mirror.example.org/ubuntu
 https://sec.example.org/ubuntu
Suites:
 noble
 noble-updates
Components: main
Signed-By:
 -----BEGIN PGP PUBLIC KEY BLOCK-----
 mQENBF...
 -----END PGP PUBLIC KEY BLOCK-----

Types: deb-src
URIs: https://disabled.example.org/ubuntu
Suites: noble
Components: main
Enabled: no
";
        let (uris, suites, signed_by, enabled) = parse_deb822_sources(content);
        assert!(enabled);
        assert_eq!(
            uris,
            vec![
                "https://mirror.example.org/ubuntu",
                "https://sec.example.org/ubuntu"
            ]
        );
        assert_eq!(suites, vec!["noble", "noble-updates"]);
        assert_eq!(signed_by.as_deref(), Some("(clé PGP intégrée)"));
    }

    #[test]
    fn legacy_list_strips_inline_comments_and_tabs_and_exact_uri_dedup() {
        let (uris, suites, sb) = parse_legacy_list(
            "deb\t[signed-by=/usr/share/keyrings/a.gpg]\thttps://repo.example/apt\tstable\tmain # [note]\n",
        );
        assert_eq!(uris, vec!["https://repo.example/apt"]);
        assert_eq!(suites, vec!["stable"]);
        assert_eq!(sb.as_deref(), Some("/usr/share/keyrings/a.gpg"));

        let base = std::env::temp_dir().join(format!("sysaudit_apt_dedup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("sources.list.d");
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("a.list"), "deb https://mirror.example/ubuntu noble main\n");
        let _ = fs::write(
            dir.join("b.list"),
            "deb https://mirror.example/ubuntu-updates noble main\n",
        );
        let _ = fs::write(
            dir.join("c.list"),
            "deb https://mirror.example/ubuntu-updates noble universe\n",
        );

        let rep = scan_apt_sources_in_dir(
            &base.join("sources.list"),
            &dir,
            &base.join("trusted.gpg"),
        );
        assert_eq!(rep.duplicate_uris.len(), 1);
        let a_entry = rep.entries.iter().find(|e| e.file_name == "a.list");
        assert!(a_entry.is_some_and(|e| e.warnings.iter().all(|w| !w.contains("dupliqué"))));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn insecure_http_and_distro_filename_boundaries() {
        assert!(is_insecure_remote_http("http://localhost.attacker.tld/ubuntu"));
        assert!(!is_insecure_remote_http("http://localhost:3142/ubuntu"));
        assert!(!is_insecure_remote_http("http://127.0.0.1:8080/ubuntu"));
        assert!(!is_insecure_remote_http("http://[::1]:3142/ubuntu"));

        assert!(is_known_distro_repo_filename("ubuntu.sources"));
        assert!(is_known_distro_repo_filename("official-package-repositories.list"));
        assert!(!is_known_distro_repo_filename("my-ubuntu-ppa.list"));
        assert!(!is_known_distro_repo_filename("unofficial-repo.list"));
    }
}
