use serde::{Deserialize, Serialize};
use std::path::Path;
use sysaudit_core::cmd;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateSource {
    Apt,
    Flatpak,
    Firmware,
}

impl UpdateSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::Apt => "APT",
            Self::Flatpak => "Flatpak",
            Self::Firmware => "Firmware (fwupd)",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingUpdate {
    pub source: UpdateSource,
    pub name: String,
    pub version_info: String,
    pub is_security: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UpdaterScanResult {
    pub updates: Vec<PendingUpdate>,
    pub apt_count: usize,
    pub flatpak_count: usize,
    pub fwupd_count: usize,
    pub reboot_required: bool,
    pub notes: Vec<String>,
}

pub fn parse_apt_sim_output(stdout: &str) -> Vec<PendingUpdate> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("Inst ") {
            let mut parts = rest.splitn(2, ' ');
            let name = parts.next().unwrap_or("").trim().to_string();
            let info = parts.next().unwrap_or("").trim().to_string();
            if !name.is_empty() {
                let lower = info.to_ascii_lowercase();
                let is_security = lower.contains("security");
                out.push(PendingUpdate {
                    source: UpdateSource::Apt,
                    name,
                    version_info: info,
                    is_security,
                });
            }
        }
    }
    out
}

/// Analyse la sortie JSON de `fwupdmgr get-updates --json` (sans compter les lignes `Version:` actuelles).
pub fn parse_fwupdmgr_json(stdout: &str) -> Result<Vec<PendingUpdate>, String> {
    let v: serde_json::Value =
        serde_json::from_str(stdout).map_err(|e| format!("JSON fwupdmgr invalide : {}", e))?;
    let mut out = Vec::new();

    let Some(devices) = v.get("Devices").and_then(|d| d.as_array()) else {
        return Ok(out);
    };

    for dev in devices {
        let Some(releases) = dev.get("Releases").and_then(|r| r.as_array()) else {
            continue;
        };
        if releases.is_empty() {
            continue;
        }
        let dev_name = dev
            .get("Name")
            .and_then(|n| n.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("Firmware matériel")
            .to_string();
        let current_ver = dev
            .get("Version")
            .and_then(|x| x.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        for rel in releases {
            let Some(new_ver) = rel
                .get("Version")
                .and_then(|x| x.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let version_info = match current_ver {
                Some(cur) => format!("{} -> {}", cur, new_ver),
                None => new_ver.to_string(),
            };
            let urgency = rel.get("Urgency").and_then(|u| u.as_u64()).unwrap_or(0);
            let summary_low = rel
                .get("Summary")
                .or_else(|| rel.get("Description"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let is_security =
                urgency >= 3 || summary_low.contains("cve") || summary_low.contains("security");

            out.push(PendingUpdate {
                source: UpdateSource::Firmware,
                name: dev_name.clone(),
                version_info,
                is_security,
            });
            break;
        }
    }

    Ok(out)
}

/// Scanne en lecture seule les mises à jour disponibles (APT `--with-new-pkgs`, Flatpak, `fwupdmgr --json`).
pub fn scan_pending_updates() -> UpdaterScanResult {
    let mut res = UpdaterScanResult {
        reboot_required: Path::new("/var/run/reboot-required").exists(),
        ..Default::default()
    };

    // 1. APT (simulation lecture seule sans verrou, incluant les nouveaux paquets noyau)
    if cmd::command_exists("apt-get") {
        match cmd::run_cmd(
            "apt-get",
            &[
                "-s",
                "-o",
                "Debug::NoLocking=true",
                "--with-new-pkgs",
                "upgrade",
            ],
            15,
        ) {
            Some(out) if out.timed_out => {
                res.notes.push("apt-get -s --with-new-pkgs upgrade a expiré (15s).".to_string());
            }
            Some(out) if out.cancelled => {
                res.notes.push("Vérification APT annulée.".to_string());
            }
            Some(out) if out.exit_code != 0 => {
                res.notes.push(format!(
                    "apt-get -s a retourné le code {} ({}).",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            Some(out) => {
                let apt_items = parse_apt_sim_output(&out.stdout);
                res.apt_count = apt_items.len();
                res.updates.extend(apt_items);
            }
            None => {
                res.notes.push("Échec d'exécution de apt-get.".to_string());
            }
        }
    } else {
        res.notes.push("apt-get non détecté sur ce système.".to_string());
    }

    // 2. Flatpak
    if cmd::command_exists("flatpak") {
        match cmd::run_cmd(
            "flatpak",
            &["remote-ls", "--updates", "--columns=application,version"],
            12,
        ) {
            Some(out) if out.timed_out => {
                res.notes.push("flatpak remote-ls --updates a expiré (12s).".to_string());
            }
            Some(out) if out.cancelled => {
                res.notes.push("Vérification Flatpak annulée.".to_string());
            }
            Some(out) if out.exit_code != 0 => {
                res.notes.push(format!(
                    "flatpak remote-ls a retourné le code {} ({}).",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            Some(out) => {
                for line in out.stdout.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let cols: Vec<&str> = trimmed.split('\t').collect();
                    let name = cols.first().copied().unwrap_or(trimmed).trim().to_string();
                    let ver = cols
                        .get(1)
                        .copied()
                        .unwrap_or("nouvelle version")
                        .trim()
                        .to_string();
                    res.flatpak_count += 1;
                    res.updates.push(PendingUpdate {
                        source: UpdateSource::Flatpak,
                        name,
                        version_info: ver,
                        is_security: false,
                    });
                }
            }
            None => {
                res.notes.push("Échec d'exécution de flatpak.".to_string());
            }
        }
    }

    // 3. Firmware (fwupdmgr --json)
    if cmd::command_exists("fwupdmgr") {
        match cmd::run_cmd(
            "fwupdmgr",
            &["get-updates", "--no-unreported-check", "--json"],
            12,
        ) {
            Some(out) if out.timed_out => {
                res.notes.push("fwupdmgr get-updates a expiré (12s).".to_string());
            }
            Some(out) if out.cancelled => {
                res.notes.push("Vérification fwupdmgr annulée.".to_string());
            }
            Some(out) if out.exit_code == 2 => {
                // Code 2 = aucune mise à jour firmware disponible sous fwupdmgr
            }
            Some(out) if out.exit_code == 0 => match parse_fwupdmgr_json(&out.stdout) {
                Ok(items) => {
                    res.fwupd_count = items.len();
                    res.updates.extend(items);
                }
                Err(e) => res.notes.push(e),
            },
            Some(out) => {
                res.notes.push(format!(
                    "fwupdmgr get-updates a retourné le code {} ({}).",
                    out.exit_code,
                    out.stderr.trim()
                ));
            }
            None => {
                res.notes.push("Échec d'exécution de fwupdmgr.".to_string());
            }
        }
    }

    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_apt_sim_detects_security_updates() {
        let sample = "Reading package lists...\n\
Inst libspeex1 [1.2.1-1] (1.2.1-2 Ubuntu:24.04/noble-security [amd64])\n\
Inst vim [9.1.0] (9.1.1 Ubuntu:24.04/noble-updates [amd64])\n";
        let list = parse_apt_sim_output(sample);
        assert_eq!(list.len(), 2);
        assert!(list[0].is_security);
        assert!(!list[1].is_security);
    }

    #[test]
    fn parse_fwupdmgr_json_counts_real_releases_only() {
        let sample = r#"{
            "Devices": [
                {
                    "Name": "NVMe SSD",
                    "Version": "1.0.0",
                    "Releases": []
                },
                {
                    "Name": "System Firmware",
                    "Version": "1.10",
                    "Releases": [
                        {
                            "Version": "1.12",
                            "Urgency": 3,
                            "Summary": "Security fix for CVE-2025-0001"
                        }
                    ]
                }
            ]
        }"#;
        let items = parse_fwupdmgr_json(sample).unwrap_or_default();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "System Firmware");
        assert_eq!(items[0].version_info, "1.10 -> 1.12");
        assert!(items[0].is_security);
    }
}
