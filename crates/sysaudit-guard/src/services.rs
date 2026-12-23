use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use sysaudit_core::cmd;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceRisk {
    Safe,
    Caution,
    Critical,
}

impl ServiceRisk {
    pub fn label(self) -> &'static str {
        match self {
            Self::Safe => "SÛR",
            Self::Caution => "PRUDENCE",
            Self::Critical => "CRITIQUE",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceEntry {
    pub unit: String,
    pub active_state: String,
    pub sub_state: String,
    pub unit_file_state: String,
    pub description: String,
    pub risk: ServiceRisk,
}

const CRITICAL_PREFIXES: &[&str] = &[
    "systemd-",
    "dbus",
    "networkmanager",
    "networking",
    "ufw",
    "nftables",
    "iptables",
    "firewalld",
    "polkit",
    "gdm",
    "lightdm",
    "sddm",
    "display-manager",
    "ssh",
    "adguardhome",
    "auditd",
    "apparmor",
    "udev",
    "elogind",
    "seatd",
    "cron",
    "rsyslog",
    "getty@",
    "user@",
    "wpa_supplicant",
    "sysaudit-privd",
    "lvm2-",
    "udisks2",
    "dm-event",
    "cryptsetup",
    "mdmonitor",
    "zfs-",
];

const CAUTION_PREFIXES: &[&str] = &[
    "bluetooth",
    "cups",
    "avahi-daemon",
    "modemmanager",
    "libvirt",
    "virt",
    "docker",
    "containerd",
    "podman",
    "syncthing",
    "fwupd",
    "snapd",
    "flatpak",
    "tailscaled",
    "nordvpnd",
    "openvpn",
    "wg-quick",
    "pipewire",
    "wireplumber",
    "thermald",
    "tlp",
    "power-profiles-daemon",
    "acer-instant-fan",
    "smbd",
    "nmbd",
    "nfs-",
];

pub fn classify_service_risk(unit: &str) -> ServiceRisk {
    let lower = unit.to_ascii_lowercase();
    if CRITICAL_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return ServiceRisk::Critical;
    }
    if CAUTION_PREFIXES.iter().any(|p| lower.starts_with(p)) {
        return ServiceRisk::Caution;
    }
    ServiceRisk::Safe
}

fn is_template_unit(unit: &str) -> bool {
    unit.ends_with("@.service")
}

/// Analyse la sortie de `systemctl list-unit-files` et `systemctl list-units`,
/// en conservant les unités instanciées (`foo@bar.service`) et en filtrant les fantômes `not-found`.
pub fn parse_systemd_services_output(
    unit_files_stdout: &str,
    units_stdout: &str,
) -> Vec<ServiceEntry> {
    let mut file_states: BTreeMap<String, String> = BTreeMap::new();
    let mut template_states: BTreeMap<String, String> = BTreeMap::new();

    for line in unit_files_stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 2 {
            if is_template_unit(cols[0]) {
                template_states.insert(cols[0].to_string(), cols[1].to_string());
            } else {
                file_states.insert(cols[0].to_string(), cols[1].to_string());
            }
        }
    }

    let mut entries: BTreeMap<String, ServiceEntry> = BTreeMap::new();
    for line in units_stdout.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let unit = cols[0].to_string();
        if is_template_unit(&unit) || cols[1] == "not-found" {
            continue;
        }
        let active_state = cols[2].to_string();
        let sub_state = cols[3].to_string();
        let description = if cols.len() > 4 {
            cols[4..].join(" ")
        } else {
            String::new()
        };
        let unit_file_state = file_states
            .get(&unit)
            .cloned()
            .or_else(|| {
                unit.split_once('@')
                    .and_then(|(prefix, _)| template_states.get(&format!("{}@.service", prefix)))
                    .cloned()
            })
            .unwrap_or_else(|| "static".to_string());
        let risk = classify_service_risk(&unit);
        entries.insert(
            unit.clone(),
            ServiceEntry {
                unit,
                active_state,
                sub_state,
                unit_file_state,
                description,
                risk,
            },
        );
    }

    // Ajoute les services présents dans list-unit-files mais non chargés en mémoire
    for (unit, state) in file_states {
        entries.entry(unit.clone()).or_insert_with(|| {
            let risk = classify_service_risk(&unit);
            ServiceEntry {
                unit,
                active_state: "inactive".to_string(),
                sub_state: "dead".to_string(),
                unit_file_state: state,
                description: String::new(),
                risk,
            }
        });
    }

    let mut list: Vec<ServiceEntry> = entries.into_values().collect();
    list.sort_by(|a, b| {
        let a_active = a.active_state != "active";
        let b_active = b.active_state != "active";
        a_active
            .cmp(&b_active)
            .then_with(|| a.risk.cmp(&b.risk))
            .then_with(|| a.unit.cmp(&b.unit))
    });
    list
}

/// Liste les services systemd en lecture seule avec état actif, état de démarrage et niveau de risque.
pub fn list_systemd_services() -> Vec<ServiceEntry> {
    let unit_files_stdout = cmd::run_cmd(
        "systemctl",
        &["list-unit-files", "--type=service", "--no-pager", "--no-legend"],
        5,
    )
    .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
    .map(|o| o.stdout)
    .unwrap_or_default();

    let units_stdout = cmd::run_cmd(
        "systemctl",
        &[
            "list-units",
            "--type=service",
            "--all",
            "--no-pager",
            "--no-legend",
            "--plain",
        ],
        5,
    )
    .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
    .map(|o| o.stdout)
    .unwrap_or_default();

    parse_systemd_services_output(&unit_files_stdout, &units_stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_risk_classification_protects_core_daemons() {
        assert_eq!(classify_service_risk("NetworkManager.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("AdGuardHome.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("ufw.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("sysaudit-privd.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("firewalld.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("lvm2-monitor.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("udisks2.service"), ServiceRisk::Critical);
        assert_eq!(classify_service_risk("wg-quick@wg0.service"), ServiceRisk::Caution);
        assert_eq!(classify_service_risk("bluetooth.service"), ServiceRisk::Caution);
        assert_eq!(classify_service_risk("apport.service"), ServiceRisk::Safe);
    }

    #[test]
    fn parse_services_retains_instantiated_units_and_skips_not_found() {
        let unit_files = "\
wg-quick@.service disabled
cups.service enabled
";
        let units = "\
wg-quick@wg0.service loaded active exited WireGuard via wg-quick(8) for wg0
phantom.service not-found inactive dead phantom.service
";
        let list = parse_systemd_services_output(unit_files, units);
        assert!(list
            .iter()
            .any(|e| e.unit == "wg-quick@wg0.service" && e.unit_file_state == "disabled"));
        assert!(!list.iter().any(|e| e.unit == "wg-quick@.service"));
        assert!(!list.iter().any(|e| e.unit == "phantom.service"));
    }
}
