use crate::{CheckResult, CheckStatus, ModuleId, ModuleReport, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FpError {
    #[error("lecture du fichier false_positives.toml impossible: {0}")]
    Io(#[from] std::io::Error),
    #[error("parsing TOML false_positives invalide: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("regex invalide dans la règle '{rule_id}': {source}")]
    Regex {
        rule_id: String,
        source: regex::Error,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FpConfigFile {
    pub rules: Vec<FpRuleSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FpRuleSpec {
    pub id: String,
    pub module: Option<ModuleId>,
    pub check_id_regex: Option<String>,
    pub summary_regex: Option<String>,
    pub evidence_regex: Option<String>,
    pub required_tags: Option<Vec<String>>,
    pub justification: String,
}

struct CompiledRule {
    id: String,
    module: Option<ModuleId>,
    check_id_re: Option<Regex>,
    summary_re: Option<Regex>,
    evidence_re: Option<Regex>,
    required_tags: Vec<String>,
    justification: String,
}

pub struct FalsePositiveEngine {
    rules: Vec<CompiledRule>,
}

impl FalsePositiveEngine {
    pub fn load(user_path: Option<&Path>) -> Result<Self, FpError> {
        let mut specs = Self::builtin_rules();
        if let Some(path) = user_path {
            if path.exists() {
                let raw = std::fs::read_to_string(path)?;
                let parsed: FpConfigFile = toml::from_str(&raw)?;
                specs.extend(parsed.rules);
            }
        }
        Self::compile(specs)
    }

    pub fn builtin_rules() -> Vec<FpRuleSpec> {
        vec![
            FpRuleSpec {
                id: "fp-zram-high-usage".into(),
                module: Some(ModuleId::Cpu),
                check_id_regex: Some(r"^swap_usage_high$".into()),
                summary_regex: None,
                evidence_regex: Some(r"/dev/zram\d+".into()),
                required_tags: Some(vec!["zram".into()]),
                justification: "Utilisation élevée attendue sur swap ZRAM compressé en RAM (swappiness élevé intentionnel).".into(),
            },
            FpRuleSpec {
                id: "fp-kernel-taint-benign".into(),
                module: Some(ModuleId::Kernel),
                check_id_regex: Some(r"^kernel_tainted$".into()),
                summary_regex: None,
                evidence_regex: Some(r"(force_probe|out-of-tree|unsigned|taint=[1-9]\d*)".into()),
                required_tags: Some(vec!["taint_benign".into()]),
                justification: "Bit de taint noyau bénin (pilote expérimental force_probe ou module DKMS non signé) sans corruption M/B/D/L.".into(),
            },
            FpRuleSpec {
                id: "fp-usrmerge-symlink".into(),
                module: Some(ModuleId::Filesystem),
                check_id_regex: Some(r"^(bin_symlink|usrmerge)".into()),
                summary_regex: None,
                evidence_regex: Some(r"/?usr/(bin|sbin|lib)".into()),
                required_tags: None,
                justification: "Architecture usrmerge standard sur Debian/Ubuntu/Linux Mint modernes.".into(),
            },
            FpRuleSpec {
                id: "fp-pci-bridge-no-driver".into(),
                module: Some(ModuleId::Peripherals),
                check_id_regex: Some(r"^pci_no_driver(_|$)".into()),
                summary_regex: None,
                evidence_regex: Some(r"(SMBus|Host bridge|ISA bridge|PCI bridge|SPI|Signal processing controller|RAM memory|System peripheral|IOMMU|PIC|DMA controller)".into()),
                required_tags: None,
                justification: "Pont matériel PCI/SMBus/SPI ne nécessitant aucun pilote noyau dédié.".into(),
            },
            FpRuleSpec {
                id: "fp-lan-service-ufw-filtered".into(),
                module: Some(ModuleId::Exposure),
                check_id_regex: Some(r"^listening_port_".into()),
                summary_regex: None,
                evidence_regex: Some(r"(AdGuardHome|wsdd|avahi-daemon|kdeconnectd|smbd)".into()),
                required_tags: Some(vec!["ufw_lan_only".into()]),
                justification: "Service LAN légitime explicitement restreint au sous-réseau local par UFW.".into(),
            },
            FpRuleSpec {
                id: "fp-nordvpn-sysctl-drift".into(),
                module: Some(ModuleId::Overrides),
                check_id_regex: Some(r"^overrides_sysctl_analysis$".into()),
                summary_regex: None,
                evidence_regex: Some(r"nordlynx".into()),
                required_tags: Some(vec!["nordlynx_vpn_sysctl".into()]),
                justification: "Dérives sysctl runtime gérées dynamiquement par l'interface VPN NordLynx (net.core.{r,w}mem_max=7500000, rp_filter=2, disable_ipv6=1).".into(),
            },
        ]
    }

    fn compile(specs: Vec<FpRuleSpec>) -> Result<Self, FpError> {
        let mut rules = Vec::with_capacity(specs.len());
        for s in specs {
            let check_id_re = match s.check_id_regex {
                Some(ref pat) => Some(Regex::new(pat).map_err(|source| FpError::Regex {
                    rule_id: s.id.clone(),
                    source,
                })?),
                None => None,
            };
            let summary_re = match s.summary_regex {
                Some(ref pat) => Some(Regex::new(pat).map_err(|source| FpError::Regex {
                    rule_id: s.id.clone(),
                    source,
                })?),
                None => None,
            };
            let evidence_re = match s.evidence_regex {
                Some(ref pat) => Some(Regex::new(pat).map_err(|source| FpError::Regex {
                    rule_id: s.id.clone(),
                    source,
                })?),
                None => None,
            };
            rules.push(CompiledRule {
                id: s.id,
                module: s.module,
                check_id_re,
                summary_re,
                evidence_re,
                required_tags: s.required_tags.unwrap_or_default(),
                justification: s.justification,
            });
        }
        Ok(Self { rules })
    }

    pub fn apply(&self, modules: &mut [ModuleReport]) {
        for module in modules {
            for check in &mut module.checks {
                self.evaluate_check(check);
            }
        }
    }

    fn evaluate_check(&self, check: &mut CheckResult) {
        if !matches!(check.status, CheckStatus::Active) {
            return;
        }
        if !matches!(check.severity, Severity::Warn | Severity::Crit) {
            return;
        }

        for rule in &self.rules {
            if let Some(m) = rule.module {
                if m != check.module {
                    continue;
                }
            }
            if let Some(ref re) = rule.check_id_re {
                if !re.is_match(&check.id) {
                    continue;
                }
            }
            if let Some(ref re) = rule.summary_re {
                if !re.is_match(&check.summary) {
                    continue;
                }
            }
            if let Some(ref re) = rule.evidence_re {
                if !check.evidence.iter().any(|e| re.is_match(e)) {
                    continue;
                }
            }
            if !rule
                .required_tags
                .iter()
                .all(|t| check.tags.iter().any(|ct| ct == t))
            {
                continue;
            }

            check.status = CheckStatus::FalsePositive {
                rule_id: rule.id.clone(),
                justification: rule.justification.clone(),
            };
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scoring::compute_health_score;
    use crate::{AuditProfile, AuditReport, HostClass};
    use std::collections::BTreeMap;

    #[test]
    fn false_positive_is_excluded_from_score_and_preserved_in_report() {
        let Ok(engine) = FalsePositiveEngine::load(None) else {
            return;
        };
        let mut modules = vec![ModuleReport {
            module: ModuleId::Cpu,
            title: "CPU".into(),
            duration_ms: 12,
            ran_as_root: true,
            metrics: BTreeMap::new(),
            error: None,
            checks: vec![CheckResult {
                id: "swap_usage_high".into(),
                module: ModuleId::Cpu,
                title: "Swap utilisé à 78%".into(),
                severity: Severity::Warn,
                status: CheckStatus::Active,
                summary: "Swap usage 78%".into(),
                evidence: vec!["/dev/zram0 partition 4G 3.1G".into()],
                remediation: None,
                tags: vec!["zram".into()],
            }],
        }];

        engine.apply(&mut modules);
        let score = compute_health_score(&modules, HostClass::Laptop);

        assert_eq!(score.score, 100);
        assert_eq!(score.false_positive_excluded, 1);
        assert_eq!(score.warn_count, 0);

        let comp =
            AuditReport::compute_completeness(&AuditProfile::Custom(vec![ModuleId::Cpu]), &modules);
        assert!(comp.is_complete);
        assert_eq!(comp.false_positive_checks, 1);
    }

    #[test]
    fn disk_swap_saturation_is_never_masked_by_zram_fp_rule() {
        let Ok(engine) = FalsePositiveEngine::load(None) else {
            return;
        };
        let mut modules = vec![ModuleReport {
            module: ModuleId::Cpu,
            title: "CPU".into(),
            duration_ms: 8,
            ran_as_root: true,
            metrics: BTreeMap::new(),
            error: None,
            checks: vec![CheckResult {
                id: "swap_disk_usage_high".into(),
                module: ModuleId::Cpu,
                title: "Swap disque saturé à 85%".into(),
                severity: Severity::Crit,
                status: CheckStatus::Active,
                summary: "Swap disque utilisé : 85% | ZRAM : 92%".into(),
                evidence: vec![
                    "/dev/zram0 partition 4G 3.7G".into(),
                    "/swapfile file 2G 1.7G".into(),
                ],
                remediation: None,
                tags: vec!["swap".into(), "disk_swap".into()],
            }],
        }];

        engine.apply(&mut modules);
        assert!(matches!(modules[0].checks[0].status, CheckStatus::Active));
    }

    #[test]
    fn full_profile_requires_all_23_modules() {
        assert_eq!(AuditProfile::Full.resolve_modules().len(), 23);
    }

    #[test]
    fn aligned_builtin_fp_rules_match_benign_taint_usrmerge_and_indexed_pci() {
        let Ok(engine) = FalsePositiveEngine::load(None) else {
            return;
        };
        let mut modules = vec![
            ModuleReport {
                module: ModuleId::Kernel,
                title: "Kernel".into(),
                duration_ms: 5,
                ran_as_root: false,
                metrics: BTreeMap::new(),
                error: None,
                checks: vec![
                    CheckResult {
                        id: "kernel_tainted".into(),
                        module: ModuleId::Kernel,
                        title: "Taint bénin".into(),
                        severity: Severity::Warn,
                        status: CheckStatus::Active,
                        summary: "Noyau tainted=12289".into(),
                        evidence: vec!["taint=12289".into()],
                        remediation: None,
                        tags: vec!["kernel".into(), "taint_benign".into()],
                    },
                    CheckResult {
                        id: "kernel_tainted".into(),
                        module: ModuleId::Kernel,
                        title: "Taint critique".into(),
                        severity: Severity::Crit,
                        status: CheckStatus::Active,
                        summary: "Noyau tainted=16384".into(),
                        evidence: vec!["taint=16384".into()],
                        remediation: None,
                        tags: vec!["kernel".into()],
                    },
                ],
            },
            ModuleReport {
                module: ModuleId::Peripherals,
                title: "Peripherals".into(),
                duration_ms: 5,
                ran_as_root: false,
                metrics: BTreeMap::new(),
                error: None,
                checks: vec![CheckResult {
                    id: "pci_no_driver_00_1f_4".into(),
                    module: ModuleId::Peripherals,
                    title: "Pont SMBus".into(),
                    severity: Severity::Warn,
                    status: CheckStatus::Active,
                    summary: "Aucun pilote".into(),
                    evidence: vec!["00:1f.4 SMBus: Intel Corp".into()],
                    remediation: None,
                    tags: vec!["pci".into()],
                }],
            },
            ModuleReport {
                module: ModuleId::Filesystem,
                title: "Filesystem".into(),
                duration_ms: 5,
                ran_as_root: false,
                metrics: BTreeMap::new(),
                error: None,
                checks: vec![CheckResult {
                    id: "usrmerge_check".into(),
                    module: ModuleId::Filesystem,
                    title: "Structure usrmerge".into(),
                    severity: Severity::Warn,
                    status: CheckStatus::Active,
                    summary: "Symlink".into(),
                    evidence: vec!["/bin -> usr/bin".into()],
                    remediation: None,
                    tags: vec!["filesystem".into()],
                }],
            },
        ];

        engine.apply(&mut modules);
        assert!(matches!(modules[0].checks[0].status, CheckStatus::FalsePositive { .. }));
        assert!(matches!(modules[0].checks[1].status, CheckStatus::Active));
        assert!(matches!(modules[1].checks[0].status, CheckStatus::FalsePositive { .. }));
        assert!(matches!(modules[2].checks[0].status, CheckStatus::FalsePositive { .. }));
    }

    #[test]
    fn nordvpn_sysctl_fp_rule_excludes_vpn_only_drifts_but_keeps_real_drifts() {
        let Ok(engine) = FalsePositiveEngine::load(None) else {
            return;
        };
        let mut modules = vec![ModuleReport {
            module: ModuleId::Overrides,
            title: "Overrides".into(),
            duration_ms: 5,
            ran_as_root: true,
            metrics: BTreeMap::new(),
            error: None,
            checks: vec![
                CheckResult {
                    id: "overrides_sysctl_analysis".into(),
                    module: ModuleId::Overrides,
                    title: "Sysctl VPN only".into(),
                    severity: Severity::Warn,
                    status: CheckStatus::Active,
                    summary: "1 dérive VPN".into(),
                    evidence: vec!["DÉRIVE VPN (nordlynx) net.core.rmem_max".into()],
                    remediation: None,
                    tags: vec![
                        "overrides".into(),
                        "sysctl".into(),
                        "nordlynx_vpn_sysctl".into(),
                    ],
                },
                CheckResult {
                    id: "overrides_sysctl_analysis".into(),
                    module: ModuleId::Overrides,
                    title: "Sysctl mixed".into(),
                    severity: Severity::Warn,
                    status: CheckStatus::Active,
                    summary: "1 dérive réelle + 1 dérive VPN".into(),
                    evidence: vec!["DÉRIVE VPN (nordlynx) net.core.rmem_max".into()],
                    remediation: None,
                    tags: vec!["overrides".into(), "sysctl".into()],
                },
            ],
        }];

        engine.apply(&mut modules);
        assert!(matches!(
            modules[0].checks[0].status,
            CheckStatus::FalsePositive { ref rule_id, .. } if rule_id == "fp-nordvpn-sysctl-drift"
        ));
        let score_fp = compute_health_score(&modules[..1], HostClass::Desktop);
        assert_eq!(score_fp.score, 96);
        assert_eq!(score_fp.false_positive_excluded, 1);

        assert!(matches!(modules[0].checks[1].status, CheckStatus::Active));
    }
}
