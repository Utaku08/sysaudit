use crate::cmd::{self, CmdOutput};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use sysaudit_protocol::{AuditProfile, SessionEnv};

const POWER_DAEMONS: [&str; 3] = ["tlp", "thermald", "power-profiles-daemon"];

/// Contexte partagé d'un audit : mutualise les commandes et fichiers système lus par
/// plusieurs modules en parallèle (`OnceLock`), propage le mode rapide (`Quick`) et
/// porte le drapeau d'annulation coopérative (`AtomicBool`).
pub struct AuditContext {
    pub profile: AuditProfile,
    pub session_env: Option<SessionEnv>,
    pub fast_mode: bool,
    pub ran_as_root: bool,
    cancel: Arc<AtomicBool>,

    lspci_nnk_cache: OnceLock<Option<String>>,
    kernel_journal_cache: OnceLock<Option<String>>,
    proc_swaps_cache: OnceLock<String>,
    resolv_conf_cache: OnceLock<String>,
    kernel_release_cache: OnceLock<String>,
    cpu_epp_dominant_cache: OnceLock<Option<String>>,
    power_daemons_active_cache: OnceLock<Option<Vec<String>>>,
    proc_mounts_cache: OnceLock<String>,
}

impl AuditContext {
    pub fn new(
        profile: AuditProfile,
        session_env: Option<SessionEnv>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        let fast_mode = profile.is_fast_mode();
        Self {
            profile,
            session_env,
            fast_mode,
            ran_as_root: cmd::is_root(),
            cancel,
            lspci_nnk_cache: OnceLock::new(),
            kernel_journal_cache: OnceLock::new(),
            proc_swaps_cache: OnceLock::new(),
            resolv_conf_cache: OnceLock::new(),
            kernel_release_cache: OnceLock::new(),
            cpu_epp_dominant_cache: OnceLock::new(),
            power_daemons_active_cache: OnceLock::new(),
            proc_mounts_cache: OnceLock::new(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    pub fn cancel_flag(&self) -> &AtomicBool {
        &self.cancel
    }

    pub fn run_cmd(&self, program: &str, args: &[&str], timeout_secs: u64) -> Option<CmdOutput> {
        cmd::run_cmd_with_cancel(program, args, &[], timeout_secs, Some(&self.cancel))
    }

    pub fn run_cmd_with_env(
        &self,
        program: &str,
        args: &[&str],
        extra_env: &[(&str, &str)],
        timeout_secs: u64,
    ) -> Option<CmdOutput> {
        cmd::run_cmd_with_cancel(program, args, extra_env, timeout_secs, Some(&self.cancel))
    }

    /// Sortie mutualisée de `lspci -nnk` (exécutée au plus 1 fois par audit).
    pub fn lspci_nnk(&self) -> Option<&str> {
        self.lspci_nnk_cache
            .get_or_init(|| {
                if !cmd::command_exists("lspci") {
                    return None;
                }
                self.run_cmd("lspci", &["-nnk"], 5)
                    .filter(|o| !o.timed_out && !o.cancelled && o.exit_code == 0)
                    .map(|o| o.stdout)
            })
            .as_deref()
    }

    /// Buffer noyau du boot courant mutualisé (`journalctl -k -b -n 2000`, ou 400 en mode Quick).
    pub fn kernel_journal(&self) -> Option<&str> {
        self.kernel_journal_cache
            .get_or_init(|| {
                if !cmd::command_exists("journalctl") {
                    return None;
                }
                let lines_arg = if self.fast_mode { "400" } else { "2000" };
                self.run_cmd("journalctl", &["-k", "-b", "--no-pager", "-n", lines_arg], 5)
                    .filter(|o| {
                        !o.timed_out
                            && !o.cancelled
                            && o.exit_code == 0
                            && !(o.stdout.trim().is_empty() && !o.stderr.trim().is_empty())
                    })
                    .map(|o| o.stdout)
            })
            .as_deref()
    }

    /// Contenu mutualisé de `/proc/swaps`.
    pub fn proc_swaps(&self) -> &str {
        self.proc_swaps_cache
            .get_or_init(|| fs::read_to_string("/proc/swaps").unwrap_or_default())
            .as_str()
    }

    /// Contenu mutualisé de `/etc/resolv.conf`.
    pub fn resolv_conf(&self) -> &str {
        self.resolv_conf_cache
            .get_or_init(|| fs::read_to_string("/etc/resolv.conf").unwrap_or_default())
            .as_str()
    }

    /// Version noyau active (`/proc/sys/kernel/osrelease`) mutualisée.
    pub fn kernel_release(&self) -> &str {
        self.kernel_release_cache
            .get_or_init(|| cmd::read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_default())
            .as_str()
    }

    /// EPP CPU dominant par vote majoritaire (`argmax`) sur `/sys/devices/system/cpu/cpufreq/policy*`.
    pub(crate) fn cpu_epp_dominant(&self) -> Option<&str> {
        self.cpu_epp_dominant_cache
            .get_or_init(|| {
                read_dominant_epp_from_dir(Path::new("/sys/devices/system/cpu/cpufreq"))
            })
            .as_deref()
    }

    /// Démons de gestion d'énergie actifs (`tlp`, `thermald`, `power-profiles-daemon`).
    pub(crate) fn power_daemons_active(&self) -> Option<&[String]> {
        self.power_daemons_active_cache
            .get_or_init(|| {
                if !cmd::command_exists("systemctl") {
                    return None;
                }
                self.run_cmd(
                    "systemctl",
                    &["is-active", "tlp", "thermald", "power-profiles-daemon"],
                    3,
                )
                .filter(|o| !o.timed_out && !o.cancelled)
                .and_then(|o| parse_power_daemons_active(&o.stdout))
            })
            .as_deref()
    }

    /// Contenu mutualisé de `/proc/mounts`.
    pub(crate) fn proc_mounts(&self) -> &str {
        self.proc_mounts_cache
            .get_or_init(|| fs::read_to_string("/proc/mounts").unwrap_or_default())
            .as_str()
    }
}

pub(crate) fn dominant_epp_from_samples(samples: &[&str]) -> Option<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for &s in samples {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            *counts.entry(trimmed).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .max_by(|(ka, va), (kb, vb)| va.cmp(vb).then_with(|| kb.cmp(ka)))
        .map(|(k, _)| k.to_string())
}

fn read_dominant_epp_from_dir(cpufreq_dir: &Path) -> Option<String> {
    let rd = fs::read_dir(cpufreq_dir).ok()?;
    let mut raw_values = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("policy") {
            if let Some(val) = cmd::read_trimmed(entry.path().join("energy_performance_preference"))
            {
                if !val.is_empty() {
                    raw_values.push(val);
                }
            }
        }
    }
    let refs: Vec<&str> = raw_values.iter().map(String::as_str).collect();
    dominant_epp_from_samples(&refs)
}

pub(crate) fn parse_power_daemons_active(stdout: &str) -> Option<Vec<String>> {
    let states: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if states.len() != POWER_DAEMONS.len() {
        return None;
    }
    let active = POWER_DAEMONS
        .iter()
        .zip(states)
        .filter_map(|(&daemon, state)| {
            if state == "active" {
                Some(daemon.to_string())
            } else {
                None
            }
        })
        .collect();
    Some(active)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_caches_kernel_release_and_tracks_fast_mode_and_cancel() {
        let cancel = Arc::new(AtomicBool::new(false));
        let ctx = AuditContext::new(AuditProfile::Quick, None, Arc::clone(&cancel));
        assert!(ctx.fast_mode);
        assert!(!ctx.is_cancelled());
        let k1 = ctx.kernel_release();
        let k2 = ctx.kernel_release();
        assert_eq!(k1, k2);
        assert!(!k1.is_empty());

        cancel.store(true, Ordering::SeqCst);
        assert!(ctx.is_cancelled());
    }

    #[test]
    fn dominant_epp_from_samples_uses_majority_and_alphabetical_tiebreak() {
        assert_eq!(dominant_epp_from_samples(&[]), None);
        assert_eq!(
            dominant_epp_from_samples(&["balance_performance", "power", "balance_performance"]),
            Some("balance_performance".to_string())
        );
        assert_eq!(
            dominant_epp_from_samples(&["power", "balance_power"]),
            Some("balance_power".to_string())
        );
    }

    #[test]
    fn parse_power_daemons_active_handles_mixed_inactive_and_truncated() {
        assert_eq!(
            parse_power_daemons_active("inactive\nactive\ninactive\n"),
            Some(vec!["thermald".to_string()])
        );
        assert_eq!(
            parse_power_daemons_active("inactive\ninactive\ninactive\n"),
            Some(Vec::new())
        );
        assert_eq!(parse_power_daemons_active(""), None);
        assert_eq!(parse_power_daemons_active("active\ninactive\n"), None);
    }
}
