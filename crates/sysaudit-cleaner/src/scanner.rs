use crate::rules::{
    build_all_rules_with_toml, filter_non_excluded_paths, is_excluded, is_rule_excluded,
    CleanerCategory, CleanupRule, RuleActionKind,
};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use sysaudit_protocol::PrivAction;
use walkdir::WalkDir;

const MAX_REPORT_DETAILS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScannedRule {
    pub id: String,
    pub name: String,
    pub category: CleanerCategory,
    pub description: String,
    pub action: RuleActionKind,
    pub requires_root: bool,
    pub selected: bool,
    #[serde(default)]
    pub file_regex: Option<String>,
    #[serde(default)]
    pub from_toml: bool,
    pub bytes_found: u64,
    pub files_found: usize,
    pub existing_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct CleanerScanResult {
    pub items: Vec<ScannedRule>,
    pub total_bytes: u64,
    pub total_files: usize,
    pub toml_rules_loaded: usize,
    pub duration_ms: u64,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct UserCleanReport {
    pub bytes_freed: u64,
    pub items_deleted: usize,
    pub details: Vec<String>,
    pub errors: Vec<String>,
    pub cancelled: bool,
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn compile_optional_regex(file_regex: Option<&str>) -> Result<Option<Regex>, String> {
    match file_regex {
        None => Ok(None),
        Some(pat) => Regex::new(pat)
            .map(Some)
            .map_err(|e| format!("Regex invalide '{}': {}", pat, e)),
    }
}

fn push_detail_capped(details: &mut Vec<String>, msg: String) {
    if details.len() < MAX_REPORT_DETAILS {
        details.push(msg);
    }
}

fn matches_file_filter(path: &Path, filter: Option<&Regex>) -> bool {
    let Some(re) = filter else {
        return true;
    };
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy())
        .unwrap_or_default();
    re.is_match(&fname)
}

fn resolve_safe_user_target_in_home(path: &Path, home: &Path) -> Option<PathBuf> {
    if !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
        || !path.starts_with(home)
        || path == home
    {
        return None;
    }

    let mut cur: Option<&Path> = Some(path);
    while let Some(anc) = cur {
        if anc == home || !anc.starts_with(home) {
            break;
        }
        let meta = fs::symlink_metadata(anc).ok()?;
        if meta.file_type().is_symlink() {
            return None;
        }
        cur = anc.parent();
    }

    let canon_home = fs::canonicalize(home).ok()?;
    let canon_target = fs::canonicalize(path).ok()?;
    if !canon_target.starts_with(&canon_home) || canon_target == canon_home {
        return None;
    }
    Some(canon_target)
}

fn resolve_safe_user_target(path: &Path) -> Option<PathBuf> {
    let home = std::env::var("HOME").ok()?;
    let trimmed = home.trim();
    if trimmed.is_empty() {
        return None;
    }
    let home_path = Path::new(trimmed);
    if !home_path.is_absolute() {
        return None;
    }
    resolve_safe_user_target_in_home(path, home_path)
}

fn measure_path(
    path: &Path,
    action: RuleActionKind,
    exclusions: &[String],
    filter: Option<&Regex>,
    cancel: Option<&AtomicBool>,
) -> (u64, usize) {
    if is_cancelled(cancel) || is_excluded(path, exclusions) {
        return (0, 0);
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0);
    };
    if meta.file_type().is_symlink() {
        return (0, 0);
    }
    if meta.file_type().is_file() {
        if action == RuleActionKind::UserRemoveContents {
            return (0, 0);
        }
        return if matches_file_filter(path, filter) {
            (meta.len(), 1)
        } else {
            (0, 0)
        };
    }
    if !meta.file_type().is_dir() || action == RuleActionKind::UserRemoveFile {
        return (0, 0);
    }

    let mut total_bytes = 0u64;
    let mut total_files = 0usize;
    let walker = WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| !is_excluded(e.path(), exclusions));

    for entry_res in walker {
        if is_cancelled(cancel) {
            break;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let p = entry.path();
        if entry.file_type().is_file() && matches_file_filter(p, filter) {
            if let Ok(m) = entry.metadata() {
                total_bytes = total_bytes.saturating_add(m.len());
                total_files = total_files.saturating_add(1);
            }
        }
    }
    (total_bytes, total_files)
}

struct PreparedRule {
    rule: CleanupRule,
    targets: Vec<(PathBuf, PathBuf, bool)>,
}

fn scan_catalog_with_cancel(
    catalog: Vec<CleanupRule>,
    toml_rules_loaded: usize,
    exclusions: &[String],
    cancel: Option<&AtomicBool>,
) -> CleanerScanResult {
    let start = Instant::now();
    if is_cancelled(cancel) {
        return CleanerScanResult {
            items: Vec::new(),
            total_bytes: 0,
            total_files: 0,
            toml_rules_loaded,
            duration_ms: 0,
            cancelled: true,
        };
    }

    let mut active_rules: Vec<PreparedRule> = Vec::with_capacity(catalog.len());
    for rule in catalog {
        if is_cancelled(cancel) {
            let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            return CleanerScanResult {
                items: Vec::new(),
                total_bytes: 0,
                total_files: 0,
                toml_rules_loaded,
                duration_ms,
                cancelled: true,
            };
        }
        if is_rule_excluded(&rule.id, &rule.name, &rule.paths, exclusions) {
            continue;
        }
        if compile_optional_regex(rule.file_regex.as_deref()).is_err() {
            continue;
        }
        let filtered_paths = filter_non_excluded_paths(&rule.paths, exclusions);
        let mut targets = Vec::new();
        let mut seen_in_rule: HashSet<PathBuf> = HashSet::new();
        for p in filtered_paths {
            if rule.requires_root {
                let (keep, is_dir) = match fs::symlink_metadata(&p) {
                    Ok(meta) => (true, meta.file_type().is_dir()),
                    Err(e) if e.kind() == ErrorKind::PermissionDenied => (true, true),
                    Err(_) => (false, false),
                };
                if !keep {
                    continue;
                }
                let dedup_key = fs::canonicalize(&p).unwrap_or_else(|_| p.clone());
                if seen_in_rule.insert(dedup_key.clone()) {
                    targets.push((p, dedup_key, is_dir));
                }
            } else if let Some(canon) = resolve_safe_user_target(&p) {
                let is_dir = fs::symlink_metadata(&canon).is_ok_and(|m| m.file_type().is_dir());
                if seen_in_rule.insert(canon.clone()) {
                    targets.push((p, canon, is_dir));
                }
            }
        }
        if !targets.is_empty() {
            active_rules.push(PreparedRule { rule, targets });
        }
    }

    let mut unfiltered_entries: Vec<(usize, usize, PathBuf, bool)> = Vec::new();
    let mut drop_flags: Vec<Vec<bool>> = active_rules
        .iter()
        .map(|pr| vec![false; pr.targets.len()])
        .collect();

    for (r_idx, pr) in active_rules.iter().enumerate() {
        if pr.rule.file_regex.is_none() {
            for (t_idx, (_, key, is_dir)) in pr.targets.iter().enumerate() {
                unfiltered_entries.push((r_idx, t_idx, key.clone(), *is_dir));
            }
        }
    }

    unfiltered_entries.sort_by_key(|(r_idx, t_idx, key, _)| {
        (key.components().count(), *r_idx, *t_idx)
    });

    let mut claimed_dirs: Vec<PathBuf> = Vec::new();
    let mut claimed_files: HashSet<PathBuf> = HashSet::new();
    for (r_idx, t_idx, key, is_dir) in unfiltered_entries {
        let covered = claimed_dirs.iter().any(|d| key.starts_with(d)) || claimed_files.contains(&key);
        if covered {
            drop_flags[r_idx][t_idx] = true;
        } else if is_dir {
            claimed_dirs.push(key);
        } else {
            claimed_files.insert(key);
        }
    }

    let mut claimed_filtered: HashSet<(PathBuf, String)> = HashSet::new();
    for (r_idx, pr) in active_rules.iter().enumerate() {
        let Some(ref rx) = pr.rule.file_regex else {
            continue;
        };
        for (t_idx, (_, key, _)) in pr.targets.iter().enumerate() {
            let covered = claimed_dirs.iter().any(|d| key.starts_with(d))
                || claimed_files.contains(key)
                || !claimed_filtered.insert((key.clone(), rx.clone()));
            if covered {
                drop_flags[r_idx][t_idx] = true;
            }
        }
    }

    for (r_idx, pr) in active_rules.iter_mut().enumerate() {
        let drops = &drop_flags[r_idx];
        let mut idx = 0usize;
        pr.targets.retain(|_| {
            let keep = !drops[idx];
            idx = idx.saturating_add(1);
            keep
        });
    }

    let mut items: Vec<ScannedRule> = active_rules
        .par_iter()
        .filter_map(|pr| {
            if is_cancelled(cancel) || pr.targets.is_empty() {
                return None;
            }
            let Ok(compiled_re) = compile_optional_regex(pr.rule.file_regex.as_deref()) else {
                return None;
            };
            let mut bytes_found = 0u64;
            let mut files_found = 0usize;
            let mut existing_paths = Vec::new();

            for (raw_path, _, _) in &pr.targets {
                if is_cancelled(cancel) {
                    return None;
                }
                let (b, f) = measure_path(
                    raw_path,
                    pr.rule.action,
                    exclusions,
                    compiled_re.as_ref(),
                    cancel,
                );
                if pr.rule.requires_root || b > 0 || f > 0 {
                    bytes_found = bytes_found.saturating_add(b);
                    files_found = files_found.saturating_add(f);
                    existing_paths.push(raw_path.clone());
                }
            }

            if existing_paths.is_empty() {
                return None;
            }

            Some(ScannedRule {
                id: pr.rule.id.clone(),
                name: pr.rule.name.clone(),
                category: pr.rule.category,
                description: pr.rule.description.clone(),
                action: pr.rule.action,
                requires_root: pr.rule.requires_root,
                selected: pr.rule.default_selected,
                file_regex: pr.rule.file_regex.clone(),
                from_toml: pr.rule.from_toml,
                bytes_found,
                files_found,
                existing_paths,
            })
        })
        .collect();

    items.sort_by(|a, b| {
        a.category
            .cmp(&b.category)
            .then_with(|| b.bytes_found.cmp(&a.bytes_found))
    });

    let total_bytes = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.bytes_found));
    let total_files = items
        .iter()
        .fold(0usize, |acc, i| acc.saturating_add(i.files_found));
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);

    CleanerScanResult {
        items,
        total_bytes,
        total_files,
        toml_rules_loaded,
        duration_ms,
        cancelled: is_cancelled(cancel),
    }
}

/// Scanne en lecture seule (parallèle Rayon) les 90+ règles compilées + règles TOML externes.
pub fn scan_all(exclusions: &[String]) -> CleanerScanResult {
    scan_all_with_cancel(exclusions, None)
}

/// Scanne en lecture seule avec prise en charge d'un drapeau d'annulation coopératif.
pub fn scan_all_with_cancel(
    exclusions: &[String],
    cancel: Option<&AtomicBool>,
) -> CleanerScanResult {
    let (catalog, toml_rules_loaded) = build_all_rules_with_toml();
    scan_catalog_with_cancel(catalog, toml_rules_loaded, exclusions, cancel)
}

/// Nettoie uniquement les règles espace utilisateur sélectionnées (mode simulation ou réel).
pub fn clean_user_rules(
    items: &[ScannedRule],
    exclusions: &[String],
    dry_run: bool,
) -> UserCleanReport {
    clean_user_rules_with_cancel(items, exclusions, dry_run, None)
}

/// Nettoie les règles espace utilisateur sélectionnées avec annulation coopérative.
pub fn clean_user_rules_with_cancel(
    items: &[ScannedRule],
    exclusions: &[String],
    dry_run: bool,
    cancel: Option<&AtomicBool>,
) -> UserCleanReport {
    let mut report = UserCleanReport::default();

    for item in items.iter().filter(|i| i.selected && !i.requires_root) {
        if is_cancelled(cancel) {
            report.cancelled = true;
            break;
        }
        if is_rule_excluded(&item.id, &item.name, &item.existing_paths, exclusions) {
            continue;
        }
        let compiled_re = match compile_optional_regex(item.file_regex.as_deref()) {
            Ok(re) => re,
            Err(err) => {
                report.errors.push(format!(
                    "Règle '{}' ignorée ({})",
                    item.id, err
                ));
                continue;
            }
        };

        for target in &item.existing_paths {
            if is_cancelled(cancel) {
                report.cancelled = true;
                break;
            }
            if is_excluded(target, exclusions) {
                continue;
            }
            match fs::symlink_metadata(target) {
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => {
                    report
                        .errors
                        .push(format!("Impossible d'inspecter {} : {}", target.display(), e));
                    continue;
                }
            }
            let Some(canon_target) = resolve_safe_user_target(target) else {
                report.errors.push(format!(
                    "Chemin ignoré (sécurité/lien symbolique) : {}",
                    target.display()
                ));
                continue;
            };

            match item.action {
                RuleActionKind::UserRemoveFile => {
                    let Ok(meta) = fs::symlink_metadata(&canon_target) else {
                        continue;
                    };
                    if !meta.file_type().is_file() {
                        report.errors.push(format!(
                            "Chemin ignoré (fichier régulier attendu) : {}",
                            canon_target.display()
                        ));
                        continue;
                    }
                    if !matches_file_filter(&canon_target, compiled_re.as_ref()) {
                        continue;
                    }
                    let sz = meta.len();
                    if dry_run {
                        report.bytes_freed = report.bytes_freed.saturating_add(sz);
                        report.items_deleted = report.items_deleted.saturating_add(1);
                        push_detail_capped(
                            &mut report.details,
                            format!("[SIMULATION] Fichier : {} ({} o)", canon_target.display(), sz),
                        );
                    } else {
                        match fs::remove_file(&canon_target) {
                            Ok(()) => {
                                report.bytes_freed = report.bytes_freed.saturating_add(sz);
                                report.items_deleted = report.items_deleted.saturating_add(1);
                                push_detail_capped(
                                    &mut report.details,
                                    format!("Supprimé : {}", canon_target.display()),
                                );
                            }
                            Err(e) => report
                                .errors
                                .push(format!("Échec {} : {}", canon_target.display(), e)),
                        }
                    }
                }
                RuleActionKind::UserRemoveContents => {
                    let Ok(meta) = fs::symlink_metadata(&canon_target) else {
                        continue;
                    };
                    if !meta.file_type().is_dir() {
                        report.errors.push(format!(
                            "Chemin ignoré (répertoire attendu) : {}",
                            canon_target.display()
                        ));
                        continue;
                    }
                    clean_directory_contents(
                        &canon_target,
                        exclusions,
                        compiled_re.as_ref(),
                        dry_run,
                        cancel,
                        &mut report,
                    );
                }
                _ => {}
            }
        }
        if report.cancelled {
            break;
        }
    }

    report
}

fn clean_directory_contents(
    dir: &Path,
    exclusions: &[String],
    filter: Option<&Regex>,
    dry_run: bool,
    cancel: Option<&AtomicBool>,
    report: &mut UserCleanReport,
) {
    if let Some(re) = filter {
        let walker = WalkDir::new(dir)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| !is_excluded(e.path(), exclusions));

        for entry_res in walker {
            if is_cancelled(cancel) {
                report.cancelled = true;
                return;
            }
            let Ok(entry) = entry_res else {
                continue;
            };
            let p = entry.path();
            if !entry.file_type().is_file() || !matches_file_filter(p, Some(re)) {
                continue;
            }
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if dry_run {
                report.bytes_freed = report.bytes_freed.saturating_add(sz);
                report.items_deleted = report.items_deleted.saturating_add(1);
                push_detail_capped(
                    &mut report.details,
                    format!("[SIMULATION REGEX] {} ({} o)", p.display(), sz),
                );
            } else {
                match fs::remove_file(p) {
                    Ok(()) => {
                        report.bytes_freed = report.bytes_freed.saturating_add(sz);
                        report.items_deleted = report.items_deleted.saturating_add(1);
                    }
                    Err(e) => report.errors.push(format!("Échec {} : {}", p.display(), e)),
                }
            }
        }
        return;
    }

    let _ = clean_dir_recursive(dir, exclusions, dry_run, cancel, report, false);
}

fn clean_dir_recursive(
    dir: &Path,
    exclusions: &[String],
    dry_run: bool,
    cancel: Option<&AtomicBool>,
    report: &mut UserCleanReport,
    remove_self_if_empty: bool,
) -> bool {
    if is_cancelled(cancel) {
        report.cancelled = true;
        return false;
    }
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return false;
    };
    if !dir_meta.file_type().is_dir() {
        return false;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };

    let mut all_children_removed = true;
    for entry_res in rd {
        if is_cancelled(cancel) {
            report.cancelled = true;
            return false;
        }
        let Ok(entry) = entry_res else {
            all_children_removed = false;
            continue;
        };
        let p = entry.path();
        if is_excluded(&p, exclusions) {
            all_children_removed = false;
            continue;
        }
        let Ok(ft) = entry.file_type() else {
            all_children_removed = false;
            continue;
        };

        if ft.is_dir() {
            if !clean_dir_recursive(&p, exclusions, dry_run, cancel, report, true) {
                all_children_removed = false;
            }
        } else if ft.is_file() {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if dry_run {
                report.bytes_freed = report.bytes_freed.saturating_add(sz);
                report.items_deleted = report.items_deleted.saturating_add(1);
                push_detail_capped(
                    &mut report.details,
                    format!("[SIMULATION] {} ({} o)", p.display(), sz),
                );
            } else {
                match fs::remove_file(&p) {
                    Ok(()) => {
                        report.bytes_freed = report.bytes_freed.saturating_add(sz);
                        report.items_deleted = report.items_deleted.saturating_add(1);
                    }
                    Err(e) => {
                        all_children_removed = false;
                        report.errors.push(format!("Échec {} : {}", p.display(), e));
                    }
                }
            }
        } else if ft.is_symlink() {
            if dry_run {
                report.items_deleted = report.items_deleted.saturating_add(1);
                push_detail_capped(
                    &mut report.details,
                    format!("[SIMULATION LIEN] {}", p.display()),
                );
            } else {
                match fs::remove_file(&p) {
                    Ok(()) => {
                        report.items_deleted = report.items_deleted.saturating_add(1);
                    }
                    Err(e) => {
                        all_children_removed = false;
                        report.errors.push(format!("Échec {} : {}", p.display(), e));
                    }
                }
            }
        } else {
            all_children_removed = false;
        }
    }

    if remove_self_if_empty && all_children_removed && !dry_run {
        if let Err(e) = fs::remove_dir(dir) {
            if e.kind() != ErrorKind::NotFound {
                all_children_removed = false;
                report
                    .errors
                    .push(format!("Échec suppression dossier {} : {}", dir.display(), e));
            }
        }
    }
    all_children_removed
}

/// Construit la liste des `PrivAction` à déléguer à `sysaudit-privd` pour les règles root cochées.
pub fn build_priv_actions(items: &[ScannedRule], journal_vacuum_mb: u32) -> Vec<PrivAction> {
    let mut actions = Vec::new();
    for item in items.iter().filter(|i| i.selected && i.requires_root) {
        match item.action {
            RuleActionKind::PrivAptClean => {
                actions.push(PrivAction::AptClean { autoremove: false });
            }
            RuleActionKind::PrivJournalVacuum => {
                actions.push(PrivAction::JournalVacuum {
                    max_size_mb: journal_vacuum_mb.clamp(20, 2048),
                });
            }
            RuleActionKind::PrivPurgeCoredumps => {
                actions.push(PrivAction::PurgeCoredumps);
            }
            _ => {}
        }
    }
    actions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dry_run_user_clean_preserves_files() {
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let test_dir = PathBuf::from(&home).join(format!(
            ".cache/sysaudit_cleaner_ut_{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&test_dir);
        let f = test_dir.join("sample.log");
        let keep = test_dir.join("keep.dat");
        let _ = fs::write(&f, vec![0u8; 2048]);
        let _ = fs::write(&keep, vec![1u8; 1024]);

        let item = ScannedRule {
            id: "ut-sample".to_string(),
            name: "Test".to_string(),
            category: CleanerCategory::System,
            description: "Test".to_string(),
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            selected: true,
            file_regex: Some(r"\.log$".to_string()),
            from_toml: true,
            bytes_found: 2048,
            files_found: 1,
            existing_paths: vec![test_dir.clone()],
        };

        let rep = clean_user_rules(&[item], &[], true);
        assert_eq!(rep.bytes_freed, 2048);
        assert_eq!(rep.items_deleted, 1);
        assert!(f.exists());
        assert!(keep.exists());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn recursive_clean_preserves_nested_exclusions() {
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let test_dir = PathBuf::from(&home).join(format!(
            ".cache/sysaudit_cleaner_ut_bug001_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_dir);
        let keepass_dir = test_dir.join("sub/KeePass");
        let empty_dir = test_dir.join("empty_dir");
        let _ = fs::create_dir_all(&keepass_dir);
        let _ = fs::create_dir_all(&empty_dir);
        let vault = keepass_dir.join("vault.kdbx");
        let junk = test_dir.join("sub/junk.tmp");
        let empty_file = empty_dir.join("a.tmp");
        let _ = fs::write(&vault, vec![7u8; 64]);
        let _ = fs::write(&junk, vec![2u8; 32]);
        let _ = fs::write(&empty_file, vec![3u8; 16]);

        let item = ScannedRule {
            id: "ut-bug001".to_string(),
            name: "Test".to_string(),
            category: CleanerCategory::System,
            description: "Test".to_string(),
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            selected: true,
            file_regex: None,
            from_toml: false,
            bytes_found: 48,
            files_found: 2,
            existing_paths: vec![test_dir.clone()],
        };

        let excl = vec!["KeePass".to_string()];
        let rep = clean_user_rules(&[item], &excl, false);
        assert!(vault.exists(), "Le fichier exclu imbriqué doit survivre");
        assert!(!junk.exists());
        assert!(!empty_dir.exists());
        assert_eq!(rep.items_deleted, 2);

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn clean_rejects_symlink_escape_outside_home() {
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let test_dir = PathBuf::from(&home).join(format!(
            ".cache/sysaudit_cleaner_ut_sec010_{}",
            std::process::id()
        ));
        let outside = std::env::temp_dir().join(format!(
            "sysaudit_outside_sec010_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_dir);
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::create_dir_all(&test_dir);
        let _ = fs::create_dir_all(&outside);
        let victim = outside.join("victim.txt");
        let _ = fs::write(&victim, b"precious");
        let link = test_dir.join("escape");
        let _ = std::os::unix::fs::symlink(&outside, &link);

        let item = ScannedRule {
            id: "ut-sec010".to_string(),
            name: "Test".to_string(),
            category: CleanerCategory::System,
            description: "Test".to_string(),
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            selected: true,
            file_regex: None,
            from_toml: false,
            bytes_found: 8,
            files_found: 1,
            existing_paths: vec![link],
        };

        let rep = clean_user_rules(&[item], &[], false);
        assert!(victim.exists());
        assert!(!rep.errors.is_empty());

        let _ = fs::remove_dir_all(&test_dir);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn invalid_file_regex_fails_closed() {
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let test_dir = PathBuf::from(&home).join(format!(
            ".cache/sysaudit_cleaner_ut_badre_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&test_dir);
        let _ = fs::create_dir_all(&test_dir);
        let keep = test_dir.join("keep.txt");
        let _ = fs::write(&keep, b"data");

        let rule = CleanupRule {
            id: "ut-badre".to_string(),
            name: "Bad Regex".to_string(),
            category: CleanerCategory::Dev,
            description: "Test".to_string(),
            paths: vec![test_dir.clone()],
            file_regex: Some("[invalid".to_string()),
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            default_selected: true,
            from_toml: true,
        };
        let scan = scan_catalog_with_cancel(vec![rule], 1, &[], None);
        assert!(scan.items.is_empty());

        let item = ScannedRule {
            id: "ut-badre".to_string(),
            name: "Bad Regex".to_string(),
            category: CleanerCategory::Dev,
            description: "Test".to_string(),
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            selected: true,
            file_regex: Some("[invalid".to_string()),
            from_toml: true,
            bytes_found: 4,
            files_found: 1,
            existing_paths: vec![test_dir.clone()],
        };
        let rep = clean_user_rules(&[item], &[], false);
        assert!(keep.exists());
        assert_eq!(rep.items_deleted, 0);
        assert!(!rep.errors.is_empty());

        let _ = fs::remove_dir_all(&test_dir);
    }

    #[test]
    fn overlapping_paths_are_deduplicated_and_root_rules_stay_visible() {
        let Ok(home) = std::env::var("HOME") else {
            return;
        };
        let parent_dir = PathBuf::from(&home).join(format!(
            ".cache/sysaudit_cleaner_ut_overlap_{}",
            std::process::id()
        ));
        let child_dir = parent_dir.join("nested");
        let _ = fs::remove_dir_all(&parent_dir);
        let _ = fs::create_dir_all(&child_dir);
        let _ = fs::write(child_dir.join("a.bin"), vec![0u8; 512]);

        let r_parent = CleanupRule {
            id: "ut-parent".to_string(),
            name: "Parent".to_string(),
            category: CleanerCategory::Apps,
            description: "Parent".to_string(),
            paths: vec![parent_dir.clone()],
            file_regex: None,
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            default_selected: true,
            from_toml: false,
        };
        let r_child = CleanupRule {
            id: "ut-child".to_string(),
            name: "Child".to_string(),
            category: CleanerCategory::Apps,
            description: "Child".to_string(),
            paths: vec![child_dir],
            file_regex: None,
            action: RuleActionKind::UserRemoveContents,
            requires_root: false,
            default_selected: true,
            from_toml: false,
        };
        let r_root = CleanupRule {
            id: "ut-root".to_string(),
            name: "Root".to_string(),
            category: CleanerCategory::System,
            description: "Root".to_string(),
            paths: vec![PathBuf::from("/var/log")],
            file_regex: None,
            action: RuleActionKind::PrivJournalVacuum,
            requires_root: true,
            default_selected: true,
            from_toml: false,
        };

        let scan = scan_catalog_with_cancel(vec![r_parent, r_child, r_root], 0, &[], None);
        let user_bytes: u64 = scan
            .items
            .iter()
            .filter(|i| i.id == "ut-parent" || i.id == "ut-child")
            .map(|i| i.bytes_found)
            .sum();
        assert_eq!(user_bytes, 512);
        assert!(scan.items.iter().any(|i| i.id == "ut-root"));

        let _ = fs::remove_dir_all(&parent_dir);
    }

    #[test]
    fn scan_respects_cancel_flag() {
        let cancel = AtomicBool::new(true);
        let rule = CleanupRule {
            id: "ut-cancel".to_string(),
            name: "Cancel".to_string(),
            category: CleanerCategory::System,
            description: "Cancel".to_string(),
            paths: vec![PathBuf::from("/var/log")],
            file_regex: None,
            action: RuleActionKind::PrivJournalVacuum,
            requires_root: true,
            default_selected: true,
            from_toml: false,
        };
        let res = scan_catalog_with_cancel(vec![rule], 0, &[], Some(&cancel));
        assert!(res.cancelled);
        assert!(res.items.is_empty());
    }
}
