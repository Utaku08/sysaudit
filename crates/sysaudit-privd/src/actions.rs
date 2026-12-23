use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use sysaudit_core::cmd;
use sysaudit_protocol::{FimEntry, PrivAction, PrivActionResult};

const O_NOFOLLOW: i32 = 0x20000;

fn has_clean_lexical_components(p: &Path) -> bool {
    p.is_absolute()
        && !p
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn split_normalized_parts(raw: &str) -> Vec<&str> {
    raw.trim_end_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

/// Liste blanche stricte de préfixes autorisés pour `CleanPaths` (aucun fichier système sensible).
fn is_safe_clean_target(raw: &str) -> bool {
    let p = Path::new(raw);
    if !has_clean_lexical_components(p) {
        return false;
    }
    let parts = split_normalized_parts(raw);
    match parts.as_slice() {
        ["tmp", child, ..] if !child.is_empty() => true,
        ["var", "tmp", child, ..] if !child.is_empty() => true,
        ["var", "cache", child, ..] if !child.is_empty() => true,
        ["var", "log", "journal", child, ..] if !child.is_empty() => true,
        ["var", "lib", "systemd", "coredump", child, ..] if !child.is_empty() => true,
        ["home", user, ".cache", child, ..]
            if !user.is_empty() && !user.starts_with('.') && !child.is_empty() =>
        {
            true
        }
        ["home", user, ".local", "share", "Trash", child, ..]
            if !user.is_empty() && !user.starts_with('.') && !child.is_empty() =>
        {
            true
        }
        _ => false,
    }
}

fn canonicalize_parent_join(path: &Path) -> Result<PathBuf, String> {
    let parent = path
        .parent()
        .ok_or_else(|| format!("Chemin sans parent valide : {}", path.display()))?;
    let fname = path
        .file_name()
        .ok_or_else(|| format!("Chemin sans nom de fichier : {}", path.display()))?;
    let canon_parent = fs::canonicalize(parent)
        .map_err(|e| format!("Résolution parent impossible ({}) : {}", parent.display(), e))?;
    Ok(canon_parent.join(fname))
}

fn validate_canonical_clean_target(raw: &str) -> Result<Option<(PathBuf, fs::Metadata)>, String> {
    if !is_safe_clean_target(raw) {
        return Err(format!("Chemin refusé (sécurité) : {}", raw));
    }
    let p = Path::new(raw);
    let meta = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Inspection impossible {} : {}", raw, e)),
    };
    let canon = canonicalize_parent_join(p)?;
    let Some(canon_str) = canon.to_str() else {
        return Err(format!("Chemin non-UTF8 refusé : {}", raw));
    };
    if !is_safe_clean_target(canon_str) {
        return Err(format!(
            "Traversée symbolique hors périmètre refusée : {} -> {}",
            raw, canon_str
        ));
    }
    Ok(Some((canon, meta)))
}

fn is_safe_quarantine_source_lexical(raw: &str) -> bool {
    let p = Path::new(raw);
    if !has_clean_lexical_components(p) {
        return false;
    }
    let parts = split_normalized_parts(raw);
    match parts.as_slice() {
        ["tmp", child, ..] | ["var", "tmp", child, ..] | ["dev", "shm", child, ..] => {
            !child.is_empty()
        }
        ["home", user, sub, ..] => {
            !user.is_empty()
                && !user.starts_with('.')
                && !sub.is_empty()
                && !matches!(*sub, ".ssh" | ".gnupg")
        }
        _ => false,
    }
}

fn is_safe_quarantine_dir_lexical(raw: &str) -> bool {
    let p = Path::new(raw);
    if !has_clean_lexical_components(p) {
        return false;
    }
    let parts = split_normalized_parts(raw);
    match parts.as_slice() {
        ["var", "lib", "sysaudit", "quarantine", ..] => true,
        ["home", user, ".local", "share", "sysaudit", "quarantine", ..] => {
            !user.is_empty() && !user.starts_with('.')
        }
        ["tmp", dir, ..] => {
            dir.starts_with("sysaudit-quarantine") || dir.starts_with("sysaudit_quarantine")
        }
        _ => false,
    }
}

fn canonicalize_existing_ancestor(path: &Path) -> Result<PathBuf, String> {
    let mut cur = path;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!("Lien symbolique interdit dans le chemin : {}", cur.display()));
                }
                let mut base = fs::canonicalize(cur).map_err(|e| e.to_string())?;
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return Ok(base);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Err(format!("Racine introuvable pour {}", path.display()));
                };
                tail.push(name.to_os_string());
                let Some(parent) = cur.parent() else {
                    return Err(format!("Parent introuvable pour {}", path.display()));
                };
                cur = parent;
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn copy_file_nofollow(src: &Path, dst: &Path, mode: u32) -> io::Result<()> {
    let mut reader = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(src)?;
    if !reader.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "source non régulière",
        ));
    }
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(dst)?;
    if let Err(e) = io::copy(&mut reader, &mut writer).and_then(|_| writer.sync_all()) {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok(())
}

fn is_valid_unit_name(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= 128
        && unit
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '@'))
}

fn is_valid_governor(gov: &str) -> bool {
    matches!(
        gov,
        "performance" | "powersave" | "schedutil" | "ondemand" | "conservative"
    )
}

fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.is_file() || meta.file_type().is_symlink() {
        return meta.len();
    }
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            total = total.saturating_add(dir_size_bytes(&entry.path()));
        }
    }
    total
}

/// Exécute une `PrivAction` de façon strictement validée (zéro shell).
pub fn execute_priv_action(action: PrivAction) -> PrivActionResult {
    match action {
        PrivAction::CleanPaths { paths, dry_run } => handle_clean_paths(&paths, dry_run),
        PrivAction::AptClean { autoremove } => handle_apt_clean(autoremove),
        PrivAction::JournalVacuum { max_size_mb } => handle_journal_vacuum(max_size_mb),
        PrivAction::PurgeCoredumps => handle_purge_coredumps(),
        PrivAction::FlushDnsCache => handle_flush_dns(),
        PrivAction::ServiceControl { unit, op } => handle_service_control(&unit, op),
        PrivAction::SystemUpdate {
            apt,
            flatpak,
            fwupd,
        } => handle_system_update(apt, flatpak, fwupd),
        PrivAction::SetCpuGovernor { governor } => handle_cpu_governor(&governor),
        PrivAction::QuarantineFile {
            source,
            quarantine_dir,
        } => handle_quarantine(&source, &quarantine_dir),
        PrivAction::RestoreQuarantine {
            quarantined,
            original,
        } => handle_restore_quarantine(&quarantined, &original),
        PrivAction::SetBootDelay { unit, delay_secs } => handle_set_boot_delay(&unit, delay_secs),
        PrivAction::SetCpuEpp { epp } => handle_set_cpu_epp(&epp),
        PrivAction::ToggleAptSource { file_path, enabled } => {
            handle_toggle_apt_source(&file_path, enabled)
        }
        PrivAction::VerifyFileBaseline { paths } => handle_verify_file_baseline(&paths),
    }
}

fn handle_clean_paths(paths: &[String], dry_run: bool) -> PrivActionResult {
    let mut bytes_freed = 0u64;
    let mut items_affected = 0usize;
    let mut details = Vec::new();
    let mut errors = Vec::new();

    for raw in paths {
        let (canon_path, meta) = match validate_canonical_clean_target(raw) {
            Ok(Some(v)) => v,
            Ok(None) => continue,
            Err(msg) => {
                errors.push(msg);
                continue;
            }
        };
        let sz = dir_size_bytes(&canon_path);
        if dry_run {
            bytes_freed = bytes_freed.saturating_add(sz);
            items_affected = items_affected.saturating_add(1);
            details.push(format!("[DRY-RUN] {} ({} o)", raw, sz));
            continue;
        }
        let res = if meta.file_type().is_symlink() {
            fs::remove_file(&canon_path)
        } else if meta.file_type().is_dir() {
            fs::remove_dir_all(&canon_path)
        } else {
            fs::remove_file(&canon_path)
        };
        match res {
            Ok(()) => {
                bytes_freed = bytes_freed.saturating_add(sz);
                items_affected = items_affected.saturating_add(1);
                details.push(format!("Supprimé : {} ({} o)", raw, sz));
            }
            Err(e) => errors.push(format!("Échec {} : {}", raw, e)),
        }
    }

    PrivActionResult {
        ok: errors.is_empty(),
        action_name: "clean_paths".to_string(),
        bytes_freed,
        items_affected,
        details,
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join(" | "))
        },
    }
}

fn handle_apt_clean(autoremove: bool) -> PrivActionResult {
    let cache_dir = Path::new("/var/cache/apt/archives");
    let before = dir_size_bytes(cache_dir);
    let mut details = Vec::new();
    let mut ok = true;

    if let Some(out) = cmd::run_cmd("apt-get", &["clean"], 30) {
        if out.exit_code != 0 {
            ok = false;
            details.push(format!("apt-get clean erreur : {}", out.stderr.trim()));
        } else {
            details.push("apt-get clean exécuté".to_string());
        }
    } else {
        ok = false;
        details.push("apt-get introuvable".to_string());
    }

    if ok && autoremove {
        if let Some(out) = cmd::run_cmd("apt-get", &["-y", "autoremove", "--purge"], 120) {
            if out.exit_code != 0 {
                ok = false;
                details.push(format!("autoremove erreur : {}", out.stderr.trim()));
            } else {
                details.push("apt-get autoremove --purge exécuté".to_string());
            }
        }
    }

    let after = dir_size_bytes(cache_dir);
    PrivActionResult {
        ok,
        action_name: "apt_clean".to_string(),
        bytes_freed: before.saturating_sub(after),
        items_affected: usize::from(ok),
        details,
        error: if ok {
            None
        } else {
            Some("Erreur lors du nettoyage APT".to_string())
        },
    }
}

fn handle_journal_vacuum(max_size_mb: u32) -> PrivActionResult {
    let clamped = max_size_mb.clamp(20, 2048);
    let arg = format!("--vacuum-size={}M", clamped);
    match cmd::run_cmd("journalctl", &[&arg], 20) {
        Some(out) if out.exit_code == 0 => PrivActionResult {
            ok: true,
            action_name: "journal_vacuum".to_string(),
            bytes_freed: 0,
            items_affected: 1,
            details: out.stderr.lines().map(|s| s.to_string()).collect(),
            error: None,
        },
        Some(out) => PrivActionResult {
            ok: false,
            action_name: "journal_vacuum".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(out.stderr.trim().to_string()),
        },
        None => PrivActionResult {
            ok: false,
            action_name: "journal_vacuum".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some("journalctl indisponible".to_string()),
        },
    }
}

fn handle_purge_coredumps() -> PrivActionResult {
    let dir = Path::new("/var/lib/systemd/coredump");
    let mut freed = 0u64;
    let mut count = 0usize;
    let mut details = Vec::new();

    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_file() {
                let sz = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                if fs::remove_file(&p).is_ok() {
                    freed = freed.saturating_add(sz);
                    count = count.saturating_add(1);
                    details.push(format!("Supprimé : {}", p.display()));
                }
            }
        }
    }

    PrivActionResult {
        ok: true,
        action_name: "purge_coredumps".to_string(),
        bytes_freed: freed,
        items_affected: count,
        details,
        error: None,
    }
}

fn handle_flush_dns() -> PrivActionResult {
    let mut details = Vec::new();
    let mut affected = 0usize;

    if cmd::command_exists("resolvectl") {
        if let Some(out) = cmd::run_cmd("resolvectl", &["flush-caches"], 5) {
            if out.exit_code == 0 {
                affected += 1;
                details.push("Cache systemd-resolved vidé (resolvectl flush-caches)".to_string());
            }
        }
    }
    if cmd::command_exists("nscd") {
        if let Some(out) = cmd::run_cmd("nscd", &["-i", "hosts"], 5) {
            if out.exit_code == 0 {
                affected += 1;
                details.push("Cache nscd hosts vidé".to_string());
            }
        }
    }

    PrivActionResult {
        ok: true,
        action_name: "flush_dns_cache".to_string(),
        bytes_freed: 0,
        items_affected: affected,
        details: if details.is_empty() {
            vec!["Aucun cache DNS système actif (AdGuard Home gère son propre cache)".to_string()]
        } else {
            details
        },
        error: None,
    }
}

fn handle_service_control(unit: &str, op: sysaudit_protocol::ServiceOp) -> PrivActionResult {
    if !is_valid_unit_name(unit) {
        return PrivActionResult {
            ok: false,
            action_name: "service_control".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!("Nom d'unité systemd invalide : {}", unit)),
        };
    }

    match cmd::run_cmd("systemctl", &[op.as_systemctl_arg(), unit], 20) {
        Some(out) if out.exit_code == 0 => PrivActionResult {
            ok: true,
            action_name: "service_control".to_string(),
            bytes_freed: 0,
            items_affected: 1,
            details: vec![format!("systemctl {} {} : OK", op.as_systemctl_arg(), unit)],
            error: None,
        },
        Some(out) => PrivActionResult {
            ok: false,
            action_name: "service_control".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(out.stderr.trim().to_string()),
        },
        None => PrivActionResult {
            ok: false,
            action_name: "service_control".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some("systemctl indisponible".to_string()),
        },
    }
}

fn handle_system_update(apt: bool, flatpak: bool, fwupd: bool) -> PrivActionResult {
    let mut details = Vec::new();
    let mut errors = Vec::new();
    let mut affected = 0usize;

    if apt && cmd::command_exists("apt-get") {
        let upd = cmd::run_cmd("apt-get", &["update"], 60);
        if upd.as_ref().is_some_and(|o| o.exit_code == 0) {
            let upg = cmd::run_cmd(
                "apt-get",
                &[
                    "-y",
                    "-o",
                    "Dpkg::Options::=--force-confdef",
                    "-o",
                    "Dpkg::Options::=--force-confold",
                    "upgrade",
                ],
                300,
            );
            if upg.as_ref().is_some_and(|o| o.exit_code == 0) {
                affected += 1;
                details.push("APT update & upgrade terminé".to_string());
            } else {
                errors.push("Échec apt-get upgrade".to_string());
            }
        } else {
            errors.push("Échec apt-get update".to_string());
        }
    }

    if flatpak && cmd::command_exists("flatpak") {
        if let Some(out) = cmd::run_cmd("flatpak", &["update", "-y", "--noninteractive"], 180) {
            if out.exit_code == 0 {
                affected += 1;
                details.push("Flatpak update terminé".to_string());
            } else {
                errors.push(format!("Flatpak update erreur : {}", out.stderr.trim()));
            }
        }
    }

    if fwupd && cmd::command_exists("fwupdmgr") {
        if let Some(out) = cmd::run_cmd("fwupdmgr", &["refresh"], 45) {
            if out.exit_code == 0 || out.exit_code == 2 {
                details.push("fwupdmgr refresh OK".to_string());
            }
        }
    }

    PrivActionResult {
        ok: errors.is_empty(),
        action_name: "system_update".to_string(),
        bytes_freed: 0,
        items_affected: affected,
        details,
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join(" | "))
        },
    }
}

fn handle_cpu_governor(governor: &str) -> PrivActionResult {
    if !is_valid_governor(governor) {
        return PrivActionResult {
            ok: false,
            action_name: "set_cpu_governor".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!("Gouverneur CPU non autorisé : {}", governor)),
        };
    }

    let mut updated = 0usize;
    if let Ok(rd) = fs::read_dir("/sys/devices/system/cpu") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("cpu") && name[3..].chars().all(|c| c.is_ascii_digit()) {
                let gov_path = entry.path().join("cpufreq/scaling_governor");
                if gov_path.exists() && fs::write(&gov_path, governor).is_ok() {
                    updated += 1;
                }
            }
        }
    }

    PrivActionResult {
        ok: updated > 0,
        action_name: "set_cpu_governor".to_string(),
        bytes_freed: 0,
        items_affected: updated,
        details: vec![format!(
            "Gouverneur '{}' appliqué sur {} cœur(s)",
            governor, updated
        )],
        error: if updated == 0 {
            Some("Aucun cœur cpufreq modifiable trouvé".to_string())
        } else {
            None
        },
    }
}

fn priv_err(action_name: &str, msg: impl Into<String>) -> PrivActionResult {
    PrivActionResult {
        ok: false,
        action_name: action_name.to_string(),
        bytes_freed: 0,
        items_affected: 0,
        details: Vec::new(),
        error: Some(msg.into()),
    }
}

fn handle_quarantine(source: &str, quarantine_dir: &str) -> PrivActionResult {
    if !is_safe_quarantine_source_lexical(source) {
        return priv_err("quarantine_file", format!("Chemin source refusé : {}", source));
    }
    if !is_safe_quarantine_dir_lexical(quarantine_dir) {
        return priv_err(
            "quarantine_file",
            format!("Répertoire quarantaine refusé : {}", quarantine_dir),
        );
    }

    let src = Path::new(source);
    let Ok(src_meta) = fs::symlink_metadata(src) else {
        return priv_err("quarantine_file", format!("Fichier introuvable : {}", source));
    };
    if !src_meta.file_type().is_file() {
        return priv_err(
            "quarantine_file",
            format!("Refusé (lien symbolique ou non-régulier) : {}", source),
        );
    }

    let canon_src = match canonicalize_parent_join(src) {
        Ok(p) => p,
        Err(e) => return priv_err("quarantine_file", e),
    };
    if !canon_src
        .to_str()
        .is_some_and(is_safe_quarantine_source_lexical)
    {
        return priv_err(
            "quarantine_file",
            format!("Traversée symbolique source refusée : {}", source),
        );
    }

    let qdir_raw = Path::new(quarantine_dir);
    if let Ok(qmeta) = fs::symlink_metadata(qdir_raw) {
        if !qmeta.file_type().is_dir() {
            return priv_err(
                "quarantine_file",
                format!("Répertoire quarantaine invalide (symlink/fichier) : {}", quarantine_dir),
            );
        }
    }
    let canon_qdir = match canonicalize_existing_ancestor(qdir_raw) {
        Ok(p) => p,
        Err(e) => return priv_err("quarantine_file", e),
    };
    if !canon_qdir
        .to_str()
        .is_some_and(is_safe_quarantine_dir_lexical)
    {
        return priv_err(
            "quarantine_file",
            format!("Traversée symbolique quarantaine refusée : {}", quarantine_dir),
        );
    }

    if let Err(e) = fs::create_dir_all(&canon_qdir) {
        return priv_err("quarantine_file", e.to_string());
    }
    if let Err(e) = fs::set_permissions(&canon_qdir, fs::Permissions::from_mode(0o700)) {
        return priv_err("quarantine_file", e.to_string());
    }

    let fname = canon_src
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "suspect".to_string());
    let mut dest = canon_qdir.join(format!("{}.quarantined", fname));
    if fs::symlink_metadata(&dest).is_ok() {
        let mut chosen = None;
        for idx in 1..=1000u32 {
            let candidate = canon_qdir.join(format!(
                "{}.{}_{}.quarantined",
                fname,
                std::process::id(),
                idx
            ));
            if fs::symlink_metadata(&candidate).is_err() {
                chosen = Some(candidate);
                break;
            }
        }
        let Some(c) = chosen else {
            return priv_err("quarantine_file", "Collision de nom en quarantaine");
        };
        dest = c;
    }

    let move_res = fs::rename(&canon_src, &dest).or_else(|_| {
        copy_file_nofollow(&canon_src, &dest, 0o600)?;
        if let Err(e) = fs::remove_file(&canon_src) {
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
            let _ = fs::remove_file(&dest);
            return Err(e);
        }
        Ok(())
    });

    match move_res {
        Ok(()) => {
            if let Err(e) = fs::set_permissions(&dest, fs::Permissions::from_mode(0o000)) {
                return priv_err(
                    "quarantine_file",
                    format!("Fichier déplacé mais chmod 0000 échoué : {}", e),
                );
            }
            PrivActionResult {
                ok: true,
                action_name: "quarantine_file".to_string(),
                bytes_freed: 0,
                items_affected: 1,
                details: vec![format!("{} -> {}", source, dest.display())],
                error: None,
            }
        }
        Err(e) => priv_err("quarantine_file", e.to_string()),
    }
}

fn handle_restore_quarantine(quarantined: &str, original: &str) -> PrivActionResult {
    let qpath = Path::new(quarantined);
    let orig = Path::new(original);

    if !has_clean_lexical_components(qpath) {
        return priv_err(
            "restore_quarantine",
            format!("Chemin quarantaine refusé : {}", quarantined),
        );
    }
    if !is_safe_quarantine_source_lexical(original) {
        return priv_err(
            "restore_quarantine",
            format!("Chemin destination refusé (sécurité) : {}", original),
        );
    }

    let Ok(qmeta) = fs::symlink_metadata(qpath) else {
        return priv_err(
            "restore_quarantine",
            format!("Fichier en quarantaine introuvable : {}", quarantined),
        );
    };
    if !qmeta.file_type().is_file() {
        return priv_err(
            "restore_quarantine",
            format!("Entrée quarantaine invalide (symlink/non-régulier) : {}", quarantined),
        );
    }
    let canon_qpath = match canonicalize_parent_join(qpath) {
        Ok(p) => p,
        Err(e) => return priv_err("restore_quarantine", e),
    };
    if !canon_qpath
        .parent()
        .and_then(|p| p.to_str())
        .is_some_and(is_safe_quarantine_dir_lexical)
    {
        return priv_err(
            "restore_quarantine",
            format!("Source hors répertoire quarantaine autorisé : {}", quarantined),
        );
    }

    if fs::symlink_metadata(orig).is_ok() {
        return priv_err(
            "restore_quarantine",
            format!("Destination déjà existante (écrasement refusé) : {}", original),
        );
    }
    let canon_orig = match canonicalize_existing_ancestor(orig) {
        Ok(p) => p,
        Err(e) => return priv_err("restore_quarantine", e),
    };
    if !canon_orig
        .to_str()
        .is_some_and(is_safe_quarantine_source_lexical)
    {
        return priv_err(
            "restore_quarantine",
            format!("Traversée symbolique destination refusée : {}", original),
        );
    }

    if let Err(e) = fs::set_permissions(&canon_qpath, fs::Permissions::from_mode(0o600)) {
        return priv_err("restore_quarantine", e.to_string());
    }
    if let Some(parent) = canon_orig.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            let _ = fs::set_permissions(&canon_qpath, fs::Permissions::from_mode(0o000));
            return priv_err("restore_quarantine", e.to_string());
        }
    }

    let move_res = fs::rename(&canon_qpath, &canon_orig).or_else(|_| {
        copy_file_nofollow(&canon_qpath, &canon_orig, 0o600)?;
        if let Err(e) = fs::remove_file(&canon_qpath) {
            let _ = fs::remove_file(&canon_orig);
            return Err(e);
        }
        Ok(())
    });

    match move_res {
        Ok(()) => PrivActionResult {
            ok: true,
            action_name: "restore_quarantine".to_string(),
            bytes_freed: 0,
            items_affected: 1,
            details: vec![format!("Restauré : {} -> {}", quarantined, original)],
            error: None,
        },
        Err(e) => {
            let _ = fs::set_permissions(&canon_qpath, fs::Permissions::from_mode(0o000));
            priv_err("restore_quarantine", e.to_string())
        }
    }
}

const DELAY_BLOCKED_PREFIXES: &[&str] = &[
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "dbus",
    "networkmanager",
    "networking",
    "ufw",
    "nftables",
    "polkit",
    "lightdm",
    "gdm",
    "sddm",
    "display-manager",
];

fn is_boot_delay_blocked(unit: &str) -> bool {
    let lower = unit.to_ascii_lowercase();
    DELAY_BLOCKED_PREFIXES.iter().any(|p| lower.starts_with(p))
}

fn matching_timer_unit(unit: &str) -> Option<String> {
    let base = unit.strip_suffix(".service")?;
    let mut candidates = vec![format!("{}.timer", base)];
    // Sur Debian/Ubuntu/Mint, les tâches périodiques de fwupd.service sont lancées par fwupd-refresh.timer
    if base == "fwupd" {
        candidates.push("fwupd-refresh.timer".to_string());
    }
    for timer in candidates {
        for dir in [
            "/etc/systemd/system",
            "/usr/lib/systemd/system",
            "/lib/systemd/system",
        ] {
            if Path::new(dir).join(&timer).exists() {
                return Some(timer);
            }
        }
    }
    None
}

fn build_boot_delay_dropin(unit: &str, timer_unit: Option<&str>, delay_secs: u32) -> (String, String) {
    if let Some(timer_u) = timer_unit {
        let body = format!(
            "# Généré par SysAudit (délai de démarrage réversible)\n\
             [Timer]\n\
             OnBootSec={}s\n\
             AccuracySec=5s\n",
            delay_secs
        );
        (timer_u.to_string(), body)
    } else {
        // Relève TimeoutStartSec (> delay_secs + 60s) pour empêcher systemd (défaut 90s) de tuer ExecStartPre
        let timeout_secs = delay_secs.saturating_add(60).max(90);
        let body = format!(
            "# Généré par SysAudit (délai de démarrage réversible)\n\
             [Service]\n\
             TimeoutStartSec={}s\n\
             ExecStartPre=/bin/sleep {}\n",
            timeout_secs, delay_secs
        );
        (unit.to_string(), body)
    }
}

fn handle_set_boot_delay(unit: &str, delay_secs: u32) -> PrivActionResult {
    if !is_valid_unit_name(unit) || (!unit.ends_with(".service") && !unit.ends_with(".timer")) {
        return PrivActionResult {
            ok: false,
            action_name: "set_boot_delay".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!("Unité systemd invalide pour un délai : {}", unit)),
        };
    }
    if is_boot_delay_blocked(unit) {
        return PrivActionResult {
            ok: false,
            action_name: "set_boot_delay".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!(
                "Unité système critique protégée contre le retardement : {}",
                unit
            )),
        };
    }

    let clamped = delay_secs.min(600);
    let target_timer = if unit.ends_with(".timer") {
        Some(unit.to_string())
    } else {
        matching_timer_unit(unit)
    };

    let mut details = Vec::new();

    if clamped == 0 {
        let mut candidate_units = vec![unit.to_string()];
        if let Some(ref t) = target_timer {
            if !candidate_units.contains(t) {
                candidate_units.push(t.clone());
            }
        }
        for u in candidate_units {
            let dropin_dir = PathBuf::from("/etc/systemd/system").join(format!("{}.d", u));
            let dropin_file = dropin_dir.join("90-sysaudit-delay.conf");
            if dropin_file.exists() {
                if let Err(e) = fs::remove_file(&dropin_file) {
                    return PrivActionResult {
                        ok: false,
                        action_name: "set_boot_delay".to_string(),
                        bytes_freed: 0,
                        items_affected: 0,
                        details,
                        error: Some(format!("Suppression drop-in impossible : {}", e)),
                    };
                }
                details.push(format!("Drop-in supprimé : {}", dropin_file.display()));
                let _ = fs::remove_dir(&dropin_dir);
            }
        }
        let _ = cmd::run_cmd("systemctl", &["daemon-reload"], 10);
        if details.is_empty() {
            details.push(format!("Aucun délai SysAudit actif sur {}", unit));
        } else {
            details.push("systemctl daemon-reload exécuté".to_string());
        }
        return PrivActionResult {
            ok: true,
            action_name: "set_boot_delay".to_string(),
            bytes_freed: 0,
            items_affected: 1,
            details,
            error: None,
        };
    }

    let (target_unit, content) = build_boot_delay_dropin(unit, target_timer.as_deref(), clamped);
    let dropin_dir = PathBuf::from("/etc/systemd/system").join(format!("{}.d", target_unit));
    let dropin_file = dropin_dir.join("90-sysaudit-delay.conf");

    if let Err(e) = fs::create_dir_all(&dropin_dir) {
        return PrivActionResult {
            ok: false,
            action_name: "set_boot_delay".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details,
            error: Some(format!("Création répertoire drop-in impossible : {}", e)),
        };
    }
    // Force 0755 sur le dossier drop-in (indépendant de l'umask root) pour lecture non-root garantie
    let _ = fs::set_permissions(&dropin_dir, fs::Permissions::from_mode(0o755));

    if let Err(e) = fs::write(&dropin_file, content) {
        return PrivActionResult {
            ok: false,
            action_name: "set_boot_delay".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details,
            error: Some(format!("Écriture drop-in impossible : {}", e)),
        };
    }
    let _ = fs::set_permissions(&dropin_file, fs::Permissions::from_mode(0o644));

    let reload_ok = cmd::run_cmd("systemctl", &["daemon-reload"], 10)
        .is_some_and(|o| o.exit_code == 0);
    details.push(format!(
        "Délai +{}s configuré sur {} ({})",
        clamped,
        target_unit,
        dropin_file.display()
    ));
    if reload_ok {
        details.push("systemctl daemon-reload OK".to_string());
    }

    PrivActionResult {
        ok: true,
        action_name: "set_boot_delay".to_string(),
        bytes_freed: 0,
        items_affected: 1,
        details,
        error: None,
    }
}

fn is_valid_epp(epp: &str) -> bool {
    matches!(
        epp,
        "performance" | "balance_performance" | "balance_power" | "power" | "default"
    )
}

fn handle_set_cpu_epp(epp: &str) -> PrivActionResult {
    if !is_valid_epp(epp) {
        return PrivActionResult {
            ok: false,
            action_name: "set_cpu_epp".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!("Préférence EPP CPU non autorisée : {}", epp)),
        };
    }

    let mut updated = 0usize;
    if let Ok(rd) = fs::read_dir("/sys/devices/system/cpu/cpufreq") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("policy") {
                let epp_path = entry.path().join("energy_performance_preference");
                if epp_path.exists() && fs::write(&epp_path, epp).is_ok() {
                    updated = updated.saturating_add(1);
                }
            }
        }
    }

    PrivActionResult {
        ok: updated > 0,
        action_name: "set_cpu_epp".to_string(),
        bytes_freed: 0,
        items_affected: updated,
        details: vec![format!(
            "EPP '{}' appliqué sur {} politique(s) cpufreq",
            epp, updated
        )],
        error: if updated == 0 {
            Some("Aucune interface cpufreq energy_performance_preference trouvée".to_string())
        } else {
            None
        },
    }
}

fn is_valid_apt_source_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains('/')
        && (name.ends_with(".list")
            || name.ends_with(".list.disabled")
            || name.ends_with(".sources")
            || name.ends_with(".sources.disabled"))
}

fn is_safe_apt_source_path(base_dir: &Path, raw: &str) -> Option<PathBuf> {
    let p = Path::new(raw);
    if !p.is_absolute() {
        return None;
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    if p.parent() != Some(base_dir) {
        return None;
    }
    let fname = p.file_name()?.to_str()?;
    if !is_valid_apt_source_filename(fname) {
        return None;
    }
    Some(p.to_path_buf())
}

fn rewrite_deb822_enabled_yes(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len() + 8);
    let mut changed = false;
    for line in raw.split_inclusive('\n') {
        let (body, nl) = if let Some(stripped) = line.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (line, "")
        };
        let body_no_cr = body.strip_suffix('\r').unwrap_or(body);
        if let Some((key, val)) = body_no_cr.split_once(':') {
            if key.trim().eq_ignore_ascii_case("enabled")
                && matches!(
                    val.trim().to_ascii_lowercase().as_str(),
                    "no" | "false" | "0"
                )
            {
                out.push_str("Enabled: yes");
                out.push_str(nl);
                changed = true;
                continue;
            }
        }
        out.push_str(line);
    }
    (out, changed)
}

fn atomic_write_apt_file(path: &Path, content: &str) -> io::Result<()> {
    use std::io::Write as _;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "chemin dépôt APT sans parent")
    })?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("source");
    let tmp_path = parent.join(format!(".{}.{}.tmp", fname, std::process::id()));
    let _ = fs::remove_file(&tmp_path);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn toggle_apt_source_in_dir(base_dir: &Path, raw_path: &str, enabled: bool) -> PrivActionResult {
    let Some(path) = is_safe_apt_source_path(base_dir, raw_path) else {
        return PrivActionResult {
            ok: false,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!(
                "Chemin dépôt APT refusé (doit être un fichier .list/.sources direct dans {}) : {}",
                base_dir.display(),
                raw_path
            )),
        };
    };

    let Ok(meta) = fs::symlink_metadata(&path) else {
        return PrivActionResult {
            ok: false,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!("Fichier dépôt APT introuvable : {}", raw_path)),
        };
    };
    if !meta.file_type().is_file() {
        return PrivActionResult {
            ok: false,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!(
                "Refusé : {} n'est pas un fichier régulier",
                raw_path
            )),
        };
    }

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();

    if enabled {
        if let Some(stripped) = fname.strip_suffix(".disabled") {
            let dest = base_dir.join(stripped);
            if let Err(e) = fs::rename(&path, &dest) {
                return priv_err(
                    "toggle_apt_source",
                    format!("Renommage dépôt APT impossible : {}", e),
                );
            }
            let mut details = vec![format!("{} -> {}", path.display(), dest.display())];
            if stripped.ends_with(".sources") {
                if let Ok(raw) = fs::read_to_string(&dest) {
                    let (updated, changed) = rewrite_deb822_enabled_yes(&raw);
                    if changed {
                        if let Err(e) = atomic_write_apt_file(&dest, &updated) {
                            return priv_err(
                                "toggle_apt_source",
                                format!("Réactivation DEB822 impossible : {}", e),
                            );
                        }
                        details.push("Stanzas DEB822 réactivées (Enabled: yes)".to_string());
                    }
                }
            }
            return PrivActionResult {
                ok: true,
                action_name: "toggle_apt_source".to_string(),
                bytes_freed: 0,
                items_affected: 1,
                details,
                error: None,
            };
        }
        if fname.ends_with(".sources") {
            let Ok(raw) = fs::read_to_string(&path) else {
                return priv_err(
                    "toggle_apt_source",
                    format!("Lecture DEB822 impossible : {}", path.display()),
                );
            };
            let (updated, changed) = rewrite_deb822_enabled_yes(&raw);
            if changed {
                if let Err(e) = atomic_write_apt_file(&path, &updated) {
                    return priv_err(
                        "toggle_apt_source",
                        format!("Écriture DEB822 impossible : {}", e),
                    );
                }
                return PrivActionResult {
                    ok: true,
                    action_name: "toggle_apt_source".to_string(),
                    bytes_freed: 0,
                    items_affected: 1,
                    details: vec![format!(
                        "Stanzas DEB822 réactivées (Enabled: yes) : {}",
                        path.display()
                    )],
                    error: None,
                };
            }
        }
        return PrivActionResult {
            ok: true,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: vec![format!("Dépôt déjà actif : {}", path.display())],
            error: None,
        };
    }

    if fname.ends_with(".disabled") {
        return PrivActionResult {
            ok: true,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: vec![format!("Dépôt déjà désactivé : {}", path.display())],
            error: None,
        };
    }
    let target_name = format!("{}.disabled", fname);
    let dest = base_dir.join(&target_name);
    match fs::rename(&path, &dest) {
        Ok(()) => PrivActionResult {
            ok: true,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 1,
            details: vec![format!("{} -> {}", path.display(), dest.display())],
            error: None,
        },
        Err(e) => PrivActionResult {
            ok: false,
            action_name: "toggle_apt_source".to_string(),
            bytes_freed: 0,
            items_affected: 0,
            details: Vec::new(),
            error: Some(format!("Renommage dépôt APT impossible : {}", e)),
        },
    }
}

fn handle_toggle_apt_source(file_path: &str, enabled: bool) -> PrivActionResult {
    toggle_apt_source_in_dir(Path::new("/etc/apt/sources.list.d"), file_path, enabled)
}

fn is_safe_fim_target(raw: &str) -> bool {
    let p = Path::new(raw);
    if !p.is_absolute() {
        return false;
    }
    if p.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    !p.starts_with("/proc") && !p.starts_with("/sys") && !p.starts_with("/dev")
}

fn handle_verify_file_baseline(paths: &[String]) -> PrivActionResult {
    const MAX_FIM_PATHS: usize = 2000;
    let mut details = Vec::new();
    let mut errors = Vec::new();
    let mut count = 0usize;

    for raw in paths.iter().take(MAX_FIM_PATHS) {
        if !is_safe_fim_target(raw) {
            errors.push(format!("Chemin FIM refusé : {}", raw));
            continue;
        }
        let p = Path::new(raw);
        let Ok(meta) = fs::symlink_metadata(p) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Some(out) = cmd::run_cmd("sha256sum", &["--", raw], 5) else {
            errors.push(format!("sha256sum indisponible pour {}", raw));
            continue;
        };
        if out.exit_code != 0 {
            errors.push(format!("sha256sum échec sur {}", raw));
            continue;
        }
        let hash = out
            .stdout
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .trim_start_matches('\\')
            .to_string();
        if hash.len() != 64 {
            errors.push(format!("Empreinte SHA-256 invalide pour {}", raw));
            continue;
        }
        let entry = FimEntry {
            file_path: raw.clone(),
            sha256: hash,
            inode: meta.ino(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
            size_bytes: meta.len(),
            recorded_at: String::new(),
        };
        if let Ok(json_line) = serde_json::to_string(&entry) {
            details.push(json_line);
            count = count.saturating_add(1);
        }
    }

    PrivActionResult {
        ok: errors.is_empty(),
        action_name: "verify_file_baseline".to_string(),
        bytes_freed: 0,
        items_affected: count,
        details,
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join(" | "))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_target_blocks_critical_paths() {
        assert!(!is_safe_clean_target("/"));
        assert!(!is_safe_clean_target("/etc"));
        assert!(!is_safe_clean_target("/etc/passwd"));
        assert!(!is_safe_clean_target("/usr/bin/sudo"));
        assert!(!is_safe_clean_target("/var/lib/dpkg/status"));
        assert!(!is_safe_clean_target("/home/alice"));
        assert!(!is_safe_clean_target("/home/alice/.ssh/id_rsa"));
        assert!(!is_safe_clean_target("/home/alice/Documents/secret.txt"));
        assert!(!is_safe_clean_target("/tmp/../etc/passwd"));
        assert!(is_safe_clean_target("/tmp/sysaudit_test_file.tmp"));
        assert!(is_safe_clean_target("/home/alice/.cache/test"));
    }

    #[test]
    fn restore_quarantine_rejects_system_paths_and_outside_quarantine() {
        let res1 = execute_priv_action(PrivAction::RestoreQuarantine {
            quarantined: "/etc/passwd".to_string(),
            original: "/etc/shadow".to_string(),
        });
        assert!(!res1.ok);

        let res2 = execute_priv_action(PrivAction::RestoreQuarantine {
            quarantined: "/tmp/not_a_quarantine_dir/foo.quarantined".to_string(),
            original: "/tmp/restored.bin".to_string(),
        });
        assert!(!res2.ok);
    }

    #[test]
    fn apt_source_enables_deb822_with_enabled_no_stanza() {
        let base = std::env::temp_dir().join(format!("sysaudit_deb822_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&base);
        let src_file = base.join("ubuntu.sources");
        let _ = fs::write(&src_file, "Types: deb\nURIs: https://archive.ubuntu.com/ubuntu\nEnabled: no\n");

        let res = toggle_apt_source_in_dir(&base, &src_file.to_string_lossy(), true);
        assert!(res.ok);
        assert_eq!(res.items_affected, 1);
        let updated = fs::read_to_string(&src_file).unwrap_or_default();
        assert!(updated.contains("Enabled: yes"));
        assert!(!updated.contains("Enabled: no"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dry_run_clean_does_not_delete_file() {
        let tmp = std::env::temp_dir().join(format!(
            "sysaudit_dryrun_{}.tmp",
            std::process::id()
        ));
        let _ = fs::write(&tmp, b"hello world");
        let res = execute_priv_action(PrivAction::CleanPaths {
            paths: vec![tmp.to_string_lossy().to_string()],
            dry_run: true,
        });
        assert!(res.ok);
        assert_eq!(res.items_affected, 1);
        assert_eq!(res.bytes_freed, 11);
        assert!(tmp.exists());
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn boot_delay_blocks_critical_units() {
        let res = execute_priv_action(PrivAction::SetBootDelay {
            unit: "dbus.service".to_string(),
            delay_secs: 30,
        });
        assert!(!res.ok);
        assert!(res.error.is_some());
    }

    #[test]
    fn cpu_epp_rejects_invalid_values() {
        let res = execute_priv_action(PrivAction::SetCpuEpp {
            epp: "turbo_evil;rm -rf /".to_string(),
        });
        assert!(!res.ok);
        assert!(res.error.is_some());
    }

    #[test]
    fn apt_source_blocks_path_traversal_and_outside_paths() {
        let res1 = execute_priv_action(PrivAction::ToggleAptSource {
            file_path: "/etc/passwd".to_string(),
            enabled: false,
        });
        assert!(!res1.ok);

        let res2 = execute_priv_action(PrivAction::ToggleAptSource {
            file_path: "/etc/apt/sources.list.d/../sources.list".to_string(),
            enabled: false,
        });
        assert!(!res2.ok);

        let res3 = execute_priv_action(PrivAction::ToggleAptSource {
            file_path: "/etc/apt/sources.list.d/evil.sh".to_string(),
            enabled: false,
        });
        assert!(!res3.ok);
    }

    #[test]
    fn apt_source_toggle_roundtrip_list_and_sources() {
        let base = std::env::temp_dir().join(format!("sysaudit_apt_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&base);

        let list_file = base.join("custom.list");
        let list_dis = base.join("custom.list.disabled");
        let _ = fs::write(&list_file, "deb https://example.org stable main
");

        let r_dis = toggle_apt_source_in_dir(&base, &list_file.to_string_lossy(), false);
        assert!(r_dis.ok);
        assert!(!list_file.exists());
        assert!(list_dis.is_file());

        let r_en = toggle_apt_source_in_dir(&base, &list_dis.to_string_lossy(), true);
        assert!(r_en.ok);
        assert!(list_file.is_file());
        assert!(!list_dis.exists());

        let src_file = base.join("deb822.sources");
        let src_dis = base.join("deb822.sources.disabled");
        let _ = fs::write(&src_file, "Types: deb
URIs: https://example.org
");

        let r_sdis = toggle_apt_source_in_dir(&base, &src_file.to_string_lossy(), false);
        assert!(r_sdis.ok);
        assert!(src_dis.is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn verify_file_baseline_reads_sha256_inode_and_mode() {
        let tmp = std::env::temp_dir().join(format!("sysaudit_fim_ut_{}.bin", std::process::id()));
        let _ = fs::write(&tmp, b"sysaudit-v14-fim");

        let res = execute_priv_action(PrivAction::VerifyFileBaseline {
            paths: vec![tmp.to_string_lossy().to_string()],
        });
        assert!(res.ok);
        assert_eq!(res.items_affected, 1);
        assert_eq!(res.details.len(), 1);

        let parsed: Result<FimEntry, _> = serde_json::from_str(&res.details[0]);
        assert!(parsed.is_ok());
        if let Ok(entry) = parsed {
            assert_eq!(entry.size_bytes, 16);
            assert_eq!(entry.sha256.len(), 64);
            assert!(entry.inode > 0);
        }

        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn boot_delay_dropin_sets_timeout_for_services_and_onbootsec_for_timers() {
        let (u1, body1) = build_boot_delay_dropin("fwupd.service", None, 180);
        assert_eq!(u1, "fwupd.service");
        assert!(body1.contains("TimeoutStartSec=240s"));
        assert!(body1.contains("ExecStartPre=/bin/sleep 180"));

        let (u2, body2) =
            build_boot_delay_dropin("fwupd.service", Some("fwupd-refresh.timer"), 180);
        assert_eq!(u2, "fwupd-refresh.timer");
        assert!(body2.contains("OnBootSec=180s"));
    }
}
