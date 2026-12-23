use chrono::{DateTime, Utc};
use std::sync::atomic::{AtomicU64, Ordering};
use sysaudit_core::cmd;
use sysaudit_core::history::HistoryStore;
use sysaudit_protocol::StorageSnapshot;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

fn parse_df_snapshot_line(line: &str) -> Result<(u64, u64, u64, String), String> {
    let mut spans: Vec<(usize, usize, &str)> = Vec::new();
    let mut start: Option<usize> = None;
    for (idx, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = start.take() {
                spans.push((s, idx, &line[s..idx]));
            }
        } else if start.is_none() {
            start = Some(idx);
        }
    }
    if let Some(s) = start {
        spans.push((s, line.len(), &line[s..]));
    }

    let Some(i) = (1..spans.len()).find(|&idx| {
        idx + 4 < spans.len()
            && spans[idx].2.parse::<u64>().is_ok()
            && spans[idx + 1].2.parse::<u64>().is_ok()
            && spans[idx + 2].2.parse::<u64>().is_ok()
            && (spans[idx + 3].2 == "-" || spans[idx + 3].2.ends_with('%'))
    }) else {
        return Err("Sortie df inattendue".to_string());
    };

    let total_bytes = spans[i].2.parse::<u64>().unwrap_or(0);
    let used_bytes = spans[i + 1].2.parse::<u64>().unwrap_or(0);
    let avail_bytes = spans[i + 2].2.parse::<u64>().unwrap_or(0);
    let real_mount = line[spans[i + 4].0..].to_string();
    Ok((total_bytes, used_bytes, avail_bytes, real_mount))
}

fn format_snapshot_id(real_mount: &str, now: DateTime<Utc>) -> String {
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "snap-{}-{}-{:x}",
        real_mount.replace('/', "_"),
        now.format("%Y%m%d-%H%M%S-%3f"),
        seq
    )
}

/// Capture un instantané d'occupation disque (via `df -B1`) pour le point de montage donné
/// et l'enregistre dans SQLite (`storage_snapshots`).
pub fn capture_mount_snapshot(
    mount_point: &str,
    top_dirs_json: String,
) -> Result<StorageSnapshot, String> {
    let out = cmd::run_cmd("df", &["-B1", "-P", "--", mount_point], 4)
        .ok_or_else(|| "Commande df indisponible".to_string())?;
    if out.timed_out || out.cancelled || out.exit_code != 0 {
        return Err(format!(
            "Échec df pour {} (code={}, timeout={})",
            mount_point, out.exit_code, out.timed_out
        ));
    }
    let line = out
        .stdout
        .lines()
        .nth(1)
        .ok_or_else(|| format!("Point de montage introuvable : {}", mount_point))?;
    let (total_bytes, used_bytes, avail_bytes, real_mount) = parse_df_snapshot_line(line)?;

    let now = Utc::now();
    let snap = StorageSnapshot {
        snapshot_id: format_snapshot_id(&real_mount, now),
        created_at: now.to_rfc3339(),
        mount_point: real_mount,
        total_bytes,
        used_bytes,
        avail_bytes,
        top_dirs_json,
    };

    let db = HistoryStore::default_path();
    let store = HistoryStore::open(&db).map_err(|e| e.to_string())?;
    store.record_storage_snapshot(&snap).map_err(|e| e.to_string())?;
    Ok(snap)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_df_snapshot_line_preserves_spaces_in_mount_and_device() {
        let line1 = "/dev/sdb1 1000000 400000 600000 40% /media/user/My Disk";
        let res1 = parse_df_snapshot_line(line1);
        assert_eq!(
            res1,
            Ok((1_000_000, 400_000, 600_000, "/media/user/My Disk".to_string()))
        );

        let line2 = "//srv/My Share 2000 1000 1000 50% /mnt/My  Disk";
        let res2 = parse_df_snapshot_line(line2);
        assert_eq!(
            res2,
            Ok((2_000, 1_000, 1_000, "/mnt/My  Disk".to_string()))
        );
    }

    #[test]
    fn format_snapshot_id_includes_milliseconds_and_avoids_same_second_collision() {
        let now = Utc::now();
        let id1 = format_snapshot_id("/home", now);
        let id2 = format_snapshot_id("/home", now);
        assert_ne!(id1, id2);
        assert!(id1.starts_with("snap-_home-"));
    }
}
