use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use sysaudit_core::cmd;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MountInfo {
    pub device: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
    pub used_pct: f32,
    pub inodes_total: u64,
    pub inodes_used: u64,
    pub inodes_pct: f32,
}

const IGNORED_FS_TYPES: &[&str] = &[
    "tmpfs",
    "devtmpfs",
    "squashfs",
    "overlay",
    "efivarfs",
    "proc",
    "sysfs",
    "cgroup",
    "cgroup2",
    "autofs",
    "devpts",
    "pstore",
    "tracefs",
    "debugfs",
    "ramfs",
    "securityfs",
    "mqueue",
    "hugetlbfs",
    "fuse.portal",
    "fuse.gvfsd-fuse",
    "fuse.revokefs-fuse",
    "nsfs",
    "bpf",
    "fusectl",
    "configfs",
    "rpc_pipefs",
    "binfmt_misc",
];

fn is_ignored_mount(device: &str, fs_type: &str, mount_point: &str) -> bool {
    let fs_low = fs_type.to_ascii_lowercase();
    if IGNORED_FS_TYPES.contains(&fs_low.as_str()) {
        return true;
    }
    if device.starts_with("/dev/loop") || device.starts_with("/dev/zram") {
        return true;
    }
    mount_point.starts_with("/proc")
        || mount_point.starts_with("/sys")
        || mount_point.starts_with("/dev")
        || mount_point.starts_with("/run/user")
        || mount_point.starts_with("/snap")
}

fn tokenize_spans(line: &str) -> Vec<(usize, usize, &str)> {
    let mut spans = Vec::new();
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
    spans
}

fn unescape_mountinfo_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Parse `/proc/self/mountinfo` en map `mount_point -> (device_source, fs_type)`.
pub fn parse_mountinfo_map(mountinfo: &str) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let Some(raw_mp) = left.split_whitespace().nth(4) else {
            continue;
        };
        let mut right_parts = right.split_whitespace();
        let Some(fs_type) = right_parts.next() else {
            continue;
        };
        let source = right_parts.next().unwrap_or("");
        let mp = unescape_mountinfo_field(raw_mp);
        let dev = unescape_mountinfo_field(source);
        map.insert(mp, (dev, fs_type.to_string()));
    }
    map
}

fn compute_user_used_pct(used_bytes: u64, avail_bytes: u64, total_bytes: u64) -> f32 {
    let user_total = used_bytes.saturating_add(avail_bytes);
    if user_total > 0 {
        (used_bytes as f64 / user_total as f64).clamp(0.0, 1.0) as f32
    } else if total_bytes > 0 {
        (used_bytes as f64 / total_bytes as f64).clamp(0.0, 1.0) as f32
    } else {
        0.0
    }
}

fn is_u64_or_dash(s: &str) -> bool {
    s == "-" || s.parse::<u64>().is_ok()
}

fn is_pct_or_dash(s: &str) -> bool {
    s == "-" || s.ends_with('%')
}

/// Parse la sortie de `df -i -P` en map `mount_point -> (inodes_total, inodes_used, inodes_pct)`.
pub fn parse_df_inodes_output(stdout: &str) -> HashMap<String, (u64, u64, f32)> {
    let mut map = HashMap::new();
    for line in stdout.lines().skip(1) {
        let spans = tokenize_spans(line);
        if spans.len() < 6 {
            continue;
        }
        let Some(i) = (1..spans.len()).find(|&idx| {
            idx + 4 < spans.len()
                && is_u64_or_dash(spans[idx].2)
                && is_u64_or_dash(spans[idx + 1].2)
                && is_u64_or_dash(spans[idx + 2].2)
                && is_pct_or_dash(spans[idx + 3].2)
        }) else {
            continue;
        };

        let total = spans[i].2.parse::<u64>().unwrap_or(0);
        let used = spans[i + 1].2.parse::<u64>().unwrap_or(0);
        let free = spans[i + 2].2.parse::<u64>().unwrap_or(0);
        let user_total = used.saturating_add(free);
        let pct = if user_total > 0 {
            (used as f64 / user_total as f64).clamp(0.0, 1.0) as f32
        } else if total > 0 {
            (used as f64 / total as f64).clamp(0.0, 1.0) as f32
        } else {
            spans[i + 3]
                .2
                .trim_end_matches('%')
                .parse::<f32>()
                .map(|v| (v / 100.0).clamp(0.0, 1.0))
                .unwrap_or(0.0)
        };
        let mount_point = line[spans[i + 4].0..].to_string();
        map.insert(mount_point, (total, used, pct));
    }
    map
}

/// Parse la sortie de `df -B1 -T -P` combinée avec les statistiques inodes.
pub fn parse_df_mounts(
    bytes_stdout: &str,
    inodes_map: &HashMap<String, (u64, u64, f32)>,
) -> Vec<MountInfo> {
    let mut seen_mounts: HashSet<String> = HashSet::new();
    let mut mounts = Vec::new();

    for line in bytes_stdout.lines().skip(1) {
        let spans = tokenize_spans(line);
        if spans.len() < 7 {
            continue;
        }
        let Some(i) = (2..spans.len()).find(|&idx| {
            idx + 4 < spans.len()
                && spans[idx].2.parse::<u64>().is_ok()
                && spans[idx + 1].2.parse::<u64>().is_ok()
                && spans[idx + 2].2.parse::<u64>().is_ok()
                && is_pct_or_dash(spans[idx + 3].2)
        }) else {
            continue;
        };

        let device = &line[spans[0].0..spans[i - 2].1];
        let fs_type = spans[i - 1].2;
        let total_bytes = spans[i].2.parse::<u64>().unwrap_or(0);
        let used_bytes = spans[i + 1].2.parse::<u64>().unwrap_or(0);
        let avail_bytes = spans[i + 2].2.parse::<u64>().unwrap_or(0);
        let mount_point = line[spans[i + 4].0..].to_string();

        if total_bytes == 0 || is_ignored_mount(device, fs_type, &mount_point) {
            continue;
        }
        if !seen_mounts.insert(mount_point.clone()) {
            continue;
        }

        let used_pct = compute_user_used_pct(used_bytes, avail_bytes, total_bytes);
        let (inodes_total, inodes_used, inodes_pct) = inodes_map
            .get(&mount_point)
            .copied()
            .unwrap_or((0, 0, 0.0));

        mounts.push(MountInfo {
            device: device.to_string(),
            mount_point,
            fs_type: fs_type.to_string(),
            total_bytes,
            used_bytes,
            avail_bytes,
            used_pct,
            inodes_total,
            inodes_used,
            inodes_pct,
        });
    }

    mounts.sort_by(|a, b| {
        let a_root = a.mount_point != "/";
        let b_root = b.mount_point != "/";
        a_root
            .cmp(&b_root)
            .then_with(|| a.mount_point.cmp(&b.mount_point))
    });
    mounts
}

/// Liste les partitions locales/réelles montées (`df -l` pour éviter les blocages NFS + `/proc/self/mountinfo`).
pub fn list_real_mounts() -> Vec<MountInfo> {
    let Some(bytes_out) = cmd::run_cmd("df", &["-l", "-B1", "-T", "-P"], 5) else {
        return Vec::new();
    };
    if bytes_out.timed_out || bytes_out.cancelled {
        return Vec::new();
    }
    let inodes_map = cmd::run_cmd("df", &["-l", "-i", "-P"], 5)
        .filter(|o| !o.timed_out && !o.cancelled)
        .map(|o| parse_df_inodes_output(&o.stdout))
        .unwrap_or_default();

    let mut mounts = parse_df_mounts(&bytes_out.stdout, &inodes_map);
    if let Ok(mi) = fs::read_to_string("/proc/self/mountinfo") {
        let mi_map = parse_mountinfo_map(&mi);
        for m in &mut mounts {
            if let Some((dev, fs_type)) = mi_map.get(&m.mount_point) {
                if !dev.is_empty() {
                    m.device = dev.clone();
                }
                if !fs_type.is_empty() {
                    m.fs_type = fs_type.clone();
                }
            }
        }
    }
    mounts
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_mounts_with_inodes_and_filters_pseudo_fs() {
        let df_bytes = "\
Filesystem     Type     1024-blocks        Used   Available Capacity Mounted on\n\
/dev/nvme0n1p2 ext4     80000000000 50000000000 30000000000      63% /\n\
tmpfs          tmpfs     4000000000     1000000  3999000000       1% /run\n\
efivarfs       efivarfs      131072      120000       11072      92% /sys/firmware/efi/efivars\n\
/dev/nvme0n1p3 ext4    400000000000 100000000000 300000000000     25% /data\n\
/dev/loop0     squashfs    50000000    50000000           0     100% /snap/core\n";

        let df_inodes = "\
Filesystem       Inodes  IUsed    IFree IUse% Mounted on\n\
/dev/nvme0n1p2  5000000 500000  4500000   10% /\n\
/dev/nvme0n1p3 25000000 250000 24750000    1% /data\n";

        let inodes = parse_df_inodes_output(df_inodes);
        let mounts = parse_df_mounts(df_bytes, &inodes);

        assert_eq!(mounts.len(), 2);
        assert_eq!(mounts[0].mount_point, "/");
        assert_eq!(mounts[0].fs_type, "ext4");
        assert_eq!(mounts[0].inodes_total, 5_000_000);
        assert!((mounts[0].inodes_pct - 0.10).abs() < 0.01);
        assert_eq!(mounts[1].mount_point, "/data");
    }

    #[test]
    fn handles_spaces_in_device_and_mount_and_user_facing_pct() {
        let df_bytes = "\
Filesystem     Type     1024-blocks        Used   Available Capacity Mounted on\n\
//srv/My Share cifs          100000       95000           0     100% /mnt/My  Disk\n";
        let df_inodes = "\
Filesystem       Inodes  IUsed    IFree IUse% Mounted on\n\
//srv/My Share     1000    250      750   25% /mnt/My  Disk\n";

        let inodes = parse_df_inodes_output(df_inodes);
        let mounts = parse_df_mounts(df_bytes, &inodes);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].device, "//srv/My Share");
        assert_eq!(mounts[0].mount_point, "/mnt/My  Disk");
        assert!((mounts[0].used_pct - 1.0).abs() < 0.001);
        assert!((mounts[0].inodes_pct - 0.25).abs() < 0.001);

        let mi = "42 25 0:36 / /mnt/My\\040\\040Disk rw,relatime - cifs //srv/My\\040Share rw\n";
        let mi_map = parse_mountinfo_map(mi);
        assert_eq!(
            mi_map.get("/mnt/My  Disk"),
            Some(&("//srv/My Share".to_string(), "cifs".to_string()))
        );
    }
}
