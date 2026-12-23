use std::collections::VecDeque;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_SAMPLES: usize = 90;
pub const TELEMETRY_BUCKETS: usize = 12;
pub const TELEMETRY_BUCKET_LABELS: [&str; TELEMETRY_BUCKETS] = [
    "-82s", "-75s", "-67s", "-60s", "-52s", "-45s", "-37s", "-30s", "-22s", "-15s", "-7s", "Now",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TelemetryMetric {
    #[default]
    Cpu,
    Ram,
    Net,
    Disk,
}

#[derive(Debug, Clone)]
pub struct ProcessEntry {
    pub pid: u32,
    pub name: String,
    pub rss_mib: f64,
    pub threads: u32,
}

#[derive(Debug, Clone, Default)]
pub struct TelemetrySnapshot {
    pub cpu_pct: f64,
    pub ram_used_mib: u64,
    pub ram_total_mib: u64,
    pub ram_pct: f64,
    pub swap_used_mib: u64,
    pub swap_total_mib: u64,
    pub swap_pct: f64,
    pub max_temp_c: f64,
    pub net_rx_kibs: f64,
    pub net_tx_kibs: f64,
    pub disk_read_kibs: f64,
    pub disk_write_kibs: f64,
    pub top_processes: Vec<ProcessEntry>,
}

pub struct TelemetryCollector {
    rx: Receiver<TelemetrySnapshot>,
    collect_procs: Arc<AtomicBool>,
    stop_flag: Arc<AtomicBool>,
    _worker: Option<std::thread::JoinHandle<()>>,
    pub latest: TelemetrySnapshot,
    pub cpu_history: VecDeque<f64>,
    pub ram_history: VecDeque<f64>,
    pub temp_history: VecDeque<f64>,
    pub net_rx_history: VecDeque<f64>,
    pub net_tx_history: VecDeque<f64>,
    pub disk_read_history: VecDeque<f64>,
    pub disk_write_history: VecDeque<f64>,
}

struct SampleCursor {
    prev_cpu_total: u64,
    prev_cpu_idle: u64,
    prev_net_rx: u64,
    prev_net_tx: u64,
    prev_disk_read_sectors: u64,
    prev_disk_write_sectors: u64,
    last_sample_at: Instant,
}

impl SampleCursor {
    fn new() -> Self {
        let (t, i) = read_cpu_jiffies();
        let (rx, tx) = read_net_bytes();
        let (disk_r, disk_w) = read_disk_sectors();
        Self {
            prev_cpu_total: t,
            prev_cpu_idle: i,
            prev_net_rx: rx,
            prev_net_tx: tx,
            prev_disk_read_sectors: disk_r,
            prev_disk_write_sectors: disk_w,
            last_sample_at: Instant::now(),
        }
    }

    fn collect_snapshot(&mut self, include_procs: bool) -> TelemetrySnapshot {
        let elapsed = self.last_sample_at.elapsed().as_secs_f64().max(0.2);
        self.last_sample_at = Instant::now();

        let (total, idle) = read_cpu_jiffies();
        let dt = total.saturating_sub(self.prev_cpu_total);
        let di = idle.saturating_sub(self.prev_cpu_idle);
        self.prev_cpu_total = total;
        self.prev_cpu_idle = idle;
        let cpu_pct = if dt > 0 {
            ((dt.saturating_sub(di)) as f64 / dt as f64) * 100.0
        } else {
            0.0
        };

        let (ram_used, ram_total, swap_used, swap_total) = read_memory_mib();
        let ram_pct = if ram_total > 0 {
            (ram_used as f64 / ram_total as f64) * 100.0
        } else {
            0.0
        };
        let swap_pct = if swap_total > 0 {
            (swap_used as f64 / swap_total as f64) * 100.0
        } else {
            0.0
        };

        let max_temp_c = read_max_temp_c();

        let (rx, tx) = read_net_bytes();
        let rx_kibs = (rx.saturating_sub(self.prev_net_rx) as f64 / 1024.0) / elapsed;
        let tx_kibs = (tx.saturating_sub(self.prev_net_tx) as f64 / 1024.0) / elapsed;
        self.prev_net_rx = rx;
        self.prev_net_tx = tx;

        let (disk_r, disk_w) = read_disk_sectors();
        let disk_read_kibs =
            ((disk_r.saturating_sub(self.prev_disk_read_sectors) as f64) * 0.5) / elapsed;
        let disk_write_kibs =
            ((disk_w.saturating_sub(self.prev_disk_write_sectors) as f64) * 0.5) / elapsed;
        self.prev_disk_read_sectors = disk_r;
        self.prev_disk_write_sectors = disk_w;

        let top_processes = if include_procs {
            read_top_processes(10)
        } else {
            Vec::new()
        };

        TelemetrySnapshot {
            cpu_pct,
            ram_used_mib: ram_used,
            ram_total_mib: ram_total,
            ram_pct,
            swap_used_mib: swap_used,
            swap_total_mib: swap_total,
            swap_pct,
            max_temp_c,
            net_rx_kibs: rx_kibs,
            net_tx_kibs: tx_kibs,
            disk_read_kibs,
            disk_write_kibs,
            top_processes,
        }
    }
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel();
        let collect_procs = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::new(AtomicBool::new(false));

        let procs_worker = Arc::clone(&collect_procs);
        let stop_worker = Arc::clone(&stop_flag);
        let worker = std::thread::Builder::new()
            .name("sysaudit-telemetry".to_string())
            .spawn(move || {
                let mut cursor = SampleCursor::new();
                let mut last_had_procs = procs_worker.load(Ordering::Relaxed);
                let initial = cursor.collect_snapshot(last_had_procs);
                if tx.send(initial).is_err() {
                    return;
                }
                while !stop_worker.load(Ordering::Relaxed) {
                    for _ in 0..10 {
                        if stop_worker.load(Ordering::Relaxed) {
                            return;
                        }
                        if procs_worker.load(Ordering::Relaxed) && !last_had_procs {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    if stop_worker.load(Ordering::Relaxed) {
                        return;
                    }
                    let want_procs = procs_worker.load(Ordering::Relaxed);
                    last_had_procs = want_procs;
                    let snap = cursor.collect_snapshot(want_procs);
                    if tx.send(snap).is_err() {
                        break;
                    }
                }
            })
            .ok();

        Self {
            rx,
            collect_procs,
            stop_flag,
            _worker: worker,
            latest: TelemetrySnapshot::default(),
            cpu_history: VecDeque::with_capacity(MAX_SAMPLES),
            ram_history: VecDeque::with_capacity(MAX_SAMPLES),
            temp_history: VecDeque::with_capacity(MAX_SAMPLES),
            net_rx_history: VecDeque::with_capacity(MAX_SAMPLES),
            net_tx_history: VecDeque::with_capacity(MAX_SAMPLES),
            disk_read_history: VecDeque::with_capacity(MAX_SAMPLES),
            disk_write_history: VecDeque::with_capacity(MAX_SAMPLES),
        }
    }

    pub fn set_collect_processes(&self, enabled: bool) {
        self.collect_procs.store(enabled, Ordering::Relaxed);
    }

    /// Draine les échantillons collectés par le thread d'arrière-plan (zéro I/O sur le thread UI).
    pub fn drain_updates(&mut self) -> bool {
        let mut updated = false;
        while let Ok(snap) = self.rx.try_recv() {
            push_ring(&mut self.cpu_history, snap.cpu_pct);
            push_ring(&mut self.ram_history, snap.ram_pct);
            push_ring(&mut self.temp_history, snap.max_temp_c);
            push_ring(&mut self.net_rx_history, snap.net_rx_kibs);
            push_ring(&mut self.net_tx_history, snap.net_tx_kibs);
            push_ring(&mut self.disk_read_history, snap.disk_read_kibs);
            push_ring(&mut self.disk_write_history, snap.disk_write_kibs);
            self.latest = snap;
            updated = true;
        }
        updated
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
    }

    pub fn cpu_plot_points(&self) -> Vec<[f64; 2]> {
        series_plot_points(&self.cpu_history, self.latest.cpu_pct)
    }

    pub fn ram_plot_points(&self) -> Vec<[f64; 2]> {
        series_plot_points(&self.ram_history, self.latest.ram_pct)
    }

    pub fn avg_cpu_pct(&self) -> f64 {
        series_avg(&self.cpu_history, self.latest.cpu_pct)
    }

    pub fn peak_cpu_pct(&self) -> f64 {
        self.cpu_history
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .fold(self.latest.cpu_pct.clamp(0.0, 100.0), f64::max)
    }

    #[allow(dead_code)]
    pub fn avg_ram_pct(&self) -> f64 {
        series_avg(&self.ram_history, self.latest.ram_pct)
    }

    pub fn peak_ram_pct(&self) -> f64 {
        self.ram_history
            .iter()
            .copied()
            .filter(|v| v.is_finite())
            .fold(self.latest.ram_pct.clamp(0.0, 100.0), f64::max)
    }

    pub fn bucketed_metric_series(
        &self,
        metric: TelemetryMetric,
    ) -> ([f32; TELEMETRY_BUCKETS], [f32; TELEMETRY_BUCKETS]) {
        match metric {
            TelemetryMetric::Cpu => bucket_avg_and_peak(&self.cpu_history, self.latest.cpu_pct),
            TelemetryMetric::Ram => bucket_avg_and_peak(&self.ram_history, self.latest.ram_pct),
            TelemetryMetric::Net => bucket_dual_avg(
                &self.net_rx_history,
                &self.net_tx_history,
                self.latest.net_rx_kibs,
                self.latest.net_tx_kibs,
            ),
            TelemetryMetric::Disk => bucket_dual_avg(
                &self.disk_read_history,
                &self.disk_write_history,
                self.latest.disk_read_kibs,
                self.latest.disk_write_kibs,
            ),
        }
    }

    #[allow(dead_code)]
    pub fn top_consumers(&self, limit: usize) -> &[ProcessEntry] {
        let count = self.latest.top_processes.len().min(limit);
        &self.latest.top_processes[..count]
    }

    #[allow(dead_code)]
    pub fn health_load_score(&self) -> u8 {
        let cpu_pen = if self.latest.cpu_pct > 70.0 {
            ((self.latest.cpu_pct - 70.0) * 0.7).min(25.0)
        } else {
            0.0
        };
        let ram_pen = if self.latest.ram_pct > 75.0 {
            ((self.latest.ram_pct - 75.0) * 0.9).min(25.0)
        } else {
            0.0
        };
        let swap_pen = if self.latest.swap_pct > 50.0 {
            ((self.latest.swap_pct - 50.0) * 0.3).min(15.0)
        } else {
            0.0
        };
        let temp_pen = if self.latest.max_temp_c > 75.0 {
            ((self.latest.max_temp_c - 75.0) * 1.2).min(25.0)
        } else {
            0.0
        };
        (100.0 - cpu_pen - ram_pen - swap_pen - temp_pen)
            .round()
            .clamp(0.0, 100.0) as u8
    }
}

fn series_plot_points(history: &VecDeque<f64>, fallback: f64) -> Vec<[f64; 2]> {
    if history.len() >= 2 {
        history
            .iter()
            .enumerate()
            .map(|(i, &v)| [i as f64, if v.is_finite() { v } else { 0.0 }])
            .collect()
    } else {
        let v = history
            .front()
            .copied()
            .filter(|x| x.is_finite())
            .unwrap_or(if fallback.is_finite() { fallback } else { 0.0 });
        vec![[0.0, v], [1.0, v]]
    }
}

fn series_avg(history: &VecDeque<f64>, fallback: f64) -> f64 {
    let mut sum = 0.0_f64;
    let mut count = 0usize;
    for &v in history {
        if v.is_finite() {
            sum += v;
            count += 1;
        }
    }
    if count > 0 {
        sum / (count as f64)
    } else if fallback.is_finite() {
        fallback
    } else {
        0.0
    }
}

fn sanitize_nonneg_f32(v: f64) -> f32 {
    if v.is_finite() {
        v.max(0.0) as f32
    } else {
        0.0_f32
    }
}

fn bucket_avg_and_peak(
    history: &VecDeque<f64>,
    fallback: f64,
) -> ([f32; TELEMETRY_BUCKETS], [f32; TELEMETRY_BUCKETS]) {
    let mut avg = [0.0_f32; TELEMETRY_BUCKETS];
    let mut peak = [0.0_f32; TELEMETRY_BUCKETS];
    let len = history.len();

    if len == 0 {
        let fb = sanitize_nonneg_f32(fallback);
        avg[TELEMETRY_BUCKETS - 1] = fb;
        peak[TELEMETRY_BUCKETS - 1] = fb;
        return (avg, peak);
    }

    if len < TELEMETRY_BUCKETS {
        let offset = TELEMETRY_BUCKETS - len;
        for (i, &val) in history.iter().enumerate() {
            let v = sanitize_nonneg_f32(val);
            avg[offset + i] = v;
            peak[offset + i] = v;
        }
        return (avg, peak);
    }

    for b in 0..TELEMETRY_BUCKETS {
        let start = (b * len) / TELEMETRY_BUCKETS;
        let end = (((b + 1) * len) / TELEMETRY_BUCKETS).max(start + 1).min(len);
        let mut sum = 0.0_f64;
        let mut max_v = 0.0_f64;
        let mut cnt = 0usize;
        for idx in start..end {
            if let Some(&raw) = history.get(idx) {
                if raw.is_finite() {
                    let v = raw.max(0.0);
                    sum += v;
                    if v > max_v {
                        max_v = v;
                    }
                    cnt += 1;
                }
            }
        }
        avg[b] = if cnt > 0 {
            sanitize_nonneg_f32(sum / (cnt as f64))
        } else {
            0.0_f32
        };
        peak[b] = sanitize_nonneg_f32(max_v);
    }

    (avg, peak)
}

fn bucket_single_avg(history: &VecDeque<f64>, fallback: f64) -> [f32; TELEMETRY_BUCKETS] {
    let mut avg = [0.0_f32; TELEMETRY_BUCKETS];
    let len = history.len();

    if len == 0 {
        avg[TELEMETRY_BUCKETS - 1] = sanitize_nonneg_f32(fallback);
        return avg;
    }

    if len < TELEMETRY_BUCKETS {
        let offset = TELEMETRY_BUCKETS - len;
        for (i, &val) in history.iter().enumerate() {
            avg[offset + i] = sanitize_nonneg_f32(val);
        }
        return avg;
    }

    for (b, slot) in avg.iter_mut().enumerate().take(TELEMETRY_BUCKETS) {
        let start = (b * len) / TELEMETRY_BUCKETS;
        let end = (((b + 1) * len) / TELEMETRY_BUCKETS).max(start + 1).min(len);
        let mut sum = 0.0_f64;
        let mut cnt = 0usize;
        for idx in start..end {
            if let Some(&raw) = history.get(idx) {
                if raw.is_finite() {
                    sum += raw.max(0.0);
                    cnt += 1;
                }
            }
        }
        *slot = if cnt > 0 {
            sanitize_nonneg_f32(sum / (cnt as f64))
        } else {
            0.0_f32
        };
    }

    avg
}

fn bucket_dual_avg(
    history_a: &VecDeque<f64>,
    history_b: &VecDeque<f64>,
    fallback_a: f64,
    fallback_b: f64,
) -> ([f32; TELEMETRY_BUCKETS], [f32; TELEMETRY_BUCKETS]) {
    (
        bucket_single_avg(history_a, fallback_a),
        bucket_single_avg(history_b, fallback_b),
    )
}

impl Drop for TelemetryCollector {
    fn drop(&mut self) {
        self.stop();
    }
}

fn push_ring(buf: &mut VecDeque<f64>, val: f64) {
    if buf.len() >= MAX_SAMPLES {
        buf.pop_front();
    }
    buf.push_back(val);
}

fn read_cpu_jiffies() -> (u64, u64) {
    let Ok(raw) = fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(first) = raw.lines().next() else {
        return (0, 0);
    };
    let nums: Vec<u64> = first
        .split_whitespace()
        .skip(1)
        .filter_map(|s| s.parse::<u64>().ok())
        .collect();
    let total: u64 = nums.iter().copied().sum();
    let idle = nums.get(3).copied().unwrap_or(0) + nums.get(4).copied().unwrap_or(0);
    (total, idle)
}

fn read_memory_mib() -> (u64, u64, u64, u64) {
    let Ok(raw) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0, 0, 0);
    };
    let get = |k: &str| -> u64 {
        raw.lines()
            .find(|l| l.starts_with(k))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    let mem_total = get("MemTotal:");
    let mem_avail = get("MemAvailable:");
    let swap_total = get("SwapTotal:");
    let swap_free = get("SwapFree:");
    (
        mem_total.saturating_sub(mem_avail) / 1024,
        mem_total / 1024,
        swap_total.saturating_sub(swap_free) / 1024,
        swap_total / 1024,
    )
}

fn read_max_temp_c() -> f64 {
    let mut max_c = 0.0f64;
    if let Ok(rd) = fs::read_dir("/sys/class/thermal") {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if !name.starts_with("thermal_zone") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(entry.path().join("temp")) {
                if let Ok(milli) = raw.trim().parse::<i64>() {
                    let c = (milli as f64) / 1000.0;
                    if c > max_c && c < 140.0 {
                        max_c = c;
                    }
                }
            }
        }
    }
    max_c
}

fn read_net_bytes() -> (u64, u64) {
    let Ok(raw) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in raw.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 9 {
            rx = rx.saturating_add(cols[0]);
            tx = tx.saturating_add(cols[8]);
        }
    }
    (rx, tx)
}

fn is_whole_disk_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with("loop")
        || name.starts_with("ram")
        || name.starts_with("zram")
        || name.starts_with("sr")
        || name.starts_with("fd")
        || name.starts_with("dm-")
        || name.starts_with("md")
    {
        return false;
    }
    if let Some(rest) = name.strip_prefix("nvme") {
        if let Some((_, ns)) = rest.split_once('n') {
            return !ns.is_empty() && !ns.contains('p');
        }
        return false;
    }
    if let Some(rest) = name.strip_prefix("mmcblk") {
        return !rest.is_empty() && !rest.contains('p');
    }
    if name.starts_with("sd")
        || name.starts_with("vd")
        || name.starts_with("hd")
        || name.starts_with("xvd")
    {
        return name.chars().last().is_some_and(|c| c.is_ascii_alphabetic());
    }
    false
}

pub fn parse_diskstats_sectors(raw: &str) -> (u64, u64) {
    let mut read_sectors = 0_u64;
    let mut write_sectors = 0_u64;
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some(&dev_name) = cols.get(2) else {
            continue;
        };
        if !is_whole_disk_name(dev_name) {
            continue;
        }
        let r_sec = cols
            .get(5)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let w_sec = cols
            .get(9)
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        read_sectors = read_sectors.saturating_add(r_sec);
        write_sectors = write_sectors.saturating_add(w_sec);
    }
    (read_sectors, write_sectors)
}

fn read_disk_sectors() -> (u64, u64) {
    let Ok(raw) = fs::read_to_string("/proc/diskstats") else {
        return (0, 0);
    };
    parse_diskstats_sectors(&raw)
}

fn read_top_processes(limit: usize) -> Vec<ProcessEntry> {
    let mut list = Vec::new();
    let Ok(rd) = fs::read_dir("/proc") else {
        return list;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name().to_string_lossy().to_string();
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        let Ok(status) = fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let mut name = String::new();
        let mut rss_kb = 0u64;
        let mut threads = 1u32;
        for line in status.lines() {
            if let Some(v) = line.strip_prefix("Name:") {
                name = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("VmRSS:") {
                rss_kb = v
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("Threads:") {
                threads = v.trim().parse::<u32>().unwrap_or(1);
            }
        }
        if rss_kb > 0 && !name.is_empty() {
            list.push(ProcessEntry {
                pid,
                name,
                rss_mib: (rss_kb as f64) / 1024.0,
                threads,
            });
        }
    }
    list.sort_by(|a, b| b.rss_mib.total_cmp(&a.rss_mib));
    list.truncate(limit);
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_ring_caps_at_max_samples() {
        let mut buf = VecDeque::with_capacity(MAX_SAMPLES);
        for i in 0..(MAX_SAMPLES + 25) {
            push_ring(&mut buf, i as f64);
        }
        assert_eq!(buf.len(), MAX_SAMPLES);
        assert_eq!(buf.front().copied(), Some(25.0));
        assert_eq!(buf.back().copied(), Some((MAX_SAMPLES + 24) as f64));
    }

    #[test]
    fn set_collect_processes_toggles_flag() {
        let mut collector = TelemetryCollector::new();
        assert!(!collector.collect_procs.load(Ordering::Relaxed));
        collector.set_collect_processes(true);
        assert!(collector.collect_procs.load(Ordering::Relaxed));
        collector.set_collect_processes(false);
        assert!(!collector.collect_procs.load(Ordering::Relaxed));
        collector.stop();
    }

    #[test]
    fn telemetry_helpers_compute_points_stats_and_health_score() {
        let mut collector = TelemetryCollector::new();
        collector.cpu_history.clear();
        collector.ram_history.clear();
        collector.latest.cpu_pct = 25.0;
        collector.latest.ram_pct = 40.0;
        collector.latest.swap_pct = 10.0;
        collector.latest.max_temp_c = 55.0;
        collector.latest.top_processes = vec![
            ProcessEntry {
                pid: 10,
                name: "rustc".to_string(),
                rss_mib: 512.0,
                threads: 4,
            },
            ProcessEntry {
                pid: 20,
                name: "firefox".to_string(),
                rss_mib: 256.0,
                threads: 8,
            },
        ];

        assert_eq!(collector.cpu_plot_points().len(), 2);
        collector.cpu_history.extend([10.0, 30.0, 50.0]);
        assert_eq!(collector.cpu_plot_points().len(), 3);
        assert!((collector.avg_cpu_pct() - 30.0).abs() < 1e-6);
        assert!((collector.peak_cpu_pct() - 50.0).abs() < 1e-6);
        assert_eq!(collector.top_consumers(1).len(), 1);
        assert_eq!(collector.health_load_score(), 100);

        collector.latest.cpu_pct = 95.0;
        collector.latest.ram_pct = 95.0;
        collector.latest.max_temp_c = 90.0;
        assert!(collector.health_load_score() < 60);
        collector.stop();
    }

    #[test]
    fn parse_diskstats_sectors_ignores_partitions_and_virtual_devices() {
        let sample = "\
   7       0 loop0 100 0 200 10 0 0 0 0 0 0 0
   8       0 sda 100 0 1000 10 50 0 2000 20 0 0 0
   8       1 sda1 90 0 900 9 40 0 1800 18 0 0 0
 259       0 nvme0n1 200 0 500 15 100 0 300 12 0 0 0
 259       1 nvme0n1p1 150 0 400 10 80 0 250 8 0 0 0
 252       0 zram0 50 0 600 5 50 0 600 5 0 0 0
";
        assert_eq!(parse_diskstats_sectors(sample), (1500, 2300));
    }

    #[test]
    fn bucketed_metric_series_right_aligns_sparse_and_partitions_full_history() {
        let mut collector = TelemetryCollector::new();
        collector.cpu_history.clear();
        collector.cpu_history.extend([12.0, 24.0, 36.0]);
        let (avg, peak) = collector.bucketed_metric_series(TelemetryMetric::Cpu);
        assert_eq!(avg[0], 0.0_f32);
        assert_eq!(avg[TELEMETRY_BUCKETS - 3], 12.0_f32);
        assert_eq!(avg[TELEMETRY_BUCKETS - 2], 24.0_f32);
        assert_eq!(avg[TELEMETRY_BUCKETS - 1], 36.0_f32);
        assert_eq!(peak[TELEMETRY_BUCKETS - 1], 36.0_f32);

        collector.cpu_history.clear();
        for i in 1..=24 {
            collector.cpu_history.push_back(i as f64);
        }
        let (avg_full, peak_full) = collector.bucketed_metric_series(TelemetryMetric::Cpu);
        assert!((avg_full[0] - 1.5_f32).abs() < 1e-4);
        assert_eq!(peak_full[0], 2.0_f32);
        assert!((avg_full[TELEMETRY_BUCKETS - 1] - 23.5_f32).abs() < 1e-4);
        assert_eq!(peak_full[TELEMETRY_BUCKETS - 1], 24.0_f32);
        collector.stop();
    }
}
