use crate::attrib::attribute_pid_rootless;
use crate::config::{alerts_path, config_path, pid_path, state_dir, state_path, AppConfig};
use crate::format::{fmt_bytes, fmt_local_time, now_unix_secs, truncate_str};
use crate::macos::{
    get_pid_rusage, read_disk_hardware_stats, sample_all_processes, send_macos_notification,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static FLUSH_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

extern "C" fn handle_flush(_sig: libc::c_int) {
    FLUSH_FLAG.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupReport {
    pub w1m: [u64; 2],
    pub w15m: [u64; 2],
    pub w1h: [u64; 2],
    pub w24h: [u64; 2],
    pub since_start: [u64; 2],
    pub procs_seen: usize,
    pub active_pids: Vec<i32>,
    pub sample_cmd: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HardwareWindow {
    pub total_written_since_boot: u64,
    pub written_1h: u64,
    pub written_24h: u64,
    pub written_since_start: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonState {
    pub version: u32,
    pub daemon_pid: i32,
    pub started_at: f64,
    pub updated_at: f64,
    pub uptime_sec: f64,
    pub self_phys_write: u64,
    pub self_log_write: u64,
    pub hardware: HardwareWindow,
    pub groups: HashMap<String, GroupReport>,
    pub minute_buckets: BTreeMap<i64, HashMap<String, [u64; 2]>>,
    pub hw_minute_buckets: BTreeMap<i64, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertFileEntry {
    pub path: String,
    pub size: u64,
    pub size_delta: i64,
    pub diagnoses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertRecord {
    pub ts: f64,
    pub time_str: String,
    pub kind: String,
    pub group: String,
    pub pid: i32,
    pub phys_write: u64,
    pub log_write: u64,
    pub reason: String,
    pub changed_files: Vec<AlertFileEntry>,
    pub warnings: Vec<String>,
}

pub struct RollingAggregator {
    pub max_minutes: i64,
    pub minute_buckets: BTreeMap<i64, HashMap<String, [u64; 2]>>,
    pub hw_minute_buckets: BTreeMap<i64, u64>,
    pub recent_samples: VecDeque<(f64, HashMap<String, (u64, u64)>)>,
    pub total_by_group: HashMap<String, [u64; 2]>,
    pub seen_proc_keys: HashMap<String, HashSet<(i32, u64)>>,
    pub persisted_proc_counts: HashMap<String, usize>,
    pub latest_group_pids: HashMap<String, Vec<i32>>,
    pub latest_group_cmd: HashMap<String, String>,
    pub hw_total_since_start: u64,
    pub hw_latest_boot_bytes: u64,
    pub started_at: f64,
}

impl RollingAggregator {
    pub fn new(retention_hours: u64) -> Self {
        Self {
            max_minutes: (retention_hours.max(1) * 60) as i64,
            minute_buckets: BTreeMap::new(),
            hw_minute_buckets: BTreeMap::new(),
            recent_samples: VecDeque::new(),
            total_by_group: HashMap::new(),
            seen_proc_keys: HashMap::new(),
            persisted_proc_counts: HashMap::new(),
            latest_group_pids: HashMap::new(),
            latest_group_cmd: HashMap::new(),
            hw_total_since_start: 0,
            hw_latest_boot_bytes: 0,
            started_at: now_unix_secs(),
        }
    }

    pub fn record_deltas(
        &mut self,
        now: f64,
        deltas: HashMap<String, (u64, u64)>,
        group_pids: HashMap<String, Vec<i32>>,
        group_cmd: HashMap<String, String>,
        proc_keys: HashMap<String, Vec<(i32, u64)>>,
        hw_delta: u64,
        hw_boot_bytes: u64,
    ) {
        let minute_key = (now as i64) / 60;
        if hw_boot_bytes > 0 {
            self.hw_latest_boot_bytes = hw_boot_bytes;
        }
        if hw_delta > 0 {
            *self.hw_minute_buckets.entry(minute_key).or_insert(0) += hw_delta;
            self.hw_total_since_start = self.hw_total_since_start.saturating_add(hw_delta);
        }

        if !deltas.is_empty() {
            let bucket = self.minute_buckets.entry(minute_key).or_default();
            for (grp, (dpw, dlw)) in &deltas {
                if *dpw == 0 && *dlw == 0 {
                    continue;
                }
                let e = bucket.entry(grp.clone()).or_insert([0, 0]);
                e[0] = e[0].saturating_add(*dpw);
                e[1] = e[1].saturating_add(*dlw);

                let tot = self.total_by_group.entry(grp.clone()).or_insert([0, 0]);
                tot[0] = tot[0].saturating_add(*dpw);
                tot[1] = tot[1].saturating_add(*dlw);
            }
            self.recent_samples.push_back((now, deltas));
        }

        for (grp, keys) in proc_keys {
            let set = self.seen_proc_keys.entry(grp).or_default();
            for k in keys {
                set.insert(k);
            }
        }
        self.latest_group_pids = group_pids;
        for (g, cmd) in group_cmd {
            self.latest_group_cmd.insert(g, cmd);
        }

        // Prune old samples & buckets
        let cutoff = now - 90.0;
        while let Some((ts, _)) = self.recent_samples.front() {
            if *ts < cutoff {
                self.recent_samples.pop_front();
            } else {
                break;
            }
        }
        let min_minute = minute_key - self.max_minutes;
        while let Some(&first_key) = self.minute_buckets.keys().next() {
            if first_key < min_minute {
                self.minute_buckets.remove(&first_key);
            } else {
                break;
            }
        }
        while let Some(&first_key) = self.hw_minute_buckets.keys().next() {
            if first_key < min_minute {
                self.hw_minute_buckets.remove(&first_key);
            } else {
                break;
            }
        }
    }

    pub fn sum_last_seconds(&self, now: f64, secs: f64) -> HashMap<String, (u64, u64)> {
        let cutoff = now - secs;
        let mut out: HashMap<String, (u64, u64)> = HashMap::new();
        for (ts, deltas) in &self.recent_samples {
            if *ts >= cutoff {
                for (g, (pw, lw)) in deltas {
                    let e = out.entry(g.clone()).or_insert((0, 0));
                    e.0 = e.0.saturating_add(*pw);
                    e.1 = e.1.saturating_add(*lw);
                }
            }
        }
        out
    }

    pub fn sum_last_minutes(&self, now: f64, minutes: i64) -> HashMap<String, (u64, u64)> {
        let cur = (now as i64) / 60;
        let start = cur - minutes + 1;
        let mut out: HashMap<String, (u64, u64)> = HashMap::new();
        for (_, bucket) in self.minute_buckets.range(start..) {
            for (g, [pw, lw]) in bucket {
                let e = out.entry(g.clone()).or_insert((0, 0));
                e.0 = e.0.saturating_add(*pw);
                e.1 = e.1.saturating_add(*lw);
            }
        }
        out
    }

    fn sum_hw_minutes(&self, now: f64, minutes: i64) -> u64 {
        let cur = (now as i64) / 60;
        let start = cur - minutes + 1;
        self.hw_minute_buckets
            .range(start..)
            .map(|(_, v)| *v)
            .fold(0u64, u64::saturating_add)
    }

    pub fn export_state(&self, now: f64, daemon_pid: i32) -> DaemonState {
        let w1m = self.sum_last_seconds(now, 60.0);
        let w15m = self.sum_last_minutes(now, 15);
        let w1h = self.sum_last_minutes(now, 60);
        let w24h = self.sum_last_minutes(now, 1440);

        let mut all_groups: HashSet<String> = HashSet::new();
        all_groups.extend(self.total_by_group.keys().cloned());
        all_groups.extend(w24h.keys().cloned());
        all_groups.extend(w1m.keys().cloned());

        let mut groups = HashMap::new();
        for g in all_groups {
            let tot = self.total_by_group.get(&g).copied().unwrap_or([0, 0]);
            let seen_now = self.seen_proc_keys.get(&g).map(|s| s.len()).unwrap_or(0);
            let seen_prev = self.persisted_proc_counts.get(&g).copied().unwrap_or(0);
            let (p1, l1) = w1m.get(&g).copied().unwrap_or((0, 0));
            let (p15, l15) = w15m.get(&g).copied().unwrap_or((0, 0));
            let (p60, l60) = w1h.get(&g).copied().unwrap_or((0, 0));
            let (p24, l24) = w24h.get(&g).copied().unwrap_or((0, 0));

            groups.insert(
                g.clone(),
                GroupReport {
                    w1m: [p1, l1],
                    w15m: [p15, l15],
                    w1h: [p60, l60],
                    w24h: [p24, l24],
                    since_start: tot,
                    procs_seen: seen_now.max(seen_prev),
                    active_pids: self
                        .latest_group_pids
                        .get(&g)
                        .map(|v| v.iter().copied().take(8).collect())
                        .unwrap_or_default(),
                    sample_cmd: self
                        .latest_group_cmd
                        .get(&g)
                        .map(|s| truncate_str(s, 180))
                        .unwrap_or_default(),
                },
            );
        }

        let self_io = get_pid_rusage(daemon_pid);
        let (self_pw, self_lw) = self_io
            .map(|i| (i.ri_diskio_byteswritten, i.ri_logical_writes))
            .unwrap_or((0, 0));

        DaemonState {
            version: 2,
            daemon_pid,
            started_at: self.started_at,
            updated_at: now,
            uptime_sec: (now - self.started_at).max(1.0),
            self_phys_write: self_pw,
            self_log_write: self_lw,
            hardware: HardwareWindow {
                total_written_since_boot: self.hw_latest_boot_bytes,
                written_1h: self.sum_hw_minutes(now, 60),
                written_24h: self.sum_hw_minutes(now, 1440),
                written_since_start: self.hw_total_since_start,
            },
            groups,
            minute_buckets: self.minute_buckets.clone(),
            hw_minute_buckets: self.hw_minute_buckets.clone(),
        }
    }

    pub fn load_previous(&mut self, path: &Path) {
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        let Ok(prev) = serde_json::from_str::<DaemonState>(&text) else {
            return;
        };
        let min_minute = (now_unix_secs() as i64) / 60 - self.max_minutes;
        for (mk, b) in prev.minute_buckets {
            if mk >= min_minute {
                self.minute_buckets.insert(mk, b);
            }
        }
        for (mk, v) in prev.hw_minute_buckets {
            if mk >= min_minute {
                self.hw_minute_buckets.insert(mk, v);
            }
        }
        for (g, rep) in prev.groups {
            self.total_by_group.insert(g.clone(), rep.since_start);
            self.persisted_proc_counts.insert(g.clone(), rep.procs_seen);
            if !rep.sample_cmd.is_empty() {
                self.latest_group_cmd.insert(g, rep.sample_cmd);
            }
        }
        self.hw_total_since_start = prev.hardware.written_since_start;
        if prev.started_at > 0.0 {
            self.started_at = prev.started_at;
        }
    }
}

pub struct DiskWatchDaemon {
    config: AppConfig,
    config_mtime: i64,
    agg: RollingAggregator,
    prev_procs: HashMap<(i32, u64), (u64, u64)>,
    prev_hw_written: Option<u64>,
    last_hw_poll: f64,
    last_alert_ts: HashMap<(String, String), f64>,
}

impl DiskWatchDaemon {
    pub fn new(config: AppConfig) -> Self {
        let mtime = fs::metadata(config_path()).map(|m| m.mtime()).unwrap_or(0);
        let agg = RollingAggregator::new(config.retention_hours);
        Self {
            config,
            config_mtime: mtime,
            agg,
            prev_procs: HashMap::new(),
            prev_hw_written: None,
            last_hw_poll: 0.0,
            last_alert_ts: HashMap::new(),
        }
    }

    fn maybe_reload_config(&mut self) {
        if let Ok(md) = fs::metadata(config_path()) {
            let mt = md.mtime();
            if mt != self.config_mtime {
                self.config_mtime = mt;
                self.config = AppConfig::load();
                self.agg.max_minutes = (self.config.retention_hours.max(1) * 60) as i64;
            }
        }
    }

    fn atomic_write_state(&self, now: f64) {
        let dir = state_dir();
        let _ = fs::create_dir_all(&dir);
        let state = self.agg.export_state(now, std::process::id() as i32);
        if let Ok(json) = serde_json::to_string(&state) {
            let tmp = dir.join("state.json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, state_path());
            }
        }
    }

    fn append_alert(&self, record: &AlertRecord) {
        let _ = fs::create_dir_all(state_dir());
        if let Ok(line) = serde_json::to_string(record) {
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(alerts_path()) {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    fn check_alerts(&mut self, now: f64, group_top_pid: &HashMap<String, (i32, u64)>) {
        if !self.config.alerts.enabled {
            return;
        }
        let burst_bytes = (self.config.thresholds.burst_1m_mib * 1024.0 * 1024.0) as u64;
        let sustained_bytes = (self.config.thresholds.sustained_15m_mib * 1024.0 * 1024.0) as u64;
        let daily_15m_bytes =
            ((self.config.thresholds.daily_projected_gib * 1024.0 * 1024.0 * 1024.0) / 96.0) as u64;
        let effective_15m = sustained_bytes.min(daily_15m_bytes.max(1));

        let w1m = self.agg.sum_last_seconds(now, 60.0);
        let w15m = self.agg.sum_last_minutes(now, 15);

        let mut candidates: Vec<(String, String, u64, u64, String)> = Vec::new();
        for (grp, (pw, lw)) in &w1m {
            if self.config.is_ignored(grp) {
                continue;
            }
            if burst_bytes > 0 && *pw >= burst_bytes {
                candidates.push((
                    grp.clone(),
                    "burst_1m".to_string(),
                    *pw,
                    *lw,
                    format!("1分钟物理写入 {} (逻辑 {})", fmt_bytes(*pw as f64), fmt_bytes(*lw as f64)),
                ));
            }
        }
        for (grp, (pw, lw)) in &w15m {
            if self.config.is_ignored(grp) {
                continue;
            }
            if effective_15m > 0 && *pw >= effective_15m {
                let daily = (*pw as f64) * 96.0;
                candidates.push((
                    grp.clone(),
                    "sustained_15m".to_string(),
                    *pw,
                    *lw,
                    format!("15分钟物理写入 {} (折合 {}/天)", fmt_bytes(*pw as f64), fmt_bytes(daily)),
                ));
            }
        }

        for (grp, kind, pw, lw, reason) in candidates {
            let key = (grp.clone(), kind.clone());
            let last = self.last_alert_ts.get(&key).copied().unwrap_or(0.0);
            if now - last < self.config.alerts.cooldown_sec as f64 {
                continue;
            }
            self.last_alert_ts.insert(key, now);

            let top_pid = group_top_pid.get(&grp).map(|(p, _)| *p).unwrap_or(0);
            let mut changed_files = Vec::new();
            let mut warnings = Vec::new();

            if top_pid > 0 && self.config.alerts.auto_inspect_on_alert {
                let attr = attribute_pid_rootless(
                    top_pid,
                    self.config.alerts.auto_inspect_sec,
                    self.config.thresholds.write_amplification_ratio,
                );
                changed_files = attr
                    .changed_files
                    .into_iter()
                    .take(6)
                    .map(|c| AlertFileEntry {
                        path: c.path,
                        size: c.size,
                        size_delta: c.size_delta,
                        diagnoses: c.diagnoses,
                    })
                    .collect();
                warnings = attr.warnings;
            }

            let record = AlertRecord {
                ts: now,
                time_str: fmt_local_time(now as i64, "%Y-%m-%d %H:%M:%S"),
                kind,
                group: grp.clone(),
                pid: top_pid,
                phys_write: pw,
                log_write: lw,
                reason: reason.clone(),
                changed_files: changed_files.clone(),
                warnings,
            };
            self.append_alert(&record);
            FLUSH_FLAG.store(true, Ordering::SeqCst);

            if self.config.alerts.macos_notification {
                let hint = changed_files
                    .first()
                    .and_then(|f| Path::new(&f.path).file_name().and_then(|n| n.to_str()))
                    .unwrap_or("运行 diskwatch alerts 查看");
                send_macos_notification(
                    "DiskWatch 刷盘告警",
                    &format!("{grp} (PID {top_pid})"),
                    &format!("{reason} | 文件: {hint}"),
                );
            }
        }
    }

    pub fn step(&mut self) {
        self.maybe_reload_config();
        let now = now_unix_secs();
        let snaps = sample_all_processes(true);

        let mut deltas: HashMap<String, (u64, u64)> = HashMap::new();
        let mut group_pids_pw: HashMap<String, Vec<(u64, i32)>> = HashMap::new();
        let mut group_cmd: HashMap<String, String> = HashMap::new();
        let mut proc_keys: HashMap<String, Vec<(i32, u64)>> = HashMap::new();
        let mut group_top_pid: HashMap<String, (i32, u64)> = HashMap::new();
        let mut new_prev: HashMap<(i32, u64), (u64, u64)> = HashMap::with_capacity(snaps.len());

        let is_first = self.prev_procs.is_empty();

        for s in snaps {
            let key = (s.pid, s.start_abstime);
            new_prev.insert(key, (s.phys_write, s.log_write));
            group_pids_pw.entry(s.group.clone()).or_default().push((s.phys_write, s.pid));
            proc_keys.entry(s.group.clone()).or_default().push(key);
            if !s.cmdline.is_empty() {
                group_cmd.entry(s.group.clone()).or_insert(s.cmdline);
            }

            let (dpw, dlw) = if let Some(&(ppw, plw)) = self.prev_procs.get(&key) {
                (s.phys_write.saturating_sub(ppw), s.log_write.saturating_sub(plw))
            } else if !is_first {
                (s.phys_write, s.log_write)
            } else {
                (0, 0)
            };

            if dpw > 0 || dlw > 0 {
                let e = deltas.entry(s.group.clone()).or_insert((0, 0));
                e.0 = e.0.saturating_add(dpw);
                e.1 = e.1.saturating_add(dlw);
                let best = group_top_pid.entry(s.group.clone()).or_insert((s.pid, 0));
                if dpw >= best.1 {
                    *best = (s.pid, dpw);
                }
            }
        }

        // Poll hardware SSD counter once every 60 seconds (very lightweight)
        let mut hw_delta = 0u64;
        let mut hw_boot = 0u64;
        if now - self.last_hw_poll >= 60.0 || self.prev_hw_written.is_none() {
            self.last_hw_poll = now;
            let hw = read_disk_hardware_stats(false);
            hw_boot = hw.total_bytes_written_since_boot;
            if let Some(prev_hw) = self.prev_hw_written {
                hw_delta = hw_boot.saturating_sub(prev_hw);
            }
            if hw_boot > 0 {
                self.prev_hw_written = Some(hw_boot);
            }
        }

        let group_pids: HashMap<String, Vec<i32>> = group_pids_pw
            .into_iter()
            .map(|(g, mut lst)| {
                lst.sort_by(|a, b| b.0.cmp(&a.0));
                (g, lst.into_iter().map(|(_, p)| p).collect())
            })
            .collect();

        self.prev_procs = new_prev;
        self.agg.record_deltas(now, deltas, group_pids, group_cmd, proc_keys, hw_delta, hw_boot);

        if !is_first {
            self.check_alerts(now, &group_top_pid);
        }
    }

    pub fn run(&mut self) {
        let _ = fs::create_dir_all(state_dir());
        let _ = AppConfig::ensure_default_file();
        self.agg.load_previous(&state_path());

        let my_pid = std::process::id();
        let _ = fs::write(pid_path(), my_pid.to_string());

        unsafe {
            libc::signal(libc::SIGTERM, handle_stop as *const () as libc::sighandler_t);
            libc::signal(libc::SIGINT, handle_stop as *const () as libc::sighandler_t);
            libc::signal(libc::SIGUSR1, handle_flush as *const () as libc::sighandler_t);
        }

        self.step();
        let mut last_flush = now_unix_secs();
        self.atomic_write_state(last_flush);

        while !STOP_FLAG.load(Ordering::SeqCst) {
            for _ in 0..self.config.poll_interval_sec {
                if STOP_FLAG.load(Ordering::SeqCst) {
                    break;
                }
                if FLUSH_FLAG.swap(false, Ordering::SeqCst) {
                    let now = now_unix_secs();
                    self.atomic_write_state(now);
                    last_flush = now;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            if STOP_FLAG.load(Ordering::SeqCst) {
                break;
            }
            self.step();
            let now = now_unix_secs();
            if FLUSH_FLAG.swap(false, Ordering::SeqCst)
                || now - last_flush >= self.config.flush_interval_sec as f64
            {
                self.atomic_write_state(now);
                last_flush = now;
            }
        }

        self.atomic_write_state(now_unix_secs());
        if let Ok(s) = fs::read_to_string(pid_path()) {
            if s.trim() == my_pid.to_string() {
                let _ = fs::remove_file(pid_path());
            }
        }
    }
}

pub fn request_daemon_flush(timeout_ms: u64) -> bool {
    let Ok(pid_str) = fs::read_to_string(pid_path()) else {
        return false;
    };
    let Ok(pid) = pid_str.trim().parse::<i32>() else {
        return false;
    };
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }

    let old_mtime = fs::metadata(state_path())
        .map(|m| (m.mtime(), m.mtime_nsec()))
        .unwrap_or((0, 0));

    if unsafe { libc::kill(pid, libc::SIGUSR1) } != 0 {
        return false;
    }

    let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
    while std::time::Instant::now() < deadline {
        if let Ok(m) = fs::metadata(state_path()) {
            if (m.mtime(), m.mtime_nsec()) != old_mtime {
                return true;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_aggregator_counts_exited_short_lived_procs() {
        let mut agg = RollingAggregator::new(24);
        let now = 1_800_000_000.0;
        agg.started_at = now - 120.0;

        let mut d1 = HashMap::new();
        d1.insert("antigravity-acp (T3 CLI)".to_string(), (2_000_000, 3_000_000));
        let mut pk1 = HashMap::new();
        pk1.insert("antigravity-acp (T3 CLI)".to_string(), vec![(100, 11)]);
        agg.record_deltas(now - 20.0, d1, HashMap::new(), HashMap::new(), pk1, 4_000_000, 100_000_000);

        let mut d2 = HashMap::new();
        d2.insert("antigravity-acp (T3 CLI)".to_string(), (1_000_000, 2_000_000));
        let mut pk2 = HashMap::new();
        pk2.insert("antigravity-acp (T3 CLI)".to_string(), vec![(200, 22)]);
        agg.record_deltas(now, d2, HashMap::new(), HashMap::new(), pk2, 2_000_000, 102_000_000);

        let state = agg.export_state(now, 999);
        let grp = &state.groups["antigravity-acp (T3 CLI)"];
        assert_eq!(grp.w1m, [3_000_000, 5_000_000]);
        assert_eq!(grp.since_start, [3_000_000, 5_000_000]);
        assert_eq!(grp.procs_seen, 2);
        assert_eq!(state.hardware.written_1h, 6_000_000);
    }
}
