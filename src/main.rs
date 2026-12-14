mod attrib;
mod config;
mod daemon;
mod format;
mod macos;
mod service;

use attrib::{attribute_pid_rootless, trace_pids_fs_usage};
use clap::{Parser, Subcommand, ValueEnum};
use config::{alerts_path, config_path, state_path, AppConfig};
use daemon::{request_daemon_flush, AlertRecord, DaemonState, DiskWatchDaemon};
use format::{fmt_bytes, fmt_duration, fmt_local_time, now_unix_secs, truncate_str};
use macos::{read_disk_hardware_stats, sample_all_processes, ProcSnapshot};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static WATCH_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_watch_sigint(_sig: libc::c_int) {
    WATCH_STOP.store(true, Ordering::SeqCst);
}

#[derive(Parser)]
#[command(
    name = "diskwatch",
    version,
    about = "极简超低开销 macOS 24/7 刷盘监测与文件归因工具"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Clone, ValueEnum)]
enum SortBy {
    Phys,
    Log,
    Rate,
}

#[derive(Clone, ValueEnum)]
enum ReportWindow {
    #[value(name = "1m")]
    W1m,
    #[value(name = "15m")]
    W15m,
    #[value(name = "1h")]
    W1h,
    #[value(name = "24h")]
    W24h,
    All,
}

#[derive(Clone, ValueEnum)]
enum ServiceAction {
    Install,
    Uninstall,
    Status,
    Restart,
}

#[derive(Clone, ValueEnum)]
enum ConfigAction {
    Show,
    Path,
    Reset,
}

#[derive(Subcommand)]
enum Commands {
    /// 一键安装并启动 24/7 后台监控 (同 service install)
    Start,
    /// 停止并卸载后台监控 (同 service uninstall)
    Stop,
    /// 查看后台服务状态
    Status,
    /// 重启后台服务
    Restart,
    /// 查看 24/7 后台累计写盘账单 (含已退出的短命进程 + SSD 物理增量)
    Report {
        #[arg(short, long, value_enum, default_value_t = ReportWindow::W24h)]
        window: ReportWindow,
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 查看当前存活进程的累计写盘排行
    Top {
        #[arg(long, value_enum, default_value_t = SortBy::Phys)]
        sort: SortBy,
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        by_group: bool,
        #[arg(long)]
        json: bool,
    },
    /// 实时刷盘速率看板 (叠加后台 1h / 24h 历史数据)
    Watch {
        #[arg(short, long, default_value_t = 3)]
        interval: u64,
        #[arg(short, long, default_value_t = 15)]
        limit: usize,
        /// 仅刷新指定次数后退出 (0 表示持续监控)
        #[arg(short = 'n', long, default_value_t = 0)]
        count: u64,
    },
    /// 免 root 定位指定进程正在写哪些文件 & 诊断写盘病症
    Inspect {
        /// PID 或进程/应用名关键字
        target: String,
        #[arg(short, long, default_value_t = 5)]
        seconds: u64,
        #[arg(long)]
        json: bool,
    },
    /// 内核级精确追踪写入文件与字节数 (需 sudo)
    Trace {
        /// PID 或进程/应用名关键字
        target: String,
        #[arg(short, long, default_value_t = 10)]
        seconds: u64,
        #[arg(short, long, default_value_t = 25)]
        limit: usize,
    },
    /// 查看 SSD 硬件总写入量与 SMART 寿命信息
    Smart,
    /// 查看历史刷盘告警记录
    Alerts {
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
    },
    /// 查看或重置 JSON 阈值配置 (~/.config/diskwatch/config.json)
    Config {
        #[arg(value_enum, default_value_t = ConfigAction::Show)]
        action: ConfigAction,
    },
    /// 前台运行 24/7 监控守护进程 (由 launchd 调用)
    Daemon,
    /// 管理 macOS LaunchAgent 后台服务
    Service {
        #[arg(value_enum)]
        action: ServiceAction,
    },
}

fn resolve_target(target: &str) -> Vec<ProcSnapshot> {
    let snaps = sample_all_processes(true);
    if let Ok(pid) = target.parse::<i32>() {
        return snaps.into_iter().filter(|s| s.pid == pid).collect();
    }
    let q = target.to_lowercase();
    let mut matched: Vec<ProcSnapshot> = snaps
        .into_iter()
        .filter(|s| {
            s.group.to_lowercase().contains(&q)
                || s.cmdline.to_lowercase().contains(&q)
                || s.exe_path.to_lowercase().contains(&q)
        })
        .collect();
    matched.sort_by(|a, b| b.phys_write.cmp(&a.phys_write));
    matched
}

fn cmd_top(sort: SortBy, limit: usize, by_group: bool, as_json: bool) -> i32 {
    let mut snaps = sample_all_processes(true);

    if by_group {
        struct GrpAcc {
            pw: u64,
            lw: u64,
            procs: usize,
            max_up: f64,
            rate_day: f64,
        }
        let mut map: HashMap<String, GrpAcc> = HashMap::new();
        for s in snaps {
            let e = map.entry(s.group).or_insert(GrpAcc {
                pw: 0,
                lw: 0,
                procs: 0,
                max_up: 0.0,
                rate_day: 0.0,
            });
            e.pw = e.pw.saturating_add(s.phys_write);
            e.lw = e.lw.saturating_add(s.log_write);
            e.procs += 1;
            if s.uptime_sec > e.max_up {
                e.max_up = s.uptime_sec;
            }
            if s.uptime_sec >= 60.0 {
                e.rate_day += (s.phys_write as f64 / s.uptime_sec) * 86400.0;
            }
        }
        let mut rows: Vec<(String, GrpAcc)> = map.into_iter().filter(|(_, v)| v.pw > 0 || v.lw > 0).collect();
        match sort {
            SortBy::Phys => rows.sort_by(|a, b| b.1.pw.cmp(&a.1.pw)),
            SortBy::Log => rows.sort_by(|a, b| b.1.lw.cmp(&a.1.lw)),
            SortBy::Rate => rows.sort_by(|a, b| b.1.rate_day.total_cmp(&a.1.rate_day)),
        }
        if as_json {
            let out: Vec<_> = rows
                .into_iter()
                .take(limit)
                .map(|(name, v)| {
                    serde_json::json!({
                        "group": name, "procs": v.procs, "phys_write": v.pw,
                        "log_write": v.lw, "est_per_day": v.rate_day as u64, "max_uptime_sec": v.max_up as u64
                    })
                })
                .collect();
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            return 0;
        }
        println!(
            "{:<34} {:>5} {:>10} {:>10} {:>10} {:>8}",
            "App / Group", "Procs", "PhysWrite", "LogWrite", "Est/Day", "MaxUp"
        );
        println!("{}", "-".repeat(84));
        for (name, v) in rows.into_iter().take(limit) {
            let rate = if v.rate_day > 0.0 {
                format!("{}/d", fmt_bytes(v.rate_day))
            } else {
                "-".to_string()
            };
            println!(
                "{:<34} {:>5} {:>10} {:>10} {:>10} {:>8}",
                truncate_str(&name, 34),
                v.procs,
                fmt_bytes(v.pw as f64),
                fmt_bytes(v.lw as f64),
                rate,
                fmt_duration(v.max_up)
            );
        }
        return 0;
    }

    snaps.retain(|s| s.phys_write > 0 || s.log_write > 0);
    match sort {
        SortBy::Phys => snaps.sort_by(|a, b| b.phys_write.cmp(&a.phys_write)),
        SortBy::Log => snaps.sort_by(|a, b| b.log_write.cmp(&a.log_write)),
        SortBy::Rate => snaps.sort_by(|a, b| {
            let ra = if a.uptime_sec >= 60.0 { a.phys_write as f64 / a.uptime_sec } else { 0.0 };
            let rb = if b.uptime_sec >= 60.0 { b.phys_write as f64 / b.uptime_sec } else { 0.0 };
            rb.total_cmp(&ra)
        }),
    }

    if as_json {
        let out: Vec<_> = snaps.into_iter().take(limit).collect();
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return 0;
    }

    println!(
        "{:>6} {:>10} {:>10} {:>10} {:>8}  {}",
        "PID", "PhysWrite", "LogWrite", "Est/Day", "Uptime", "Group"
    );
    println!("{}", "-".repeat(92));
    for s in snaps.into_iter().take(limit) {
        let rate = if s.uptime_sec >= 60.0 {
            format!("{}/d", fmt_bytes((s.phys_write as f64 / s.uptime_sec) * 86400.0))
        } else {
            "-".to_string()
        };
        println!(
            "{:>6} {:>10} {:>10} {:>10} {:>8}  {}",
            s.pid,
            fmt_bytes(s.phys_write as f64),
            fmt_bytes(s.log_write as f64),
            rate,
            fmt_duration(s.uptime_sec),
            s.group
        );
    }
    0
}

struct WatchHistoryOverlay {
    has_daemon_state: bool,
    state_mtime: (i64, i64),
    daemon_uptime: f64,
    hw_24h: u64,
    base_tot_1h: u64,
    base_tot_24h: u64,
    /// group -> (hist_1h_phys, hist_24h_phys, active_pids)
    base_groups: HashMap<String, (u64, u64, Vec<i32>)>,
    /// deltas accumulated locally since `base_groups` was loaded
    session_delta_group: HashMap<String, u64>,
    session_delta_tot: u64,
}

impl WatchHistoryOverlay {
    fn load(flush_first: bool) -> Self {
        use std::os::unix::fs::MetadataExt;
        if flush_first {
            let _ = request_daemon_flush(800);
        }
        let path = state_path();
        let mtime = fs::metadata(&path)
            .map(|m| (m.mtime(), m.mtime_nsec()))
            .unwrap_or((0, 0));

        let mut overlay = Self {
            has_daemon_state: false,
            state_mtime: mtime,
            daemon_uptime: 0.0,
            hw_24h: 0,
            base_tot_1h: 0,
            base_tot_24h: 0,
            base_groups: HashMap::new(),
            session_delta_group: HashMap::new(),
            session_delta_tot: 0,
        };

        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(state) = serde_json::from_str::<DaemonState>(&text) {
                overlay.has_daemon_state = true;
                overlay.daemon_uptime = state.uptime_sec;
                overlay.hw_24h = state.hardware.written_24h;
                for (grp, info) in state.groups {
                    let h1 = info.w1h[0];
                    let h24 = info.w24h[0];
                    overlay.base_tot_1h = overlay.base_tot_1h.saturating_add(h1);
                    overlay.base_tot_24h = overlay.base_tot_24h.saturating_add(h24);
                    overlay.base_groups.insert(grp, (h1, h24, info.active_pids));
                }
            }
        }
        overlay
    }

    /// Reload cleanly only if the daemon naturally flushed a newer state.json (zero extra disk IO).
    fn maybe_refresh(&mut self) {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = fs::metadata(state_path()) {
            let mt = (m.mtime(), m.mtime_nsec());
            if mt != self.state_mtime {
                *self = Self::load(false);
            }
        }
    }

    fn record_live_deltas(&mut self, deltas: &[(u64, u64, ProcSnapshot)]) {
        for (dpw, _, s) in deltas {
            if *dpw > 0 {
                *self.session_delta_group.entry(s.group.clone()).or_insert(0) += *dpw;
                self.session_delta_tot = self.session_delta_tot.saturating_add(*dpw);
            }
        }
    }

    fn group_totals(&self, group: &str) -> (u64, u64) {
        let (b1, b24, _) = self.base_groups.get(group).cloned().unwrap_or((0, 0, Vec::new()));
        let add = self.session_delta_group.get(group).copied().unwrap_or(0);
        (b1.saturating_add(add), b24.saturating_add(add))
    }

    fn all_groups_24h_sorted(&self) -> Vec<(String, u64, u64, Vec<i32>)> {
        let mut names: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for g in self.base_groups.keys() {
            names.insert(g.as_str());
        }
        for g in self.session_delta_group.keys() {
            names.insert(g.as_str());
        }
        let mut rows: Vec<(String, u64, u64, Vec<i32>)> = names
            .into_iter()
            .filter_map(|g| {
                let (h1, h24) = self.group_totals(g);
                if h24 == 0 && h1 == 0 {
                    return None;
                }
                let pids = self
                    .base_groups
                    .get(g)
                    .map(|v| v.2.clone())
                    .unwrap_or_default();
                Some((g.to_string(), h1, h24, pids))
            })
            .collect();
        rows.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
        rows
    }
}

fn cmd_watch(interval: u64, limit: usize, count: u64) -> i32 {
    let sec = interval.max(1);
    WATCH_STOP.store(false, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGINT, handle_watch_sigint as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_watch_sigint as *const () as libc::sighandler_t);
    }
    println!("DiskWatch 实时监控 (每 {sec}s 刷新，叠加 1h/24h 历史数据，按 Ctrl+C 退出)...\n");

    let mut history = WatchHistoryOverlay::load(true);
    let mut prev: HashMap<(i32, u64), (u64, u64)> = sample_all_processes(true)
        .into_iter()
        .map(|s| ((s.pid, s.start_abstime), (s.phys_write, s.log_write)))
        .collect();

    let is_tty = unsafe { libc::isatty(libc::STDOUT_FILENO) } == 1;
    let mut ticks: u64 = 0;

    while !WATCH_STOP.load(Ordering::SeqCst) {
        for _ in 0..sec {
            if WATCH_STOP.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        if WATCH_STOP.load(Ordering::SeqCst) {
            break;
        }

        history.maybe_refresh();
        let cur = sample_all_processes(true);
        let mut new_prev = HashMap::with_capacity(cur.len());
        let mut live_group_proc_tot: HashMap<String, (i32, u64)> = HashMap::new();
        let mut deltas: Vec<(u64, u64, ProcSnapshot)> = Vec::new();
        let mut tot_pw = 0u64;
        let mut tot_lw = 0u64;

        for s in cur {
            let key = (s.pid, s.start_abstime);
            new_prev.insert(key, (s.phys_write, s.log_write));
            let e = live_group_proc_tot
                .entry(s.group.clone())
                .or_insert((s.pid, 0));
            if s.phys_write >= e.1 {
                *e = (s.pid, s.phys_write);
            }
            let (dpw, dlw) = if let Some(&(ppw, plw)) = prev.get(&key) {
                (s.phys_write.saturating_sub(ppw), s.log_write.saturating_sub(plw))
            } else {
                (s.phys_write, s.log_write)
            };
            if dpw > 0 || dlw > 0 {
                tot_pw = tot_pw.saturating_add(dpw);
                tot_lw = tot_lw.saturating_add(dlw);
                deltas.push((dpw, dlw, s));
            }
        }
        prev = new_prev;
        history.record_live_deltas(&deltas);
        deltas.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

        if is_tty {
            print!("\x1b[2J\x1b[H");
        }
        let ts = fmt_local_time(now_unix_secs() as i64, "%H:%M:%S");
        println!(
            "[{ts}] 实时 ({sec}s): Phys={} ({}/s) | Log={} ({}/s)",
            fmt_bytes(tot_pw as f64),
            fmt_bytes(tot_pw as f64 / sec as f64),
            fmt_bytes(tot_lw as f64),
            fmt_bytes(tot_lw as f64 / sec as f64),
        );
        if history.has_daemon_state {
            let h1_all = history.base_tot_1h.saturating_add(history.session_delta_tot);
            let h24_all = history.base_tot_24h.saturating_add(history.session_delta_tot);
            println!(
                "历史累计 (后台已监测 {}): 1h={} | 24h={} | SSD硬件24h={}",
                fmt_duration(history.daemon_uptime),
                fmt_bytes(h1_all as f64),
                fmt_bytes(h24_all as f64),
                fmt_bytes(history.hw_24h as f64),
            );
        } else {
            println!("历史累计: 仅本次监控累计 (运行 `diskwatch start` 可叠加 24h 后台历史)");
        }

        println!(
            "\n{:>6} {:>9} {:>10} {:>9} {:>9} {:>9} {:>9}  {}",
            "PID", "ΔPhys", "Phys/s", "ΔLog", "Hist1h", "Hist24h", "ProcTot", "Group"
        );
        println!("{}", "-".repeat(98));

        let mut shown_groups: std::collections::HashSet<String> = std::collections::HashSet::new();
        if deltas.is_empty() {
            println!("  (本周期无显著实时写入)");
        } else {
            for (dpw, dlw, s) in deltas.into_iter().take(limit) {
                let (h1, h24) = history.group_totals(&s.group);
                shown_groups.insert(s.group.clone());
                println!(
                    "{:>6} {:>9} {:>10} {:>9} {:>9} {:>9} {:>9}  {}",
                    s.pid,
                    fmt_bytes(dpw as f64),
                    format!("{}/s", fmt_bytes(dpw as f64 / sec as f64)),
                    fmt_bytes(dlw as f64),
                    fmt_bytes(h1 as f64),
                    fmt_bytes(h24 as f64),
                    fmt_bytes(s.phys_write as f64),
                    truncate_str(&s.group, 30)
                );
            }
        }

        // Also show top 5 historical heavyweights that were idle during this tick
        let idle_hist: Vec<_> = history
            .all_groups_24h_sorted()
            .into_iter()
            .filter(|(g, _, _, _)| !shown_groups.contains(g))
            .take(5)
            .collect();
        if !idle_hist.is_empty() {
            println!("--- 24h 历史写盘 Top (本周期静默) ---");
            for (grp, h1, h24, fallback_pids) in idle_hist {
                let (pid_str, proc_tot_str) = if let Some(&(pid, pt)) = live_group_proc_tot.get(&grp) {
                    (pid.to_string(), fmt_bytes(pt as f64))
                } else if let Some(&pid) = fallback_pids.first() {
                    (format!("{pid}*"), "-".to_string())
                } else {
                    ("exited".to_string(), "-".to_string())
                };
                println!(
                    "{:>6} {:>9} {:>10} {:>9} {:>9} {:>9} {:>9}  {}",
                    pid_str,
                    "0B",
                    "0B/s",
                    "0B",
                    fmt_bytes(h1 as f64),
                    fmt_bytes(h24 as f64),
                    proc_tot_str,
                    truncate_str(&grp, 30)
                );
            }
        }

        let _ = io::stdout().flush();
        ticks += 1;
        if count > 0 && ticks >= count {
            break;
        }
    }
    if count == 0 {
        println!("\n已退出实时监控。");
    }
    0
}

fn cmd_report(window: ReportWindow, limit: usize, as_json: bool) -> i32 {
    let alive = request_daemon_flush(1200);
    let Ok(text) = fs::read_to_string(state_path()) else {
        eprintln!("尚无 24/7 监控历史数据。请先运行 `diskwatch start` 启动后台监控，或运行 `diskwatch top` 看即时快照。");
        return 1;
    };
    let Ok(state) = serde_json::from_str::<DaemonState>(&text) else {
        eprintln!("状态文件解析失败: {}", state_path().display());
        return 1;
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&state).unwrap());
        return 0;
    }

    let (wlabel, wsec_max) = match window {
        ReportWindow::W1m => ("1m", 60.0),
        ReportWindow::W15m => ("15m", 900.0),
        ReportWindow::W1h => ("1h", 3600.0),
        ReportWindow::W24h => ("24h", 86400.0),
        ReportWindow::All => ("all", state.uptime_sec),
    };
    let effective_sec = state.uptime_sec.min(wsec_max).max(1.0);

    let updated = fmt_local_time(state.updated_at as i64, "%Y-%m-%d %H:%M:%S");
    let status = if alive { "运行中" } else { "离线(历史快照)" };
    println!(
        "DiskWatch 写盘账单 | 守护进程: {status} (PID {}) | 累计监测: {} | 更新于: {updated}",
        state.daemon_pid,
        fmt_duration(state.uptime_sec)
    );
    println!(
        "SSD 硬件总写入: 开机至今 {} | 过去1h {} | 过去24h {}",
        fmt_bytes(state.hardware.total_written_since_boot as f64),
        fmt_bytes(state.hardware.written_1h as f64),
        fmt_bytes(state.hardware.written_24h as f64),
    );
    println!(
        "自身开销自检: DiskWatch 守护进程累计物理写入 {} (逻辑 {})\n",
        fmt_bytes(state.self_phys_write as f64),
        fmt_bytes(state.self_log_write as f64),
    );

    let mut rows: Vec<(u64, u64, String, usize, Vec<i32>)> = Vec::new();
    let mut tot_pw = 0u64;
    let mut tot_lw = 0u64;

    for (grp, info) in state.groups {
        let [pw, lw] = match window {
            ReportWindow::W1m => info.w1m,
            ReportWindow::W15m => info.w15m,
            ReportWindow::W1h => info.w1h,
            ReportWindow::W24h => info.w24h,
            ReportWindow::All => info.since_start,
        };
        if pw > 0 || lw > 0 {
            tot_pw = tot_pw.saturating_add(pw);
            tot_lw = tot_lw.saturating_add(lw);
            rows.push((pw, lw, grp, info.procs_seen, info.active_pids));
        }
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    println!(
        "统计窗口 [{wlabel}] (含已退出短命进程): PhysWrite={} (折合 {}/天) | LogWrite={}\n",
        fmt_bytes(tot_pw as f64),
        fmt_bytes((tot_pw as f64 / effective_sec) * 86400.0),
        fmt_bytes(tot_lw as f64),
    );
    println!(
        "{:<34} {:>10} {:>10} {:>10} {:>6}  {}",
        "App / Group", "PhysWrite", "LogWrite", "Est/Day", "Procs", "Active PIDs"
    );
    println!("{}", "-".repeat(92));
    if rows.is_empty() {
        println!("  (当前窗口尚无记录到磁盘写入)");
    } else {
        for (pw, lw, grp, procs, pids) in rows.into_iter().take(limit) {
            let est = (pw as f64 / effective_sec) * 86400.0;
            let pid_s = if pids.is_empty() {
                "(exited)".to_string()
            } else {
                pids.iter()
                    .take(3)
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            println!(
                "{:<34} {:>10} {:>10} {:>10} {:>6}  {}",
                truncate_str(&grp, 34),
                fmt_bytes(pw as f64),
                fmt_bytes(lw as f64),
                format!("{}/d", fmt_bytes(est)),
                procs,
                pid_s
            );
        }
    }
    0
}

fn cmd_inspect(target: &str, seconds: u64, as_json: bool) -> i32 {
    let matches = resolve_target(target);
    if matches.is_empty() {
        eprintln!("未找到匹配的进程: {target}");
        return 1;
    }
    let top = &matches[0];
    let cfg = AppConfig::load();
    if !as_json {
        if matches.len() > 1 && target.parse::<i32>().is_err() {
            let others: Vec<String> = matches.iter().skip(1).take(5).map(|m| m.pid.to_string()).collect();
            println!(
                "匹配到 {} 个进程，检查写盘最高的 PID {} ({})；其他 PID: [{}]",
                matches.len(),
                top.pid,
                top.group,
                others.join(", ")
            );
        }
        println!("正在免 root 诊断 PID {} ({})，采样 {}s ...", top.pid, top.group, seconds);
        println!("命令: {}", truncate_str(&top.cmdline, 160));
        println!(
            "累计: PhysWrite={}, LogWrite={}, Uptime={}\n",
            fmt_bytes(top.phys_write as f64),
            fmt_bytes(top.log_write as f64),
            fmt_duration(top.uptime_sec)
        );
    }

    let res = attribute_pid_rootless(top.pid, seconds, cfg.thresholds.write_amplification_ratio);
    if as_json {
        println!("{}", serde_json::to_string_pretty(&res).unwrap());
        return 0;
    }

    println!("=== {}s 采样结果 ===", res.window_sec);
    println!(
        "新增物理写入: {} ({}/s)",
        fmt_bytes(res.phys_write_delta as f64),
        fmt_bytes(res.phys_write_delta as f64 / res.window_sec as f64)
    );
    println!(
        "新增逻辑写入: {} ({}/s)",
        fmt_bytes(res.log_write_delta as f64),
        fmt_bytes(res.log_write_delta as f64 / res.window_sec as f64)
    );

    if !res.warnings.is_empty() {
        println!("\n[!] 病症诊断:");
        for w in &res.warnings {
            println!("  - {w}");
        }
    }

    if !res.changed_files.is_empty() {
        println!("\n采样期间发生写入/变更的文件 ({} 个):", res.changed_files.len());
        for c in res.changed_files.iter().take(20) {
            let diag = if c.diagnoses.is_empty() {
                String::new()
            } else {
                format!(" [{}]", c.diagnoses.join(", "))
            };
            println!(
                "  - {} | 大小={} (Δ{:+}B){}",
                c.path,
                fmt_bytes(c.size as f64),
                c.size_delta,
                diag
            );
        }
    } else {
        println!("\n采样期间未捕捉到已打开文件的 mtime/size/inode 变更。");
    }

    if !res.open_writable_files.is_empty() {
        println!(
            "\n当前打开的可写文件 (前 15 / 共 {} 个):",
            res.open_writable_files.len()
        );
        for (fd, path, sz) in res.open_writable_files.iter().take(15) {
            println!("  [{:>4}] {:>9}  {}", fd, fmt_bytes(*sz as f64), path);
        }
    }
    0
}

fn cmd_trace(target: &str, seconds: u64, limit: usize) -> i32 {
    let matches = resolve_target(target);
    if matches.is_empty() {
        eprintln!("未找到匹配的进程: {target}");
        return 1;
    }
    let pids: Vec<i32> = matches.iter().take(6).map(|m| m.pid).collect();
    println!(
        "正在使用内核级 fs_usage 追踪 PID {:?} ({})，持续 {}s ...",
        pids, matches[0].group, seconds
    );
    match trace_pids_fs_usage(&pids, seconds) {
        Err(e) => {
            eprintln!("{e}");
            1
        }
        Ok(stats) => {
            if stats.is_empty() {
                println!("追踪期间未捕获到写入系统调用。");
                return 0;
            }
            println!("\n{:>10} {:>6}  {:<24} {}", "Bytes", "Ops", "Syscalls", "File Path");
            println!("{}", "-".repeat(100));
            for st in stats.into_iter().take(limit) {
                let mut sc: Vec<(String, u64)> = st.syscalls.into_iter().collect();
                sc.sort_by(|a, b| b.1.cmp(&a.1));
                let sc_str = sc
                    .into_iter()
                    .take(3)
                    .map(|(k, v)| format!("{k}:{v}"))
                    .collect::<Vec<_>>()
                    .join(",");
                println!(
                    "{:>10} {:>6}  {:<24} {}",
                    fmt_bytes(st.bytes_written as f64),
                    st.ops,
                    truncate_str(&sc_str, 24),
                    st.path
                );
            }
            0
        }
    }
}

fn cmd_smart() -> i32 {
    let hw = read_disk_hardware_stats(true);
    println!("=== Mac SSD 硬件写入总账 ===");
    println!(
        "本次开机累计物理写入: {} ({} 次写操作)",
        fmt_bytes(hw.total_bytes_written_since_boot as f64),
        hw.write_ops_since_boot
    );
    println!(
        "本次开机累计物理读取: {}",
        fmt_bytes(hw.total_bytes_read_since_boot as f64)
    );
    if hw.smart_model.is_some() || hw.smart_percentage_used.is_some() {
        println!("\n=== NVMe SMART 终身寿命 (via smartctl) ===");
        if let Some(m) = hw.smart_model {
            println!("硬盘型号:     {m}");
        }
        if let Some(u) = hw.smart_percentage_used {
            println!("已消耗寿命:   {u}");
        }
        if let Some(w) = hw.smart_data_units_written {
            println!("终身总写入:   {w}");
        }
        if let Some(h) = hw.smart_power_on_hours {
            println!("累计通电时长: {h}");
        }
    } else {
        println!("\n提示: 如需查看 SSD 终身 TBW 与剩余寿命百分比，可 `brew install smartmontools` 后再运行 `diskwatch smart`。");
    }
    0
}

fn cmd_alerts(limit: usize) -> i32 {
    let path = alerts_path();
    let Ok(text) = fs::read_to_string(&path) else {
        println!("暂无刷盘告警记录。(路径: {})", path.display());
        return 0;
    };
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.is_empty() {
        println!("暂无刷盘告警记录。");
        return 0;
    }
    let start = lines.len().saturating_sub(limit);
    for line in &lines[start..] {
        if let Ok(rec) = serde_json::from_str::<AlertRecord>(line) {
            println!(
                "[{}] {} | {} (PID {}) — {}",
                rec.time_str, rec.kind, rec.group, rec.pid, rec.reason
            );
            for f in rec.changed_files.iter().take(4) {
                let diag = if f.diagnoses.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", f.diagnoses.join(","))
                };
                println!(
                    "    -> {} ({}, Δ{:+}B){}",
                    f.path,
                    fmt_bytes(f.size as f64),
                    f.size_delta,
                    diag
                );
            }
            for w in &rec.warnings {
                println!("    ! {w}");
            }
        }
    }
    0
}

fn cmd_config(action: ConfigAction) -> i32 {
    match action {
        ConfigAction::Path => {
            println!("{}", config_path().display());
            0
        }
        ConfigAction::Reset => match AppConfig::reset_file() {
            Ok(p) => {
                println!("已重置默认配置: {}", p.display());
                0
            }
            Err(e) => {
                eprintln!("重置失败: {e}");
                1
            }
        },
        ConfigAction::Show => {
            let _ = AppConfig::ensure_default_file();
            let cfg = AppConfig::load();
            println!("配置文件路径: {} (修改后守护进程 5 秒内自动热加载)\n", config_path().display());
            println!("{}", serde_json::to_string_pretty(&cfg).unwrap());
            0
        }
    }
}

fn run_service_action(action: ServiceAction) -> i32 {
    match action {
        ServiceAction::Install => match service::install_service() {
            Ok(msg) => {
                println!("{msg}");
                println!("JSON 配置文件: {}", config_path().display());
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        ServiceAction::Uninstall => match service::uninstall_service() {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        ServiceAction::Restart => match service::restart_service() {
            Ok(msg) => {
                println!("{msg}");
                0
            }
            Err(e) => {
                eprintln!("{e}");
                1
            }
        },
        ServiceAction::Status => {
            let (ok, msg) = service::service_status();
            println!("{msg}");
            if ok { 0 } else { 1 }
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.cmd {
        Commands::Start => run_service_action(ServiceAction::Install),
        Commands::Stop => run_service_action(ServiceAction::Uninstall),
        Commands::Status => run_service_action(ServiceAction::Status),
        Commands::Restart => run_service_action(ServiceAction::Restart),
        Commands::Service { action } => run_service_action(action),
        Commands::Top {
            sort,
            limit,
            by_group,
            json,
        } => cmd_top(sort, limit, by_group, json),
        Commands::Watch {
            interval,
            limit,
            count,
        } => cmd_watch(interval, limit, count),
        Commands::Report {
            window,
            limit,
            json,
        } => cmd_report(window, limit, json),
        Commands::Inspect {
            target,
            seconds,
            json,
        } => cmd_inspect(&target, seconds, json),
        Commands::Trace {
            target,
            seconds,
            limit,
        } => cmd_trace(&target, seconds, limit),
        Commands::Smart => cmd_smart(),
        Commands::Alerts { limit } => cmd_alerts(limit),
        Commands::Config { action } => cmd_config(action),
        Commands::Daemon => {
            let cfg = AppConfig::load();
            DiskWatchDaemon::new(cfg).run();
            0
        }
    };
    std::process::exit(code);
}
