use crate::format::{fmt_bytes, now_unix_secs};
use crate::macos::get_pid_rusage;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileChange {
    pub path: String,
    pub size: u64,
    pub size_delta: i64,
    pub inode_changed: bool,
    pub mtime_changed: bool,
    pub open_mode: String,
    pub diagnoses: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttributionResult {
    pub pid: i32,
    pub window_sec: u64,
    pub phys_write_delta: u64,
    pub log_write_delta: u64,
    pub open_writable_files: Vec<(String, String, u64)>,
    pub changed_files: Vec<FileChange>,
    pub warnings: Vec<String>,
}

pub fn parse_lsof_fants(output: &str) -> Vec<(String, String, u64)> {
    let mut results = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut cur_fd = String::new();
    let mut cur_access = String::new();
    let mut cur_type = String::new();
    let mut cur_size: u64 = 0;

    for line in output.lines() {
        if line.is_empty() {
            continue;
        }
        let (tag, val) = line.split_at(1);
        match tag {
            "f" => {
                cur_fd = val.to_string();
                cur_access.clear();
                cur_type.clear();
                cur_size = 0;
            }
            "a" => cur_access = val.to_string(),
            "t" => cur_type = val.to_string(),
            "s" => cur_size = val.parse::<u64>().unwrap_or(0),
            "n" => {
                if cur_type == "REG"
                    && val.starts_with('/')
                    && !val.starts_with("/dev/")
                    && !val.starts_with("/System/")
                    && !val.starts_with("/usr/")
                    && matches!(cur_access.as_str(), "w" | "u")
                    && seen.insert(val.to_string())
                {
                    let sz = fs::metadata(val).map(|m| m.len()).unwrap_or(cur_size);
                    results.push((format!("{cur_fd}{cur_access}"), val.to_string(), sz));
                }
            }
            _ => {}
        }
    }
    results
}

pub fn get_open_writable_files(pid: i32) -> Vec<(String, String, u64)> {
    let out = match Command::new("lsof")
        .args(["-n", "-P", "-p", &pid.to_string(), "-F", "fants"])
        .stderr(Stdio::null())
        .output()
    {
        Ok(o) => o,
        Err(_) => return Vec::new(),
    };
    parse_lsof_fants(&String::from_utf8_lossy(&out.stdout))
}

#[derive(Clone, Copy)]
struct FileStat {
    ino: u64,
    size: u64,
    mtime: f64,
}

fn stat_file(path: &str) -> Option<FileStat> {
    let md = fs::metadata(path).ok()?;
    let mtime = md.mtime() as f64 + (md.mtime_nsec() as f64 / 1e9);
    Some(FileStat {
        ino: md.ino(),
        size: md.len(),
        mtime,
    })
}

fn scan_dirs_recent(dirs: &HashSet<String>, since_ts: f64) -> HashMap<String, FileStat> {
    let mut found = HashMap::new();
    for d in dirs.iter().take(20) {
        if matches!(d.as_str(), "/" | "/tmp" | "/var" | "/private/tmp")
            || d.starts_with("/System")
            || d.starts_with("/usr")
        {
            continue;
        }
        let Ok(entries) = fs::read_dir(d) else {
            continue;
        };
        for entry in entries.take(200).flatten() {
            let Ok(ft) = entry.file_type() else { continue };
            if !ft.is_file() {
                continue;
            }
            let Ok(md) = entry.metadata() else { continue };
            let mtime = md.mtime() as f64 + (md.mtime_nsec() as f64 / 1e9);
            if mtime >= since_ts {
                if let Some(p) = entry.path().to_str() {
                    found.insert(
                        p.to_string(),
                        FileStat {
                            ino: md.ino(),
                            size: md.len(),
                            mtime,
                        },
                    );
                }
            }
        }
    }
    found
}

pub fn attribute_pid_rootless(pid: i32, window_sec: u64, amp_ratio: f64) -> AttributionResult {
    let win = window_sec.max(1);
    let io0 = get_pid_rusage(pid);
    let open_files = get_open_writable_files(pid);

    let mut mode_map: HashMap<String, String> = HashMap::new();
    let mut watch_paths: HashSet<String> = HashSet::new();
    let mut parent_dirs: HashSet<String> = HashSet::new();

    for (fd, p, _) in &open_files {
        mode_map.insert(p.clone(), fd.clone());
        watch_paths.insert(p.clone());
        if let Some(parent) = Path::new(p).parent().and_then(|x| x.to_str()) {
            parent_dirs.insert(parent.to_string());
        }
        for suf in ["-wal", "-journal"] {
            if !p.ends_with(suf) {
                let sib = format!("{p}{suf}");
                if Path::new(&sib).exists() {
                    watch_paths.insert(sib);
                }
            }
        }
    }

    let t0 = now_unix_secs();
    let mut before: HashMap<String, FileStat> = HashMap::new();
    for p in &watch_paths {
        if let Some(st) = stat_file(p) {
            before.insert(p.clone(), st);
        }
    }
    before.extend(scan_dirs_recent(&parent_dirs, t0 - 60.0));

    std::thread::sleep(Duration::from_secs(win));

    let io1 = get_pid_rusage(pid);
    for (fd, p, _) in get_open_writable_files(pid) {
        mode_map.entry(p.clone()).or_insert(fd);
        if let Some(parent) = Path::new(&p).parent().and_then(|x| x.to_str()) {
            parent_dirs.insert(parent.to_string());
        }
        watch_paths.insert(p);
    }

    let mut after: HashMap<String, FileStat> = HashMap::new();
    for p in &watch_paths {
        if let Some(st) = stat_file(p) {
            after.insert(p.clone(), st);
        }
    }
    after.extend(scan_dirs_recent(&parent_dirs, t0 - 1.0));

    let dpw = match (io0, io1) {
        (Some(a), Some(b)) => b.ri_diskio_byteswritten.saturating_sub(a.ri_diskio_byteswritten),
        _ => 0,
    };
    let dlw = match (io0, io1) {
        (Some(a), Some(b)) => b.ri_logical_writes.saturating_sub(a.ri_logical_writes),
        _ => 0,
    };

    let mut changes = Vec::new();
    for (p, a) in &after {
        match before.get(p) {
            None => {
                if a.mtime >= t0 - 0.5 {
                    changes.push(FileChange {
                        path: p.clone(),
                        size: a.size,
                        size_delta: a.size as i64,
                        inode_changed: true,
                        mtime_changed: true,
                        open_mode: mode_map.get(p).cloned().unwrap_or_default(),
                        diagnoses: vec!["NEW_FILE".to_string()],
                    });
                }
            }
            Some(b) => {
                let ino_chg = a.ino != b.ino;
                let size_delta = a.size as i64 - b.size as i64;
                let mt_chg = (a.mtime - b.mtime).abs() > 1e-6;
                if ino_chg || size_delta != 0 || mt_chg {
                    let mut diag = Vec::new();
                    if ino_chg && a.size >= 256 * 1024 && size_delta.abs() < 1024 {
                        diag.push("IDLE_ATOMIC_CHURN".to_string());
                    } else if ino_chg {
                        diag.push("ATOMIC_REWRITE".to_string());
                    }
                    if !ino_chg && mt_chg && size_delta.abs() < 2048 && a.size >= 64 * 1024 && dlw >= a.size {
                        diag.push("FULL_REWRITE".to_string());
                    }
                    if p.ends_with("-wal") || p.ends_with("-journal") {
                        diag.push("WAL_LOOP".to_string());
                    }
                    changes.push(FileChange {
                        path: p.clone(),
                        size: a.size,
                        size_delta,
                        inode_changed: ino_chg,
                        mtime_changed: mt_chg,
                        open_mode: mode_map.get(p).cloned().unwrap_or_default(),
                        diagnoses: diag,
                    });
                }
            }
        }
    }

    changes.sort_by(|a, b| {
        (!b.diagnoses.is_empty())
            .cmp(&(!a.diagnoses.is_empty()))
            .then_with(|| b.inode_changed.cmp(&a.inode_changed))
            .then_with(|| b.size.cmp(&a.size))
    });

    let mut warnings = Vec::new();
    if dlw > 256 * 1024 && changes.is_empty() {
        warnings.push(
            "有明显写入但未在已打开文件中捕捉到 mtime 变化（可能是 mmap 或短命临时文件），可用 `sudo diskwatch trace <pid>` 做内核级追踪。"
                .to_string(),
        );
    }
    if dpw > 64 * 1024 && dlw > 0 && (dpw as f64) >= (dlw as f64) * amp_ratio {
        warnings.push(format!(
            "[FSYNC_AMPLIFICATION] 物理写入 ({}) 显著大于逻辑写入 ({})，存在高频小块 fsync 写放大。",
            fmt_bytes(dpw as f64),
            fmt_bytes(dlw as f64)
        ));
    }
    for c in &changes {
        if c.diagnoses.iter().any(|d| d == "FULL_REWRITE") {
            warnings.push(format!(
                "[FULL_REWRITE] {} 仅变动 {:+}B，文件本身 {} 且逻辑写入 {}，疑似原地全量重写！",
                c.path,
                c.size_delta,
                fmt_bytes(c.size as f64),
                fmt_bytes(dlw as f64)
            ));
        } else if c.diagnoses.iter().any(|d| d == "IDLE_ATOMIC_CHURN") {
            warnings.push(format!(
                "[IDLE_ATOMIC_CHURN] {} 更换了 inode 但体积几乎未变 ({})，疑似空转整文件覆写！",
                c.path,
                fmt_bytes(c.size as f64)
            ));
        }
    }

    AttributionResult {
        pid,
        window_sec: win,
        phys_write_delta: dpw,
        log_write_delta: dlw,
        open_writable_files: open_files,
        changed_files: changes,
        warnings,
    }
}

#[derive(Debug, Clone, Default)]
pub struct TraceFileStat {
    pub path: String,
    pub ops: u64,
    pub bytes_written: u64,
    pub syscalls: HashMap<String, u64>,
}

fn is_write_syscall(op: &str) -> bool {
    op.starts_with("Wr")
        || matches!(
            op,
            "write"
                | "pwrite"
                | "write_nocancel"
                | "pwrite_nocancel"
                | "writev"
                | "fsync"
                | "fdatasync"
                | "rename"
                | "exchangedata"
                | "ftruncate"
                | "truncate"
        )
}

fn parse_hex_bytes(line: &str) -> u64 {
    if let Some(idx) = line.find("B=0x") {
        let hex: String = line[idx + 4..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        return u64::from_str_radix(&hex, 16).unwrap_or(0);
    }
    0
}

fn extract_fs_usage_path(line: &str) -> String {
    let Some(idx) = line.find(" /") else {
        return "<unknown/unmapped>".to_string();
    };
    let rest = &line[idx + 1..];
    // Strip trailing elapsed-time (0.000123) and process.tid columns from right
    let tokens: Vec<&str> = rest.split_whitespace().collect();
    if tokens.len() >= 3 {
        let maybe_time = tokens[tokens.len() - 2];
        if maybe_time.contains('.') && maybe_time.chars().all(|c| c.is_ascii_digit() || c == '.') {
            if let Some(pos) = rest.rfind(maybe_time) {
                return rest[..pos].trim().to_string();
            }
        }
    }
    tokens.first().copied().unwrap_or("<unknown>").to_string()
}

pub fn parse_fs_usage_lines<'a, I: IntoIterator<Item = &'a str>>(lines: I) -> Vec<TraceFileStat> {
    let mut map: HashMap<String, TraceFileStat> = HashMap::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut iter = trimmed.split_whitespace();
        let _ts = iter.next();
        let Some(op_raw) = iter.next() else { continue };
        let op = op_raw.split('[').next().unwrap_or(op_raw);
        if !is_write_syscall(op) {
            continue;
        }
        let bytes = parse_hex_bytes(trimmed);
        let path = extract_fs_usage_path(trimmed);
        let entry = map.entry(path.clone()).or_insert_with(|| TraceFileStat {
            path,
            ..Default::default()
        });
        entry.ops += 1;
        entry.bytes_written += bytes;
        *entry.syscalls.entry(op.to_string()).or_insert(0) += 1;
    }
    let mut out: Vec<TraceFileStat> = map.into_values().collect();
    out.sort_by(|a, b| b.bytes_written.cmp(&a.bytes_written).then_with(|| b.ops.cmp(&a.ops)));
    out
}

pub fn trace_pids_fs_usage(pids: &[i32], seconds: u64) -> Result<Vec<TraceFileStat>, String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("内核级文件追踪需要 root 权限，请运行: sudo diskwatch trace <PID或进程名>".to_string());
    }
    let mut args = vec!["-w".to_string(), "-f".to_string(), "filesystem".to_string()];
    for p in pids {
        args.push(p.to_string());
    }
    let mut child = Command::new("fs_usage")
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("启动 fs_usage 失败: {e}"))?;

    let stdout = child.stdout.take().ok_or("无法读取 fs_usage 输出")?;
    let dur = Duration::from_secs(seconds.max(1));
    let child_pid = child.id() as i32;

    // Timer thread terminates fs_usage cleanly after `dur`
    std::thread::spawn(move || {
        let start = Instant::now();
        while start.elapsed() < dur {
            std::thread::sleep(Duration::from_millis(100));
        }
        unsafe {
            libc::kill(child_pid, libc::SIGTERM);
        }
    });

    let reader = BufReader::new(stdout);
    let mut lines = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        lines.push(line);
    }
    let _ = child.wait();

    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    Ok(parse_fs_usage_lines(refs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsof_fants_parses_only_writable_reg() {
        let sample = "p100\nf4\nau\ntREG\ns1500\nn/tmp/a.db\nf5\nar\ntREG\ns100\nn/tmp/ro.db\nf6\naw\ntREG\ns200\nn/tmp/b.log\n";
        let res = parse_lsof_fants(sample);
        assert_eq!(res.len(), 2);
        assert_eq!(res[0].0, "4u");
        assert_eq!(res[0].1, "/tmp/a.db");
        assert_eq!(res[1].0, "6w");
        assert_eq!(res[1].1, "/tmp/b.log");
    }

    #[test]
    fn fs_usage_parser_aggregates_writes() {
        let lines = vec![
            "11:26:17.123456  pwrite  F=12  B=0x100000  /Users/u/Library/Caches/Tabbit/the-real-index  0.000120  Tabbit.48318",
            "11:26:17.223456  pwrite  F=12  B=0x100000  /Users/u/Library/Caches/Tabbit/the-real-index  0.000110  Tabbit.48318",
            "11:26:17.323456  fsync   F=12              /Users/u/Library/Caches/Tabbit/the-real-index  0.000200  Tabbit.48318",
            "11:26:17.400000  read    F=9   B=0x4000    /Users/u/ignored.txt                           0.000010  Tabbit.48318",
        ];
        let stats = parse_fs_usage_lines(lines);
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].path, "/Users/u/Library/Caches/Tabbit/the-real-index");
        assert_eq!(stats[0].bytes_written, 2 * 0x100000);
        assert_eq!(stats[0].ops, 3);
    }
}
