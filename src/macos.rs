use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_void};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

const RUSAGE_INFO_V4: c_int = 4;
const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RusageInfoV4 {
    pub ri_uuid: [u8; 16],
    pub ri_user_time: u64,
    pub ri_system_time: u64,
    pub ri_pkg_idle_wkups: u64,
    pub ri_interrupt_wkups: u64,
    pub ri_pageins: u64,
    pub ri_wired_size: u64,
    pub ri_resident_size: u64,
    pub ri_phys_footprint: u64,
    pub ri_proc_start_abstime: u64,
    pub ri_proc_exit_abstime: u64,
    pub ri_child_user_time: u64,
    pub ri_child_system_time: u64,
    pub ri_child_pkg_idle_wkups: u64,
    pub ri_child_interrupt_wkups: u64,
    pub ri_child_pageins: u64,
    pub ri_child_elapsed_abstime: u64,
    pub ri_diskio_bytesread: u64,
    pub ri_diskio_byteswritten: u64,
    pub ri_cpu_time_qos_default: u64,
    pub ri_cpu_time_qos_maintenance: u64,
    pub ri_cpu_time_qos_background: u64,
    pub ri_cpu_time_qos_utility: u64,
    pub ri_cpu_time_qos_legacy: u64,
    pub ri_cpu_time_qos_user_initiated: u64,
    pub ri_cpu_time_qos_user_interactive: u64,
    pub ri_billed_system_time: u64,
    pub ri_serviced_system_time: u64,
    pub ri_logical_writes: u64,
    pub ri_lifetime_max_phys_footprint: u64,
    pub ri_instructions: u64,
    pub ri_cycles: u64,
    pub ri_billed_energy: u64,
    pub ri_serviced_energy: u64,
    pub ri_interval_max_phys_footprint: u64,
    pub ri_runnable_time: u64,
}

#[repr(C)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

#[link(name = "proc")]
extern "C" {
    fn proc_listallpids(buffer: *mut c_void, buffersize: c_int) -> c_int;
    fn proc_pid_rusage(pid: c_int, flavor: c_int, buffer: *mut c_void) -> c_int;
    fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
}

extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> c_int;
}

fn abstime_to_sec_factor() -> f64 {
    static FACTOR: OnceLock<f64> = OnceLock::new();
    *FACTOR.get_or_init(|| unsafe {
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        mach_timebase_info(&mut tb);
        if tb.denom == 0 {
            1e-9
        } else {
            (tb.numer as f64 / tb.denom as f64) / 1e9
        }
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcSnapshot {
    pub pid: i32,
    pub start_abstime: u64,
    pub phys_write: u64,
    pub log_write: u64,
    pub phys_read: u64,
    pub cpu_ns: u64,
    pub exe_path: String,
    pub cmdline: String,
    pub group: String,
    pub uptime_sec: f64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskHardwareStats {
    pub total_bytes_written_since_boot: u64,
    pub total_bytes_read_since_boot: u64,
    pub write_ops_since_boot: u64,
    pub smart_model: Option<String>,
    pub smart_percentage_used: Option<String>,
    pub smart_data_units_written: Option<String>,
    pub smart_power_on_hours: Option<String>,
}

type MetaCacheMap = HashMap<(i32, u64), (String, String, String)>;

fn meta_cache() -> &'static Mutex<MetaCacheMap> {
    static CACHE: OnceLock<Mutex<MetaCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn list_all_pids() -> Vec<i32> {
    unsafe {
        let est = proc_listallpids(std::ptr::null_mut(), 0);
        if est <= 0 {
            return Vec::new();
        }
        let cap = (est as usize) + (est as usize / 3) + 64;
        let mut buf: Vec<i32> = vec![0; cap];
        let n = proc_listallpids(
            buf.as_mut_ptr() as *mut c_void,
            (cap * std::mem::size_of::<i32>()) as c_int,
        );
        if n <= 0 {
            return Vec::new();
        }
        buf.truncate(n as usize);
        buf.into_iter().filter(|&p| p > 0).collect()
    }
}

pub fn get_pid_rusage(pid: i32) -> Option<RusageInfoV4> {
    unsafe {
        let mut info: RusageInfoV4 = std::mem::zeroed();
        let ret = proc_pid_rusage(
            pid,
            RUSAGE_INFO_V4,
            &mut info as *mut RusageInfoV4 as *mut c_void,
        );
        if ret == 0 {
            Some(info)
        } else {
            None
        }
    }
}

pub fn get_pid_path(pid: i32) -> String {
    unsafe {
        let mut buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        let ret = proc_pidpath(
            pid,
            buf.as_mut_ptr() as *mut c_void,
            PROC_PIDPATHINFO_MAXSIZE,
        );
        if ret <= 0 {
            return String::new();
        }
        CStr::from_ptr(buf.as_ptr() as *const c_char)
            .to_string_lossy()
            .into_owned()
    }
}

fn fetch_cmdlines(pids: &[i32]) -> HashMap<i32, String> {
    if pids.is_empty() {
        return HashMap::new();
    }
    let pid_arg = pids
        .iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",");
    let output = match Command::new("ps")
        .args(["-p", &pid_arg, "-o", "pid=,command="])
        .stderr(Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return HashMap::new(),
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut map = HashMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((pid_s, cmd)) = trimmed.split_once(char::is_whitespace) {
            if let Ok(pid) = pid_s.parse::<i32>() {
                map.insert(pid, cmd.trim_start().to_string());
            }
        }
    }
    map
}

fn extract_app_bundle_name(exe_path: &str) -> Option<&str> {
    let idx = exe_path.find(".app/")?;
    let prefix = &exe_path[..idx];
    let slash = prefix.rfind('/')?;
    let name = &prefix[slash + 1..];
    if name.is_empty() { None } else { Some(name) }
}

fn extract_flag_value<'a>(cmdline: &'a str, flag: &str) -> Option<&'a str> {
    let idx = cmdline.find(flag)?;
    let rest = &cmdline[idx + flag.len()..];
    Some(rest.split_whitespace().next().unwrap_or(rest))
}

pub fn classify_group(exe_path: &str, cmdline: &str) -> String {
    let low_exe = exe_path.to_lowercase();
    let low_cmd = cmdline.to_lowercase();

    if low_exe.contains("antigravity-acp") || (low_cmd.contains("antigravity") && low_cmd.contains(" acp ")) {
        return "antigravity-acp (T3 CLI)".to_string();
    }
    if low_exe.contains("/applications/antigravity.app/") {
        if low_exe.contains("language_server") || low_cmd.contains("language_server") {
            return "Antigravity.app [language_server]".to_string();
        }
        return "Antigravity.app".to_string();
    }
    if low_exe.contains(".openclaw/tools/codex-astra") || low_cmd.contains(".openclaw/tools/codex-astra") {
        return "OpenClaw [codex-astra]".to_string();
    }
    if low_cmd.contains("node_modules/openclaw/") {
        return "OpenClaw [gateway]".to_string();
    }
    if low_exe.contains("/applications/t3 code") {
        return "T3 Code".to_string();
    }

    if let Some(app_name) = extract_app_bundle_name(exe_path) {
        if let Some(sub) = extract_flag_value(cmdline, "--utility-sub-type=") {
            let role = sub.rsplit('.').next().unwrap_or(sub);
            return format!("{app_name} [{role}]");
        }
        if cmdline.contains("--type=gpu-process") {
            return format!("{app_name} [GPU]");
        }
        if cmdline.contains("--extension-process") {
            return format!("{app_name} [Extension]");
        }
        if cmdline.contains("--type=renderer") {
            return format!("{app_name} [Renderer]");
        }
        return app_name.to_string();
    }

    let base = Path::new(exe_path)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            cmdline
                .split_whitespace()
                .next()
                .and_then(|s| Path::new(s).file_name().and_then(|n| n.to_str()))
        })
        .unwrap_or("unknown");

    if matches!(base, "node" | "python3" | "python" | "ruby" | "java") {
        for tok in cmdline.split_whitespace().skip(1) {
            if !tok.starts_with('-')
                && (tok.contains('/') || tok.ends_with(".js") || tok.ends_with(".mjs") || tok.ends_with(".py"))
            {
                if let Some(script) = Path::new(tok).file_name().and_then(|n| n.to_str()) {
                    if !script.is_empty() {
                        return format!("{base} ({script})");
                    }
                }
                break;
            }
        }
    }

    base.to_string()
}

pub fn sample_all_processes(exclude_self: bool) -> Vec<ProcSnapshot> {
    let my_pid = std::process::id() as i32;
    let now_abs = unsafe { mach_absolute_time() };
    let factor = abstime_to_sec_factor();
    let pids = list_all_pids();

    let mut raw: Vec<(i32, RusageInfoV4)> = Vec::with_capacity(pids.len());
    let mut live_keys: HashSet<(i32, u64)> = HashSet::with_capacity(pids.len());
    let mut missing_pids: Vec<i32> = Vec::new();

    {
        let cache = meta_cache().lock().unwrap();
        for pid in pids {
            if exclude_self && pid == my_pid {
                continue;
            }
            if let Some(info) = get_pid_rusage(pid) {
                let key = (pid, info.ri_proc_start_abstime);
                live_keys.insert(key);
                if !cache.contains_key(&key) {
                    missing_pids.push(pid);
                }
                raw.push((pid, info));
            }
        }
    }

    let fetched_cmds = fetch_cmdlines(&missing_pids);

    let mut cache = meta_cache().lock().unwrap();
    if cache.len() > live_keys.len() + 128 {
        cache.retain(|k, _| live_keys.contains(k));
    }

    let mut snapshots = Vec::with_capacity(raw.len());
    for (pid, info) in raw {
        let key = (pid, info.ri_proc_start_abstime);
        let (exe_path, cmdline, group) = if let Some(cached) = cache.get(&key) {
            cached.clone()
        } else {
            let exe = get_pid_path(pid);
            let cmd = fetched_cmds.get(&pid).cloned().unwrap_or_else(|| exe.clone());
            let grp = classify_group(&exe, &cmd);
            cache.insert(key, (exe.clone(), cmd.clone(), grp.clone()));
            (exe, cmd, grp)
        };

        let uptime_sec = if info.ri_proc_start_abstime > 0 && now_abs >= info.ri_proc_start_abstime {
            (now_abs - info.ri_proc_start_abstime) as f64 * factor
        } else {
            0.0
        };

        snapshots.push(ProcSnapshot {
            pid,
            start_abstime: info.ri_proc_start_abstime,
            phys_write: info.ri_diskio_byteswritten,
            log_write: info.ri_logical_writes,
            phys_read: info.ri_diskio_bytesread,
            cpu_ns: info.ri_user_time.saturating_add(info.ri_system_time),
            exe_path,
            cmdline,
            group,
            uptime_sec,
        });
    }
    snapshots
}

/// Read host SSD physical write/read counters since boot from macOS IOKit via `ioreg` (rootless).
pub fn read_disk_hardware_stats(include_smartctl: bool) -> DiskHardwareStats {
    let mut stats = DiskHardwareStats::default();
    if let Ok(out) = Command::new("ioreg")
        .args(["-r", "-c", "IOBlockStorageDriver", "-d", "2"])
        .stderr(Stdio::null())
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if !line.contains("\"Statistics\"") {
                    continue;
                }
                if let Some(bw) = extract_ioreg_u64(line, "\"Bytes (Write)\"=") {
                    stats.total_bytes_written_since_boot =
                        stats.total_bytes_written_since_boot.saturating_add(bw);
                }
                if let Some(br) = extract_ioreg_u64(line, "\"Bytes (Read)\"=") {
                    stats.total_bytes_read_since_boot =
                        stats.total_bytes_read_since_boot.saturating_add(br);
                }
                if let Some(ops) = extract_ioreg_u64(line, "\"Operations (Write)\"=") {
                    stats.write_ops_since_boot = stats.write_ops_since_boot.saturating_add(ops);
                }
            }
        }
    }

    if include_smartctl {
        if let Ok(out) = Command::new("smartctl")
            .args(["-a", "disk0"])
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some((_, val)) = line.split_once(':') {
                        let v = val.trim().to_string();
                        if line.starts_with("Model Number") {
                            stats.smart_model = Some(v);
                        } else if line.starts_with("Percentage Used") {
                            stats.smart_percentage_used = Some(v);
                        } else if line.starts_with("Data Units Written") {
                            stats.smart_data_units_written = Some(v);
                        } else if line.starts_with("Power On Hours") {
                            stats.smart_power_on_hours = Some(v);
                        }
                    }
                }
            }
        }
    }

    stats
}

fn extract_ioreg_u64(line: &str, needle: &str) -> Option<u64> {
    let idx = line.find(needle)?;
    let rest = &line[idx + needle.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

pub fn send_macos_notification(title: &str, subtitle: &str, message: &str) {
    let esc = |s: &str| {
        s.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', " ")
    };
    let script = format!(
        "display notification \"{}\" with title \"{}\" subtitle \"{}\"",
        esc(message),
        esc(title),
        esc(subtitle)
    );
    let _ = Command::new("osascript")
        .args(["-e", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_classification() {
        assert_eq!(
            classify_group(
                "/Users/u/.t3/tools/antigravity-acp/darwin-arm64/versions/abc/antigravity",
                "antigravity acp --gemini-dir /x"
            ),
            "antigravity-acp (T3 CLI)"
        );
        assert_eq!(
            classify_group(
                "/Applications/Tabbit.app/Contents/Frameworks/Tabbit Framework.framework/Versions/2.0/Helpers/Tabbit Helper.app/Contents/MacOS/Tabbit Helper",
                "Tabbit Helper --type=utility --utility-sub-type=network.mojom.NetworkService"
            ),
            "Tabbit [NetworkService]"
        );
        assert_eq!(
            classify_group(
                "/Users/u/.openclaw/tools/codex-astra/bin/codex",
                "codex app-server"
            ),
            "OpenClaw [codex-astra]"
        );
    }

    #[test]
    fn ioreg_parser() {
        let line = r#"  | "Statistics" = {"Operations (Write)"=308265860,"Bytes (Read)"=12223266885632,"Bytes (Write)"=5957689823232}"#;
        assert_eq!(extract_ioreg_u64(line, "\"Bytes (Write)\"="), Some(5957689823232));
        assert_eq!(extract_ioreg_u64(line, "\"Operations (Write)\"="), Some(308265860));
    }
}
