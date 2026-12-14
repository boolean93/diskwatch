use crate::config::{home_dir, state_dir, AppConfig};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const LABEL: &str = "local.diskwatch.daemon";

pub fn plist_path() -> PathBuf {
    home_dir()
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{LABEL}.plist"))
}

fn uid() -> u32 {
    unsafe { libc::getuid() }
}

fn binary_path() -> String {
    std::env::current_exe()
        .and_then(|p| fs::canonicalize(&p).or(Ok(p)))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "diskwatch".to_string())
}

fn build_plist_xml() -> String {
    let bin = binary_path();
    let log_dir = state_dir();
    let stdout_log = log_dir.join("daemon.stdout.log");
    let stderr_log = log_dir.join("daemon.stderr.log");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>daemon</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key>
        <false/>
    </dict>
    <key>ProcessType</key>
    <string>Background</string>
    <key>LowPriorityIO</key>
    <true/>
    <key>Nice</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>{}</string>
    <key>StandardErrorPath</key>
    <string>{}</string>
</dict>
</plist>
"#,
        stdout_log.display(),
        stderr_log.display()
    )
}

pub fn install_service() -> Result<String, String> {
    let _ = AppConfig::ensure_default_file();
    let _ = fs::create_dir_all(state_dir());
    let plist = plist_path();
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 LaunchAgents 目录失败: {e}"))?;
    }

    let domain = format!("gui/{}", uid());
    let _ = Command::new("launchctl")
        .args(["bootout", &domain, &plist.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    fs::write(&plist, build_plist_xml()).map_err(|e| format!("写入 plist 失败: {e}"))?;

    let out = Command::new("launchctl")
        .args(["bootstrap", &domain, &plist.to_string_lossy()])
        .output()
        .map_err(|e| format!("调用 launchctl 失败: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let std = String::from_utf8_lossy(&out.stdout);
        return Err(format!("launchctl bootstrap 失败: {}{}", err.trim(), std.trim()));
    }

    Ok(format!(
        "已安装并启动 24/7 后台服务 ({LABEL})\nBinary: {}\nPlist:  {}",
        binary_path(),
        plist.display()
    ))
}

pub fn uninstall_service() -> Result<String, String> {
    let plist = plist_path();
    let domain = format!("gui/{}", uid());
    let _ = Command::new("launchctl")
        .args(["bootout", &domain, &plist.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if plist.exists() {
        let _ = fs::remove_file(&plist);
    }
    Ok(format!("已停止并卸载后台服务 ({LABEL})"))
}

pub fn restart_service() -> Result<String, String> {
    let plist = plist_path();
    if !plist.exists() {
        return install_service();
    }
    let target = format!("gui/{}/{LABEL}", uid());
    let out = Command::new("launchctl")
        .args(["kickstart", "-k", &target])
        .output()
        .map_err(|e| format!("调用 launchctl 失败: {e}"))?;
    if !out.status.success() {
        return install_service();
    }
    Ok(format!("已重启后台服务 ({LABEL})"))
}

pub fn service_status() -> (bool, String) {
    let target = format!("gui/{}/{LABEL}", uid());
    let Ok(out) = Command::new("launchctl").args(["print", &target]).output() else {
        return (false, "无法调用 launchctl".to_string());
    };
    if !out.status.success() {
        return (
            false,
            format!("后台服务未运行 ({LABEL})。运行 `diskwatch start` 一键启动 24/7 监控。"),
        );
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = Vec::new();
    for line in text.lines() {
        let s = line.trim();
        if s.starts_with("state =")
            || s.starts_with("pid =")
            || s.starts_with("runs =")
            || s.starts_with("last exit code =")
        {
            lines.push(format!("  {s}"));
        }
    }
    (
        true,
        format!("后台服务运行中 ({LABEL})\n{}", lines.join("\n")),
    )
}
