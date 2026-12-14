use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ThresholdsConfig {
    /// Alert when a process/group writes >= this many MiB (physical) within 1 minute.
    pub burst_1m_mib: f64,
    /// Alert when a process/group writes >= this many MiB (physical) within 15 minutes.
    pub sustained_15m_mib: f64,
    /// Alert when projected daily physical write rate (over 15m window) >= this many GiB/day.
    pub daily_projected_gib: f64,
    /// Flag write-amplification warning when phys_write / log_write >= this ratio.
    pub write_amplification_ratio: f64,
}

impl Default for ThresholdsConfig {
    fn default() -> Self {
        Self {
            burst_1m_mib: 50.0,
            sustained_15m_mib: 200.0,
            daily_projected_gib: 20.0,
            write_amplification_ratio: 1.5,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertsConfig {
    pub enabled: bool,
    pub macos_notification: bool,
    pub cooldown_sec: u64,
    pub auto_inspect_on_alert: bool,
    pub auto_inspect_sec: u64,
    /// Process/group names to ignore from alerts (case-insensitive substring match).
    pub ignore_groups: Vec<String>,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            macos_notification: true,
            cooldown_sec: 900,
            auto_inspect_on_alert: true,
            auto_inspect_sec: 3,
            ignore_groups: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub poll_interval_sec: u64,
    pub flush_interval_sec: u64,
    pub retention_hours: u64,
    pub thresholds: ThresholdsConfig,
    pub alerts: AlertsConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            poll_interval_sec: 5,
            flush_interval_sec: 300,
            retention_hours: 24,
            thresholds: ThresholdsConfig::default(),
            alerts: AlertsConfig::default(),
        }
    }
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"))
}

pub fn config_dir() -> PathBuf {
    home_dir().join(".config").join("diskwatch")
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn state_dir() -> PathBuf {
    home_dir().join(".local").join("state").join("diskwatch")
}

pub fn state_path() -> PathBuf {
    state_dir().join("state.json")
}

pub fn alerts_path() -> PathBuf {
    state_dir().join("alerts.jsonl")
}

pub fn pid_path() -> PathBuf {
    state_dir().join("daemon.pid")
}

impl AppConfig {
    pub fn load() -> Self {
        let path = config_path();
        if let Ok(text) = fs::read_to_string(&path) {
            if let Ok(mut cfg) = serde_json::from_str::<AppConfig>(&text) {
                cfg.sanitize();
                return cfg;
            }
        }
        Self::default()
    }

    pub fn sanitize(&mut self) {
        if self.poll_interval_sec == 0 {
            self.poll_interval_sec = 5;
        }
        if self.flush_interval_sec < 10 {
            self.flush_interval_sec = 10;
        }
        if self.retention_hours == 0 {
            self.retention_hours = 24;
        }
        if self.alerts.auto_inspect_sec == 0 {
            self.alerts.auto_inspect_sec = 2;
        }
    }

    pub fn ensure_default_file() -> std::io::Result<PathBuf> {
        let dir = config_dir();
        fs::create_dir_all(&dir)?;
        let path = config_path();
        if !path.exists() {
            let text = serde_json::to_string_pretty(&Self::default())
                .expect("serialize default config");
            fs::write(&path, format!("{text}\n"))?;
        }
        Ok(path)
    }

    pub fn reset_file() -> std::io::Result<PathBuf> {
        let dir = config_dir();
        fs::create_dir_all(&dir)?;
        let path = config_path();
        let text = serde_json::to_string_pretty(&Self::default())
            .expect("serialize default config");
        fs::write(&path, format!("{text}\n"))?;
        Ok(path)
    }

    pub fn is_ignored(&self, group: &str) -> bool {
        let low = group.to_lowercase();
        self.alerts
            .ignore_groups
            .iter()
            .any(|pat| !pat.trim().is_empty() && low.contains(&pat.to_lowercase()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_json_uses_defaults() {
        let raw = r#"{"thresholds": {"burst_1m_mib": 120.0}, "alerts": {"ignore_groups": ["WeChat"]}}"#;
        let cfg: AppConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.thresholds.burst_1m_mib, 120.0);
        assert_eq!(cfg.thresholds.sustained_15m_mib, 200.0);
        assert_eq!(cfg.poll_interval_sec, 5);
        assert!(cfg.is_ignored("WeChat"));
        assert!(!cfg.is_ignored("Tabbit"));
    }
}
