use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn fmt_local_time(unix_secs: i64, fmt: &str) -> String {
    unsafe {
        let t: libc::time_t = unix_secs as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() {
            return unix_secs.to_string();
        }
        let cfmt = std::ffi::CString::new(fmt).unwrap_or_else(|_| std::ffi::CString::new("%H:%M:%S").unwrap());
        let mut buf = [0u8; 64];
        let n = libc::strftime(
            buf.as_mut_ptr() as *mut libc::c_char,
            buf.len(),
            cfmt.as_ptr(),
            &tm,
        );
        if n == 0 {
            return unix_secs.to_string();
        }
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

pub fn fmt_bytes(bytes: f64) -> String {
    let sign = if bytes < 0.0 { "-" } else { "" };
    let mut v = bytes.abs();
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    for (i, u) in units.iter().enumerate() {
        if v < 1024.0 || i == units.len() - 1 {
            if i == 0 {
                return format!("{sign}{}{u}", v as u64);
            }
            return format!("{sign}{v:.1}{u}");
        }
        v /= 1024.0;
    }
    format!("{sign}{v:.1}PiB")
}

pub fn fmt_duration(seconds: f64) -> String {
    let s = seconds.max(0.0) as u64;
    let days = s / 86400;
    let rem = s % 86400;
    let hours = rem / 3600;
    let rem = rem % 3600;
    let mins = rem / 60;
    let secs = rem % 60;
    if days > 0 {
        format!("{days}d{hours:02}h")
    } else if hours > 0 {
        format!("{hours}h{mins:02}m")
    } else if mins > 0 {
        format!("{mins}m{secs:02}s")
    } else {
        format!("{secs}s")
    }
}

pub fn truncate_str(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max_chars {
            break;
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_and_duration() {
        assert_eq!(fmt_bytes(512.0), "512B");
        assert_eq!(fmt_bytes(2048.0), "2.0KiB");
        assert_eq!(fmt_bytes(1024.0 * 1024.0 * 1.5), "1.5MiB");
        assert_eq!(fmt_duration(3665.0), "1h01m");
        assert_eq!(fmt_duration(90061.0), "1d01h");
    }
}
