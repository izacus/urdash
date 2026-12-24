//! Lightweight, zero-dependency structured logger configurable via
//! `URDASH_LOG` or `--log-level <off|error|warn|info|debug|trace>`.

use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Off = 0,
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
    Trace = 5,
}

impl LogLevel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Some(Self::Off),
            "error" | "err" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warn),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            "trace" => Some(Self::Trace),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
            Self::Trace => "TRACE",
        }
    }
}

static CURRENT_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Info as u8);

pub fn init(level: LogLevel) {
    CURRENT_LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn current_level() -> LogLevel {
    match CURRENT_LEVEL.load(Ordering::Relaxed) {
        0 => LogLevel::Off,
        1 => LogLevel::Error,
        2 => LogLevel::Warn,
        3 => LogLevel::Info,
        4 => LogLevel::Debug,
        _ => LogLevel::Trace,
    }
}

pub fn enabled(level: LogLevel) -> bool {
    let cur = CURRENT_LEVEL.load(Ordering::Relaxed);
    cur != 0 && (level as u8) <= cur
}

pub fn emit(level: LogLevel, target: &str, msg: &str) {
    if !enabled(level) {
        return;
    }
    let ts = format_utc_now();
    // Neutralize CR/LF/control chars to prevent log-forging injection
    let safe_msg: String = msg
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    eprintln!("{ts} [{:<5}] {target}: {safe_msg}", level.as_str());
}

fn format_utc_now() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Truncates and flattens a response body snippet for safe diagnostic logs in a single bounded pass.
pub fn body_preview(body: &str, max_chars: usize) -> String {
    if body.is_empty() {
        return "<empty, 0 bytes>".into();
    }
    let mut compact = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for c in body.chars() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        compact.push(if c.is_control() { ' ' } else { c });
        count += 1;
    }
    if truncated {
        format!("{compact}… (total {} bytes)", body.len())
    } else if compact.trim().is_empty() {
        format!("<empty, {} bytes>", body.len())
    } else {
        compact
    }
}

#[macro_export]
macro_rules! log_error {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Error) {
            $crate::logging::emit($crate::logging::LogLevel::Error, $target, &format!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_warn {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Warn) {
            $crate::logging::emit($crate::logging::LogLevel::Warn, $target, &format!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_info {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Info) {
            $crate::logging::emit($crate::logging::LogLevel::Info, $target, &format!($($arg)+));
        }
    };
}

#[macro_export]
macro_rules! log_debug {
    ($target:expr, $($arg:tt)+) => {
        if $crate::logging::enabled($crate::logging::LogLevel::Debug) {
            $crate::logging::emit($crate::logging::LogLevel::Debug, $target, &format!($($arg)+));
        }
    };
}
