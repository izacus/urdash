//! Application configuration parsed from environment variables and CLI flags.
//! CLI arguments always take precedence over environment variables.

use crate::logging::LogLevel;
use crate::session::DEFAULT_IDLE_TTL_SECS;
use crate::web::parse_env_bool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub http_bind: Option<String>,
    pub https_bind: Option<String>,
    pub tls_disabled: bool,
    pub tls_hosts: Vec<String>,
    pub session_idle_secs: u64,
    pub urbackup_url: Option<String>,
    pub insecure_tls: bool,
    pub log_level: LogLevel,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseOutcome {
    Config(Config),
    Help(String),
    Version(String),
}

pub const HELP_TEXT: &str = "\
UrDash — Modern external single-binary web UI for UrBackup Server

USAGE:
    urdash [OPTIONS]

OPTIONS (CLI flags override environment variables; omit a bind to disable that protocol):
    -b, --bind <ADDR>              HTTP listen address or 'off' [env: URDASH_BIND]
        --https-bind <ADDR>        HTTPS listen address or 'off' [env: URDASH_HTTPS_BIND]
        --tls-disable[=BOOL]       Disable HTTPS listener completely [env: URDASH_TLS_DISABLE]
        --tls-hosts <HOSTS>        Comma-separated SAN hostnames/IPs for self-signed cert [env: URDASH_TLS_HOSTS]
        --session-idle-secs <SEC>  Sliding idle session timeout in seconds (>= 60) [env: URDASH_SESSION_IDLE_SECS] [default: 1800]
    -u, --urbackup-url <URL>       Upstream UrBackup Server URL (omit for mock mode) [env: URBACKUP_URL]
        --insecure-tls[=BOOL]      Skip TLS verification for upstream UrBackup server [env: URBACKUP_INSECURE_TLS]
    -l, --log-level <LEVEL>        Log verbosity: off|error|warn|info|debug|trace [env: URDASH_LOG] [default: info]
    -h, --help                     Print this help message and exit
    -V, --version                  Print version and exit
";

const MAX_SESSION_IDLE_SECS: u64 = 30 * 86_400; // 30 days max

fn parse_strict_bool(raw: &str, flag: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("Invalid boolean for {flag}: {raw} (expected true|false|1|0)")),
    }
}

fn validate_urbackup_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) || trimmed.len() <= 8 {
        return Err(format!(
            "Invalid UrBackup URL '{trimmed}': must start with http:// or https://"
        ));
    }
    Ok(trimmed.to_string())
}

fn normalize_bind(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("off"))
}

impl Config {
    pub fn from_env_and_args() -> Result<ParseOutcome, String> {
        let env_lookup = |k: &str| std::env::var(k).ok();
        let args: Vec<String> = std::env::args().skip(1).collect();
        Self::parse(&args, env_lookup)
    }

    pub fn parse<F>(args: &[String], env: F) -> Result<ParseOutcome, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Config {
            http_bind: normalize_bind(env("URDASH_BIND")),
            https_bind: normalize_bind(env("URDASH_HTTPS_BIND")),
            tls_disabled: parse_env_bool(env("URDASH_TLS_DISABLE").as_deref()),
            tls_hosts: split_hosts(&env("URDASH_TLS_HOSTS").unwrap_or_default()),
            session_idle_secs: env("URDASH_SESSION_IDLE_SECS")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|&v| v >= 60)
                .unwrap_or(DEFAULT_IDLE_TTL_SECS),
            urbackup_url: env("URBACKUP_URL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            insecure_tls: parse_env_bool(env("URBACKUP_INSECURE_TLS").as_deref()),
            log_level: env("URDASH_LOG")
                .as_deref()
                .and_then(LogLevel::parse)
                .unwrap_or(LogLevel::Info),
        };

        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            if arg == "-h" || arg == "--help" {
                return Ok(ParseOutcome::Help(HELP_TEXT.to_string()));
            }
            if arg == "-V" || arg == "--version" {
                return Ok(ParseOutcome::Version(format!(
                    "urdash {}",
                    env!("CARGO_PKG_VERSION")
                )));
            }

            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg.as_str(), None),
            };

            let mut next_value = |flag_name: &str| -> Result<String, String> {
                if let Some(v) = inline_val {
                    Ok(v.to_string())
                } else if i + 1 < args.len() && !args[i + 1].starts_with('-') {
                    i += 1;
                    Ok(args[i].clone())
                } else {
                    Err(format!("Missing value for {flag_name}"))
                }
            };

            match flag {
                "-b" | "--bind" => {
                    cfg.http_bind = normalize_bind(Some(next_value(flag)?));
                }
                "--https-bind" => {
                    cfg.https_bind = normalize_bind(Some(next_value(flag)?));
                }
                "--tls-disable" => {
                    cfg.tls_disabled = match inline_val {
                        Some(v) => parse_strict_bool(v, flag)?,
                        None => true,
                    };
                }
                "--tls-hosts" => {
                    let raw = next_value(flag)?;
                    cfg.tls_hosts = split_hosts(&raw);
                }
                "--session-idle-secs" => {
                    let raw = next_value(flag)?;
                    let parsed = raw
                        .trim()
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid integer for {flag}: {raw}"))?;
                    if !(60..=MAX_SESSION_IDLE_SECS).contains(&parsed) {
                        return Err(format!(
                            "{flag} must be between 60 and {MAX_SESSION_IDLE_SECS} seconds"
                        ));
                    }
                    cfg.session_idle_secs = parsed;
                }
                "-u" | "--urbackup-url" => {
                    let raw = next_value(flag)?;
                    let trimmed = raw.trim();
                    cfg.urbackup_url = if trimmed.is_empty() {
                        None
                    } else {
                        Some(validate_urbackup_url(trimmed)?)
                    };
                }
                "--insecure-tls" => {
                    cfg.insecure_tls = match inline_val {
                        Some(v) => parse_strict_bool(v, flag)?,
                        None => true,
                    };
                }
                "-l" | "--log-level" => {
                    let raw = next_value(flag)?;
                    cfg.log_level = LogLevel::parse(&raw).ok_or_else(|| {
                        format!("Invalid log level for {flag}: {raw} (expected off|error|warn|info|debug|trace)")
                    })?;
                }
                other => {
                    return Err(format!("Unknown argument: {other}\nRun with --help for usage."));
                }
            }
            i += 1;
        }

        Ok(ParseOutcome::Config(cfg))
    }

    pub fn effective_http_bind(&self) -> Option<&str> {
        self.http_bind.as_deref()
    }

    pub fn effective_https_bind(&self) -> Option<&str> {
        if self.tls_disabled {
            None
        } else {
            self.https_bind.as_deref()
        }
    }

    pub fn has_any_listener(&self) -> bool {
        self.effective_http_bind().is_some() || self.effective_https_bind().is_some()
    }
}

fn split_hosts(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
