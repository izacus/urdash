//! Application configuration parsed from environment variables and CLI flags.
//! CLI arguments always take precedence over environment variables.

use crate::logging::LogLevel;
use crate::session::DEFAULT_IDLE_TTL_SECS;
use crate::web::parse_env_bool;
use std::net::IpAddr;

/// An IPv4 or IPv6 address/CIDR range used to restrict access to trusted reverse proxies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpNet {
    addr: IpAddr,
    prefix_len: u8,
}

impl IpNet {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        let (ip_str, prefix_opt) = match s.split_once('/') {
            Some((a, p)) => (a.trim(), Some(p.trim())),
            None => (s, None),
        };
        let addr: IpAddr = ip_str
            .parse()
            .map_err(|_| format!("Invalid IP address in trusted proxy list: '{s}'"))?;
        let max_bits = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix_len = match prefix_opt {
            Some(p) => {
                let n: u8 = p
                    .parse()
                    .map_err(|_| format!("Invalid CIDR prefix in '{s}'"))?;
                if n > max_bits {
                    return Err(format!("CIDR prefix /{n} exceeds /{max_bits} in '{s}'"));
                }
                n
            }
            None => max_bits,
        };
        Ok(Self { addr, prefix_len })
    }

    pub fn contains(&self, peer: IpAddr) -> bool {
        // Normalize IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 on dual-stack sockets) to IPv4
        let peer = match peer {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        };
        match (self.addr, peer) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpNet>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(IpNet::parse(item)?);
    }
    Ok(out)
}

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
    pub trusted_proxies: Vec<IpNet>,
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
    -u, --urbackup-url <URL>       Upstream UrBackup Server URL (omit for mock mode) [env: URDASH_URBACKUP_URL]
        --insecure-tls[=BOOL]      Skip TLS verification for upstream UrBackup server [env: URDASH_INSECURE_TLS]
    -l, --log-level <LEVEL>        Log verbosity: off|error|warn|info|debug|trace [env: URDASH_LOG] [default: info]
        --trusted-proxies <CIDRS>  Comma-separated proxy IPs/CIDRs trusted for X-Forwarded-* headers [env: URDASH_TRUSTED_PROXIES]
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
            urbackup_url: env("URDASH_URBACKUP_URL")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            insecure_tls: parse_env_bool(env("URDASH_INSECURE_TLS").as_deref()),
            log_level: env("URDASH_LOG")
                .as_deref()
                .and_then(LogLevel::parse)
                .unwrap_or(LogLevel::Info),
            trusted_proxies: match env("URDASH_TRUSTED_PROXIES") {
                Some(raw) if !raw.trim().is_empty() => parse_trusted_proxies(&raw)?,
                _ => Vec::new(),
            },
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
                "--trusted-proxies" => {
                    let raw = next_value(flag)?;
                    cfg.trusted_proxies = parse_trusted_proxies(&raw)?;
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
