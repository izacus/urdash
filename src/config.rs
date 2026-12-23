//! Application configuration parsed from environment variables and CLI flags.
//! CLI arguments always take precedence over environment variables.

use crate::session::DEFAULT_IDLE_TTL_SECS;
use crate::web::parse_env_bool;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub http_bind: String,
    pub https_bind: String,
    pub tls_disabled: bool,
    pub tls_hosts: Vec<String>,
    pub session_idle_secs: u64,
    pub urbackup_url: Option<String>,
    pub insecure_tls: bool,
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

OPTIONS (CLI flags override environment variables):
    -b, --bind <ADDR>              HTTP listen address [env: URDASH_BIND] [default: 127.0.0.1:3000]
        --https-bind <ADDR>        HTTPS listen address or 'off' [env: URDASH_HTTPS_BIND] [default: 127.0.0.1:3443]
        --tls-disable[=BOOL]       Disable HTTPS listener completely [env: URDASH_TLS_DISABLE]
        --tls-hosts <HOSTS>        Comma-separated SAN hostnames/IPs for self-signed cert [env: URDASH_TLS_HOSTS]
        --session-idle-secs <SEC>  Sliding idle session timeout in seconds (>= 60) [env: URDASH_SESSION_IDLE_SECS] [default: 1800]
    -u, --urbackup-url <URL>       Upstream UrBackup Server URL (omit for mock mode) [env: URBACKUP_URL]
        --insecure-tls[=BOOL]      Skip TLS verification for upstream UrBackup server [env: URBACKUP_INSECURE_TLS]
    -h, --help                     Print this help message and exit
    -V, --version                  Print version and exit
";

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
            http_bind: env("URDASH_BIND")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "127.0.0.1:3000".into()),
            https_bind: env("URDASH_HTTPS_BIND").unwrap_or_else(|| "127.0.0.1:3443".into()),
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
                } else if i + 1 < args.len() {
                    i += 1;
                    Ok(args[i].clone())
                } else {
                    Err(format!("Missing value for {flag_name}"))
                }
            };

            match flag {
                "-b" | "--bind" => {
                    cfg.http_bind = next_value(flag)?;
                }
                "--https-bind" => {
                    cfg.https_bind = next_value(flag)?;
                }
                "--tls-disable" => {
                    cfg.tls_disabled = match inline_val {
                        Some(v) => parse_env_bool(Some(v)),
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
                    if parsed < 60 {
                        return Err(format!("{flag} must be at least 60 seconds"));
                    }
                    cfg.session_idle_secs = parsed;
                }
                "-u" | "--urbackup-url" => {
                    let raw = next_value(flag)?;
                    let trimmed = raw.trim().to_string();
                    cfg.urbackup_url = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    };
                }
                "--insecure-tls" => {
                    cfg.insecure_tls = match inline_val {
                        Some(v) => parse_env_bool(Some(v)),
                        None => true,
                    };
                }
                other => {
                    return Err(format!("Unknown argument: {other}\nRun with --help for usage."));
                }
            }
            i += 1;
        }

        Ok(ParseOutcome::Config(cfg))
    }

    pub fn https_enabled(&self) -> bool {
        !self.tls_disabled
            && !self.https_bind.trim().is_empty()
            && !self.https_bind.eq_ignore_ascii_case("off")
    }
}

fn split_hosts(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
