//! UrBackup Server 2.5.39 raw JSON DTOs and quirky-payload normalizers.

use crate::api::ApiError;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

fn de_flexible_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Value::deserialize(deserializer)?;
    Ok(match v {
        Value::Bool(b) => b,
        Value::Number(n) => n
            .as_i64()
            .map(|i| i != 0)
            .or_else(|| n.as_u64().map(|u| u != 0))
            .or_else(|| n.as_f64().map(|f| f != 0.0 && f.is_finite()))
            .unwrap_or(false),
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    })
}

fn de_optional_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Value::deserialize(deserializer)?;
    Ok(match v {
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_f64().filter(|f| f.is_finite()).map(|f| f.round() as i64)),
        Value::String(s) => s
            .trim()
            .parse::<i64>()
            .ok()
            .or_else(|| s.trim().parse::<f64>().ok().filter(|f| f.is_finite()).map(|f| f.round() as i64)),
        _ => None,
    })
}

fn de_flexible_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(de_optional_i64(deserializer)?.unwrap_or(0))
}

fn de_flexible_f64<'de, D>(deserializer: D) -> Result<f64, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<Value>::deserialize(deserializer)?;
    Ok(match val {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.trim().parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    })
}

pub fn parse_rpc_response<T: for<'de> Deserialize<'de>>(body: &str) -> Result<T, ApiError> {
    let val: Value = serde_json::from_str(body).map_err(|e| ApiError::InvalidJson(e.to_string()))?;

    if let Some(err) = val.get("error") {
        if let Some(code) = err.as_i64() {
            if code == 0 {
                // 0 means no error
            } else if code == 1 {
                return Err(ApiError::SessionExpired);
            } else if code == 2 {
                return Err(ApiError::AuthFailed("Invalid username or password".into()));
            } else {
                return Err(ApiError::ServerError(format!("UrBackup error code {code}")));
            }
        } else if let Some(b) = err.as_bool() {
            if b {
                return Err(ApiError::ServerError("UrBackup returned error=true".into()));
            }
        } else if let Some(msg) = err.as_str() {
            let trimmed = msg.trim();
            if !trimmed.is_empty() {
                if let Ok(code) = trimmed.parse::<i64>() {
                    if code == 1 {
                        return Err(ApiError::SessionExpired);
                    }
                    if code == 2 {
                        return Err(ApiError::AuthFailed("Invalid username or password".into()));
                    }
                    if code != 0 {
                        return Err(ApiError::ServerError(format!("UrBackup error code {code}")));
                    }
                } else {
                    let lower = trimmed.to_ascii_lowercase();
                    if lower.contains("session") && (lower.contains("expir") || lower.contains("invalid")) {
                        return Err(ApiError::SessionExpired);
                    }
                    return Err(ApiError::ServerError(trimmed.to_string()));
                }
            }
        }
    }

    serde_json::from_value(val).map_err(|e| ApiError::InvalidJson(e.to_string()))
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaltResponse {
    #[serde(default)]
    pub ses: String,
    #[serde(default)]
    pub salt: String,
    #[serde(default)]
    pub rnd: String,
    #[serde(default)]
    pub pbkdf2_rounds: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LoginResponse {
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub success: bool,
    #[serde(default)]
    pub ses: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusResponse {
    #[serde(default)]
    pub status: Vec<RawStatusClient>,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub admin: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub allow_add_client: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub remove_client: bool,
    #[serde(default)]
    pub server_identity: String,
    #[serde(default)]
    pub server_pubkey: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawStatusClient {
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub groupname: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub online: bool,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub lastseen: Option<i64>,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub lastbackup: Option<i64>,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub lastbackup_image: Option<i64>,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub file_ok: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub file_disabled: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub no_backup_paths: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub image_ok: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub image_disabled: bool,
    #[serde(default)]
    pub os_simple: String,
    #[serde(default)]
    pub os_version_string: String,
    #[serde(default)]
    pub client_version_string: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StatusCheckResponse {
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub dir_error: bool,
    #[serde(default)]
    pub max_path_str: String,
    #[serde(default)]
    pub system_err: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProgressResponse {
    #[serde(default)]
    pub progress: Vec<RawActiveProgress>,
    #[serde(default)]
    pub lastacts: Vec<RawLastActivity>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawActiveProgress {
    pub id: u64,
    pub clientid: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub action: u32,
    #[serde(default)]
    pub pcdone: i32,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub done_bytes: i64,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub total_bytes: i64,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub eta_ms: Option<i64>,
    #[serde(default, deserialize_with = "de_flexible_f64")]
    pub speed_bpms: f64,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub queue: i64,
    #[serde(default)]
    pub details: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawLastActivity {
    pub id: u64,
    #[serde(default)]
    pub clientid: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub action: u32,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub del: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub image: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub incremental: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub restore: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub resumed: bool,
    #[serde(default)]
    pub details: String,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub backuptime: Option<i64>,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub duration: i64,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub size_bytes: i64,
}

pub fn action_code_label(code: u32) -> &'static str {
    match code {
        1 => "Incremental file backup",
        2 => "Full file backup",
        3 => "Incremental image backup",
        4 => "Full image backup",
        5 => "Resumed incremental file backup",
        6 => "Resumed full file backup",
        7 => "Deleting incremental file backup",
        8 => "Deleting full file backup",
        9 => "File restore",
        10 => "Image restore",
        _ => "Backup activity",
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BackupsResponse {
    #[serde(default)]
    pub backups: Vec<RawBackupEntry>,
    #[serde(default)]
    pub backup_images: Vec<RawImageBackupEntry>,
    #[serde(default)]
    pub files: Vec<RawBrowseEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawBackupEntry {
    pub id: u64,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub backuptime: Option<i64>,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub incremental: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub archived: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub disable_delete: bool,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawImageBackupEntry {
    pub id: u64,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub backuptime: Option<i64>,
    #[serde(default)]
    pub letter: String,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub incremental: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub archived: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub disable_delete: bool,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AddClientResponse {
    #[serde(default)]
    pub new_clientid: u64,
    #[serde(default)]
    pub new_clientname: String,
    #[serde(default)]
    pub new_authkey: String,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub already_exists: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawBrowseEntry {
    pub name: String,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub dir: bool,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub size: i64,
    #[serde(default, alias = "mod", deserialize_with = "de_optional_i64")]
    pub lm: Option<i64>,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub creat: Option<i64>,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub access: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct LogsResponse {
    #[serde(default)]
    pub logs: Vec<RawLogSummary>,
    #[serde(default)]
    pub log: Option<RawLogDetail>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawLogSummary {
    pub id: u64,
    #[serde(default)]
    pub clientid: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub time: Option<i64>,
    #[serde(default)]
    pub errors: u32,
    #[serde(default)]
    pub warnings: u32,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub image: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub incremental: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub restore: bool,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub resumed: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawLogDetail {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub clientname: String,
    #[serde(default)]
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLogLine {
    pub level: &'static str,
    pub timestamp: i64,
    pub message: String,
}

pub fn parse_urbackup_log_blob(blob: &str) -> Vec<ParsedLogLine> {
    blob.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return None;
            }
            let mut parts = trimmed.splitn(3, '-');
            let lvl = match parts.next()? {
                "2" => "Error",
                "1" => "Warning",
                _ => "Info",
            };
            let ts = parts.next()?.parse::<i64>().unwrap_or(0);
            let msg = parts.next().unwrap_or("").to_string();
            Some(ParsedLogLine {
                level: lvl,
                timestamp: ts,
                message: msg,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
pub struct UsageResponse {
    #[serde(default)]
    pub usage: Vec<RawUsageRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawUsageRow {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub files: i64,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub images: i64,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub used: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GraphResponse {
    #[serde(default)]
    pub data: Vec<RawGraphPoint>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawGraphPoint {
    #[serde(default)]
    pub xlabel: String,
    #[serde(default)]
    pub data: f64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SettingsResponse {
    #[serde(default)]
    pub settings: serde_json::Map<String, Value>,
    #[serde(default)]
    pub navitems: Option<RawSettingsNavItems>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RawSettingsNavItems {
    #[serde(default)]
    pub groups: Vec<RawNavGroup>,
    #[serde(default)]
    pub clients: Vec<RawNavClient>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawNavGroup {
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub id: i64,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawNavClient {
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub id: i64,
    #[serde(default, rename = "override", deserialize_with = "de_flexible_bool")]
    pub has_override: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UserRight {
    pub domain: String,
    pub right: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UsersResponse {
    #[serde(default)]
    pub users: Vec<RawUser>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawUser {
    pub id: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub rights: Vec<UserRight>,
}

/// Keys whose values UrBackup 2.5.x tokenizes on `;` (`Tokenize(str, tokens, ";")`).
pub fn is_semicolon_list_setting(key: &str) -> bool {
    matches!(
        key,
        "exclude_files" | "include_files" | "default_dirs" | "virtual_clients" | "image_letters"
    )
}

fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{FEFF}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{00AD}'
    )
}

fn clean_pattern_token(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|&c| !is_invisible_format_char(c) && !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Splits a semicolon- or newline-delimited UrBackup pattern list into clean tokens.
///
/// UrBackup's C++ `Tokenize(str, tokens, ";")` splits strictly on `;` with no backslash
/// escape and without trimming whitespace, so we split on `;`, `\n`, `\r`, `\t`, C1 Next Line
/// (`\u{0085}`), and Unicode line/paragraph separators (`\u{2028}`, `\u{2029}`), strip ASCII
/// control characters (including NUL) and invisible zero-width/BOM characters, trim each entry,
/// and drop empties. Guaranteed idempotent with `join_semicolon_patterns`.
pub fn split_semicolon_patterns(raw: &str) -> Vec<String> {
    raw.split([';', '\n', '\r', '\t', '\u{0085}', '\u{2028}', '\u{2029}'])
        .map(clean_pattern_token)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Normalizes a multiline (or pasted semicolon-delimited) textarea value into UrBackup's
/// canonical `;`-delimited format. Guaranteed idempotent with `split_semicolon_patterns`.
pub fn join_semicolon_patterns(multiline: &str) -> String {
    split_semicolon_patterns(multiline).join(";")
}

pub fn build_rpc_url(base_url: &str, action: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    format!("{trimmed}/x?a={action}")
}

pub fn format_duration_secs(secs: i64) -> String {
    if secs <= 0 {
        return "< 1s".into();
    }
    if secs < 60 {
        return format!("{secs}s");
    }
    let total_mins = secs / 60;
    if total_mins < 60 {
        return format!("{total_mins} min");
    }
    let hours = total_mins / 60;
    let rem_mins = total_mins % 60;
    if rem_mins == 0 {
        format!("{hours}h")
    } else {
        format!("{hours}h {rem_mins}m")
    }
}

pub fn format_speed_bpms(speed_bpms: f64) -> String {
    if !speed_bpms.is_finite() || speed_bpms <= 0.0 {
        return "—".into();
    }
    let bits_per_sec = speed_bpms * 8_000.0;
    if bits_per_sec >= 1_000_000_000.0 {
        format!("{:.2} Gbit/s", bits_per_sec / 1_000_000_000.0)
    } else if bits_per_sec >= 1_000_000.0 {
        format!("{:.1} Mbit/s", bits_per_sec / 1_000_000.0)
    } else if bits_per_sec >= 1_000.0 {
        format!("{:.0} Kbit/s", bits_per_sec / 1_000.0)
    } else {
        format!("{:.0} bit/s", bits_per_sec)
    }
}

pub fn format_bytes(bytes: i64) -> String {
    let neg = bytes < 0;
    let abs = bytes.unsigned_abs() as f64;
    let (val, unit) = if abs >= 1024.0 * 1024.0 * 1024.0 * 1024.0 {
        (abs / (1024.0_f64.powi(4)), "TiB")
    } else if abs >= 1024.0 * 1024.0 * 1024.0 {
        (abs / (1024.0_f64.powi(3)), "GiB")
    } else if abs >= 1024.0 * 1024.0 {
        (abs / (1024.0_f64.powi(2)), "MB")
    } else if abs >= 1024.0 {
        (abs / 1024.0, "KB")
    } else {
        return if neg {
            format!("-{} B", bytes.unsigned_abs())
        } else {
            format!("{} B", bytes.unsigned_abs())
        };
    };
    if neg {
        format!("-{val:.2} {unit}")
    } else {
        format!("{val:.2} {unit}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_salt_and_login_responses_and_session_expiry() {
        let salt_json = r#"{"ses":"abc123","salt":"s0lt","rnd":"r99","pbkdf2_rounds":10000}"#;
        let salt: SaltResponse = parse_rpc_response(salt_json).unwrap();
        assert_eq!(salt.ses, "abc123");
        assert_eq!(salt.pbkdf2_rounds, Some(10000));

        let login_ok: LoginResponse = parse_rpc_response(r#"{"success":1,"ses":"tok999"}"#).unwrap();
        assert!(login_ok.success);
        assert_eq!(login_ok.ses.as_deref(), Some("tok999"));

        let expired: Result<StatusResponse, _> = parse_rpc_response(r#"{"error":1}"#);
        assert_eq!(expired.unwrap_err(), ApiError::SessionExpired);

        let err_msg: Result<StatusResponse, _> = parse_rpc_response(r#"{"error":"Access denied"}"#);
        assert_eq!(
            err_msg.unwrap_err(),
            ApiError::ServerError("Access denied".into())
        );
    }

    #[test]
    fn parses_status_and_quirky_types() {
        let status_json = r##"{
            "status": [{
                "id": 1,
                "name": "laptop-01",
                "groupname": "Windows",
                "ip": "100.64.0.14",
                "online": 1,
                "lastseen": "1766503140",
                "lastbackup": 1766320200,
                "lastbackup_image": "-",
                "file_ok": true,
                "image_ok": "0",
                "image_disabled": "true",
                "os_simple": "Windows",
                "client_version_string": "2.5.32"
            }],
            "admin": "1",
            "allow_add_client": true,
            "remove_client": 0,
            "server_identity": "#ID123",
            "server_pubkey": "PUBKEY"
        }"##;
        let parsed: StatusResponse = parse_rpc_response(status_json).unwrap();
        assert!(parsed.admin);
        assert!(parsed.status[0].online);
        assert_eq!(parsed.status[0].lastbackup_image, None);
    }

    #[test]
    fn parses_progress_backups_logs_usage_and_patterns() {
        let p: ProgressResponse = parse_rpc_response(
            r#"{"progress":[{"id":58,"clientid":1,"name":"laptop-01","action":1,"pcdone":11,"done_bytes":100,"total_bytes":1000,"speed_bpms":25000,"queue":42}],"lastacts":[{"id":42,"clientid":2,"name":"workstation-02","action":7,"size_bytes":-57032000}]}"#,
        )
        .unwrap();
        assert_eq!(p.progress[0].speed_bpms, 25000.0);
        assert_eq!(p.progress[0].queue, 42);
        assert_eq!(format_speed_bpms(25000.0), "200.0 Mbit/s");
        assert_eq!(format_speed_bpms(150_000.0), "1.20 Gbit/s");
        assert_eq!(format_speed_bpms(62.5), "500 Kbit/s");
        assert_eq!(format_speed_bpms(0.0), "—");
        assert_eq!(format_speed_bpms(-5.0), "—");
        assert_eq!(format_duration_secs(0), "< 1s");
        assert_eq!(format_duration_secs(45), "45s");
        assert_eq!(format_duration_secs(120), "2 min");
        assert_eq!(format_duration_secs(3600), "1h");
        assert_eq!(format_duration_secs(5400), "1h 30m");

        let img_resp: BackupsResponse = parse_rpc_response(
            r#"{"backups":[],"backup_images":[{"id":77,"backuptime":1766320200,"letter":"C:","incremental":0,"archived":1,"disable_delete":1,"size_bytes":1073741824}]}"#,
        )
        .unwrap();
        assert_eq!(img_resp.backup_images.len(), 1);
        assert!(img_resp.backup_images[0].disable_delete);

        let add_resp: AddClientResponse = parse_rpc_response(
            r#"{"new_clientid":12,"new_clientname":"edge-01","new_authkey":"KEY999","already_exists":false}"#,
        )
        .unwrap();
        assert_eq!(add_resp.new_clientid, 12);
        assert_eq!(add_resp.new_authkey, "KEY999");
        assert!(!add_resp.already_exists);
        assert_eq!(p.lastacts[0].size_bytes, -57032000);
        assert_eq!(format_bytes(-57032000), "-54.39 MB");

        let lines = parse_urbackup_log_blob("0-100-Start\n1-101-Warn\n2-102-Fail\n");
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[2].level, "Error");

        assert_eq!(
            split_semicolon_patterns("*/node_modules/*; ; *.tmp;"),
            vec!["*/node_modules/*", "*.tmp"]
        );
        assert_eq!(
            join_semicolon_patterns("*/node_modules/*\n\n*.tmp"),
            "*/node_modules/*;*.tmp"
        );
        assert_eq!(
            build_rpc_url("https://backup.example.com/", "settings"),
            "https://backup.example.com/x?a=settings"
        );
    }

    #[test]
    fn semicolon_pattern_parser_handles_adversarial_corner_cases() {
        // Pasted semicolon list with spaces & empties in multiline textarea
        let pasted = "*.tmp; *.log; ; *.bak;\r\n/usr/local/var/urbackup/data/*\r/var/cache/*";
        let joined = join_semicolon_patterns(pasted);
        assert_eq!(
            joined,
            "*.tmp;*.log;*.bak;/usr/local/var/urbackup/data/*;/var/cache/*"
        );
        // Strict round-trip idempotency
        assert_eq!(join_semicolon_patterns(&joined), joined);
        assert_eq!(
            split_semicolon_patterns(&joined),
            split_semicolon_patterns(pasted)
        );

        // NUL bytes, control chars, and UTF-8 BOM stripped
        assert_eq!(
            join_semicolon_patterns("\u{FEFF}*/cache/*\0\x07\n\x1b*.swp"),
            "*/cache/*;*.swp"
        );

        // Windows paths, UNC paths, spaces inside paths, default_dirs pipe/flags, Unicode preserved
        let complex = "C:\\Program Files\\My App\\*\n*:\\%TEMP%\\*\n\\\\srv\\share\\*\nC:\\Users|Users/optional\n/mnt/študija/*";
        assert_eq!(
            join_semicolon_patterns(complex),
            "C:\\Program Files\\My App\\*;*:\\%TEMP%\\*;\\\\srv\\share\\*;C:\\Users|Users/optional;/mnt/študija/*"
        );

        // Empty / whitespace / semicolons-only clears the list
        assert_eq!(join_semicolon_patterns("  ; \r\n ;; \t "), "");
        assert!(split_semicolon_patterns(";;;  \n").is_empty());

        // All UrBackup semicolon list keys recognized
        for k in ["exclude_files", "include_files", "default_dirs", "virtual_clients", "image_letters"] {
            assert!(is_semicolon_list_setting(k));
        }
        assert!(!is_semicolon_list_setting("backupfolder"));
    }
}
