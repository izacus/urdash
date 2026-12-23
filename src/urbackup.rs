//! Upstream UrBackup Server 2.5.39 HTTP JSON-RPC (`POST /x?a=<action>`)
//! protocol types, quirky-payload normalizers, and URL builders.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

/// UrBackup frequently serializes booleans as `true`/`false`, `0`/`1`, or `"true"`/`"1"`.
fn de_flexible_bool<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Value::deserialize(deserializer)?;
    Ok(match v {
        Value::Bool(b) => b,
        Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        Value::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"),
        _ => false,
    })
}

/// UrBackup sometimes sends `"-"` or `""` or `null` where an optional unix timestamp (`i64`) is expected.
fn de_optional_i64<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
where
    D: Deserializer<'de>,
{
    let v = Value::deserialize(deserializer)?;
    Ok(match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    })
}

/// UrBackup sometimes sends numeric byte counts as strings or negative integers (for deletions).
fn de_flexible_i64<'de, D>(deserializer: D) -> Result<i64, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(de_optional_i64(deserializer)?.unwrap_or(0))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    InvalidJson(String),
    SessionExpired,
    ServerError(String),
}

/// Inspects an upstream UrBackup JSON payload for session expiry or error envelopes.
pub fn parse_rpc_response<T: for<'de> Deserialize<'de>>(body: &str) -> Result<T, RpcError> {
    let val: Value = serde_json::from_str(body).map_err(|e| RpcError::InvalidJson(e.to_string()))?;

    if let Some(err) = val.get("error") {
        if let Some(code) = err.as_i64() {
            if code == 1 {
                return Err(RpcError::SessionExpired);
            }
            return Err(RpcError::ServerError(format!("UrBackup error code {code}")));
        }
        if let Some(msg) = err.as_str() {
            if !msg.is_empty() {
                if msg.to_ascii_lowercase().contains("login")
                    || msg.to_ascii_lowercase().contains("session")
                {
                    return Err(RpcError::SessionExpired);
                }
                return Err(RpcError::ServerError(msg.to_string()));
            }
        }
    }

    serde_json::from_value(val).map_err(|e| RpcError::InvalidJson(e.to_string()))
}

// ============================================================================
// 1. Auth: `a=salt` and `a=login`
// ============================================================================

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

// ============================================================================
// 2. Status: `a=status` and `a=status_check`
// ============================================================================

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

impl StatusCheckResponse {
    pub fn has_alerts(&self) -> bool {
        self.dir_error || !self.max_path_str.trim().is_empty() || !self.system_err.trim().is_empty()
    }
}

// ============================================================================
// 3. Activities / Progress: `a=progress`
// ============================================================================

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
    #[serde(default)]
    pub details: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawLastActivity {
    pub id: u64,
    pub clientid: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub action: u32,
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

// ============================================================================
// 4. Backups & File Browser: `a=backups`
// ============================================================================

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
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub size_bytes: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawBrowseEntry {
    pub name: String,
    #[serde(default, deserialize_with = "de_flexible_bool")]
    pub dir: bool,
    #[serde(default, deserialize_with = "de_flexible_i64")]
    pub size: i64,
    #[serde(default, deserialize_with = "de_optional_i64")]
    pub lm: Option<i64>,
}

// ============================================================================
// 5. Logs: `a=logs`
// ============================================================================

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
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawLogDetail {
    pub id: u64,
    #[serde(default)]
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLogLine {
    pub level: &'static str,
    pub timestamp: i64,
    pub message: String,
}

/// Parses UrBackup's newline-delimited log detail blob (`"<level>-<unix_ts>-<message>"`).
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

// ============================================================================
// 6. Storage: `a=usage`, `a=usagegraph`, `a=piegraph`
// ============================================================================

#[derive(Debug, Clone, Deserialize)]
pub struct UsageResponse {
    #[serde(default)]
    pub usage: Vec<RawUsageRow>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawUsageRow {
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

// ============================================================================
// 7. Settings & Users: `a=settings`, `a=users`
// ============================================================================

/// Converts UrBackup's semicolon-delimited exclude/include wildcard string into clean lines.
pub fn split_semicolon_patterns(raw: &str) -> Vec<String> {
    raw.split(';')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

/// Serializes newline-separated UI editor patterns back into UrBackup's semicolon format.
pub fn join_semicolon_patterns(multiline: &str) -> String {
    multiline
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(";")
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

/// Builds a canonical UrBackup RPC action URL (`<base>/x?a=<action>`).
pub fn build_rpc_url(base_url: &str, action: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    format!("{trimmed}/x?a={action}")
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
        assert_eq!(expired.unwrap_err(), RpcError::SessionExpired);

        let err_msg: Result<StatusResponse, _> = parse_rpc_response(r#"{"error":"Access denied"}"#);
        assert_eq!(
            err_msg.unwrap_err(),
            RpcError::ServerError("Access denied".into())
        );
    }

    #[test]
    fn parses_status_and_status_check_with_quirky_types() {
        let status_json = r##"{
            "status": [{
                "id": 1,
                "name": "Charon",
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
        assert!(parsed.allow_add_client);
        assert!(!parsed.remove_client);
        assert_eq!(parsed.status.len(), 1);
        let c = &parsed.status[0];
        assert!(c.online);
        assert_eq!(c.lastseen, Some(1766503140));
        assert_eq!(c.lastbackup_image, None);
        assert!(c.image_disabled);

        let health: StatusCheckResponse =
            parse_rpc_response(r#"{"dir_error":0,"max_path_str":"","system_err":""}"#).unwrap();
        assert!(!health.has_alerts());

        let bad_health: StatusCheckResponse =
            parse_rpc_response(r#"{"dir_error":1,"max_path_str":"","system_err":""}"#).unwrap();
        assert!(bad_health.has_alerts());
    }

    #[test]
    fn parses_progress_with_negative_deletion_deltas() {
        let json = r#"{
            "progress": [{
                "id": 58, "clientid": 1, "name": "Charon", "action": 1,
                "pcdone": 11, "done_bytes": 329520000, "total_bytes": 2877600000,
                "eta_ms": 1020000, "details": "Users/Jernej"
            }],
            "lastacts": [{
                "id": 42, "clientid": 2, "name": "Tartarus", "action": 7,
                "details": "", "backuptime": 1766451780, "duration": 12,
                "size_bytes": -57032000
            }]
        }"#;
        let p: ProgressResponse = parse_rpc_response(json).unwrap();
        assert_eq!(action_code_label(p.progress[0].action), "Incremental file backup");
        assert_eq!(p.lastacts[0].size_bytes, -57032000);
        assert_eq!(
            action_code_label(p.lastacts[0].action),
            "Deleting incremental file backup"
        );
    }

    #[test]
    fn parses_backups_images_and_file_browser_entries() {
        let json = r#"{
            "backups": [{"id": 50, "backuptime": 1766431740, "incremental": 1, "archived": 0, "disable_delete": 1, "size_bytes": 280274944}],
            "backup_images": [{"id": 77, "backuptime": 1766431740, "letter": "C", "incremental": 0, "archived": 1, "size_bytes": 42000000000}],
            "files": [{"name": "dietpi_boot", "dir": true, "size": 0, "lm": 1763770440}]
        }"#;
        let b: BackupsResponse = parse_rpc_response(json).unwrap();
        assert_eq!(b.backups[0].id, 50);
        assert!(b.backups[0].disable_delete);
        assert_eq!(b.backup_images[0].letter, "C");
        assert!(b.files[0].dir);
    }

    #[test]
    fn parses_logs_and_log_detail_blob() {
        let json = r#"{
            "logs": [{"id": 101, "clientid": 1, "name": "Charon", "time": 1766493360, "errors": 3, "warnings": 2, "image": 0, "incremental": 1}],
            "log": {"id": 101, "data": "0-1766492880-Starting backup\n1-1766493000-Shadow copy restarted\n2-1766493360-Backup failed\n"}
        }"#;
        let l: LogsResponse = parse_rpc_response(json).unwrap();
        assert_eq!(l.logs[0].errors, 3);
        let lines = parse_urbackup_log_blob(&l.log.unwrap().data);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0].level, "Info");
        assert_eq!(lines[1].level, "Warning");
        assert_eq!(lines[2].level, "Error");
        assert_eq!(lines[2].message, "Backup failed");
    }

    #[test]
    fn parses_usage_graph_settings_patterns_and_users() {
        let usage: UsageResponse = parse_rpc_response(
            r#"{"usage":[{"id":1,"name":"Charon","files":85813442969,"images":0,"used":85813442969}]}"#,
        )
        .unwrap();
        assert_eq!(usage.usage[0].files, 85813442969);

        let graph: GraphResponse =
            parse_rpc_response(r#"{"data":[{"xlabel":"Dec 23","data":149.3}]}"#).unwrap();
        assert_eq!(graph.data[0].xlabel, "Dec 23");

        let pats = split_semicolon_patterns("*/node_modules/*; ; *.tmp ; */target/*;");
        assert_eq!(pats, vec!["*/node_modules/*", "*.tmp", "*/target/*"]);
        assert_eq!(
            join_semicolon_patterns("*/node_modules/*\n\n  *.tmp  \n*/target/*"),
            "*/node_modules/*;*.tmp;*/target/*"
        );

        let users: UsersResponse = parse_rpc_response(
            r#"{"users":[{"id":1,"name":"admin","rights":[{"domain":"all","right":"all"}]}]}"#,
        )
        .unwrap();
        assert_eq!(users.users[0].rights[0].domain, "all");
        assert_eq!(build_rpc_url("https://backup.virag.si/", "status"), "https://backup.virag.si/x?a=status");
    }
}
