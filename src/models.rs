use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Client {
    pub id: u64,
    pub name: String,
    pub group: String,
    pub online: bool,
    pub status_code: String, // "ok", "incr_file", "offline", "warn"
    pub last_seen: String,
    pub last_file_backup: String,
    pub last_image_backup: String,
    pub file_ok: bool,
    pub file_disabled: bool,
    pub no_backup_paths: bool,
    pub image_ok: bool,
    pub image_disabled: bool,
    pub ip: String,
    pub client_version: String,
    pub os_simple: String,
    pub os_version: String,
    pub has_overrides: bool,
    pub file_storage_bytes: u64,
    pub file_storage_human: String,
    pub image_storage_bytes: u64,
    pub image_storage_human: String,
    pub storage_bytes: u64,
    pub storage_human: String,
    pub storage_pct: f64,
    pub active_progress: Option<u8>,
    pub active_label: Option<String>,
    pub recent_errors: u32,
}

impl Client {
    pub fn encoded_group(&self) -> String {
        crate::mock::encode_uri_component(&self.group)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveJob {
    pub id: u64,
    pub client_id: u64,
    pub client_name: String,
    pub action: String,
    pub details: String,
    pub percent: u8,
    pub indexing: bool,
    pub done_human: String,
    pub total_human: String,
    pub eta: String,
    pub speed: String,
    pub queue_files: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityItem {
    pub id: u64,
    pub client_id: u64,
    pub client_name: String,
    pub action: String,
    pub details: String,
    pub started_at: String,
    #[serde(default)]
    pub started_ts: Option<i64>,
    pub duration: String,
    #[serde(default)]
    pub duration_secs: i64,
    pub storage_delta: String,
    pub is_deletion: bool,
    pub is_restore: bool,
    #[serde(default)]
    pub is_image: bool,
    #[serde(default)]
    pub is_incremental: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupSnapshot {
    pub id: u64,
    pub client_id: u64,
    pub backup_time: String,
    #[serde(default)]
    pub backup_ts: Option<i64>,
    pub kind: String, // "file" or "image"
    pub volume: String, // e.g. "" for file, "C:" for image
    pub incremental: bool,
    pub size_human: String,
    pub archived: bool,
    pub can_delete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub encoded_path: String,
    pub is_dir: bool,
    #[serde(default)]
    pub size_bytes: i64,
    pub size_human: String,
    pub created: String,
    pub modified: String,
    #[serde(default)]
    pub modified_ts: Option<i64>,
    pub accessed: String,
}

#[derive(Debug, Clone)]
pub struct Breadcrumb {
    pub name: String,
    pub encoded_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSummary {
    pub id: u64,
    pub client_id: u64,
    pub client_name: String,
    pub backup_time: String,
    #[serde(default)]
    pub backup_ts: Option<i64>,
    pub errors: u32,
    pub warnings: u32,
    pub action: String,
    pub within_7d: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub level: String, // "Info", "Warning", "Error"
    pub time: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoragePoint {
    pub label: String,
    pub gb: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupInfo {
    pub id: i64,
    pub name: String,
    pub members: Vec<String>,
    pub description: String,
    pub overrides_count: Option<usize>,
}

impl GroupInfo {
    pub fn encoded_name(&self) -> String {
        crate::mock::encode_uri_component(&self.name)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SettingField {
    pub key: String,
    pub label: String,
    pub category: String,
    pub value: String,
    pub inherited_value: String,
    pub inherited_label: String,
    pub source: String, // "server", "group", "client"
    pub source_label: String,
    pub is_overridden: bool,
    pub use_code: u8, // UrBackup server_settings.h bitmask: 1=c_use_group (inherited), 2=c_use_value (override), 4=c_use_value_client, 3/5/6/7=merged
    pub help: String,
    pub kind: String, // "text", "bool", "list", "schedule", "select"
    pub options: Vec<(String, String)>, // (value, label) pairs when kind == "select"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerOverview {
    pub server_version: String,
    pub server_host: String,
    pub server_identity: String,
    pub server_pubkey_short: String,
    pub storage_path: String,
    pub quota_human: String,
    pub used_human: String,
    pub used_pct: f64,
    pub max_concurrent: u32,
    pub cleanup_window: String,
    pub file_backups_disabled: bool,
    pub image_backups_disabled: bool,
    pub image_file_format: String,
    pub health_alerts: Vec<String>,
    pub mock_mode: bool,
}
