//! Version-isolated UrBackup Server API layer.
//!
//! All HTTP routes talk strictly to the `UrBackupApi` trait so additional
//! server protocol implementations (e.g. `v2_6`, `v3_0`) can be added
//! side-by-side without changing UI handlers.

pub mod v2_5;

use crate::models::*;
use async_trait::async_trait;
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerApiVersion {
    V2_5,
}

impl ServerApiVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            ServerApiVersion::V2_5 => "2.5.x",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApiError {
    Http(String),
    InvalidJson(String),
    SessionExpired,
    AuthFailed(String),
    ServerError(String),
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::Http(e) => write!(f, "Upstream HTTP error: {e}"),
            ApiError::InvalidJson(e) => write!(f, "Invalid upstream JSON: {e}"),
            ApiError::SessionExpired => write!(f, "UrBackup session expired"),
            ApiError::AuthFailed(e) => write!(f, "Authentication failed: {e}"),
            ApiError::ServerError(e) => write!(f, "UrBackup server error: {e}"),
        }
    }
}

impl std::error::Error for ApiError {}

#[derive(Clone)]
pub struct AuthSession {
    pub ses: String,
    pub username: String,
}

impl fmt::Debug for AuthSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthSession")
            .field("username", &self.username)
            .field("ses", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct ServerHealth {
    pub dir_error: bool,
    pub max_path_str: String,
    pub system_err: String,
}

impl ServerHealth {
    pub fn has_alerts(&self) -> bool {
        self.dir_error || !self.max_path_str.trim().is_empty() || !self.system_err.trim().is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct StatusSnapshot {
    pub clients: Vec<Client>,
    pub groups: Vec<GroupInfo>,
    pub server_identity: String,
    pub server_pubkey: String,
    pub admin: bool,
    pub allow_add_client: bool,
    pub remove_client: bool,
}

#[derive(Debug, Clone)]
pub struct ClientUsage {
    pub client_id: u64,
    pub name: String,
    pub file_bytes: i64,
    pub image_bytes: i64,
    pub total_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsScope {
    Server,
    Group(String),
    Client(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupTriggerKind {
    IncrFile,
    FullFile,
    IncrImage,
    FullImage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreTarget {
    pub client_id: u64,
    pub backup_id: u64,
    pub path: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreMode {
    DownloadZip,
    OriginalDestination,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AddedClient {
    pub client_id: u64,
    pub client_name: String,
    pub authkey: String,
    pub already_exists: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SettingsNav {
    /// Real UrBackup groups with `id > 0` (`(id, name)`). Group `0` is Server Defaults.
    pub groups: Vec<(i64, String)>,
    /// Per-client `override` flag from `a=settings&sa=navitems`.
    pub client_overrides: HashMap<u64, bool>,
}

#[async_trait]
pub trait UrBackupApi: Send + Sync {
    fn version(&self) -> ServerApiVersion;
    fn base_url(&self) -> &str;
    /// Returns the actual upstream UrBackup Server version string (e.g. "2.5.39") if detectable.
    async fn server_version(&self) -> Option<String> {
        None
    }

    async fn login(&self, username: &str, password: &str) -> Result<AuthSession, ApiError>;
    async fn status(&self, ses: &str) -> Result<StatusSnapshot, ApiError>;
    async fn status_check(&self, ses: &str) -> Result<ServerHealth, ApiError>;
    async fn progress(&self, ses: &str) -> Result<(Vec<ActiveJob>, Vec<ActivityItem>), ApiError>;
    async fn client_backups(&self, ses: &str, client_id: u64) -> Result<Vec<BackupSnapshot>, ApiError>;
    async fn browse_backup(
        &self,
        ses: &str,
        client_id: u64,
        backup_id: u64,
        path: &str,
    ) -> Result<Vec<FileEntry>, ApiError>;
    async fn logs(&self, ses: &str, client_id: Option<u64>) -> Result<Vec<LogSummary>, ApiError>;
    async fn log_detail(&self, ses: &str, log_id: u64) -> Result<Vec<LogLine>, ApiError>;
    async fn usage(&self, ses: &str) -> Result<Vec<ClientUsage>, ApiError>;
    async fn usage_graph(
        &self,
        ses: &str,
        period: &str,
        client_id: Option<u64>,
    ) -> Result<Vec<StoragePoint>, ApiError>;
    async fn get_settings(
        &self,
        ses: &str,
        scope: &SettingsScope,
    ) -> Result<serde_json::Map<String, serde_json::Value>, ApiError>;
    async fn settings_nav(&self, _ses: &str) -> Result<SettingsNav, ApiError> {
        Ok(SettingsNav::default())
    }
    async fn save_settings(
        &self,
        ses: &str,
        scope: &SettingsScope,
        updates: &HashMap<String, String>,
    ) -> Result<(), ApiError>;
    async fn start_backup(
        &self,
        ses: &str,
        client_id: u64,
        kind: BackupTriggerKind,
    ) -> Result<(), ApiError>;
    async fn stop_backup(&self, ses: &str, client_id: u64, job_id: u64) -> Result<(), ApiError>;
    async fn delete_backup(
        &self,
        ses: &str,
        client_id: u64,
        backup_id: u64,
        is_image: bool,
    ) -> Result<(), ApiError>;
    async fn recalculate_stats(&self, ses: &str) -> Result<(), ApiError>;
    async fn create_group(&self, ses: &str, name: &str) -> Result<(), ApiError>;
    async fn delete_group(&self, ses: &str, name: &str) -> Result<(), ApiError>;
    async fn add_client(&self, ses: &str, name: &str) -> Result<AddedClient, ApiError>;
    async fn add_extra_client(&self, ses: &str, host_or_ip: &str) -> Result<(), ApiError>;
    async fn download_client_installer(
        &self,
        client_id: u64,
        authkey: &str,
        os: &str,
    ) -> Result<(String, String, Vec<u8>), ApiError>;
    async fn start_restore(&self, ses: &str, target: &RestoreTarget) -> Result<(), ApiError>;
    async fn download_file(
        &self,
        ses: &str,
        target: &RestoreTarget,
        as_zip: bool,
    ) -> Result<(String, Vec<u8>), ApiError>;
    fn build_download_url(&self, ses: &str, target: &RestoreTarget, as_zip: bool) -> String;
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientOptions {
    pub insecure_tls: bool,
}

/// Factory returning a versioned `UrBackupApi` implementation with default strict TLS.
pub fn create_client(base_url: impl Into<String>, version: ServerApiVersion) -> Arc<dyn UrBackupApi> {
    create_client_with_options(base_url, version, ClientOptions::default())
}

/// Factory returning a versioned `UrBackupApi` implementation with custom transport options.
pub fn create_client_with_options(
    base_url: impl Into<String>,
    version: ServerApiVersion,
    options: ClientOptions,
) -> Arc<dyn UrBackupApi> {
    match version {
        ServerApiVersion::V2_5 => Arc::new(v2_5::UrBackupV25Client::with_options(base_url, options)),
    }
}
