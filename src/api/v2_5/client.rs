//! Concrete HTTP client implementing `UrBackupApi` for UrBackup Server 2.5.x.

use super::auth::compute_login_hash;
use super::dto::*;
use crate::api::{
    ApiError, AuthSession, BackupTriggerKind, ClientOptions, ClientUsage, RestoreTarget,
    ServerApiVersion, ServerHealth, SettingsScope, StatusSnapshot, UrBackupApi,
};
use crate::mock::{encode_uri_component, sanitize_path};
use crate::models::*;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

pub struct UrBackupV25Client {
    base_url: String,
    http: reqwest::Client,
}

impl UrBackupV25Client {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_options(base_url, ClientOptions::default())
    }

    pub fn with_options(base_url: impl Into<String>, options: ClientOptions) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .user_agent("UrUI/0.1 (UrBackup 2.5.x client)")
            .danger_accept_invalid_certs(options.insecure_tls)
            .build()
            .expect("Failed to construct reqwest HTTP client");
        Self { base_url, http }
    }

    async fn rpc_post<T: for<'de> Deserialize<'de>>(
        &self,
        action: &str,
        ses: Option<&str>,
        mut payload: Map<String, Value>,
    ) -> Result<T, ApiError> {
        if let Some(token) = ses {
            payload.insert("ses".into(), Value::String(token.to_string()));
        }
        // UrBackup 2.5.x accepts application/x-www-form-urlencoded POST bodies and responds with JSON
        let form_pairs: Vec<(String, String)> = payload
            .into_iter()
            .map(|(k, v)| {
                let s = match v {
                    Value::String(s) => s,
                    Value::Bool(b) => if b { "true".into() } else { "false".into() },
                    other => other.to_string(),
                };
                (k, s)
            })
            .collect();

        let url = build_rpc_url(&self.base_url, action);
        let resp = self
            .http
            .post(&url)
            .header("X-Requested-With", "XMLHttpRequest")
            .form(&form_pairs)
            .send()
            .await
            .map_err(|e| ApiError::Http(e.to_string()))?;

        let status = resp.status();
        let body = resp
            .text()
            .await
            .map_err(|e| ApiError::Http(e.to_string()))?;
        if !status.is_success() {
            return Err(ApiError::Http(format!("HTTP {status} from {action}")));
        }
        parse_rpc_response(&body)
    }
}

fn fmt_unix(ts: Option<i64>) -> String {
    let Some(secs) = ts.filter(|&t| t > 0) else {
        return "Never".into();
    };
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant algorithm)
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
    format!("{d:02}/{m:02}/{:02} {hour:02}:{min:02}", year % 100)
}

#[async_trait]
impl UrBackupApi for UrBackupV25Client {
    fn version(&self) -> ServerApiVersion {
        ServerApiVersion::V2_5
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn login(&self, username: &str, password: &str) -> Result<AuthSession, ApiError> {
        let mut salt_req = Map::new();
        salt_req.insert("username".into(), json!(username));
        let salt: SaltResponse = self.rpc_post("salt", None, salt_req).await?;
        if salt.ses.is_empty() {
            return Err(ApiError::AuthFailed("Server did not return a session salt".into()));
        }

        let pw_hash = compute_login_hash(password, &salt.salt, &salt.rnd, salt.pbkdf2_rounds);
        let mut login_req = Map::new();
        login_req.insert("username".into(), json!(username));
        login_req.insert("password".into(), json!(pw_hash));

        let login: LoginResponse = self.rpc_post("login", Some(&salt.ses), login_req).await?;
        if !login.success {
            return Err(ApiError::AuthFailed("Invalid username or password".into()));
        }

        Ok(AuthSession {
            ses: login.ses.unwrap_or(salt.ses),
            username: username.to_string(),
        })
    }

    async fn status(&self, ses: &str) -> Result<StatusSnapshot, ApiError> {
        let raw: StatusResponse = self.rpc_post("status", Some(ses), Map::new()).await?;
        let mut group_members: BTreeMap<String, Vec<String>> = BTreeMap::new();

        let clients: Vec<Client> = raw
            .status
            .into_iter()
            .map(|c| {
                let grp = if c.groupname.trim().is_empty() {
                    "Default".to_string()
                } else {
                    c.groupname.clone()
                };
                group_members.entry(grp.clone()).or_default().push(c.name.clone());
                Client {
                    id: c.id,
                    name: c.name,
                    group: grp,
                    online: c.online,
                    status_code: if c.online { "ok".into() } else { "offline".into() },
                    last_seen: fmt_unix(c.lastseen),
                    last_file_backup: fmt_unix(c.lastbackup),
                    last_image_backup: if c.image_disabled {
                        "Disabled".into()
                    } else {
                        fmt_unix(c.lastbackup_image)
                    },
                    file_ok: c.file_ok,
                    image_ok: c.image_ok,
                    image_disabled: c.image_disabled,
                    ip: c.ip,
                    client_version: c.client_version_string,
                    os_simple: if c.os_simple.is_empty() {
                        "Unknown".into()
                    } else {
                        c.os_simple
                    },
                    os_version: c.os_version_string,
                    has_overrides: false,
                    file_storage_bytes: 0,
                    file_storage_human: "—".into(),
                    image_storage_bytes: 0,
                    image_storage_human: "0 B".into(),
                    storage_bytes: 0,
                    storage_human: "—".into(),
                    storage_pct: 0.0,
                    active_progress: None,
                    active_label: None,
                    recent_errors: 0,
                }
            })
            .collect();

        let groups = group_members
            .into_iter()
            .map(|(name, members)| GroupInfo {
                name,
                members,
                description: "Configured on UrBackup server".into(),
                overrides_count: 0,
            })
            .collect();

        Ok(StatusSnapshot {
            clients,
            groups,
            server_identity: raw.server_identity,
            server_pubkey: raw.server_pubkey,
            admin: raw.admin,
            allow_add_client: raw.allow_add_client,
            remove_client: raw.remove_client,
        })
    }

    async fn status_check(&self, ses: &str) -> Result<ServerHealth, ApiError> {
        let raw: StatusCheckResponse = self.rpc_post("status_check", Some(ses), Map::new()).await?;
        Ok(ServerHealth {
            dir_error: raw.dir_error,
            max_path_str: raw.max_path_str,
            system_err: raw.system_err,
        })
    }

    async fn progress(&self, ses: &str) -> Result<(Vec<ActiveJob>, Vec<ActivityItem>), ApiError> {
        let raw: ProgressResponse = self.rpc_post("progress", Some(ses), Map::new()).await?;
        let active = raw
            .progress
            .into_iter()
            .map(|j| {
                let pct = j.pcdone.clamp(0, 100) as u8;
                let eta = match j.eta_ms {
                    Some(ms) if ms > 0 => format!("{} min", (ms / 60_000).max(1)),
                    _ => "—".into(),
                };
                ActiveJob {
                    id: j.id,
                    client_id: j.clientid,
                    client_name: j.name,
                    action: action_code_label(j.action).into(),
                    details: if j.details.is_empty() { "—".into() } else { j.details },
                    percent: pct,
                    done_human: format_bytes(j.done_bytes),
                    total_human: format_bytes(j.total_bytes),
                    eta,
                    speed: "—".into(),
                    queue_files: 0,
                }
            })
            .collect();

        let activities = raw
            .lastacts
            .into_iter()
            .map(|a| {
                let is_deletion = a.del || a.size_bytes < 0 || a.action == 7 || a.action == 8;
                let is_restore = a.restore || a.action == 9 || a.action == 10;
                let action_label = if a.action > 0 {
                    action_code_label(a.action).to_string()
                } else if is_restore {
                    if a.image { "Image restore".into() } else { "File restore".into() }
                } else if is_deletion {
                    match (a.image, a.incremental) {
                        (false, true) => "Deleting incremental file backup".into(),
                        (false, false) => "Deleting full file backup".into(),
                        (true, true) => "Deleting incremental image backup".into(),
                        (true, false) => "Deleting full image backup".into(),
                    }
                } else {
                    let prefix = if a.resumed { "Resumed " } else { "" };
                    let kind = match (a.image, a.incremental) {
                        (false, true) => "incremental file backup",
                        (false, false) => "full file backup",
                        (true, true) => "incremental image backup",
                        (true, false) => "full image backup",
                    };
                    let mut s = format!("{prefix}{kind}");
                    if let Some(first) = s.get_mut(0..1) {
                        first.make_ascii_uppercase();
                    }
                    s
                };
                let signed_bytes = if is_deletion && a.size_bytes > 0 {
                    -a.size_bytes
                } else {
                    a.size_bytes
                };
                ActivityItem {
                    id: a.id,
                    client_id: a.clientid,
                    client_name: a.name,
                    action: action_label,
                    details: if a.details.is_empty() { "—".into() } else { a.details },
                    started_at: fmt_unix(a.backuptime),
                    duration: format!("{} min", a.duration / 60),
                    storage_delta: if is_restore {
                        "—".into()
                    } else if signed_bytes > 0 {
                        format!("+{}", format_bytes(signed_bytes))
                    } else {
                        format_bytes(signed_bytes)
                    },
                    is_deletion,
                    is_restore,
                }
            })
            .collect();

        Ok((active, activities))
    }

    async fn client_backups(&self, ses: &str, client_id: u64) -> Result<Vec<BackupSnapshot>, ApiError> {
        let mut req = Map::new();
        req.insert("sa".into(), json!("backups"));
        req.insert("clientid".into(), json!(client_id));
        let raw: BackupsResponse = self.rpc_post("backups", Some(ses), req).await?;

        let mut out: Vec<BackupSnapshot> = raw
            .backups
            .into_iter()
            .map(|b| BackupSnapshot {
                id: b.id,
                client_id,
                backup_time: fmt_unix(b.backuptime),
                kind: "file".into(),
                volume: String::new(),
                incremental: b.incremental,
                size_human: format_bytes(b.size_bytes),
                archived: b.archived,
                can_delete: !b.disable_delete,
            })
            .collect();

        for img in raw.backup_images {
            out.push(BackupSnapshot {
                id: img.id,
                client_id,
                backup_time: fmt_unix(img.backuptime),
                kind: "image".into(),
                volume: img.letter,
                incremental: img.incremental,
                size_human: format_bytes(img.size_bytes),
                archived: img.archived,
                can_delete: true,
            });
        }

        Ok(out)
    }

    async fn browse_backup(
        &self,
        ses: &str,
        client_id: u64,
        backup_id: u64,
        path: &str,
    ) -> Result<Vec<FileEntry>, ApiError> {
        let mut req = Map::new();
        req.insert("sa".into(), json!("files"));
        req.insert("clientid".into(), json!(client_id));
        req.insert("backupid".into(), json!(backup_id));
        req.insert("path".into(), json!(path));
        let raw: BackupsResponse = self.rpc_post("backups", Some(ses), req).await?;

        Ok(raw
            .files
            .into_iter()
            .map(|f| {
                let full_path = if path.is_empty() {
                    f.name.clone()
                } else {
                    format!("{path}/{}", f.name)
                };
                FileEntry {
                    name: f.name,
                    encoded_path: encode_uri_component(&full_path),
                    path: full_path,
                    is_dir: f.dir,
                    size_human: if f.dir { "—".into() } else { format_bytes(f.size) },
                    created: "—".into(),
                    modified: fmt_unix(f.lm),
                    accessed: "—".into(),
                }
            })
            .collect())
    }

    async fn logs(&self, ses: &str, client_id: Option<u64>) -> Result<Vec<LogSummary>, ApiError> {
        let mut req = Map::new();
        if let Some(cid) = client_id {
            req.insert("filter".into(), json!(cid));
        }
        let raw: LogsResponse = self.rpc_post("logs", Some(ses), req).await?;
        Ok(raw
            .logs
            .into_iter()
            .map(|l| LogSummary {
                id: l.id,
                client_id: l.clientid,
                client_name: l.name,
                backup_time: fmt_unix(l.time),
                errors: l.errors,
                warnings: l.warnings,
                action: match (l.image, l.incremental) {
                    (false, true) => "Incremental file backup".into(),
                    (false, false) => "Full file backup".into(),
                    (true, true) => "Incremental image backup".into(),
                    (true, false) => "Full image backup".into(),
                },
                within_7d: true,
            })
            .collect())
    }

    async fn log_detail(&self, ses: &str, log_id: u64) -> Result<Vec<LogLine>, ApiError> {
        let mut req = Map::new();
        req.insert("logid".into(), json!(log_id));
        let raw: LogsResponse = self.rpc_post("logs", Some(ses), req).await?;
        let data = raw.log.map(|l| l.data).unwrap_or_default();
        Ok(parse_urbackup_log_blob(&data)
            .into_iter()
            .map(|p| LogLine {
                level: p.level.into(),
                time: fmt_unix(Some(p.timestamp)),
                message: p.message,
            })
            .collect())
    }

    async fn usage(&self, ses: &str) -> Result<Vec<ClientUsage>, ApiError> {
        let raw: UsageResponse = self.rpc_post("usage", Some(ses), Map::new()).await?;
        Ok(raw
            .usage
            .into_iter()
            .map(|u| ClientUsage {
                client_id: u.id,
                name: u.name,
                file_bytes: u.files,
                image_bytes: u.images,
                total_bytes: u.used,
            })
            .collect())
    }

    async fn usage_graph(
        &self,
        ses: &str,
        period: &str,
        client_id: Option<u64>,
    ) -> Result<Vec<StoragePoint>, ApiError> {
        let mut req = Map::new();
        req.insert("scale".into(), json!(period));
        if let Some(cid) = client_id {
            req.insert("clientid".into(), json!(cid));
        }
        let raw: GraphResponse = self.rpc_post("usagegraph", Some(ses), req).await?;
        Ok(raw
            .data
            .into_iter()
            .map(|p| StoragePoint {
                label: p.xlabel,
                gb: p.data,
            })
            .collect())
    }

    async fn get_settings(
        &self,
        ses: &str,
        scope: &SettingsScope,
    ) -> Result<Map<String, Value>, ApiError> {
        let mut req = Map::new();
        match scope {
            SettingsScope::Server => {
                req.insert("sa".into(), json!("general"));
            }
            SettingsScope::Group(name) => {
                req.insert("sa".into(), json!("clientsettings"));
                req.insert("t_groupname".into(), json!(name));
            }
            SettingsScope::Client(cid) => {
                req.insert("sa".into(), json!("clientsettings"));
                req.insert("t_clientid".into(), json!(cid));
            }
        }
        let raw: SettingsResponse = self.rpc_post("settings", Some(ses), req).await?;
        Ok(raw.settings)
    }

    async fn save_settings(
        &self,
        ses: &str,
        scope: &SettingsScope,
        updates: &HashMap<String, String>,
    ) -> Result<(), ApiError> {
        let mut req = Map::new();
        match scope {
            SettingsScope::Server => {
                req.insert("sa".into(), json!("general_save"));
            }
            SettingsScope::Group(name) => {
                req.insert("sa".into(), json!("clientsettings_save"));
                req.insert("t_groupname".into(), json!(name));
            }
            SettingsScope::Client(cid) => {
                req.insert("sa".into(), json!("clientsettings_save"));
                req.insert("t_clientid".into(), json!(cid));
            }
        }
        for (k, v) in updates {
            let normalized = if k == "exclude_files" || k == "include_files" {
                join_semicolon_patterns(v)
            } else {
                v.clone()
            };
            req.insert(k.clone(), Value::String(normalized));
        }
        let _: Value = self.rpc_post("settings", Some(ses), req).await?;
        Ok(())
    }

    async fn start_backup(
        &self,
        ses: &str,
        client_id: u64,
        kind: BackupTriggerKind,
    ) -> Result<(), ApiError> {
        let btype = match kind {
            BackupTriggerKind::IncrFile => "incr_file",
            BackupTriggerKind::FullFile => "full_file",
            BackupTriggerKind::IncrImage => "incr_image",
            BackupTriggerKind::FullImage => "full_image",
        };
        let mut req = Map::new();
        req.insert("start_client".into(), json!(client_id));
        req.insert("start_type".into(), json!(btype));
        let _: Value = self.rpc_post("start_backup", Some(ses), req).await?;
        Ok(())
    }

    async fn stop_backup(&self, ses: &str, client_id: u64, job_id: u64) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("stop_clientid".into(), json!(client_id));
        req.insert("stop_id".into(), json!(job_id));
        let _: Value = self.rpc_post("progress", Some(ses), req).await?;
        Ok(())
    }

    async fn add_client(&self, ses: &str, name: &str) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("clientname".into(), json!(name));
        let _: Value = self.rpc_post("add_client", Some(ses), req).await?;
        Ok(())
    }

    async fn add_extra_client(&self, ses: &str, host_or_ip: &str) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("hostname".into(), json!(host_or_ip));
        let _: Value = self.rpc_post("status", Some(ses), req).await?;
        Ok(())
    }

    async fn start_restore(&self, ses: &str, target: &RestoreTarget) -> Result<(), ApiError> {
        let clean_path = sanitize_path(&target.path);
        let mut req = Map::new();
        req.insert("clientid".into(), json!(target.client_id));
        req.insert("backupid".into(), json!(target.backup_id));
        req.insert("path".into(), json!(clean_path));
        req.insert("restore_file".into(), json!(!target.is_dir));
        let _: Value = self.rpc_post("start_restore", Some(ses), req).await?;
        Ok(())
    }

    fn build_download_url(&self, ses: &str, target: &RestoreTarget, as_zip: bool) -> String {
        let clean_path = sanitize_path(&target.path);
        let enc_path = encode_uri_component(&clean_path);
        let enc_ses = encode_uri_component(ses);
        let zip_param = if as_zip { "&zip=1" } else { "" };
        format!(
            "{}/x?a=download&clientid={}&backupid={}&path={}{zip_param}&ses={enc_ses}",
            self.base_url, target.client_id, target.backup_id, enc_path
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::Query, routing::post, Form, Json, Router};
    use std::sync::{Arc, Mutex};

    #[derive(Deserialize)]
    struct ActionQuery {
        a: String,
    }

    async fn spawn_fake_urbackup() -> (String, Arc<Mutex<Vec<(String, HashMap<String, String>)>>>) {
        let calls: Arc<Mutex<Vec<(String, HashMap<String, String>)>>> = Arc::new(Mutex::new(Vec::new()));
        let calls_ref = calls.clone();

        let app = Router::new().route(
            "/x",
            post(move |Query(q): Query<ActionQuery>, Form(body): Form<HashMap<String, String>>| {
                let calls = calls_ref.clone();
                async move {
                    calls.lock().unwrap().push((q.a.clone(), body.clone()));
                    match q.a.as_str() {
                        "salt" => Json(json!({
                            "ses": "ses_init_1",
                            "salt": "testsalt",
                            "rnd": "rand42",
                            "pbkdf2_rounds": 100
                        })),
                        "login" => {
                            let expected = compute_login_hash("hunter2", "testsalt", "rand42", Some(100));
                            let ok = body.get("password").map(|s| s.as_str()) == Some(expected.as_str());
                            Json(json!({ "success": ok, "ses": "ses_authed_99" }))
                        }
                        "status" => {
                            if body.get("ses").map(|s| s.as_str()) != Some("ses_authed_99") {
                                return Json(json!({ "error": 1 }));
                            }
                            Json(json!({
                                "status": [{
                                    "id": 1, "name": "Charon", "groupname": "Windows",
                                    "online": 1, "file_ok": true, "image_disabled": true,
                                    "os_simple": "Windows", "client_version_string": "2.5.32"
                                }],
                                "admin": 1, "allow_add_client": 1, "remove_client": 1,
                                "server_identity": "#ID", "server_pubkey": "PK"
                            }))
                        }
                        "settings" => Json(json!({
                            "settings": { "backupfolder": "/backups", "max_sim_backups": "2" }
                        })),
                        "start_restore" => {
                            if body.get("ses").map(|s| s.as_str()) != Some("ses_authed_99") {
                                return Json(json!({ "error": 1 }));
                            }
                            Json(json!({ "ok": true }))
                        }
                        _ => Json(json!({ "ok": true })),
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), calls)
    }

    #[tokio::test]
    async fn full_v25_http_roundtrip_login_status_settings_save_and_expiry() {
        let (base_url, calls) = spawn_fake_urbackup().await;
        let client = UrBackupV25Client::new(base_url);

        // Wrong password fails cleanly
        let bad = client.login("admin", "wrong").await;
        assert!(matches!(bad, Err(ApiError::AuthFailed(_))));

        // Correct password succeeds via salt -> PBKDF2-SHA256 -> login
        let session = client.login("admin", "hunter2").await.unwrap();
        assert_eq!(session.ses, "ses_authed_99");

        // Expired/invalid ses returns ApiError::SessionExpired
        let expired = client.status("bad_ses").await;
        assert_eq!(expired.unwrap_err(), ApiError::SessionExpired);

        // Valid ses fetches status
        let snap = client.status(&session.ses).await.unwrap();
        assert_eq!(snap.clients.len(), 1);
        assert_eq!(snap.clients[0].name, "Charon");

        // Save settings serializes multiline exclude_files into UrBackup semicolon format
        let mut updates = HashMap::new();
        updates.insert("exclude_files".into(), "*/node_modules/*\n*.tmp".into());
        updates.insert("max_sim_backups".into(), "4".into());
        client
            .save_settings(&session.ses, &SettingsScope::Client(1), &updates)
            .await
            .unwrap();

        let recorded = calls.lock().unwrap();
        let last = recorded.last().unwrap();
        assert_eq!(last.0, "settings");
        assert_eq!(last.1.get("sa").map(|s| s.as_str()), Some("clientsettings_save"));
        assert_eq!(last.1.get("t_clientid").map(|s| s.as_str()), Some("1"));
        assert_eq!(last.1.get("exclude_files").map(|s| s.as_str()), Some("*/node_modules/*;*.tmp"));
        assert_eq!(last.1.get("max_sim_backups").map(|s| s.as_str()), Some("4"));
    }

    #[tokio::test]
    async fn restore_api_supports_top_folder_subfolder_single_file_and_zip_urls() {
        let (base_url, calls) = spawn_fake_urbackup().await;
        let client = UrBackupV25Client::new(&base_url);

        // 1. Top-level folder restore & ZIP URL
        let top_dir = RestoreTarget {
            client_id: 3,
            backup_id: 50,
            path: "dietpi_boot".into(),
            is_dir: true,
        };
        let top_zip = client.build_download_url("ses_authed_99", &top_dir, true);
        assert!(top_zip.contains("a=download&clientid=3&backupid=50&path=dietpi_boot&zip=1&ses=ses_authed_99"));
        client.start_restore("ses_authed_99", &top_dir).await.unwrap();

        // 2. Sub-level folder restore & ZIP URL
        let sub_dir = RestoreTarget {
            client_id: 3,
            backup_id: 50,
            path: "dietpi_boot/func".into(),
            is_dir: true,
        };
        let sub_zip = client.build_download_url("ses_authed_99", &sub_dir, true);
        assert!(sub_zip.contains("path=dietpi_boot/func&zip=1"));
        client.start_restore("ses_authed_99", &sub_dir).await.unwrap();

        // 3. Individual file restore & direct download URL (plus spaces/special chars)
        let file = RestoreTarget {
            client_id: 1,
            backup_id: 41,
            path: "Users/My Docs/report & notes.md".into(),
            is_dir: false,
        };
        let file_url = client.build_download_url("ses_authed_99", &file, false);
        assert!(file_url.contains("path=Users/My%20Docs/report%20%26%20notes.md&ses=ses_authed_99"));
        assert!(!file_url.contains("zip=1"));
        client.start_restore("ses_authed_99", &file).await.unwrap();

        // 4. Expired session returns SessionExpired
        let exp = client.start_restore("expired_ses", &file).await;
        assert_eq!(exp.unwrap_err(), ApiError::SessionExpired);

        // Verify exact upstream RPC payloads recorded
        let recorded = calls.lock().unwrap();
        assert_eq!(recorded[0].0, "start_restore");
        assert_eq!(recorded[0].1.get("path").map(|s| s.as_str()), Some("dietpi_boot"));
        assert_eq!(recorded[0].1.get("restore_file").map(|s| s.as_str()), Some("false"));
        assert_eq!(recorded[1].0, "start_restore");
        assert_eq!(recorded[1].1.get("path").map(|s| s.as_str()), Some("dietpi_boot/func"));
        assert_eq!(recorded[1].1.get("restore_file").map(|s| s.as_str()), Some("false"));
        assert_eq!(recorded[2].0, "start_restore");
        assert_eq!(recorded[2].1.get("path").map(|s| s.as_str()), Some("Users/My Docs/report & notes.md"));
        assert_eq!(recorded[2].1.get("restore_file").map(|s| s.as_str()), Some("true"));
    }
}
