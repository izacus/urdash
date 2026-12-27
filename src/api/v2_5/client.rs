//! Concrete HTTP client implementing `UrBackupApi` for UrBackup Server 2.5.x.

use super::auth::compute_login_hash;
use super::dto::*;
use crate::api::{
    AddedClient, ApiError, AuthSession, BackupTriggerKind, ClientOptions, ClientUsage,
    RestoreTarget, ServerApiVersion, ServerHealth, SettingsNav, SettingsScope, StatusSnapshot,
    UrBackupApi,
};
use crate::mock::{encode_uri_component, sanitize_path};
use crate::models::*;
use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::RwLock;

pub struct UrBackupV25Client {
    base_url: String,
    http: reqwest::Client,
    cached_server_version: RwLock<Option<String>>,
}

pub fn extract_server_version_from_html(html: &str) -> Option<String> {
    let marker = "id=\"server_version_full\"";
    let idx = html.find(marker)?;
    let after_marker = &html[idx + marker.len()..];
    let gt = after_marker.find('>')?;
    let content = &after_marker[gt + 1..];
    let end = content.find('<')?;
    let raw = content[..end].trim();
    if raw.is_empty() || raw.contains('$') || raw.len() > 64 {
        return None;
    }
    let cleaned = raw
        .trim_start_matches("UrBackup Server")
        .trim_start_matches("UrBackup")
        .trim()
        .trim_start_matches('v')
        .trim();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned.to_string())
    }
}

impl UrBackupV25Client {
    pub fn new(base_url: impl Into<String>) -> Self {
        Self::with_options(base_url, ClientOptions::default())
    }

    pub fn with_options(base_url: impl Into<String>, options: ClientOptions) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_string();
        let http = reqwest::Client::builder()
            .user_agent(concat!("UrDash/", env!("CARGO_PKG_VERSION"), " (UrBackup 2.5.x client)"))
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(options.insecure_tls)
            .build()
            .expect("Failed to construct reqwest HTTP client");
        Self {
            base_url,
            http,
            cached_server_version: RwLock::new(None),
        }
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
        let safe_keys: Vec<&str> = form_pairs
            .iter()
            .map(|(k, _)| k.as_str())
            .filter(|k| *k != "password" && *k != "ses")
            .collect();
        crate::log_debug!(
            "urbackup.rpc",
            "POST {url} (fields=[{}], has_ses={})",
            safe_keys.join(","),
            ses.is_some()
        );

        let resp = self
            .http
            .post(&url)
            .header("X-Requested-With", "XMLHttpRequest")
            .form(&form_pairs)
            .send()
            .await
            .map_err(|e| {
                crate::log_error!(
                    "urbackup.rpc",
                    "POST {url} transport error: {e}"
                );
                ApiError::Http(e.to_string())
            })?;

        let status = resp.status();
        let final_url = resp.url().to_string();
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("<none>")
            .to_string();
        let body = resp.text().await.map_err(|e| {
            crate::log_error!(
                "urbackup.rpc",
                "POST {url} (final={final_url}, status={status}) failed reading body: {e}"
            );
            ApiError::Http(e.to_string())
        })?;

        crate::log_debug!(
            "urbackup.rpc",
            "POST {url} -> status={status} final={final_url} content-type={content_type} bytes={}",
            body.len()
        );

        if !status.is_success() {
            crate::log_warn!(
                "urbackup.rpc",
                "POST {url} -> HTTP {status} (final={final_url}, content-type={content_type}, body={})",
                crate::logging::body_preview(&body, 300)
            );
            return Err(ApiError::Http(format!("HTTP {status} from {action}")));
        }
        parse_rpc_response(&body).map_err(|err| {
            match &err {
                ApiError::InvalidJson(msg) => {
                    crate::log_error!(
                        "urbackup.rpc",
                        "POST {url} returned invalid JSON ({msg}) [status={status}, final={final_url}, content-type={content_type}, body={}]",
                        crate::logging::body_preview(&body, 300)
                    );
                }
                ApiError::SessionExpired => {
                    crate::log_warn!(
                        "urbackup.rpc",
                        "POST {url} -> upstream session expired (error=1)"
                    );
                }
                other => {
                    crate::log_warn!(
                        "urbackup.rpc",
                        "POST {url} -> upstream RPC error: {other} [status={status}, body={}]",
                        crate::logging::body_preview(&body, 200)
                    );
                }
            }
            err
        })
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
    format!("{d:02}.{m:02}.{year:04} {hour:02}:{min:02}")
}

impl UrBackupV25Client {
    /// Resolves a UrBackup client group name to its positive numeric ID via `a=settings&sa=navitems`.
    /// Never returns `0` (Server Defaults) so group reads/writes/deletes can never accidentally
    /// target or wipe Server Defaults (`t_clientid = 0`).
    async fn resolve_group_id(&self, ses: &str, group_name: &str) -> Result<i64, ApiError> {
        let target = group_name.trim();
        if target.is_empty() || target.eq_ignore_ascii_case("default") {
            return Err(ApiError::ServerError(
                "Default group uses Server Defaults; edit Server scope instead".into(),
            ));
        }
        let nav = self.settings_nav(ses).await?;
        if let Some((id, _)) = nav
            .groups
            .iter()
            .find(|(id, name)| *id > 0 && name == target)
            .or_else(|| {
                nav.groups
                    .iter()
                    .find(|(id, name)| *id > 0 && name.eq_ignore_ascii_case(target))
            })
        {
            return Ok(*id);
        }
        Err(ApiError::ServerError(format!(
            "Group '{target}' was not found on UrBackup server"
        )))
    }
}

#[async_trait]
impl UrBackupApi for UrBackupV25Client {
    fn version(&self) -> ServerApiVersion {
        ServerApiVersion::V2_5
    }

    fn base_url(&self) -> &str {
        &self.base_url
    }

    async fn server_version(&self) -> Option<String> {
        if let Some(cached) = self
            .cached_server_version
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Some(cached);
        }
        let url = format!("{}/", self.base_url);
        let resp = self.http.get(&url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = resp.text().await.ok()?;
        let parsed = extract_server_version_from_html(&body)?;
        *self
            .cached_server_version
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(parsed.clone());
        Some(parsed)
    }

    async fn login(&self, username: &str, password: &str) -> Result<AuthSession, ApiError> {
        let mut salt_req = Map::new();
        salt_req.insert("username".into(), json!(username));
        let salt: SaltResponse = self.rpc_post("salt", None, salt_req).await?;
        if salt.ses.is_empty() {
            return Err(ApiError::AuthFailed("Server did not return a session salt".into()));
        }

        const MAX_PBKDF2_ROUNDS: u32 = 1_000_000;
        if let Some(rounds) = salt.pbkdf2_rounds {
            if rounds > MAX_PBKDF2_ROUNDS {
                return Err(ApiError::ServerError(format!(
                    "Refusing excessive pbkdf2_rounds ({rounds} > {MAX_PBKDF2_ROUNDS})"
                )));
            }
        }

        let pw_owned = password.to_string();
        let salt_str = salt.salt.clone();
        let rnd_str = salt.rnd.clone();
        let rounds = salt.pbkdf2_rounds;
        let pw_hash = tokio::task::spawn_blocking(move || {
            compute_login_hash(&pw_owned, &salt_str, &rnd_str, rounds)
        })
        .await
        .map_err(|e| ApiError::ServerError(format!("Login hash worker failed: {e}")))?;
        let mut login_req = Map::new();
        login_req.insert("username".into(), json!(username));
        login_req.insert("password".into(), json!(pw_hash));

        let login: LoginResponse = self.rpc_post("login", Some(&salt.ses), login_req).await?;
        if !login.success {
            return Err(ApiError::AuthFailed("Invalid username or password".into()));
        }

        Ok(AuthSession {
            ses: login.ses.filter(|s| !s.is_empty()).unwrap_or(salt.ses),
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
                    file_disabled: c.file_disabled,
                    no_backup_paths: c.no_backup_paths,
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
                id: 0,
                name,
                members,
                description: String::new(),
                overrides_count: None,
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
                let indexing = j.pcdone < 0 || j.details.to_ascii_lowercase().contains("index");
                let pct = if indexing {
                    0
                } else {
                    j.pcdone.clamp(0, 100) as u8
                };
                let eta = match j.eta_ms {
                    Some(ms) if ms > 0 => {
                        let mins = (ms / 60_000).max(1);
                        if mins >= 60 {
                            format!("{}h {}m", mins / 60, mins % 60)
                        } else {
                            format!("{mins} min")
                        }
                    }
                    _ => "—".into(),
                };
                ActiveJob {
                    id: j.id,
                    client_id: j.clientid,
                    client_name: j.name,
                    action: action_code_label(j.action).into(),
                    details: if j.details.is_empty() { "—".into() } else { j.details },
                    percent: pct,
                    indexing,
                    done_human: format_bytes(j.done_bytes),
                    total_human: format_bytes(j.total_bytes),
                    eta,
                    speed: format_speed_bpms(j.speed_bpms),
                    queue_files: j.queue.clamp(0, u32::MAX as i64) as u32,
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
                    started_ts: a.backuptime,
                    duration: format_duration_secs(a.duration),
                    duration_secs: a.duration,
                    storage_delta: if is_restore {
                        "—".into()
                    } else if signed_bytes > 0 {
                        format!("+{}", format_bytes(signed_bytes))
                    } else {
                        format_bytes(signed_bytes)
                    },
                    is_deletion,
                    is_restore,
                    is_image: a.image || a.action == 3 || a.action == 4 || a.action == 10,
                    is_incremental: a.incremental || a.action == 1 || a.action == 3 || a.action == 5 || a.action == 7,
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
                backup_ts: b.backuptime,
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
                backup_ts: img.backuptime,
                kind: "image".into(),
                volume: img.letter,
                incremental: img.incremental,
                size_human: format_bytes(img.size_bytes),
                archived: img.archived,
                can_delete: !img.disable_delete,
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
        let clean_path = sanitize_path(path);
        let mut req = Map::new();
        req.insert("sa".into(), json!("files"));
        req.insert("clientid".into(), json!(client_id));
        req.insert("backupid".into(), json!(backup_id));
        req.insert("path".into(), json!(clean_path));
        let raw: BackupsResponse = self.rpc_post("backups", Some(ses), req).await?;

        Ok(raw
            .files
            .into_iter()
            .map(|f| {
                let full_path = if clean_path.is_empty() {
                    f.name.clone()
                } else {
                    format!("{clean_path}/{}", f.name)
                };
                FileEntry {
                    name: f.name,
                    encoded_path: encode_uri_component(&full_path),
                    path: full_path,
                    is_dir: f.dir,
                    size_bytes: if f.dir { 0 } else { f.size },
                    size_human: if f.dir { "—".into() } else { format_bytes(f.size) },
                    created: fmt_unix(f.creat),
                    modified: fmt_unix(f.lm),
                    modified_ts: f.lm,
                    accessed: fmt_unix(f.access),
                }
            })
            .collect())
    }

    async fn logs(&self, ses: &str, client_id: Option<u64>) -> Result<Vec<LogSummary>, ApiError> {
        let mut req = Map::new();
        // ll=0 requests All logs (Infos + Warnings + Errors); UrBackup defaults to Errors-only (ll=2)
        req.insert("ll".into(), json!(0));
        if let Some(cid) = client_id {
            req.insert("filter".into(), json!(cid));
        }
        let raw: LogsResponse = self.rpc_post("logs", Some(ses), req).await?;
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cutoff_7d = now_secs.saturating_sub(7 * 86_400);
        Ok(raw
            .logs
            .into_iter()
            .map(|l| {
                let action = if l.restore {
                    if l.image { "Image restore".into() } else { "File restore".into() }
                } else {
                    let prefix = if l.resumed { "Resumed " } else { "" };
                    let kind = match (l.image, l.incremental) {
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
                let within_7d = l.time.map(|t| t >= cutoff_7d).unwrap_or(false);
                LogSummary {
                    id: l.id,
                    client_id: l.clientid,
                    client_name: l.name,
                    backup_time: fmt_unix(l.time),
                    backup_ts: l.time,
                    errors: l.errors,
                    warnings: l.warnings,
                    action,
                    within_7d,
                }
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
                let gid = self.resolve_group_id(ses, name).await?;
                req.insert("sa".into(), json!("clientsettings"));
                req.insert("t_clientid".into(), json!(-gid));
            }
            SettingsScope::Client(cid) => {
                if *cid == 0 {
                    return Err(ApiError::ServerError(
                        "Invalid client ID 0 (Server Defaults must use Server scope)".into(),
                    ));
                }
                req.insert("sa".into(), json!("clientsettings"));
                req.insert("t_clientid".into(), json!(cid));
            }
        }
        let raw: SettingsResponse = self.rpc_post("settings", Some(ses), req).await?;
        Ok(raw.settings)
    }

    async fn settings_nav(&self, ses: &str) -> Result<SettingsNav, ApiError> {
        let mut req = Map::new();
        req.insert("sa".into(), json!("navitems"));
        let raw: SettingsResponse = self.rpc_post("settings", Some(ses), req).await?;
        let mut nav = SettingsNav::default();
        if let Some(items) = raw.navitems {
            for g in items.groups {
                if g.id > 0 && !g.name.trim().is_empty() {
                    nav.groups.push((g.id, g.name));
                }
            }
            for c in items.clients {
                if c.id > 0 {
                    nav.client_overrides.insert(c.id as u64, c.has_override);
                }
            }
        }
        Ok(nav)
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
                let gid = self.resolve_group_id(ses, name).await?;
                req.insert("sa".into(), json!("clientsettings_save"));
                req.insert("t_clientid".into(), json!(-gid));
            }
            SettingsScope::Client(cid) => {
                if *cid == 0 {
                    return Err(ApiError::ServerError(
                        "Invalid client ID 0 (Server Defaults must use Server scope)".into(),
                    ));
                }
                req.insert("sa".into(), json!("clientsettings_save"));
                req.insert("t_clientid".into(), json!(cid));
            }
        }
        let mut reset_keys: Vec<String> = Vec::new();
        for (k, v) in updates {
            // Never allow caller-supplied form fields to overwrite reserved UrBackup RPC control keys
            if matches!(
                k.as_str(),
                "a" | "sa" | "ses" | "t_clientid" | "t_groupname" | "t_group"
            ) {
                continue;
            }
            if let Some(base_key) = k.strip_suffix(".use") {
                if let Ok(code) = v.trim().parse::<u8>() {
                    if (1..=7).contains(&code) && !base_key.is_empty() {
                        req.insert(k.clone(), Value::String(code.to_string()));
                        // UrBackup server_settings.h: c_use_group = 1 (inherited/reset)
                        if code == 1 {
                            reset_keys.push(base_key.to_string());
                        }
                    }
                }
                continue;
            }
            let normalized = if is_semicolon_list_setting(k) {
                join_semicolon_patterns(v)
            } else {
                v.chars()
                    .filter(|&c| !matches!(c, '\u{FEFF}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{00AD}') && !c.is_control())
                    .collect::<String>()
                    .trim()
                    .to_string()
            };
            req.insert(k.clone(), Value::String(normalized));
        }
        // UrBackup's updateClientSettings only reads `<key>.use` inside `if (POST.find(key) != end())`.
        // When a field is reset (disabled in HTML), ensure `<key>` is present alongside `<key>.use=1` (c_use_group).
        for base_key in reset_keys {
            req.entry(base_key).or_insert_with(|| Value::String(String::new()));
        }
        let val: Value = self.rpc_post("settings", Some(ses), req).await?;
        if val.get("saved_ok").and_then(|v| v.as_bool()) == Some(false) {
            crate::log_warn!("urbackup.rpc", "POST settings ({scope:?}) returned saved_ok=false");
            return Err(ApiError::ServerError("UrBackup server rejected settings update".into()));
        }
        if let Some(err_code) = val.get("err").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            crate::log_warn!("urbackup.rpc", "POST settings ({scope:?}) returned err={err_code}");
            return Err(ApiError::ServerError(format!("UrBackup settings error: {err_code}")));
        }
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

    async fn delete_backup(
        &self,
        ses: &str,
        client_id: u64,
        backup_id: u64,
        is_image: bool,
    ) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("sa".into(), json!("backups"));
        req.insert("clientid".into(), json!(client_id));
        if is_image {
            req.insert("delete_now_image".into(), json!(backup_id));
        } else {
            req.insert("delete_now".into(), json!(backup_id));
        }
        let _: Value = self.rpc_post("backups", Some(ses), req).await?;
        Ok(())
    }

    async fn recalculate_stats(&self, ses: &str) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("recalc".into(), json!(1));
        let _: Value = self.rpc_post("usage", Some(ses), req).await?;
        Ok(())
    }

    async fn create_group(&self, ses: &str, name: &str) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("sa".into(), json!("groupadd"));
        req.insert("name".into(), json!(name));
        let _: Value = self.rpc_post("settings", Some(ses), req).await?;
        Ok(())
    }

    async fn delete_group(&self, ses: &str, name: &str) -> Result<(), ApiError> {
        let gid = self.resolve_group_id(ses, name).await?;
        let mut req = Map::new();
        req.insert("sa".into(), json!("groupremove"));
        req.insert("id".into(), json!(gid));
        let _: Value = self.rpc_post("settings", Some(ses), req).await?;
        Ok(())
    }

    async fn add_client(&self, ses: &str, name: &str) -> Result<AddedClient, ApiError> {
        let mut req = Map::new();
        req.insert("clientname".into(), json!(name));
        let raw: AddClientResponse = self.rpc_post("add_client", Some(ses), req).await?;
        Ok(AddedClient {
            client_id: raw.new_clientid,
            client_name: if raw.new_clientname.is_empty() {
                name.to_string()
            } else {
                raw.new_clientname
            },
            authkey: raw.new_authkey,
            already_exists: raw.already_exists,
        })
    }

    async fn add_extra_client(&self, ses: &str, host_or_ip: &str) -> Result<(), ApiError> {
        let mut req = Map::new();
        req.insert("hostname".into(), json!(host_or_ip));
        let _: Value = self.rpc_post("status", Some(ses), req).await?;
        Ok(())
    }

    async fn download_client_installer(
        &self,
        client_id: u64,
        authkey: &str,
        os: &str,
    ) -> Result<(String, String, Vec<u8>), ApiError> {
        let (os_param, fallback_ct, fallback_name) = match os {
            "windows" => (
                "windows",
                "application/octet-stream",
                format!("UrBackup_Client_{client_id}.exe"),
            ),
            "linux" => (
                "linux",
                "application/x-sh",
                format!("UrBackup_Client_{client_id}.sh"),
            ),
            _ => {
                return Err(ApiError::ServerError("Unsupported installer OS".into()));
            }
        };
        let enc_key = encode_uri_component(authkey);
        let url = format!(
            "{}/x?a=download_client&lang=en&clientid={client_id}&authkey={enc_key}&os={os_param}",
            self.base_url
        );
        let redact = |s: String| s.replace(&enc_key, "[REDACTED]").replace(authkey, "[REDACTED]");
        let safe_url = redact(url.clone());

        crate::log_debug!("urbackup.download", "GET {safe_url}");
        let resp = self.http.get(&url).send().await.map_err(|e| {
            let err_str = redact(e.to_string());
            crate::log_error!("urbackup.download", "GET {safe_url} -> network error: {err_str}");
            ApiError::Http(err_str)
        })?;
        let status = resp.status();
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(fallback_ct)
            .to_string();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            crate::log_error!(
                "urbackup.download",
                "GET {safe_url} -> HTTP {status} body={}",
                crate::logging::body_preview(&body, 300)
            );
            return Err(ApiError::Http(format!("HTTP {status} from download_client")));
        }
        let bytes = resp.bytes().await.map_err(|e| {
            let err_str = redact(e.to_string());
            crate::log_error!("urbackup.download", "GET {safe_url} -> body read error: {err_str}");
            ApiError::Http(err_str)
        })?;
        Ok((ct, fallback_name, bytes.to_vec()))
    }

    async fn start_restore(&self, ses: &str, target: &RestoreTarget) -> Result<(), ApiError> {
        let clean_path = sanitize_path(&target.path);
        let mut req = Map::new();
        req.insert("sa".into(), json!("clientdl"));
        req.insert("clientid".into(), json!(target.client_id));
        req.insert("backupid".into(), json!(target.backup_id));
        req.insert("path".into(), json!(clean_path));
        let val: Value = self.rpc_post("backups", Some(ses), req).await?;
        if let Some(err_code) = val.get("err").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            let msg = match err_code {
                "client_not_online" => "Client is offline — cannot restore to original destination".into(),
                "access_denied" => "Access denied by UrBackup server".into(),
                other => format!("UrBackup restore error: {other}"),
            };
            crate::log_warn!(
                "urbackup.rpc",
                "POST {}/x?a=backups (sa=clientdl, clientid={}, backupid={}) -> {msg}",
                self.base_url,
                target.client_id,
                target.backup_id
            );
            return Err(ApiError::ServerError(msg));
        }
        Ok(())
    }

    async fn download_file(
        &self,
        ses: &str,
        target: &RestoreTarget,
        as_zip: bool,
    ) -> Result<(String, Vec<u8>), ApiError> {
        let url = self.build_download_url(ses, target, as_zip);
        let enc_ses = encode_uri_component(ses);
        let redact = |msg: String| msg.replace(&enc_ses, "[REDACTED]").replace(ses, "[REDACTED]");
        let safe_url = redact(url.clone());

        crate::log_debug!("urbackup.download", "GET {safe_url}");

        let resp = self.http.get(&url).send().await.map_err(|e| {
            let err_str = redact(e.to_string());
            crate::log_error!(
                "urbackup.download",
                "GET {safe_url} -> network error: {err_str}"
            );
            ApiError::Http(err_str)
        })?;
        let status = resp.status();
        let final_url = redact(resp.url().to_string());
        let ct = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(if as_zip { "application/zip" } else { "application/octet-stream" })
            .to_string();

        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            crate::log_warn!(
                "urbackup.download",
                "GET {safe_url} -> status={status} final={final_url} (session expired/forbidden)"
            );
            return Err(ApiError::SessionExpired);
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            crate::log_error!(
                "urbackup.download",
                "GET {safe_url} -> HTTP {status} final={final_url} content-type={ct} body={}",
                crate::logging::body_preview(&body, 300)
            );
            return Err(ApiError::Http(format!("HTTP {status} from download")));
        }

        let bytes = resp.bytes().await.map_err(|e| {
            let err_str = redact(e.to_string());
            crate::log_error!(
                "urbackup.download",
                "GET {safe_url} -> body read error: {err_str}"
            );
            ApiError::Http(err_str)
        })?;

        crate::log_debug!(
            "urbackup.download",
            "GET {safe_url} -> status={status} final={final_url} content-type={ct} bytes={}",
            bytes.len()
        );

        // UrBackup may return HTTP 200 with JSON {"error": 1} or {"err": "access_denied"}
        if ct.to_ascii_lowercase().contains("application/json")
            || (bytes.len() <= 512 && bytes.first() == Some(&b'{'))
        {
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let val: Value = parse_rpc_response::<Value>(text).map_err(|e| {
                    crate::log_warn!(
                        "urbackup.download",
                        "GET {safe_url} -> upstream JSON error: {e} [body={}]",
                        crate::logging::body_preview(text, 300)
                    );
                    e
                })?;
                if let Some(err_code) = val.get("err").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
                    let msg = format!("UrBackup download error: {err_code}");
                    crate::log_warn!(
                        "urbackup.download",
                        "GET {safe_url} -> {msg} [body={}]",
                        crate::logging::body_preview(text, 300)
                    );
                    return Err(ApiError::ServerError(msg));
                }
            }
        }
        Ok((ct, bytes.to_vec()))
    }

    fn build_download_url(&self, ses: &str, target: &RestoreTarget, as_zip: bool) -> String {
        let clean_path = sanitize_path(&target.path);
        let enc_path = encode_uri_component(&clean_path);
        let enc_ses = encode_uri_component(ses);
        let sa = if as_zip { "zipdl" } else { "filesdl" };
        format!(
            "{}/x?a=backups&sa={sa}&clientid={}&backupid={}&path={}&ses={enc_ses}",
            self.base_url, target.client_id, target.backup_id, enc_path
        )
    }
}
