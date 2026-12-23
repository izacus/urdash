#[allow(dead_code)]
mod api;
mod mock;
mod models;
#[allow(dead_code)]
mod session;
mod tls;

use api::{
    create_client_with_options, BackupTriggerKind, ClientOptions, RestoreTarget, ServerApiVersion,
    SettingsScope, UrBackupApi,
};
use askama::Template;
use axum::{
    extract::{Form, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use mock::{encode_uri_component, sanitize_path, MockStore};
use models::*;
use rust_embed::RustEmbed;
use serde::Deserialize;
use session::{
    clear_session_cookie_header, extract_cookie, is_request_https, set_session_cookie_header,
    SessionStore, COOKIE_NAME, DEFAULT_IDLE_TTL_SECS,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

struct AppState {
    mock: MockStore,
    api: Option<Arc<dyn UrBackupApi>>,
    sessions: SessionStore,
    server_tls: bool,
}

impl AppState {
    #[cfg(test)]
    fn mock_only() -> Self {
        Self {
            mock: MockStore::from_backup_virag_si(),
            api: None,
            sessions: SessionStore::new(),
            server_tls: false,
        }
    }

    fn configure(
        api: Option<Arc<dyn UrBackupApi>>,
        idle_ttl_secs: u64,
        server_tls: bool,
    ) -> Self {
        Self {
            mock: MockStore::from_backup_virag_si(),
            api,
            sessions: SessionStore::with_idle_ttl(Duration::from_secs(idle_ttl_secs)),
            server_tls,
        }
    }
}

#[derive(RustEmbed)]
#[folder = "static/"]
struct StaticAssets;

struct HtmlTemplate<T>(T);

impl<T: Template> IntoResponse for HtmlTemplate<T> {
    fn into_response(self) -> Response {
        match self.0.render() {
            Ok(html) => Html(html).into_response(),
            Err(err) => {
                eprintln!("Template render error: {err}");
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
            }
        }
    }
}

async fn security_headers(req: Request, next: Next) -> Response {
    // Reject cross-site state-changing requests (CSRF defense-in-depth alongside SameSite=Lax)
    if req.method() == Method::POST
        && req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.eq_ignore_ascii_case("cross-site"))
            .unwrap_or(false)
    {
        return (StatusCode::FORBIDDEN, "Cross-site POST rejected").into_response();
    }

    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    res
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    failed_or_delayed_count: usize,
    health_summary: String,
    recent_errors_7d: u32,
    clamped_used_pct: f64,
    active_jobs: &'a [ActiveJob],
    clients: Vec<Client>,
    recent_activities: &'a [ActivityItem],
    storage_svg: String,
    trend_start_label: String,
    trend_end_label: String,
}

#[derive(Template)]
#[template(path = "clients.html")]
struct ClientsTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    bulk_banner: String,
    clients: &'a [Client],
}

#[derive(Template)]
#[template(path = "add_client.html")]
struct AddClientTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    groups: &'a [GroupInfo],
}

struct SettingSection {
    name: String,
    fields: Vec<SettingField>,
}

fn group_settings_by_category(fields: Vec<SettingField>) -> Vec<SettingSection> {
    let mut sections: Vec<SettingSection> = Vec::new();
    for f in fields {
        if let Some(sec) = sections.iter_mut().find(|s| s.name == f.category) {
            sec.fields.push(f);
        } else {
            sections.push(SettingSection {
                name: f.category.clone(),
                fields: vec![f],
            });
        }
    }
    sections
}

#[derive(Template)]
#[template(path = "client_detail.html")]
struct ClientDetailTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    client: &'a Client,
    client_active_job: Option<ActiveJob>,
    last_backup_size: String,
    active_tab: String,
    client_snapshots: Vec<BackupSnapshot>,
    client_activities: Vec<ActivityItem>,
    client_logs: Vec<LogSummary>,
    selected_backup_id: u64,
    current_path: String,
    current_encoded_path: String,
    restore_banner: String,
    breadcrumbs: Vec<Breadcrumb>,
    files: Vec<FileEntry>,
    client_storage_svg: String,
    setting_sections: Vec<SettingSection>,
}

#[derive(Template)]
#[template(path = "activities.html")]
struct ActivitiesTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    active_jobs: &'a [ActiveJob],
    activities: &'a [ActivityItem],
}

#[derive(Template)]
#[template(path = "logs.html")]
struct LogsTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    logs: &'a [LogSummary],
    selected_log: LogSummary,
    active_level: String,
    log_lines: Vec<LogLine>,
}

#[derive(Template)]
#[template(path = "partials/log_inspector.html")]
struct LogInspectorPartial {
    selected_log: LogSummary,
    active_level: String,
    log_lines: Vec<LogLine>,
}

struct ClientStorageRow {
    client: Client,
    sparkline_svg: String,
    delta_label: String,
}

#[derive(Template)]
#[template(path = "storage.html")]
struct StorageTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    client_rows: Vec<ClientStorageRow>,
    storage_svg: String,
    trend_start_label: String,
    trend_min_label: String,
    trend_end_label: String,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    active_scope: String,
    scope_target: String,
    scope_name: String,
    scope_title: String,
    inheritance_chain: String,
    is_scoped: bool,
    save_banner: String,
    selected_group: Option<GroupInfo>,
    setting_sections: Vec<SettingSection>,
    groups: &'a [GroupInfo],
    all_clients: &'a [Client],
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTemplate {
    server_url: String,
    error_msg: String,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    status_code: u16,
    heading: &'static str,
    message: String,
}

#[derive(Deserialize)]
struct ClientsQuery {
    bulk: Option<String>,
    count: Option<usize>,
    skipped: Option<usize>,
    btype: Option<String>,
}

#[derive(Deserialize)]
struct ClientDetailQuery {
    tab: Option<String>,
    backup: Option<u64>,
    path: Option<String>,
    restore: Option<String>,
    restored_path: Option<String>,
}

#[derive(Deserialize)]
struct RestoreForm {
    backup_id: u64,
    path: Option<String>,
    return_path: Option<String>,
    is_dir: Option<String>,
    mode: Option<String>,
}

#[derive(Deserialize)]
struct DownloadQuery {
    backup: u64,
    path: Option<String>,
    zip: Option<u8>,
}

#[derive(Deserialize)]
struct LogsQuery {
    log: Option<u64>,
    level: Option<String>,
}

#[derive(Deserialize)]
struct SettingsQuery {
    scope: Option<String>,
    target: Option<String>,
    saved: Option<String>,
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

fn render_storage_svg(points: &[StoragePoint], height: f64, grad_id: &str) -> String {
    let valid: Vec<&StoragePoint> = points.iter().filter(|p| p.gb.is_finite()).collect();
    if valid.len() < 2 {
        return String::new();
    }
    let width = 520.0_f64;
    let pad_left = 44.0;
    let pad_right = 12.0;
    let pad_y = 14.0;
    let min_raw = valid.iter().map(|p| p.gb).fold(f64::INFINITY, f64::min);
    let max_raw = valid.iter().map(|p| p.gb).fold(f64::NEG_INFINITY, f64::max);
    let min_v = (min_raw - 2.0).max(0.0);
    let max_v = max_raw + 2.0;
    let span_v = (max_v - min_v).max(1.0);
    let inner_w = width - pad_left - pad_right;
    let inner_h = height - pad_y * 2.0;

    let mut coords = Vec::with_capacity(valid.len());
    for (i, p) in valid.iter().enumerate() {
        let x = pad_left + (i as f64 / (valid.len() - 1) as f64) * inner_w;
        let y = pad_y + (1.0 - (p.gb - min_v) / span_v) * inner_h;
        coords.push((x, y));
    }

    let line_pts: String = coords
        .iter()
        .map(|(x, y)| format!("{x:.1},{y:.1}"))
        .collect::<Vec<_>>()
        .join(" ");

    let area_pts = format!(
        "{:.1},{:.1} {} {:.1},{:.1}",
        pad_left,
        height - pad_y,
        line_pts,
        width - pad_right,
        height - pad_y
    );

    let (last_x, last_y) = coords[coords.len() - 1];
    let x2 = width - pad_right;
    let mid_y = pad_y + inner_h / 2.0;
    let bot_y = height - pad_y;

    format!(
        r#"<svg viewBox="0 0 {width} {height}" role="img" aria-label="Storage usage trend chart" style="width:100%;height:auto;display:block">
  <defs>
    <linearGradient id="{grad_id}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01"/>
    </linearGradient>
  </defs>
  <text x="2" y="{top_txt:.1}" fill="var(--text-faint)" font-size="10" font-family="var(--font-mono)">{max_v:.0}G</text>
  <text x="2" y="{bot_txt:.1}" fill="var(--text-faint)" font-size="10" font-family="var(--font-mono)">{min_v:.0}G</text>
  <line x1="{pad_left}" y1="{pad_y}" x2="{x2}" y2="{pad_y}" stroke="var(--border)" stroke-dasharray="3 3"/>
  <line x1="{pad_left}" y1="{mid_y:.1}" x2="{x2}" y2="{mid_y:.1}" stroke="var(--border)" stroke-dasharray="3 3"/>
  <line x1="{pad_left}" y1="{bot_y:.1}" x2="{x2}" y2="{bot_y:.1}" stroke="var(--border)"/>
  <polygon points="{area_pts}" fill="url(#{grad_id})"/>
  <polyline points="{line_pts}" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="{last_x:.1}" cy="{last_y:.1}" r="4" fill="var(--accent)"/>
</svg>"#,
        top_txt = pad_y + 4.0,
        bot_txt = bot_y + 3.0,
    )
}

fn trend_labels(points: &[StoragePoint]) -> (String, String, String) {
    let first = points
        .first()
        .map(|p| format!("{} · {:.1} GB", p.label, p.gb))
        .unwrap_or_default();
    let last = points
        .last()
        .map(|p| format!("{} · {:.1} GB", p.label, p.gb))
        .unwrap_or_default();
    let min = points
        .iter()
        .min_by(|a, b| a.gb.total_cmp(&b.gb))
        .map(|p| format!("Min {} · {:.1} GB", p.label, p.gb))
        .unwrap_or_default();
    (first, min, last)
}

fn build_breadcrumbs(clean_path: &str) -> Vec<Breadcrumb> {
    let mut crumbs = Vec::new();
    let mut acc = String::new();
    for seg in clean_path.split('/').filter(|s| !s.is_empty()) {
        if !acc.is_empty() {
            acc.push('/');
        }
        acc.push_str(seg);
        crumbs.push(Breadcrumb {
            name: seg.to_string(),
            encoded_path: encode_uri_component(&acc),
        });
    }
    crumbs
}

struct LiveContext {
    store: MockStore,
    live: Option<(Arc<dyn UrBackupApi>, String)>,
}

async fn resolve_context(state: &Arc<AppState>, headers: &HeaderMap) -> Result<LiveContext, Response> {
    let Some(api) = &state.api else {
        return Ok(LiveContext {
            store: state.mock.clone(),
            live: None,
        });
    };

    let secure = is_request_https(headers, state.server_tls);
    let Some(cookie_id) = extract_cookie(headers, COOKIE_NAME) else {
        return Err(Redirect::to("/login").into_response());
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        let mut res = Redirect::to("/login").into_response();
        res.headers_mut()
            .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
        return Err(res);
    };

    let (status_res, progress_res, usage_res, graph_res, logs_res) = tokio::join!(
        api.status(&session.ses),
        api.progress(&session.ses),
        api.usage(&session.ses),
        api.usage_graph(&session.ses, "day", None),
        api.logs(&session.ses, None),
    );

    let status = match status_res {
        Ok(s) => s,
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            return Err(res);
        }
        Err(err) => {
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("Upstream UrBackup error: {err}"),
            )
                .into_response());
        }
    };

    let (active_jobs, activities) = progress_res.unwrap_or_default();
    let usage_rows = usage_res.unwrap_or_default();
    let storage_series_day = graph_res.unwrap_or_default();
    let logs = logs_res.unwrap_or_default();

    let total_bytes: u64 = usage_rows
        .iter()
        .map(|u| u.total_bytes.max(0) as u64)
        .sum();
    let total_gb = total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);

    let mut clients = status.clients;
    for c in &mut clients {
        if let Some(u) = usage_rows.iter().find(|u| u.client_id == c.id) {
            c.file_storage_bytes = u.file_bytes.max(0) as u64;
            c.file_storage_human = api::v2_5::dto::format_bytes(u.file_bytes);
            c.image_storage_bytes = u.image_bytes.max(0) as u64;
            c.image_storage_human = api::v2_5::dto::format_bytes(u.image_bytes);
            c.storage_bytes = u.total_bytes.max(0) as u64;
            c.storage_human = api::v2_5::dto::format_bytes(u.total_bytes);
            c.storage_pct = if total_bytes > 0 {
                ((c.storage_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0
            } else {
                0.0
            };
        }
        if let Some(job) = active_jobs.iter().find(|j| j.client_id == c.id) {
            c.active_progress = Some(job.percent);
            c.active_label = Some(format!("{} · {}%", job.action, job.percent));
        }
        c.recent_errors = logs
            .iter()
            .filter(|l| l.client_id == c.id)
            .map(|l| l.errors)
            .sum();
    }

    let host = api
        .base_url()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("urbackup")
        .to_string();

    let all_images_disabled = !clients.is_empty() && clients.iter().all(|c| c.image_disabled);
    let overview = ServerOverview {
        server_version: api.version().as_str().into(),
        server_host: host,
        server_identity: status.server_identity,
        server_pubkey_short: status.server_pubkey.chars().take(36).collect(),
        storage_path: "/backups".into(),
        quota_human: "Server quota".into(),
        used_human: format!("{total_gb:.1} GB"),
        used_pct: 0.0,
        max_concurrent: 2,
        cleanup_window: "Configured on server".into(),
        image_backups_disabled: all_images_disabled,
        mock_mode: false,
    };

    let store = MockStore {
        overview,
        clients,
        active_jobs,
        activities,
        snapshots: Vec::new(),
        logs,
        storage_series_day,
        groups: status.groups,
        server_settings: state.mock.server_settings.clone(),
    };

    Ok(LiveContext {
        store,
        live: Some((api.clone(), session.ses)),
    })
}

async fn dashboard(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let problem_clients: Vec<&str> = store
        .clients
        .iter()
        .filter(|c| !c.file_ok || c.recent_errors > 0)
        .map(|c| c.name.as_str())
        .collect();
    let failed_or_delayed_count = problem_clients.len();
    let health_summary = if problem_clients.is_empty() {
        "Everything is OK".into()
    } else {
        format!("Needs attention: {}", problem_clients.join(", "))
    };

    let recent_errors_7d: u32 = store
        .logs
        .iter()
        .filter(|l| l.within_7d)
        .map(|l| l.errors)
        .sum();
    let recent_end = store.activities.len().min(6);
    let (trend_start_label, _, trend_end_label) = trend_labels(&store.storage_series_day);
    let mut sorted_clients = store.clients.clone();
    sorted_clients.sort_by(|a, b| {
        a.group
            .to_lowercase()
            .cmp(&b.group.to_lowercase())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    HtmlTemplate(DashboardTemplate {
        active_nav: "dashboard",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        failed_or_delayed_count,
        health_summary,
        recent_errors_7d,
        clamped_used_pct: store.overview.used_pct.clamp(0.0, 100.0),
        active_jobs: &store.active_jobs,
        clients: sorted_clients,
        recent_activities: &store.activities[..recent_end],
        storage_svg: render_storage_svg(&store.storage_series_day, 130.0, "dashAreaGrad"),
        trend_start_label,
        trend_end_label,
    })
    .into_response()
}

async fn clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ClientsQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let label = match q.btype.as_deref() {
        Some("incr_file") => "Incremental file backup",
        Some("full_file") => "Full file backup",
        Some("incr_image") => "Incremental image backup",
        Some("full_image") => "Full image backup",
        _ => "Backup",
    };
    let count = q.count.unwrap_or(0);
    let skipped = q.skipped.unwrap_or(0);
    let skipped_note = if skipped > 0 {
        format!(" ({skipped} offline/busy skipped)")
    } else {
        String::new()
    };
    let bulk_banner = match q.bulk.as_deref() {
        Some("ok") => format!("{label} triggered for {count} client(s){skipped_note}."),
        Some("mock") => format!(
            "Mock mode: {label} simulated for {count} client(s){skipped_note}. Set URBACKUP_URL to trigger on a live server."
        ),
        Some("auth") => "Sign in at /login first to trigger backups on the live UrBackup server.".into(),
        Some("err") => "One or more backup triggers failed on the UrBackup server.".into(),
        _ => String::new(),
    };

    HtmlTemplate(ClientsTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        bulk_banner,
        clients: &store.clients,
    })
    .into_response()
}

async fn clients_bulk_backup_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let mut client_ids: Vec<u64> = Vec::new();
    let mut backup_type = String::new();

    for pair in body.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next().unwrap_or("");
        let v = parts.next().unwrap_or("");
        if k == "client_ids" {
            if let Ok(cid) = v.parse::<u64>() {
                if !client_ids.contains(&cid) {
                    client_ids.push(cid);
                }
            }
        } else if k == "backup_type" {
            backup_type = v.to_string();
        }
    }

    let kind = match backup_type.as_str() {
        "incr_file" => BackupTriggerKind::IncrFile,
        "full_file" => BackupTriggerKind::FullFile,
        "incr_image" => BackupTriggerKind::IncrImage,
        "full_image" => BackupTriggerKind::FullImage,
        _ => return (StatusCode::BAD_REQUEST, "Invalid backup_type").into_response(),
    };

    if client_ids.is_empty() {
        return (StatusCode::BAD_REQUEST, "Select at least one client").into_response();
    }

    let store = &state.mock;
    let mut eligible: Vec<u64> = Vec::new();
    let mut skipped: usize = 0;
    for cid in &client_ids {
        match store.client_by_id(*cid) {
            Some(c) if c.online && c.active_progress.is_none() => eligible.push(*cid),
            Some(_) => skipped += 1,
            None => {}
        }
    }

    let Some(api) = &state.api else {
        return Redirect::to(&format!(
            "/clients?bulk=mock&btype={backup_type}&count={}&skipped={skipped}",
            eligible.len()
        ))
        .into_response();
    };

    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to("/clients?bulk=auth").into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to("/clients?bulk=auth").into_response();
    };

    let secure = is_request_https(&headers, state.server_tls);
    let mut started = 0usize;
    let mut had_err = false;
    for cid in eligible {
        match api.start_backup(&session.ses, cid, kind).await {
            Ok(()) => started += 1,
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                return res;
            }
            Err(_) => had_err = true,
        }
    }
    let status = if had_err { "err" } else { "ok" };
    Redirect::to(&format!(
        "/clients?bulk={status}&btype={backup_type}&count={started}&skipped={skipped}"
    ))
    .into_response()
}

async fn add_client(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    HtmlTemplate(AddClientTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        groups: &store.groups,
    })
    .into_response()
}

async fn client_detail(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<u64>,
    Query(q): Query<ClientDetailQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let Some(client) = store.client_by_id(id) else {
        return (
            StatusCode::NOT_FOUND,
            HtmlTemplate(ErrorTemplate {
                active_nav: "clients",
                overview: &store.overview,
                clients_count: store.clients.len(),
                active_jobs_count: store.active_jobs.len(),
                status_code: 404,
                heading: "Client Not Found",
                message: format!("No UrBackup client with ID #{id} exists in this fleet."),
            }),
        )
            .into_response();
    };

    let active_tab = match q.tab.as_deref() {
        Some("backups") => "backups",
        Some("activities") => "activities",
        Some("logs") => "logs",
        Some("storage") => "storage",
        Some("settings") => "settings",
        _ => "overview",
    }
    .to_string();

    let client_snapshots: Vec<BackupSnapshot> = if let Some((api, ses)) = &ctx.live {
        api.client_backups(ses, id).await.unwrap_or_default()
    } else {
        store
            .snapshots
            .iter()
            .filter(|s| s.client_id == id)
            .cloned()
            .collect()
    };
    let client_activities: Vec<ActivityItem> = store
        .activities
        .iter()
        .filter(|a| a.client_id == id)
        .cloned()
        .collect();
    let client_logs: Vec<LogSummary> = store
        .logs
        .iter()
        .filter(|l| l.client_id == id)
        .cloned()
        .collect();
    let client_active_job = store
        .active_jobs
        .iter()
        .find(|j| j.client_id == id)
        .cloned();

    // Validate requested backup ID belongs to this client (prevents cross-client IDOR)
    let selected_backup_id = q
        .backup
        .filter(|bid| client_snapshots.iter().any(|s| s.id == *bid))
        .or_else(|| client_snapshots.first().map(|s| s.id))
        .unwrap_or(0);
    let last_backup_size = client_snapshots
        .first()
        .map(|s| s.size_human.clone())
        .unwrap_or_else(|| "—".into());

    let clean_path = sanitize_path(q.path.as_deref().unwrap_or(""));
    let current_encoded_path = encode_uri_component(&clean_path);
    let restored_display = sanitize_path(
        q.restored_path
            .as_deref()
            .unwrap_or(&clean_path),
    );
    let restore_banner = match q.restore.as_deref() {
        Some("ok") => format!(
            "Restore to original destination queued on {} for snapshot #{selected_backup_id} (/{restored_display}).",
            client.name
        ),
        Some("mock") => format!(
            "Mock mode: Restore to original destination simulated on {} for snapshot #{selected_backup_id} (/{restored_display}). Set URBACKUP_URL to push real restores.",
            client.name
        ),
        Some("auth") => "Sign in at /login first to start a restore on the live UrBackup server.".into(),
        Some("err") => "Failed to start restore on UrBackup server.".into(),
        _ => String::new(),
    };
    let breadcrumbs = build_breadcrumbs(&clean_path);
    let files = if let Some((api, ses)) = &ctx.live {
        if selected_backup_id > 0 {
            api.browse_backup(ses, id, selected_backup_id, &clean_path)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    } else {
        store.files_for_client_path(client, &clean_path)
    };
    let client_series = store.client_storage_series(client);
    let client_storage_svg = render_storage_svg(&client_series, 170.0, "clientAreaGrad");
    let setting_sections = group_settings_by_category(store.effective_settings_for(client));

    HtmlTemplate(ClientDetailTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        client,
        client_active_job,
        last_backup_size,
        active_tab,
        client_snapshots,
        client_activities,
        client_logs,
        selected_backup_id,
        current_path: clean_path,
        current_encoded_path,
        restore_banner,
        breadcrumbs,
        files,
        client_storage_svg,
        setting_sections,
    })
    .into_response()
}

fn safe_download_filename(client_name: &str, backup_id: u64, clean_path: &str, as_zip: bool) -> String {
    let base = clean_path
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(client_name);
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if as_zip {
        format!("{sanitized}_backup_{backup_id}.zip")
    } else {
        sanitized
    }
}

async fn client_restore_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Form(form): Form<RestoreForm>,
) -> Response {
    let store = &state.mock;
    let Some(client) = store.client_by_id(id) else {
        return (StatusCode::NOT_FOUND, "Client not found").into_response();
    };
    let snapshot_belongs = store
        .snapshots
        .iter()
        .any(|s| s.id == form.backup_id && s.client_id == id);
    if !snapshot_belongs {
        return (StatusCode::NOT_FOUND, "Snapshot does not belong to this client").into_response();
    }

    let clean_path = sanitize_path(form.path.as_deref().unwrap_or(""));
    let enc_path = encode_uri_component(&clean_path);
    let clean_return = sanitize_path(form.return_path.as_deref().unwrap_or(""));
    let enc_return = encode_uri_component(&clean_return);
    let mode = form.mode.as_deref().unwrap_or("original");

    if mode == "zip" {
        return Redirect::to(&format!(
            "/clients/{id}/download?backup={}&path={enc_path}&zip=1",
            form.backup_id
        ))
        .into_response();
    }

    if !client.online {
        return (
            StatusCode::CONFLICT,
            "Client is offline — cannot push restore to original destination; download as .ZIP instead",
        )
            .into_response();
    }

    let is_dir = form.is_dir.as_deref() != Some("false");
    let target = RestoreTarget {
        client_id: id,
        backup_id: form.backup_id,
        path: clean_path.clone(),
        is_dir,
    };

    let return_param = if enc_return.is_empty() {
        String::new()
    } else {
        format!("&path={enc_return}")
    };
    let redirect_base = format!(
        "/clients/{id}?tab=backups&backup={}{return_param}&restored_path={enc_path}&restore=",
        form.backup_id
    );

    let Some(api) = &state.api else {
        return Redirect::to(&format!("{redirect_base}mock")).into_response();
    };

    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to(&format!("{redirect_base}auth")).into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to(&format!("{redirect_base}auth")).into_response();
    };

    let secure = is_request_https(&headers, state.server_tls);
    match api.start_restore(&session.ses, &target).await {
        Ok(()) => Redirect::to(&format!("{redirect_base}ok")).into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to(&format!("{redirect_base}err")).into_response(),
    }
}

async fn client_download_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Query(q): Query<DownloadQuery>,
) -> Response {
    let store = &state.mock;
    let Some(client) = store.client_by_id(id) else {
        return (StatusCode::NOT_FOUND, "Client not found").into_response();
    };
    let snapshot_belongs = store
        .snapshots
        .iter()
        .any(|s| s.id == q.backup && s.client_id == id);
    if !snapshot_belongs {
        return (StatusCode::NOT_FOUND, "Snapshot does not belong to this client").into_response();
    }

    let clean_path = sanitize_path(q.path.as_deref().unwrap_or(""));
    let as_zip = q.zip.unwrap_or(1) != 0;

    if let Some(api) = &state.api {
        let Some(session) =
            extract_cookie(&headers, COOKIE_NAME).and_then(|cid| state.sessions.get(&cid))
        else {
            return Redirect::to("/login").into_response();
        };
        let target = RestoreTarget {
            client_id: id,
            backup_id: q.backup,
            path: clean_path,
            is_dir: as_zip,
        };
        let url = api.build_download_url(&session.ses, &target, as_zip);
        return Redirect::temporary(&url).into_response();
    }

    let filename = safe_download_filename(&client.name, q.backup, &clean_path, as_zip);
    let content_type = if as_zip {
        "application/zip"
    } else {
        "application/octet-stream"
    };
    let payload = format!(
        "UrUI mock download: client={} backup={} path=/{} zip={}\n",
        client.name, q.backup, clean_path, as_zip
    );
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        payload,
    )
        .into_response()
}

async fn activities(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    HtmlTemplate(ActivitiesTemplate {
        active_nav: "activities",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        active_jobs: &store.active_jobs,
        activities: &store.activities,
    })
    .into_response()
}

fn resolve_log_inspector(store: &MockStore, q: &LogsQuery) -> (LogSummary, String, Vec<LogLine>) {
    let selected_log = q
        .log
        .and_then(|lid| store.logs.iter().find(|l| l.id == lid))
        .or_else(|| store.logs.first())
        .cloned()
        .unwrap_or_else(|| LogSummary {
            id: 0,
            client_id: 0,
            client_name: "—".into(),
            backup_time: "—".into(),
            errors: 0,
            warnings: 0,
            action: "—".into(),
            within_7d: false,
        });

    let active_level = match q.level.as_deref() {
        Some("warn") => "warn",
        Some("error") => "error",
        _ => "all",
    }
    .to_string();

    let all_lines = store.log_lines_for(selected_log.id);
    let log_lines: Vec<LogLine> = all_lines
        .into_iter()
        .filter(|line| match active_level.as_str() {
            "error" => line.level == "Error",
            "warn" => line.level == "Error" || line.level == "Warning",
            _ => true,
        })
        .collect();

    (selected_log, active_level, log_lines)
}

async fn logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let (selected_log, active_level, mut log_lines) = resolve_log_inspector(store, &q);
    if let Some((api, ses)) = &ctx.live {
        if selected_log.id > 0 {
            let live_lines = api.log_detail(ses, selected_log.id).await.unwrap_or_default();
            log_lines = live_lines
                .into_iter()
                .filter(|line| match active_level.as_str() {
                    "error" => line.level == "Error",
                    "warn" => line.level == "Error" || line.level == "Warning",
                    _ => true,
                })
                .collect();
        }
    }

    HtmlTemplate(LogsTemplate {
        active_nav: "logs",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        logs: &store.logs,
        selected_log,
        active_level,
        log_lines,
    })
    .into_response()
}

async fn logs_inspector(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<LogsQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let (selected_log, active_level, mut log_lines) = resolve_log_inspector(store, &q);
    if let Some((api, ses)) = &ctx.live {
        if selected_log.id > 0 {
            let live_lines = api.log_detail(ses, selected_log.id).await.unwrap_or_default();
            log_lines = live_lines
                .into_iter()
                .filter(|line| match active_level.as_str() {
                    "error" => line.level == "Error",
                    "warn" => line.level == "Error" || line.level == "Warning",
                    _ => true,
                })
                .collect();
        }
    }
    HtmlTemplate(LogInspectorPartial {
        selected_log,
        active_level,
        log_lines,
    })
    .into_response()
}

fn render_sparkline_svg(points: &[StoragePoint], grad_id: &str) -> String {
    let valid: Vec<&StoragePoint> = points.iter().filter(|p| p.gb.is_finite()).collect();
    if valid.len() < 2 {
        return String::new();
    }
    let width = 108.0_f64;
    let height = 26.0_f64;
    let pad_x = 3.0;
    let pad_y = 4.0;
    let min_v = valid.iter().map(|p| p.gb).fold(f64::INFINITY, f64::min);
    let max_v = valid.iter().map(|p| p.gb).fold(f64::NEG_INFINITY, f64::max);
    let span_v = (max_v - min_v).max(0.2);
    let inner_w = width - pad_x * 2.0;
    let inner_h = height - pad_y * 2.0;

    let mut coords = Vec::with_capacity(valid.len());
    for (i, p) in valid.iter().enumerate() {
        let x = pad_x + (i as f64 / (valid.len() - 1) as f64) * inner_w;
        let y = pad_y + (1.0 - (p.gb - min_v) / span_v) * inner_h;
        coords.push((x, y));
    }

    let line_pts: String = coords
        .iter()
        .map(|(x, y)| format!("{x:.1},{y:.1}"))
        .collect::<Vec<_>>()
        .join(" ");

    let area_pts = format!(
        "{:.1},{:.1} {} {:.1},{:.1}",
        pad_x,
        height - pad_y,
        line_pts,
        width - pad_x,
        height - pad_y
    );
    let (last_x, last_y) = coords[coords.len() - 1];

    format!(
        r#"<svg viewBox="0 0 {width} {height}" width="108" height="26" role="img" aria-label="14-day storage trend" style="display:block">
  <defs>
    <linearGradient id="{grad_id}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.02"/>
    </linearGradient>
  </defs>
  <polygon points="{area_pts}" fill="url(#{grad_id})"/>
  <polyline points="{line_pts}" fill="none" stroke="var(--accent)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="{last_x:.1}" cy="{last_y:.1}" r="2.4" fill="var(--accent)"/>
</svg>"#
    )
}

async fn storage(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let (trend_start_label, trend_min_label, trend_end_label) =
        trend_labels(&store.storage_series_day);
    let client_rows: Vec<ClientStorageRow> = store
        .clients
        .iter()
        .map(|c| {
            let series = store.client_storage_series(c);
            let first = series.first().map(|p| p.gb).unwrap_or(0.0);
            let last = series.last().map(|p| p.gb).unwrap_or(0.0);
            let diff = last - first;
            let delta_label = if diff >= 0.0 {
                format!("+{diff:.1} GB")
            } else {
                format!("{diff:.1} GB")
            };
            let sparkline_svg = render_sparkline_svg(&series, &format!("sparkGrad{}", c.id));
            ClientStorageRow {
                client: c.clone(),
                sparkline_svg,
                delta_label,
            }
        })
        .collect();

    HtmlTemplate(StorageTemplate {
        active_nav: "storage",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        client_rows,
        storage_svg: render_storage_svg(&store.storage_series_day, 180.0, "storageAreaGrad"),
        trend_start_label,
        trend_min_label,
        trend_end_label,
    })
    .into_response()
}

async fn settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SettingsQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let target = q.target.as_deref().unwrap_or("");
    let (active_scope, scope_target, scope_name, scope_title, inheritance_chain, is_scoped, selected_group, fields) =
        match q.scope.as_deref() {
            Some("group") => {
                let matched_group = if target.is_empty() {
                    store.groups.first()
                } else {
                    store.groups.iter().find(|g| g.name == target)
                };
                if let Some(grp) = matched_group {
                    (
                        "group".to_string(),
                        grp.name.clone(),
                        grp.name.clone(),
                        format!("Group: {}", grp.name),
                        format!("Server Defaults → {}", grp.name),
                        true,
                        Some(grp.clone()),
                        store.effective_settings_for_group(&grp.name),
                    )
                } else {
                    (
                        "server".to_string(),
                        String::new(),
                        "Server".to_string(),
                        "Server Defaults".to_string(),
                        "Server Defaults (base policy for all groups & clients)".to_string(),
                        false,
                        None,
                        store.server_settings.clone(),
                    )
                }
            }
            Some("client") => {
                let matched_client = if target.is_empty() {
                    store.clients.first()
                } else {
                    target.parse::<u64>().ok().and_then(|id| store.client_by_id(id))
                };
                if let Some(client) = matched_client {
                    (
                        "client".to_string(),
                        client.id.to_string(),
                        client.name.clone(),
                        format!("Client: {}", client.name),
                        format!("Server Defaults → {} → {}", client.group, client.name),
                        true,
                        None,
                        store.effective_settings_for(client),
                    )
                } else {
                    (
                        "server".to_string(),
                        String::new(),
                        "Server".to_string(),
                        "Server Defaults".to_string(),
                        "Server Defaults (base policy for all groups & clients)".to_string(),
                        false,
                        None,
                        store.server_settings.clone(),
                    )
                }
            }
            _ => (
                "server".to_string(),
                String::new(),
                "Server".to_string(),
                "Server Defaults".to_string(),
                "Server Defaults (base policy for all groups & clients)".to_string(),
                false,
                None,
                store.server_settings.clone(),
            ),
        };

    let save_banner = match q.saved.as_deref() {
        Some("ok") => "Settings saved to UrBackup server.".into(),
        Some("mock") => "Mock mode is read-only — set URBACKUP_URL to save changes to a live UrBackup server.".into(),
        Some("auth") => "Sign in at /login first to save settings to the live UrBackup server.".into(),
        Some("err") => "Failed to save settings to UrBackup server. Check server connectivity and permissions.".into(),
        _ => String::new(),
    };

    HtmlTemplate(SettingsTemplate {
        active_nav: "settings",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        active_scope,
        scope_target,
        scope_name,
        scope_title,
        inheritance_chain,
        is_scoped,
        save_banner,
        selected_group,
        setting_sections: group_settings_by_category(fields),
        groups: &store.groups,
        all_clients: &store.clients,
    })
    .into_response()
}

async fn settings_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(mut form): Form<HashMap<String, String>>,
) -> Response {
    let scope_str = form.remove("_scope").unwrap_or_else(|| "server".into());
    let target_str = form.remove("_target").unwrap_or_default();

    let scope = match scope_str.as_str() {
        "group" if !target_str.is_empty() => SettingsScope::Group(target_str.clone()),
        "client" => target_str
            .parse::<u64>()
            .map(SettingsScope::Client)
            .unwrap_or(SettingsScope::Server),
        _ => SettingsScope::Server,
    };

    let redirect_base = match &scope {
        SettingsScope::Server => "/settings?saved=".to_string(),
        SettingsScope::Group(g) => {
            format!("/settings?scope=group&target={}&saved=", encode_uri_component(g))
        }
        SettingsScope::Client(cid) => format!("/settings?scope=client&target={cid}&saved="),
    };

    // Mock mode stays intentionally stateless (no persistence)
    let Some(api) = &state.api else {
        return Redirect::to(&format!("{redirect_base}mock")).into_response();
    };

    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to(&format!("{redirect_base}auth")).into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to(&format!("{redirect_base}auth")).into_response();
    };

    let secure = is_request_https(&headers, state.server_tls);
    match api.save_settings(&session.ses, &scope, &form).await {
        Ok(()) => {
            let mut res = Redirect::to(&format!("{redirect_base}ok")).into_response();
            // Refresh sliding cookie Max-Age to mirror UrBackup's active session window
            res.headers_mut().insert(
                header::SET_COOKIE,
                set_session_cookie_header(&cookie_id, state.sessions.idle_ttl_secs(), secure),
            );
            res
        }
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to(&format!("{redirect_base}err")).into_response(),
    }
}

async fn login_get(State(state): State<Arc<AppState>>) -> Response {
    let server_url = state
        .api
        .as_ref()
        .map(|a| a.base_url().to_string())
        .unwrap_or_else(|| "Mock mode (set URBACKUP_URL for live server)".into());
    HtmlTemplate(LoginTemplate {
        server_url,
        error_msg: String::new(),
    })
    .into_response()
}

async fn login_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<LoginForm>,
) -> Response {
    let Some(api) = &state.api else {
        return Redirect::to("/").into_response();
    };

    match api.login(&form.username, &form.password).await {
        Ok(auth) => {
            let cookie_id = state.sessions.insert(auth);
            let secure = is_request_https(&headers, state.server_tls);
            let mut res = Redirect::to("/").into_response();
            res.headers_mut().insert(
                header::SET_COOKIE,
                set_session_cookie_header(&cookie_id, state.sessions.idle_ttl_secs(), secure),
            );
            res
        }
        Err(err) => (
            StatusCode::UNAUTHORIZED,
            HtmlTemplate(LoginTemplate {
                server_url: api.base_url().to_string(),
                error_msg: err.to_string(),
            }),
        )
            .into_response(),
    }
}

async fn logout_post(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(cid) = extract_cookie(&headers, COOKIE_NAME) {
        state.sessions.remove(&cid);
    }
    let secure = is_request_https(&headers, state.server_tls);
    let mut res = Redirect::to("/login").into_response();
    res.headers_mut()
        .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
    res
}

async fn not_found(State(state): State<Arc<AppState>>) -> Response {
    let store = &state.mock;
    (
        StatusCode::NOT_FOUND,
        HtmlTemplate(ErrorTemplate {
            active_nav: "",
            overview: &store.overview,
            clients_count: store.clients.len(),
            active_jobs_count: store.active_jobs.len(),
            status_code: 404,
            heading: "Page Not Found",
            message: "The requested route does not exist.".into(),
        }),
    )
        .into_response()
}

async fn static_handler(
    Path(path): Path<String>,
    req_headers: axum::http::HeaderMap,
) -> Response {
    match StaticAssets::get(&path) {
        Some(content) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            let hash = content.metadata.sha256_hash();
            let etag = format!("\"{:02x}{:02x}{:02x}{:02x}\"", hash[0], hash[1], hash[2], hash[3]);
            if req_headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                == Some(etag.as_str())
            {
                return (
                    StatusCode::NOT_MODIFIED,
                    [
                        (header::CACHE_CONTROL, "no-cache".to_string()),
                        (header::ETAG, etag),
                    ],
                )
                    .into_response();
            }
            (
                [
                    (header::CONTENT_TYPE, mime.as_ref().to_string()),
                    (header::CACHE_CONTROL, "no-cache".to_string()),
                    (header::ETAG, etag),
                ],
                content.data,
            )
                .into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn build_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout_post))
        .route("/clients", get(clients))
        .route("/clients/bulk-backup", post(clients_bulk_backup_post))
        .route("/clients/add", get(add_client))
        .route("/clients/{id}", get(client_detail))
        .route("/clients/{id}/restore", post(client_restore_post))
        .route("/clients/{id}/download", get(client_download_get))
        .route("/activities", get(activities))
        .route("/logs", get(logs))
        .route("/logs/inspector", get(logs_inspector))
        .route("/storage", get(storage))
        .route("/settings", get(settings).post(settings_post))
        .route("/static/{*path}", get(static_handler))
        .fallback(not_found)
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn parse_env_bool(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

#[tokio::main]
async fn main() {
    let tls_disabled = parse_env_bool(std::env::var("URUI_TLS_DISABLE").ok().as_deref());
    let idle_ttl_secs = std::env::var("URUI_SESSION_IDLE_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v >= 60)
        .unwrap_or(DEFAULT_IDLE_TTL_SECS);

    let live_api = match std::env::var("URBACKUP_URL") {
        Ok(url) if !url.trim().is_empty() => {
            let insecure_tls = parse_env_bool(std::env::var("URBACKUP_INSECURE_TLS").ok().as_deref());
            if insecure_tls {
                eprintln!(
                    "WARNING: HTTPS certificate verification is disabled for upstream UrBackup server (URBACKUP_INSECURE_TLS=1)"
                );
            }
            let api = create_client_with_options(
                url.trim(),
                ServerApiVersion::V2_5,
                ClientOptions { insecure_tls },
            );
            println!(
                "UrUI connected to UrBackup API {} ({})",
                api.version().as_str(),
                api.base_url()
            );
            Some(api)
        }
        _ => None,
    };

    let http_bind = std::env::var("URUI_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let https_bind = std::env::var("URUI_HTTPS_BIND").unwrap_or_else(|_| "127.0.0.1:3443".into());

    let http_state = Arc::new(AppState::configure(live_api.clone(), idle_ttl_secs, false));
    let http_app = build_app(http_state);

    let http_listener = match tokio::net::TcpListener::bind(&http_bind).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind HTTP {http_bind}: {err}");
            std::process::exit(1);
        }
    };

    if !tls_disabled && !https_bind.trim().is_empty() && !https_bind.eq_ignore_ascii_case("off") {
        let extra_hosts: Vec<String> = std::env::var("URUI_TLS_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let acceptor = match tls::build_self_signed_acceptor(&extra_hosts) {
            Ok(a) => a,
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        };
        let https_listener = match tokio::net::TcpListener::bind(&https_bind).await {
            Ok(l) => l,
            Err(err) => {
                eprintln!("Failed to bind HTTPS {https_bind}: {err}");
                std::process::exit(1);
            }
        };
        let https_state = Arc::new(AppState::configure(live_api, idle_ttl_secs, true));
        let https_app = build_app(https_state);

        println!(
            "UrUI listening on http://{http_bind} AND https://{https_bind} (self-signed TLS, session idle TTL {idle_ttl_secs}s)"
        );

        let http_task = async move {
            if let Err(err) = axum::serve(http_listener, http_app).await {
                eprintln!("HTTP server error: {err}");
            }
        };
        let https_task = async move {
            if let Err(err) = tls::serve_https(https_listener, https_app, acceptor).await {
                eprintln!("HTTPS server error: {err}");
            }
        };
        tokio::join!(http_task, https_task);
    } else {
        println!(
            "UrUI listening on http://{http_bind} (HTTPS disabled, session idle TTL {idle_ttl_secs}s)"
        );
        if let Err(err) = axum::serve(http_listener, http_app).await {
            eprintln!("HTTP server error: {err}");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    async fn get_page(uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        let app = build_app(Arc::new(AppState::mock_only()));
        let res = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).to_string();
        (status, headers, body)
    }

    #[tokio::test]
    async fn core_routes_return_200_and_security_headers() {
        for path in [
            "/",
            "/clients",
            "/clients/add",
            "/clients/1",
            "/clients/3?tab=backups&path=dietpi_boot",
            "/clients/3?tab=storage",
            "/clients/3?tab=settings",
            "/activities",
            "/logs",
            "/logs/inspector?log=102&level=error",
            "/storage",
            "/settings",
        ] {
            let (status, headers, _) = get_page(path).await;
            assert_eq!(status, StatusCode::OK, "route {path} failed");
            assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
            assert_eq!(headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "same-origin");
        }
    }

    #[tokio::test]
    async fn dashboard_sorts_fleet_by_group_and_uses_backup_health_kpi() {
        let (status, _, body) = get_page("/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Backup Health"));
        assert!(!body.contains("Online Clients"));
        assert!(!body.contains("title=\"Has client-level settings overrides\""));
        let dietpi_pos = body.find("DietPi").unwrap();
        let charon_row_pos = body.find("data-href=\"/clients/1\"").unwrap();
        assert!(dietpi_pos < charon_row_pos, "Linux servers should sort before Windows");
    }

    #[tokio::test]
    async fn prevents_cross_client_backup_idor_and_path_traversal_xss() {
        // Snapshot #50 belongs to DietPi (3), NOT Charon (1)
        let (_, _, body) = get_page("/clients/1?tab=backups&backup=50").await;
        assert!(!body.contains("value=\"50\""));
        assert!(body.contains("value=\"41\" selected"));

        // Path traversal + XSS attempt in ?path=
        let (_, _, xss_body) =
            get_page("/clients/3?tab=backups&path=../../etc/%27%3E%3Cscript%3Ealert(1)%3C/script%3E").await;
        assert!(!xss_body.contains("<script>alert(1)</script>"));
        assert!(!xss_body.contains("onclick=\"showToast("));
    }

    #[tokio::test]
    async fn client_settings_scope_isolation_and_invalid_tab_fallback() {
        let (_, _, dietpi_settings) = get_page("/clients/3?tab=settings").await;
        assert!(dietpi_settings.contains("Inherited from Linux servers"));
        assert!(!dietpi_settings.contains("Inherited from Windows"));
        assert!(!dietpi_settings.contains("Overridden on Charon"));

        // Unknown ?tab= must fall back to Overview, NOT Settings
        let (_, _, bogus_tab) = get_page("/clients/3?tab=bogus").await;
        assert!(bogus_tab.contains("Latest Snapshots"));
        assert!(!bogus_tab.contains("Effective Settings &amp; 3-Tier Inheritance"));
    }

    #[tokio::test]
    async fn logs_inspector_filters_severity_and_switches_run() {
        let (status, _, body) = get_page("/logs/inspector?log=102&level=error").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Tartarus"));
        assert!(body.contains("Cannot open locked file"));
        assert!(!body.contains("Resuming incremental file backup"));
    }

    #[tokio::test]
    async fn storage_renders_per_client_sparklines() {
        let (status, _, body) = get_page("/storage").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("14d Growth"));
        assert!(body.contains("sparkGrad1"));
        assert!(body.contains("sparkGrad3"));
    }

    #[tokio::test]
    async fn settings_supports_server_group_and_client_drill_down() {
        // Default Groups tab selects first group automatically
        let (s0, _, grp_default) = get_page("/settings?scope=group").await;
        assert_eq!(s0, StatusCode::OK);
        assert!(grp_default.contains("Group Policy Overrides · Windows"));

        // Default Clients tab selects first client automatically
        let (s0c, _, cli_default) = get_page("/settings?scope=client").await;
        assert_eq!(s0c, StatusCode::OK);
        assert!(cli_default.contains("Client Policy Overrides · Charon"));

        let (s1, _, grp_win) = get_page("/settings?scope=group&target=Windows").await;
        assert_eq!(s1, StatusCode::OK);
        assert!(grp_win.contains("Group Policy Overrides · Windows"));
        assert!(grp_win.contains("Overridden on Windows"));
        assert!(grp_win.contains("Group Membership · Windows"));

        let (s2, _, cli_charon) = get_page("/settings?scope=client&target=1").await;
        assert_eq!(s2, StatusCode::OK);
        assert!(cli_charon.contains("Client Policy Overrides · Charon"));
        assert!(cli_charon.contains("Inherited from Windows"));
        assert!(cli_charon.contains("Overridden on Charon"));

        let (s3, _, cli_dietpi) = get_page("/settings?scope=client&target=3").await;
        assert_eq!(s3, StatusCode::OK);
        assert!(cli_dietpi.contains("Inherited from Linux servers"));
        assert!(!cli_dietpi.contains("Overridden on Charon"));

        // Invalid scope/target falls back safely to Server Defaults
        let (s4, _, fallback) = get_page("/settings?scope=group&target=DoesNotExist").await;
        assert_eq!(s4, StatusCode::OK);
        assert!(fallback.contains("Server-Wide Defaults"));
    }

    #[test]
    fn parses_insecure_tls_env_flag_and_builds_client() {
        assert!(!parse_env_bool(None));
        assert!(!parse_env_bool(Some("")));
        assert!(!parse_env_bool(Some("0")));
        assert!(!parse_env_bool(Some("false")));
        assert!(parse_env_bool(Some("1")));
        assert!(parse_env_bool(Some("true")));
        assert!(parse_env_bool(Some("YES")));

        let c = create_client_with_options(
            "https://backup.local:55414",
            ServerApiVersion::V2_5,
            ClientOptions { insecure_tls: true },
        );
        assert_eq!(c.base_url(), "https://backup.local:55414");
    }

    #[tokio::test]
    async fn restore_suite_covers_top_folder_subfolder_file_zip_and_original_destination() {
        // 1. UI exposes snapshot history switcher + both .ZIP and Restore to Client at every level
        let (st, _, html) = get_page("/clients/3?tab=backups&backup=43&path=dietpi_boot").await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("data-snapshot-switcher"));
        assert!(html.contains("Download .ZIP"));
        assert!(html.contains("Restore to Client"));
        assert!(html.contains("dietpi_boot/func"));
        assert!(html.contains("dietpi-config"));

        // Helper for POST form submission
        let post_restore = |uri: &str, body: &str| {
            let uri = uri.to_string();
            let body = body.to_string();
            async move {
                let app = build_app(Arc::new(AppState::mock_only()));
                let res = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri(uri)
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = res.status();
                let loc = res
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (status, loc)
            }
        };

        // 2. Restore whole top-level folder from root stays at root (does not navigate deeper)
        let (s_top, loc_top) = post_restore(
            "/clients/3/restore",
            "backup_id=50&path=dietpi_boot&return_path=&is_dir=true&mode=original",
        )
        .await;
        assert_eq!(s_top, StatusCode::SEE_OTHER);
        assert!(!loc_top.contains("&path=dietpi_boot"));
        assert!(loc_top.contains("restored_path=dietpi_boot&restore=mock"));

        let (s_top_zip, hdrs_top_zip, _) =
            get_page("/clients/3/download?backup=50&path=dietpi_boot&zip=1").await;
        assert_eq!(s_top_zip, StatusCode::OK);
        assert_eq!(hdrs_top_zip.get(header::CONTENT_TYPE).unwrap(), "application/zip");
        assert!(hdrs_top_zip
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("dietpi_boot_backup_50.zip"));

        // 3. Restore sub-level folder from parent stays in parent folder
        let (s_sub, loc_sub) = post_restore(
            "/clients/3/restore",
            "backup_id=43&path=dietpi_boot/func&return_path=dietpi_boot&is_dir=true&mode=original",
        )
        .await;
        assert_eq!(s_sub, StatusCode::SEE_OTHER);
        assert!(loc_sub.contains("&path=dietpi_boot&restored_path=dietpi_boot/func&restore=mock"));

        let (s_sub_zip, hdrs_sub_zip, _) =
            get_page("/clients/3/download?backup=43&path=dietpi_boot/func&zip=1").await;
        assert_eq!(s_sub_zip, StatusCode::OK);
        assert!(hdrs_sub_zip
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("func_backup_43.zip"));

        // 4. Restore individual file stays in parent folder (does not navigate into file)
        let (s_file, loc_file) = post_restore(
            "/clients/3/restore",
            "backup_id=50&path=dietpi_boot/dietpi-config&return_path=dietpi_boot&is_dir=false&mode=original",
        )
        .await;
        assert_eq!(s_file, StatusCode::SEE_OTHER);
        assert!(loc_file.contains("&path=dietpi_boot&restored_path=dietpi_boot/dietpi-config&restore=mock"));

        let (s_raw, hdrs_raw, _) =
            get_page("/clients/3/download?backup=50&path=dietpi_boot/dietpi-config&zip=0").await;
        assert_eq!(s_raw, StatusCode::OK);
        assert_eq!(hdrs_raw.get(header::CONTENT_TYPE).unwrap(), "application/octet-stream");
        assert!(hdrs_raw
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("filename=\"dietpi-config\""));

        // 5. Offline client (Tartarus #2): push-restore rejected (409), .ZIP download still allowed (200)
        let (s_off, _) =
            post_restore("/clients/2/restore", "backup_id=56&path=Users&is_dir=true&mode=original").await;
        assert_eq!(s_off, StatusCode::CONFLICT);
        let (s_off_zip, _, _) = get_page("/clients/2/download?backup=56&path=Users&zip=1").await;
        assert_eq!(s_off_zip, StatusCode::OK);

        // 6. Cross-client backup IDOR blocked (Charon #1 cannot restore DietPi's snapshot #50)
        let (s_idor_post, _) =
            post_restore("/clients/1/restore", "backup_id=50&path=dietpi_boot&is_dir=true&mode=original").await;
        assert_eq!(s_idor_post, StatusCode::NOT_FOUND);
        let (s_idor_get, _, _) =
            get_page("/clients/1/download?backup=50&path=dietpi_boot&zip=1").await;
        assert_eq!(s_idor_get, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn clients_bulk_backup_supports_multi_select_all_types_and_skips_offline() {
        // Dashboard no longer has "Run fleet incremental"
        let (_, _, dash) = get_page("/").await;
        assert!(!dash.contains("Run fleet incremental"));

        // Clients page has select-all and all 4 backup type controls
        let (st, _, clients_html) = get_page("/clients").await;
        assert_eq!(st, StatusCode::OK);
        assert!(clients_html.contains("id=\"select-all-clients\""));
        assert!(clients_html.contains("value=\"incr_file\""));
        assert!(clients_html.contains("value=\"full_file\""));
        assert!(clients_html.contains("value=\"incr_image\""));
        assert!(clients_html.contains("value=\"full_image\""));

        let post_bulk = |body: &str| {
            let body = body.to_string();
            async move {
                let app = build_app(Arc::new(AppState::mock_only()));
                let res = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/clients/bulk-backup")
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = res.status();
                let loc = res
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (status, loc)
            }
        };

        // DietPi (3, online) + Naiad (4, online) + Tartarus (2, offline) + Charon (1, busy)
        let (s1, loc1) = post_bulk("backup_type=full_file&client_ids=3&client_ids=4&client_ids=2&client_ids=1").await;
        assert_eq!(s1, StatusCode::SEE_OTHER);
        assert!(loc1.contains("btype=full_file&count=2&skipped=2"));

        // Empty selection rejected with 400
        let (s_empty, _) = post_bulk("backup_type=incr_file").await;
        assert_eq!(s_empty, StatusCode::BAD_REQUEST);

        // Invalid backup_type rejected with 400
        let (s_bad, _) = post_bulk("backup_type=bogus&client_ids=3").await;
        assert_eq!(s_bad, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn styled_404_and_static_asset_caching() {
        let (status, _, body) = get_page("/clients/999").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("Client Not Found"));
        assert!(body.contains("Go to Dashboard"));

        let (st_status, headers, js) = get_page("/static/js/core.js").await;
        assert_eq!(st_status, StatusCode::OK);
        let etag = headers.get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-cache");
        assert!(js.contains("UrUICore"));

        // Verify ETag revalidation returns 304 Not Modified
        let app = build_app(Arc::new(AppState::mock_only()));
        let res304 = app
            .oneshot(
                Request::builder()
                    .uri("/static/js/core.js")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res304.status(), StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn csrf_guard_rejects_cross_site_posts() {
        let app = build_app(Arc::new(AppState::mock_only()));
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header("sec-fetch-site", "cross-site")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=server&max_sim_backups=4"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn end_to_end_live_workflow_login_hydrate_mutate_expiry_and_logout() {
        use serde_json::json;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Deserialize)]
        struct ActionQ {
            a: String,
        }

        let expire_upstream = Arc::new(AtomicBool::new(false));
        let expire_flag = expire_upstream.clone();
        let recorded_actions: Arc<std::sync::Mutex<Vec<(String, HashMap<String, String>)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_ref = recorded_actions.clone();

        // Spawn fake UrBackup 2.5.39 server expecting form-urlencoded POST bodies
        let upstream = Router::new().route(
            "/x",
            post(move |Query(q): Query<ActionQ>, Form(body): Form<HashMap<String, String>>| {
                let recorded = recorded_ref.clone();
                let expire = expire_flag.clone();
                async move {
                    recorded.lock().unwrap().push((q.a.clone(), body.clone()));
                    if q.a == "salt" {
                        return axum::Json(json!({
                            "ses": "live_ses_init",
                            "salt": "livesalt",
                            "rnd": "livernd",
                            "pbkdf2_rounds": 100
                        }));
                    }
                    if q.a == "login" {
                        let expected = api::v2_5::auth::compute_login_hash(
                            "topsecret",
                            "livesalt",
                            "livernd",
                            Some(100),
                        );
                        let ok = body.get("password").map(|s| s.as_str()) == Some(expected.as_str());
                        return axum::Json(json!({ "success": ok, "ses": "live_ses_ok" }));
                    }
                    if expire.load(Ordering::SeqCst)
                        || body.get("ses").map(|s| s.as_str()) != Some("live_ses_ok")
                    {
                        return axum::Json(json!({ "error": 1 }));
                    }
                    match q.a.as_str() {
                        "status" => axum::Json(json!({
                            "status": [{
                                "id": 1, "name": "LiveCharon", "groupname": "Windows",
                                "ip": "100.64.0.14", "online": 1, "lastseen": 1766503140,
                                "lastbackup": 1766320200, "file_ok": 1, "image_disabled": 1,
                                "os_simple": "Windows", "os_version_string": "Win 11",
                                "client_version_string": "2.5.32"
                            }],
                            "admin": 1, "allow_add_client": 1, "remove_client": 1,
                            "server_identity": "#LIVEID", "server_pubkey": "LIVEPUBKEY"
                        })),
                        "progress" => axum::Json(json!({
                            "progress": [{
                                "id": 88, "clientid": 1, "name": "LiveCharon", "action": 1,
                                "pcdone": 42, "done_bytes": 500000000, "total_bytes": 1200000000,
                                "eta_ms": 180000, "details": "Users"
                            }],
                            "lastacts": []
                        })),
                        "usage" => axum::Json(json!({
                            "usage": [{"id": 1, "name": "LiveCharon", "files": 85813442969_i64, "images": 0, "used": 85813442969_i64}]
                        })),
                        "usagegraph" => axum::Json(json!({
                            "data": [{"xlabel": "Dec 22", "data": 78.0}, {"xlabel": "Dec 23", "data": 79.9}]
                        })),
                        "logs" => {
                            if body.contains_key("logid") {
                                axum::Json(json!({
                                    "log": {"id": 501, "data": "0-1000-Start\n2-1001-Live disk error\n"}
                                }))
                            } else {
                                axum::Json(json!({
                                    "logs": [{"id": 501, "clientid": 1, "name": "LiveCharon", "time": 1766493360, "errors": 1, "warnings": 0, "image": 0, "incremental": 1}]
                                }))
                            }
                        }
                        "backups" => {
                            if body.get("sa").map(|s| s.as_str()) == Some("files") {
                                axum::Json(json!({
                                    "files": [{"name": "live_docs", "dir": true, "size": 0, "lm": 1766400000}]
                                }))
                            } else {
                                axum::Json(json!({
                                    "backups": [{"id": 41, "backuptime": 1766320200, "incremental": 1, "archived": 0, "disable_delete": 1, "size_bytes": 571020000}],
                                    "backup_images": []
                                }))
                            }
                        }
                        _ => axum::Json(json!({ "ok": true })),
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let api = create_client_with_options(
            format!("http://{addr}"),
            ServerApiVersion::V2_5,
            ClientOptions::default(),
        );
        let state = Arc::new(AppState::configure(Some(api), 1800, true));
        let app = build_app(state);

        // 1. Unauthenticated request redirects to /login
        let r_unauth = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::SEE_OTHER);
        assert_eq!(r_unauth.headers().get(header::LOCATION).unwrap(), "/login");

        // 2. Wrong password returns 401
        let r_bad_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=wrong"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_login.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid login returns 303 + HttpOnly Secure cookie
        let r_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=topsecret"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::SEE_OTHER);
        let set_cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("; Secure"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // 4. Authenticated live views hydrate real upstream data
        let r_dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dash.status(), StatusCode::OK);
        let dash_html = String::from_utf8_lossy(
            &r_dash.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(dash_html.contains("LiveCharon"));
        assert!(dash_html.contains("LIVE"));
        assert!(dash_html.contains("Sign out"));

        let r_bkp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/clients/1?tab=backups")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bkp.status(), StatusCode::OK);
        let bkp_html = String::from_utf8_lossy(
            &r_bkp.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(bkp_html.contains("live_docs"));

        let r_log = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/logs/inspector?log=501&level=error")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_log.status(), StatusCode::OK);
        let log_html = String::from_utf8_lossy(
            &r_log.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(log_html.contains("Live disk error"));

        // 5. Live POST /settings saves to upstream and redirects to ?saved=ok
        let r_save = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie_pair)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=server&_target=&max_sim_backups=3"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_save.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_save.headers().get(header::LOCATION).unwrap(),
            "/settings?saved=ok"
        );

        // 6. Live GET /clients/1/download redirects to upstream UrBackup download URL
        let r_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/clients/1/download?backup=41&path=live_docs&zip=1")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dl.status(), StatusCode::TEMPORARY_REDIRECT);
        let dl_loc = r_dl.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        assert!(dl_loc.contains("a=download&clientid=1&backupid=41&path=live_docs&zip=1&ses=live_ses_ok"));

        // 7. Upstream SessionExpired evicts local session and redirects to /login
        expire_upstream.store(true, Ordering::SeqCst);
        let r_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_exp.status(), StatusCode::SEE_OTHER);
        assert_eq!(r_exp.headers().get(header::LOCATION).unwrap(), "/login");
        assert!(r_exp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
    }
}
