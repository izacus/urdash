
use crate::api::{
    self, BackupTriggerKind, RestoreTarget, SettingsScope, UrBackupApi,
};
use crate::config::IpNet;
use crate::diff::{
    compute_snapshot_diff_live, compute_snapshot_diff_mock, find_matching_log,
    find_target_and_base_snapshots, BackupDiffResult, DiffCache, DiffLimits,
};
use crate::mock::{encode_uri_component, sanitize_path, MockStore};
use crate::models::*;
use crate::session::{
    clear_session_cookie_header, extract_cookie, is_request_https, set_session_cookie_header,
    SessionStore, COOKIE_NAME,
};
use askama::Template;
use axum::{
    extract::{ConnectInfo, Form, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Router,
};
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub struct AppState {
    mock: MockStore,
    api: Option<Arc<dyn UrBackupApi>>,
    sessions: Arc<SessionStore>,
    diff_cache: DiffCache,
    server_tls: bool,
    trusted_proxies: Vec<IpNet>,
}

impl AppState {
    pub fn mock_only() -> Self {
        Self {
            mock: MockStore::demo_dataset(),
            api: None,
            sessions: Arc::new(SessionStore::new()),
            diff_cache: DiffCache::new(256),
            server_tls: false,
            trusted_proxies: Vec::new(),
        }
    }

    pub fn configure(
        api: Option<Arc<dyn UrBackupApi>>,
        idle_ttl_secs: u64,
        server_tls: bool,
    ) -> Self {
        Self::configure_with_sessions(
            api,
            Arc::new(SessionStore::with_idle_ttl(Duration::from_secs(idle_ttl_secs))),
            server_tls,
        )
    }

    pub fn configure_with_sessions(
        api: Option<Arc<dyn UrBackupApi>>,
        sessions: Arc<SessionStore>,
        server_tls: bool,
    ) -> Self {
        Self {
            mock: MockStore::demo_dataset(),
            api,
            sessions,
            diff_cache: DiffCache::new(256),
            server_tls,
            trusted_proxies: Vec::new(),
        }
    }

    pub fn with_trusted_proxies(mut self, proxies: Vec<IpNet>) -> Self {
        self.trusted_proxies = proxies;
        self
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
                crate::log_error!("render", "Template render error: {err}");
                (StatusCode::INTERNAL_SERVER_ERROR, "Internal server error").into_response()
            }
        }
    }
}

async fn security_headers(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    // Only trust X-Forwarded-Proto / X-Forwarded-Host when the TCP peer is in URDASH_TRUSTED_PROXIES.
    // Untrusted peers are still served normally (never 403'd), with forwarded headers stripped to prevent spoofing.
    let peer_trusted = if state.trusted_proxies.is_empty() {
        false
    } else {
        req.extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| state.trusted_proxies.iter().any(|net| net.contains(ci.0.ip())))
            .unwrap_or(false)
    };
    if !peer_trusted {
        if req.headers().contains_key("x-forwarded-proto")
            || req.headers().contains_key("x-forwarded-host")
        {
            let peer_ip = req
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ci| ci.0.ip());
            crate::log_debug!(
                "proxy",
                "Ignoring X-Forwarded-* headers from untrusted peer {:?}",
                peer_ip
            );
            req.headers_mut().remove("x-forwarded-proto");
            req.headers_mut().remove("x-forwarded-host");
        }
    }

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

pub struct ClientGroupSection {
    pub name: String,
    pub clients: Vec<Client>,
}

fn group_clients_for_table(clients: &[Client]) -> Vec<ClientGroupSection> {
    let mut sorted = clients.to_vec();
    sorted.sort_by(|a, b| {
        a.group
            .to_lowercase()
            .cmp(&b.group.to_lowercase())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    let mut sections: Vec<ClientGroupSection> = Vec::new();
    for c in sorted {
        if let Some(sec) = sections
            .iter_mut()
            .find(|s| s.name.eq_ignore_ascii_case(&c.group))
        {
            sec.clients.push(c);
        } else {
            sections.push(ClientGroupSection {
                name: c.group.clone(),
                clients: vec![c],
            });
        }
    }
    sections
}

pub const DASHBOARD_FLEET_LIMIT: usize = 20;

/// Selects up to `limit` clients for the Dashboard Fleet Status card, prioritizing
/// clients needing attention (failed/overdue/no-paths, then recent errors) and active
/// jobs ahead of healthy idle clients so 100+ client fleets stay fast and scannable.
pub fn select_dashboard_fleet(
    clients: &[Client],
    limit: usize,
) -> (Vec<ClientGroupSection>, usize, usize) {
    if clients.len() <= limit {
        let count = clients.len();
        return (group_clients_for_table(clients), count, 0);
    }

    let mut ranked: Vec<&Client> = clients.iter().collect();
    ranked.sort_by(|a, b| {
        let tier = |c: &Client| -> u8 {
            if (!c.file_ok && !c.file_disabled) || c.no_backup_paths {
                0
            } else if c.recent_errors > 0 {
                1
            } else if c.active_label.is_some() {
                2
            } else {
                3
            }
        };
        tier(a)
            .cmp(&tier(b))
            .then_with(|| a.group.to_lowercase().cmp(&b.group.to_lowercase()))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let selected: Vec<Client> = ranked.into_iter().take(limit).cloned().collect();
    let shown = selected.len();
    let hidden = clients.len().saturating_sub(shown);
    (group_clients_for_table(&selected), shown, hidden)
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
    notice_banner: String,
    active_jobs: &'a [ActiveJob],
    client_groups: Vec<ClientGroupSection>,
    fleet_shown_count: usize,
    fleet_hidden_count: usize,
    recent_activities: &'a [ActivityItem],
    storage_svg: String,
    trend_period_short: String,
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
    client_groups: Vec<ClientGroupSection>,
    clients: &'a [Client],
}

#[derive(Template)]
#[template(path = "add_client.html")]
struct AddClientTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    notice_banner: String,
    registered_client_name: String,
    registered_client_id: u64,
    win_installer_url: String,
    lin_installer_cmd: String,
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
    client_file_snapshots: Vec<BackupSnapshot>,
    client_image_snapshots: Vec<BackupSnapshot>,
    client_activities: Vec<ActivityItem>,
    client_logs: Vec<LogSummary>,
    selected_backup_id: u64,
    current_path: String,
    current_encoded_path: String,
    restore_banner: String,
    notice_banner: String,
    breadcrumbs: Vec<Breadcrumb>,
    files: Vec<FileEntry>,
    client_storage_svg: String,
    client_trend_period_long: String,
    setting_sections: Vec<SettingSection>,
    settings_load_error: bool,
}

#[derive(Template)]
#[template(path = "activities.html")]
struct ActivitiesTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    notice_banner: String,
    active_jobs: &'a [ActiveJob],
    activities: &'a [ActivityItem],
}

#[derive(Template)]
#[template(path = "activity_detail.html")]
struct ActivityDetailTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    activity: ActivityItem,
    activity_id: u64,
    client_id: u64,
    target_backup_id: Option<u64>,
    diff_loading: bool,
    diff_unavailable_reason: String,
    diff: Option<BackupDiffResult>,
    matched_log: Option<LogSummary>,
    active_level: String,
    log_lines: Vec<LogLine>,
}

#[derive(Template)]
#[template(path = "partials/activity_diff.html")]
struct ActivityDiffPartial {
    activity_id: u64,
    client_id: u64,
    diff_loading: bool,
    diff_unavailable_reason: String,
    diff: Option<BackupDiffResult>,
}

#[derive(Template)]
#[template(path = "logs.html")]
struct LogsTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    logs: &'a [LogSummary],
    total_logs: usize,
    page: usize,
    total_pages: usize,
    prev_page: usize,
    next_page: usize,
    range_start: usize,
    range_end: usize,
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
    notice_banner: String,
    total_file_human: String,
    total_image_human: String,
    client_rows: Vec<ClientStorageRow>,
    storage_svg: String,
    trend_period_long: String,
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
    settings_load_error: bool,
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

#[derive(Deserialize, Default)]
struct NoticeQuery {
    notice: Option<String>,
}

#[derive(Deserialize, Default)]
struct AddClientQuery {
    notice: Option<String>,
    client_id: Option<u64>,
    client_name: Option<String>,
    authkey: Option<String>,
}

#[derive(Deserialize)]
struct InstallerDownloadQuery {
    clientid: u64,
    authkey: String,
    os: String,
}

#[derive(Deserialize)]
struct ClientsQuery {
    bulk: Option<String>,
    count: Option<usize>,
    skipped: Option<usize>,
    btype: Option<String>,
    notice: Option<String>,
}

#[derive(Deserialize)]
struct ClientDetailQuery {
    tab: Option<String>,
    backup: Option<u64>,
    path: Option<String>,
    restore: Option<String>,
    restored_path: Option<String>,
    notice: Option<String>,
    saved: Option<String>,
}

#[derive(Deserialize)]
struct ClientBackupForm {
    backup_type: String,
    return_to: Option<String>,
}

#[derive(Deserialize)]
struct StopJobForm {
    client_id: u64,
    job_id: u64,
    return_to: Option<String>,
}

#[derive(Deserialize)]
struct DeleteBackupForm {
    is_image: Option<String>,
}

#[derive(Deserialize)]
struct AddClientForm {
    name: String,
}

#[derive(Deserialize)]
struct AddExtraClientForm {
    hostname: String,
}

#[derive(Deserialize)]
struct GroupNameForm {
    name: String,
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

#[derive(Deserialize, Default)]
struct ActivityDetailQuery {
    level: Option<String>,
}

#[derive(Deserialize, Default)]
struct ActivityDiffQuery {
    deep: Option<String>,
}

#[derive(Deserialize)]
struct LogsQuery {
    log: Option<u64>,
    level: Option<String>,
    page: Option<usize>,
}

#[derive(Deserialize)]
struct SettingsQuery {
    scope: Option<String>,
    target: Option<String>,
    saved: Option<String>,
    notice: Option<String>,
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
        r#"<svg viewBox="0 0 {width} {height}" role="img" aria-label="Storage usage trend from {min_v:.0} GB to {max_v:.0} GB" style="width:100%;height:auto;display:block">
  <title>Storage usage trend from {min_v:.0} GB to {max_v:.0} GB</title>
  <defs>
    <linearGradient id="{grad_id}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01"/>
    </linearGradient>
  </defs>
  <text x="2" y="{top_txt:.1}" fill="var(--text-muted)" font-size="11.5" font-weight="600" font-family="var(--font-mono)">{max_v:.0}G</text>
  <text x="2" y="{bot_txt:.1}" fill="var(--text-muted)" font-size="11.5" font-weight="600" font-family="var(--font-mono)">{min_v:.0}G</text>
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

fn trend_period_labels(points: &[StoragePoint]) -> (String, String) {
    let n = points.iter().filter(|p| p.gb.is_finite()).count();
    if n < 2 {
        (String::new(), String::new())
    } else {
        (format!("({n}d)"), format!("({n} Days)"))
    }
}

pub fn format_health_alerts(health: &api::ServerHealth) -> Vec<String> {
    let max_path = health.max_path_str.trim();
    let sys_err = health.system_err.trim();
    let mut alerts = Vec::new();
    if health.dir_error {
        let msg = match (max_path.is_empty(), sys_err.is_empty()) {
            (false, false) => format!("Backup storage directory check failed {max_path}: {sys_err}"),
            (true, false) => format!("Backup storage directory check failed: {sys_err}"),
            (false, true) => format!("Backup storage directory check failed {max_path}"),
            (true, true) => {
                "UrBackup server reported a backup storage directory error (dir_error).".into()
            }
        };
        alerts.push(msg);
    } else {
        match (max_path.is_empty(), sys_err.is_empty()) {
            (false, false) => alerts.push(format!("Backup path warning {max_path}: {sys_err}")),
            (false, true) => alerts.push(format!("UrBackup path length warning: {max_path}")),
            (true, false) => alerts.push(sys_err.to_string()),
            (true, true) => {}
        }
    }
    alerts
}

fn format_image_format_label(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "vhdz" => "VHDZ".into(),
        "vhd" => "VHD".into(),
        "vhdxz" => "VHDXZ".into(),
        "vhdx" => "VHDX".into(),
        "cowraw" => "RAW COW".into(),
        "" | "default" => "Default".into(),
        other => other.to_ascii_uppercase(),
    }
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

fn safe_return_path(raw: Option<&str>, fallback: &str) -> String {
    match raw {
        // Require visible ASCII (0x21..=0x7E) so axum::Redirect::to(HeaderValue::try_from) can never panic
        Some(s)
            if s.starts_with('/')
                && !s.starts_with("//")
                && !s.contains('\\')
                && s.len() <= 512
                && s.bytes().all(|b| (0x21..=0x7E).contains(&b)) =>
        {
            s.to_string()
        }
        _ => fallback.to_string(),
    }
}

fn append_query_param(base: &str, key: &str, value: &str) -> String {
    let (without_frag, frag) = match base.split_once('#') {
        Some((before, f)) => (before, Some(f)),
        None => (base, None),
    };
    let (path, existing_qs) = match without_frag.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (without_frag, None),
    };
    let mut pairs: Vec<String> = existing_qs
        .unwrap_or("")
        .split('&')
        .filter(|p| !p.is_empty())
        .filter(|p| p.split('=').next().unwrap_or("") != key)
        .map(String::from)
        .collect();
    pairs.push(format!("{key}={}", encode_uri_component(value)));
    let mut out = format!("{path}?{}", pairs.join("&"));
    if let Some(f) = frag {
        out.push('#');
        out.push_str(f);
    }
    out
}

fn percent_decode_form(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn validate_short_label(raw: &str, max_len: usize) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed.chars().any(|c| c.is_control())
    {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn notice_text(code: Option<&str>) -> String {
    match code {
        Some("backup_ok") => "Backup started on UrBackup server.".into(),
        Some("backup_mock") => "Mock mode: Backup simulated. Set URDASH_URBACKUP_URL to trigger on a live server.".into(),
        Some("backup_err") => "Failed to start backup on UrBackup server.".into(),
        Some("stop_ok") => "Stop request sent to UrBackup server.".into(),
        Some("stop_mock") => "Mock mode: Stop request simulated. Set URDASH_URBACKUP_URL to stop jobs on a live server.".into(),
        Some("stop_err") => "Failed to stop job on UrBackup server.".into(),
        Some("add_ok") => "Client registered on UrBackup server.".into(),
        Some("add_exists") => "A client with that name already exists on the UrBackup server.".into(),
        Some("add_mock") => "Mock mode: Client registration simulated. Set URDASH_URBACKUP_URL to add clients on a live server.".into(),
        Some("add_err") => "Failed to register client on UrBackup server.".into(),
        Some("extra_ok") => "Discovery target added on UrBackup server.".into(),
        Some("extra_mock") => "Mock mode: Discovery target simulated. Set URDASH_URBACKUP_URL to add targets on a live server.".into(),
        Some("extra_err") => "Failed to add discovery target on UrBackup server.".into(),
        Some("delete_ok") => "Backup snapshot marked for deletion on UrBackup server.".into(),
        Some("delete_mock") => "Mock mode: Backup deletion simulated. Set URDASH_URBACKUP_URL to delete snapshots on a live server.".into(),
        Some("delete_err") => "Failed to delete backup snapshot on UrBackup server.".into(),
        Some("recalc_ok") => "Storage statistics recalculation queued on UrBackup server.".into(),
        Some("recalc_mock") => "Mock mode: Storage recalculation simulated. Set URDASH_URBACKUP_URL to run on a live server.".into(),
        Some("recalc_err") => "Failed to trigger statistics recalculation on UrBackup server.".into(),
        Some("group_ok") => "Client group created on UrBackup server.".into(),
        Some("group_mock") => "Mock mode: Group creation simulated. Set URDASH_URBACKUP_URL to create groups on a live server.".into(),
        Some("group_err") => "Failed to create client group on UrBackup server.".into(),
        Some("group_del_ok") => "Client group deleted on UrBackup server.".into(),
        Some("group_del_mock") => "Mock mode: Group deletion simulated. Set URDASH_URBACKUP_URL to delete groups on a live server.".into(),
        Some("group_del_err") => "Failed to delete client group on UrBackup server.".into(),
        Some("auth") => "Sign in at /login first to perform actions on the live UrBackup server.".into(),
        _ => String::new(),
    }
}

fn json_scalar_to_string(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        serde_json::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn format_setting_value(raw: String, kind: &str) -> String {
    match kind {
        "list" | "dir_list" => api::v2_5::dto::split_semicolon_patterns(&raw).join("\n"),
        "bool" => {
            if matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            ) {
                "true".into()
            } else {
                "false".into()
            }
        }
        "bool_inverted" => {
            // UrBackup stores `no_images` / `no_file_backups` as true=disabled, false=enabled.
            // Invert so the UI renders positive "Enable ..." checkboxes.
            let is_disabled = matches!(
                raw.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
            if is_disabled {
                "false".into()
            } else {
                "true".into()
            }
        }
        _ => raw,
    }
}

fn clear_mock_setting_defaults(
    fields: &mut [SettingField],
    inherited_label: &str,
    default_source: &str,
    default_use_code: u8,
) {
    for f in fields {
        f.value.clear();
        f.inherited_value.clear();
        f.inherited_label = inherited_label.into();
        f.source = default_source.into();
        f.source_label = inherited_label.into();
        f.is_overridden = false;
        f.use_code = default_use_code;
    }
}

fn merge_list_sources(parts: &[Option<String>]) -> String {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut merged: Vec<String> = Vec::new();
    for part in parts.iter().flatten() {
        for tok in api::v2_5::dto::split_semicolon_patterns(part) {
            if seen.insert(tok.clone()) {
                merged.push(tok);
            }
        }
    }
    merged.join("\n")
}

fn ensure_select_option(field: &mut SettingField) {
    if field.kind == "select"
        && !field.value.is_empty()
        && !field.options.iter().any(|(v, _)| v == &field.value)
    {
        field
            .options
            .push((field.value.clone(), field.value.clone()));
    }
}

fn apply_live_settings(
    mut fields: Vec<SettingField>,
    live_map: &serde_json::Map<String, serde_json::Value>,
    scope_label: &str,
    scope_kind: &str,
) -> Vec<SettingField> {
    if live_map.is_empty() {
        return fields;
    }
    for f in &mut fields {
        let Some(v) = live_map.get(&f.key) else {
            continue;
        };
        if let Some(obj) = v.as_object() {
            // UrBackup 2.5.x returns backup/client settings as nested objects:
            // { "value": "...", "use": bitmask, "value_group": "...", "value_client": "..." }
            // Bitmask (server_settings.h):
            //   1 = c_use_group (inherited from parent)
            //   2 = c_use_value (overridden on this scope)
            //   4 = c_use_value_client (configured on client)
            //   3/5/6/7 = merged list combinations; 0 or -1 = undefined (treat as inherited).
            let raw_use = obj.get("use").and_then(|u| {
                u.as_i64()
                    .or_else(|| u.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
            });
            let valid_code = raw_use.filter(|c| (1..=7).contains(c));
            let val_own = obj.get("value").and_then(json_scalar_to_string);
            let val_group = obj.get("value_group").and_then(json_scalar_to_string);
            let val_client = obj.get("value_client").and_then(json_scalar_to_string);

            if let Some(vg) = val_group.clone() {
                f.inherited_value = format_setting_value(vg, &f.kind);
            }

            if let Some(code) = valid_code {
                f.use_code = code as u8;
                let use_grp = (code & 1) != 0;
                let use_val = (code & 2) != 0;
                let use_cli = (code & 4) != 0;
                let active_bits = (use_val as u8) + (use_grp as u8) + (use_cli as u8);

                if (f.kind == "list" || f.kind == "dir_list") && active_bits > 1 {
                    let mut sources: Vec<Option<String>> = Vec::new();
                    if use_grp {
                        sources.push(val_group.clone());
                    }
                    if use_val {
                        sources.push(val_own.clone());
                    }
                    if use_cli {
                        sources.push(val_client.clone());
                    }
                    f.value = merge_list_sources(&sources);
                } else {
                    let effective = if use_val {
                        val_own
                    } else if use_cli {
                        val_client.or(val_group)
                    } else if use_grp {
                        val_group
                    } else {
                        val_group.or(val_own)
                    };
                    if let Some(raw) = effective {
                        f.value = format_setting_value(raw, &f.kind);
                    }
                }

                if use_val && (use_grp || use_cli) {
                    // Merged bitmask (3, 6, 7): keep disabled until explicitly overridden to avoid
                    // baking parent/client entries into settings.value on an unrelated Save.
                    f.is_overridden = false;
                    f.source = scope_kind.into();
                    f.source_label = format!("Merged on {scope_label}");
                } else if use_val {
                    f.is_overridden = true;
                    f.source = scope_kind.into();
                    f.source_label = format!("Overridden on {scope_label}");
                } else if use_cli {
                    // Client-configured (4 or 5): keep disabled until explicitly overridden to use=2.
                    f.is_overridden = false;
                    f.source = "client".into();
                    f.source_label = "Configured on client".into();
                } else if use_grp {
                    f.is_overridden = false;
                    f.source_label = f.inherited_label.clone();
                }
            } else if raw_use.is_some() {
                // use == 0 or -1 (c_use_undefined): treat cleanly as inherited, never as bitmask -1!
                f.use_code = 1;
                f.is_overridden = false;
                f.source_label = f.inherited_label.clone();
                let effective = val_group
                    .filter(|s| !s.is_empty())
                    .or(val_own);
                if let Some(raw) = effective {
                    f.value = format_setting_value(raw, &f.kind);
                }
            } else if let Some(raw) = val_own.or(val_group) {
                f.value = format_setting_value(raw, &f.kind);
            }
        } else if let Some(rendered) = json_scalar_to_string(v) {
            f.value = format_setting_value(rendered, &f.kind);
            // Check UrBackup *_use flag if present (only valid 1..=7 bitmasks!)
            let use_key = format!("{}_use", f.key);
            if let Some(use_val) = live_map.get(&use_key) {
                let valid = use_val
                    .as_i64()
                    .or_else(|| use_val.as_str().and_then(|s| s.trim().parse::<i64>().ok()))
                    .filter(|c| (1..=7).contains(c));
                if let Some(c) = valid {
                    f.use_code = c as u8;
                }
                let overridden = matches!(valid, Some(c) if (c & 2) != 0)
                    || matches!(use_val, serde_json::Value::Bool(true));
                f.is_overridden = overridden;
                if overridden {
                    f.source = scope_kind.into();
                    f.source_label = format!("Overridden on {scope_label}");
                }
            }
        }
        ensure_select_option(f);
    }
    fields
}

fn parse_quota_bytes(raw: &str) -> Option<u64> {
    let s = raw.trim().to_ascii_uppercase();
    if s.is_empty() || s == "0" || s.ends_with('%') {
        return None;
    }
    let split_idx = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let num: f64 = s[..split_idx].trim().parse().ok()?;
    if !num.is_finite() || num <= 0.0 {
        return None;
    }
    let unit = s[split_idx..].trim();
    let mult: f64 = match unit {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "P" | "PB" | "PIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let bytes_f = num * mult;
    if !bytes_f.is_finite() || bytes_f <= 0.0 || bytes_f >= (i64::MAX as f64) {
        return None;
    }
    Some(bytes_f as u64)
}

fn format_quota_label(raw: &str) -> String {
    let s = raw.trim();
    if s.is_empty() || s == "0" {
        return "Unlimited".into();
    }
    if s.ends_with('%') {
        return format!("{s} of disk");
    }
    if let Some(bytes) = parse_quota_bytes(s) {
        let formatted = api::v2_5::dto::format_bytes(bytes as i64);
        return formatted.replace(".00 ", " ");
    }
    s.to_string()
}

fn is_internal_upstream_host(host: &str) -> bool {
    let bare = host
        .trim()
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or(host)
        .split(':')
        .next()
        .unwrap_or(host)
        .to_ascii_lowercase();
    matches!(
        bare.as_str(),
        "" | "localhost" | "127.0.0.1" | "::1" | "0.0.0.0" | "host.docker.internal"
    ) || !bare.contains('.')
}

fn display_server_host(headers: &HeaderMap, api_base_url: &str) -> String {
    let req_host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()));

    if let Some(h) = req_host {
        return h.to_string();
    }

    let upstream_host = api_base_url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("");
    if !is_internal_upstream_host(upstream_host) {
        return upstream_host.to_string();
    }
    "UrBackup Server".into()
}

struct LiveContext {
    store: MockStore,
    live: Option<(Arc<dyn UrBackupApi>, String)>,
    server_settings_map: Option<serde_json::Map<String, serde_json::Value>>,
}

/// Returns the error count from a client's most recent backup log.
/// If the latest backup succeeded with 0 errors, older resolved errors are ignored.
pub fn latest_backup_errors(logs: &[LogSummary], client_id: u64) -> u32 {
    logs.iter()
        .filter(|l| l.client_id == client_id)
        .max_by_key(|l| (l.backup_ts.unwrap_or(0), l.id))
        .map(|l| l.errors)
        .unwrap_or(0)
}

async fn resolve_context(state: &Arc<AppState>, headers: &HeaderMap) -> Result<LiveContext, Response> {
    let Some(api) = &state.api else {
        return Ok(LiveContext {
            store: state.mock.clone(),
            live: None,
            server_settings_map: None,
        });
    };

    let secure = is_request_https(headers, state.server_tls);
    let Some(cookie_id) = extract_cookie(headers, COOKIE_NAME) else {
        crate::log_debug!(
            "auth",
            "No '{COOKIE_NAME}' cookie on request (https={secure}); redirecting to /login"
        );
        return Err(Redirect::to("/login").into_response());
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        crate::log_debug!(
            "auth",
            "Session cookie not found or expired in store (https={secure}); redirecting to /login"
        );
        let mut res = Redirect::to("/login").into_response();
        res.headers_mut()
            .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
        return Err(res);
    };

    let (
        status_res,
        status_check_res,
        progress_res,
        usage_res,
        graph_res,
        logs_res,
        settings_res,
        nav_res,
        detected_version,
    ) = tokio::join!(
        api.status(&session.ses),
        api.status_check(&session.ses),
        api.progress(&session.ses),
        api.usage(&session.ses),
        api.usage_graph(&session.ses, "day", None),
        api.logs(&session.ses, None),
        api.get_settings(&session.ses, &SettingsScope::Server),
        api.settings_nav(&session.ses),
        api.server_version(),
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
            crate::log_error!("web", "Upstream status hydration failed: {err}");
            return Err((
                StatusCode::BAD_GATEWAY,
                format!("Upstream UrBackup error: {err}"),
            )
                .into_response());
        }
    };

    let (active_jobs, mut activities) = progress_res.unwrap_or_default();
    let usage_rows = usage_res.unwrap_or_default();
    let storage_series_day = graph_res.unwrap_or_default();
    let mut logs = logs_res.unwrap_or_default();

    let total_bytes: u64 = usage_rows
        .iter()
        .map(|u| u.total_bytes.max(0) as u64)
        .sum();
    let total_gb = total_bytes as f64 / (1024.0 * 1024.0 * 1024.0);

    let mut clients = status.clients;
    // Resolve client_id on live logs & activities (UrBackup omits clientid in some payloads)
    for l in &mut logs {
        if l.client_id == 0 {
            if let Some(c) = clients.iter().find(|c| c.name == l.client_name) {
                l.client_id = c.id;
            }
        }
    }
    for a in &mut activities {
        if a.client_id == 0 {
            if let Some(c) = clients.iter().find(|c| c.name == a.client_name) {
                a.client_id = c.id;
            }
        }
    }

    for c in &mut clients {
        if let Some(u) = usage_rows
            .iter()
            .find(|u| (u.client_id != 0 && u.client_id == c.id) || u.name == c.name)
        {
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
            c.active_label = Some(if job.indexing {
                format!("{} · Indexing…", job.action)
            } else {
                format!("{} · {}%", job.action, job.percent)
            });
        }
        c.recent_errors = latest_backup_errors(&logs, c.id);
    }

    let host = display_server_host(headers, api.base_url());

    let server_settings_map = settings_res.unwrap_or_default();
    let get_str = |k: &str| -> String {
        server_settings_map
            .get(k)
            .map(|v| match v {
                serde_json::Value::String(s) => s.trim().to_string(),
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => b.to_string(),
                _ => String::new(),
            })
            .unwrap_or_default()
    };
    let storage_path = {
        let p = get_str("backupfolder");
        if p.is_empty() { "/backups".into() } else { p }
    };
    let raw_quota = get_str("global_soft_fs_quota");
    let quota_human = format_quota_label(&raw_quota);
    let used_pct = parse_quota_bytes(&raw_quota)
        .filter(|&qb| qb > 0)
        .map(|qb| ((total_bytes as f64 / qb as f64) * 1000.0).round() / 10.0)
        .unwrap_or(0.0);
    let max_concurrent = get_str("max_sim_backups").parse::<u32>().unwrap_or(2);
    let cleanup_window = {
        let w = get_str("cleanup_window");
        if w.is_empty() { "Configured on server".into() } else { w }
    };

    let parse_bool_setting = |k: &str| -> Option<bool> {
        let raw = get_str(k);
        if raw.is_empty() {
            return None;
        }
        Some(matches!(
            raw.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ))
    };
    let image_backups_disabled = parse_bool_setting("no_images")
        .unwrap_or_else(|| !clients.is_empty() && clients.iter().all(|c| c.image_disabled));
    let file_backups_disabled = parse_bool_setting("no_file_backups").unwrap_or(false);
    let image_file_format = format_image_format_label(&get_str("image_file_format"));

    let health_alerts = match status_check_res {
        Ok(health) => format_health_alerts(&health),
        Err(_) => Vec::new(),
    };

    let server_version = detected_version.unwrap_or_else(|| api.version().as_str().into());
    let overview = ServerOverview {
        server_version,
        server_host: host,
        server_identity: status.server_identity,
        server_pubkey_short: status.server_pubkey.chars().take(36).collect(),
        storage_path,
        quota_human,
        used_human: format!("{total_gb:.1} GB"),
        used_pct,
        max_concurrent,
        cleanup_window,
        file_backups_disabled,
        image_backups_disabled,
        image_file_format,
        health_alerts,
        mock_mode: false,
    };

    let nav = nav_res.unwrap_or_default();
    if !nav.client_overrides.is_empty() {
        for c in &mut clients {
            if let Some(&ovr) = nav.client_overrides.get(&c.id) {
                c.has_overrides = ovr;
            }
        }
    }

    // Build real UrBackup groups from navitems (includes empty groups with real positive IDs,
    // excludes synthetic "Default" which is group 0 = Server Defaults).
    let live_groups: Vec<GroupInfo> = if !nav.groups.is_empty() {
        nav.groups
            .into_iter()
            .map(|(gid, name)| {
                let members = clients
                    .iter()
                    .filter(|c| c.group == name)
                    .map(|c| c.name.clone())
                    .collect();
                GroupInfo {
                    id: gid,
                    name,
                    members,
                    description: String::new(),
                    overrides_count: None,
                }
            })
            .collect()
    } else {
        status
            .groups
            .into_iter()
            .filter(|g| !g.name.eq_ignore_ascii_case("default"))
            .collect()
    };

    let store = MockStore {
        overview,
        clients,
        active_jobs,
        activities,
        snapshots: Vec::new(),
        logs,
        storage_series_day,
        groups: live_groups,
        server_settings: state.mock.server_settings.clone(),
    };

    Ok(LiveContext {
        store,
        live: Some((api.clone(), session.ses)),
        server_settings_map: if server_settings_map.is_empty() {
            None
        } else {
            Some(server_settings_map)
        },
    })
}

async fn dashboard(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<NoticeQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let problem_clients: Vec<&str> = store
        .clients
        .iter()
        .filter(|c| (!c.file_ok && !c.file_disabled) || c.no_backup_paths)
        .map(|c| c.name.as_str())
        .collect();
    let failed_or_delayed_count = problem_clients.len();
    let health_summary = if problem_clients.is_empty() {
        "Everything is OK".into()
    } else {
        format!("Needs attention: {}", problem_clients.join(", "))
    };

    let recent_errors_7d: u32 = store
        .clients
        .iter()
        .map(|c| latest_backup_errors(&store.logs, c.id))
        .sum();
    let recent_end = store.activities.len().min(6);
    let (trend_start_label, _, trend_end_label) = trend_labels(&store.storage_series_day);
    let (trend_period_short, _) = trend_period_labels(&store.storage_series_day);
    let (client_groups, fleet_shown_count, fleet_hidden_count) =
        select_dashboard_fleet(&store.clients, DASHBOARD_FLEET_LIMIT);

    HtmlTemplate(DashboardTemplate {
        active_nav: "dashboard",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        failed_or_delayed_count,
        health_summary,
        recent_errors_7d,
        clamped_used_pct: store.overview.used_pct.clamp(0.0, 100.0),
        notice_banner: notice_text(q.notice.as_deref()),
        active_jobs: &store.active_jobs,
        client_groups,
        fleet_shown_count,
        fleet_hidden_count,
        recent_activities: &store.activities[..recent_end],
        storage_svg: render_storage_svg(&store.storage_series_day, 130.0, "dashAreaGrad"),
        trend_period_short,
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
            "Mock mode: {label} simulated for {count} client(s){skipped_note}. Set URDASH_URBACKUP_URL to trigger on a live server."
        ),
        Some("auth") => "Sign in at /login first to trigger backups on the live UrBackup server.".into(),
        Some("err") => "One or more backup triggers failed on the UrBackup server.".into(),
        _ => notice_text(q.notice.as_deref()),
    };

    let client_groups = group_clients_for_table(&store.clients);

    HtmlTemplate(ClientsTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        bulk_banner,
        client_groups,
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
        let k = percent_decode_form(parts.next().unwrap_or(""));
        let v = percent_decode_form(parts.next().unwrap_or(""));
        if k == "client_ids" {
            if let Ok(cid) = v.parse::<u64>() {
                if !client_ids.contains(&cid) {
                    client_ids.push(cid);
                }
            }
        } else if k == "backup_type" {
            backup_type = v;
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

    let Some(api) = &state.api else {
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
    // Validate eligibility against live UrBackup status + active jobs (never state.mock)
    let (status_res, progress_res) = tokio::join!(
        api.status(&session.ses),
        api.progress(&session.ses),
    );
    let status = match status_res {
        Ok(s) => s,
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            return res;
        }
        Err(_) => {
            return Redirect::to(&format!("/clients?bulk=err&btype={backup_type}&count=0&skipped=0"))
                .into_response();
        }
    };
    let (active_jobs, _) = progress_res.unwrap_or_default();
    let mut eligible: Vec<u64> = Vec::new();
    let mut skipped: usize = 0;
    for cid in &client_ids {
        match status.clients.iter().find(|c| c.id == *cid) {
            Some(c) if c.online && !active_jobs.iter().any(|j| j.client_id == *cid) => {
                eligible.push(*cid);
            }
            Some(_) => skipped += 1,
            None => {}
        }
    }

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

async fn client_backup_post(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Form(form): Form<ClientBackupForm>,
) -> Response {
    let kind = match form.backup_type.as_str() {
        "incr_file" => BackupTriggerKind::IncrFile,
        "full_file" => BackupTriggerKind::FullFile,
        "incr_image" => BackupTriggerKind::IncrImage,
        "full_image" => BackupTriggerKind::FullImage,
        _ => return (StatusCode::BAD_REQUEST, "Invalid backup_type").into_response(),
    };
    let ret = safe_return_path(form.return_to.as_deref(), &format!("/clients/{id}"));

    let Some(api) = &state.api else {
        return Redirect::to(&append_query_param(&ret, "notice", "backup_mock")).into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to(&append_query_param(&ret, "notice", "auth")).into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to(&append_query_param(&ret, "notice", "auth")).into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.start_backup(&session.ses, id, kind).await {
        Ok(()) => Redirect::to(&append_query_param(&ret, "notice", "backup_ok")).into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to(&append_query_param(&ret, "notice", "backup_err")).into_response(),
    }
}

async fn activities_stop_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<StopJobForm>,
) -> Response {
    let ret = safe_return_path(form.return_to.as_deref(), "/activities");
    let Some(api) = &state.api else {
        return Redirect::to(&append_query_param(&ret, "notice", "stop_mock")).into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to(&append_query_param(&ret, "notice", "auth")).into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to(&append_query_param(&ret, "notice", "auth")).into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.stop_backup(&session.ses, form.client_id, form.job_id).await {
        Ok(()) => Redirect::to(&append_query_param(&ret, "notice", "stop_ok")).into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to(&append_query_param(&ret, "notice", "stop_err")).into_response(),
    }
}

async fn add_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<AddClientQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let scheme = if is_request_https(&headers, state.server_tls) {
        "https"
    } else {
        "http"
    };

    let mut registered_client_name = String::new();
    let mut registered_client_id = 0u64;
    let mut win_installer_url = String::new();
    let mut lin_installer_cmd = String::new();

    if let (Some(cid), Some(raw_key)) = (q.client_id.filter(|&id| id > 0), q.authkey.as_deref()) {
        if let Some(key) = validate_short_label(raw_key, 128) {
            registered_client_id = cid;
            registered_client_name = q
                .client_name
                .as_deref()
                .and_then(|n| validate_short_label(n, 128))
                .unwrap_or_else(|| format!("Client #{cid}"));
            let enc_key = encode_uri_component(&key);
            let host = &store.overview.server_host;
            win_installer_url = format!(
                "{scheme}://{host}/clients/installer?clientid={cid}&authkey={enc_key}&os=windows"
            );
            let lin_url = format!(
                "{scheme}://{host}/clients/installer?clientid={cid}&authkey={enc_key}&os=linux"
            );
            let sh_safe_url = lin_url.replace('\'', "'\\''");
            lin_installer_cmd =
                format!("TF=$(mktemp) && wget '{sh_safe_url}' -O \"$TF\" && sudo sh \"$TF\"; rm -f \"$TF\"");
        }
    }

    HtmlTemplate(AddClientTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        notice_banner: notice_text(q.notice.as_deref()),
        registered_client_name,
        registered_client_id,
        win_installer_url,
        lin_installer_cmd,
    })
    .into_response()
}

async fn add_client_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AddClientForm>,
) -> Response {
    let Some(name) = validate_short_label(&form.name, 128) else {
        return (StatusCode::BAD_REQUEST, "Invalid client name").into_response();
    };
    let Some(api) = &state.api else {
        return Redirect::to(&format!(
            "/clients/add?notice=add_mock&client_id=99&client_name={}&authkey=MOCK_DEMO_AUTHKEY",
            encode_uri_component(&name)
        ))
        .into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to("/clients/add?notice=auth").into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to("/clients/add?notice=auth").into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.add_client(&session.ses, &name).await {
        Ok(added) if added.already_exists => {
            Redirect::to("/clients/add?notice=add_exists").into_response()
        }
        Ok(added) => {
            if added.client_id > 0 && !added.authkey.is_empty() {
                Redirect::to(&format!(
                    "/clients/add?notice=add_ok&client_id={}&client_name={}&authkey={}",
                    added.client_id,
                    encode_uri_component(&added.client_name),
                    encode_uri_component(&added.authkey),
                ))
                .into_response()
            } else {
                Redirect::to("/clients/add?notice=add_ok").into_response()
            }
        }
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to("/clients/add?notice=add_err").into_response(),
    }
}

async fn client_installer_get(
    State(state): State<Arc<AppState>>,
    Query(q): Query<InstallerDownloadQuery>,
) -> Response {
    if q.clientid == 0 {
        return (StatusCode::BAD_REQUEST, "Invalid clientid").into_response();
    }
    let Some(authkey) = validate_short_label(&q.authkey, 128) else {
        return (StatusCode::BAD_REQUEST, "Invalid authkey").into_response();
    };
    let os = match q.os.trim().to_ascii_lowercase().as_str() {
        "windows" => "windows",
        "linux" => "linux",
        _ => return (StatusCode::BAD_REQUEST, "Unsupported os (expected windows or linux)").into_response(),
    };

    let Some(api) = &state.api else {
        let (ct, filename, body) = if os == "windows" {
            (
                "application/octet-stream",
                format!("UrBackup_Client_{}.exe", q.clientid),
                format!("UrDash mock Windows installer for clientid={}\n", q.clientid),
            )
        } else {
            (
                "application/x-sh",
                format!("UrBackup_Client_{}.sh", q.clientid),
                format!("#!/bin/sh\necho 'UrDash mock Linux installer for clientid={}'\n", q.clientid),
            )
        };
        return (
            [
                (header::CONTENT_TYPE, ct.to_string()),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}\""),
                ),
            ],
            body,
        )
            .into_response();
    };

    match api.download_client_installer(q.clientid, &authkey, os).await {
        Ok((ct, filename, bytes)) => (
            [
                (header::CONTENT_TYPE, ct),
                (
                    header::CONTENT_DISPOSITION,
                    format!("attachment; filename=\"{filename}\""),
                ),
            ],
            bytes,
        )
            .into_response(),
        Err(err) => {
            crate::log_error!(
                "download",
                "Client installer download failed (clientid={}, os={os}): {err}",
                q.clientid
            );
            (StatusCode::BAD_GATEWAY, format!("Installer download failed: {err}")).into_response()
        }
    }
}

async fn add_extra_client_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<AddExtraClientForm>,
) -> Response {
    let Some(host) = validate_short_label(&form.hostname, 253) else {
        return (StatusCode::BAD_REQUEST, "Invalid hostname or IP").into_response();
    };
    let Some(api) = &state.api else {
        return Redirect::to("/clients/add?notice=extra_mock").into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to("/clients/add?notice=auth").into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to("/clients/add?notice=auth").into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.add_extra_client(&session.ses, &host).await {
        Ok(()) => Redirect::to("/clients/add?notice=extra_ok").into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to("/clients/add?notice=extra_err").into_response(),
    }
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

    let all_snapshots: Vec<BackupSnapshot> = if let Some((api, ses)) = &ctx.live {
        api.client_backups(ses, id).await.unwrap_or_default()
    } else {
        store
            .snapshots
            .iter()
            .filter(|s| s.client_id == id)
            .cloned()
            .collect()
    };
    let (client_image_snapshots, client_file_snapshots): (Vec<BackupSnapshot>, Vec<BackupSnapshot>) =
        all_snapshots.into_iter().partition(|s| s.kind == "image");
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

    // Validate requested backup ID belongs to this client's file snapshots (prevents cross-client IDOR)
    let selected_backup_id = q
        .backup
        .filter(|bid| client_file_snapshots.iter().any(|s| s.id == *bid))
        .or_else(|| client_file_snapshots.first().map(|s| s.id))
        .unwrap_or(0);
    let last_backup_size = client_file_snapshots
        .first()
        .or_else(|| client_image_snapshots.first())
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
            "Mock mode: Restore to original destination simulated on {} for snapshot #{selected_backup_id} (/{restored_display}). Set URDASH_URBACKUP_URL to push real restores.",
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
        store.files_for_snapshot(client, selected_backup_id, &clean_path)
    };
    let client_series = if let Some((api, ses)) = &ctx.live {
        api.usage_graph(ses, "day", Some(id))
            .await
            .unwrap_or_default()
    } else {
        store.client_storage_series(client)
    };
    let (_, client_trend_period_long) = trend_period_labels(&client_series);
    let client_storage_svg = render_storage_svg(&client_series, 170.0, "clientAreaGrad");
    let mut client_fields = store.effective_settings_for(client);
    let mut settings_load_error = false;
    if active_tab == "settings" {
        if let Some((api, ses)) = &ctx.live {
            let (inh_label, inh_src) =
                if !client.group.is_empty() && !client.group.eq_ignore_ascii_case("default") {
                    (format!("Inherited from {}", client.group), "group")
                } else {
                    ("Inherited from Server".to_string(), "server")
                };
            clear_mock_setting_defaults(&mut client_fields, &inh_label, inh_src, 1);
            match api.get_settings(ses, &SettingsScope::Client(id)).await {
                Ok(live_map) if !live_map.is_empty() => {
                    client_fields =
                        apply_live_settings(client_fields, &live_map, &client.name, "client");
                }
                Ok(_) => {
                    settings_load_error = true;
                    crate::log_warn!(
                        "settings",
                        "Upstream returned empty client settings map (client_id={id}); disabling Save"
                    );
                }
                Err(err) => {
                    settings_load_error = true;
                    crate::log_warn!(
                        "settings",
                        "Failed to load live client settings (client_id={id}): {err}"
                    );
                }
            }
        }
    }
    let setting_sections = group_settings_by_category(client_fields);
    let notice_banner = match q.saved.as_deref() {
        Some("ok") => "Client settings saved to UrBackup server.".into(),
        Some("mock") => "Mock mode is read-only — set URDASH_URBACKUP_URL to save changes to a live UrBackup server.".into(),
        Some("auth") => "Sign in at /login first to save settings to the live UrBackup server.".into(),
        Some("err") => "Failed to save client settings to UrBackup server.".into(),
        _ => notice_text(q.notice.as_deref()),
    };

    HtmlTemplate(ClientDetailTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        client,
        client_active_job,
        last_backup_size,
        active_tab,
        client_file_snapshots,
        client_image_snapshots,
        client_activities,
        client_logs,
        selected_backup_id,
        current_path: clean_path,
        current_encoded_path,
        restore_banner,
        notice_banner,
        breadcrumbs,
        files,
        client_storage_svg,
        client_trend_period_long,
        setting_sections,
        settings_load_error,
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
    let clean_path = sanitize_path(form.path.as_deref().unwrap_or(""));
    let enc_path = encode_uri_component(&clean_path);
    let clean_return = sanitize_path(form.return_path.as_deref().unwrap_or(""));
    let enc_return = encode_uri_component(&clean_return);
    let mode = form.mode.as_deref().unwrap_or("original");

    let return_param = if enc_return.is_empty() {
        String::new()
    } else {
        format!("&path={enc_return}")
    };
    let redirect_base = format!(
        "/clients/{id}?tab=backups&backup={}{return_param}&restored_path={enc_path}&restore=",
        form.backup_id
    );

    if let Some(api) = &state.api {
        let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
            return Redirect::to(&format!("{redirect_base}auth")).into_response();
        };
        let Some(session) = state.sessions.get(&cookie_id) else {
            return Redirect::to(&format!("{redirect_base}auth")).into_response();
        };
        let secure = is_request_https(&headers, state.server_tls);
        let (status_res, backups_res) = tokio::join!(
            api.status(&session.ses),
            api.client_backups(&session.ses, id),
        );
        let status = match status_res {
            Ok(s) => s,
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                return res;
            }
            Err(_) => return Redirect::to(&format!("{redirect_base}err")).into_response(),
        };
        let Some(client) = status.clients.iter().find(|c| c.id == id) else {
            return (StatusCode::NOT_FOUND, "Client not found").into_response();
        };
        let snapshots = match backups_res {
            Ok(s) => s,
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                return res;
            }
            Err(_) => return Redirect::to(&format!("{redirect_base}err")).into_response(),
        };
        if !snapshots.iter().any(|s| s.id == form.backup_id) {
            return (StatusCode::NOT_FOUND, "Snapshot does not belong to this client").into_response();
        }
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
            path: clean_path,
            is_dir,
        };
        return match api.start_restore(&session.ses, &target).await {
            Ok(()) => Redirect::to(&format!("{redirect_base}ok")).into_response(),
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                res
            }
            Err(_) => Redirect::to(&format!("{redirect_base}err")).into_response(),
        };
    }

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

    Redirect::to(&format!("{redirect_base}mock")).into_response()
}

async fn client_download_get(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Query(q): Query<DownloadQuery>,
) -> Response {
    let clean_path = sanitize_path(q.path.as_deref().unwrap_or(""));
    let as_zip = q.zip.unwrap_or(1) != 0;

    if let Some(api) = &state.api {
        let secure = is_request_https(&headers, state.server_tls);
        let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
            return Redirect::to("/login").into_response();
        };
        let Some(session) = state.sessions.get(&cookie_id) else {
            return Redirect::to("/login").into_response();
        };
        let (status_res, backups_res) = tokio::join!(
            api.status(&session.ses),
            api.client_backups(&session.ses, id),
        );
        let status = match status_res {
            Ok(s) => s,
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                return res;
            }
            Err(err) => {
                crate::log_error!(
                    "download",
                    "Failed to fetch client status before download (client_id={id}, backup={}): {err}",
                    q.backup
                );
                return (StatusCode::BAD_GATEWAY, format!("Upstream UrBackup error: {err}"))
                    .into_response();
            }
        };
        let Some(client) = status.clients.iter().find(|c| c.id == id) else {
            return (StatusCode::NOT_FOUND, "Client not found").into_response();
        };
        let snapshots = match backups_res {
            Ok(s) => s,
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                return res;
            }
            Err(err) => {
                crate::log_error!(
                    "download",
                    "Failed to fetch backups before download (client_id={id}, backup={}): {err}",
                    q.backup
                );
                return (StatusCode::BAD_GATEWAY, format!("Upstream UrBackup error: {err}"))
                    .into_response();
            }
        };
        if !snapshots.iter().any(|s| s.id == q.backup) {
            return (StatusCode::NOT_FOUND, "Snapshot does not belong to this client").into_response();
        }
        let target = RestoreTarget {
            client_id: id,
            backup_id: q.backup,
            path: clean_path.clone(),
            is_dir: as_zip,
        };
        let filename = safe_download_filename(&client.name, q.backup, &clean_path, as_zip);
        return match api.download_file(&session.ses, &target, as_zip).await {
            Ok((content_type, bytes)) => (
                [
                    (header::CONTENT_TYPE, content_type),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{filename}\""),
                    ),
                ],
                bytes,
            )
                .into_response(),
            Err(api::ApiError::SessionExpired) => {
                state.sessions.remove(&cookie_id);
                let mut res = Redirect::to("/login").into_response();
                res.headers_mut()
                    .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
                res
            }
            Err(err) => {
                crate::log_error!(
                    "download",
                    "Download failed (client_id={id}, backup={}, path=/{clean_path}, zip={as_zip}): {err}",
                    q.backup
                );
                (StatusCode::BAD_GATEWAY, format!("Download failed: {err}")).into_response()
            }
        };
    }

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

    let filename = safe_download_filename(&client.name, q.backup, &clean_path, as_zip);
    let content_type = if as_zip {
        "application/zip"
    } else {
        "application/octet-stream"
    };
    let payload = format!(
        "UrDash mock download: client={} backup={} path=/{} zip={}\n",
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

async fn client_backup_delete_post(
    State(state): State<Arc<AppState>>,
    Path((id, backup_id)): Path<(u64, u64)>,
    headers: HeaderMap,
    Form(form): Form<DeleteBackupForm>,
) -> Response {
    let ret = format!("/clients/{id}?tab=backups");
    let is_image = form.is_image.as_deref() == Some("true");
    let Some(api) = &state.api else {
        return Redirect::to(&append_query_param(&ret, "notice", "delete_mock")).into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to(&append_query_param(&ret, "notice", "auth")).into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to(&append_query_param(&ret, "notice", "auth")).into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.delete_backup(&session.ses, id, backup_id, is_image).await {
        Ok(()) => Redirect::to(&append_query_param(&ret, "notice", "delete_ok")).into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to(&append_query_param(&ret, "notice", "delete_err")).into_response(),
    }
}

async fn activities(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<NoticeQuery>,
) -> Response {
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
        notice_banner: notice_text(q.notice.as_deref()),
        active_jobs: &store.active_jobs,
        activities: &store.activities,
    })
    .into_response()
}

fn non_file_diff_reason(activity: &ActivityItem) -> Option<String> {
    if activity.is_deletion {
        Some(
            "Retention cleanup deletions reclaim an older snapshot and do not have an added/removed file list."
                .into(),
        )
    } else if activity.is_restore {
        Some(
            "Restore operations write files back to the client and do not create a new backup snapshot."
                .into(),
        )
    } else if activity.is_image {
        Some(
            "Disk image backups are block-level VHD/VHDZ images and do not expose a per-file diff."
                .into(),
        )
    } else {
        None
    }
}

fn filter_log_lines(lines: Vec<LogLine>, active_level: &str) -> Vec<LogLine> {
    lines
        .into_iter()
        .filter(|line| match active_level {
            "error" => line.level == "Error",
            "warn" => line.level == "Error" || line.level == "Warning",
            _ => true,
        })
        .collect()
}

async fn activity_detail(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Query(q): Query<ActivityDetailQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let Some(activity) = store.activities.iter().find(|a| a.id == id).cloned() else {
        return (
            StatusCode::NOT_FOUND,
            HtmlTemplate(ErrorTemplate {
                active_nav: "activities",
                overview: &store.overview,
                clients_count: store.clients.len(),
                active_jobs_count: store.active_jobs.len(),
                status_code: 404,
                heading: "Activity Not Found",
                message: format!("No recent activity with ID #{id} was found."),
            }),
        )
            .into_response();
    };

    let client_id = activity.client_id;
    let active_level = match q.level.as_deref() {
        Some("warn") => "warn",
        Some("error") => "error",
        _ => "all",
    }
    .to_string();

    let matched_log = find_matching_log(&activity, &store.logs).cloned();
    let log_lines = if let Some(ref log) = matched_log {
        let raw_lines = if let Some((api, ses)) = &ctx.live {
            api.log_detail(ses, log.id).await.unwrap_or_default()
        } else {
            store.log_lines_for(log.id)
        };
        filter_log_lines(raw_lines, &active_level)
    } else {
        Vec::new()
    };

    let mut target_backup_id = None;
    let mut diff_loading = false;
    let mut diff_unavailable_reason = String::new();
    let mut diff = None;

    if let Some(reason) = non_file_diff_reason(&activity) {
        diff_unavailable_reason = reason;
    } else if let Some((api, ses)) = &ctx.live {
        if client_id == 0 {
            diff_unavailable_reason =
                "Unable to resolve the client for this activity to inspect its snapshots.".into();
        } else {
            match api.client_backups(ses, client_id).await {
                Ok(snaps) => {
                    if let Some((target, base)) = find_target_and_base_snapshots(&activity, &snaps) {
                        target_backup_id = Some(target.id);
                        let cache_key = (client_id, target.id, base.as_ref().map(|b| b.id));
                        if let Some(cached) = state.diff_cache.get(cache_key) {
                            diff = Some(cached);
                        } else {
                            // Load asynchronously via /activities/{id}/diff so logs appear immediately
                            diff_loading = true;
                        }
                    } else {
                        diff_unavailable_reason = "The backup snapshot for this activity is no longer available on the server (it may have failed or been pruned by retention).".into();
                    }
                }
                Err(_) => {
                    diff_unavailable_reason =
                        "Could not load backup snapshots from UrBackup Server to compute file changes."
                            .into();
                }
            }
        }
    } else if let Some((target, base)) =
        find_target_and_base_snapshots(&activity, &store.snapshots)
    {
        target_backup_id = Some(target.id);
        if let Some(client) = store.client_by_id(client_id) {
            diff = Some(compute_snapshot_diff_mock(
                store,
                client,
                &target,
                base.as_ref(),
                DiffLimits::default(),
            ));
        } else {
            diff_unavailable_reason = "Client record not found for snapshot comparison.".into();
        }
    } else {
        diff_unavailable_reason = "The backup snapshot for this activity is no longer available (it may have failed or been pruned by retention).".into();
    }

    HtmlTemplate(ActivityDetailTemplate {
        active_nav: "activities",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        activity_id: activity.id,
        activity,
        client_id,
        target_backup_id,
        diff_loading,
        diff_unavailable_reason,
        diff,
        matched_log,
        active_level,
        log_lines,
    })
    .into_response()
}

async fn activity_diff_partial(
    State(state): State<Arc<AppState>>,
    Path(id): Path<u64>,
    headers: HeaderMap,
    Query(q): Query<ActivityDiffQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let Some(activity) = store.activities.iter().find(|a| a.id == id).cloned() else {
        return (StatusCode::NOT_FOUND, "Activity not found").into_response();
    };
    let client_id = activity.client_id;
    let is_deep = matches!(
        q.deep.as_deref(),
        Some("1") | Some("true") | Some("yes")
    );
    let limits = if is_deep {
        DiffLimits::deep()
    } else {
        DiffLimits::default()
    };

    let mut diff = None;
    let mut diff_unavailable_reason = String::new();

    if let Some(reason) = non_file_diff_reason(&activity) {
        diff_unavailable_reason = reason;
    } else if let Some((api, ses)) = &ctx.live {
        if client_id == 0 {
            diff_unavailable_reason =
                "Unable to resolve the client for this activity to inspect its snapshots.".into();
        } else {
            match api.client_backups(ses, client_id).await {
                Ok(snaps) => {
                    if let Some((target, base)) = find_target_and_base_snapshots(&activity, &snaps) {
                        let cache_key = (client_id, target.id, base.as_ref().map(|b| b.id));
                        let cached_usable = state
                            .diff_cache
                            .get(cache_key)
                            .filter(|c| !is_deep || c.is_deep || !c.truncated);
                        if let Some(cached) = cached_usable {
                            diff = Some(cached);
                        } else {
                            match compute_snapshot_diff_live(
                                api.clone(),
                                ses,
                                client_id,
                                &target,
                                base.as_ref(),
                                limits,
                            )
                            .await
                            {
                                Ok(computed) => {
                                    state.diff_cache.insert(cache_key, computed.clone());
                                    diff = Some(computed);
                                }
                                Err(api::ApiError::SessionExpired) => {
                                    return (StatusCode::UNAUTHORIZED, "Session expired")
                                        .into_response();
                                }
                                Err(err) => {
                                    diff_unavailable_reason =
                                        format!("Failed to compute file diff: {err}");
                                }
                            }
                        }
                    } else {
                        diff_unavailable_reason = "The backup snapshot for this activity is no longer available on the server (it may have failed or been pruned by retention).".into();
                    }
                }
                Err(_) => {
                    diff_unavailable_reason =
                        "Could not load backup snapshots from UrBackup Server to compute file changes."
                            .into();
                }
            }
        }
    } else if let Some((target, base)) =
        find_target_and_base_snapshots(&activity, &store.snapshots)
    {
        if let Some(client) = store.client_by_id(client_id) {
            diff = Some(compute_snapshot_diff_mock(
                store,
                client,
                &target,
                base.as_ref(),
                limits,
            ));
        } else {
            diff_unavailable_reason = "Client record not found for snapshot comparison.".into();
        }
    } else {
        diff_unavailable_reason = "The backup snapshot for this activity is no longer available (it may have failed or been pruned by retention).".into();
    }

    HtmlTemplate(ActivityDiffPartial {
        activity_id: id,
        client_id,
        diff_loading: false,
        diff_unavailable_reason,
        diff,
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
            backup_ts: None,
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

const LOGS_PAGE_SIZE: usize = 10;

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
    let total_logs = store.logs.len();
    let total_pages = total_logs.div_ceil(LOGS_PAGE_SIZE).max(1);

    // If ?page is omitted but ?log=<id> is specified, jump straight to the page containing that log
    let requested_page = match q.page {
        Some(p) => p,
        None => q
            .log
            .and_then(|lid| store.logs.iter().position(|l| l.id == lid))
            .map(|idx| (idx / LOGS_PAGE_SIZE) + 1)
            .unwrap_or(1),
    };
    let page = requested_page.clamp(1, total_pages);
    let start = (page - 1) * LOGS_PAGE_SIZE;
    let end = (start + LOGS_PAGE_SIZE).min(total_logs);
    let page_logs = &store.logs[start..end];
    let range_start = if total_logs == 0 { 0 } else { start + 1 };
    let range_end = end;
    let prev_page = page.saturating_sub(1).max(1);
    let next_page = (page + 1).min(total_pages);

    // When switching pages without an explicit ?log=, inspect the first run on the current page
    let effective_q = LogsQuery {
        log: q.log.or_else(|| page_logs.first().map(|l| l.id)),
        level: q.level.clone(),
        page: Some(page),
    };
    let (selected_log, active_level, mut log_lines) = resolve_log_inspector(store, &effective_q);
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
        } else {
            log_lines.clear();
        }
    }

    HtmlTemplate(LogsTemplate {
        active_nav: "logs",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        logs: page_logs,
        total_logs,
        page,
        total_pages,
        prev_page,
        next_page,
        range_start,
        range_end,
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
        } else {
            log_lines.clear();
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

    let days_count = valid.len();
    format!(
        r#"<svg viewBox="0 0 {width} {height}" width="108" height="26" role="img" aria-label="{days_count}-day storage trend" style="display:block">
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

async fn storage(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<NoticeQuery>,
) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };
    let store = &ctx.store;
    let (trend_start_label, trend_min_label, trend_end_label) =
        trend_labels(&store.storage_series_day);
    let (_, trend_period_long) = trend_period_labels(&store.storage_series_day);
    let total_file_bytes: u64 = store.clients.iter().map(|c| c.file_storage_bytes).sum();
    let total_image_bytes: u64 = store.clients.iter().map(|c| c.image_storage_bytes).sum();
    let total_file_human = api::v2_5::dto::format_bytes(total_file_bytes as i64);
    let total_image_human = api::v2_5::dto::format_bytes(total_image_bytes as i64);

    let live_series_by_client: HashMap<u64, Vec<StoragePoint>> =
        if let Some((api, ses)) = &ctx.live {
            let sem = Arc::new(tokio::sync::Semaphore::new(8));
            let mut set = tokio::task::JoinSet::new();
            for c in &store.clients {
                let api = api.clone();
                let ses = ses.clone();
                let sem = sem.clone();
                let cid = c.id;
                set.spawn(async move {
                    let _permit = sem.acquire_owned().await.ok();
                    let pts = api
                        .usage_graph(&ses, "day", Some(cid))
                        .await
                        .unwrap_or_default();
                    (cid, pts)
                });
            }
            let mut map = HashMap::with_capacity(store.clients.len());
            while let Some(res) = set.join_next().await {
                if let Ok((cid, pts)) = res {
                    map.insert(cid, pts);
                }
            }
            map
        } else {
            HashMap::new()
        };

    let client_rows: Vec<ClientStorageRow> = store
        .clients
        .iter()
        .map(|c| {
            let series = if ctx.live.is_some() {
                live_series_by_client
                    .get(&c.id)
                    .cloned()
                    .unwrap_or_default()
            } else {
                store.client_storage_series(c)
            };
            let (sparkline_svg, delta_label) = if series.len() >= 2 {
                let first = series.first().map(|p| p.gb).unwrap_or(0.0);
                let last = series.last().map(|p| p.gb).unwrap_or(0.0);
                let diff = last - first;
                let lbl = if diff >= 0.0 {
                    format!("+{diff:.1} GB")
                } else {
                    format!("{diff:.1} GB")
                };
                (render_sparkline_svg(&series, &format!("sparkGrad{}", c.id)), lbl)
            } else {
                (String::new(), "—".into())
            };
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
        notice_banner: notice_text(q.notice.as_deref()),
        total_file_human,
        total_image_human,
        client_rows,
        storage_svg: render_storage_svg(&store.storage_series_day, 180.0, "storageAreaGrad"),
        trend_period_long,
        trend_start_label,
        trend_min_label,
        trend_end_label,
    })
    .into_response()
}

async fn storage_recalculate_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    let Some(api) = &state.api else {
        return Redirect::to("/storage?notice=recalc_mock").into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to("/storage?notice=auth").into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to("/storage?notice=auth").into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.recalculate_stats(&session.ses).await {
        Ok(()) => Redirect::to("/storage?notice=recalc_ok").into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to("/storage?notice=recalc_err").into_response(),
    }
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

    let mut fields = fields;
    let mut selected_group = selected_group;
    let mut groups_owned = store.groups.clone();
    let mut settings_load_error = false;
    if let Some((api, ses)) = &ctx.live {
        match active_scope.as_str() {
            "group" => {
                clear_mock_setting_defaults(&mut fields, "Inherited from Server", "server", 1);
                match api
                    .get_settings(ses, &SettingsScope::Group(scope_target.clone()))
                    .await
                {
                    Ok(live_map) if !live_map.is_empty() => {
                        fields = apply_live_settings(fields, &live_map, &scope_name, "group");
                        let overridden_count = fields.iter().filter(|f| f.is_overridden).count();
                        if let Some(ref mut sg) = selected_group {
                            sg.overrides_count = Some(overridden_count);
                        }
                        if let Some(g) = groups_owned.iter_mut().find(|g| g.name == scope_target) {
                            g.overrides_count = Some(overridden_count);
                        }
                    }
                    Ok(_) => {
                        settings_load_error = true;
                        crate::log_warn!(
                            "settings",
                            "Upstream returned empty group settings map (group={scope_target}); disabling Save"
                        );
                    }
                    Err(err) => {
                        settings_load_error = true;
                        crate::log_warn!(
                            "settings",
                            "Failed to load live group settings (group={scope_target}): {err}"
                        );
                    }
                }
            }
            "client" => {
                let cid = scope_target.parse::<u64>().unwrap_or(0);
                let client_group = store
                    .client_by_id(cid)
                    .map(|c| c.group.as_str())
                    .unwrap_or("");
                let (inh_label, inh_src) =
                    if !client_group.is_empty() && !client_group.eq_ignore_ascii_case("default") {
                        (format!("Inherited from {client_group}"), "group")
                    } else {
                        ("Inherited from Server".to_string(), "server")
                    };
                clear_mock_setting_defaults(&mut fields, &inh_label, inh_src, 1);
                match api.get_settings(ses, &SettingsScope::Client(cid)).await {
                    Ok(live_map) if !live_map.is_empty() => {
                        fields = apply_live_settings(fields, &live_map, &scope_name, "client");
                    }
                    Ok(_) => {
                        settings_load_error = true;
                        crate::log_warn!(
                            "settings",
                            "Upstream returned empty client settings map (client_id={cid}); disabling Save"
                        );
                    }
                    Err(err) => {
                        settings_load_error = true;
                        crate::log_warn!(
                            "settings",
                            "Failed to load live client settings (client_id={cid}): {err}"
                        );
                    }
                }
            }
            _ => {
                clear_mock_setting_defaults(&mut fields, "Server default", "server", 2);
                if let Some(live_map) = &ctx.server_settings_map {
                    fields = apply_live_settings(fields, live_map, &scope_name, "server");
                } else {
                    match api.get_settings(ses, &SettingsScope::Server).await {
                        Ok(live_map) if !live_map.is_empty() => {
                            fields = apply_live_settings(fields, &live_map, &scope_name, "server");
                        }
                        Ok(_) => {
                            settings_load_error = true;
                            crate::log_warn!(
                                "settings",
                                "Upstream returned empty server settings map; disabling Save"
                            );
                        }
                        Err(err) => {
                            settings_load_error = true;
                            crate::log_warn!(
                                "settings",
                                "Failed to load live server settings: {err}"
                            );
                        }
                    }
                }
            }
        }
    }

    let save_banner = match q.saved.as_deref() {
        Some("ok") => "Settings saved to UrBackup server.".into(),
        Some("mock") => "Mock mode is read-only — set URDASH_URBACKUP_URL to save changes to a live UrBackup server.".into(),
        Some("auth") => "Sign in at /login first to save settings to the live UrBackup server.".into(),
        Some("err") => "Failed to save settings to UrBackup server. Check server connectivity and permissions.".into(),
        _ => notice_text(q.notice.as_deref()),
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
        settings_load_error,
        selected_group,
        setting_sections: group_settings_by_category(fields),
        groups: &groups_owned,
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
    let custom_return = form.remove("_return");

    let scope = match scope_str.as_str() {
        "server" => SettingsScope::Server,
        "group" => {
            let Some(g) = validate_short_label(&target_str, 128) else {
                return (StatusCode::BAD_REQUEST, "Invalid group target").into_response();
            };
            SettingsScope::Group(g)
        }
        "client" => match target_str.trim().parse::<u64>() {
            Ok(cid) if cid > 0 => SettingsScope::Client(cid),
            _ => {
                return (StatusCode::BAD_REQUEST, "Invalid client target").into_response();
            }
        },
        _ => return (StatusCode::BAD_REQUEST, "Invalid settings scope").into_response(),
    };

    let default_return = match &scope {
        SettingsScope::Server => "/settings".to_string(),
        SettingsScope::Group(g) => {
            format!("/settings?scope=group&target={}", encode_uri_component(g))
        }
        SettingsScope::Client(cid) => format!("/settings?scope=client&target={cid}"),
    };
    let return_base = safe_return_path(custom_return.as_deref(), &default_return);

    // Mock mode stays intentionally stateless (no persistence)
    let Some(api) = &state.api else {
        return Redirect::to(&append_query_param(&return_base, "saved", "mock")).into_response();
    };

    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to(&append_query_param(&return_base, "saved", "auth")).into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to(&append_query_param(&return_base, "saved", "auth")).into_response();
    };

    let secure = is_request_https(&headers, state.server_tls);

    // Enforce strict per-scope allowlist so unknown, injected, or wrong-scope keys
    // can never be forwarded to UrBackup's settings_db.settings.
    const SERVER_ALLOWED_KEYS: &[&str] = &[
        "backupfolder",
        "global_soft_fs_quota",
        "max_sim_backups",
        "cleanup_window",
        "no_images",
        "no_file_backups",
        "image_file_format",
        "default_dirs",
        "include_files",
        "exclude_files",
        "update_freq_incr",
        "max_file_incr",
    ];
    const SCOPED_ALLOWED_KEYS: &[&str] = &[
        "default_dirs",
        "include_files",
        "exclude_files",
        "update_freq_incr",
        "max_file_incr",
    ];

    let filtered_form: HashMap<String, String> = match &scope {
        SettingsScope::Server => form
            .into_iter()
            .filter(|(k, v)| {
                if !SERVER_ALLOWED_KEYS.contains(&k.as_str()) {
                    return false;
                }
                // Never allow an empty backupfolder to wipe UrBackup's backup storage root
                if k == "backupfolder" && v.trim().is_empty() {
                    return false;
                }
                true
            })
            .map(|(k, v)| {
                // Invert positive UI toggles ("Enable ...") back to UrBackup's `no_*` wire polarity
                if k == "no_images" || k == "no_file_backups" {
                    let ui_enabled = matches!(
                        v.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                    (k, if ui_enabled { "false".into() } else { "true".into() })
                } else {
                    (k, v)
                }
            })
            .collect(),
        SettingsScope::Group(_) | SettingsScope::Client(_) => form
            .into_iter()
            .filter(|(k, _)| {
                let base = k.strip_suffix(".use").unwrap_or(k.as_str());
                SCOPED_ALLOWED_KEYS.contains(&base)
            })
            .collect(),
    };

    if filtered_form.is_empty() {
        return Redirect::to(&append_query_param(&return_base, "saved", "ok")).into_response();
    }

    match api.save_settings(&session.ses, &scope, &filtered_form).await {
        Ok(()) => {
            let mut res =
                Redirect::to(&append_query_param(&return_base, "saved", "ok")).into_response();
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
        Err(err) => {
            crate::log_error!(
                "settings",
                "Failed to save settings (scope={scope:?}): {err}"
            );
            Redirect::to(&append_query_param(&return_base, "saved", "err")).into_response()
        }
    }
}

async fn settings_group_create_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<GroupNameForm>,
) -> Response {
    let Some(name) = validate_short_label(&form.name, 128) else {
        return (StatusCode::BAD_REQUEST, "Invalid group name").into_response();
    };
    let Some(api) = &state.api else {
        return Redirect::to("/settings?scope=group&notice=group_mock").into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to("/settings?scope=group&notice=auth").into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to("/settings?scope=group&notice=auth").into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.create_group(&session.ses, &name).await {
        Ok(()) => Redirect::to(&format!(
            "/settings?scope=group&target={}&notice=group_ok",
            encode_uri_component(&name)
        ))
        .into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to("/settings?scope=group&notice=group_err").into_response(),
    }
}

async fn settings_group_delete_post(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Form(form): Form<GroupNameForm>,
) -> Response {
    let Some(name) = validate_short_label(&form.name, 128) else {
        return (StatusCode::BAD_REQUEST, "Invalid group name").into_response();
    };
    let Some(api) = &state.api else {
        return Redirect::to("/settings?scope=group&notice=group_del_mock").into_response();
    };
    let Some(cookie_id) = extract_cookie(&headers, COOKIE_NAME) else {
        return Redirect::to("/settings?scope=group&notice=auth").into_response();
    };
    let Some(session) = state.sessions.get(&cookie_id) else {
        return Redirect::to("/settings?scope=group&notice=auth").into_response();
    };
    let secure = is_request_https(&headers, state.server_tls);
    match api.delete_group(&session.ses, &name).await {
        Ok(()) => Redirect::to("/settings?scope=group&notice=group_del_ok").into_response(),
        Err(api::ApiError::SessionExpired) => {
            state.sessions.remove(&cookie_id);
            let mut res = Redirect::to("/login").into_response();
            res.headers_mut()
                .insert(header::SET_COOKIE, clear_session_cookie_header(secure));
            res
        }
        Err(_) => Redirect::to("/settings?scope=group&notice=group_del_err").into_response(),
    }
}

async fn search_index_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let ctx = match resolve_context(&state, &headers).await {
        Ok(c) => c,
        Err(_) => {
            return (
                [(header::CONTENT_TYPE, "application/json")],
                "[]".to_string(),
            )
                .into_response();
        }
    };
    let items: Vec<serde_json::Value> = ctx
        .store
        .clients
        .iter()
        .map(|c| {
            let hint = if c.online {
                c.group.clone()
            } else {
                format!("{} · Offline", c.group)
            };
            serde_json::json!({
                "label": format!("Client: {}", c.name),
                "hint": hint,
                "url": format!("/clients/{}", c.id),
            })
        })
        .collect();
    let json_body = serde_json::to_string(&items).unwrap_or_else(|_| "[]".into());
    ([(header::CONTENT_TYPE, "application/json")], json_body).into_response()
}

async fn login_get(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let server_url = state
        .api
        .as_ref()
        .map(|a| display_server_host(&headers, a.base_url()))
        .unwrap_or_else(|| "Mock mode (set URDASH_URBACKUP_URL for live server)".into());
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
            if let Some(old_cid) = extract_cookie(&headers, COOKIE_NAME) {
                state.sessions.remove(&old_cid);
            }
            let secure = is_request_https(&headers, state.server_tls);
            crate::log_info!(
                "auth",
                "User '{}' signed in successfully (cookie_secure={secure})",
                auth.username
            );
            let cookie_id = state.sessions.insert(auth);
            let mut res = Redirect::to("/").into_response();
            res.headers_mut().insert(
                header::SET_COOKIE,
                set_session_cookie_header(&cookie_id, state.sessions.idle_ttl_secs(), secure),
            );
            res
        }
        Err(err) => {
            crate::log_warn!(
                "auth",
                "Login failed for user '{}' against {}: {err}",
                form.username,
                api.base_url()
            );
            (
                StatusCode::UNAUTHORIZED,
                HtmlTemplate(LoginTemplate {
                    server_url: display_server_host(&headers, api.base_url()),
                    error_msg: err.to_string(),
                }),
            )
                .into_response()
        }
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

async fn not_found(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let mut overview = state.mock.overview.clone();
    let (clients_count, active_jobs_count) = if let Some(api) = &state.api {
        overview.mock_mode = false;
        overview.server_host = display_server_host(&headers, api.base_url());
        overview.server_version = api
            .server_version()
            .await
            .unwrap_or_else(|| api.version().as_str().into());
        (0, 0)
    } else {
        (state.mock.clients.len(), state.mock.active_jobs.len())
    };
    (
        StatusCode::NOT_FOUND,
        HtmlTemplate(ErrorTemplate {
            active_nav: "",
            overview: &overview,
            clients_count,
            active_jobs_count,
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

pub fn build_app(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(dashboard))
        .route("/login", get(login_get).post(login_post))
        .route("/logout", post(logout_post))
        .route("/api/search-index", get(search_index_get))
        .route("/clients", get(clients))
        .route("/clients/bulk-backup", post(clients_bulk_backup_post))
        .route("/clients/add", get(add_client).post(add_client_post))
        .route("/clients/add-extra", post(add_extra_client_post))
        .route("/clients/installer", get(client_installer_get))
        .route("/clients/{id}", get(client_detail))
        .route("/clients/{id}/backup", post(client_backup_post))
        .route("/clients/{id}/restore", post(client_restore_post))
        .route("/clients/{id}/download", get(client_download_get))
        .route(
            "/clients/{id}/backups/{backup_id}/delete",
            post(client_backup_delete_post),
        )
        .route("/activities", get(activities))
        .route("/activities/stop", post(activities_stop_post))
        .route("/activities/{id}", get(activity_detail))
        .route("/activities/{id}/diff", get(activity_diff_partial))
        .route("/logs", get(logs))
        .route("/logs/inspector", get(logs_inspector))
        .route("/storage", get(storage))
        .route("/storage/recalculate", post(storage_recalculate_post))
        .route("/settings", get(settings).post(settings_post))
        .route("/settings/groups", post(settings_group_create_post))
        .route("/settings/groups/delete", post(settings_group_delete_post))
        .route("/static/{*path}", get(static_handler))
        .fallback(not_found)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_headers,
        ))
        .with_state(state)
}

pub fn parse_env_bool(raw: Option<&str>) -> bool {
    matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}
