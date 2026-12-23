mod mock;
mod models;

use askama::Template;
use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::get,
    Router,
};
use mock::MockStore;
use models::*;
use rust_embed::RustEmbed;
use serde::Deserialize;
use std::sync::Arc;

#[derive(RustEmbed)]
#[folder = "static/"]
struct StaticAssets;

struct HtmlTemplate<T>(T);

impl<T: Template> IntoResponse for HtmlTemplate<T> {
    fn into_response(self) -> Response {
        match self.0.render() {
            Ok(html) => Html(html).into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Template render error: {err}"),
            )
                .into_response(),
        }
    }
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    online_count: usize,
    active_jobs_count: usize,
    recent_errors_count: u32,
    active_jobs: &'a [ActiveJob],
    clients: &'a [Client],
    recent_activities: &'a [ActivityItem],
    storage_svg: String,
}

#[derive(Template)]
#[template(path = "clients.html")]
struct ClientsTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    clients: &'a [Client],
}

#[derive(Template)]
#[template(path = "client_detail.html")]
struct ClientDetailTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    client: &'a Client,
    active_tab: String,
    client_snapshots: Vec<BackupSnapshot>,
    client_activities: Vec<ActivityItem>,
    client_logs: Vec<LogSummary>,
    selected_backup_id: u64,
    current_path: String,
    files: Vec<FileEntry>,
    settings: &'a [SettingField],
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
    log_lines: &'a [LogLine],
}

#[derive(Template)]
#[template(path = "storage.html")]
struct StorageTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    clients: &'a [Client],
    storage_svg: String,
}

#[derive(Template)]
#[template(path = "settings.html")]
struct SettingsTemplate<'a> {
    active_nav: &'static str,
    overview: &'a ServerOverview,
    clients_count: usize,
    active_jobs_count: usize,
    settings: &'a [SettingField],
    groups: &'a [GroupInfo],
}

#[derive(Deserialize)]
struct ClientDetailQuery {
    tab: Option<String>,
    backup: Option<u64>,
    path: Option<String>,
}

fn render_storage_svg(points: &[StoragePoint], height: f64) -> String {
    if points.len() < 2 {
        return String::new();
    }
    let width = 520.0_f64;
    let pad_x = 12.0;
    let pad_y = 14.0;
    let min_v = points.iter().map(|p| p.gb).fold(f64::INFINITY, f64::min) - 2.0;
    let max_v = points.iter().map(|p| p.gb).fold(f64::NEG_INFINITY, f64::max) + 2.0;
    let span_v = (max_v - min_v).max(1.0);
    let inner_w = width - pad_x * 2.0;
    let inner_h = height - pad_y * 2.0;

    let mut coords = Vec::with_capacity(points.len());
    for (i, p) in points.iter().enumerate() {
        let x = pad_x + (i as f64 / (points.len() - 1) as f64) * inner_w;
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
        r#"<svg viewBox="0 0 {width} {height}" style="width:100%;height:auto;display:block">
  <defs>
    <linearGradient id="uruiAreaGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="var(--accent)" stop-opacity="0.28"/>
      <stop offset="100%" stop-color="var(--accent)" stop-opacity="0.01"/>
    </linearGradient>
  </defs>
  <line x1="{pad_x}" y1="{pad_y}" x2="{x2}" y2="{pad_y}" stroke="var(--border)" stroke-dasharray="3 3"/>
  <line x1="{pad_x}" y1="{mid_y:.1}" x2="{x2}" y2="{mid_y:.1}" stroke="var(--border)" stroke-dasharray="3 3"/>
  <line x1="{pad_x}" y1="{bot_y:.1}" x2="{x2}" y2="{bot_y:.1}" stroke="var(--border)"/>
  <polygon points="{area_pts}" fill="url(#uruiAreaGrad)"/>
  <polyline points="{line_pts}" fill="none" stroke="var(--accent)" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="{last_x:.1}" cy="{last_y:.1}" r="4" fill="var(--accent)"/>
</svg>"#,
        x2 = width - pad_x,
        mid_y = pad_y + inner_h / 2.0,
        bot_y = height - pad_y,
    )
}

async fn dashboard(State(store): State<Arc<MockStore>>) -> Response {
    let online_count = store.clients.iter().filter(|c| c.online).count();
    let recent_errors_count: u32 = store.logs.iter().map(|l| l.errors).sum();
    let recent_end = store.activities.len().min(6);
    HtmlTemplate(DashboardTemplate {
        active_nav: "dashboard",
        overview: &store.overview,
        clients_count: store.clients.len(),
        online_count,
        active_jobs_count: store.active_jobs.len(),
        recent_errors_count,
        active_jobs: &store.active_jobs,
        clients: &store.clients,
        recent_activities: &store.activities[..recent_end],
        storage_svg: render_storage_svg(&store.storage_series_day, 130.0),
    })
    .into_response()
}

async fn clients(State(store): State<Arc<MockStore>>) -> Response {
    HtmlTemplate(ClientsTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        clients: &store.clients,
    })
    .into_response()
}

async fn client_detail(
    State(store): State<Arc<MockStore>>,
    Path(id): Path<u64>,
    Query(q): Query<ClientDetailQuery>,
) -> Response {
    let Some(client) = store.client_by_id(id) else {
        return (StatusCode::NOT_FOUND, "Client not found").into_response();
    };

    let active_tab = q.tab.unwrap_or_else(|| "overview".into());
    let client_snapshots: Vec<BackupSnapshot> = store
        .snapshots
        .iter()
        .filter(|s| s.client_id == id)
        .cloned()
        .collect();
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

    let selected_backup_id = q
        .backup
        .or_else(|| client_snapshots.first().map(|s| s.id))
        .unwrap_or(0);
    let current_path = q.path.unwrap_or_default();
    let files = store.files_for_path(selected_backup_id, &current_path);

    HtmlTemplate(ClientDetailTemplate {
        active_nav: "clients",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        client,
        active_tab,
        client_snapshots,
        client_activities,
        client_logs,
        selected_backup_id,
        current_path,
        files,
        settings: &store.server_settings,
    })
    .into_response()
}

async fn activities(State(store): State<Arc<MockStore>>) -> Response {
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

async fn logs(State(store): State<Arc<MockStore>>) -> Response {
    HtmlTemplate(LogsTemplate {
        active_nav: "logs",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        logs: &store.logs,
        log_lines: &store.log_lines,
    })
    .into_response()
}

async fn storage(State(store): State<Arc<MockStore>>) -> Response {
    HtmlTemplate(StorageTemplate {
        active_nav: "storage",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        clients: &store.clients,
        storage_svg: render_storage_svg(&store.storage_series_day, 180.0),
    })
    .into_response()
}

async fn settings(State(store): State<Arc<MockStore>>) -> Response {
    HtmlTemplate(SettingsTemplate {
        active_nav: "settings",
        overview: &store.overview,
        clients_count: store.clients.len(),
        active_jobs_count: store.active_jobs.len(),
        settings: &store.server_settings,
        groups: &store.groups,
    })
    .into_response()
}

async fn static_handler(Path(path): Path<String>) -> Response {
    match StaticAssets::get(&path) {
        Some(content) => {
            let mime = mime_guess::from_path(&path).first_or_octet_stream();
            ([(header::CONTENT_TYPE, mime.as_ref())], content.data).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::main]
async fn main() {
    let store = Arc::new(MockStore::from_backup_virag_si());

    let app = Router::new()
        .route("/", get(dashboard))
        .route("/clients", get(clients))
        .route("/clients/{id}", get(client_detail))
        .route("/activities", get(activities))
        .route("/logs", get(logs))
        .route("/storage", get(storage))
        .route("/settings", get(settings))
        .route("/static/{*path}", get(static_handler))
        .with_state(store);

    let bind_addr = std::env::var("URUI_BIND").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("Failed to bind address");
    println!("UrUI (mock mode) listening on http://{bind_addr}");
    axum::serve(listener, app).await.expect("Server error");
}
