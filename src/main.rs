use std::sync::Arc;
use urui::api::{create_client_with_options, ClientOptions, ServerApiVersion};
use urui::session::DEFAULT_IDLE_TTL_SECS;
use urui::tls;
use urui::web::{build_app, parse_env_bool, AppState};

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
            let insecure_tls =
                parse_env_bool(std::env::var("URBACKUP_INSECURE_TLS").ok().as_deref());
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
            eprintln!("Server error: {err}");
            std::process::exit(1);
        }
    }
}
