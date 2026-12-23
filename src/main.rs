use std::sync::Arc;
use urdash::api::{create_client_with_options, ClientOptions, ServerApiVersion};
use urdash::config::{Config, ParseOutcome};
use urdash::tls;
use urdash::web::{build_app, AppState};

#[tokio::main]
async fn main() {
    let cfg = match Config::from_env_and_args() {
        Ok(ParseOutcome::Config(c)) => c,
        Ok(ParseOutcome::Help(text)) => {
            print!("{text}");
            return;
        }
        Ok(ParseOutcome::Version(ver)) => {
            println!("{ver}");
            return;
        }
        Err(err) => {
            eprintln!("Error: {err}");
            std::process::exit(2);
        }
    };

    let live_api = cfg.urbackup_url.as_deref().map(|url| {
        if cfg.insecure_tls {
            eprintln!(
                "WARNING: HTTPS certificate verification is disabled for upstream UrBackup server (--insecure-tls / URBACKUP_INSECURE_TLS)"
            );
        }
        let api = create_client_with_options(
            url,
            ServerApiVersion::V2_5,
            ClientOptions {
                insecure_tls: cfg.insecure_tls,
            },
        );
        println!(
            "UrDash connected to UrBackup API {} ({})",
            api.version().as_str(),
            api.base_url()
        );
        api
    });

    let http_state = Arc::new(AppState::configure(
        live_api.clone(),
        cfg.session_idle_secs,
        false,
    ));
    let http_app = build_app(http_state);

    let http_listener = match tokio::net::TcpListener::bind(&cfg.http_bind).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind HTTP {}: {err}", cfg.http_bind);
            std::process::exit(1);
        }
    };

    if cfg.https_enabled() {
        let acceptor = match tls::build_self_signed_acceptor(&cfg.tls_hosts) {
            Ok(a) => a,
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        };
        let https_listener = match tokio::net::TcpListener::bind(&cfg.https_bind).await {
            Ok(l) => l,
            Err(err) => {
                eprintln!("Failed to bind HTTPS {}: {err}", cfg.https_bind);
                std::process::exit(1);
            }
        };
        let https_state = Arc::new(AppState::configure(live_api, cfg.session_idle_secs, true));
        let https_app = build_app(https_state);

        println!(
            "UrDash listening on http://{} AND https://{} (self-signed TLS, session idle TTL {}s)",
            cfg.http_bind, cfg.https_bind, cfg.session_idle_secs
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
            "UrDash listening on http://{} (HTTPS disabled, session idle TTL {}s)",
            cfg.http_bind, cfg.session_idle_secs
        );
        if let Err(err) = axum::serve(http_listener, http_app).await {
            eprintln!("Server error: {err}");
            std::process::exit(1);
        }
    }
}
