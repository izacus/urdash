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

    if !cfg.has_any_listener() {
        eprintln!(
            "WARNING: Neither HTTP (--bind / URDASH_BIND) nor HTTPS (--https-bind / URDASH_HTTPS_BIND) listen address is set. Nothing to serve; exiting."
        );
        std::process::exit(1);
    }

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

    match (cfg.effective_http_bind(), cfg.effective_https_bind()) {
        (Some(http_bind), Some(https_bind)) => {
            let http_listener = bind_or_exit("HTTP", http_bind).await;
            let https_listener = bind_or_exit("HTTPS", https_bind).await;
            let acceptor = build_acceptor_or_exit(&cfg.tls_hosts);

            let http_app = build_app(Arc::new(AppState::configure(
                live_api.clone(),
                cfg.session_idle_secs,
                false,
            )));
            let https_app = build_app(Arc::new(AppState::configure(
                live_api,
                cfg.session_idle_secs,
                true,
            )));

            println!(
                "UrDash listening on http://{http_bind} AND https://{https_bind} (self-signed TLS, session idle TTL {}s)",
                cfg.session_idle_secs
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
        }
        (Some(http_bind), None) => {
            let http_listener = bind_or_exit("HTTP", http_bind).await;
            let http_app = build_app(Arc::new(AppState::configure(
                live_api,
                cfg.session_idle_secs,
                false,
            )));
            println!(
                "UrDash listening on http://{http_bind} (HTTPS not configured, session idle TTL {}s)",
                cfg.session_idle_secs
            );
            if let Err(err) = axum::serve(http_listener, http_app).await {
                eprintln!("HTTP server error: {err}");
                std::process::exit(1);
            }
        }
        (None, Some(https_bind)) => {
            let https_listener = bind_or_exit("HTTPS", https_bind).await;
            let acceptor = build_acceptor_or_exit(&cfg.tls_hosts);
            let https_app = build_app(Arc::new(AppState::configure(
                live_api,
                cfg.session_idle_secs,
                true,
            )));
            println!(
                "UrDash listening on https://{https_bind} (self-signed TLS, HTTP not configured, session idle TTL {}s)",
                cfg.session_idle_secs
            );
            if let Err(err) = tls::serve_https(https_listener, https_app, acceptor).await {
                eprintln!("HTTPS server error: {err}");
                std::process::exit(1);
            }
        }
        (None, None) => unreachable!("checked by has_any_listener()"),
    }
}

async fn bind_or_exit(proto: &str, addr: &str) -> tokio::net::TcpListener {
    match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Failed to bind {proto} {addr}: {err}");
            std::process::exit(1);
        }
    }
}

fn build_acceptor_or_exit(tls_hosts: &[String]) -> tokio_rustls::TlsAcceptor {
    match tls::build_self_signed_acceptor(tls_hosts) {
        Ok(a) => a,
        Err(err) => {
            eprintln!("{err}");
            std::process::exit(1);
        }
    }
}
