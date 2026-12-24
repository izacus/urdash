//! Native HTTPS server using rustls + auto-generated self-signed X.509 cert (rcgen).

use axum::Router;
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as ConnBuilder,
    service::TowerToHyperService,
};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub fn build_self_signed_acceptor(extra_hosts: &[String]) -> Result<TlsAcceptor, String> {
    // Use ring intentionally to avoid aws-lc-rs CMake/NASM build requirements on Windows & static musl.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    for h in extra_hosts {
        let trimmed = h.trim();
        if !trimmed.is_empty() && !sans.iter().any(|s| s == trimmed) {
            sans.push(trimmed.to_string());
        }
    }

    let certified = generate_simple_self_signed(sans)
        .map_err(|e| format!("Failed to generate self-signed TLS certificate: {e}"))?;

    let cert_der: CertificateDer<'static> = certified.cert.der().clone();
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.key_pair.serialize_der(),
    ));

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure rustls protocol versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("Failed to build rustls ServerConfig: {e}"))?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(TlsAcceptor::from(Arc::new(config)))
}

pub async fn serve_https(
    listener: TcpListener,
    app: Router,
    acceptor: TlsAcceptor,
) -> Result<(), String> {
    loop {
        let (tcp_stream, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                crate::log_warn!("tls", "Transient TCP accept error: {err}");
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let router = app
            .clone()
            .layer(axum::Extension(axum::extract::ConnectInfo(peer_addr)));

        tokio::spawn(async move {
            let handshake = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                acceptor.accept(tcp_stream),
            )
            .await;
            let Ok(Ok(tls_stream)) = handshake else {
                return;
            };
            let io = TokioIo::new(tls_stream);
            let svc = TowerToHyperService::new(router);
            let _ = ConnBuilder::new(TokioExecutor::new())
                .serve_connection(io, svc)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;

    #[tokio::test]
    async fn serves_https_with_self_signed_certificate() {
        let acceptor = build_self_signed_acceptor(&[]).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = Router::new().route("/ping", get(|| async { "pong-https" }));

        tokio::spawn(async move {
            let _ = serve_https(listener, app, acceptor).await;
        });

        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap();
        let text = client
            .get(format!("https://{addr}/ping"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(text, "pong-https");
    }
}
