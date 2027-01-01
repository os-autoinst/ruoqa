// SPDX-License-Identifier: GPL-3.0-or-later

//! Exercises `TlsMode` end-to-end against a real TLS listener (phase-5 step
//! 12): a local server presents a self-signed leaf certificate for
//! `127.0.0.1`, chained to a locally generated CA, and each `TlsMode`
//! variant is checked for the accept/reject behaviour it promises. The same
//! listener setup also pins HTTP/2: ALPN negotiation, the HTTP/1.1 fallback,
//! and the replay of refused streams.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use h2::Reason;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use reqwest::{Method, Version};
use ruoqa::tls::TlsMode;
use ruoqa::{ClientBuilder, Error};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_rustls::rustls::{ConfigBuilder, ServerConfig, WantsVerifier};

fn server_config_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
}

/// A self-signed CA usable to sign leaf certificates.
fn make_ca() -> CertifiedIssuer<'static, KeyPair> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate().unwrap();
    CertifiedIssuer::self_signed(params, key).unwrap()
}

/// A leaf certificate for `127.0.0.1`, signed by `ca`.
fn make_leaf(ca: &CertifiedIssuer<'static, KeyPair>) -> (CertificateDer<'static>, KeyPair) {
    let params = CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    (cert.der().clone(), key)
}

/// Starts a TLS listener presenting (`cert`, `key`) and returns its address.
/// Every accepted connection gets a single canned `200 application/json {}`
/// response, enough for `Client::request` to complete a full round trip.
async fn spawn_tls_server(cert: CertificateDer<'static>, key: KeyPair) -> SocketAddr {
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let config = server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          content-type: application/json\r\n\
                          content-length: 2\r\n\
                          connection: close\r\n\r\n\
                          {}",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });

    addr
}

/// Starts an HTTP/2-only TLS listener (ALPN `h2`) and returns its address and
/// a counter of every stream it accepted. The first `refuse_first` streams are
/// reset with `REFUSED_STREAM`; the rest get `200 application/json {}`.
async fn spawn_h2_tls_server(
    cert: CertificateDer<'static>,
    key: KeyPair,
    refuse_first: usize,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    let mut config = server_config_builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key_der)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(config));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let streams = Arc::new(AtomicUsize::new(0));

    let counter = Arc::clone(&streams);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let counter = Arc::clone(&counter);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let Ok(mut conn) = h2::server::handshake(tls).await else {
                    return;
                };
                while let Some(Ok((_request, mut respond))) = conn.accept().await {
                    if counter.fetch_add(1, Ordering::SeqCst) < refuse_first {
                        respond.send_reset(Reason::REFUSED_STREAM);
                        continue;
                    }
                    let response = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(())
                        .unwrap();
                    let Ok(mut body) = respond.send_response(response, false) else {
                        continue;
                    };
                    let _ = body.send_data(Bytes::from_static(b"{}"), true);
                }
            });
        }
    });

    (addr, streams)
}

/// A client pointed at `addr` with a low retry budget, so a rejected TLS
/// handshake fails fast instead of exhausting the default retry policy.
fn client_for(addr: SocketAddr, tls: TlsMode) -> ruoqa::Client {
    ClientBuilder::new()
        .server(format!("https://{addr}"))
        .tls(tls)
        .retry(ruoqa::policy::RetryPolicy::default().max_retries(0))
        .build()
        .unwrap()
}

#[tokio::test]
async fn platform_verifier_rejects_self_signed_cert() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let addr = spawn_tls_server(leaf, key).await;

    let client = client_for(addr, TlsMode::PlatformVerifier);
    let err = client.request(Method::GET, "/", None).await.unwrap_err();
    assert!(
        matches!(err, Error::Connection { .. }),
        "expected a TLS-rejected connection error, got {err:?}"
    );
}

#[tokio::test]
async fn custom_ca_accepts_the_matching_cert() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let addr = spawn_tls_server(leaf, key).await;

    let ca_cert = reqwest::tls::Certificate::from_der(ca.der()).unwrap();
    let client = client_for(
        addr,
        TlsMode::CustomCa {
            certs: vec![ca_cert],
            replace_roots: false,
        },
    );
    let value = client.request(Method::GET, "/", None).await.unwrap();
    assert_eq!(value, serde_json::json!({}));
}

#[tokio::test]
async fn custom_ca_replace_roots_rejects_a_different_ca() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let addr = spawn_tls_server(leaf, key).await;

    let other_ca = make_ca();
    let other_ca_cert = reqwest::tls::Certificate::from_der(other_ca.der()).unwrap();
    let client = client_for(
        addr,
        TlsMode::CustomCa {
            certs: vec![other_ca_cert],
            replace_roots: true,
        },
    );
    let err = client.request(Method::GET, "/", None).await.unwrap_err();
    assert!(
        matches!(err, Error::Connection { .. }),
        "expected a TLS-rejected connection error, got {err:?}"
    );
}

#[tokio::test]
async fn danger_accept_invalid_certs_accepts_the_self_signed_cert() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let addr = spawn_tls_server(leaf, key).await;

    let client = client_for(addr, TlsMode::danger_accept_invalid_certs());
    let value = client.request(Method::GET, "/", None).await.unwrap();
    assert_eq!(value, serde_json::json!({}));
}

fn custom_ca(ca: &CertifiedIssuer<'static, KeyPair>) -> TlsMode {
    TlsMode::CustomCa {
        certs: vec![reqwest::tls::Certificate::from_der(ca.der()).unwrap()],
        replace_roots: false,
    }
}

#[tokio::test]
async fn negotiates_http2_via_alpn() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let (addr, _) = spawn_h2_tls_server(leaf, key, 0).await;

    let client = client_for(addr, custom_ca(&ca));
    let resp = client.send_raw(Method::GET, "/", None).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_2);

    let value = client.request(Method::GET, "/", None).await.unwrap();
    assert_eq!(value, serde_json::json!({}));
}

#[tokio::test]
async fn falls_back_to_http1_without_alpn() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let addr = spawn_tls_server(leaf, key).await;

    let client = client_for(addr, custom_ca(&ca));
    let resp = client.send_raw(Method::GET, "/", None).await.unwrap();
    assert_eq!(resp.version(), Version::HTTP_11);
}

#[tokio::test]
async fn refused_stream_post_is_retried() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let (addr, streams) = spawn_h2_tls_server(leaf, key, 1).await;

    let client = client_for(addr, custom_ca(&ca));
    let value = client
        .request_form(Method::POST, "/api/v1/isos", &[("DISTRI", "opensuse")])
        .await
        .unwrap();
    assert_eq!(value, serde_json::json!({}));
    assert_eq!(streams.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn persistently_refused_stream_gives_up() {
    let ca = make_ca();
    let (leaf, key) = make_leaf(&ca);
    let (addr, streams) = spawn_h2_tls_server(leaf, key, usize::MAX).await;

    let client = client_for(addr, custom_ca(&ca));
    let err = client
        .request_form(Method::POST, "/api/v1/isos", &[("DISTRI", "opensuse")])
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Connection { .. }), "got {err:?}");
    assert_eq!(streams.load(Ordering::SeqCst), 3);
}
