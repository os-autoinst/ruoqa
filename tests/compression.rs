// SPDX-License-Identifier: GPL-3.0-or-later

//! Exercises transparent response decompression: which `Accept-Encoding`
//! `ruoqa` advertises, that decoded bytes (not wire bytes) feed the
//! `max_response_bytes` cap, and that a `Range` request opts out so a
//! compressed partial body is never requested.

use reqwest::Method;
use reqwest::header::{ACCEPT_ENCODING, HeaderValue, RANGE};
use ruoqa::ClientBuilder;
#[cfg(feature = "gzip")]
use ruoqa::Error;
use wiremock::matchers::method;
#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

#[cfg(any(feature = "gzip", feature = "deflate"))]
const JSON: &[u8] = br#"{"ok":true}"#;

fn client_for(uri: &str) -> ruoqa::Client {
    ClientBuilder::new()
        .server(uri)
        .config_paths(vec![])
        .build()
        .unwrap()
}

#[cfg(any(
    feature = "gzip",
    feature = "deflate",
    feature = "brotli",
    feature = "zstd"
))]
async fn serve(server: &MockServer, encoding: &str, body: Vec<u8>) {
    Mock::given(method("GET"))
        .and(path("/api/v1/jobs"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-encoding", encoding)
                .set_body_raw(body, "application/json"),
        )
        .mount(server)
        .await;
}

async fn accept_encoding_received(server: &MockServer) -> Option<String> {
    let received = server.received_requests().await.unwrap();
    assert_eq!(received.len(), 1);
    received[0]
        .headers
        .get("accept-encoding")
        .map(|v| v.to_str().unwrap().to_owned())
}

#[cfg(any(feature = "gzip", feature = "deflate"))]
fn compress<E: std::io::Write>(mut encoder: E, bytes: &[u8]) -> E {
    encoder.write_all(bytes).unwrap();
    encoder
}

#[cfg(feature = "gzip")]
fn gzip(bytes: &[u8]) -> Vec<u8> {
    use flate2::Compression;
    use flate2::write::GzEncoder;
    compress(GzEncoder::new(Vec::new(), Compression::default()), bytes)
        .finish()
        .unwrap()
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn gzip_is_advertised() {
    let server = MockServer::start().await;
    serve(&server, "gzip", gzip(JSON)).await;

    client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    let advertised = accept_encoding_received(&server).await.unwrap();
    assert!(advertised.contains("gzip"), "got {advertised:?}");
}

#[cfg(all(
    feature = "gzip",
    not(any(feature = "brotli", feature = "zstd", feature = "deflate"))
))]
#[tokio::test]
async fn default_build_advertises_only_gzip() {
    let server = MockServer::start().await;
    serve(&server, "gzip", gzip(JSON)).await;

    client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert_eq!(
        accept_encoding_received(&server).await.as_deref(),
        Some("gzip")
    );
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn gzip_json_body_is_decoded() {
    let server = MockServer::start().await;
    serve(&server, "gzip", gzip(JSON)).await;

    let value = client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert_eq!(value, serde_json::json!({"ok": true}));
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn send_raw_body_is_decoded() {
    let server = MockServer::start().await;
    serve(&server, "gzip", gzip(JSON)).await;

    let resp = client_for(&server.uri())
        .send_raw(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert!(!resp.headers().contains_key("content-encoding"));
    assert_eq!(resp.bytes().await.unwrap().as_ref(), JSON);
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn cap_counts_decoded_bytes() {
    let server = MockServer::start().await;
    let body = gzip(&vec![0u8; 1024 * 1024]);
    assert!(body.len() < 64 * 1024, "fixture must fit under the cap");
    serve(&server, "gzip", body).await;

    let err = ClientBuilder::new()
        .server(server.uri())
        .config_paths(vec![])
        .max_response_bytes(64 * 1024)
        .build()
        .unwrap()
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap_err();

    assert!(
        matches!(err, Error::BodyTooLarge { limit: 65536 }),
        "got {err:?}"
    );
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn corrupt_gzip_body_is_an_error() {
    let server = MockServer::start().await;
    serve(&server, "gzip", b"not gzip".to_vec()).await;

    let err = client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap_err();

    assert!(matches!(err, Error::Connection { .. }), "got {err:?}");
}

#[cfg(feature = "gzip")]
#[tokio::test]
async fn injected_no_gzip_client_gets_bytes_as_served() {
    let server = MockServer::start().await;
    let encoded = gzip(JSON);
    serve(&server, "gzip", encoded.clone()).await;

    let builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_gzip();
    #[cfg(feature = "brotli")]
    let builder = builder.no_brotli();
    #[cfg(feature = "zstd")]
    let builder = builder.no_zstd();
    #[cfg(feature = "deflate")]
    let builder = builder.no_deflate();
    let http_client = builder.build().unwrap();
    let client = ClientBuilder::new()
        .server(server.uri())
        .config_paths(vec![])
        .http_client(http_client)
        .build()
        .unwrap();

    let resp = client
        .send_raw(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert_eq!(accept_encoding_received(&server).await, None);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), encoded.as_slice());
}

async fn range_accept_encoding(caller: Option<&'static str>) -> Option<String> {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(ResponseTemplate::new(206))
        .mount(&server)
        .await;

    let client = client_for(&server.uri());
    let mut prepared = client.prepare(Method::GET, "/api/v1/jobs", None).unwrap();
    prepared
        .headers
        .insert(RANGE, HeaderValue::from_static("bytes=0-9"));
    if let Some(value) = caller {
        prepared
            .headers
            .insert(ACCEPT_ENCODING, HeaderValue::from_static(value));
    }
    client.execute(&prepared, false).await.unwrap();

    accept_encoding_received(&server).await
}

#[tokio::test]
async fn range_request_asks_for_identity() {
    assert_eq!(
        range_accept_encoding(None).await.as_deref(),
        Some("identity")
    );
}

#[tokio::test]
async fn range_request_keeps_caller_accept_encoding() {
    assert_eq!(
        range_accept_encoding(Some("gzip")).await.as_deref(),
        Some("gzip")
    );
}

#[cfg(feature = "deflate")]
#[tokio::test]
async fn deflate_body_is_decoded() {
    use flate2::Compression;
    use flate2::write::ZlibEncoder;

    let server = MockServer::start().await;
    let body = compress(ZlibEncoder::new(Vec::new(), Compression::default()), JSON)
        .finish()
        .unwrap();
    serve(&server, "deflate", body).await;

    let value = client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert_eq!(value, serde_json::json!({"ok": true}));
}

#[cfg(feature = "brotli")]
#[tokio::test]
async fn brotli_body_is_decoded() {
    // printf '{"ok":true}' | brotli -c | xxd -i
    const BODY: &[u8] = &[
        0x0f, 0x05, 0x80, 0x7b, 0x22, 0x6f, 0x6b, 0x22, 0x3a, 0x74, 0x72, 0x75, 0x65, 0x7d, 0x03,
    ];
    let server = MockServer::start().await;
    serve(&server, "br", BODY.to_vec()).await;

    let value = client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert_eq!(value, serde_json::json!({"ok": true}));
}

#[cfg(feature = "zstd")]
#[tokio::test]
async fn zstd_body_is_decoded() {
    // printf '{"ok":true}' | zstd -q -c | xxd -i
    const BODY: &[u8] = &[
        0x28, 0xb5, 0x2f, 0xfd, 0x04, 0x58, 0x59, 0x00, 0x00, 0x7b, 0x22, 0x6f, 0x6b, 0x22, 0x3a,
        0x74, 0x72, 0x75, 0x65, 0x7d, 0x6a, 0xbe, 0x13, 0xc7,
    ];
    let server = MockServer::start().await;
    serve(&server, "zstd", BODY.to_vec()).await;

    let value = client_for(&server.uri())
        .request(Method::GET, "/api/v1/jobs", None)
        .await
        .unwrap();

    assert_eq!(value, serde_json::json!({"ok": true}));
}
