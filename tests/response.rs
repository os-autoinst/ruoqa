// SPDX-License-Identifier: GPL-3.0-or-later

//! Exercises response handling in `src/client.rs` (phase-4 step 11): JSON
//! and YAML parsing (including the widened YAML media types), `204`, empty
//! 2xx bodies, non-2xx -> `Error::Request`, openQA's text (`ok`/`ack`/`OK`)
//! routes via `ApiResponse`, the response-size cap, and a YAML alias bomb
//! rejected by the parser's budget rather than exhausting memory.

use reqwest::{Method, StatusCode};
use ruoqa::{ApiResponse, Client, ClientBuilder, Error};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn json_response_is_parsed() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"id": 1})))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client.request(Method::GET, "/jobs", None).await.unwrap();
    assert_eq!(value, serde_json::json!({"id": 1}));
}

#[tokio::test]
async fn yaml_response_is_parsed() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jobs"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("id: 1\nname: foo\n", "text/yaml"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client.request(Method::GET, "/jobs", None).await.unwrap();
    assert_eq!(value, serde_json::json!({"id": 1, "name": "foo"}));
}

#[tokio::test]
async fn no_content_response_is_null() {
    let mock_server = MockServer::start().await;
    Mock::given(method("DELETE"))
        .and(path("/jobs/1"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client
        .request(Method::DELETE, "/jobs/1", None)
        .await
        .unwrap();
    assert_eq!(value, serde_json::Value::Null);
}

#[tokio::test]
async fn not_found_becomes_request_error_with_method_url_status() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/missing"))
        .respond_with(ResponseTemplate::new(404).set_body_string("not here"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let err = client
        .request(Method::GET, "/missing", None)
        .await
        .unwrap_err();
    match err {
        Error::Request {
            method,
            url,
            status,
            body,
        } => {
            assert_eq!(method, Method::GET);
            assert_eq!(url.path(), "/missing");
            assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
            assert!(body.contains("not here"));
        }
        other => panic!("expected Error::Request, got {other:?}"),
    }
}

#[tokio::test]
async fn oversized_body_fails_with_body_too_large() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/big"))
        .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(1024)))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .max_response_bytes(16)
        .build()
        .unwrap();
    let err = client.request(Method::GET, "/big", None).await.unwrap_err();
    assert!(matches!(err, Error::BodyTooLarge { limit: 16 }));
}

/// A classic "billion laughs" alias bomb: each of the nine `&`-anchored
/// lists references the previous one nine times, so the fully expanded
/// document would have roughly 9^9 (~387 million) leaf entries despite the
/// input being under a kilobyte. `yaml_options()`'s tightened budget must
/// reject this well before that expansion completes.
const YAML_ALIAS_BOMB: &str = r#"
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
h: &h [*g,*g,*g,*g,*g,*g,*g,*g,*g]
i: &i [*h,*h,*h,*h,*h,*h,*h,*h,*h]
"#;

#[tokio::test]
async fn yaml_alias_bomb_is_rejected_by_budget_not_oom() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/bomb"))
        .respond_with(ResponseTemplate::new(200).set_body_raw(YAML_ALIAS_BOMB, "text/yaml"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let err = client
        .request(Method::GET, "/bomb", None)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Error::Parse(_)),
        "expected a budget-rejected parse error, got {err:?}"
    );
}

/// `render(text => 'ok')`'s exact wire shape: openQA's `GET /api/v1/auth`.
#[tokio::test]
async fn text_html_response_is_a_string() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/v1/auth"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("ok", "text/html;charset=UTF-8"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client
        .request(Method::GET, "/api/v1/auth", None)
        .await
        .unwrap();
    assert_eq!(value, serde_json::json!("ok"));

    let typed = client
        .request_typed(Method::GET, "/api/v1/auth", None)
        .await
        .unwrap();
    assert_eq!(typed, ApiResponse::Text("ok".to_owned()));
}

#[tokio::test]
async fn text_plain_response_is_a_string() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/text"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("ack", "text/plain"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client.request(Method::GET, "/text", None).await.unwrap();
    assert_eq!(value, serde_json::json!("ack"));

    let typed = client
        .request_typed(Method::GET, "/text", None)
        .await
        .unwrap();
    assert_eq!(typed, ApiResponse::Text("ack".to_owned()));
}

#[tokio::test]
async fn empty_200_is_null() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/empty"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client.request(Method::GET, "/empty", None).await.unwrap();
    assert_eq!(value, serde_json::Value::Null);

    let typed = client
        .request_typed(Method::GET, "/empty", None)
        .await
        .unwrap();
    assert_eq!(typed, ApiResponse::Empty);
}

#[tokio::test]
async fn head_request_is_null() {
    let mock_server = MockServer::start().await;
    Mock::given(method("HEAD"))
        .and(path("/jobs"))
        .respond_with(ResponseTemplate::new(200).insert_header("content-type", "application/json"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let value = client.request(Method::HEAD, "/jobs", None).await.unwrap();
    assert_eq!(value, serde_json::Value::Null);
}

#[tokio::test]
async fn yaml_media_type_variants_are_parsed() {
    let mock_server = MockServer::start().await;
    let variants = [
        "text/yaml",
        "Text/YAML; charset=utf-8",
        "application/yaml",
        "application/x-yaml",
        "text/x-yaml",
    ];
    for (i, content_type) in variants.iter().enumerate() {
        let route = format!("/yaml-{i}");
        Mock::given(method("GET"))
            .and(path(route.clone()))
            .respond_with(ResponseTemplate::new(200).set_body_raw("id: 1\n", content_type))
            .mount(&mock_server)
            .await;

        let client = ClientBuilder::new()
            .server(mock_server.uri())
            .build()
            .unwrap();
        let value = client.request(Method::GET, &route, None).await.unwrap();
        assert_eq!(
            value,
            serde_json::json!({"id": 1}),
            "content_type: {content_type:?}"
        );
    }
}

#[tokio::test]
async fn malformed_json_still_errors() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/broken"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("{", "application/json"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();
    let err = client
        .request(Method::GET, "/broken", None)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Parse(_)));
}

fn client_for(mock_server: &MockServer) -> Client {
    ClientBuilder::new()
        .server(mock_server.uri())
        .config_paths(vec![])
        .max_response_bytes(64)
        .build()
        .unwrap()
}

#[tokio::test]
async fn metadata_exposes_link_headers_without_following_them() {
    let first = r#"<https://elsewhere.invalid/jobs?offset=1>; rel="next""#;
    let prev = r#"<https://elsewhere.invalid/jobs?offset=0>; rel="prev""#;
    let cases: [(&str, &[&str]); 4] = [
        ("/first", &[first]),
        ("/middle", &[first, prev]),
        ("/final", &[prev]),
        ("/latest", &[]),
    ];
    let mock_server = MockServer::start().await;
    for (route, links) in cases {
        let mut response =
            ResponseTemplate::new(200).set_body_json(serde_json::json!({"jobs": []}));
        for link in links {
            response = response.append_header("link", *link);
        }
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .expect(1)
            .mount(&mock_server)
            .await;
    }

    let client = client_for(&mock_server);
    for (route, links) in cases {
        let response = client
            .request_with_metadata(Method::GET, route, None)
            .await
            .unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(
            response.body,
            ApiResponse::Json(serde_json::json!({"jobs": []}))
        );
        let got: Vec<_> = response.headers.get_all("link").iter().collect();
        assert_eq!(got, links, "{route}");
        assert!(!format!("{response:?}").contains("elsewhere.invalid"));
    }
    assert_eq!(mock_server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn metadata_comes_from_the_final_response_after_a_redirect() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/old"))
        .respond_with(
            ResponseTemplate::new(302)
                .insert_header("location", "/new")
                .insert_header("link", "</stale>; rel=\"next\""),
        )
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/new"))
        .respond_with(
            ResponseTemplate::new(201)
                .insert_header("link", "</fresh>; rel=\"next\"")
                .set_body_raw("ok", "text/plain"),
        )
        .mount(&mock_server)
        .await;

    let response = client_for(&mock_server)
        .request_with_metadata(Method::GET, "/old", None)
        .await
        .unwrap();
    assert_eq!(response.status, StatusCode::CREATED);
    assert_eq!(response.headers["link"], "</fresh>; rel=\"next\"");
    assert_eq!(response.body, ApiResponse::Text("ok".to_owned()));
}

#[tokio::test]
async fn metadata_request_keeps_the_body_checks() {
    let mock_server = MockServer::start().await;
    let routes = [
        (
            "/big",
            ResponseTemplate::new(200).set_body_string("x".repeat(65)),
        ),
        (
            "/broken",
            ResponseTemplate::new(200).set_body_raw("{", "application/json"),
        ),
        ("/empty", ResponseTemplate::new(204)),
        (
            "/missing",
            ResponseTemplate::new(404).set_body_string("x".repeat(9 * 1024)),
        ),
    ];
    for (route, response) in routes {
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(response)
            .mount(&mock_server)
            .await;
    }

    let client = client_for(&mock_server);
    let get = |route| client.request_with_metadata(Method::GET, route, None);

    assert!(matches!(
        get("/big").await,
        Err(Error::BodyTooLarge { limit: 64 })
    ));
    assert!(matches!(get("/broken").await, Err(Error::Parse(_))));
    let empty = get("/empty").await.unwrap();
    assert_eq!(empty.status, StatusCode::NO_CONTENT);
    assert_eq!(empty.body, ApiResponse::Empty);
    match get("/missing").await {
        Err(Error::Request { status, body, .. }) => {
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body.len(), 8 * 1024);
        }
        other => panic!("expected Error::Request, got {other:?}"),
    }
}

#[tokio::test]
async fn json_string_and_text_are_distinguishable() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/json-string"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("\"ok\"", "application/json"))
        .mount(&mock_server)
        .await;
    Mock::given(method("GET"))
        .and(path("/text-ok"))
        .respond_with(ResponseTemplate::new(200).set_body_raw("ok", "text/html"))
        .mount(&mock_server)
        .await;

    let client = ClientBuilder::new()
        .server(mock_server.uri())
        .build()
        .unwrap();

    let json = client
        .request_typed(Method::GET, "/json-string", None)
        .await
        .unwrap();
    assert_eq!(json, ApiResponse::Json(serde_json::json!("ok")));

    let text = client
        .request_typed(Method::GET, "/text-ok", None)
        .await
        .unwrap();
    assert_eq!(text, ApiResponse::Text("ok".to_owned()));
}
