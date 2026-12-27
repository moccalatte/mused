//! DNS-rebinding guard on the MCP HTTP/SSE router: a present `Host` or
//! `Origin` header must be loopback; absent headers (non-browser clients)
//! and the existing Bearer-token behaviour are unchanged.

use std::collections::BTreeMap;
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use mused_core::{EnvMap, MuseClient};
use mused_mcp::{build_http_router, McpToolRegistry};
use serde_json::json;
use tempfile::TempDir;
use tower::ServiceExt;

fn test_router(tmp: &TempDir, token: Option<String>) -> axum::Router {
    let mut env: EnvMap = BTreeMap::new();
    env.insert(
        "MUSED_CONFIG_DIR".to_string(),
        tmp.path().join("config").display().to_string(),
    );
    env.insert(
        "MUSED_DOWNLOAD_DIR".to_string(),
        tmp.path().join("downloads").display().to_string(),
    );
    let client = Arc::new(MuseClient::new(Some(env), false, Duration::from_secs(5)));
    let cwd = tmp.path().join("work");
    let dl = tmp.path().join("downloads");
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&dl).unwrap();
    let registry = Arc::new(McpToolRegistry::new(client, cwd, dl, false, false));
    build_http_router(registry, token)
}

fn ping_request() -> axum::http::request::Builder {
    Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
}

fn ping_body() -> Body {
    Body::from(json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}).to_string())
}

#[tokio::test]
async fn foreign_host_or_origin_is_rejected_with_403() {
    let tmp = TempDir::new().unwrap();
    let app = test_router(&tmp, None);

    for (host, origin) in [
        (Some("evil.example.com"), None),
        (
            Some("evil.example.com:8765"),
            Some("http://evil.example.com"),
        ),
        (Some("192.168.1.20:8765"), None),
        (Some("127.0.0.1:8765"), Some("https://evil.example.com")),
        (None, Some("https://evil.example.com")),
        (None, Some("null")),
    ] {
        let mut builder = ping_request();
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        let resp = app
            .clone()
            .oneshot(builder.body(ping_body()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::FORBIDDEN,
            "host={host:?} origin={origin:?} must be rejected"
        );
    }

    // The SSE route is guarded too.
    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/sse")
                .header(header::HOST, "evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn loopback_or_absent_host_and_origin_are_allowed() {
    let tmp = TempDir::new().unwrap();
    let app = test_router(&tmp, None);

    for (host, origin) in [
        (None, None),
        (Some("127.0.0.1:8765"), None),
        (Some("localhost"), None),
        (Some("[::1]:8765"), None),
        (Some("127.0.0.1:8765"), Some("http://127.0.0.1:3000")),
        (None, Some("http://localhost:3000")),
    ] {
        let mut builder = ping_request();
        if let Some(host) = host {
            builder = builder.header(header::HOST, host);
        }
        if let Some(origin) = origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        let resp = app
            .clone()
            .oneshot(builder.body(ping_body()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "host={host:?} origin={origin:?} must be allowed"
        );
    }
}

#[tokio::test]
async fn guard_runs_before_bearer_auth_and_token_still_required() {
    let tmp = TempDir::new().unwrap();
    let app = test_router(&tmp, Some("super-secret-token".to_string()));

    // Foreign Host is rejected even with a valid token.
    let resp = app
        .clone()
        .oneshot(
            ping_request()
                .header(header::HOST, "evil.example.com")
                .header(header::AUTHORIZATION, "Bearer super-secret-token")
                .body(ping_body())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Loopback Host without a token still gets 401 (auth not weakened).
    let resp = app
        .clone()
        .oneshot(
            ping_request()
                .header(header::HOST, "127.0.0.1:8765")
                .body(ping_body())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Loopback Host with the token succeeds, no Origin needed.
    let resp = app
        .oneshot(
            ping_request()
                .header(header::HOST, "127.0.0.1:8765")
                .header(header::AUTHORIZATION, "Bearer super-secret-token")
                .body(ping_body())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}
