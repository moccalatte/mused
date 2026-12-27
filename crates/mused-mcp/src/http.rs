//! Axum Streamable HTTP & SSE MCP transport with non-loopback refusal, constant-time
//! Bearer auth, and DNS-rebinding protection (loopback-only `Host`/`Origin` checks).

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, ORIGIN, WWW_AUTHENTICATE};
use axum::http::{HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use mused_core::MusedError;
use serde::Deserialize;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::protocol::handle_jsonrpc_value;
use crate::tools::McpToolRegistry;

/// Return true only when `host` is `localhost` or a valid loopback IP address (`127.0.0.0/8`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    let mut cleaned = host.trim();
    if cleaned.is_empty() {
        return false;
    }
    if cleaned.starts_with('[') && cleaned.ends_with(']') && cleaned.len() >= 2 {
        cleaned = cleaned[1..cleaned.len() - 1].trim();
    }
    if cleaned.eq_ignore_ascii_case("localhost") {
        return true;
    }
    cleaned
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Refuse non-loopback HTTP/SSE bindings unless a non-empty bearer
/// token or explicit override is set. MCP wording; see
/// [`validate_http_binding_for`] for other services.
pub fn validate_http_binding(
    host: &str,
    token: Option<&str>,
    allow_unauthenticated: bool,
) -> Result<(), MusedError> {
    validate_http_binding_for(
        host,
        token,
        allow_unauthenticated,
        "MCP HTTP/SSE server",
        "MUSED_MCP_TOKEN",
    )
}

/// [`validate_http_binding`] with the service name and token env var
/// named in the refusal, so `mused serve` does not tell the operator
/// to set the MCP token (2026-12-28 sweep).
pub fn validate_http_binding_for(
    host: &str,
    token: Option<&str>,
    allow_unauthenticated: bool,
    service: &str,
    token_env: &str,
) -> Result<(), MusedError> {
    if is_loopback_host(host) {
        return Ok(());
    }
    if token.map(str::trim).is_some_and(|t| !t.is_empty()) {
        return Ok(());
    }
    if allow_unauthenticated {
        return Ok(());
    }
    Err(MusedError::Config(format!(
        "Refusing to bind {service} to non-loopback host {host:?} without authentication. Provide --token or set {token_env}, bind to a loopback host (127.0.0.1, localhost, ::1), or pass --allow-unauthenticated to override."
    )))
}

/// Validate the optional `:port` suffix of a `Host`-style authority.
/// Returns the bare host part when the authority is well-formed.
fn strip_authority_port(authority: &str) -> Option<&str> {
    let authority = authority.trim();
    if authority.is_empty()
        || authority.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '@' | '/' | '\\' | '?' | '#')
        })
    {
        return None;
    }
    // Bracketed IPv6 literal, optionally followed by `:port`: `[::1]`, `[::1]:8765`.
    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        return match after {
            "" => Some(inside),
            _ => {
                let port = after.strip_prefix(':')?;
                valid_port(port).then_some(inside)
            }
        };
    }
    // Bare IPv6 loopback without brackets (tolerated; it carries no port).
    if authority == "::1" {
        return Some(authority);
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => valid_port(port).then_some(host),
        None => Some(authority),
    }
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| p <= 65535)
}

/// Return true only when a `Host` header value names a loopback host
/// (`127.0.0.0/8`, `localhost`, or `::1`), with or without a port.
/// Anything unparseable (userinfo, trailing-dot names, hex/octal IP forms,
/// zone IDs, bad ports) fails closed.
pub fn is_loopback_host_header(host: &str) -> bool {
    match strip_authority_port(host) {
        Some(bare) => is_loopback_host(bare),
        None => false,
    }
}

/// Return true only when an `Origin` header value is a serialized
/// `http://`/`https://` origin whose host is loopback (with or without a
/// port). The opaque origin `null`, non-HTTP schemes, and origins carrying
/// a path, query, fragment, or userinfo fail closed.
pub fn is_loopback_origin(origin: &str) -> bool {
    let origin = origin.trim();
    let Some((scheme, authority)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return false;
    }
    if authority.is_empty() || authority.contains(['/', '?', '#']) {
        return false;
    }
    is_loopback_host_header(authority)
}

/// DNS-rebinding guard for one request.
///
/// A present `Host` header must name a loopback host and a present `Origin`
/// header must be a loopback origin; either one failing rejects the request.
/// Absent headers are allowed so non-browser MCP clients (which typically
/// send no `Origin`, and in-process transports that set no `Host`) keep
/// working — a browser driving a rebinding attack always sends both.
pub fn validate_host_origin_headers(
    host: Option<&str>,
    origin: Option<&str>,
) -> Result<(), &'static str> {
    if let Some(host) = host {
        if !is_loopback_host_header(host) {
            return Err("forbidden_host");
        }
    }
    if let Some(origin) = origin {
        if !is_loopback_origin(origin) {
            return Err("forbidden_origin");
        }
    }
    Ok(())
}

/// Extract a single header value; duplicated or non-UTF8 values fail closed.
fn single_header<'a>(
    req: &'a Request,
    name: &axum::http::HeaderName,
) -> Result<Option<&'a str>, ()> {
    let mut values = req.headers().get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

async fn host_origin_guard_middleware(req: Request, next: Next) -> Response {
    let host = single_header(&req, &HOST);
    let origin = single_header(&req, &ORIGIN);
    let verdict = match (host, origin) {
        (Ok(host), Ok(origin)) => validate_host_origin_headers(host, origin),
        (Err(()), _) => Err("forbidden_host"),
        (_, Err(())) => Err("forbidden_origin"),
    };
    match verdict {
        Ok(()) => next.run(req).await,
        Err(code) => {
            // Never echo the rejected header value back to the caller.
            let body = serde_json::to_string(&json!({
                "ok": false,
                "code": code,
                "error": "Request rejected: Host and Origin headers must be loopback (DNS-rebinding protection)."
            }))
            .unwrap_or_else(|_| r#"{"ok":false,"code":"forbidden_host"}"#.to_string());
            let mut resp = (StatusCode::FORBIDDEN, body).into_response();
            resp.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            resp
        }
    }
}

#[derive(Clone)]
struct HttpState {
    registry: Arc<McpToolRegistry>,
    sse_sessions: Arc<Mutex<HashMap<String, mpsc::Sender<String>>>>,
}

#[derive(Debug, Deserialize)]
struct MessageQuery {
    session_id: Option<String>,
}

fn is_bearer_authorized(req: &Request, expected_token: &str) -> bool {
    let mut auth_headers = req.headers().get_all(AUTHORIZATION).iter();
    let Some(first) = auth_headers.next() else {
        return false;
    };
    if auth_headers.next().is_some() {
        return false;
    }
    let Ok(val) = first.to_str() else {
        return false;
    };
    let trimmed = val.trim();
    let Some((scheme, provided)) = trimmed.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let provided_bytes = provided.as_bytes();
    let expected_bytes = expected_token.as_bytes();
    if provided_bytes.len() != expected_bytes.len() {
        return false;
    }
    bool::from(provided_bytes.ct_eq(expected_bytes))
}

async fn bearer_auth_middleware(
    State(expected_token): State<Arc<String>>,
    req: Request,
    next: Next,
) -> Response {
    if is_bearer_authorized(&req, expected_token.as_str()) {
        return next.run(req).await;
    }
    let body = serde_json::to_string(&json!({
        "ok": false,
        "code": "unauthorized",
        "error": "Missing or invalid Bearer token."
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"code":"unauthorized"}"#.to_string());

    let mut resp = (StatusCode::UNAUTHORIZED, body).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(
        WWW_AUTHENTICATE,
        HeaderValue::from_static(r#"Bearer realm="mused-mcp""#),
    );
    resp
}

async fn handle_streamable_post(
    State(state): State<HttpState>,
    Json(payload): Json<Value>,
) -> Response {
    match handle_jsonrpc_value(&state.registry, payload).await {
        Some(resp) => (StatusCode::OK, Json(resp)).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn handle_streamable_get() -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>
{
    let (_tx, rx) = mpsc::channel::<String>(1);
    let stream = ReceiverStream::new(rx).map(|data| Ok(Event::default().data(data)));
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn handle_streamable_delete() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn handle_sse_connect(
    State(state): State<HttpState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let session_id = Uuid::new_v4().to_string();
    let (tx, rx) = mpsc::channel::<String>(64);
    {
        let mut sessions = state.sse_sessions.lock().await;
        sessions.insert(session_id.clone(), tx);
    }

    let endpoint_event = Event::default()
        .event("endpoint")
        .data(format!("/messages?session_id={session_id}"));

    let initial =
        futures_util::stream::once(async move { Ok::<Event, Infallible>(endpoint_event) });
    let updates = ReceiverStream::new(rx)
        .map(|msg| Ok::<Event, Infallible>(Event::default().event("message").data(msg)));

    Sse::new(initial.chain(updates)).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

async fn handle_sse_messages(
    State(state): State<HttpState>,
    Query(query): Query<MessageQuery>,
    Json(payload): Json<Value>,
) -> Response {
    let response = handle_jsonrpc_value(&state.registry, payload).await;
    if let Some(resp) = response {
        if let Some(sid) = query.session_id {
            let sender = { state.sse_sessions.lock().await.get(&sid).cloned() };
            if let Some(tx) = sender {
                if let Ok(encoded) = serde_json::to_string(&resp) {
                    let _ = tx.send(encoded).await;
                }
            }
            return (StatusCode::ACCEPTED, Json(resp)).into_response();
        }
        return (StatusCode::OK, Json(resp)).into_response();
    }
    StatusCode::ACCEPTED.into_response()
}

/// Build the Axum router serving both Streamable HTTP (`/mcp`) and SSE (`/sse`, `/messages`),
/// protected by constant-time Bearer token middleware when `token` is configured.
/// Every route also passes the DNS-rebinding guard (loopback-only `Host`/`Origin`),
/// which runs before Bearer auth and applies whether or not a token is set, so a
/// non-loopback bind still requires its token and never accepts a foreign `Host`.
pub fn build_http_router(registry: Arc<McpToolRegistry>, token: Option<String>) -> Router {
    let state = HttpState {
        registry,
        sse_sessions: Arc::new(Mutex::new(HashMap::new())),
    };

    let router = Router::new()
        .route(
            "/mcp",
            post(handle_streamable_post)
                .get(handle_streamable_get)
                .delete(handle_streamable_delete),
        )
        .route("/sse", get(handle_sse_connect))
        .route("/messages", post(handle_sse_messages))
        .with_state(state);

    let cleaned_token = token
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty());

    let router = if let Some(tok) = cleaned_token {
        router.layer(middleware::from_fn_with_state(
            Arc::new(tok),
            bearer_auth_middleware,
        ))
    } else {
        router
    };
    // Outermost layer: runs before Bearer auth on every route.
    router.layer(middleware::from_fn(host_origin_guard_middleware))
}

/// Validate host/auth binding, bind `TcpListener`, and serve the MCP HTTP/SSE router.
pub async fn serve_http(
    registry: Arc<McpToolRegistry>,
    host: &str,
    port: u16,
    token: Option<String>,
    allow_unauthenticated: bool,
) -> Result<(), MusedError> {
    validate_http_binding(host, token.as_deref(), allow_unauthenticated)?;

    let router = build_http_router(registry, token);
    let addr = resolve_bind_addr(host, port)?;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "mused MCP HTTP/SSE server listening");
    axum::serve(listener, router)
        .await
        .map_err(|e| MusedError::Config(format!("MCP HTTP server error: {e}")))
}

fn resolve_bind_addr(host: &str, port: u16) -> Result<SocketAddr, MusedError> {
    let trimmed = host.trim();
    if trimmed.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let ip: IpAddr = bare
        .parse()
        .map_err(|e| MusedError::Config(format!("Invalid bind host {host:?}: {e}")))?;
    Ok(SocketAddr::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::{is_loopback_host_header, is_loopback_origin, validate_host_origin_headers};

    #[test]
    fn loopback_host_headers_with_and_without_port_are_accepted() {
        for host in [
            "127.0.0.1",
            "127.0.0.1:8765",
            "127.53.0.9:1",
            "localhost",
            "LOCALHOST:8765",
            "LocalHost",
            "[::1]",
            "[::1]:8765",
            "::1",
        ] {
            assert!(is_loopback_host_header(host), "expected loopback: {host}");
        }
    }

    #[test]
    fn non_loopback_or_malformed_host_headers_are_rejected() {
        for host in [
            "",
            "example.com",
            "example.com:8765",
            "evil.localhost.example.com",
            "localhost.example.com",
            "localhost.",
            "192.168.1.20",
            "10.0.0.1:8765",
            "0.0.0.0",
            "[::]",
            "[fe80::1]:8765",
            "127.0.0.1@evil.example.com",
            "evil.example.com@127.0.0.1",
            "127.0.0.1:99999",
            "127.0.0.1:notaport",
            "127.0.0.1:",
            ":8765",
            "0x7f.0.0.1",
            "2130706433",
            "127.1",
            "[::1",
            "::1]:8765",
            "127.0.0.1/path",
            "127.0.0.1\\@evil.example.com",
        ] {
            assert!(!is_loopback_host_header(host), "expected rejection: {host}");
        }
    }

    #[test]
    fn loopback_origins_are_accepted() {
        for origin in [
            "http://127.0.0.1",
            "http://127.0.0.1:8765",
            "https://localhost:3000",
            "http://[::1]:8765",
            "HTTP://LOCALHOST",
        ] {
            assert!(
                is_loopback_origin(origin),
                "expected loopback origin: {origin}"
            );
        }
    }

    #[test]
    fn foreign_or_malformed_origins_are_rejected() {
        for origin in [
            "",
            "null",
            "https://evil.example.com",
            "http://evil.example.com:8765",
            "http://192.168.1.20:8765",
            "file://",
            "ws://127.0.0.1:8765",
            "http://127.0.0.1:8765/path",
            "http://user@127.0.0.1:8765",
            "http://127.0.0.1:8765?x=1",
            "127.0.0.1:8765",
            "//127.0.0.1:8765",
        ] {
            assert!(!is_loopback_origin(origin), "expected rejection: {origin}");
        }
    }

    #[test]
    fn absent_headers_pass_but_either_foreign_header_rejects() {
        // Non-browser clients send no Origin (and in-process transports no Host).
        assert!(validate_host_origin_headers(None, None).is_ok());
        assert!(validate_host_origin_headers(Some("127.0.0.1:8765"), None).is_ok());
        assert!(validate_host_origin_headers(None, Some("http://localhost:3000")).is_ok());
        assert!(
            validate_host_origin_headers(Some("[::1]:8765"), Some("http://[::1]:3000")).is_ok()
        );

        assert_eq!(
            validate_host_origin_headers(Some("evil.example.com"), None),
            Err("forbidden_host")
        );
        assert_eq!(
            validate_host_origin_headers(Some("127.0.0.1:8765"), Some("https://evil.example.com")),
            Err("forbidden_origin")
        );
        // A foreign Host rejects even when the Origin looks loopback, and vice versa.
        assert_eq!(
            validate_host_origin_headers(Some("evil.example.com"), Some("http://127.0.0.1")),
            Err("forbidden_host")
        );
    }
}
