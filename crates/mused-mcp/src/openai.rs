//! OpenAI-compatible model endpoint (`mused serve`): the third door of
//! the one binary, beside ACP (agent) and MCP (tools for a mandor).
//!
//! Models mirror the model semantics consumers already use:
//! `muse`/`muse-side` = persistent side chat per conversation (history
//! matched, only new messages sent), `muse-main` = the main chat,
//! `muse-ephemeral` = a fresh throwaway thread per request.
//! Client `tools` are emulated with a compact `<muse_tool>` block
//! protocol parsed back into OpenAI `tool_calls`. Streaming is SSE
//! with keep-alives; upstream turns are polled, so content arrives in
//! one chunk at turn end rather than token-by-token.
//!
//! Honest limits (also in README): sampling parameters
//! (`temperature`, `top_p`, `max_tokens`, `stop`, penalties, `seed`,
//! `n`, `logprobs`, ...) are accepted and ignored — one choice is
//! always returned and `finish_reason` is `stop` or `tool_calls`,
//! never `length`. `usage` is a chars/4 estimate. `image_url` parts
//! with a `data:` URI are uploaded; `http(s)` image URLs are NOT
//! fetched (SSRF surface) and degrade to a placeholder note. Reply
//! media is downloaded to `<state_dir>/serve-media/` and embedded as
//! a markdown `data:` URI when small enough; larger files are named
//! with their size instead of leaking a host path.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_LENGTH, HOST, ORIGIN};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use mused_core::{MuseClient, MusedError, SendOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::http::{
    is_loopback_host, is_loopback_host_header, is_loopback_origin, validate_http_binding_for,
};
use crate::tools::ApprovalWatcher;

pub const MODELS: [&str; 4] = ["muse", "muse-side", "muse-main", "muse-ephemeral"];

const MAX_BODY_BYTES: usize = 20 * 1024 * 1024;
const MAX_CONVERSATIONS: usize = 500;
const MAX_IMAGES_PER_TURN: usize = 4;
const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
/// Reply media at or below this size travels inline as a data URI.
const MAX_EMBED_BYTES: u64 = 1_000_000;

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub host: String,
    pub port: u16,
    pub token: Option<String>,
    pub allow_unauthenticated: bool,
    /// Per-account state dir; conversation mapping lives here.
    pub state_dir: PathBuf,
    pub timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Side,
    Main,
    Ephemeral,
}

fn mode_for_model(model: &str) -> Option<Mode> {
    match model.to_ascii_lowercase().as_str() {
        "muse" | "muse-side" => Some(Mode::Side),
        "muse-main" => Some(Mode::Main),
        "muse-ephemeral" => Some(Mode::Ephemeral),
        // gateway parity: small-model aliases some gateways probe with get
        // a throwaway thread instead of a 404.
        other if other.contains("haiku") => Some(Mode::Ephemeral),
        _ => None,
    }
}

/// Upstream operations the endpoint needs. The production impl wraps
/// `MuseClient` plus the smart approval watcher; tests substitute a
/// recording mock so the whole HTTP matrix runs without an account.
#[async_trait]
trait ServeBackend: Send + Sync {
    async fn send_turn(
        &self,
        prompt: &str,
        session_id: Option<String>,
        images: Vec<PathBuf>,
        timeout: Duration,
        media_dir: PathBuf,
    ) -> Result<Value, MusedError>;
    async fn thread_create(&self) -> Result<String, MusedError>;
    async fn thread_delete(&self, session_id: &str);
}

struct ClientBackend {
    client: Arc<MuseClient>,
}

#[async_trait]
impl ServeBackend for ClientBackend {
    async fn send_turn(
        &self,
        prompt: &str,
        session_id: Option<String>,
        images: Vec<PathBuf>,
        timeout: Duration,
        media_dir: PathBuf,
    ) -> Result<Value, MusedError> {
        // Smart approval watcher: green/yellow attributable to this
        // session auto-approve; red/unknown stay pending for a human
        // and are reported back in the result (never auto-approved).
        let watcher = ApprovalWatcher::start(
            Arc::clone(&self.client),
            session_id.clone(),
            true,
            session_id.is_none(),
        );
        let result = self
            .client
            .send(
                prompt,
                SendOptions {
                    session_id,
                    images,
                    timeout,
                    download_media: true,
                    download_dir: Some(media_dir),
                    ..SendOptions::default()
                },
            )
            .await;
        match result {
            Ok(v) => Ok(watcher.finish(v).await),
            Err(e) => {
                let _ = watcher.finish(json!({})).await;
                Err(e)
            }
        }
    }

    async fn thread_create(&self) -> Result<String, MusedError> {
        let created = self.client.thread_create(Some("[API] mused serve")).await?;
        created
            .get("session_id")
            .or_else(|| created.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .ok_or_else(|| MusedError::Config("thread create returned no session id".into()))
    }

    async fn thread_delete(&self, session_id: &str) {
        let _ = self.client.thread_delete(session_id).await;
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Conversation {
    session_id: String,
    synced: usize,
    prefix_hash: String,
    #[serde(default)]
    reply_hash: String,
    /// Hashes of every shape the client may resend our last reply in
    /// (content-only, content+tool_calls, null content+tool_calls).
    #[serde(default)]
    reply_hashes: Vec<String>,
    system_hash: String,
    tools_hash: String,
    updated_at: u64,
    /// Last reply, for idempotent exact-resend (retry) answers.
    #[serde(default)]
    cached_content: String,
    #[serde(default)]
    cached_tool_calls: Vec<Value>,
}

impl Conversation {
    fn reply_matches(&self, msg: &Value) -> bool {
        let h = hash_of(msg);
        h == self.reply_hash || self.reply_hashes.contains(&h)
    }
}

struct AppState {
    backend: Arc<dyn ServeBackend>,
    token: Option<String>,
    loopback_bind: bool,
    state_file: PathBuf,
    media_dir: PathBuf,
    timeout: Duration,
    conversations: Mutex<HashMap<String, Conversation>>,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl AppState {
    async fn conversation_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut locks = self.locks.lock().await;
        Arc::clone(
            locks
                .entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Drop a lock entry once nobody else holds or waits on it, so the
    /// map does not grow with every conversation ever seen. Safe under
    /// the map mutex: cloning a lock also happens under it, so a
    /// strong count of 2 (map + caller) proves no waiter exists.
    async fn release_lock(&self, key: &str, lock: &Arc<Mutex<()>>) {
        let mut locks = self.locks.lock().await;
        if Arc::strong_count(lock) == 2 {
            locks.remove(key);
        }
    }

    async fn persist(&self) {
        let map = self.conversations.lock().await;
        if let Some(parent) = self.state_file.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        if let Ok(text) = serde_json::to_string(&*map) {
            let tmp = self.state_file.with_extension("json.tmp");
            if tokio::fs::write(&tmp, text).await.is_ok() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))
                            .await;
                }
                let _ = tokio::fs::rename(&tmp, &self.state_file).await;
            }
        }
    }
}

fn hash_of(value: &Value) -> String {
    let mut h = Sha256::new();
    h.update(serde_json::to_string(value).unwrap_or_default().as_bytes());
    hex::encode(h.finalize())
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

type ApiErr = (StatusCode, String, &'static str, Option<&'static str>);

fn api_error(status: StatusCode, message: &str, code: &str) -> Response {
    api_error_param(status, message, code, None)
}

fn api_error_param(status: StatusCode, message: &str, code: &str, param: Option<&str>) -> Response {
    let kind = match status {
        StatusCode::UNAUTHORIZED => "authentication_error",
        StatusCode::NOT_FOUND => "invalid_request_error",
        s if s.is_server_error() => "server_error",
        _ => "invalid_request_error",
    };
    (
        status,
        Json(json!({"error": {"message": message, "type": kind, "param": param, "code": code}})),
    )
        .into_response()
}

fn err_response(e: ApiErr) -> Response {
    api_error_param(e.0, &e.1, e.2, e.3)
}

fn authorized(state: &AppState, req: &Request) -> bool {
    // DNS-rebinding guard on loopback binds: a present Host/Origin must
    // name a loopback host.
    if state.loopback_bind {
        if let Some(host) = req.headers().get(HOST).and_then(|v| v.to_str().ok()) {
            if !is_loopback_host_header(host) {
                return false;
            }
        }
        if let Some(origin) = req.headers().get(ORIGIN).and_then(|v| v.to_str().ok()) {
            if !is_loopback_origin(origin) {
                return false;
            }
        }
    }
    let Some(token) = &state.token else {
        return true;
    };
    let bearer = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
        })
        .unwrap_or("");
    let api_key = req
        .headers()
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    [bearer, api_key].iter().any(|c| {
        !c.is_empty() && c.len() == token.len() && bool::from(c.as_bytes().ct_eq(token.as_bytes()))
    })
}

fn unauthorized() -> Response {
    api_error(
        StatusCode::UNAUTHORIZED,
        "invalid api key",
        "invalid_api_key",
    )
}

fn model_object(id: &str) -> Value {
    json!({"id": id, "object": "model", "created": 0, "owned_by": "mused"})
}

async fn list_models(State(state): State<Arc<AppState>>, req: Request) -> Response {
    if !authorized(&state, &req) {
        return unauthorized();
    }
    Json(json!({"object": "list", "data": MODELS.iter().map(|m| model_object(m)).collect::<Vec<_>>()}))
        .into_response()
}

async fn get_model(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    req: Request,
) -> Response {
    if !authorized(&state, &req) {
        return unauthorized();
    }
    // Consistent with chat: case-insensitive, haiku aliases resolve.
    let lower = id.to_ascii_lowercase();
    if MODELS.contains(&lower.as_str()) {
        Json(model_object(&lower)).into_response()
    } else if mode_for_model(&id).is_some() {
        Json(model_object(&id)).into_response()
    } else {
        api_error(StatusCode::NOT_FOUND, "model not found", "model_not_found")
    }
}

async fn not_found() -> Response {
    api_error(
        StatusCode::NOT_FOUND,
        "unknown endpoint; this server implements GET /v1/models, GET /v1/models/{id}, POST /v1/chat/completions",
        "not_found",
    )
}

async fn method_not_allowed() -> Response {
    api_error(
        StatusCode::METHOD_NOT_ALLOWED,
        "method not allowed for this endpoint",
        "method_not_allowed",
    )
}

/// URL of an image content part, across the shapes clients send:
/// `{"type":"image_url","image_url":{"url":...}}`,
/// `{"type":"input_image","image_url":"..."}`.
fn image_part_url(part: &Value) -> Option<&str> {
    let v = part.get("image_url")?;
    v.as_str().or_else(|| v.get("url").and_then(|u| u.as_str()))
}

/// Plain-text rendering of one OpenAI message (content string or parts).
fn message_text(msg: &Value) -> String {
    match msg.get("content") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(|p| {
                let kind = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
                match kind {
                    "text" | "input_text" | "output_text" | "refusal" => p
                        .get("text")
                        .or_else(|| p.get("refusal"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string),
                    "image_url" | "input_image" => Some(
                        match image_part_url(p) {
                            Some(u) if u.starts_with("data:") => "[image attached by client]",
                            Some(_) => {
                                "[image URL not fetched by this endpoint; only data: URIs are uploaded]"
                            }
                            None => "[image part without URL omitted]",
                        }
                        .to_string(),
                    ),
                    "input_audio" | "audio" => {
                        Some("[audio part not supported by this endpoint]".to_string())
                    }
                    "file" | "input_file" => {
                        Some("[file part not supported by this endpoint]".to_string())
                    }
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

/// Render a slice of messages, resolving `role:"tool"` names from the
/// assistant `tool_calls` that produced them (OpenAI tool messages
/// carry `tool_call_id`, not `name`).
fn render_messages(messages: &[Value], name_source: &[Value]) -> String {
    let mut names: HashMap<String, String> = HashMap::new();
    for msg in name_source {
        if let Some(calls) = msg.get("tool_calls").and_then(|v| v.as_array()) {
            for call in calls {
                if let (Some(id), Some(name)) = (
                    call.get("id").and_then(|v| v.as_str()),
                    call.pointer("/function/name").and_then(|v| v.as_str()),
                ) {
                    names.insert(id.to_string(), name.to_string());
                }
            }
        }
    }
    messages
        .iter()
        .map(|msg| render_message(msg, &names))
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn render_message(msg: &Value, tool_names: &HashMap<String, String>) -> String {
    let role = msg.get("role").and_then(|v| v.as_str()).unwrap_or("user");
    let text = message_text(msg);
    match role {
        "tool" | "function" => {
            let name = msg
                .get("name")
                .and_then(|v| v.as_str())
                .or_else(|| {
                    msg.get("tool_call_id")
                        .and_then(|v| v.as_str())
                        .and_then(|id| tool_names.get(id).map(String::as_str))
                })
                .unwrap_or("tool");
            format!("[Tool result from {name}]\n{text}")
        }
        "assistant" => {
            let mut out = text;
            if let Some(calls) = msg.get("tool_calls").and_then(|v| v.as_array()) {
                for call in calls {
                    let name = call
                        .pointer("/function/name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let args = call
                        .pointer("/function/arguments")
                        .and_then(|v| v.as_str())
                        .unwrap_or("{}");
                    out.push_str(&format!("\n<muse_tool name=\"{name}\">{args}</muse_tool>"));
                }
            }
            format!("[Assistant]\n{}", out.trim())
        }
        "system" | "developer" => format!("[System]\n{text}"),
        _ => text,
    }
}

#[derive(Clone)]
struct ToolSpec {
    name: String,
    description: String,
    parameters: Value,
}

/// OpenAI function-name shape; anything else would break the
/// `<muse_tool name="...">` block protocol, so it is dropped.
fn valid_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Forced tool name from `tool_choice` / legacy `function_call`, if any.
fn forced_tool_name(body: &Value) -> Option<String> {
    body.get("tool_choice")
        .and_then(|v| v.pointer("/function/name").or_else(|| v.get("name")))
        .or_else(|| body.get("function_call").and_then(|v| v.get("name")))
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn tools_disabled(body: &Value) -> bool {
    body.get("tool_choice").and_then(|v| v.as_str()) == Some("none")
        || body.get("function_call").and_then(|v| v.as_str()) == Some("none")
}

fn tool_call_required(body: &Value) -> bool {
    body.get("tool_choice").and_then(|v| v.as_str()) == Some("required")
        || forced_tool_name(body).is_some()
}

/// Declared client tools: modern `tools` plus legacy `functions`.
/// Built-in tool types (web_search, file_search, ...) have no client
/// function to call and are dropped.
fn declared_tools(body: &Value) -> Vec<ToolSpec> {
    let mut out = Vec::new();
    if let Some(tools) = body.get("tools").and_then(|v| v.as_array()) {
        for t in tools {
            let kind = t.get("type").and_then(|v| v.as_str()).unwrap_or("function");
            if kind != "function" {
                continue;
            }
            let f = t.get("function").unwrap_or(t);
            if let Some(spec) = tool_spec_of(f) {
                out.push(spec);
            }
        }
    }
    if let Some(functions) = body.get("functions").and_then(|v| v.as_array()) {
        for f in functions {
            if let Some(spec) = tool_spec_of(f) {
                out.push(spec);
            }
        }
    }
    out
}

fn tool_spec_of(f: &Value) -> Option<ToolSpec> {
    let name = f.get("name").and_then(|v| v.as_str())?.to_string();
    if !valid_tool_name(&name) {
        return None;
    }
    Some(ToolSpec {
        name,
        description: f
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        parameters: f
            .get("parameters")
            .cloned()
            .unwrap_or_else(|| json!({"type": "object"})),
    })
}

fn tool_specs(body: &Value) -> Vec<ToolSpec> {
    if tools_disabled(body) {
        return Vec::new();
    }
    let forced = forced_tool_name(body);
    declared_tools(body)
        .into_iter()
        .filter(|s| forced.as_ref().is_none_or(|f| &s.name == f))
        .collect()
}

fn tools_preamble(body: &Value, specs: &[ToolSpec]) -> String {
    if specs.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "[Client tools] These tools run on the client, not here: do not use your own browser/tools to substitute. To call one, emit exactly this block in your visible reply, then stop:\n<muse_tool name=\"NAME\">JSON_OBJECT</muse_tool>\n",
    );
    out.push_str(if tool_call_required(body) {
        "You MUST call one of these tools now.\n"
    } else {
        "Call a tool when the task needs it; otherwise answer normally.\n"
    });
    for spec in specs {
        out.push_str(&format!(
            "- {}: {}\n  JSON Schema: {}\n",
            spec.name,
            spec.description,
            serde_json::to_string(&spec.parameters).unwrap_or_default()
        ));
    }
    out
}

fn wants_json(body: &Value) -> bool {
    matches!(
        body.pointer("/response_format/type")
            .and_then(|v| v.as_str()),
        Some("json_object" | "json_schema")
    )
}

fn output_instruction(body: &Value) -> String {
    match body
        .pointer("/response_format/type")
        .and_then(|v| v.as_str())
    {
        Some("json_object") => "[Output] Reply with a single valid JSON object only.\n".to_string(),
        Some("json_schema") => format!(
            "[Output] Reply with JSON only, matching this schema: {}\n",
            serde_json::to_string(
                body.pointer("/response_format/json_schema/schema")
                    .unwrap_or(&Value::Null)
            )
            .unwrap_or_default()
        ),
        _ => String::new(),
    }
}

/// Strip a markdown code fence around a JSON reply; strict JSON
/// consumers choke on ```json wrappers the model adds anyway.
fn strip_json_fence(text: &str) -> String {
    let t = text.trim();
    if let Some(rest) = t.strip_prefix("```") {
        let rest = rest.strip_prefix("json").unwrap_or(rest);
        if let Some(inner) = rest.trim().strip_suffix("```") {
            return inner.trim().to_string();
        }
    }
    text.to_string()
}

/// Parse tool-call arguments leniently: bare object, fenced object, or
/// an object embedded in prose. Returns canonical JSON text.
fn parse_tool_args(raw: &str) -> Option<String> {
    let candidates = [
        raw.trim().to_string(),
        strip_json_fence(raw),
        match (raw.find('{'), raw.rfind('}')) {
            (Some(a), Some(b)) if b > a => raw[a..=b].to_string(),
            _ => String::new(),
        },
    ];
    for cand in candidates {
        if let Ok(v) = serde_json::from_str::<Value>(&cand) {
            if v.is_object() {
                return serde_json::to_string(&v).ok();
            }
        }
    }
    None
}

/// Parse `<muse_tool name="x">{...}</muse_tool>` blocks out of a reply.
/// Returns (cleaned text, tool_calls). Unknown tool names and
/// unparseable arguments are dropped back into text so nothing is
/// silently executed by the client.
fn parse_tool_calls(text: &str, allowed: &[ToolSpec]) -> (String, Vec<Value>) {
    let mut calls = Vec::new();
    let mut cleaned = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<muse_tool name=\"") {
        let after = &rest[start + "<muse_tool name=\"".len()..];
        let Some(name_end) = after.find('"') else {
            break;
        };
        let name = &after[..name_end];
        let Some(tag_end) = after[name_end..].find('>') else {
            break;
        };
        let body_start = name_end + tag_end + 1;
        let Some(close) = after[body_start..].find("</muse_tool>") else {
            break;
        };
        let args_raw = after[body_start..body_start + close].trim();
        let consumed =
            start + "<muse_tool name=\"".len() + body_start + close + "</muse_tool>".len();
        let parsed = if allowed.iter().any(|s| s.name == name) {
            parse_tool_args(args_raw)
        } else {
            None
        };
        if let Some(arguments) = parsed {
            cleaned.push_str(&rest[..start]);
            calls.push(json!({
                "id": format!("call_{}", Uuid::new_v4().simple()),
                "type": "function",
                "function": {"name": name, "arguments": arguments},
            }));
        } else {
            cleaned.push_str(&rest[..consumed]);
        }
        rest = &rest[consumed..];
    }
    cleaned.push_str(rest);
    (cleaned.trim().to_string(), calls)
}

/// Decode `data:` URI image parts from the messages being sent into
/// temp files for upload. Newest images win the per-turn cap; invalid
/// or oversize parts are skipped (the placeholder text already says
/// an image was attached). Caller deletes the files after the turn.
fn extract_images(messages: &[Value]) -> Vec<PathBuf> {
    let mut urls: Vec<&str> = Vec::new();
    for msg in messages {
        if let Some(parts) = msg.get("content").and_then(|v| v.as_array()) {
            for part in parts {
                let kind = part.get("type").and_then(|v| v.as_str()).unwrap_or("");
                if matches!(kind, "image_url" | "input_image") {
                    if let Some(u) = image_part_url(part) {
                        if u.starts_with("data:") {
                            urls.push(u);
                        }
                    }
                }
            }
        }
    }
    if urls.len() > MAX_IMAGES_PER_TURN {
        urls.drain(..urls.len() - MAX_IMAGES_PER_TURN);
    }
    let mut files = Vec::new();
    for url in urls {
        let Some((meta, data)) = url[5..].split_once(',') else {
            continue;
        };
        if !meta.to_ascii_lowercase().contains(";base64") {
            continue;
        }
        let mime = meta.split(';').next().unwrap_or("").to_ascii_lowercase();
        let ext = match mime.as_str() {
            "image/png" => "png",
            "image/jpeg" => "jpg",
            "image/gif" => "gif",
            "image/webp" => "webp",
            "image/bmp" => "bmp",
            _ => continue,
        };
        let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data.trim()) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > MAX_IMAGE_BYTES {
            continue;
        }
        let path =
            std::env::temp_dir().join(format!("mused-serve-img-{}.{ext}", Uuid::new_v4().simple()));
        if std::fs::write(&path, &bytes).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            files.push(path);
        }
    }
    files
}

fn mime_for_name(name: &str) -> Option<&'static str> {
    let ext = name.rsplit('.').next()?.to_ascii_lowercase();
    Some(match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "bmp" => "image/bmp",
        "svg" => "image/svg+xml",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "pdf" => "application/pdf",
        _ => return None,
    })
}

fn human_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

/// One reply resource rendered for an API client: embedded data URI
/// when the downloaded file is small, otherwise an honest note naming
/// the file (basename only — never a host path).
fn render_resource(res: &Value) -> String {
    let raw_name = res
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("attachment");
    let name = raw_name
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("attachment");
    let downloaded = res.get("downloaded").and_then(|v| v.as_bool()) == Some(true);
    let local = res.get("local_path").and_then(|v| v.as_str());
    if downloaded {
        if let Some(path) = local {
            if let Ok(meta) = std::fs::metadata(path) {
                let size = meta.len();
                if size <= MAX_EMBED_BYTES {
                    if let (Some(mime), Ok(bytes)) = (mime_for_name(name), std::fs::read(path)) {
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                        let bang = if mime.starts_with("image/") { "!" } else { "" };
                        return format!("{bang}[{name}](data:{mime};base64,{b64})");
                    }
                }
                return format!(
                    "[Attached file: {name} ({}) — saved on the mused host under serve-media/; too large or unsupported type to embed in this reply]",
                    human_size(size)
                );
            }
        }
    }
    format!(
        "[Attached file: {name} — could not be downloaded from the Muse VM through this endpoint]"
    )
}

/// Make reply media usable through the endpoint: replace dead
/// `sandbox://` markdown links with the rendered resource (matched by
/// basename) or an honest note, strip bare sandbox tokens, and append
/// any resources the text did not already link.
fn render_media(content: &str, resources: &[Value]) -> String {
    let mut by_basename: HashMap<String, usize> = HashMap::new();
    for (i, res) in resources.iter().enumerate() {
        if let Some(name) = res.get("name").and_then(|v| v.as_str()) {
            let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
            by_basename.insert(base.to_string(), i);
        }
    }
    let mut consumed: HashSet<usize> = HashSet::new();
    let mut out = String::with_capacity(content.len());
    let mut rest = content;
    while let Some(start) = rest.find("](sandbox://") {
        let url_start = start + "](".len();
        let Some(rel_end) = rest[url_start..].find(')') else {
            break;
        };
        let url = &rest[url_start..url_start + rel_end];
        // Link text starts at the last '[' before the ']('.
        let label_start = rest[..start].rfind('[').unwrap_or(start);
        let bang = label_start > 0 && rest.as_bytes()[label_start - 1] == b'!';
        let emit_from = if bang { label_start - 1 } else { label_start };
        let base = url.rsplit('/').next().unwrap_or(url);
        out.push_str(&rest[..emit_from]);
        if let Some(&idx) = by_basename.get(base) {
            consumed.insert(idx);
            out.push_str(&render_resource(&resources[idx]));
        } else {
            let label = &rest[label_start + 1..start];
            if label.is_empty() || label == base {
                out.push_str(&format!(
                    "`{base}` (file on the Muse VM; not available through this endpoint)"
                ));
            } else {
                out.push_str(&format!(
                    "`{label}` (`{base}` on the Muse VM; not available through this endpoint)"
                ));
            }
        }
        rest = &rest[url_start + rel_end + 1..];
    }
    out.push_str(rest);
    // Bare sandbox:// tokens outside markdown links.
    let mut cleaned = String::with_capacity(out.len());
    let mut rest = out.as_str();
    while let Some(start) = rest.find("sandbox://") {
        let tail = &rest[start..];
        let end = tail
            .find(|c: char| c.is_whitespace() || matches!(c, ')' | ']' | '"' | '\''))
            .unwrap_or(tail.len());
        let base = tail[..end].rsplit('/').next().unwrap_or("");
        cleaned.push_str(&rest[..start]);
        cleaned.push_str(&format!("`{base}`"));
        rest = &tail[end..];
    }
    cleaned.push_str(rest);
    let mut result = cleaned.trim().to_string();
    for (i, res) in resources.iter().enumerate() {
        if !consumed.contains(&i) {
            if !result.is_empty() {
                result.push_str("\n\n");
            }
            result.push_str(&render_resource(res));
        }
    }
    result
}

/// Approvals from this turn still waiting on a human (red/unknown are
/// never auto-approved). Pre-existing ones are not this turn's.
fn pending_approval_count(result: &Value) -> usize {
    result
        .get("pending_approvals")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter(|i| i.get("preexisting").and_then(|v| v.as_bool()) != Some(true))
                .count()
        })
        .unwrap_or(0)
}

struct Validated {
    model: String,
    mode: Mode,
    messages: Vec<Value>,
}

/// Validate everything that can be rejected before an upstream turn
/// exists, so streaming clients get a real HTTP status instead of a
/// 200 stream carrying an error chunk.
fn validate_body(body: &Value) -> Result<Validated, ApiErr> {
    if !body.is_object() {
        return Err((
            StatusCode::BAD_REQUEST,
            "request body must be a JSON object".into(),
            "invalid_request",
            None,
        ));
    }
    let model = match body.get("model") {
        Some(Value::String(m)) if !m.trim().is_empty() => m.clone(),
        _ => {
            return Err((
                StatusCode::BAD_REQUEST,
                "model is required and must be a non-empty string".into(),
                "invalid_request",
                Some("model"),
            ))
        }
    };
    let mode = mode_for_model(&model).ok_or((
        StatusCode::NOT_FOUND,
        format!("model {model:?} not found"),
        "model_not_found",
        Some("model"),
    ))?;
    let messages = body
        .get("messages")
        .and_then(|v| v.as_array())
        .filter(|m| !m.is_empty())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "messages must be a non-empty array".into(),
            "invalid_request",
            Some("messages"),
        ))?
        .clone();
    let mut has_input = false;
    for msg in &messages {
        let role = msg.get("role").and_then(|v| v.as_str()).ok_or((
            StatusCode::BAD_REQUEST,
            "every message must be an object with a string role".into(),
            "invalid_request",
            Some("messages"),
        ))?;
        match role {
            "system" | "developer" | "assistant" => {}
            "user" | "tool" | "function" => has_input = true,
            other => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("unknown message role {other:?}"),
                    "invalid_request",
                    Some("messages"),
                ))
            }
        }
    }
    if !has_input {
        return Err((
            StatusCode::BAD_REQUEST,
            "messages must include at least one user or tool message".into(),
            "invalid_request",
            Some("messages"),
        ));
    }
    if tool_call_required(body) && !tools_disabled(body) {
        let declared = declared_tools(body);
        if declared.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "tool_choice requires a tool call but no valid function tools were declared".into(),
                "invalid_request",
                Some("tool_choice"),
            ));
        }
        if let Some(forced) = forced_tool_name(body) {
            if !declared.iter().any(|s| s.name == forced) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("tool_choice names undeclared tool {forced:?}"),
                    "invalid_request",
                    Some("tool_choice"),
                ));
            }
        }
    }
    Ok(Validated {
        model,
        mode,
        messages,
    })
}

struct TurnOutcome {
    content: String,
    tool_calls: Vec<Value>,
}

fn map_upstream_error(e: MusedError) -> ApiErr {
    match e {
        MusedError::Auth(_) => (
            StatusCode::UNAUTHORIZED,
            "muse session not authenticated; run mused login".into(),
            "upstream_auth",
            None,
        ),
        MusedError::Timeout(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            "upstream turn timed out".into(),
            "upstream_timeout",
            None,
        ),
        other => {
            // Detail goes to the operator log, not the API client:
            // upstream errors can carry host paths and payloads.
            let detail = other.to_string();
            eprintln!(
                "mused serve: upstream error: {}",
                detail.chars().take(300).collect::<String>()
            );
            (
                StatusCode::BAD_GATEWAY,
                "upstream Muse turn failed; see mused serve log".into(),
                "upstream_error",
                None,
            )
        }
    }
}

async fn run_turn(state: &AppState, body: &Value, v: &Validated) -> Result<TurnOutcome, ApiErr> {
    let messages = &v.messages;
    let specs = tool_specs(body);
    let system_text: Vec<String> = messages
        .iter()
        .take_while(|m| {
            matches!(
                m.get("role").and_then(|r| r.as_str()),
                Some("system" | "developer")
            )
        })
        .map(message_text)
        .collect();
    let system_hash = hash_of(&json!(system_text));
    let tools_hash = hash_of(&json!(specs
        .iter()
        .map(|s| json!([s.name, s.description, s.parameters]))
        .collect::<Vec<_>>()));

    // Conversation identity: explicit id wins; else fingerprint of
    // system + first user message + model + OpenAI `user` field (the
    // same conversation resends all of them; distinct end users who
    // open with the same words do not collide).
    let explicit = body
        .get("conversation_id")
        .and_then(|x| x.as_str())
        .map(str::to_string);
    let first_user = messages
        .iter()
        .find(|m| m.get("role").and_then(|r| r.as_str()) == Some("user"))
        .map(message_text)
        .unwrap_or_default();
    let end_user = body.get("user").and_then(|x| x.as_str()).unwrap_or("");
    let key = match &explicit {
        Some(id) => format!("explicit:{}", hash_of(&json!(id))),
        None => format!(
            "auto:{}",
            hash_of(&json!([
                system_hash,
                first_user,
                v.model.to_ascii_lowercase(),
                end_user
            ]))
        ),
    };

    // Locking: side chats serialize per conversation, the main chat
    // serializes globally (it is one thread), ephemeral never waits.
    let lock_key = match v.mode {
        Mode::Side => key.clone(),
        Mode::Main => "mode:main".to_string(),
        Mode::Ephemeral => format!("mode:ephemeral:{}", Uuid::new_v4().simple()),
    };
    let lock = state.conversation_lock(&lock_key).await;
    let guard = lock.lock().await;
    let result = run_turn_locked(
        state,
        body,
        v,
        &key,
        &specs,
        &system_text,
        &system_hash,
        &tools_hash,
    )
    .await;
    drop(guard);
    state.release_lock(&lock_key, &lock).await;
    result
}

#[allow(clippy::too_many_arguments)]
async fn run_turn_locked(
    state: &AppState,
    body: &Value,
    v: &Validated,
    key: &str,
    specs: &[ToolSpec],
    system_text: &[String],
    system_hash: &str,
    tools_hash: &str,
) -> Result<TurnOutcome, ApiErr> {
    let messages = &v.messages;
    let previous = if v.mode == Mode::Side {
        state.conversations.lock().await.get(key).cloned()
    } else {
        None
    };

    // Idempotent retry: the exact same history we already answered.
    if let Some(prev) = &previous {
        if messages.len() == prev.synced
            && prev.system_hash == system_hash
            && hash_of(&Value::Array(messages.clone())) == prev.prefix_hash
        {
            return Ok(TurnOutcome {
                content: prev.cached_content.clone(),
                tool_calls: prev.cached_tool_calls.clone(),
            });
        }
    }

    // Incremental start: prefix matches what we synced and the next
    // message is the assistant reply we produced (or absent). A
    // *different* assistant reply at that position is a divergent
    // branch: replay into a fresh thread instead of polluting the
    // stored one with a second, conflicting history.
    let mut incremental_from: Option<usize> = None;
    if let Some(prev) = &previous {
        if prev.system_hash == system_hash
            && messages.len() > prev.synced
            && hash_of(&Value::Array(messages[..prev.synced].to_vec())) == prev.prefix_hash
        {
            let next = &messages[prev.synced];
            if next.get("role").and_then(|r| r.as_str()) == Some("assistant") {
                if prev.reply_matches(next) {
                    incremental_from = Some(prev.synced + 1);
                }
            } else {
                incremental_from = Some(prev.synced);
            }
        }
    }
    let reuse = previous.is_some() && incremental_from.is_some();

    // Build the prompt before creating any thread, so a contentless
    // request never leaks an empty upstream thread.
    let sent_messages: Vec<Value>;
    let mut prompt = String::new();
    match incremental_from {
        Some(start) if reuse => {
            sent_messages = messages[start..].to_vec();
            if previous
                .as_ref()
                .is_some_and(|p| p.tools_hash != tools_hash)
            {
                prompt.push_str(&tools_preamble(body, specs));
            }
            prompt.push_str(&output_instruction(body));
            prompt.push_str(&render_messages(&sent_messages, messages));
        }
        _ => {
            // Full replay into a fresh thread (or main): system + tools
            // preamble first, then the transcript. A single user
            // message is sent bare, like a normal chat.
            let non_system: Vec<Value> = messages
                .iter()
                .filter(|m| {
                    !matches!(
                        m.get("role").and_then(|r| r.as_str()),
                        Some("system" | "developer")
                    )
                })
                .cloned()
                .collect();
            sent_messages = non_system.clone();
            if !system_text.is_empty() {
                prompt.push_str(&format!("[System]\n{}\n\n", system_text.join("\n")));
            }
            prompt.push_str(&tools_preamble(body, specs));
            prompt.push_str(&output_instruction(body));
            if non_system.len() == 1
                && non_system[0].get("role").and_then(|r| r.as_str()) == Some("user")
            {
                prompt.push_str(&message_text(&non_system[0]));
            } else {
                prompt.push_str(&render_messages(&non_system, messages));
            }
        }
    }
    let images = extract_images(&sent_messages);
    let new_text_empty = sent_messages
        .iter()
        .all(|m| message_text(m).trim().is_empty() && m.get("tool_calls").is_none());
    if prompt.trim().is_empty() || (new_text_empty && images.is_empty()) {
        for f in &images {
            let _ = std::fs::remove_file(f);
        }
        return Err((
            StatusCode::BAD_REQUEST,
            "no new message content".into(),
            "invalid_request",
            Some("messages"),
        ));
    }

    let session_id: Option<String> = match v.mode {
        Mode::Main => None,
        Mode::Ephemeral => Some(
            state
                .backend
                .thread_create()
                .await
                .map_err(map_upstream_error)?,
        ),
        Mode::Side => {
            if reuse {
                previous.as_ref().map(|p| p.session_id.clone())
            } else {
                Some(
                    state
                        .backend
                        .thread_create()
                        .await
                        .map_err(map_upstream_error)?,
                )
            }
        }
    };

    let send_result = state
        .backend
        .send_turn(
            &prompt,
            session_id.clone(),
            images.clone(),
            state.timeout,
            state.media_dir.clone(),
        )
        .await;
    for f in &images {
        let _ = std::fs::remove_file(f);
    }
    let result = match send_result {
        Ok(v) => v,
        Err(e) => {
            // Do not leak a fresh thread for a turn that never ran.
            if let Some(sid) = &session_id {
                if v.mode == Mode::Ephemeral || (v.mode == Mode::Side && !reuse) {
                    state.backend.thread_delete(sid).await;
                }
            }
            return Err(map_upstream_error(e));
        }
    };

    if result.get("status").and_then(|s| s.as_str()) == Some("still_running") {
        if v.mode == Mode::Ephemeral {
            if let Some(sid) = &session_id {
                state.backend.thread_delete(sid).await;
            }
        }
        let pending = pending_approval_count(&result);
        let message = if pending > 0 {
            format!(
                "turn still running at timeout; {pending} approval(s) from this turn are waiting for a human decision (red/unknown tier is never auto-approved) — decide in the Muse app, then retry"
            )
        } else {
            "turn still running at timeout".into()
        };
        return Err((
            StatusCode::GATEWAY_TIMEOUT,
            message,
            "upstream_timeout",
            None,
        ));
    }

    let raw_text = result
        .get("text")
        .and_then(|t| t.as_str())
        .unwrap_or("")
        .to_string();
    let (mut content, mut tool_calls) = parse_tool_calls(&raw_text, specs);
    // tool_choice=required/forced but the model answered in prose
    // (live: it used its own weather lookup instead of the client
    // tool). One repair turn in the same thread, in-thread.
    if tool_call_required(body) && !specs.is_empty() && tool_calls.is_empty() {
        if let Some(sid) = &session_id {
            let names = specs
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let repair = format!(
                "[Client tools] Your last reply did not call a client tool, but one is required ({names}). Reply with ONLY the <muse_tool name=\"NAME\">JSON_OBJECT</muse_tool> block for the right tool and arguments. No prose, no own-tool lookup."
            );
            if let Ok(repair_result) = state
                .backend
                .send_turn(
                    &repair,
                    Some(sid.clone()),
                    Vec::new(),
                    state.timeout,
                    state.media_dir.clone(),
                )
                .await
            {
                let raw = repair_result
                    .get("text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("");
                let (c2, calls2) = parse_tool_calls(raw, specs);
                if !calls2.is_empty() {
                    content = c2;
                    tool_calls = calls2;
                }
            }
        }
    }

    if wants_json(body) && tool_calls.is_empty() {
        content = strip_json_fence(&content);
    }
    // Media + approval notes would corrupt a JSON-mode reply; in JSON
    // mode only dead sandbox links are rewritten.
    let resources = result
        .get("resources")
        .and_then(|r| r.as_array())
        .cloned()
        .unwrap_or_default();
    if wants_json(body) {
        content = render_media(&content, &[]);
    } else if !resources.is_empty() || content.contains("sandbox://") {
        content = render_media(&content, &resources);
    }
    let pending = pending_approval_count(&result);
    if pending > 0 && !wants_json(body) {
        content.push_str(&format!(
            "\n\n[Note: {pending} approval(s) from this turn are still waiting for a human decision (red/unknown tier is never auto-approved); decide in the Muse app.]"
        ));
    }

    let resolved_session = result
        .get("session_id")
        .and_then(|s| s.as_str())
        .map(str::to_string)
        .or_else(|| session_id.clone());

    if v.mode == Mode::Side {
        if let Some(sid) = &resolved_session {
            // Every shape the client may resend this reply in.
            let mut reply_hashes = vec![hash_of(&json!({"role": "assistant", "content": content}))];
            if !tool_calls.is_empty() {
                reply_hashes.push(hash_of(&json!({
                    "role": "assistant",
                    "content": if content.is_empty() { Value::Null } else { json!(content) },
                    "tool_calls": tool_calls,
                })));
                reply_hashes.push(hash_of(&json!({
                    "role": "assistant",
                    "content": content,
                    "tool_calls": tool_calls,
                })));
            }
            let mut map = state.conversations.lock().await;
            map.insert(
                key.to_string(),
                Conversation {
                    session_id: sid.clone(),
                    synced: messages.len(),
                    prefix_hash: hash_of(&Value::Array(messages.clone())),
                    reply_hash: reply_hashes[0].clone(),
                    reply_hashes,
                    system_hash: system_hash.to_string(),
                    tools_hash: tools_hash.to_string(),
                    updated_at: now_secs(),
                    cached_content: content.clone(),
                    cached_tool_calls: tool_calls.clone(),
                },
            );
            // Bound state growth: evict oldest conversations.
            while map.len() > MAX_CONVERSATIONS {
                let oldest = map
                    .iter()
                    .filter(|(k, _)| k.as_str() != key)
                    .min_by_key(|(_, c)| c.updated_at)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        map.remove(&k);
                    }
                    None => break,
                }
            }
            drop(map);
            state.persist().await;
        }
    }
    if v.mode == Mode::Ephemeral {
        if let Some(sid) = &session_id {
            state.backend.thread_delete(sid).await;
        }
    }
    Ok(TurnOutcome {
        content,
        tool_calls,
    })
}

fn completion_chars(outcome: &TurnOutcome) -> usize {
    outcome.content.len()
        + outcome
            .tool_calls
            .iter()
            .map(|c| {
                c.pointer("/function/arguments")
                    .and_then(|a| a.as_str())
                    .map(str::len)
                    .unwrap_or(0)
            })
            .sum::<usize>()
}

fn completion_json(model: &str, outcome: &TurnOutcome, prompt_chars: usize) -> Value {
    let mut message = json!({"role": "assistant", "content": outcome.content});
    if !outcome.tool_calls.is_empty() {
        message["tool_calls"] = json!(outcome.tool_calls);
        if outcome.content.is_empty() {
            message["content"] = Value::Null;
        }
    }
    json!({
        "id": format!("chatcmpl-{}", Uuid::new_v4().simple()),
        "object": "chat.completion",
        "created": now_secs(),
        "model": model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": if outcome.tool_calls.is_empty() { "stop" } else { "tool_calls" },
        }],
        "usage": usage_json(prompt_chars, completion_chars(outcome)),
    })
}

/// Estimated usage (chars/4). The upstream protocol does not report
/// real token counts to this endpoint; README says so.
fn usage_json(prompt_chars: usize, completion_chars: usize) -> Value {
    let prompt_tokens = prompt_chars / 4;
    let completion_tokens = completion_chars / 4;
    json!({
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "total_tokens": prompt_tokens + completion_tokens,
    })
}

async fn chat_completions(State(state): State<Arc<AppState>>, req: Request) -> Response {
    if !authorized(&state, &req) {
        return unauthorized();
    }
    if let Some(len) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > MAX_BODY_BYTES {
            return api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
                "payload_too_large",
            );
        }
    }
    let bytes = match axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(_) => {
            return api_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large or unreadable",
                "payload_too_large",
            )
        }
    };
    let body: Value = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                &format!("invalid JSON: {e}"),
                "invalid_request",
            )
        }
    };
    let validated = match validate_body(&body) {
        Ok(v) => v,
        Err(e) => return err_response(e),
    };
    let prompt_chars = bytes.len();
    let stream = body
        .get("stream")
        .and_then(|s| s.as_bool())
        .unwrap_or(false);
    let include_usage = body
        .pointer("/stream_options/include_usage")
        .and_then(|s| s.as_bool())
        .unwrap_or(false);

    if !stream {
        return match run_turn(&state, &body, &validated).await {
            Ok(outcome) => {
                Json(completion_json(&validated.model, &outcome, prompt_chars)).into_response()
            }
            Err(e) => err_response(e),
        };
    }

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);
    let id = format!("chatcmpl-{}", Uuid::new_v4().simple());
    tokio::spawn(async move {
        let model = validated.model.clone();
        let chunk = |delta: Value, finish: Option<&str>| {
            Event::default().data(
                json!({
                    "id": id, "object": "chat.completion.chunk", "created": now_secs(), "model": model,
                    "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
                })
                .to_string(),
            )
        };
        let _ = tx
            .send(Ok(chunk(json!({"role": "assistant", "content": ""}), None)))
            .await;
        // If the client disconnects mid-turn the sends below fail and
        // are dropped; the upstream turn still completes and a side
        // conversation caches its reply, so an exact retry is answered
        // from cache instead of re-running or hanging.
        match run_turn(&state, &body, &validated).await {
            Ok(outcome) => {
                if !outcome.content.is_empty() {
                    let _ = tx
                        .send(Ok(chunk(json!({"content": outcome.content}), None)))
                        .await;
                }
                if !outcome.tool_calls.is_empty() {
                    let calls: Vec<Value> = outcome
                        .tool_calls
                        .iter()
                        .enumerate()
                        .map(|(i, c)| {
                            let mut c = c.clone();
                            c["index"] = json!(i);
                            c
                        })
                        .collect();
                    let _ = tx.send(Ok(chunk(json!({"tool_calls": calls}), None))).await;
                }
                let finish = if outcome.tool_calls.is_empty() {
                    "stop"
                } else {
                    "tool_calls"
                };
                let _ = tx.send(Ok(chunk(json!({}), Some(finish)))).await;
                if include_usage {
                    let usage_chunk = json!({
                        "id": id, "object": "chat.completion.chunk", "created": now_secs(), "model": model,
                        "choices": [], "usage": usage_json(prompt_chars, completion_chars(&outcome)),
                    });
                    let _ = tx
                        .send(Ok(Event::default().data(usage_chunk.to_string())))
                        .await;
                }
            }
            Err((_, message, code, _)) => {
                let err = json!({"error": {"message": message, "type": "server_error", "param": null, "code": code}});
                let _ = tx.send(Ok(Event::default().data(err.to_string()))).await;
            }
        }
        let _ = tx.send(Ok(Event::default().data("[DONE]"))).await;
    });
    Sse::new(ReceiverStream::new(rx))
        .keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(8))
                .text("keep-alive"),
        )
        .into_response()
}

fn build_openai_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/models", get(list_models).fallback(method_not_allowed))
        .route(
            "/v1/models/{id}",
            get(get_model).fallback(method_not_allowed),
        )
        .route(
            "/v1/chat/completions",
            post(chat_completions).fallback(method_not_allowed),
        )
        .route(
            "/healthz",
            get(|| async { Json(json!({"ok": true})) }).fallback(method_not_allowed),
        )
        .fallback(not_found)
        .with_state(state)
}

fn load_conversations(state_file: &PathBuf) -> HashMap<String, Conversation> {
    std::fs::read_to_string(state_file)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// Start the OpenAI-compatible endpoint. Loopback by default; a
/// non-loopback bind requires a bearer token (or explicit override),
/// same rule as the MCP HTTP transport.
pub async fn serve_openai(config: ServeConfig, client: Arc<MuseClient>) -> Result<(), MusedError> {
    // An empty/whitespace token is no token, not a lock-everyone-out
    // token no client can ever present.
    let token = config
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    validate_http_binding_for(
        &config.host,
        token.as_deref(),
        config.allow_unauthenticated,
        "mused serve (OpenAI-compatible endpoint)",
        "MUSED_SERVE_TOKEN",
    )?;
    let state_file = config.state_dir.join("serve-conversations.json");
    let state = Arc::new(AppState {
        backend: Arc::new(ClientBackend { client }),
        token,
        loopback_bind: is_loopback_host(&config.host),
        media_dir: config.state_dir.join("serve-media"),
        state_file: state_file.clone(),
        timeout: config.timeout,
        conversations: Mutex::new(load_conversations(&state_file)),
        locks: Mutex::new(HashMap::new()),
    });
    let listener = TcpListener::bind((config.host.as_str(), config.port))
        .await
        .map_err(|e| {
            MusedError::Config(format!("bind {}:{} failed: {e}", config.host, config.port))
        })?;
    eprintln!(
        "mused serve: OpenAI-compatible endpoint on http://{}:{} (models: {})",
        config.host,
        config.port,
        MODELS.join(", ")
    );
    axum::serve(listener, build_openai_router(state))
        .await
        .map_err(|e| MusedError::Config(format!("serve failed: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Clone)]
    struct Sent {
        prompt: String,
        session_id: Option<String>,
        images: usize,
    }

    struct MockBackend {
        replies: Mutex<VecDeque<Result<Value, MusedError>>>,
        sent: Mutex<Vec<Sent>>,
        created: AtomicUsize,
        deleted: Mutex<Vec<String>>,
        delay: Duration,
        in_flight: AtomicUsize,
        max_in_flight: AtomicUsize,
    }

    impl MockBackend {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                replies: Mutex::new(VecDeque::new()),
                sent: Mutex::new(Vec::new()),
                created: AtomicUsize::new(0),
                deleted: Mutex::new(Vec::new()),
                delay: Duration::ZERO,
                in_flight: AtomicUsize::new(0),
                max_in_flight: AtomicUsize::new(0),
            })
        }
        fn with_delay(delay: Duration) -> Arc<Self> {
            let mut m = Self::new();
            Arc::get_mut(&mut m).unwrap().delay = delay;
            m
        }
        async fn queue(&self, reply: Value) {
            self.replies.lock().await.push_back(Ok(reply));
        }
        async fn queue_err(&self, e: MusedError) {
            self.replies.lock().await.push_back(Err(e));
        }
        async fn prompts(&self) -> Vec<String> {
            self.sent
                .lock()
                .await
                .iter()
                .map(|s| s.prompt.clone())
                .collect()
        }
    }

    #[async_trait]
    impl ServeBackend for MockBackend {
        async fn send_turn(
            &self,
            prompt: &str,
            session_id: Option<String>,
            images: Vec<PathBuf>,
            _timeout: Duration,
            _media_dir: PathBuf,
        ) -> Result<Value, MusedError> {
            let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(now, Ordering::SeqCst);
            let seq = {
                let mut sent = self.sent.lock().await;
                sent.push(Sent {
                    prompt: prompt.to_string(),
                    session_id: session_id.clone(),
                    images: images.len(),
                });
                sent.len()
            };
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            match self.replies.lock().await.pop_front() {
                Some(Ok(mut v)) => {
                    if v.get("session_id").is_none() {
                        v["session_id"] = json!(session_id);
                    }
                    if v.get("status").is_none() {
                        v["status"] = json!("completed");
                    }
                    Ok(v)
                }
                Some(Err(e)) => Err(e),
                None => Ok(json!({
                    "status": "completed",
                    "session_id": session_id,
                    "text": format!("reply-{seq}"),
                })),
            }
        }
        async fn thread_create(&self) -> Result<String, MusedError> {
            let n = self.created.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(format!("thread-{n}"))
        }
        async fn thread_delete(&self, session_id: &str) {
            self.deleted.lock().await.push(session_id.to_string());
        }
    }

    struct TestServer {
        base: String,
        mock: Arc<MockBackend>,
        _dir: tempfile::TempDir,
        state_file: PathBuf,
    }

    async fn spawn(mock: Arc<MockBackend>, token: Option<&str>) -> TestServer {
        spawn_in(mock, token, tempfile::tempdir().unwrap()).await
    }

    async fn spawn_in(
        mock: Arc<MockBackend>,
        token: Option<&str>,
        dir: tempfile::TempDir,
    ) -> TestServer {
        let state_file = dir.path().join("serve-conversations.json");
        let state = Arc::new(AppState {
            backend: mock.clone(),
            token: token.map(str::to_string),
            loopback_bind: true,
            media_dir: dir.path().join("serve-media"),
            state_file: state_file.clone(),
            timeout: Duration::from_secs(30),
            conversations: Mutex::new(load_conversations(&state_file)),
            locks: Mutex::new(HashMap::new()),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, build_openai_router(state)).await;
        });
        TestServer {
            base: format!("http://{addr}"),
            mock,
            _dir: dir,
            state_file,
        }
    }

    fn chat_body(model: &str, messages: Value) -> Value {
        json!({"model": model, "messages": messages})
    }

    async fn post(srv: &TestServer, body: &Value) -> (StatusCode, Value) {
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/chat/completions", srv.base))
            .json(body)
            .send()
            .await
            .unwrap();
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap();
        let value: Value = resp.json().await.unwrap_or(Value::Null);
        (status, value)
    }

    fn content_of(v: &Value) -> &str {
        v.pointer("/choices/0/message/content")
            .and_then(|c| c.as_str())
            .unwrap_or("")
    }

    // ---- pure helpers (pre-existing coverage, kept) ----

    fn spec(name: &str) -> ToolSpec {
        ToolSpec {
            name: name.into(),
            description: String::new(),
            parameters: json!({"type": "object"}),
        }
    }

    #[test]
    fn model_modes_match_documented_semantics() {
        assert_eq!(mode_for_model("muse"), Some(Mode::Side));
        assert_eq!(mode_for_model("muse-side"), Some(Mode::Side));
        assert_eq!(mode_for_model("muse-main"), Some(Mode::Main));
        assert_eq!(mode_for_model("muse-ephemeral"), Some(Mode::Ephemeral));
        assert_eq!(mode_for_model("claude-haiku-4"), Some(Mode::Ephemeral));
        assert_eq!(mode_for_model("gpt-5"), None);
    }

    #[test]
    fn tool_call_blocks_parse_and_strip() {
        let text = "Checking.\n<muse_tool name=\"get_weather\">{\"city\":\"Jakarta\"}</muse_tool>";
        let (content, calls) = parse_tool_calls(text, &[spec("get_weather")]);
        assert_eq!(content, "Checking.");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0]["function"]["name"], "get_weather");
        assert_eq!(calls[0]["function"]["arguments"], "{\"city\":\"Jakarta\"}");
    }

    #[test]
    fn unknown_or_malformed_tool_blocks_stay_text() {
        let text = "<muse_tool name=\"rm_rf\">{}</muse_tool> and <muse_tool name=\"ok\">not json</muse_tool>";
        let (content, calls) = parse_tool_calls(text, &[spec("ok")]);
        assert!(calls.is_empty());
        assert!(content.contains("rm_rf"));
    }

    #[test]
    fn tool_args_repair_fences_and_prose() {
        let fenced = "<muse_tool name=\"ok\">```json\n{\"a\":1}\n```</muse_tool>";
        let (_, calls) = parse_tool_calls(fenced, &[spec("ok")]);
        assert_eq!(calls[0]["function"]["arguments"], "{\"a\":1}");
        let prose = "<muse_tool name=\"ok\">args: {\"a\": 2} done</muse_tool>";
        let (_, calls) = parse_tool_calls(prose, &[spec("ok")]);
        assert_eq!(calls[0]["function"]["arguments"], "{\"a\":2}");
    }

    #[test]
    fn completion_shape_is_openai() {
        let outcome = TurnOutcome {
            content: "pong".into(),
            tool_calls: vec![],
        };
        let v = completion_json("muse-side", &outcome, 100);
        assert_eq!(v["object"], "chat.completion");
        assert_eq!(v["choices"][0]["message"]["content"], "pong");
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        assert!(v["usage"]["total_tokens"].as_u64().is_some());
    }

    // ---- protocol ----

    #[tokio::test]
    async fn models_list_get_alias_case_and_404() {
        let srv = spawn(MockBackend::new(), None).await;
        let c = reqwest::Client::new();
        let v: Value = c
            .get(format!("{}/v1/models", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v["object"], "list");
        let ids: Vec<&str> = v["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, MODELS);
        for (path, want) in [
            ("/v1/models/muse-side", 200),
            ("/v1/models/MUSE-SIDE", 200),
            ("/v1/models/claude-haiku-4", 200),
            ("/v1/models/gpt-5", 404),
            ("/v1/models/..%2f..%2fetc", 404),
        ] {
            let r = c.get(format!("{}{path}", srv.base)).send().await.unwrap();
            assert_eq!(r.status().as_u16(), want, "{path}");
            if want == 404 {
                let v: Value = r.json().await.unwrap();
                assert_eq!(v["error"]["code"], "model_not_found");
            }
        }
    }

    #[tokio::test]
    async fn auth_bearer_x_api_key_and_rebinding_guards() {
        let srv = spawn(MockBackend::new(), Some("s3cret-token")).await;
        let c = reqwest::Client::new();
        let url = format!("{}/v1/models", srv.base);
        assert_eq!(c.get(&url).send().await.unwrap().status(), 401);
        assert_eq!(
            c.get(&url)
                .bearer_auth("wrong")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            c.get(&url)
                .bearer_auth("s3cret-token")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            c.get(&url)
                .header("authorization", "BEARER s3cret-token")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            c.get(&url)
                .header("x-api-key", "s3cret-token")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        // DNS-rebinding guards on loopback: foreign Origin/Host rejected
        // even with a valid token.
        assert_eq!(
            c.get(&url)
                .bearer_auth("s3cret-token")
                .header("origin", "http://evil.example")
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        assert_eq!(
            c.get(&url)
                .bearer_auth("s3cret-token")
                .header("origin", "http://127.0.0.1:9999")
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        // Health stays unauthenticated and reveals nothing but ok.
        let v: Value = c
            .get(format!("{}/healthz", srv.base))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(v, json!({"ok": true}));
    }

    #[tokio::test]
    async fn protocol_errors_are_openai_shaped() {
        let srv = spawn(MockBackend::new(), None).await;
        let c = reqwest::Client::new();
        // Unknown path / wrong method / unimplemented OpenAI surface.
        for (method, path, want, code) in [
            ("GET", "/v1/embeddings", 404, "not_found"),
            ("POST", "/v1/models", 405, "method_not_allowed"),
            ("GET", "/v1/chat/completions", 405, "method_not_allowed"),
            ("DELETE", "/v1/models/muse", 405, "method_not_allowed"),
        ] {
            let r = c
                .request(method.parse().unwrap(), format!("{}{path}", srv.base))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status().as_u16(), want, "{method} {path}");
            let v: Value = r.json().await.unwrap();
            assert_eq!(v["error"]["code"], code, "{method} {path}");
        }
        // Malformed JSON.
        let r = c
            .post(format!("{}/v1/chat/completions", srv.base))
            .header("content-type", "application/json")
            .body("{not json")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
        // Field validation, each with param named.
        for (body, want, param) in [
            (
                json!({"messages": [{"role": "user", "content": "hi"}]}),
                400,
                "model",
            ),
            (
                json!({"model": 42, "messages": [{"role": "user", "content": "hi"}]}),
                400,
                "model",
            ),
            (
                json!({"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]}),
                404,
                "model",
            ),
            (json!({"model": "muse"}), 400, "messages"),
            (json!({"model": "muse", "messages": []}), 400, "messages"),
            (json!({"model": "muse", "messages": "hi"}), 400, "messages"),
            (
                json!({"model": "muse", "messages": [{"content": "hi"}]}),
                400,
                "messages",
            ),
            (
                json!({"model": "muse", "messages": [{"role": "root", "content": "hi"}]}),
                400,
                "messages",
            ),
            (
                json!({"model": "muse", "messages": [{"role": "system", "content": "be nice"}]}),
                400,
                "messages",
            ),
        ] {
            let (status, v) = post(&srv, &body).await;
            assert_eq!(status.as_u16(), want, "{body}");
            assert_eq!(v["error"]["param"], param, "{body}");
        }
        // Empty user content: 400 and no upstream thread leaked.
        let (status, _) = post(
            &srv,
            &chat_body("muse-ephemeral", json!([{"role": "user", "content": "  "}])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(srv.mock.created.load(Ordering::SeqCst), 0);
        // Oversize body: 413, not 400.
        let big = json!({"model": "muse", "messages": [{"role": "user", "content": "x".repeat(MAX_BODY_BYTES)}]});
        let (status, v) = post(&srv, &big).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(v["error"]["code"], "payload_too_large");
    }

    #[tokio::test]
    async fn chat_non_stream_and_stream_shapes() {
        let srv = spawn(MockBackend::new(), None).await;
        srv.mock.queue(json!({"text": "pong"})).await;
        let (status, v) = post(
            &srv,
            &chat_body(
                "muse-ephemeral",
                json!([{"role": "user", "content": "ping"}]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["object"], "chat.completion");
        assert_eq!(content_of(&v), "pong");
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        assert!(v["id"].as_str().unwrap().starts_with("chatcmpl-"));

        srv.mock.queue(json!({"text": "streamed"})).await;
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/chat/completions", srv.base))
            .json(&json!({
                "model": "muse-ephemeral", "stream": true,
                "stream_options": {"include_usage": true},
                "messages": [{"role": "user", "content": "ping again"}],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert!(resp.headers()["content-type"]
            .to_str()
            .unwrap()
            .contains("text/event-stream"));
        let text = resp.text().await.unwrap();
        let events: Vec<&str> = text.lines().filter(|l| l.starts_with("data:")).collect();
        assert_eq!(events.last().unwrap(), &"data: [DONE]");
        let chunks: Vec<Value> = events[..events.len() - 1]
            .iter()
            .map(|l| serde_json::from_str(l.trim_start_matches("data: ")).unwrap())
            .collect();
        assert_eq!(chunks[0]["choices"][0]["delta"]["role"], "assistant");
        assert_eq!(chunks[1]["choices"][0]["delta"]["content"], "streamed");
        assert_eq!(chunks[2]["choices"][0]["finish_reason"], "stop");
        assert_eq!(chunks[3]["choices"], json!([]));
        assert!(chunks[3]["usage"]["total_tokens"].as_u64().is_some());
        assert!(chunks
            .iter()
            .all(|c| c["object"] == "chat.completion.chunk"));

        // Stream validation errors are real HTTP statuses, not 200+chunk.
        let (status, v) = post(
            &srv,
            &json!({
                "model": "gpt-5", "stream": true,
                "messages": [{"role": "user", "content": "hi"}],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(v["error"]["code"], "model_not_found");
    }

    // ---- conversation semantics ----

    #[tokio::test]
    async fn side_history_incremental_cache_and_divergence() {
        let srv = spawn(MockBackend::new(), None).await;
        srv.mock.queue(json!({"text": "code is 42"})).await;
        let turn1 = chat_body(
            "muse-side",
            json!([
                {"role": "system", "content": "be terse"},
                {"role": "user", "content": "remember 42"},
            ]),
        );
        let (_, v1) = post(&srv, &turn1).await;
        assert_eq!(content_of(&v1), "code is 42");

        // Exact resend = idempotent retry, no second upstream turn.
        let (_, v_retry) = post(&srv, &turn1).await;
        assert_eq!(content_of(&v_retry), "code is 42");
        assert_eq!(srv.mock.sent.lock().await.len(), 1);

        // Follow-up sends only the new message, same thread.
        srv.mock.queue(json!({"text": "42"})).await;
        let (_, v2) = post(
            &srv,
            &chat_body(
                "muse-side",
                json!([
                    {"role": "system", "content": "be terse"},
                    {"role": "user", "content": "remember 42"},
                    {"role": "assistant", "content": "code is 42"},
                    {"role": "user", "content": "what code?"},
                ]),
            ),
        )
        .await;
        assert_eq!(content_of(&v2), "42");
        let sent = srv.mock.sent.lock().await;
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[1].prompt, "what code?");
        assert_eq!(sent[0].session_id, sent[1].session_id);
        drop(sent);

        // Divergent assistant reply branches into a fresh thread with
        // a full replay instead of polluting the stored one.
        srv.mock.queue(json!({"text": "branched"})).await;
        let (_, v3) = post(
            &srv,
            &chat_body(
                "muse-side",
                json!([
                    {"role": "system", "content": "be terse"},
                    {"role": "user", "content": "remember 42"},
                    {"role": "assistant", "content": "code is 99"},
                    {"role": "user", "content": "what code?"},
                ]),
            ),
        )
        .await;
        assert_eq!(content_of(&v3), "branched");
        let sent = srv.mock.sent.lock().await;
        assert_eq!(sent.len(), 3);
        assert_ne!(sent[2].session_id, sent[1].session_id);
        assert!(sent[2].prompt.contains("code is 99"), "{}", sent[2].prompt);
        assert!(sent[2].prompt.contains("[System]"), "{}", sent[2].prompt);
    }

    #[tokio::test]
    async fn parallel_conversations_do_not_cross() {
        let srv = spawn(MockBackend::with_delay(Duration::from_millis(50)), None).await;
        let mk = |id: &str, word: &str| {
            let base = srv.base.clone();
            let body = json!({
                "model": "muse-side", "conversation_id": id,
                "messages": [{"role": "user", "content": word}],
            });
            async move {
                let v: Value = reqwest::Client::new()
                    .post(format!("{base}/v1/chat/completions"))
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
                    .json()
                    .await
                    .unwrap();
                content_of(&v).to_string()
            }
        };
        let (a, b) = tokio::join!(mk("conv-a", "alpha"), mk("conv-b", "beta"));
        assert_ne!(a, b);
        let sent = srv.mock.sent.lock().await;
        assert_eq!(sent.len(), 2);
        assert_ne!(sent[0].session_id, sent[1].session_id);
        drop(sent);
        // Same first words, different OpenAI `user`: separate threads.
        for user in ["u1", "u2"] {
            let _ = post(
                &srv,
                &json!({
                    "model": "muse-side", "user": user,
                    "messages": [{"role": "user", "content": "hello"}],
                }),
            )
            .await;
        }
        let sent = srv.mock.sent.lock().await;
        assert_eq!(sent.len(), 4);
        assert_ne!(sent[2].session_id, sent[3].session_id);
    }

    #[tokio::test]
    async fn ephemeral_and_main_semantics() {
        let srv = spawn(MockBackend::with_delay(Duration::from_millis(40)), None).await;
        // Ephemeral: fresh thread per request, deleted after, parallel.
        let mk = |word: &str| {
            let base = srv.base.clone();
            let body = chat_body("muse-ephemeral", json!([{"role": "user", "content": word}]));
            async move {
                reqwest::Client::new()
                    .post(format!("{base}/v1/chat/completions"))
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
            }
        };
        let (r1, r2) = tokio::join!(mk("one"), mk("two"));
        assert_eq!(r1.status(), 200);
        assert_eq!(r2.status(), 200);
        assert_eq!(srv.mock.created.load(Ordering::SeqCst), 2);
        assert_eq!(srv.mock.deleted.lock().await.len(), 2);
        assert!(
            srv.mock.max_in_flight.load(Ordering::SeqCst) >= 2,
            "ephemeral must not serialize"
        );

        // Main: no session id, serialized globally.
        srv.mock.max_in_flight.store(0, Ordering::SeqCst);
        let mk_main = |word: &str| {
            let base = srv.base.clone();
            let body = chat_body("muse-main", json!([{"role": "user", "content": word}]));
            async move {
                reqwest::Client::new()
                    .post(format!("{base}/v1/chat/completions"))
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
            }
        };
        let (r1, r2) = tokio::join!(mk_main("m1"), mk_main("m2"));
        assert_eq!(r1.status(), 200);
        assert_eq!(r2.status(), 200);
        assert_eq!(
            srv.mock.max_in_flight.load(Ordering::SeqCst),
            1,
            "main must serialize"
        );
        let sent = srv.mock.sent.lock().await;
        assert!(sent[2..].iter().all(|s| s.session_id.is_none()));
    }

    #[tokio::test]
    async fn state_persists_across_restart_with_0600() {
        let dir = tempfile::tempdir().unwrap();
        let mock = MockBackend::new();
        mock.queue(json!({"text": "first"})).await;
        // Spawn in the kept dir, answer once, respawn over same state.
        let dir_path = dir.path().to_path_buf();
        let srv = spawn_in(mock.clone(), None, dir).await;
        let _ = post(
            &srv,
            &chat_body("muse-side", json!([{"role": "user", "content": "hi"}])),
        )
        .await;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&srv.state_file)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let dir2 = tempfile::tempdir().unwrap();
        // Point a fresh server at the same state file by copying it in
        // (before srv drops and its tempdir is deleted).
        std::fs::copy(
            dir_path.join("serve-conversations.json"),
            dir2.path().join("serve-conversations.json"),
        )
        .unwrap();
        drop(srv);
        mock.queue(json!({"text": "second"})).await;
        let srv2 = spawn_in(mock.clone(), None, dir2).await;
        let (_, v) = post(
            &srv2,
            &chat_body(
                "muse-side",
                json!([
                    {"role": "user", "content": "hi"},
                    {"role": "assistant", "content": "first"},
                    {"role": "user", "content": "again?"},
                ]),
            ),
        )
        .await;
        assert_eq!(content_of(&v), "second");
        let sent = mock.sent.lock().await;
        assert_eq!(sent.last().unwrap().prompt, "again?");
        assert_eq!(sent[0].session_id, sent.last().unwrap().session_id);
    }

    // ---- tools ----

    fn weather_tool() -> Value {
        json!({"type": "function", "function": {
            "name": "get_weather", "description": "weather lookup",
            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
        }})
    }

    #[tokio::test]
    async fn tools_auto_parallel_and_followup() {
        let srv = spawn(MockBackend::new(), None).await;
        srv.mock.queue(json!({"text": "<muse_tool name=\"get_weather\">{\"city\":\"Jakarta\"}</muse_tool>\n<muse_tool name=\"get_weather\">{\"city\":\"Bandung\"}</muse_tool>"})).await;
        let body = json!({
            "model": "muse-side", "tools": [weather_tool()],
            "messages": [{"role": "user", "content": "weather in both?"}],
        });
        let (status, v) = post(&srv, &body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
        assert!(v["choices"][0]["message"]["content"].is_null());
        let calls = v["choices"][0]["message"]["tool_calls"].as_array().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["function"]["arguments"], "{\"city\":\"Jakarta\"}");
        let call_id = calls[0]["id"].as_str().unwrap().to_string();
        // Preamble reached the model.
        assert!(srv.mock.prompts().await[0].contains("[Client tools]"));

        // Follow-up: assistant tool_calls resent verbatim + tool result
        // by tool_call_id only. Incremental: only the tool result is
        // sent, named correctly.
        srv.mock.queue(json!({"text": "sunny"})).await;
        let follow = json!({
            "model": "muse-side", "tools": [weather_tool()],
            "messages": [
                {"role": "user", "content": "weather in both?"},
                {"role": "assistant", "content": null, "tool_calls": calls},
                {"role": "tool", "tool_call_id": call_id, "content": "31C sunny"},
            ],
        });
        let (_, v2) = post(&srv, &follow).await;
        assert_eq!(content_of(&v2), "sunny");
        let prompts = srv.mock.prompts().await;
        assert_eq!(prompts[1], "[Tool result from get_weather]\n31C sunny");
        let sent = srv.mock.sent.lock().await;
        assert_eq!(sent[0].session_id, sent[1].session_id);
    }

    #[tokio::test]
    async fn tools_required_repair_forced_none_and_legacy() {
        let srv = spawn(MockBackend::new(), None).await;
        // required + prose first answer -> one repair turn.
        srv.mock
            .queue(json!({"text": "It is probably sunny."}))
            .await;
        srv.mock.queue(json!({"text": "<muse_tool name=\"get_weather\">{\"city\":\"Jakarta\"}</muse_tool>"})).await;
        let (_, v) = post(
            &srv,
            &json!({
                "model": "muse-ephemeral", "tools": [weather_tool()], "tool_choice": "required",
                "messages": [{"role": "user", "content": "weather?"}],
            }),
        )
        .await;
        assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");
        assert_eq!(srv.mock.sent.lock().await.len(), 2);
        assert!(srv.mock.prompts().await[1].contains("did not call a client tool"));

        // required without tools / forced undeclared: 400 before upstream.
        for body in [
            json!({"model": "muse", "tool_choice": "required",
                   "messages": [{"role": "user", "content": "x"}]}),
            json!({"model": "muse", "tools": [weather_tool()],
                   "tool_choice": {"type": "function", "function": {"name": "nope"}},
                   "messages": [{"role": "user", "content": "x"}]}),
        ] {
            let (status, v) = post(&srv, &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(v["error"]["param"], "tool_choice");
        }

        // Forced specific: only that tool in the preamble.
        srv.mock
            .queue(json!({"text": "<muse_tool name=\"get_weather\">{}</muse_tool>"}))
            .await;
        let other = json!({"type": "function", "function": {"name": "send_email", "parameters": {"type": "object"}}});
        let _ = post(
            &srv,
            &json!({
                "model": "muse-ephemeral", "tools": [weather_tool(), other],
                "tool_choice": {"type": "function", "function": {"name": "get_weather"}},
                "messages": [{"role": "user", "content": "weather?"}],
            }),
        )
        .await;
        let prompt = srv.mock.prompts().await.last().unwrap().clone();
        assert!(prompt.contains("get_weather"));
        assert!(!prompt.contains("send_email"), "{prompt}");
        assert!(prompt.contains("MUST call"));

        // tool_choice none: no preamble, emitted block stays text.
        srv.mock
            .queue(json!({"text": "<muse_tool name=\"get_weather\">{}</muse_tool>"}))
            .await;
        let (_, v) = post(
            &srv,
            &json!({
                "model": "muse-ephemeral", "tools": [weather_tool()], "tool_choice": "none",
                "messages": [{"role": "user", "content": "weather?"}],
            }),
        )
        .await;
        assert_eq!(v["choices"][0]["finish_reason"], "stop");
        assert!(content_of(&v).contains("muse_tool"));
        assert!(!srv
            .mock
            .prompts()
            .await
            .last()
            .unwrap()
            .contains("[Client tools]"));

        // Legacy functions + function_call.
        srv.mock
            .queue(
                json!({"text": "<muse_tool name=\"get_weather\">{\"city\":\"Solo\"}</muse_tool>"}),
            )
            .await;
        let (_, v) = post(
            &srv,
            &json!({
                "model": "muse-ephemeral",
                "functions": [{"name": "get_weather", "parameters": {"type": "object"}}],
                "function_call": {"name": "get_weather"},
                "messages": [{"role": "user", "content": "weather?"}],
            }),
        )
        .await;
        assert_eq!(v["choices"][0]["finish_reason"], "tool_calls");

        // Schema change under the same tool name re-sends the preamble
        // on the incremental turn.
        let srv2 = spawn(MockBackend::new(), None).await;
        srv2.mock.queue(json!({"text": "ok"})).await;
        let _ = post(
            &srv2,
            &json!({
                "model": "muse-side", "tools": [weather_tool()],
                "messages": [{"role": "user", "content": "hi"}],
            }),
        )
        .await;
        let mut changed = weather_tool();
        changed["function"]["parameters"] = json!({"type": "object", "properties": {"city": {"type": "string"}, "units": {"type": "string"}}});
        srv2.mock.queue(json!({"text": "ok2"})).await;
        let _ = post(
            &srv2,
            &json!({
                "model": "muse-side", "tools": [changed],
                "messages": [
                    {"role": "user", "content": "hi"},
                    {"role": "assistant", "content": "ok"},
                    {"role": "user", "content": "again"},
                ],
            }),
        )
        .await;
        assert!(srv2.mock.prompts().await[1].contains("units"));
    }

    // ---- input shapes ----

    #[tokio::test]
    async fn input_parts_images_and_sampling_params() {
        let srv = spawn(MockBackend::new(), None).await;
        // 1x1 PNG data URI uploads; http URL does not fetch.
        let png_b64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==";
        srv.mock.queue(json!({"text": "seen"})).await;
        let (status, v) = post(&srv, &json!({
            "model": "muse-ephemeral",
            "temperature": 0.7, "max_tokens": 100, "top_p": 0.9, "stop": ["END"],
            "frequency_penalty": 0.1, "presence_penalty": 0.2, "seed": 7, "n": 3,
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "describe"},
                {"type": "image_url", "image_url": {"url": format!("data:image/png;base64,{png_b64}")}},
                {"type": "image_url", "image_url": {"url": "https://example.com/x.png"}},
            ]}],
        })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_of(&v), "seen");
        assert_eq!(
            v["choices"].as_array().unwrap().len(),
            1,
            "n is ignored: one choice"
        );
        let sent = srv.mock.sent.lock().await;
        assert_eq!(sent[0].images, 1, "only the data URI uploads");
        assert!(
            sent[0].prompt.contains("image URL not fetched"),
            "{}",
            sent[0].prompt
        );
        drop(sent);

        // Invalid data URI and unknown part types never crash.
        srv.mock.queue(json!({"text": "fine"})).await;
        let (status, _) = post(&srv, &json!({
            "model": "muse-ephemeral",
            "messages": [{"role": "user", "content": [
                {"type": "text", "text": "hi"},
                {"type": "image_url", "image_url": {"url": "data:image/png;base64,!!!not-base64!!!"}},
                {"type": "input_audio", "input_audio": {"data": "AAAA", "format": "wav"}},
                {"type": "mystery", "whatever": true},
            ]}],
        })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(srv.mock.sent.lock().await[1].images, 0);

        // Multi-turn transcript replay renders every role.
        srv.mock.queue(json!({"text": "done"})).await;
        let _ = post(
            &srv,
            &json!({
                "model": "muse-ephemeral",
                "messages": [
                    {"role": "system", "content": "sys"},
                    {"role": "user", "content": "u1"},
                    {"role": "assistant", "content": "a1"},
                    {"role": "developer", "content": "dev note"},
                    {"role": "user", "content": "u2"},
                ],
            }),
        )
        .await;
        let prompt = srv.mock.prompts().await.last().unwrap().clone();
        assert!(prompt.contains("[System]\nsys"), "{prompt}");
        assert!(prompt.contains("[Assistant]\na1"), "{prompt}");
        assert!(prompt.contains("u2"), "{prompt}");
    }

    #[tokio::test]
    async fn response_format_json_object_and_schema() {
        let srv = spawn(MockBackend::new(), None).await;
        srv.mock
            .queue(json!({"text": "```json\n{\"a\": 1}\n```"}))
            .await;
        let (_, v) = post(
            &srv,
            &json!({
                "model": "muse-ephemeral", "response_format": {"type": "json_object"},
                "messages": [{"role": "user", "content": "json please"}],
            }),
        )
        .await;
        let parsed: Value = serde_json::from_str(content_of(&v)).unwrap();
        assert_eq!(parsed, json!({"a": 1}));
        assert!(srv.mock.prompts().await[0].contains("single valid JSON object"));

        srv.mock.queue(json!({"text": "{\"name\": \"x\"}"})).await;
        let _ = post(&srv, &json!({
            "model": "muse-ephemeral",
            "response_format": {"type": "json_schema", "json_schema": {
                "name": "thing", "schema": {"type": "object", "properties": {"name": {"type": "string"}}},
            }},
            "messages": [{"role": "user", "content": "json please"}],
        })).await;
        assert!(srv.mock.prompts().await[1].contains("\"name\""));
    }

    // ---- media ----

    #[tokio::test]
    async fn reply_media_embedded_or_named_never_host_path() {
        let dir = tempfile::tempdir().unwrap();
        let small = dir.path().join("pic.png");
        std::fs::write(&small, [0x89, b'P', b'N', b'G']).unwrap();
        let big = dir.path().join("movie.mp4");
        std::fs::write(&big, vec![0u8; (MAX_EMBED_BYTES + 1) as usize]).unwrap();
        let srv = spawn(MockBackend::new(), None).await;
        srv.mock.queue(json!({
            "text": "Here: ![pic](sandbox://workspace/your_files/pic.png) and [gone](sandbox://workspace/your_files/gone.pdf)",
            "resources": [
                {"name": "pic.png", "downloaded": true, "local_path": small.to_str().unwrap()},
                {"name": "movie.mp4", "downloaded": true, "local_path": big.to_str().unwrap()},
                {"name": "lost.zip", "downloaded": false, "skipped": "no downloadable remote_path"},
            ],
        })).await;
        let (_, v) = post(
            &srv,
            &chat_body(
                "muse-ephemeral",
                json!([{"role": "user", "content": "make media"}]),
            ),
        )
        .await;
        let content = content_of(&v);
        assert!(
            content.contains("![pic.png](data:image/png;base64,"),
            "{content}"
        );
        assert!(!content.contains("sandbox://"), "{content}");
        assert!(
            !content.contains(dir.path().to_str().unwrap()),
            "host path leaked: {content}"
        );
        assert!(content.contains("movie.mp4"), "{content}");
        assert!(content.contains("serve-media/"), "{content}");
        assert!(content.contains("lost.zip"), "{content}");
        assert!(content.contains("gone.pdf"), "{content}");
        // Small video embeds as a data-URI link.
        let clip = dir.path().join("clip.mp4");
        std::fs::write(&clip, [0u8; 16]).unwrap();
        srv.mock.queue(json!({
            "text": "clip ready",
            "resources": [{"name": "clip.mp4", "downloaded": true, "local_path": clip.to_str().unwrap()}],
        })).await;
        let (_, v) = post(
            &srv,
            &chat_body(
                "muse-ephemeral",
                json!([{"role": "user", "content": "assemble video"}]),
            ),
        )
        .await;
        assert!(
            content_of(&v).contains("[clip.mp4](data:video/mp4;base64,"),
            "{}",
            content_of(&v)
        );
    }

    // ---- resilience / security ----

    #[tokio::test]
    async fn pending_approvals_surfaced_and_upstream_errors_sanitized() {
        let srv = spawn(MockBackend::new(), None).await;
        // Still running because a red approval waits on a human: the
        // 504 says so instead of a bare timeout.
        srv.mock
            .queue(json!({
                "status": "still_running", "text": "",
                "pending_approvals": [{"approval_id": "a1", "tier": "red", "preexisting": false}],
            }))
            .await;
        let (status, v) = post(
            &srv,
            &chat_body(
                "muse-ephemeral",
                json!([{"role": "user", "content": "pay"}]),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
        assert!(
            v["error"]["message"]
                .as_str()
                .unwrap()
                .contains("waiting for a human"),
            "{v}"
        );
        assert_eq!(
            srv.mock.deleted.lock().await.len(),
            1,
            "ephemeral thread deleted on timeout"
        );

        // Completed with a pending approval: note appended.
        srv.mock
            .queue(json!({
                "text": "did the safe part",
                "pending_approvals": [{"approval_id": "a2", "tier": "red", "preexisting": false}],
            }))
            .await;
        let (_, v) = post(
            &srv,
            &chat_body(
                "muse-ephemeral",
                json!([{"role": "user", "content": "pay"}]),
            ),
        )
        .await;
        assert!(
            content_of(&v).contains("still waiting for a human"),
            "{}",
            content_of(&v)
        );

        // Upstream auth -> 401; generic upstream error -> sanitized 502.
        srv.mock
            .queue_err(MusedError::Auth(
                "cookie jar at /home/someone/secret".into(),
            ))
            .await;
        let (status, v) = post(
            &srv,
            &chat_body("muse-ephemeral", json!([{"role": "user", "content": "hi"}])),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(!v.to_string().contains("/home/someone"), "{v}");
        srv.mock
            .queue_err(MusedError::Config(
                "boom /home/someone/path token=abc".into(),
            ))
            .await;
        let (status, v) = post(
            &srv,
            &chat_body("muse-side", json!([{"role": "user", "content": "hi2"}])),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(!v.to_string().contains("/home/someone"), "{v}");
        // Fresh side thread from the failed turn was deleted, not leaked.
        assert!(srv.mock.deleted.lock().await.len() >= 2);
    }

    #[tokio::test]
    async fn client_disconnect_mid_stream_recovers_via_cache() {
        let srv = spawn(MockBackend::with_delay(Duration::from_millis(300)), None).await;
        srv.mock.queue(json!({"text": "slow reply"})).await;
        let body = json!({
            "model": "muse-side", "stream": true,
            "messages": [{"role": "user", "content": "slow"}],
        });
        let resp = reqwest::Client::new()
            .post(format!("{}/v1/chat/completions", srv.base))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        drop(resp); // disconnect while the turn runs
        tokio::time::sleep(Duration::from_millis(600)).await;
        // Server alive; exact retry answered from cache, one upstream turn.
        let (status, v) = post(
            &srv,
            &json!({
                "model": "muse-side",
                "messages": [{"role": "user", "content": "slow"}],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_of(&v), "slow reply");
        assert_eq!(srv.mock.sent.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn bind_rules_and_port_conflict_are_clear_errors() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = |host: &str, port: u16, token: Option<&str>| ServeConfig {
            host: host.into(),
            port,
            token: token.map(str::to_string),
            allow_unauthenticated: false,
            state_dir: dir.path().to_path_buf(),
            timeout: Duration::from_secs(5),
        };
        let client = || Arc::new(MuseClient::new(None, false, Duration::from_secs(5)));
        // Non-loopback without token refuses before binding.
        let err = serve_openai(cfg("0.0.0.0", 0, None), client())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("without authentication"), "{err}");
        // Empty token is no token (same refusal, not a lockout server).
        let err = serve_openai(cfg("0.0.0.0", 0, Some("  ")), client())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("without authentication"), "{err}");
        // Port conflict names the bind failure.
        let blocker = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = blocker.local_addr().unwrap().port();
        let err = serve_openai(cfg("127.0.0.1", port, None), client())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("bind"), "{err}");
        assert!(err.to_string().contains(&port.to_string()), "{err}");
    }

    #[tokio::test]
    async fn conversation_id_traversal_is_hashed_not_a_path() {
        let srv = spawn(MockBackend::new(), None).await;
        srv.mock.queue(json!({"text": "ok"})).await;
        let (status, _) = post(
            &srv,
            &json!({
                "model": "muse-side", "conversation_id": "../../etc/passwd",
                "messages": [{"role": "user", "content": "hi"}],
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let state = std::fs::read_to_string(&srv.state_file).unwrap();
        assert!(
            !state.contains("passwd"),
            "raw conversation_id persisted: {state}"
        );
        assert!(state.contains("explicit:"));
    }
}
