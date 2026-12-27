//! OpenAI-compatible model endpoint (`mused serve`): the third door of
//! the one binary, beside ACP (agent) and MCP (tools for a mandor).
//!
//! Models mirror the muse2chat semantics consumers already use:
//! `muse`/`muse-side` = persistent side chat per conversation (history
//! matched, only new messages sent), `muse-main` = the main chat,
//! `muse-ephemeral` = a fresh throwaway thread per request.
//! Client `tools` are emulated with a compact `<muse_tool>` block
//! protocol parsed back into OpenAI `tool_calls`. Streaming is SSE
//! with keep-alives; upstream turns are polled, so content arrives in
//! one chunk at turn end rather than token-by-token.

use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Request, State};
use axum::http::header::{AUTHORIZATION, HOST, ORIGIN};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mused_core::{MuseClient, MusedError, SendOptions};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tokio_stream::wrappers::ReceiverStream;
use uuid::Uuid;

use crate::http::{is_loopback_host, is_loopback_host_header, validate_http_binding};
use crate::tools::ApprovalWatcher;

pub const MODELS: [&str; 4] = ["muse", "muse-side", "muse-main", "muse-ephemeral"];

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
        other if other.contains("haiku") => Some(Mode::Ephemeral),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Conversation {
    session_id: String,
    synced: usize,
    prefix_hash: String,
    reply_hash: String,
    system_hash: String,
    tools_hash: String,
    updated_at: u64,
}

struct AppState {
    client: Arc<MuseClient>,
    token: Option<String>,
    loopback_bind: bool,
    state_file: PathBuf,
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

fn api_error(status: StatusCode, message: &str, code: &str) -> Response {
    (
        status,
        Json(json!({"error": {"message": message, "type": "invalid_request_error", "param": null, "code": code}})),
    )
        .into_response()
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
            let host = origin.split("://").nth(1).unwrap_or("");
            if !is_loopback_host_header(host) {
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
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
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

fn model_object(id: &str) -> Value {
    json!({"id": id, "object": "model", "created": 0, "owned_by": "mused"})
}

async fn list_models(State(state): State<Arc<AppState>>, req: Request) -> Response {
    if !authorized(&state, &req) {
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid api key",
            "invalid_api_key",
        );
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
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid api key",
            "invalid_api_key",
        );
    }
    if MODELS.contains(&id.as_str()) {
        Json(model_object(&id)).into_response()
    } else {
        api_error(StatusCode::NOT_FOUND, "model not found", "model_not_found")
    }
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
                    "text" | "input_text" | "output_text" => {
                        p.get("text").and_then(|v| v.as_str()).map(str::to_string)
                    }
                    "image_url" | "input_image" => Some("[image attached by client]".to_string()),
                    _ => None,
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

fn render_message(msg: &Value) -> String {
    let role = msg.get("role").and_then(|v| v.as_str()).unwrap_or("user");
    let text = message_text(msg);
    match role {
        "tool" | "function" => {
            let name = msg.get("name").and_then(|v| v.as_str()).unwrap_or("tool");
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

struct ToolSpec {
    name: String,
    description: String,
    parameters: Value,
}

fn tool_specs(body: &Value) -> Vec<ToolSpec> {
    let choice = body.get("tool_choice");
    if choice.and_then(|v| v.as_str()) == Some("none") {
        return Vec::new();
    }
    let forced = choice
        .and_then(|v| v.pointer("/function/name").or_else(|| v.get("name")))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    body.get("tools")
        .and_then(|v| v.as_array())
        .map(|tools| {
            tools
                .iter()
                .filter_map(|t| {
                    let f = t.get("function").unwrap_or(t);
                    let name = f.get("name").and_then(|v| v.as_str())?.to_string();
                    if let Some(forced) = &forced {
                        if &name != forced {
                            return None;
                        }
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
                })
                .collect()
        })
        .unwrap_or_default()
}

fn tools_preamble(body: &Value, specs: &[ToolSpec]) -> String {
    if specs.is_empty() {
        return String::new();
    }
    let required = body.get("tool_choice").and_then(|v| v.as_str()) == Some("required")
        || body.get("tool_choice").is_some_and(|v| v.is_object());
    let mut out = String::from(
        "[Client tools] These tools run on the client, not here: do not use your own browser/tools to substitute. To call one, emit exactly this block in your visible reply, then stop:\n<muse_tool name=\"NAME\">JSON_OBJECT</muse_tool>\n",
    );
    out.push_str(if required {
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

/// Parse `<muse_tool name="x">{...}</muse_tool>` blocks out of a reply.
/// Returns (cleaned text, tool_calls). Unknown tool names are dropped
/// back into text so nothing is silently executed by the client.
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
        if allowed.iter().any(|s| s.name == name)
            && serde_json::from_str::<Value>(args_raw).is_ok_and(|v| v.is_object())
        {
            cleaned.push_str(&rest[..start]);
            calls.push(json!({
                "id": format!("call_{}", Uuid::new_v4().simple()),
                "type": "function",
                "function": {"name": name, "arguments": args_raw},
            }));
        } else {
            cleaned.push_str(&rest[..consumed]);
        }
        rest = &rest[consumed..];
    }
    cleaned.push_str(rest);
    (cleaned.trim().to_string(), calls)
}

struct TurnOutcome {
    content: String,
    tool_calls: Vec<Value>,
}

async fn run_turn(
    state: &AppState,
    body: &Value,
) -> Result<TurnOutcome, (StatusCode, String, &'static str)> {
    let model = body.get("model").and_then(|v| v.as_str()).unwrap_or("muse");
    let mode = mode_for_model(model).ok_or((
        StatusCode::NOT_FOUND,
        format!("model {model:?} not found"),
        "model_not_found",
    ))?;
    let messages = body
        .get("messages")
        .and_then(|v| v.as_array())
        .filter(|m| !m.is_empty())
        .ok_or((
            StatusCode::BAD_REQUEST,
            "messages must be a non-empty array".into(),
            "invalid_request",
        ))?
        .clone();
    let specs = tool_specs(body);
    let system_text: Vec<String> = messages
        .iter()
        .take_while(|m| {
            matches!(
                m.get("role").and_then(|v| v.as_str()),
                Some("system" | "developer")
            )
        })
        .map(message_text)
        .collect();
    let system_hash = hash_of(&json!(system_text));
    let tools_hash = hash_of(&json!(specs.iter().map(|s| &s.name).collect::<Vec<_>>()));

    // Conversation identity: explicit id/header wins; else fingerprint
    // of system + first user message (same conversation resends it).
    let explicit = body
        .get("conversation_id")
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let first_user = messages
        .iter()
        .find(|m| m.get("role").and_then(|v| v.as_str()) == Some("user"))
        .map(message_text)
        .unwrap_or_default();
    let key = match &explicit {
        Some(id) => format!("explicit:{}", hash_of(&json!(id))),
        None => format!(
            "auto:{}",
            hash_of(&json!([
                system_hash,
                first_user,
                model.to_ascii_lowercase()
            ]))
        ),
    };

    let lock = state.conversation_lock(&key).await;
    let _guard = lock.lock().await;

    let previous = if mode == Mode::Side {
        state.conversations.lock().await.get(&key).cloned()
    } else {
        None
    };

    // Incremental start: prefix matches what we synced and the next
    // message is the assistant reply we produced (or absent).
    let mut incremental_from: Option<usize> = None;
    if let Some(prev) = &previous {
        if prev.system_hash == system_hash
            && messages.len() > prev.synced
            && hash_of(&Value::Array(messages[..prev.synced].to_vec())) == prev.prefix_hash
        {
            incremental_from = Some(
                if messages[prev.synced].get("role").and_then(|v| v.as_str()) == Some("assistant")
                    && hash_of(&messages[prev.synced]) == prev.reply_hash
                {
                    prev.synced + 1
                } else {
                    prev.synced
                },
            );
        }
    }
    let reuse = previous.is_some() && incremental_from.is_some();

    let session_id: Option<String> = match mode {
        Mode::Main => None,
        Mode::Ephemeral => Some(create_thread(state).await?),
        Mode::Side => {
            if reuse {
                previous.as_ref().map(|p| p.session_id.clone())
            } else {
                Some(create_thread(state).await?)
            }
        }
    };

    let mut prompt = String::new();
    match incremental_from {
        Some(start) if reuse => {
            if previous
                .as_ref()
                .is_some_and(|p| p.tools_hash != tools_hash)
            {
                prompt.push_str(&tools_preamble(body, &specs));
            }
            prompt.push_str(
                &messages[start..]
                    .iter()
                    .map(render_message)
                    .collect::<Vec<_>>()
                    .join("\n\n"),
            );
        }
        _ => {
            // Full replay into a fresh thread (or main): system + tools
            // preamble first, then the transcript. A single user
            // message is sent bare, like a normal chat.
            let non_system: Vec<&Value> = messages
                .iter()
                .filter(|m| {
                    !matches!(
                        m.get("role").and_then(|v| v.as_str()),
                        Some("system" | "developer")
                    )
                })
                .collect();
            if !system_text.is_empty() {
                prompt.push_str(&format!("[System]\n{}\n\n", system_text.join("\n")));
            }
            prompt.push_str(&tools_preamble(body, &specs));
            prompt.push_str(&output_instruction(body));
            if non_system.len() == 1
                && non_system[0].get("role").and_then(|v| v.as_str()) == Some("user")
            {
                prompt.push_str(&message_text(non_system[0]));
            } else {
                prompt.push_str(
                    &non_system
                        .iter()
                        .map(|m| render_message(m))
                        .collect::<Vec<_>>()
                        .join("\n\n"),
                );
            }
        }
    }
    if prompt.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "no new message content".into(),
            "invalid_request",
        ));
    }

    let watcher = ApprovalWatcher::start(
        Arc::clone(&state.client),
        session_id.clone(),
        true,
        session_id.is_none(),
    );
    let result = state
        .client
        .send(
            &prompt,
            SendOptions {
                session_id: session_id.clone(),
                timeout: state.timeout,
                download_media: false,
                ..SendOptions::default()
            },
        )
        .await;
    let result = match result {
        Ok(v) => watcher.finish(v).await,
        Err(e) => {
            let _ = watcher.finish(json!({})).await;
            return Err(map_upstream_error(e));
        }
    };
    let raw_text = result
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if result.get("status").and_then(|v| v.as_str()) == Some("still_running") {
        return Err((
            StatusCode::GATEWAY_TIMEOUT,
            "turn still running at timeout".into(),
            "upstream_timeout",
        ));
    }
    let (mut content, mut tool_calls) = parse_tool_calls(&raw_text, &specs);
    // tool_choice=required/forced but the model answered in prose
    // (live: it used its own weather lookup instead of the client
    // tool). One repair turn in the same thread, m2c-style.
    let requires_call = !specs.is_empty()
        && (body.get("tool_choice").and_then(|v| v.as_str()) == Some("required")
            || body.get("tool_choice").is_some_and(|v| v.is_object()));
    if requires_call && tool_calls.is_empty() {
        if let Some(sid) = &session_id {
            let names = specs
                .iter()
                .map(|s| s.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let repair = format!(
                "[Client tools] Your last reply did not call a client tool, but one is required ({names}). Reply with ONLY the <muse_tool name=\"NAME\">JSON_OBJECT</muse_tool> block for the right tool and arguments. No prose, no own-tool lookup."
            );
            let watcher =
                ApprovalWatcher::start(Arc::clone(&state.client), Some(sid.clone()), true, false);
            if let Ok(v) = state
                .client
                .send(
                    &repair,
                    SendOptions {
                        session_id: Some(sid.clone()),
                        timeout: state.timeout,
                        download_media: false,
                        ..SendOptions::default()
                    },
                )
                .await
            {
                let v = watcher.finish(v).await;
                let raw = v.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let (c2, calls2) = parse_tool_calls(raw, &specs);
                if !calls2.is_empty() {
                    content = c2;
                    tool_calls = calls2;
                }
            } else {
                let _ = watcher.finish(json!({})).await;
            }
        }
    }
    let resolved_session = result
        .get("session_id")
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or(session_id.clone());

    if mode == Mode::Side {
        if let Some(sid) = &resolved_session {
            let assistant_msg = json!({"role": "assistant", "content": content});
            state.conversations.lock().await.insert(
                key.clone(),
                Conversation {
                    session_id: sid.clone(),
                    synced: messages.len(),
                    prefix_hash: hash_of(&Value::Array(messages.clone())),
                    reply_hash: hash_of(&assistant_msg),
                    system_hash,
                    tools_hash,
                    updated_at: now_secs(),
                },
            );
            state.persist().await;
        }
    }
    if mode == Mode::Ephemeral {
        if let Some(sid) = &session_id {
            let _ = state.client.thread_delete(sid).await;
        }
    }
    Ok(TurnOutcome {
        content,
        tool_calls,
    })
}

async fn create_thread(state: &AppState) -> Result<String, (StatusCode, String, &'static str)> {
    let created = state
        .client
        .thread_create(Some("[API] mused serve"))
        .await
        .map_err(map_upstream_error)?;
    created
        .get("session_id")
        .or_else(|| created.get("id"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .ok_or((
            StatusCode::BAD_GATEWAY,
            "thread create returned no session id".into(),
            "upstream_error",
        ))
}

fn map_upstream_error(e: MusedError) -> (StatusCode, String, &'static str) {
    match e {
        MusedError::Auth(_) => (
            StatusCode::UNAUTHORIZED,
            "muse session not authenticated; run mused login".into(),
            "upstream_auth",
        ),
        MusedError::Timeout(_) => (
            StatusCode::GATEWAY_TIMEOUT,
            "upstream turn timed out".into(),
            "upstream_timeout",
        ),
        other => (StatusCode::BAD_GATEWAY, other.to_string(), "upstream_error"),
    }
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
        "usage": usage_json(prompt_chars, outcome.content.len()),
    })
}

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
        return api_error(
            StatusCode::UNAUTHORIZED,
            "invalid api key",
            "invalid_api_key",
        );
    }
    let bytes = match axum::body::to_bytes(req.into_body(), 20 * 1024 * 1024).await {
        Ok(b) => b,
        Err(_) => {
            return api_error(
                StatusCode::BAD_REQUEST,
                "unreadable body",
                "invalid_request",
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
    let model = body
        .get("model")
        .and_then(|v| v.as_str())
        .unwrap_or("muse")
        .to_string();
    let prompt_chars = bytes.len();
    let stream = body
        .get("stream")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let include_usage = body
        .pointer("/stream_options/include_usage")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if !stream {
        return match run_turn(&state, &body).await {
            Ok(outcome) => Json(completion_json(&model, &outcome, prompt_chars)).into_response(),
            Err((status, message, code)) => api_error(status, &message, code),
        };
    }

    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);
    let id = format!("chatcmpl-{}", Uuid::new_v4().simple());
    tokio::spawn(async move {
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
        match run_turn(&state, &body).await {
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
                        "choices": [], "usage": usage_json(prompt_chars, outcome.content.len()),
                    });
                    let _ = tx
                        .send(Ok(Event::default().data(usage_chunk.to_string())))
                        .await;
                }
            }
            Err((_, message, code)) => {
                let err = json!({"error": {"message": message, "type": "upstream_error", "param": null, "code": code}});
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
        .route("/v1/models", get(list_models))
        .route("/v1/models/{id}", get(get_model))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/healthz", get(|| async { Json(json!({"ok": true})) }))
        .with_state(state)
}

/// Start the OpenAI-compatible endpoint. Loopback by default; a
/// non-loopback bind requires a bearer token (or explicit override),
/// same rule as the MCP HTTP transport.
pub async fn serve_openai(config: ServeConfig, client: Arc<MuseClient>) -> Result<(), MusedError> {
    validate_http_binding(
        &config.host,
        config.token.as_deref(),
        config.allow_unauthenticated,
    )?;
    let state_file = config.state_dir.join("serve-conversations.json");
    let conversations: HashMap<String, Conversation> = tokio::fs::read_to_string(&state_file)
        .await
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let state = Arc::new(AppState {
        client,
        token: config.token.clone(),
        loopback_bind: is_loopback_host(&config.host),
        state_file,
        timeout: config.timeout,
        conversations: Mutex::new(conversations),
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

    fn spec(name: &str) -> ToolSpec {
        ToolSpec {
            name: name.into(),
            description: String::new(),
            parameters: json!({"type": "object"}),
        }
    }

    #[test]
    fn model_modes_match_m2c_semantics() {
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
    fn render_tool_result_and_assistant_calls() {
        let tool = json!({"role": "tool", "name": "get_weather", "content": "sunny"});
        assert!(render_message(&tool).contains("[Tool result from get_weather]"));
        let assistant = json!({"role": "assistant", "content": "", "tool_calls": [
            {"function": {"name": "get_weather", "arguments": "{}"}}]});
        assert!(
            render_message(&assistant).contains("<muse_tool name=\"get_weather\">{}</muse_tool>")
        );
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
}
