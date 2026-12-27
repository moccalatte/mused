//! Live Muse subscription router, history-polling fallback, Sentinel egress
//! approval watcher, and Markdown attachment renderer.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use mused_core::approval::{
    is_root_agent_id_key, is_root_container_key, is_session_container_key, is_session_id_key,
    merge_approval_copies, normalize_approval_key, DIVERGENT_DUPLICATE_KEY,
};
use mused_core::config::{env_bool, EnvMap, MusedPaths};
use mused_core::gateway::{Subscription, SubscriptionNext};
use mused_core::media::{
    collect_turn_reply, compute_safe_remainder, download_dir_for, event_session_id, event_text,
    extract_history_events, extract_transcript_text, extract_widget_choices, is_commentary_payload,
    is_main_stream_surface, latest_commentary_after, latest_streaming_reply, normalize_remote_path,
    parse_resources, PlainTextChoiceStreamFilter, DEFAULT_MAX_AUTO_BYTES, STREAM_CAPABILITIES,
};
use mused_core::usage::UsageInfo;
use mused_core::workspace::WorkspaceStateStore;
use mused_core::MusedError;

use crate::context::{extract_upstream_token_usage, is_compaction_event};
use crate::live_browser::{
    try_open_in_client_preview_panel, LiveBrowserBackend, LiveBrowserServer, TrackedBrowserTask,
};
use crate::local_fs::{
    ClientFsRequester, ClientTerminalRequester, ConfinedWorkspaceFS, MAX_MEDIA_DELIVERY_BYTES,
};
use crate::mcp_bridge::{McpCallRequest, SessionMcpBridge, ToolCallStreamFilter};
use crate::permissions::{
    PermissionAction, PermissionGate, PermissionRequest, PermissionRequester,
};
use crate::protocol::{
    ContentBlock, ContentToolCallContent, PlanEntry, PromptSuggestion, SessionToolCallContent,
    SessionUpdate, TextContentBlock, ToolCallContent, ToolCallLocation,
};

/// Async sink for sending ACP updates/requests back to the connected ACP client.
#[async_trait]
pub trait AcpClientSink: Send + Sync {
    async fn session_update(&self, session_id: &str, update: SessionUpdate);
    fn permission_requester(&self) -> Option<Arc<dyn PermissionRequester>>;
    fn fs_requester(&self) -> Option<Arc<dyn ClientFsRequester>>;
    fn terminal_requester(&self) -> Option<Arc<dyn ClientTerminalRequester>> {
        None
    }
}

/// Async stream of decoded JSON events from Muse `chat.subscribe`.
#[async_trait]
pub trait MuseEventStream: Send {
    async fn next_event(
        &mut self,
        timeout: Duration,
    ) -> Result<SubscriptionNext<Value>, MusedError>;
    async fn close(&mut self);
}

#[async_trait]
impl MuseEventStream for Subscription {
    async fn next_event(
        &mut self,
        timeout: Duration,
    ) -> Result<SubscriptionNext<Value>, MusedError> {
        self.next_json(timeout).await
    }

    async fn close(&mut self) {
        Subscription::close(self);
    }
}

/// High-level backend abstraction over [`mused_core::MuseClient`] for production and tests.
#[async_trait]
pub trait MuseBackend: Send + Sync {
    async fn call_json(
        &self,
        method: &str,
        path_params: Option<&HashMap<String, String>>,
        body: Option<&Value>,
        query: Option<&[(String, String)]>,
        on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<Value, MusedError>;

    async fn open_stream(
        &self,
        method: &str,
        body: Option<&Value>,
        on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<(), MusedError>;

    async fn open_subscription(
        &self,
        method: &str,
        body: Option<&Value>,
        on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<Box<dyn MuseEventStream>, MusedError>;

    async fn download_raw(
        &self,
        remote_path: &str,
        dest: &Path,
        max_bytes: Option<u64>,
    ) -> Result<u64, MusedError>;

    async fn upload_file(
        &self,
        local_path: &Path,
        remote_path: Option<&str>,
    ) -> Result<Value, MusedError>;

    async fn upload_bytes(
        &self,
        raw: &[u8],
        filename: &str,
        remote_path: Option<&str>,
    ) -> Result<Value, MusedError>;

    async fn fetch_usage(&self) -> Result<UsageInfo, MusedError>;
    async fn check_auth(&self) -> (bool, Option<String>);
    async fn wake_vm(&self) -> Result<Value, MusedError>;
    async fn vm_id(&self) -> Option<String>;

    async fn push_cwd(
        &self,
        cwd: &Path,
        store: &WorkspaceStateStore,
        force: bool,
    ) -> Result<Value, MusedError>;

    async fn sync_skills(
        &self,
        cwd: Option<&Path>,
        names: Option<&[String]>,
    ) -> Result<Value, MusedError>;

    fn paths(&self) -> &MusedPaths;
    fn env(&self) -> Option<&EnvMap>;

    fn live_browser_backend(&self) -> Option<Arc<dyn LiveBrowserBackend>> {
        None
    }
}

/// Structured outcome of a single Muse streaming/polling turn.
#[derive(Debug, Default, Clone)]
pub struct TurnResult {
    pub text: String,
    pub thought_text: String,
    pub tool_calls: Vec<McpCallRequest>,
    pub tool_call_parse_errors: Vec<String>,
    pub resources: Vec<Value>,
    pub rendered_inline_paths: HashSet<String>,
    pub suggestions: Vec<String>,
    pub cancelled: bool,
    pub used_fallback: bool,
    pub last_stream_seq: i64,
    pub last_chat_event_seq: i64,
    pub compacted: bool,
    pub compaction_summary: Option<String>,
    pub upstream_input_tokens: Option<u64>,
    pub upstream_output_tokens: Option<u64>,
    pub upstream_context_tokens: Option<u64>,
    pub updated_title: Option<String>,
    pub last_browser_task_id: Option<String>,
    pub active_subagents: std::collections::BTreeMap<String, String>,
}

// ---------------------------------------------------------------------------
// Strict Sentinel egress approval filtering & mapping
// ---------------------------------------------------------------------------

pub fn approval_id_of(approval: &Value) -> String {
    for key in ["approval_id", "id"] {
        if let Some(val) = approval.get(key) {
            let s = val
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| val.to_string());
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed != "null" {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

/// Which identity an approval metadata key claims, if any. Keys are
/// matched after dropping every non-alphanumeric character and
/// lowercasing, so all spellings count the same: `session_id`,
/// `sessionId`, `session_ids`, `sessionIds`, `SESSION-ID`, and likewise
/// `thread_*`/`chat_*` and `root_agent_id`/`rootAgentId`/
/// `root_agent_ids`/`rootAgentIds`. This mirrors (and slightly widens)
/// the MCP watcher's key list: a foreign id under a camelCase or plural
/// spelling must not be invisible here while the MCP watcher vetoes it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IdentityKind {
    Session,
    Root,
}

fn identity_kind(key: &str) -> Option<IdentityKind> {
    // Shared with the MCP watcher and ACP classification collectors
    // (`mused_core::approval`), so attribution and classification can
    // never disagree about what a key spelling means. Suffix match:
    // `parent_session_id`/`conversation_id`/`owner_session_id` claim
    // a session exactly like `session_id` (verifier-final B2).
    let normalized = normalize_approval_key(key);
    if is_session_id_key(&normalized) {
        Some(IdentityKind::Session)
    } else if is_root_agent_id_key(&normalized) {
        Some(IdentityKind::Root)
    } else {
        None
    }
}

/// Collect every session/thread/chat id and root-agent id an approval
/// claims, recursively: top level, nested `details`/`request`/`metadata`/
/// `trace` containers, arrays (entries keep their parent key, so
/// `session_ids: ["ours", "other"]` claims both), JSON-encoded string
/// containers, and numeric/boolean id values (a foreign numeric
/// `session_id: 999` cannot hide behind our string id). Every key
/// spelling counts (see [`identity_kind`]), like the MCP watcher.
///
/// `truncated` is set when the scan stops before exploring everything
/// (nesting deeper than the depth cap with content still unexplored, or
/// the id-count cap reached): attribution is then unprovable and the
/// caller must fail closed, exactly like the MCP watcher. Without this,
/// a foreign `session_id` nested past the depth cap (or flooded past
/// the count cap) would be invisible and another session's approval
/// could auto-approve as ours.
fn collect_identity_ids(
    value: &Value,
    parent_key: Option<&str>,
    session_ids: &mut Vec<String>,
    root_ids: &mut Vec<String>,
    depth: usize,
    truncated: &mut bool,
) {
    let kind = parent_key.and_then(identity_kind);
    if depth > 8 || session_ids.len() + root_ids.len() >= 4096 {
        // Only unexplored content makes the scan partial: an empty
        // container or a plain scalar leaf under a non-identity key
        // past the cap hides no id. A scalar under an identity key
        // past the cap is an unrecorded claim, so it does count.
        let unexplored = match value {
            Value::Object(map) => !map.is_empty(),
            Value::Array(items) => !items.is_empty(),
            Value::String(text) => {
                let trimmed = text.trim();
                (kind.is_some() && !trimmed.is_empty())
                    || trimmed.starts_with('{')
                    || trimmed.starts_with('[')
            }
            Value::Number(_) | Value::Bool(_) => kind.is_some(),
            Value::Null => false,
        };
        if unexplored {
            *truncated = true;
        }
        return;
    }
    match value {
        Value::Object(map) => {
            // An object under an identity key (`session_ids: {"0": …}`,
            // `session_id: {"value": …}`) is an unreadable claim: fail
            // closed instead of interpreting a shape we do not know
            // (verifier-final B2). Children are still scanned for any
            // readable claim they carry.
            if kind.is_some() {
                *truncated = true;
            }
            // A session/thread/chat (or root-agent) object claims
            // attribution through its `id` child: `thread: {"id": …}`
            // is a session claim even though bare `id` is not.
            let parent_normalized = parent_key.map(normalize_approval_key);
            for (key, item) in map {
                let child_normalized = normalize_approval_key(key);
                let synthetic = match parent_normalized.as_deref() {
                    Some(parent)
                        if is_session_container_key(parent)
                            && matches!(child_normalized.as_str(), "id" | "ids") =>
                    {
                        Some("session_id")
                    }
                    Some(parent)
                        if is_root_container_key(parent)
                            && matches!(child_normalized.as_str(), "id" | "ids") =>
                    {
                        Some("root_agent_id")
                    }
                    _ => None,
                };
                collect_identity_ids(
                    item,
                    Some(synthetic.unwrap_or(key)),
                    session_ids,
                    root_ids,
                    depth + 1,
                    truncated,
                );
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_identity_ids(
                    item,
                    parent_key,
                    session_ids,
                    root_ids,
                    depth + 1,
                    truncated,
                );
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                match kind {
                    Some(IdentityKind::Session) => session_ids.push(trimmed.to_string()),
                    Some(IdentityKind::Root) => root_ids.push(trimmed.to_string()),
                    None => {}
                }
            }
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    collect_identity_ids(
                        &parsed,
                        parent_key,
                        session_ids,
                        root_ids,
                        depth + 1,
                        truncated,
                    );
                }
            }
        }
        Value::Number(_) | Value::Bool(_) => match kind {
            Some(IdentityKind::Session) => session_ids.push(value.to_string()),
            Some(IdentityKind::Root) => root_ids.push(value.to_string()),
            None => {}
        },
        Value::Null => {}
    }
}

/// Strictly verify an egress approval belongs to `target_session_id`.
///
/// Auto-approval attribution is all-match, never any-match: **every**
/// session id found anywhere in the approval metadata must equal our
/// session, and at least one must be present. A mixed payload (our id in
/// one container, another session's id in another) is another session's
/// approval wearing our id as camouflage and never auto-approves.
/// Approvals with missing metadata likewise return `false`. When no
/// session id is present at all, attribution falls back to root-agent
/// ids, which must likewise be non-empty and all equal `root_agent_id`.
/// A root id that disagrees with a *known* root vetoes an otherwise
/// matching session. When our root is unknown (`root_agent_id: None`,
/// which is what production passes) a root claim does not veto: root
/// ids name the agent instance, not the session, and a real Sentinel
/// approval always carries its own thread's root beside `session_ids`
/// (live 2026-12-27) — the exhaustive, entirely-ours session list is
/// the mapping proof for the root, exactly like the MCP watcher. A
/// truncated identity
/// scan (depth/count cap exceeded) is unprovable attribution and
/// likewise returns `false`: never auto-approve.
pub fn approval_matches_session(
    approval: &Value,
    target_session_id: &str,
    root_agent_id: Option<&str>,
) -> bool {
    if !approval.is_object() {
        return false;
    }
    let target = target_session_id.trim();
    let target_root = root_agent_id.map(str::trim).unwrap_or("");
    if target.is_empty() && target_root.is_empty() {
        return false;
    }

    let mut session_candidates = Vec::new();
    let mut root_candidates = Vec::new();
    let mut truncated = false;
    collect_identity_ids(
        approval,
        None,
        &mut session_candidates,
        &mut root_candidates,
        0,
        &mut truncated,
    );
    // Fail closed on a partial scan: a foreign id past the depth cap
    // or flooded past the count cap must not be invisible. Reaching
    // the count cap at all is unprovable, even if every id seen is
    // ours — the scan stopped before proving there is no other.
    if truncated || session_candidates.len() + root_candidates.len() >= 4096 {
        return false;
    }

    // A root claim that disagrees with a known root vetoes: that is
    // positive evidence of another agent. With no known root
    // (production), the root is mapped through the session list
    // below instead of vetoing every real approval.
    if !target_root.is_empty() && root_candidates.iter().any(|c| c != target_root) {
        return false;
    }
    if !session_candidates.is_empty() {
        return !target.is_empty() && session_candidates.iter().all(|c| c == target);
    }
    !target_root.is_empty()
        && !root_candidates.is_empty()
        && root_candidates.iter().all(|c| c == target_root)
}

/// Pending approvals from a gateway payload. All list keys are
/// merged (deduplicated by approval id), like the MCP watcher's
/// extraction: first-key-wins let an empty or decided list under one
/// key mask the live item under another. Two *pending* copies of one
/// id with divergent contents are unioned
/// ([`merge_approval_copies`]): deciding by the benign copy would
/// `allow_once` whatever the real approval is (verifier-final B1).
pub fn extract_pending_approvals(payload: &Value) -> Vec<Value> {
    fn is_pending(item: &Value) -> bool {
        if !item.is_object() {
            return false;
        }
        let status = item
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("pending")
            .trim()
            .to_ascii_lowercase();
        (status.is_empty() || status == "pending") && !approval_id_of(item).is_empty()
    }

    let mut out: Vec<Value> = Vec::new();
    let mut push = |item: &Value| {
        if !is_pending(item) {
            return;
        }
        let aid = approval_id_of(item);
        if let Some(existing) = out.iter_mut().find(|e| approval_id_of(e) == aid) {
            *existing = merge_approval_copies(existing, item);
        } else {
            out.push(item.clone());
        }
    };
    if let Some(arr) = payload.as_array() {
        for item in arr {
            push(item);
        }
    } else if let Some(obj) = payload.as_object() {
        for key in ["approvals", "pending", "items", "history", "data"] {
            if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                for item in arr {
                    push(item);
                }
            }
        }
    }
    out
}

pub fn map_egress_decision(option_id: &str) -> Value {
    match option_id.trim().to_ascii_lowercase().as_str() {
        // `auto_approved` is the gate's internal id for a smart/mode
        // auto-approval; on the wire it is a one-shot allow.
        "allow" | "allow_once" | "once" | "auto_approved" => {
            json!({ "decision": "allow_once" })
        }
        // Persistent domain-wide and session-scoped allows are never
        // sent to the gateway: a domain/session approved today could
        // serve a checkout or send-message tomorrow, swallowing a red
        // request the classifier never sees. Fail closed instead of
        // silently downgrading to a one-shot allow the user did not
        // choose. Egress allows are one-shot only.
        "allow_session" | "session" | "allow_always" | "always" | "domain" => {
            json!({ "decision": "reject_once" })
        }
        "reject" | "deny" | "reject_once" | "deny_once" => json!({ "decision": "reject_once" }),
        "reject_always" | "deny_always" => {
            json!({ "decision": "reject_always", "scope": "domain" })
        }
        other => json!({
            "decision": if other.is_empty() { "reject_once" } else { other }
        }),
    }
}

/// First string field among `keys`, preferring nested
/// `details`/`request`/`metadata`/`trace` containers over the top level
/// (the real method/url nest there while a benign domain sits on top),
/// then any other nested object/array, including JSON-encoded strings.
fn approval_field_recursive(value: &Value, keys: &[&str], depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    match value {
        Value::Object(map) => {
            for container in [
                "details",
                "request",
                "metadata",
                "trace",
                "runtime_request_trace",
                "approval",
            ] {
                if let Some(nested) = map.get(container) {
                    if let Some(found) = approval_field_recursive(nested, keys, depth + 1) {
                        return Some(found);
                    }
                }
            }
            for key in keys {
                // A plural key carries an array (`urls: [...]`,
                // `methods: [...]`); its first string entry counts.
                let found = map.get(*key).and_then(|v| match v {
                    Value::String(text) => Some(text.as_str()),
                    Value::Array(items) => items.iter().find_map(|item| item.as_str()),
                    _ => None,
                });
                if let Some(found) = found.map(str::trim).filter(|t| !t.is_empty()) {
                    return Some(found.to_string());
                }
            }
            map.values()
                .find_map(|item| approval_field_recursive(item, keys, depth + 1))
        }
        Value::Array(items) => items
            .iter()
            .find_map(|item| approval_field_recursive(item, keys, depth + 1)),
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                serde_json::from_str::<Value>(trimmed)
                    .ok()
                    .and_then(|parsed| approval_field_recursive(&parsed, keys, depth + 1))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn format_approval_title(approval: &Value) -> String {
    let method = approval_field_recursive(
        approval,
        &[
            "method",
            "methods",
            "http_method",
            "http_methods",
            "httpMethod",
            "httpMethods",
            "verb",
            "verbs",
        ],
        0,
    )
    .map(|m| m.to_ascii_uppercase())
    .unwrap_or_default();
    let url = approval_field_recursive(
        approval,
        &[
            "url",
            "urls",
            "uri",
            "uris",
            "href",
            "hrefs",
            "endpoint",
            "endpoints",
        ],
        0,
    )
    .unwrap_or_default();
    let domain = approval_field_recursive(
        approval,
        &[
            "domain",
            "domains",
            "host",
            "hosts",
            "hostname",
            "hostnames",
            "target",
            "targets",
        ],
        0,
    )
    .unwrap_or_default();
    let aid = approval_id_of(approval);
    // Divergent duplicate copies were unioned at extraction; the
    // first method/url above is only one copy's. Say so instead of
    // presenting the benign copy as the whole approval.
    if approval
        .get(DIVERGENT_DUPLICATE_KEY)
        .and_then(|v| v.as_bool())
        == Some(true)
    {
        return format!(
            "Approve Muse egress: divergent duplicate copies of approval {aid} \
             (union shown in raw input; first copy: {method} {url})"
        );
    }
    let target = if !url.is_empty() {
        url.clone()
    } else if !domain.is_empty() {
        domain
    } else if !aid.is_empty() {
        aid
    } else {
        "network request".to_string()
    };

    if !method.is_empty() && !url.is_empty() {
        format!("Approve Muse egress: {method} {target}")
    } else {
        format!("Approve Muse egress: {target}")
    }
}

/// Session-scoped background watcher that bridges Muse Sentinel approvals to ACP
/// with deterministic teardown on prompt end or cancellation.
pub struct EgressApprovalWatcher {
    stop: CancellationToken,
    handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl EgressApprovalWatcher {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        backend: Arc<dyn MuseBackend>,
        sink: Arc<dyn AcpClientSink>,
        permissions: Arc<PermissionGate>,
        acp_session_id: String,
        muse_session_id: String,
        cancel: CancellationToken,
        poll_interval: Duration,
        root_agent_id: Option<String>,
    ) -> Self {
        let stop = CancellationToken::new();
        if poll_interval.is_zero() {
            return Self {
                stop,
                handle: Mutex::new(None),
            };
        }
        let stop_child = stop.clone();
        let task = tokio::spawn(async move {
            let mut seen_ids: HashSet<String> = HashSet::new();
            let requester = sink.permission_requester();
            while !stop_child.is_cancelled() && !cancel.is_cancelled() {
                let raw = tokio::select! {
                    biased;
                    _ = stop_child.cancelled() => break,
                    _ = cancel.cancelled() => break,
                    res = backend.call_json("egress.approvals", None, None, None, None) => res.ok(),
                };

                if let Some(payload) = raw {
                    for item in extract_pending_approvals(&payload) {
                        if stop_child.is_cancelled() || cancel.is_cancelled() {
                            break;
                        }
                        if !approval_matches_session(
                            &item,
                            &muse_session_id,
                            root_agent_id.as_deref(),
                        ) {
                            continue;
                        }
                        let aid = approval_id_of(&item);
                        if aid.is_empty() || !seen_ids.insert(aid.clone()) {
                            continue;
                        }
                        let title = format_approval_title(&item);
                        let mut req = PermissionRequest::new(
                            &acp_session_id,
                            PermissionAction::MuseEgress,
                            title.clone(),
                        );
                        req.kind = Some("fetch".to_string());
                        req.tool_call_id = Some(format!("egress-{aid}"));
                        req.raw_input = Some(item.clone());

                        // Race against both turn cancel and watcher stop.
                        let race_cancel = CancellationToken::new();
                        let rc1 = race_cancel.clone();
                        let s1 = stop_child.clone();
                        let c1 = cancel.clone();
                        let relay = tokio::spawn(async move {
                            tokio::select! {
                                _ = s1.cancelled() => rc1.cancel(),
                                _ = c1.cancelled() => rc1.cancel(),
                            }
                        });

                        let decision = permissions
                            .check(req, race_cancel, requester.as_deref())
                            .await;
                        relay.abort();

                        let Ok(dec) = decision else {
                            continue;
                        };
                        if dec.cancelled || stop_child.is_cancelled() || cancel.is_cancelled() {
                            break;
                        }
                        if dec.option_id == "unsupported" {
                            sink.session_update(
                                &acp_session_id,
                                SessionUpdate::AgentMessageChunk {
                                    content: TextContentBlock::new(format!(
                                        "\n[Muse Sentinel Approval Required] {title}\n\
                                         Approval ID: `{aid}` — run `/approve {aid} allow_once` \
                                         or `/approve {aid} reject_once`.\n"
                                    )),
                                },
                            )
                            .await;
                            continue;
                        }
                        let mut params = HashMap::new();
                        params.insert("approval_id".to_string(), aid);
                        let body = map_egress_decision(&dec.option_id);
                        let _ = tokio::select! {
                            biased;
                            _ = stop_child.cancelled() => None,
                            _ = cancel.cancelled() => None,
                            res = backend.call_json(
                                "egress.approval.decide",
                                Some(&params),
                                Some(&body),
                                None,
                                None,
                            ) => Some(res),
                        };
                    }
                }

                tokio::select! {
                    biased;
                    _ = stop_child.cancelled() => break,
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(poll_interval) => {}
                }
            }
        });
        Self {
            stop,
            handle: Mutex::new(Some(task)),
        }
    }

    /// Deterministically stop and await the watcher task so zero background tasks leak
    /// and turn teardown never stalls local MCP tool dispatch.
    pub async fn stop(&self) {
        self.stop.cancel();
        if let Some(mut handle) = self.handle.lock().await.take() {
            if tokio::time::timeout(Duration::from_millis(250), &mut handle)
                .await
                .is_err()
            {
                handle.abort();
                let _ = handle.await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inline Remote VM Image Rewriter & Structured Media Renderer
// ---------------------------------------------------------------------------

pub fn safe_leaf_filename(norm_rpath: &str) -> String {
    let candidate = norm_rpath.rsplit('/').next().unwrap_or("").trim();
    if candidate.is_empty()
        || candidate == "."
        || candidate == ".."
        || candidate.contains('/')
        || candidate.contains('\\')
        || candidate.contains('\0')
    {
        return "attachment.bin".to_string();
    }
    let mut comps = Path::new(candidate).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => candidate.to_string(),
        _ => "attachment.bin".to_string(),
    }
}

fn extract_vm_workspace_target(raw_target: &str) -> Option<&str> {
    let trimmed = raw_target.trim();
    let inner = trimmed
        .strip_prefix('<')
        .and_then(|s| s.strip_suffix('>'))
        .unwrap_or(trimmed)
        .trim();
    if inner.starts_with("sandbox://workspace/") {
        return Some(inner);
    }
    if let Some(rest) = inner.strip_prefix("/home/hatch/") {
        if rest.starts_with("workspace/") {
            return Some(rest);
        }
    }
    if inner.starts_with("workspace/") {
        return Some(inner);
    }
    None
}

pub fn sanitize_markdown_label(raw: &str) -> String {
    raw.replace(['\r', '\n'], " ")
        .replace(['[', ']'], "")
        .trim()
        .to_string()
}

pub fn leading_block_separator(emitted_visible: &str) -> &'static str {
    if emitted_visible.is_empty() || emitted_visible.ends_with("\n\n") {
        ""
    } else if emitted_visible.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    }
}

pub fn file_attachment_separator(emitted_visible: &str) -> &'static str {
    if emitted_visible.ends_with(": ") {
        ""
    } else if emitted_visible.ends_with(':') {
        " "
    } else {
        leading_block_separator(emitted_visible)
    }
}

/// Prefixes that mark a plain-text mention of a Muse VM workspace file.
/// Longest first so `sandbox://workspace/...` wins over the bare
/// `workspace/...` inside it.
const PLAIN_PATH_PREFIXES: [&str; 4] = [
    "sandbox://workspace/",
    "/home/hatch/workspace/",
    "~/workspace/",
    "workspace/",
];

/// Extensions a plain-text path mention may deliver. Anything else
/// (directories, extensionless files, scripts, `.env`, ...) stays text:
/// a bare mention is weak evidence the model meant an attachment, so
/// only known media/document types trigger a download attempt.
const PLAIN_PATH_EXTENSIONS: [&str; 19] = [
    "mp4", "webm", "mov", "mp3", "wav", "png", "jpg", "jpeg", "webp", "gif", "pdf", "zip", "txt",
    "md", "csv", "json", "docx", "xlsx", "pptx",
];

/// A plain mention longer than this is prose, not a path; emitting it
/// as text also bounds how much a chunk-final candidate can hold back.
const MAX_PLAIN_PATH_CHARS: usize = 4096;

/// Whether a plain path mention may start after `prev`. Rejects
/// mentions glued to a word or URL (`myworkspace/...`,
/// `https://host/workspace/...` — the char before `workspace/` is
/// alphanumeric or `/`), while allowing prose punctuation, quotes,
/// backticks (inline code), and emphasis markers. `_`/`-` only count
/// before a sigil prefix (`_~/workspace/...` italic, `-~/workspace/...`
/// list item); before bare `workspace/` they mean an identifier or a
/// hyphenated word.
fn plain_boundary_ok(prev: Option<char>, prefix: &str) -> bool {
    match prev {
        None => true,
        Some(c) if c.is_whitespace() => true,
        Some(c) => {
            matches!(
                c,
                '`' | '"' | '\'' | '(' | '[' | '{' | '<' | '*' | '|' | '=' | ':' | ';' | ',' | '>'
            ) || (matches!(c, '_' | '-') && prefix != "workspace/")
        }
    }
}

/// One plain-text VM workspace path mention found in a buffer.
/// `token_end` is where path characters stop; `mention_end` additionally
/// trims sentence punctuation (`.../clip.mp4.` mentions `clip.mp4` and
/// leaves the full stop as prose).
struct PlainCandidate {
    start: usize,
    token_end: usize,
    mention_end: usize,
    prefix: &'static str,
}

fn char_before(buf: &str, pos: usize, prev_char: Option<char>) -> Option<char> {
    if pos == 0 {
        prev_char
    } else {
        buf[..pos].chars().next_back()
    }
}

/// Earliest plain path mention at or after `from`, if any. The mention
/// body consumes path characters only, so whitespace, backticks,
/// quotes, and brackets delimit it; a filename containing spaces is
/// therefore not recognised as a plain mention (a Markdown link still
/// works for those).
fn find_plain_candidate(buf: &str, from: usize, prev_char: Option<char>) -> Option<PlainCandidate> {
    let mut best: Option<PlainCandidate> = None;
    for prefix in PLAIN_PATH_PREFIXES {
        let mut search_from = from;
        while let Some(rel) = buf[search_from..].find(prefix) {
            let start = search_from + rel;
            if best.as_ref().is_some_and(|b| start >= b.start) {
                break;
            }
            if plain_boundary_ok(char_before(buf, start, prev_char), prefix) {
                let body_start = start + prefix.len();
                let mut token_end = body_start;
                for (rel_idx, c) in buf[body_start..].char_indices() {
                    if c.is_alphanumeric() || matches!(c, '-' | '.' | '_' | '~' | '/' | '%' | '+') {
                        token_end = body_start + rel_idx + c.len_utf8();
                    } else {
                        break;
                    }
                }
                let mut mention_end = token_end;
                while mention_end > body_start
                    && matches!(buf[..mention_end].chars().next_back(), Some(c) if matches!(c, '.' | ',' | ';' | ':' | '!' | '?'))
                {
                    mention_end -= 1;
                }
                best = Some(PlainCandidate {
                    start,
                    token_end,
                    mention_end,
                    prefix,
                });
                break;
            }
            search_from = start + prefix.len();
        }
    }
    best
}

/// Validate a plain mention and return `(candidate, normalized)` where
/// `candidate` is what [`extract_vm_workspace_target`] accepts and
/// `normalized` is the dedup/download path. `None` for directories,
/// unknown extensions, and traversal (`..` is rejected by
/// [`normalize_remote_path`]).
fn plain_mention_target(mention: &str, prefix: &str) -> Option<(String, String)> {
    let remainder = mention.strip_prefix(prefix)?;
    let leaf = remainder.rsplit('/').next().unwrap_or("");
    let (stem, ext) = leaf.rsplit_once('.')?;
    if stem.is_empty() || !PLAIN_PATH_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()) {
        return None;
    }
    let candidate = if prefix == "sandbox://workspace/" {
        mention.to_string()
    } else {
        format!("workspace/{remainder}")
    };
    let normalized = normalize_remote_path(&candidate).ok()?;
    Some((candidate, normalized))
}

/// Earliest fenced-code-block marker (``` at line start, up to
/// indentation) at or after `from`. Plain mentions and Markdown links
/// inside a fence are example text, not attachments.
fn find_fence(buf: &str, from: usize, prev_char: Option<char>) -> Option<usize> {
    let mut search_from = from;
    while let Some(rel) = buf[search_from..].find("```") {
        let start = search_from + rel;
        let before = buf[..start].trim_end_matches([' ', '\t']);
        let at_line_start = if before.is_empty() {
            matches!(prev_char, None | Some('\n'))
        } else {
            before.ends_with('\n')
        };
        if at_line_start {
            return Some(start);
        }
        search_from = start + 3;
    }
    None
}

/// Earliest Markdown token start at or after `from`: `[`, or `!`
/// followed by `[` (or a chunk-final `!`, which may become `![`).
/// Returns `(pos, is_image_syntax)`.
fn find_markdown_start(buf: &str, from: usize) -> Option<(usize, bool)> {
    for (rel_idx, c) in buf[from..].char_indices() {
        match c {
            '[' => return Some((from + rel_idx, false)),
            '!' => {
                let after = &buf[from + rel_idx + 1..];
                if after.is_empty() || after.starts_with('[') {
                    return Some((from + rel_idx, true));
                }
            }
            _ => {}
        }
    }
    None
}

/// Start of a chunk-final fragment that could still grow into a plain
/// mention or a fence on the next chunk (`~/work`, `sandbox:/`,
/// a line-start `` ` `` or `` `` ``), so it is held instead of emitted.
/// Holding is always safe: if the next chunk disproves it, the text is
/// emitted unchanged.
fn trailing_partial_start(buf: &str, from: usize, prev_char: Option<char>) -> Option<usize> {
    let mut best: Option<usize> = None;
    for prefix in PLAIN_PATH_PREFIXES {
        for k in 1..prefix.len() {
            let suffix = &prefix[..k];
            if buf.ends_with(suffix) {
                let start = buf.len() - k;
                if start >= from
                    && plain_boundary_ok(char_before(buf, start, prev_char), prefix)
                    && best.is_none_or(|b| start < b)
                {
                    best = Some(start);
                }
            }
        }
    }
    let trailing_backticks = buf.chars().rev().take_while(|c| *c == '`').count();
    if (1..=2).contains(&trailing_backticks) {
        let start = buf.len() - trailing_backticks;
        if start >= from
            && matches!(
                char_before(buf, start, prev_char),
                None | Some('\n' | ' ' | '\t')
            )
            && best.is_none_or(|b| start < b)
        {
            best = Some(start);
        }
    }
    best
}

/// Incremental streaming filter that rewrites Markdown image links (`![alt](...)`),
/// plain Markdown links (`[label](...)`), and plain-text mentions of Muse VM
/// workspace paths (`sandbox://workspace/...`, `/home/hatch/workspace/...`,
/// `~/workspace/...`, or `workspace/...`, optionally angle-bracketed or in
/// inline code) into native ACP media content blocks. The file is downloaded
/// to the agent host, then its bytes travel inline in the block so a client
/// on another machine can render it. Plain mentions exist because the model
/// reliably names the file it built (`~/workspace/mused-test.mp4`) but does
/// not reliably emit a sandbox Markdown link for it; a mention only delivers
/// when the file actually downloads, otherwise the original text is kept
/// verbatim (no error note — a mention is not an explicit link).
///
/// Only holds potential partial `![...`/`[...` tokens, plain-path
/// candidates, and path/fence prefixes at a chunk boundary, so normal prose
/// streams without delay. Limits: plain mentions cannot contain spaces;
/// mentions inside fenced code blocks are skipped; a mention inside the
/// label of an explicit non-VM Markdown link is not delivered.
pub struct VmImageStreamFilter {
    held: String,
    pub rendered_inline_paths: HashSet<String>,
    downloaded_by_remote: HashMap<String, PathBuf>,
    /// Plain mentions whose download already failed this turn; repeated
    /// mentions stay text instead of retrying the download each time.
    /// An explicit Markdown link to the same path still retries (and
    /// reports the failure), because that is a deliberate reference.
    plain_failed_paths: HashSet<String>,
    /// Inside a ``` fenced code block (plain mentions/links are text).
    in_fence: bool,
    /// Last raw character before the current buffer, for boundary and
    /// line-start checks when a token starts at buffer position 0
    /// (held fragment or a chunk split inside a word).
    prev_char: Option<char>,
    /// Blocks already emitted per remote path, so a repeated reference to
    /// the same file reuses them instead of re-delivering (and
    /// re-prompting) — including a cached delivery failure.
    emitted_by_remote: HashMap<String, Vec<ContentBlock>>,
    download_dir: PathBuf,
    /// Client workspace for full-file media delivery, when the session
    /// workspace lives on the ACP client machine. `None` (or a local
    /// workspace) keeps the inline-preview-only behaviour.
    media_fs: Option<Arc<ConfinedWorkspaceFS>>,
    cancel: CancellationToken,
}

impl VmImageStreamFilter {
    pub fn new(download_dir: PathBuf) -> Self {
        Self {
            held: String::new(),
            rendered_inline_paths: HashSet::new(),
            downloaded_by_remote: HashMap::new(),
            plain_failed_paths: HashSet::new(),
            in_fence: false,
            prev_char: None,
            emitted_by_remote: HashMap::new(),
            download_dir,
            media_fs: None,
            cancel: CancellationToken::new(),
        }
    }

    /// Enable full-file delivery into the client workspace for media
    /// emitted during this turn (see [`media_delivery_blocks`]).
    pub fn with_media_delivery(
        mut self,
        media_fs: Option<Arc<ConfinedWorkspaceFS>>,
        cancel: CancellationToken,
    ) -> Self {
        self.media_fs = media_fs;
        self.cancel = cancel;
        self
    }

    /// Rewrite one VM workspace reference into delivery blocks.
    /// Returns `(blocks, delivered)`. With `plain_original: Some(text)`
    /// the reference was a plain-text mention: any failure returns the
    /// original text verbatim with `delivered: false` and does not mark
    /// the path rendered, instead of the explicit-link error note.
    async fn rewrite_vm_link(
        &mut self,
        is_image_syntax: bool,
        alt: &str,
        raw_target: &str,
        backend: &Arc<dyn MuseBackend>,
        plain_original: Option<&str>,
    ) -> (Vec<ContentBlock>, bool) {
        let bang = if is_image_syntax { "!" } else { "" };
        let Some(candidate) = extract_vm_workspace_target(raw_target) else {
            return match plain_original {
                Some(original) => (vec![ContentBlock::new(original.to_string())], false),
                None => (
                    vec![ContentBlock::new(format!("{bang}[{alt}]({raw_target})"))],
                    false,
                ),
            };
        };

        let norm_remote = match normalize_remote_path(candidate) {
            Ok(p) => p,
            Err(e) => {
                if let Some(original) = plain_original {
                    return (vec![ContentBlock::new(original.to_string())], false);
                }
                let name = if alt.trim().is_empty() {
                    candidate
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("attachment")
                } else {
                    alt.trim()
                };
                return (
                    vec![ContentBlock::new(format!(
                        "`{name}` (`{candidate}` — not downloaded: {e})"
                    ))],
                    false,
                );
            }
        };

        let fname_for_block = safe_leaf_filename(&norm_remote);
        let label = if alt.trim().is_empty() {
            fname_for_block.as_str()
        } else {
            alt.trim()
        };
        let mime = mused_core::media::guess_mime_type(&norm_remote);
        let kind = if is_image_syntax || mime.starts_with("image/") {
            "image"
        } else if mime.starts_with("video/") {
            "video"
        } else if mime.starts_with("audio/") {
            "audio"
        } else {
            "file"
        };

        if let Some(cached) = self.emitted_by_remote.get(&norm_remote).cloned() {
            self.rendered_inline_paths.insert(norm_remote);
            return (cached, true);
        }
        if let Some(existing_local) = self.downloaded_by_remote.get(&norm_remote).cloned() {
            self.rendered_inline_paths.insert(norm_remote.clone());
            let blocks = media_delivery_blocks(
                self.media_fs.as_ref(),
                &existing_local,
                label,
                mime,
                kind,
                self.cancel.clone(),
            )
            .await;
            self.emitted_by_remote.insert(norm_remote, blocks.clone());
            return (blocks, true);
        }

        let fname = safe_leaf_filename(&norm_remote);
        let _ = std::fs::create_dir_all(&self.download_dir);
        let dest = self.download_dir.join(&fname);
        if dest.parent() != Some(self.download_dir.as_path()) {
            if let Some(original) = plain_original {
                return (vec![ContentBlock::new(original.to_string())], false);
            }
            self.rendered_inline_paths.insert(norm_remote.clone());
            let name = if alt.trim().is_empty() {
                fname.as_str()
            } else {
                alt.trim()
            };
            return (
                vec![ContentBlock::new(format!(
                    "`{name}` (`{norm_remote}` — not downloaded: invalid destination filename)"
                ))],
                false,
            );
        }

        match backend
            .download_raw(&norm_remote, &dest, Some(DEFAULT_MAX_AUTO_BYTES))
            .await
        {
            Ok(_) => {
                let abs = dest.canonicalize().unwrap_or(dest);
                self.downloaded_by_remote
                    .insert(norm_remote.clone(), abs.clone());
                self.rendered_inline_paths.insert(norm_remote.clone());
                let blocks = media_delivery_blocks(
                    self.media_fs.as_ref(),
                    &abs,
                    label,
                    mime,
                    kind,
                    self.cancel.clone(),
                )
                .await;
                self.emitted_by_remote.insert(norm_remote, blocks.clone());
                (blocks, true)
            }
            Err(e) => {
                let _ = std::fs::remove_file(&dest);
                if let Some(original) = plain_original {
                    return (vec![ContentBlock::new(original.to_string())], false);
                }
                self.rendered_inline_paths.insert(norm_remote.clone());
                let name = if alt.trim().is_empty() {
                    fname.as_str()
                } else {
                    alt.trim()
                };
                (
                    vec![ContentBlock::new(format!(
                        "`{name}` (`{norm_remote}` — not downloaded: {e})"
                    ))],
                    false,
                )
            }
        }
    }

    /// Feed a streamed text chunk and return content blocks: text runs
    /// plus one media block per completed VM workspace link or plain
    /// path mention.
    pub async fn feed(&mut self, chunk: &str, backend: &Arc<dyn MuseBackend>) -> Vec<ContentBlock> {
        if chunk.is_empty() {
            return Vec::new();
        }
        self.feed_inner(chunk, backend, false).await
    }

    /// Flush at end of stream. Async because a held plain mention at
    /// the very end of the message (no trailing delimiter) still has
    /// to download and deliver; incomplete Markdown stays text.
    pub async fn flush(&mut self, backend: &Arc<dyn MuseBackend>) -> Vec<ContentBlock> {
        self.feed_inner("", backend, true).await
    }

    async fn feed_inner(
        &mut self,
        chunk: &str,
        backend: &Arc<dyn MuseBackend>,
        is_final: bool,
    ) -> Vec<ContentBlock> {
        if chunk.is_empty() && self.held.is_empty() {
            return Vec::new();
        }
        let mut buf = std::mem::take(&mut self.held);
        buf.push_str(chunk);

        let mut blocks: Vec<ContentBlock> = Vec::new();
        let mut out = String::with_capacity(buf.len());
        let mut cursor = 0usize;
        let mut held_start: Option<usize> = None;

        while cursor < buf.len() {
            // Earliest of: Markdown token, plain path mention, fence.
            // A Markdown token always precedes the path inside its own
            // target, so explicit links are never double-handled as
            // plain mentions.
            let markdown = find_markdown_start(&buf, cursor);
            let plain = find_plain_candidate(&buf, cursor, self.prev_char);
            let fence = find_fence(&buf, cursor, self.prev_char);
            let next_pos = [
                markdown.map(|(pos, _)| pos),
                plain.as_ref().map(|c| c.start),
                fence,
            ]
            .into_iter()
            .flatten()
            .min();

            let Some(pos) = next_pos else {
                if !is_final {
                    if let Some(hold) = trailing_partial_start(&buf, cursor, self.prev_char) {
                        out.push_str(&buf[cursor..hold]);
                        held_start = Some(hold);
                        break;
                    }
                }
                out.push_str(&buf[cursor..]);
                break;
            };
            out.push_str(&buf[cursor..pos]);

            if fence == Some(pos) {
                out.push_str("```");
                self.in_fence = !self.in_fence;
                cursor = pos + 3;
                continue;
            }

            if let Some(cand) = plain.filter(|c| c.start == pos) {
                // A candidate running to the chunk end may still grow
                // (`a.mp` + `4`, `a.mp4` + `.bak`): hold it whole so
                // the text is never mangled by a split. At flush the
                // stream end itself is the delimiter.
                if cand.token_end == buf.len()
                    && !is_final
                    && cand.token_end - cand.start <= MAX_PLAIN_PATH_CHARS
                {
                    held_start = Some(cand.start);
                    break;
                }
                let mention = buf[cand.start..cand.mention_end].to_string();
                cursor = cand.mention_end;
                if self.in_fence || cand.token_end - cand.start > MAX_PLAIN_PATH_CHARS {
                    out.push_str(&mention);
                    continue;
                }
                let Some((candidate, normalized)) = plain_mention_target(&mention, cand.prefix)
                else {
                    out.push_str(&mention);
                    continue;
                };
                // Already delivered (or already failed) this turn:
                // a repeated mention is prose, not another attachment.
                if self.rendered_inline_paths.contains(&normalized)
                    || self.emitted_by_remote.contains_key(&normalized)
                    || self.plain_failed_paths.contains(&normalized)
                {
                    out.push_str(&mention);
                    continue;
                }
                let (rewritten, delivered) = self
                    .rewrite_vm_link(false, "", &candidate, backend, Some(&mention))
                    .await;
                if delivered {
                    if !out.is_empty() {
                        blocks.push(ContentBlock::new(std::mem::take(&mut out)));
                    }
                    blocks.extend(rewritten);
                } else {
                    self.plain_failed_paths.insert(normalized);
                    out.push_str(&mention);
                }
                continue;
            }

            // Markdown token.
            let (token_start, is_image_syntax) = markdown.expect("next token is markdown");
            let alt_start = if is_image_syntax {
                let after_bang = &buf[token_start + 1..];
                if after_bang.is_empty() {
                    // Trailing '!' could start `![` on the next chunk.
                    if is_final {
                        out.push_str(&buf[token_start..]);
                    } else {
                        held_start = Some(token_start);
                    }
                    break;
                }
                if !after_bang.starts_with('[') {
                    out.push('!');
                    cursor = token_start + 1;
                    continue;
                }
                token_start + 2
            } else {
                token_start + 1
            };

            let prefix = &buf[token_start..alt_start];
            if self.in_fence {
                // Example link inside a code block: emit the opener and
                // let the label/target scan as (fenced) plain text.
                out.push_str(prefix);
                cursor = alt_start;
                continue;
            }
            let alt_slice = &buf[alt_start..];
            let nl_pos = alt_slice.find('\n');
            let close_bracket_pos = alt_slice.find(']');
            let nested_lbrack = alt_slice.find('[');

            // If another `[` appears before `]` (e.g. `[note: ![img](...)]`), emit the outer
            // prefix and let the inner token be parsed cleanly on the next iteration.
            if let Some(nlb) = nested_lbrack {
                let before_close = close_bracket_pos.is_none_or(|cb| nlb < cb);
                let before_nl = nl_pos.is_none_or(|nl| nlb < nl);
                if before_close && before_nl {
                    out.push_str(prefix);
                    cursor = alt_start;
                    continue;
                }
            }

            match (close_bracket_pos, nl_pos) {
                (None, Some(_)) => {
                    out.push_str(prefix);
                    cursor = alt_start;
                    continue;
                }
                (None, None) => {
                    if is_final {
                        out.push_str(&buf[token_start..]);
                    } else {
                        held_start = Some(token_start);
                    }
                    break;
                }
                (Some(cb), Some(nl)) if nl < cb => {
                    out.push_str(prefix);
                    cursor = alt_start;
                    continue;
                }
                (Some(cb), _) => {
                    let alt_end = alt_start + cb;
                    let after_bracket = &buf[alt_end + 1..];
                    if after_bracket.is_empty() {
                        // Trailing `[alt]` / `![alt]` — could be followed by `(` on next chunk.
                        if is_final {
                            out.push_str(&buf[token_start..]);
                        } else {
                            held_start = Some(token_start);
                        }
                        break;
                    }
                    if !after_bracket.starts_with('(') {
                        // Not a link: emit only the opener so a plain
                        // path mention inside the brackets still
                        // delivers (`[~/workspace/clip.mp4]`).
                        out.push_str(prefix);
                        cursor = alt_start;
                        continue;
                    }

                    // Inside `[alt](target...` or `![alt](target...`
                    let target_start = alt_end + 2;
                    let target_slice = &buf[target_start..];
                    let target_nl = target_slice.find('\n');
                    let close_paren = target_slice.find(')');

                    match (close_paren, target_nl) {
                        (None, Some(_)) => {
                            out.push_str(&buf[token_start..target_start]);
                            cursor = target_start;
                            continue;
                        }
                        (None, None) => {
                            if is_final {
                                out.push_str(&buf[token_start..]);
                            } else {
                                held_start = Some(token_start);
                            }
                            break;
                        }
                        (Some(cp), Some(nl)) if nl < cp => {
                            out.push_str(&buf[token_start..target_start]);
                            cursor = target_start;
                            continue;
                        }
                        (Some(cp), _) => {
                            let target_end = target_start + cp;
                            let alt = buf[alt_start..alt_end].to_string();
                            let raw_target = buf[target_start..target_end].to_string();
                            let (rewritten, _delivered) = self
                                .rewrite_vm_link(is_image_syntax, &alt, &raw_target, backend, None)
                                .await;
                            if rewritten.len() == 1 && rewritten[0].is_text() {
                                out.push_str(&rewritten[0].text);
                            } else {
                                if !out.is_empty() {
                                    blocks.push(ContentBlock::new(std::mem::take(&mut out)));
                                }
                                blocks.extend(rewritten);
                            }
                            cursor = target_end + 1;
                        }
                    }
                }
            }
        }

        // Remember the raw character before whatever comes next, for
        // boundary/line-start checks at buffer position 0.
        match held_start {
            Some(hold) => {
                if hold > 0 {
                    self.prev_char = buf[..hold].chars().next_back();
                }
                self.held = buf[hold..].to_string();
            }
            None => {
                self.held.clear();
                if let Some(last) = buf.chars().next_back() {
                    self.prev_char = Some(last);
                }
            }
        }
        if !out.is_empty() {
            blocks.push(ContentBlock::new(out));
        }
        blocks
    }
}

/// Send content blocks to the client as `agent_message_chunk` updates,
/// recording their text/placeholder labels in `emitted_visible` for
/// separator and transcript accounting.
pub async fn emit_agent_blocks(
    sink: &Arc<dyn AcpClientSink>,
    session_id: &str,
    blocks: Vec<ContentBlock>,
    emitted_visible: &mut String,
) {
    for block in blocks {
        emitted_visible.push_str(&block.text);
        sink.session_update(
            session_id,
            SessionUpdate::AgentMessageChunk { content: block },
        )
        .await;
    }
}

// ---------------------------------------------------------------------------
// Media file -> ACP content block
// ---------------------------------------------------------------------------

/// Serialized-JSON budget for one inline non-text ACP content block.
///
/// Some ACP clients bound live transcript retention by replacing any
/// non-text block whose serialized JSON exceeds 64 KiB with a marker.
/// Keep inline media at 80% of that bound so the image/audio/resource
/// envelope and base64 expansion cannot push a block over the client cap.
/// Images are downscaled/re-encoded to fit; other oversize media degrades
/// to a `resource_link`.
pub const MAX_INLINE_BLOCK_JSON_CHARS: usize = 52_428;

/// Approximate decoded-byte budget implied by
/// [`MAX_INLINE_BLOCK_JSON_CHARS`] after base64 expansion and the JSON
/// envelope. The serialized block length is the authoritative check.
pub const MAX_INLINE_MEDIA_BYTES: usize = 38 * 1024;

fn sniff_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"BM") {
        Some("image/bmp")
    } else if bytes.len() >= 12
        && &bytes[4..8] == b"ftyp"
        && (&bytes[8..12] == b"avif" || &bytes[8..12] == b"avis")
    {
        Some("image/avif")
    } else {
        None
    }
}

fn file_uri(path: &Path) -> String {
    let abs = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    url::Url::from_file_path(&abs)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| format!("file://{}", abs.display()))
}

/// Re-encode an oversize raster image so the decoded payload fits `cap`,
/// spending as much of the budget as possible on sharpness. Returns the
/// bytes and their MIME type.
///
/// The old fixed (dimension, quality) ladder stopped at the first step
/// that fit, leaving much of the budget unused (live: a 512px/25 KB
/// preview inside a ~39 KB raw budget — blurry on zoom). Now each
/// dimension step binary-searches the highest JPEG quality that fits,
/// and a step is accepted only when that quality clears a floor;
/// otherwise the next smaller dimension usually looks better than a
/// larger, heavily artifacted one.
///
/// Flat graphics (screenshots, diagrams, text) are the exception JPEG
/// handles worst and lossless WebP handles best: the `image` crate's
/// WebP encoder is lossless-only, useless for photos but razor-sharp
/// for few-colour images, so it is tried once at the largest step when
/// a colour sample says the image is flat (or it has alpha, which JPEG
/// would composite away).
///
/// PNG/JPEG/WebP/GIF/BMP decode is compiled in; other formats return
/// `None` and the caller falls back to a `resource_link`. Aspect ratio
/// is preserved, the image is never upscaled, and animated images
/// degrade to their first frame.
fn reencode_image_under_cap(bytes: &[u8], cap: usize) -> Option<(Vec<u8>, &'static str)> {
    use std::io::Cursor;

    if cap == 0 {
        return None;
    }
    let img = image::load_from_memory(bytes).ok()?;
    let orig_max_dim = img.width().max(img.height());
    // Largest preview dimension worth sending inline; the full file is
    // delivered separately when the workspace is on the client.
    let start_dim = orig_max_dim.min(1024);
    let mut dims: Vec<u32> = vec![start_dim];
    for dim in [896u32, 768, 640, 512, 448, 384, 320, 256, 192, 128] {
        if dim < start_dim {
            dims.push(dim);
        }
    }

    let scale_to = |src: &image::DynamicImage, max_dim: u32| -> image::DynamicImage {
        if src.width() > max_dim || src.height() > max_dim {
            src.thumbnail(max_dim, max_dim)
        } else {
            src.clone()
        }
    };

    // Lossless WebP attempt for flat/alpha images at the largest step.
    if img.color().has_alpha() || looks_flat(&scale_to(&img, start_dim)) {
        let scaled = scale_to(&img, start_dim);
        let mut buf = Vec::new();
        let encoded = if scaled.color().has_alpha() {
            let rgba = scaled.to_rgba8();
            image::codecs::webp::WebPEncoder::new_lossless(Cursor::new(&mut buf)).encode(
                rgba.as_raw(),
                rgba.width(),
                rgba.height(),
                image::ExtendedColorType::Rgba8,
            )
        } else {
            let rgb = scaled.to_rgb8();
            image::codecs::webp::WebPEncoder::new_lossless(Cursor::new(&mut buf)).encode(
                rgb.as_raw(),
                rgb.width(),
                rgb.height(),
                image::ExtendedColorType::Rgb8,
            )
        };
        if encoded.is_ok() && buf.len() <= cap {
            return Some((buf, "image/webp"));
        }
    }

    // JPEG has no alpha channel. Composite transparent pixels over white
    // instead of letting them turn black during conversion.
    let img = if img.color().has_alpha() {
        let rgba = img.to_rgba8();
        let mut rgb = image::RgbImage::new(rgba.width(), rgba.height());
        for (dst, src) in rgb.pixels_mut().zip(rgba.pixels()) {
            let alpha = u32::from(src[3]);
            for channel in 0..3 {
                let fg = u32::from(src[channel]);
                dst[channel] = ((fg * alpha + 255 * (255 - alpha)) / 255) as u8;
            }
        }
        image::DynamicImage::ImageRgb8(rgb)
    } else {
        img
    };

    let encode_jpeg = |scaled: &image::DynamicImage, quality: u8| -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        let mut encoder =
            image::codecs::jpeg::JpegEncoder::new_with_quality(Cursor::new(&mut buf), quality);
        encoder.encode_image(scaled).ok()?;
        Some(buf)
    };

    // Accept a dimension step when its best fitting quality is at least
    // this; below it, a smaller dimension at higher quality reads
    // sharper. The last steps accept whatever fits.
    const QUALITY_FLOOR: u8 = 55;
    let mut fallback: Option<Vec<u8>> = None;
    for (idx, max_dim) in dims.iter().enumerate() {
        let scaled = scale_to(&img, *max_dim);
        // Binary-search the highest quality in [30, 92] that fits.
        let (mut lo, mut hi) = (30u8, 92u8);
        let mut best: Option<(u8, Vec<u8>)> = None;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let buf = encode_jpeg(&scaled, mid)?;
            if buf.len() <= cap {
                best = Some((mid, buf));
                if mid == 92 {
                    break;
                }
                lo = mid + 1;
            } else {
                if mid == 30 {
                    break;
                }
                hi = mid - 1;
            }
        }
        let Some((quality, buf)) = best else {
            continue;
        };
        let is_last = idx + 1 == dims.len();
        if quality >= QUALITY_FLOOR || *max_dim <= 384 || is_last {
            return Some((buf, "image/jpeg"));
        }
        // Remember the largest-dimension fit in case smaller steps
        // somehow fail to encode.
        if fallback.is_none() {
            fallback = Some(buf);
        }
    }
    fallback.map(|buf| (buf, "image/jpeg"))
}

/// Cheap flatness probe: sample a grid of pixels and check whether most
/// samples repeat a colour. Screenshots/diagrams/text repeat heavily;
/// photos and noise almost never do. Gates the lossless-WebP attempt so
/// photos don't pay its encode cost for a payload that cannot fit.
fn looks_flat(img: &image::DynamicImage) -> bool {
    let rgb = img.to_rgb8();
    let (w, h) = (rgb.width(), rgb.height());
    if w == 0 || h == 0 {
        return false;
    }
    let step_x = (w / 64).max(1);
    let step_y = (h / 64).max(1);
    let mut seen = HashSet::new();
    let mut samples = 0usize;
    let mut y = 0;
    while y < h {
        let mut x = 0;
        while x < w {
            let p = rgb.get_pixel(x, y);
            seen.insert([p[0], p[1], p[2]]);
            samples += 1;
            x += step_x;
        }
        y += step_y;
    }
    samples > 0 && seen.len() * 2 < samples
}

fn serialized_block_chars(block: &ContentBlock) -> usize {
    serde_json::to_string(block)
        .map(|json| json.encode_utf16().count())
        .unwrap_or(usize::MAX)
}

fn raw_cap_for_serialized_cap(serialized_cap: usize, envelope_chars: usize) -> usize {
    serialized_cap.saturating_sub(envelope_chars) / 4 * 3
}

/// Map a downloaded media file to the ACP content block a client can
/// actually render: `image`/`audio` blocks with base64 data, an
/// embedded `resource` blob for other files (video, documents), and a
/// `resource_link` only when the bytes cannot travel inline (missing
/// file, or over the cap and not re-encodable). Never emits markdown
/// pointing at an agent-host path.
pub fn media_content_block(path: &Path, name: &str, mime_type: &str, kind: &str) -> ContentBlock {
    media_content_block_with_cap(path, name, mime_type, kind, MAX_INLINE_BLOCK_JSON_CHARS)
}

pub fn media_content_block_with_cap(
    path: &Path,
    name: &str,
    mime_type: &str,
    kind: &str,
    cap: usize,
) -> ContentBlock {
    let mut block = media_content_block_inner(path, name, mime_type, kind, cap);
    // Internal placeholder for transcript accounting; never serialized.
    let label = if name.trim().is_empty() {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment")
            .to_string()
    } else {
        name.trim().to_string()
    };
    block.text = if block.block_type == "image" {
        format!("![{label}]")
    } else {
        format!("[{label}]")
    };
    block
}

fn media_content_block_inner(
    path: &Path,
    name: &str,
    mime_type: &str,
    kind: &str,
    cap: usize,
) -> ContentBlock {
    use base64::Engine as _;

    let display_name = if name.trim().is_empty() {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("attachment")
            .to_string()
    } else {
        name.trim().to_string()
    };
    let declared_mime = mime_type.trim().to_ascii_lowercase();
    let kind = kind.trim().to_ascii_lowercase();

    let Ok(bytes) = std::fs::read(path) else {
        let mime = if declared_mime.is_empty() {
            Some(mused_core::media::guess_mime_type(&display_name).to_string())
        } else {
            Some(declared_mime)
        };
        return ContentBlock::resource_link(file_uri(path), display_name, mime, None);
    };
    let size = bytes.len() as u64;
    let sniffed = sniff_image_mime(&bytes);
    let mime = match sniffed {
        Some(m) => m.to_string(),
        None if !declared_mime.is_empty() => declared_mime,
        None => mused_core::media::guess_mime_type(&display_name).to_string(),
    };
    let is_image = sniffed.is_some()
        || (kind == "image" && mime.starts_with("image/") && mime != "image/svg+xml");
    let is_audio = kind == "audio" || mime.starts_with("audio/");

    // `cap` is the serialized JSON length of the whole content block, not
    // the decoded file size: clients that clamp live blocks measure the
    // JSON (base64 included), so a 380 KB image is a ~507 KB block.
    if is_image {
        if bytes.len() <= raw_cap_for_serialized_cap(cap, 0) {
            let block = ContentBlock::image(
                base64::engine::general_purpose::STANDARD.encode(&bytes),
                mime.clone(),
            );
            if serialized_block_chars(&block) <= cap {
                return block;
            }
        }
        let raw_cap = raw_cap_for_serialized_cap(cap, 128);
        if let Some((encoded, encoded_mime)) = reencode_image_under_cap(&bytes, raw_cap) {
            let block = ContentBlock::image(
                base64::engine::general_purpose::STANDARD.encode(&encoded),
                encoded_mime,
            );
            if serialized_block_chars(&block) <= cap {
                return block;
            }
        }
        return ContentBlock::resource_link(file_uri(path), display_name, Some(mime), Some(size));
    }
    if bytes.len() <= raw_cap_for_serialized_cap(cap, 0) {
        let block = if is_audio {
            ContentBlock::audio(
                base64::engine::general_purpose::STANDARD.encode(&bytes),
                mime.clone(),
            )
        } else {
            ContentBlock::embedded_resource(
                file_uri(path),
                mime.clone(),
                base64::engine::general_purpose::STANDARD.encode(&bytes),
            )
        };
        if serialized_block_chars(&block) <= cap {
            return block;
        }
    }
    ContentBlock::resource_link(file_uri(path), display_name, Some(mime), Some(size))
}

/// `file://` URI for a path on the ACP client machine (forward slashes,
/// Windows drive or POSIX). Each segment is percent-encoded so spaces,
/// `#`, `?`, and non-ASCII names survive; clients decode the URI back
/// to the local path (Troupe: `file:///C:/Users/...` → `C:/Users/...`).
pub fn client_file_uri(client_path: &str) -> String {
    fn encode_segment(segment: &str, out: &mut String) {
        for byte in segment.bytes() {
            match byte {
                b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'-'
                | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b';'
                | b'='
                | b'@'
                | b':' => out.push(byte as char),
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
    }
    let unified = client_path.replace('\\', "/");
    let mut uri = String::from("file://");
    if !unified.starts_with('/') {
        // Windows drive path: file:///C:/...
        uri.push('/');
    }
    for (idx, segment) in unified.split('/').enumerate() {
        if idx > 0 {
            uri.push('/');
        }
        encode_segment(segment, &mut uri);
    }
    uri
}

/// Content blocks for one generated media file during an active turn,
/// delivering the full file into the client workspace when that
/// workspace lives on the client machine.
///
/// On successful delivery the blocks are a `resource_link` to the
/// client-side copy plus a one-line text note with its path. No inline
/// preview is sent alongside: Troupe renders an image/video
/// `resource_link` with a local `file://` URI full-resolution inline,
/// so a preview would show the same picture twice (once blurry), and
/// other clients still get a clickable link to the real file.
///
/// When delivery is impossible (local workspace, no capability,
/// permission denied, oversize), this is exactly the old behaviour —
/// the inline preview from [`media_content_block`] — plus, for a
/// remote workspace, an honest note saying where the full file is and
/// why it did not travel. History replay deliberately does not call
/// this: re-delivering full files on every replay would re-prompt and
/// re-write for no benefit; the preview is enough there.
pub async fn media_delivery_blocks(
    fs: Option<&Arc<ConfinedWorkspaceFS>>,
    path: &Path,
    name: &str,
    mime_type: &str,
    kind: &str,
    cancel: CancellationToken,
) -> Vec<ContentBlock> {
    let Some(fs) = fs.filter(|fs| fs.is_remote()) else {
        return vec![media_content_block(path, name, mime_type, kind)];
    };

    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if size > MAX_MEDIA_DELIVERY_BYTES as u64 {
        return vec![
            media_content_block(path, name, mime_type, kind),
            ContentBlock::new(format!(
                "\nFull file not copied to your workspace: {size} bytes exceeds the {} MiB delivery limit. It remains on the agent host at {}.",
                MAX_MEDIA_DELIVERY_BYTES / (1024 * 1024),
                path.display()
            )),
        ];
    }
    let Ok(bytes) = std::fs::read(path) else {
        // Missing/unreadable: the preview path already degrades to a
        // resource_link with the display name.
        return vec![media_content_block(path, name, mime_type, kind)];
    };
    // The delivered file name comes from the actual file, not the
    // display label (which may be alt text like "Solar panel 3D").
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string)
        .unwrap_or_else(|| safe_leaf_filename(name));

    match fs.deliver_media_file(&file_name, &bytes, cancel).await {
        Ok(Some(client_path)) => {
            let leaf = client_path
                .rsplit('/')
                .next()
                .unwrap_or(&file_name)
                .to_string();
            let mime = sniff_image_mime(&bytes)
                .map(str::to_string)
                .filter(|_| {
                    kind.trim().eq_ignore_ascii_case("image") || mime_type.starts_with("image/")
                })
                .unwrap_or_else(|| {
                    let declared = mime_type.trim().to_ascii_lowercase();
                    if declared.is_empty() {
                        mused_core::media::guess_mime_type(&leaf).to_string()
                    } else {
                        declared
                    }
                });
            let mut link = ContentBlock::resource_link(
                client_file_uri(&client_path),
                leaf.clone(),
                Some(mime),
                Some(bytes.len() as u64),
            );
            // Internal placeholder for transcript accounting; never serialized.
            link.text = format!("[{leaf}]");
            vec![
                link,
                ContentBlock::new(format!(
                    "\nFile penuh: {client_path} ({} bytes)",
                    bytes.len()
                )),
            ]
        }
        _ => {
            let hint = if !fs.supports_client_terminal() && !fs.supports_client_write() {
                "the client exposes neither fs/write_text_file nor terminal access"
            } else if !fs.supports_client_terminal() {
                "binary delivery needs the client terminal capability (enable allowTerminal for this agent in the ACP client)"
            } else {
                "permission was denied or the client write failed"
            };
            vec![
                media_content_block(path, name, mime_type, kind),
                ContentBlock::new(format!(
                    "\nFull file not copied to your workspace ({hint}). It remains on the agent host at {}.",
                    path.display()
                )),
            ]
        }
    }
}

/// One structured reply resource, classified for block rendering.
enum AttachmentItem {
    /// Undownloaded resource: plain-text note, never a dead chip.
    Note(ContentBlock),
    Media {
        path: PathBuf,
        name: String,
        mime: String,
        kind: String,
    },
}

fn attachment_items(
    resources: &[Value],
    rendered_inline_paths: &HashSet<String>,
) -> Vec<AttachmentItem> {
    let mut items = Vec::new();
    for res in resources {
        if let Some(raw_remote) = res.get("remote_path").and_then(|v| v.as_str()) {
            let norm =
                normalize_remote_path(raw_remote).unwrap_or_else(|_| raw_remote.trim().to_string());
            if rendered_inline_paths.contains(&norm) || rendered_inline_paths.contains(raw_remote) {
                continue;
            }
        }
        let downloaded = res
            .get("downloaded")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let local_path = res
            .get("local_path")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        if !downloaded || local_path.is_none() {
            if let Some(remote_path) = res.get("remote_path").and_then(|v| v.as_str()) {
                let name = res
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or_else(|| remote_path.rsplit('/').next().unwrap_or(remote_path));
                let reason = res
                    .get("skipped")
                    .or_else(|| res.get("error"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("not downloaded");
                items.push(AttachmentItem::Note(ContentBlock::new(format!(
                    "\n\n- `{name}` (`{remote_path}`) — {reason}"
                ))));
            }
            continue;
        }
        let lp = PathBuf::from(local_path.unwrap());
        let name = res
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| {
                lp.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("attachment")
                    .to_string()
            });
        let mime = res
            .get("mime_type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let kind = res
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("file")
            .to_string();
        items.push(AttachmentItem::Media {
            path: lp,
            name,
            mime,
            kind,
        });
    }
    items
}

/// Content blocks for structured reply resources that were not already
/// rendered inline: one block per attachment, in order. Undownloaded
/// resources degrade to a plain-text note (never a dead chip).
pub fn attachment_content_blocks(
    resources: &[Value],
    rendered_inline_paths: &HashSet<String>,
) -> Vec<ContentBlock> {
    attachment_items(resources, rendered_inline_paths)
        .into_iter()
        .map(|item| match item {
            AttachmentItem::Note(block) => block,
            AttachmentItem::Media {
                path,
                name,
                mime,
                kind,
            } => media_content_block(&path, &name, &mime, &kind),
        })
        .collect()
}

/// [`attachment_content_blocks`] with full-file delivery into a
/// client-side workspace (see [`media_delivery_blocks`]). Attachments
/// are delivered sequentially so permission prompts never stack.
pub async fn attachment_content_blocks_with_delivery(
    resources: &[Value],
    rendered_inline_paths: &HashSet<String>,
    fs: Option<&Arc<ConfinedWorkspaceFS>>,
    cancel: CancellationToken,
) -> Vec<ContentBlock> {
    let mut blocks = Vec::new();
    for item in attachment_items(resources, rendered_inline_paths) {
        match item {
            AttachmentItem::Note(block) => blocks.push(block),
            AttachmentItem::Media {
                path,
                name,
                mime,
                kind,
            } => {
                blocks.extend(
                    media_delivery_blocks(fs, &path, &name, &mime, &kind, cancel.clone()).await,
                );
            }
        }
    }
    blocks
}

// ---------------------------------------------------------------------------
// VM workspace snapshot-diff delivery
// ---------------------------------------------------------------------------

/// Most files one turn's snapshot-diff delivers. Bounds the damage when
/// a turn (or a concurrent process sharing the VM workspace) churns
/// many deliverable files at once; the rest stay on the VM.
const MAX_SNAPSHOT_DELIVERY_FILES: usize = 5;

/// Per-directory `fs.list` budget for a snapshot. The backend RPC
/// already times out at 30 s; a snapshot is best-effort bookkeeping
/// around the turn, so it must never hold the turn hostage that long.
const SNAPSHOT_LIST_TIMEOUT: Duration = Duration::from_secs(10);

/// One directory listing: normalized remote path -> size in bytes
/// (`None` when the API omits the size for that entry).
type FsListSnapshot = HashMap<String, Option<u64>>;

/// Baseline (or post-turn) listings of the VM workspace directories a
/// snapshot watches. Only directories whose listing is trustworthy are
/// kept: a directory that failed to list for a reason other than "does
/// not exist" is absent, so it can never produce a diff — without a
/// baseline, every pre-existing file would look brand new.
#[derive(Default)]
struct VmWorkspaceSnapshot {
    dirs: Vec<(String, FsListSnapshot)>,
}

/// Directories watched per turn: the VM workspace root (where the
/// model drops assembled files, e.g. `workspace/vid-hijau-r3.mp4`)
/// plus this session's scratch directory (the isolation preamble
/// points the model at `workspace/sessions/<id>/`). Listings are one
/// level deep, so files nested in other subdirectories are not seen.
fn snapshot_dirs(muse_session_id: &str) -> Vec<String> {
    let mut dirs = vec!["workspace".to_string()];
    // Same sanitization as the session-isolation preamble, so we watch
    // the directory the model was actually told to use.
    let safe_sid: String = muse_session_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect();
    if !safe_sid.is_empty() {
        dirs.push(format!("workspace/sessions/{safe_sid}"));
    }
    dirs
}

/// Whether an `fs.list` failure just means the directory does not
/// exist (yet). That is a trustworthy empty listing — a scratch
/// directory created during the turn must still diff — unlike a
/// transport/auth failure, which says nothing about the contents.
fn fs_list_not_found(err: &MusedError) -> bool {
    if matches!(err, MusedError::Gateway { status: 404, .. }) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("not found")
        || msg.contains("no such")
        || msg.contains("does not exist")
        || msg.contains("enoent")
}

/// Resolve one `fs.list` entry name/path to a normalized remote path
/// confined to the listed directory. Entries may carry a bare leaf
/// name, a path relative to the listed directory, or a full
/// `workspace/...` (or `sandbox://` / `~/` / `/home/hatch/`) path;
/// anything pointing outside the listed directory is rejected.
fn fs_list_entry_path(dir: &str, raw: &str) -> Option<String> {
    let mut raw = raw.trim().trim_end_matches('/');
    for prefix in ["sandbox://", "~/", "/home/hatch/"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            raw = rest;
            break;
        }
    }
    if raw.is_empty() {
        return None;
    }
    let candidate = if raw.starts_with("workspace/") || raw == "workspace" {
        raw.to_string()
    } else if raw.starts_with('/')
        || raw.contains("://")
        || (raw.len() > 2 && raw.as_bytes()[1] == b':')
    {
        // Absolute or URL-shaped path outside the VM workspace.
        return None;
    } else if format!("workspace/{raw}").starts_with(&format!("{dir}/")) {
        // Relative to the workspace root, already inside `dir`
        // (e.g. `sessions/<id>/clip.mp4` from the scratch listing,
        // or any relative entry from the `workspace` listing).
        format!("workspace/{raw}")
    } else {
        format!("{dir}/{raw}")
    };
    let normalized = normalize_remote_path(&candidate).ok()?;
    normalized
        .starts_with(&format!("{dir}/"))
        .then_some(normalized)
}

/// Parse an `fs.list` response into a path -> size map. The shape is
/// the one the CLI formatter (`format_files_text`) and the `/files`
/// slash command already rely on: the payload is an array, or an
/// object holding one under `entries` / `files` / `items`; each entry
/// names itself via `path` or `name`, marks directories via
/// `type: "dir"` or `is_dir: true`, and reports `size` in bytes.
/// `None` when no entry array is recognizable — an unknown shape is
/// not an empty directory.
fn parse_fs_list(dir: &str, data: &Value) -> Option<FsListSnapshot> {
    let items = data.as_array().or_else(|| {
        ["entries", "files", "items"]
            .iter()
            .find_map(|key| data.get(key).and_then(|v| v.as_array()))
    })?;
    let mut map = FsListSnapshot::new();
    for item in items {
        let is_dir = item.get("is_dir").and_then(|v| v.as_bool()) == Some(true)
            || matches!(
                item.get("type")
                    .and_then(|v| v.as_str())
                    .map(|t| t.trim().to_ascii_lowercase())
                    .as_deref(),
                Some("dir" | "directory" | "folder")
            );
        if is_dir {
            continue;
        }
        let Some(raw) = item
            .get("path")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
        else {
            continue;
        };
        let Some(path) = fs_list_entry_path(dir, raw) else {
            continue;
        };
        let size = ["size", "size_bytes"].iter().find_map(|key| {
            item.get(key).and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64))
            })
        });
        map.insert(path, size);
    }
    Some(map)
}

/// List one VM directory for a snapshot. `Some` is a trustworthy
/// listing (a not-found directory lists as empty); `None` means the
/// listing failed or was unrecognizable and the directory must not
/// diff. Failures are logged and swallowed: a snapshot never fails
/// the turn.
async fn list_vm_dir(
    backend: &Arc<dyn MuseBackend>,
    dir: &str,
    cancel: &CancellationToken,
) -> Option<FsListSnapshot> {
    let body = json!({ "path": dir });
    let call = backend.call_json("fs.list", None, Some(&body), None, None);
    let result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return None,
        res = tokio::time::timeout(SNAPSHOT_LIST_TIMEOUT, call) => res,
    };
    match result {
        Ok(Ok(data)) => match parse_fs_list(dir, &data) {
            Some(map) => Some(map),
            None => {
                tracing::warn!("fs.list snapshot of {dir}: unrecognized response shape, skipping");
                None
            }
        },
        Ok(Err(err)) if fs_list_not_found(&err) => Some(FsListSnapshot::new()),
        Ok(Err(err)) => {
            tracing::warn!("fs.list snapshot of {dir} failed, skipping: {err}");
            None
        }
        Err(_) => {
            tracing::warn!("fs.list snapshot of {dir} timed out, skipping");
            None
        }
    }
}

/// Snapshot every directory in `dirs` concurrently, keeping only the
/// trustworthy listings.
async fn snapshot_vm_workspace(
    backend: &Arc<dyn MuseBackend>,
    dirs: &[String],
    cancel: &CancellationToken,
) -> VmWorkspaceSnapshot {
    let listings = futures_util::future::join_all(
        dirs.iter()
            .map(|dir| async move { (dir.clone(), list_vm_dir(backend, dir, cancel).await) }),
    )
    .await;
    VmWorkspaceSnapshot {
        dirs: listings
            .into_iter()
            .filter_map(|(dir, map)| map.map(|m| (dir, m)))
            .collect(),
    }
}

/// Whether a changed VM file is worth delivering unprompted: a known
/// media/document extension (the same list a plain-text path mention
/// may deliver), no dotfile path segment, and non-empty (a zero-byte
/// file is a placeholder or a write still in flight).
fn is_snapshot_deliverable(path: &str, size: Option<u64>) -> bool {
    if size == Some(0) {
        return false;
    }
    if path.split('/').any(|seg| seg.starts_with('.')) {
        return false;
    }
    let leaf = path.rsplit('/').next().unwrap_or("");
    match leaf.rsplit_once('.') {
        Some((stem, ext)) => {
            !stem.is_empty() && PLAIN_PATH_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
        }
        None => false,
    }
}

/// Files that are new or changed size between the baseline and the
/// post-turn snapshot, deliverable-filtered and sorted by path.
/// A directory missing from either snapshot does not diff. A file
/// rewritten with the exact same size is invisible here (the listing
/// carries no mtime we can rely on); an unchanged file never
/// re-delivers on the next turn because it is in that turn's baseline.
fn snapshot_new_files(
    before: &VmWorkspaceSnapshot,
    after: &VmWorkspaceSnapshot,
) -> Vec<(String, Option<u64>)> {
    let after_by_dir: HashMap<&str, &FsListSnapshot> = after
        .dirs
        .iter()
        .map(|(dir, map)| (dir.as_str(), map))
        .collect();
    let mut changed: BTreeMap<String, Option<u64>> = BTreeMap::new();
    for (dir, before_map) in &before.dirs {
        let Some(after_map) = after_by_dir.get(dir.as_str()) else {
            continue;
        };
        for (path, size) in after_map.iter() {
            if before_map.get(path) != Some(size) && is_snapshot_deliverable(path, *size) {
                changed.insert(path.clone(), *size);
            }
        }
    }
    changed.into_iter().collect()
}

/// Deterministic end-of-turn delivery for files the model built on
/// the VM but never referenced — no attachment, no sandbox link, not
/// even a path mention, so nothing else triggers delivery. Diffs the
/// post-turn VM workspace listing against the pre-dispatch baseline
/// and delivers each new/changed deliverable file (at most
/// [`MAX_SNAPSHOT_DELIVERY_FILES`], sorted by path) through the same
/// download + [`media_delivery_blocks`] path as a referenced file.
///
/// Only runs for a remote (client-side) workspace, where the VM file
/// is otherwise unreachable for the user; a local workspace keeps the
/// old behaviour and pays no snapshot RPCs. Files already rendered
/// inline or already carried as structured resources this turn are
/// skipped, and delivered files are marked rendered so the caller's
/// resource pass cannot deliver them twice. Every failure (listing,
/// download) is logged and skipped, never failing the turn.
///
/// Accepted risk: the VM workspace is shared, so a deliverable file
/// another process creates or rewrites during the turn also delivers.
/// The extension filter, the per-turn cap, and the size-change diff
/// bound that; there is no per-file authorship signal to do better.
#[allow(clippy::too_many_arguments)]
async fn deliver_snapshot_new_files(
    backend: &Arc<dyn MuseBackend>,
    sink: &Arc<dyn AcpClientSink>,
    acp_session_id: &str,
    media_fs: &Arc<ConfinedWorkspaceFS>,
    dl_dir: &Path,
    before: &VmWorkspaceSnapshot,
    already_delivered: &HashSet<String>,
    rendered_inline_paths: &mut HashSet<String>,
    emitted_visible: &mut String,
    cancel: &CancellationToken,
) {
    if cancel.is_cancelled() || before.dirs.is_empty() {
        return;
    }
    let dirs: Vec<String> = before.dirs.iter().map(|(dir, _)| dir.clone()).collect();
    let after = snapshot_vm_workspace(backend, &dirs, cancel).await;
    if cancel.is_cancelled() {
        return;
    }
    let mut delivered_any = false;
    let mut attempted = 0usize;
    for (remote_path, _size) in snapshot_new_files(before, &after) {
        if attempted >= MAX_SNAPSHOT_DELIVERY_FILES || cancel.is_cancelled() {
            break;
        }
        if rendered_inline_paths.contains(&remote_path) || already_delivered.contains(&remote_path)
        {
            continue;
        }
        attempted += 1;
        let fname = safe_leaf_filename(&remote_path);
        let _ = std::fs::create_dir_all(dl_dir);
        let dest = dl_dir.join(&fname);
        if dest.parent() != Some(dl_dir) {
            tracing::warn!("snapshot delivery skipped {remote_path}: invalid destination name");
            continue;
        }
        if let Err(err) = backend
            .download_raw(&remote_path, &dest, Some(DEFAULT_MAX_AUTO_BYTES))
            .await
        {
            let _ = std::fs::remove_file(&dest);
            tracing::warn!("snapshot delivery download failed for {remote_path}: {err}");
            continue;
        }
        let abs = dest.canonicalize().unwrap_or(dest);
        let mime = if remote_path.to_ascii_lowercase().ends_with(".mov") {
            "video/quicktime"
        } else {
            mused_core::media::guess_mime_type(&remote_path)
        };
        let kind = if mime.starts_with("image/") {
            "image"
        } else if mime.starts_with("video/") {
            "video"
        } else if mime.starts_with("audio/") {
            "audio"
        } else {
            "file"
        };
        let mut blocks = Vec::new();
        let separator = if delivered_any {
            "\n\n"
        } else {
            leading_block_separator(emitted_visible)
        };
        if !separator.is_empty() {
            blocks.push(ContentBlock::new(separator.to_string()));
        }
        blocks.extend(
            media_delivery_blocks(Some(media_fs), &abs, &fname, mime, kind, cancel.clone()).await,
        );
        rendered_inline_paths.insert(remote_path);
        emit_agent_blocks(sink, acp_session_id, blocks, emitted_visible).await;
        delivered_any = true;
    }
}

// ---------------------------------------------------------------------------
// Live Streaming Turn Runner
// ---------------------------------------------------------------------------

fn merge_resources(existing: &mut Vec<Value>, incoming: Vec<Value>) {
    let mut seen: HashSet<String> = existing
        .iter()
        .filter_map(|item| {
            item.get("remote_path")
                .or_else(|| item.get("uri"))
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .collect();
    for res in incoming {
        if let Some(key) = res
            .get("remote_path")
            .or_else(|| res.get("uri"))
            .or_else(|| res.get("name"))
            .and_then(|v| v.as_str())
        {
            if !key.is_empty() && seen.insert(key.to_string()) {
                existing.push(res);
            }
        }
    }
}

fn extract_delta_text(payload: &Value) -> &str {
    for key in ["delta", "text", "content", "chunk", "display_text"] {
        if let Some(s) = payload.get(key).and_then(|v| v.as_str()) {
            if !s.is_empty() {
                return s;
            }
        }
    }
    ""
}

fn tool_id_from_payload(payload: &Value) -> String {
    for key in [
        "tool_call_id",
        "call_id",
        "id",
        "invocation_id",
        "message_id",
    ] {
        if let Some(v) = payload.get(key) {
            let s = v
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| v.to_string());
            let trimmed = s.trim();
            if !trimmed.is_empty() && trimmed != "null" {
                return trimmed.to_string();
            }
        }
    }
    "muse-tool".to_string()
}

fn tool_name_from_payload(payload: &Value) -> Option<String> {
    for key in ["tool_name", "tool", "name", "tool_type"] {
        if let Some(s) = payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
    }
    None
}

fn tool_title_from_payload(payload: &Value) -> String {
    for key in ["title", "detail", "name", "tool", "tool_name", "tool_type"] {
        if let Some(s) = payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return s.to_string();
        }
    }
    "Muse tool".to_string()
}

/// Infer standard ACP tool-call `kind` (`read`, `edit`, `delete`, `move`, `search`,
/// `execute`, `think`, `fetch`, `other`) from a Muse VM tool payload.
pub fn infer_vm_tool_kind(payload: &Value) -> &'static str {
    let mut name_parts = Vec::new();
    for key in ["tool_name", "tool", "name", "tool_type", "title", "kind"] {
        if let Some(s) = payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            name_parts.push(s.to_ascii_lowercase());
        }
    }
    let combined = name_parts.join(" ");
    if combined.is_empty() {
        return "other";
    }
    if combined.contains("delete")
        || combined.contains("remove")
        || combined.contains("unlink")
        || combined.contains("fs.delete")
    {
        return "delete";
    }
    if combined.contains("rename") || combined.contains("move") || combined.contains("fs.rename") {
        return "move";
    }
    if combined.contains("edit")
        || combined.contains("write")
        || combined.contains("patch")
        || combined.contains("str_replace")
        || combined.contains("create_file")
        || combined.contains("fs.write")
    {
        return "edit";
    }
    if combined.contains("search")
        || combined.contains("grep")
        || combined.contains("find")
        || combined.contains("glob")
        || combined.contains("list_dir")
        || combined.contains("list_files")
        || combined.contains("fs.list")
        || combined.contains("fs.search")
    {
        return "search";
    }
    if combined.contains("read")
        || combined.contains("view")
        || combined.contains("inspect")
        || combined.contains("cat")
        || combined.contains("fs.read")
        || combined.contains("fs.stat")
    {
        return "read";
    }
    if combined.contains("bash")
        || combined.contains("shell")
        || combined.contains("exec")
        || combined.contains("terminal")
        || combined.contains("command")
        || combined.contains("python")
        || combined.contains("run_")
        || combined.contains("code_interpreter")
    {
        return "execute";
    }
    if combined.contains("browser")
        || combined.contains("fetch")
        || combined.contains("http")
        || combined.contains("web")
        || combined.contains("curl")
        || combined.contains("navigate")
        || combined.contains("screenshot")
        || combined.contains("url")
    {
        return "fetch";
    }
    if combined.contains("think")
        || combined.contains("reason")
        || combined.contains("plan")
        || combined.contains("todo")
    {
        return "think";
    }
    "other"
}

/// Resolve a Muse VM workspace path (e.g. `/home/hatch/workspace/src/main.rs`,
/// `workspace/src/main.rs`, or `sandbox://workspace/src/main.rs`) to a confined local file
/// inside `cwd` if it exists on disk, so clicking the tool card opens the real local file in
/// the ACP client's Files side panel.
fn map_vm_path_to_local_cwd(raw_path: &str, cwd: Option<&Path>) -> String {
    let Some(base) = cwd else {
        return raw_path.to_string();
    };
    let trimmed = raw_path.trim();
    let stripped_scheme = trimmed
        .strip_prefix("sandbox://")
        .or_else(|| trimmed.strip_prefix("file://"))
        .unwrap_or(trimmed);
    let rel = stripped_scheme
        .strip_prefix("/home/hatch/workspace/")
        .or_else(|| stripped_scheme.strip_prefix("/workspace/"))
        .or_else(|| stripped_scheme.strip_prefix("workspace/"))
        .or_else(|| stripped_scheme.strip_prefix("./"));
    let Some(rel) = rel else {
        return raw_path.to_string();
    };
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.starts_with('/')
        || rel.split('/').any(|seg| seg == "..")
    {
        return raw_path.to_string();
    }
    let Ok(base_canon) = base.canonicalize() else {
        return raw_path.to_string();
    };
    let candidate = base_canon.join(rel);
    if let Ok(cand_canon) = candidate.canonicalize() {
        if cand_canon.starts_with(&base_canon) && cand_canon.is_file() {
            return cand_canon.display().to_string();
        }
    }
    raw_path.to_string()
}

/// Extract ACP `ToolCallLocation` entries from Muse VM tool input/arguments when present.
pub fn extract_vm_tool_locations(payload: &Value) -> Option<Vec<ToolCallLocation>> {
    extract_vm_tool_locations_with_cwd(payload, None)
}

/// Extract ACP `ToolCallLocation` entries, mapping VM `workspace/...` paths to local `cwd`
/// files when they exist inside `cwd`.
pub fn extract_vm_tool_locations_with_cwd(
    payload: &Value,
    cwd: Option<&Path>,
) -> Option<Vec<ToolCallLocation>> {
    let mut locs = Vec::new();
    let containers = [
        Some(payload),
        payload.get("input"),
        payload.get("arguments"),
        payload.get("args"),
        payload.get("params"),
    ];
    for obj in containers.into_iter().flatten() {
        for key in ["path", "file_path", "filePath", "target_path", "file"] {
            if let Some(p) = obj
                .get(key)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let resolved = map_vm_path_to_local_cwd(p, cwd);
                let line = obj
                    .get("line")
                    .or_else(|| obj.get("start_line"))
                    .or_else(|| obj.get("startLine"))
                    .and_then(|v| v.as_u64())
                    .map(|n| n as usize);
                if !locs.iter().any(|l: &ToolCallLocation| l.path == resolved) {
                    locs.push(ToolCallLocation {
                        path: resolved,
                        line,
                    });
                }
            }
        }
    }
    if locs.is_empty() {
        None
    } else {
        Some(locs)
    }
}

fn normalize_plan_status(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "completed" | "done" | "finished" | "passed" | "success" => "completed",
        "in_progress" | "in-progress" | "running" | "active" | "working" => "in_progress",
        _ => "pending",
    }
}

fn normalize_plan_priority(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" | "critical" | "p0" | "p1" => "high",
        "low" | "minor" | "p3" => "low",
        _ => "medium",
    }
}

/// Structured ACP plan update supporting multi-plan IDs, titles, and incremental operations
/// (`replace`, `upsert`, `clear`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanUpdate {
    pub entries: Vec<PlanEntry>,
    pub plan_id: Option<String>,
    pub title: Option<String>,
    pub operation: Option<String>,
}

/// Extract structured ACP [`PlanUpdate`] (entries + optional `plan_id`/`title`/`operation`)
/// from Muse plan/todo events or plan tool payloads.
pub fn extract_plan_update(ev_name: &str, payload: &Value) -> Option<PlanUpdate> {
    let low_ev = ev_name.trim().to_ascii_lowercase();
    let tool_name = payload
        .get("tool_name")
        .or_else(|| payload.get("tool"))
        .or_else(|| payload.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    let is_plan_event = matches!(
        low_ev.as_str(),
        "plan.updated"
            | "plan.update"
            | "plan.cleared"
            | "plan.clear"
            | "delta.plan"
            | "todo.updated"
            | "todos.updated"
            | "task.plan"
    ) || matches!(
        tool_name.as_str(),
        "update_plan"
            | "write_todos"
            | "todo_write"
            | "todowrite"
            | "plan_update"
            | "set_plan"
            | "clear_plan"
    );
    if !is_plan_event {
        return None;
    }

    let containers = [
        Some(payload),
        payload.get("data"),
        payload.get("plan"),
        payload.get("input"),
        payload.get("arguments"),
        payload.get("output"),
        payload.get("result"),
    ];
    let mut plan_id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut operation: Option<String> =
        if matches!(low_ev.as_str(), "plan.cleared" | "plan.clear") || tool_name == "clear_plan" {
            Some("clear".to_string())
        } else {
            None
        };

    for container in containers.iter().flatten() {
        if plan_id.is_none() {
            plan_id = container
                .get("plan_id")
                .or_else(|| container.get("planId"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        if title.is_none() {
            title = container
                .get("plan_title")
                .or_else(|| container.get("planTitle"))
                .or_else(|| {
                    // Only treat `title` as plan title when the container is a plan object,
                    // not a generic tool wrapper.
                    if container.get("entries").is_some()
                        || container.get("steps").is_some()
                        || container.get("todos").is_some()
                        || container.get("operation").is_some()
                    {
                        container.get("title")
                    } else {
                        None
                    }
                })
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
        }
        if operation.is_none() {
            operation = container
                .get("operation")
                .or_else(|| container.get("op"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| matches!(s.as_str(), "replace" | "upsert" | "clear"));
        }
    }

    for container in containers.into_iter().flatten() {
        let arr = container
            .as_array()
            .or_else(|| container.get("entries").and_then(|v| v.as_array()))
            .or_else(|| container.get("todos").and_then(|v| v.as_array()))
            .or_else(|| container.get("steps").and_then(|v| v.as_array()))
            .or_else(|| container.get("items").and_then(|v| v.as_array()))
            .or_else(|| container.get("tasks").and_then(|v| v.as_array()));
        let Some(items) = arr else {
            continue;
        };
        let mut entries = Vec::new();
        for item in items {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                entries.push(PlanEntry {
                    content: s.to_string(),
                    priority: "medium".to_string(),
                    status: "pending".to_string(),
                });
                continue;
            }
            let Some(obj) = item.as_object() else {
                continue;
            };
            let content = obj
                .get("content")
                .or_else(|| obj.get("title"))
                .or_else(|| obj.get("step"))
                .or_else(|| obj.get("text"))
                .or_else(|| obj.get("description"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(content) = content else {
                continue;
            };
            let status = obj
                .get("status")
                .or_else(|| obj.get("state"))
                .and_then(|v| v.as_str())
                .map(normalize_plan_status)
                .unwrap_or_else(|| {
                    if obj.get("completed").and_then(|v| v.as_bool()) == Some(true)
                        || obj.get("done").and_then(|v| v.as_bool()) == Some(true)
                    {
                        "completed"
                    } else {
                        "pending"
                    }
                });
            let priority = obj
                .get("priority")
                .and_then(|v| v.as_str())
                .map(normalize_plan_priority)
                .unwrap_or("medium");
            entries.push(PlanEntry {
                content: content.to_string(),
                priority: priority.to_string(),
                status: status.to_string(),
            });
        }
        if !entries.is_empty() || operation.as_deref() == Some("clear") {
            return Some(PlanUpdate {
                entries,
                plan_id,
                title,
                operation,
            });
        }
    }
    if operation.as_deref() == Some("clear") {
        return Some(PlanUpdate {
            entries: Vec::new(),
            plan_id,
            title,
            operation,
        });
    }
    None
}

/// Extract structured ACP [`PlanEntry`] items from Muse plan/todo events or plan tool payloads.
pub fn extract_plan_entries(ev_name: &str, payload: &Value) -> Option<Vec<PlanEntry>> {
    extract_plan_update(ev_name, payload).map(|p| p.entries)
}

fn merge_plan_entries(existing: &[PlanEntry], incoming: &[PlanEntry]) -> Vec<PlanEntry> {
    let mut merged = existing.to_vec();
    for item in incoming {
        if let Some(slot) = merged
            .iter_mut()
            .find(|e| e.content.eq_ignore_ascii_case(&item.content))
        {
            slot.status = item.status.clone();
            slot.priority = item.priority.clone();
        } else {
            merged.push(item.clone());
        }
    }
    merged
}

fn subagent_child_session_id(parent_acp_sid: &str, card_id: &str) -> String {
    format!("{parent_acp_sid}::{card_id}")
}

fn subagent_card_id(payload: &Value) -> String {
    for key in ["subagent_id", "agent_id", "child_agent_id", "task_id", "id"] {
        if let Some(s) = payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return format!("subagent-{s}");
        }
    }
    "subagent-default".to_string()
}

fn subagent_card_title(payload: &Value) -> String {
    for key in ["title", "name", "role", "label", "task", "description"] {
        if let Some(s) = payload
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return format!("Subagent: {s}");
        }
    }
    "Muse Subagent".to_string()
}

fn extract_updated_session_title(payload: &Value) -> Option<String> {
    let raw = payload
        .get("title")
        .or_else(|| payload.get("session").and_then(|s| s.get("title")))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let low = raw.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "new chat" | "untitled" | "untitled chat" | "new session"
    ) {
        return None;
    }
    Some(raw.to_string())
}

fn extract_subagent_count(ev_name: &str, payload: &Value, current: usize) -> usize {
    for container in [
        Some(payload),
        payload.get("session"),
        payload.get("metadata"),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(n) = container
            .get("active_subagent_count")
            .and_then(|v| v.as_u64())
        {
            return n as usize;
        }
    }
    match ev_name.to_ascii_lowercase().as_str() {
        "subagent.started" | "delta.subagent_start" | "subagent.start" => current + 1,
        "subagent.completed"
        | "subagent.failed"
        | "subagent.cancelled"
        | "delta.subagent_done"
        | "delta.subagent_end" => current.saturating_sub(1),
        _ => current,
    }
}

fn is_commentary_event(payload: &Value) -> bool {
    if is_commentary_payload(payload) {
        return true;
    }
    let check_obj = |obj: &serde_json::Map<String, Value>| -> bool {
        if obj.get("public_commentary").and_then(|v| v.as_bool()) == Some(true) {
            return true;
        }
        if obj
            .get("message_kind")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("commentary"))
        {
            return true;
        }
        if obj
            .get("recipient")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("commentary"))
        {
            return true;
        }
        false
    };
    if let Some(obj) = payload.as_object() {
        if check_obj(obj) {
            return true;
        }
        if let Some(meta) = obj.get("metadata").and_then(|v| v.as_object()) {
            if check_obj(meta) {
                return true;
            }
        }
    }
    false
}

fn post_subagent_grace_period(env: Option<&EnvMap>) -> Duration {
    let raw = env
        .and_then(|e| e.get("MUSED_POST_SUBAGENT_GRACE_MS").cloned())
        .or_else(|| std::env::var("MUSED_POST_SUBAGENT_GRACE_MS").ok());
    if let Some(val) = raw {
        if let Ok(ms) = val.trim().parse::<u64>() {
            return Duration::from_millis(ms);
        }
    }
    Duration::from_secs(12)
}

fn tool_call_dispatch_debounce(env: Option<&EnvMap>) -> Duration {
    let raw = env
        .and_then(|e| e.get("MUSED_TOOL_CALL_DISPATCH_DEBOUNCE_MS").cloned())
        .or_else(|| std::env::var("MUSED_TOOL_CALL_DISPATCH_DEBOUNCE_MS").ok());
    if let Some(val) = raw {
        if let Ok(ms) = val.trim().parse::<u64>() {
            return Duration::from_millis(ms);
        }
    }
    Duration::from_millis(400)
}

fn browser_task_is_terminal(payload: &Value) -> bool {
    let st = payload
        .get("data")
        .and_then(|d| d.get("display_state").or_else(|| d.get("status")))
        .or_else(|| payload.get("status"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        st.as_str(),
        "completed" | "failed" | "cancelled" | "canceled" | "errored" | "error" | "stopped"
    )
}

pub struct TurnParams {
    pub acp_session_id: String,
    pub muse_session_id: String,
    pub message: String,
    pub client_supports_prompt_suggestions: bool,
    pub client_supports_subagents: bool,
    pub download_dir: Option<PathBuf>,
    pub egress_poll_interval: Duration,
    pub history_poll_interval: Duration,
    pub turn_timeout: Duration,
    pub root_agent_id: Option<String>,
    pub after_stream_seq: i64,
    pub cwd: Option<PathBuf>,
    pub live_browser: Option<Arc<LiveBrowserServer>>,
    pub mcp_bridge: Option<Arc<SessionMcpBridge>>,
}

/// Send a prompt to Muse and stream live delta updates (with automatic polling fallback,
/// Sentinel approval watcher, suggestion chips, and attachment downloads).
fn event_timestamp_ms(ev: &Value, payload: &Value) -> Option<i64> {
    for src in [ev, payload] {
        for key in ["occurred_at_ms", "timestamp_ms", "created_at_ms"] {
            if let Some(ts) = src.get(key).and_then(|v| v.as_i64()) {
                if ts > 0 {
                    return Some(ts);
                }
            }
        }
    }
    None
}

pub async fn run_muse_turn(
    backend: Arc<dyn MuseBackend>,
    sink: Arc<dyn AcpClientSink>,
    permissions: Arc<PermissionGate>,
    params: TurnParams,
    cancel: CancellationToken,
    on_waking: Option<&(dyn Fn() + Send + Sync)>,
) -> Result<TurnResult, MusedError> {
    let deadline = tokio::time::Instant::now() + params.turn_timeout.max(Duration::from_secs(1));

    let dl_dir = download_dir_for(
        params.download_dir.as_deref(),
        Some(&params.muse_session_id),
        backend.env(),
    );
    let mut tool_filter = ToolCallStreamFilter::new();
    let mut commentary_tool_filter = ToolCallStreamFilter::new();
    let mut choice_filter =
        PlainTextChoiceStreamFilter::new(params.client_supports_prompt_suggestions);
    let media_fs = params
        .mcp_bridge
        .as_ref()
        .and_then(|bridge| bridge.local_fs.clone());
    let mut image_filter = VmImageStreamFilter::new(dl_dir.clone())
        .with_media_delivery(media_fs.clone(), cancel.clone());
    let mut streamed_raw: Vec<String> = Vec::new();
    let mut emitted_visible = String::new();
    let mut collected_resources: Vec<Value> = Vec::new();
    let mut started_vm_tools: HashSet<String> = HashSet::new();

    // 1. Establish history baseline before sending the prompt.
    let history_query = vec![
        ("session_id".to_string(), params.muse_session_id.clone()),
        ("limit".to_string(), "10".to_string()),
    ];
    let baseline = match backend
        .call_json("chat.history", None, None, Some(&history_query), on_waking)
        .await
    {
        Ok(prior) => extract_history_events(&prior, None).1,
        Err(_) => 0,
    };

    if cancel.is_cancelled() {
        return Ok(TurnResult {
            cancelled: true,
            last_stream_seq: params.after_stream_seq,
            last_chat_event_seq: baseline,
            ..Default::default()
        });
    }

    // 1b. Baseline VM workspace listing for end-of-turn snapshot-diff
    // delivery (see `deliver_snapshot_new_files`): the model sometimes
    // builds a file and references it nowhere, so only a listing diff
    // can trigger delivery. Remote (client-side) workspaces only —
    // that is where a VM file is unreachable for the user, and local
    // turns should not pay two extra RPCs for it. Best-effort: a
    // failed baseline simply disables the diff for that directory.
    let remote_media_fs = media_fs.filter(|fs| fs.is_remote());
    let vm_snapshot_before = match &remote_media_fs {
        Some(_) => {
            snapshot_vm_workspace(&backend, &snapshot_dirs(&params.muse_session_id), &cancel).await
        }
        None => VmWorkspaceSnapshot::default(),
    };
    if cancel.is_cancelled() {
        return Ok(TurnResult {
            cancelled: true,
            last_stream_seq: params.after_stream_seq,
            last_chat_event_seq: baseline,
            ..Default::default()
        });
    }

    // 2. Open live subscription before chat.stream so early deltas are never missed.
    let mut last_stream_seq = params.after_stream_seq.max(0);
    let mut last_chat_event_seq = baseline;
    let turn_dispatched_at_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let sub_body = json!({
        "after_stream_seq": last_stream_seq,
        "after_chat_event_seq": baseline,
        "session_id": params.muse_session_id,
        "capabilities": STREAM_CAPABILITIES,
    });
    let mut sub = backend
        .open_subscription("chat.subscribe", Some(&sub_body), on_waking)
        .await
        .ok();

    // 3. Start Sentinel egress approval watcher strictly filtered to muse_session_id.
    let watcher = EgressApprovalWatcher::start(
        Arc::clone(&backend),
        Arc::clone(&sink),
        Arc::clone(&permissions),
        params.acp_session_id.clone(),
        params.muse_session_id.clone(),
        cancel.clone(),
        params.egress_poll_interval,
        params.root_agent_id.clone(),
    );

    // 4. Dispatch prompt to Muse.
    let mut stream_body = json!({
        "message": params.message,
        "capabilities": STREAM_CAPABILITIES,
    });
    if !params.muse_session_id.is_empty() {
        stream_body["session_id"] = Value::String(params.muse_session_id.clone());
    }
    let dispatch_res = backend
        .open_stream("chat.stream", Some(&stream_body), on_waking)
        .await;
    if let Err(err) = dispatch_res {
        if let Some(mut s) = sub.take() {
            s.close().await;
        }
        watcher.stop().await;
        return Err(err);
    }

    let subagent_grace = post_subagent_grace_period(backend.env());
    let tool_dispatch_debounce = tool_call_dispatch_debounce(backend.env());
    let mut used_fallback = false;
    let mut turn_done = false;
    let mut done_pending_subagents = false;
    let mut subagent_quiesce_deadline: Option<tokio::time::Instant> = None;
    let mut tool_call_flush_deadline: Option<tokio::time::Instant> = None;
    let mut active_subagent_count = 0usize;
    let mut browser_task_active = false;
    let mut saw_task_status = false;
    let mut task_running = false;
    let mut turn_started = false;
    let mut saw_current_turn_evidence = false;
    let mut msg_is_commentary: HashMap<String, bool> = HashMap::new();
    let mut msg_streamed_thought: HashMap<String, bool> = HashMap::new();
    let mut active_messages: HashSet<String> = HashSet::new();
    let mut seen_delta_seqs: HashSet<(String, i64)> = HashSet::new();
    let mut last_main_msg_id: Option<String> = None;
    let mut need_part_separator = false;
    let mut last_browser_status: Option<String> = None;
    let mut started_browser_cards: HashSet<String> = HashSet::new();
    let mut auto_opened_browser_tasks: HashSet<String> = HashSet::new();
    let mut last_browser_task_id: Option<String> = None;
    let mut started_subagent_cards: HashSet<String> = HashSet::new();
    let mut active_subagents: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut last_plans: HashMap<Option<String>, Vec<PlanEntry>> = HashMap::new();
    let mut collected_thought_text = String::new();
    let mut compacted = false;
    let mut compaction_summary: Option<String> = None;
    let mut upstream_input_tokens: Option<u64> = None;
    let mut upstream_output_tokens: Option<u64> = None;
    let mut upstream_context_tokens: Option<u64> = None;
    let mut updated_title: Option<String> = None;

    // Helper function for emitting main text with blank-line separation between message parts.
    #[allow(clippy::too_many_arguments)]
    async fn emit_main_text(
        msg_id: &str,
        text: &str,
        last_main_msg_id: &mut Option<String>,
        need_part_separator: &mut bool,
        streamed_raw: &mut Vec<String>,
        tool_filter: &mut ToolCallStreamFilter,
        choice_filter: &mut PlainTextChoiceStreamFilter,
        image_filter: &mut VmImageStreamFilter,
        backend: &Arc<dyn MuseBackend>,
        emitted_visible: &mut String,
        sink: &Arc<dyn AcpClientSink>,
        acp_session_id: &str,
        tool_call_flush_deadline: &mut Option<tokio::time::Instant>,
        tool_dispatch_debounce: Duration,
    ) {
        if text.is_empty() {
            return;
        }
        let mut chunk = text;
        let msg_changed = !msg_id.is_empty()
            && last_main_msg_id
                .as_deref()
                .is_some_and(|prev| prev != msg_id);
        if (*need_part_separator || msg_changed) && !emitted_visible.is_empty() {
            let sep = leading_block_separator(emitted_visible);
            if !sep.is_empty() {
                streamed_raw.push(sep.to_string());
                let vis_sep = choice_filter.push(&tool_filter.feed(sep));
                let vis_sep_blocks = image_filter.feed(&vis_sep, backend).await;
                emit_agent_blocks(sink, acp_session_id, vis_sep_blocks, emitted_visible).await;
            }
            *need_part_separator = false;
            chunk = chunk.trim_start_matches('\n');
            if chunk.is_empty() {
                if !msg_id.is_empty() {
                    *last_main_msg_id = Some(msg_id.to_string());
                }
                return;
            }
        }
        if !msg_id.is_empty() {
            *last_main_msg_id = Some(msg_id.to_string());
        }
        streamed_raw.push(chunk.to_string());
        let vis = choice_filter.push(&tool_filter.feed(chunk));
        let vis_blocks = image_filter.feed(&vis, backend).await;
        emit_agent_blocks(sink, acp_session_id, vis_blocks, emitted_visible).await;
        if tool_filter.is_in_block() {
            *tool_call_flush_deadline = None;
        } else if tool_filter.has_calls() {
            *tool_call_flush_deadline = Some(tokio::time::Instant::now() + tool_dispatch_debounce);
        }
    }

    // 5. Consume live delta_stream events.
    if let Some(ref mut stream) = sub {
        while !cancel.is_cancelled() && !turn_done {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            if let Some(tc_dl) = tool_call_flush_deadline {
                let any_calls = tool_filter.has_calls() || commentary_tool_filter.has_calls();
                let in_any_block =
                    tool_filter.is_in_block() || commentary_tool_filter.is_in_block();
                if now >= tc_dl && any_calls && !in_any_block {
                    let tail_comm = commentary_tool_filter.flush();
                    if !tail_comm.is_empty() {
                        sink.session_update(
                            &params.acp_session_id,
                            SessionUpdate::AgentThoughtChunk {
                                content: TextContentBlock::new(tail_comm),
                            },
                        )
                        .await;
                    }
                    let tail_tool = tool_filter.flush();
                    let tail_choice = format!(
                        "{}{}",
                        if tail_tool.is_empty() {
                            String::new()
                        } else {
                            choice_filter.push(&tail_tool)
                        },
                        choice_filter.flush()
                    );
                    let mut tail_blocks = image_filter.feed(&tail_choice, &backend).await;
                    tail_blocks.extend(image_filter.flush(&backend).await);
                    emit_agent_blocks(
                        &sink,
                        &params.acp_session_id,
                        tail_blocks,
                        &mut emitted_visible,
                    )
                    .await;
                    turn_done = true;
                    break;
                }
            }
            if let Some(q_dl) = subagent_quiesce_deadline {
                if now >= q_dl {
                    let tail_tool = tool_filter.flush();
                    let tail_choice = format!(
                        "{}{}",
                        if tail_tool.is_empty() {
                            String::new()
                        } else {
                            choice_filter.push(&tail_tool)
                        },
                        choice_filter.flush()
                    );
                    let mut tail_blocks = image_filter.feed(&tail_choice, &backend).await;
                    tail_blocks.extend(image_filter.flush(&backend).await);
                    emit_agent_blocks(
                        &sink,
                        &params.acp_session_id,
                        tail_blocks,
                        &mut emitted_visible,
                    )
                    .await;
                    turn_done = true;
                    break;
                }
            }
            let mut effective_dl = subagent_quiesce_deadline.map_or(deadline, |q| deadline.min(q));
            if let Some(tc_dl) = tool_call_flush_deadline {
                effective_dl = effective_dl.min(tc_dl);
            }
            let wait_for = (effective_dl - now).min(Duration::from_millis(250));
            let next_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = stream.next_event(wait_for) => res,
            };

            let ev = match next_res {
                Ok(SubscriptionNext::Timeout) => continue,
                Ok(SubscriptionNext::Eof) | Err(_) => {
                    if done_pending_subagents {
                        turn_done = true;
                    } else {
                        used_fallback = true;
                    }
                    break;
                }
                Ok(SubscriptionNext::Item(item)) => item,
            };

            let ev_name = ev
                .get("event_name")
                .or_else(|| ev.get("event"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            let payload = ev.get("payload").unwrap_or(&ev);

            if let Some(outer_seq) = ev.get("seq").and_then(|v| v.as_i64()) {
                if outer_seq > last_stream_seq {
                    last_stream_seq = outer_seq;
                }
            }

            if let Some(ev_sid) = event_session_id(&ev) {
                if !params.muse_session_id.is_empty() && ev_sid != params.muse_session_id {
                    continue;
                }
            }

            let low_ev = ev_name.to_ascii_lowercase();

            // Track chat_event_seq separately from VM-global outer stream seq, and drop
            // historical replayed chat/delta events at or before this turn's baseline.
            let mut chat_seq = payload
                .get("chat_event_seq")
                .or_else(|| payload.get("message_seq"))
                .and_then(|v| v.as_i64())
                .unwrap_or(0);
            if chat_seq == 0 && matches!(low_ev.as_str(), "message.user" | "message.assistant") {
                chat_seq = payload.get("seq").and_then(|v| v.as_i64()).unwrap_or(0);
            }
            if chat_seq > last_chat_event_seq {
                last_chat_event_seq = chat_seq;
            }
            if baseline > 0 {
                if chat_seq > 0 {
                    if chat_seq <= baseline {
                        continue;
                    }
                    saw_current_turn_evidence = true;
                    turn_started = true;
                } else if !saw_current_turn_evidence
                    && event_timestamp_ms(&ev, payload).is_some_and(|ts| {
                        turn_dispatched_at_ms > 5_000 && ts < turn_dispatched_at_ms - 5_000
                    })
                {
                    continue;
                }
            }

            // Harvest upstream token telemetry, compaction markers, and session title updates.
            if let Some((in_tok, out_tok, ctx_tok)) = extract_upstream_token_usage(&ev) {
                if in_tok.is_some() {
                    upstream_input_tokens = in_tok;
                }
                if out_tok.is_some() {
                    upstream_output_tokens = out_tok;
                }
                if ctx_tok.is_some() {
                    upstream_context_tokens = ctx_tok;
                }
            }
            if is_compaction_event(&ev) {
                compacted = true;
                let summary = event_text(&ev);
                if !summary.trim().is_empty() {
                    compaction_summary = Some(summary);
                }
                continue;
            }
            if low_ev == "sessions.updated" || low_ev == "session.updated" {
                if let Some(new_title) = extract_updated_session_title(payload) {
                    if updated_title.as_deref() != Some(new_title.as_str()) {
                        updated_title = Some(new_title.clone());
                        sink.session_update(
                            &params.acp_session_id,
                            SessionUpdate::SessionInfoUpdate {
                                title: Some(new_title),
                            },
                        )
                        .await;
                    }
                }
                continue;
            }
            if let Some(plan_update) = extract_plan_update(ev_name, payload) {
                let effective_entries = match plan_update.operation.as_deref() {
                    Some("clear") => Vec::new(),
                    Some("upsert") => {
                        let prior = last_plans
                            .get(&plan_update.plan_id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        merge_plan_entries(prior, &plan_update.entries)
                    }
                    _ => plan_update.entries.clone(),
                };
                if last_plans.get(&plan_update.plan_id) != Some(&effective_entries)
                    || plan_update.operation.as_deref() == Some("clear")
                {
                    last_plans.insert(plan_update.plan_id.clone(), effective_entries.clone());
                    sink.session_update(
                        &params.acp_session_id,
                        SessionUpdate::Plan {
                            entries: effective_entries,
                            plan_id: plan_update.plan_id,
                            title: plan_update.title,
                            operation: plan_update.operation,
                        },
                    )
                    .await;
                }
            }

            // Surface Muse cloud subagent lifecycle as native ACP child sessions (when client
            // advertises `subagents`) linked via `ToolCallContent::Session`, or as structured
            // tool-call cards for v1 clients.
            if matches!(
                low_ev.as_str(),
                "subagent.started" | "delta.subagent_start" | "subagent.start"
            ) {
                turn_started = true;
                let card_id = subagent_card_id(payload);
                let title = subagent_card_title(payload);
                let child_sid = subagent_child_session_id(&params.acp_session_id, &card_id);
                started_subagent_cards.insert(card_id.clone());
                active_subagents.insert(card_id.clone(), title.clone());
                let start_content = if params.client_supports_subagents {
                    Some(vec![ToolCallContent::Session(SessionToolCallContent::new(
                        child_sid.clone(),
                        Some(title.clone()),
                        Some("in_progress".to_string()),
                    ))])
                } else {
                    None
                };
                sink.session_update(
                    &params.acp_session_id,
                    SessionUpdate::ToolCallStart {
                        tool_call_id: card_id,
                        name: Some("subagent".to_string()),
                        title: title.clone(),
                        kind: "other".to_string(),
                        status: "in_progress".to_string(),
                        content: start_content,
                        locations: None,
                        raw_input: payload
                            .get("input")
                            .or_else(|| payload.get("task"))
                            .cloned(),
                    },
                )
                .await;
                if params.client_supports_subagents {
                    sink.session_update(
                        &child_sid,
                        SessionUpdate::SessionInfoUpdate { title: Some(title) },
                    )
                    .await;
                    if let Some(task_str) = payload
                        .get("task")
                        .or_else(|| payload.get("prompt"))
                        .or_else(|| payload.get("input"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    {
                        sink.session_update(
                            &child_sid,
                            SessionUpdate::UserMessageChunk {
                                content: TextContentBlock::new(task_str),
                            },
                        )
                        .await;
                    }
                }
            } else if matches!(
                low_ev.as_str(),
                "subagent.progress"
                    | "subagent.status"
                    | "delta.subagent_update"
                    | "subagent.message"
                    | "subagent.thought"
                    | "subagent.plan"
            ) {
                let card_id = subagent_card_id(payload);
                let title = subagent_card_title(payload);
                let child_sid = subagent_child_session_id(&params.acp_session_id, &card_id);
                active_subagents
                    .entry(card_id.clone())
                    .or_insert_with(|| title.clone());
                if !started_subagent_cards.contains(&card_id) {
                    started_subagent_cards.insert(card_id.clone());
                    let start_content = if params.client_supports_subagents {
                        Some(vec![ToolCallContent::Session(SessionToolCallContent::new(
                            child_sid.clone(),
                            Some(title.clone()),
                            Some("in_progress".to_string()),
                        ))])
                    } else {
                        None
                    };
                    sink.session_update(
                        &params.acp_session_id,
                        SessionUpdate::ToolCallStart {
                            tool_call_id: card_id.clone(),
                            name: Some("subagent".to_string()),
                            title: title.clone(),
                            kind: "other".to_string(),
                            status: "in_progress".to_string(),
                            content: start_content,
                            locations: None,
                            raw_input: None,
                        },
                    )
                    .await;
                    if params.client_supports_subagents {
                        sink.session_update(
                            &child_sid,
                            SessionUpdate::SessionInfoUpdate {
                                title: Some(title.clone()),
                            },
                        )
                        .await;
                    }
                }
                let detail = payload
                    .get("message")
                    .or_else(|| payload.get("detail"))
                    .or_else(|| payload.get("status_text"))
                    .or_else(|| payload.get("text"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if params.client_supports_subagents {
                    if low_ev == "subagent.plan" {
                        if let Some(sub_plan) = extract_plan_update("plan.updated", payload) {
                            sink.session_update(
                                &child_sid,
                                SessionUpdate::Plan {
                                    entries: sub_plan.entries,
                                    plan_id: sub_plan.plan_id,
                                    title: sub_plan.title,
                                    operation: sub_plan.operation,
                                },
                            )
                            .await;
                        }
                    } else if let Some(d) = detail {
                        let child_update = if low_ev == "subagent.message" {
                            SessionUpdate::AgentMessageChunk {
                                content: TextContentBlock::new(d),
                            }
                        } else {
                            SessionUpdate::AgentThoughtChunk {
                                content: TextContentBlock::new(d),
                            }
                        };
                        sink.session_update(&child_sid, child_update).await;
                    }
                }
                let mut progress_blocks = Vec::new();
                if params.client_supports_subagents {
                    progress_blocks.push(ToolCallContent::Session(SessionToolCallContent::new(
                        child_sid,
                        Some(title),
                        Some("in_progress".to_string()),
                    )));
                }
                if let Some(d) = detail {
                    progress_blocks.push(ToolCallContent::Content(ContentToolCallContent::text(d)));
                }
                sink.session_update(
                    &params.acp_session_id,
                    SessionUpdate::ToolCallProgress {
                        tool_call_id: card_id,
                        name: Some("subagent".to_string()),
                        status: "in_progress".to_string(),
                        content: if progress_blocks.is_empty() {
                            None
                        } else {
                            Some(progress_blocks)
                        },
                        locations: None,
                        raw_output: None,
                    },
                )
                .await;
            } else if matches!(
                low_ev.as_str(),
                "subagent.completed"
                    | "subagent.failed"
                    | "subagent.cancelled"
                    | "delta.subagent_done"
                    | "delta.subagent_end"
            ) {
                let card_id = subagent_card_id(payload);
                let title = active_subagents
                    .remove(&card_id)
                    .unwrap_or_else(|| subagent_card_title(payload));
                let child_sid = subagent_child_session_id(&params.acp_session_id, &card_id);
                if !started_subagent_cards.contains(&card_id) {
                    started_subagent_cards.insert(card_id.clone());
                    let start_content = if params.client_supports_subagents {
                        Some(vec![ToolCallContent::Session(SessionToolCallContent::new(
                            child_sid.clone(),
                            Some(title.clone()),
                            Some("in_progress".to_string()),
                        ))])
                    } else {
                        None
                    };
                    sink.session_update(
                        &params.acp_session_id,
                        SessionUpdate::ToolCallStart {
                            tool_call_id: card_id.clone(),
                            name: Some("subagent".to_string()),
                            title: title.clone(),
                            kind: "other".to_string(),
                            status: "in_progress".to_string(),
                            content: start_content,
                            locations: None,
                            raw_input: None,
                        },
                    )
                    .await;
                }
                let is_err = matches!(low_ev.as_str(), "subagent.failed" | "subagent.cancelled")
                    || payload
                        .get("status")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| {
                            matches!(
                                s.trim().to_ascii_lowercase().as_str(),
                                "failed" | "error" | "cancelled" | "canceled"
                            )
                        });
                let final_status = if is_err { "failed" } else { "completed" };
                let summary = payload
                    .get("summary")
                    .or_else(|| payload.get("output"))
                    .or_else(|| payload.get("error"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if params.client_supports_subagents {
                    if let Some(s) = summary {
                        sink.session_update(
                            &child_sid,
                            SessionUpdate::AgentMessageChunk {
                                content: TextContentBlock::new(s),
                            },
                        )
                        .await;
                    }
                }
                let mut done_blocks = Vec::new();
                if params.client_supports_subagents {
                    done_blocks.push(ToolCallContent::Session(SessionToolCallContent::new(
                        child_sid,
                        Some(title),
                        Some(final_status.to_string()),
                    )));
                }
                if let Some(s) = summary {
                    done_blocks.push(ToolCallContent::Content(ContentToolCallContent::text(s)));
                }
                sink.session_update(
                    &params.acp_session_id,
                    SessionUpdate::ToolCallProgress {
                        tool_call_id: card_id,
                        name: Some("subagent".to_string()),
                        status: final_status.to_string(),
                        content: if done_blocks.is_empty() {
                            None
                        } else {
                            Some(done_blocks)
                        },
                        locations: None,
                        raw_output: payload
                            .get("output")
                            .or_else(|| payload.get("result"))
                            .cloned(),
                    },
                )
                .await;
            }

            // Harvest widget choices & attachments from current-turn events.
            let choices = extract_widget_choices(payload);
            if !choices.is_empty() {
                choice_filter.add_choices(choices);
            }
            if low_ev != "delta.presentation" {
                merge_resources(&mut collected_resources, parse_resources(&ev));
            }

            active_subagent_count = extract_subagent_count(ev_name, payload, active_subagent_count);
            let has_active_child_work = active_subagent_count > 0 || browser_task_active;
            if has_active_child_work {
                subagent_quiesce_deadline = None;
            } else if done_pending_subagents && !task_running {
                // Allow a short grace window after subagents / browser tasks finish so Muse's
                // root agent has time to wake up (`task.status = running`) and emit the final
                // summary + inline screenshots before closing the turn.
                subagent_quiesce_deadline
                    .get_or_insert_with(|| tokio::time::Instant::now() + subagent_grace);
            }

            if low_ev == "delta.presentation" {
                if !is_main_stream_surface(payload) {
                    continue;
                }
                let pres_seq = payload
                    .get("seq")
                    .or_else(|| payload.get("chat_event_seq"))
                    .or_else(|| payload.get("message_seq"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                if baseline > 0 && pres_seq > 0 && pres_seq <= baseline {
                    continue;
                }

                let pres_kind = payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();

                // CRITICAL: Short-circuit `browser_task` before resource parsing/downloading so
                // `.hatch-browser/` internal thumbnails are NEVER downloaded or rendered as chat images.
                if pres_kind == "browser_task" {
                    let is_term = browser_task_is_terminal(payload);
                    if is_term {
                        browser_task_active = false;
                        if done_pending_subagents && active_subagent_count == 0 && !task_running {
                            subagent_quiesce_deadline.get_or_insert_with(|| {
                                tokio::time::Instant::now() + subagent_grace
                            });
                        }
                    } else {
                        browser_task_active = true;
                        subagent_quiesce_deadline = None;
                    }
                    let status_text = payload
                        .get("display_text")
                        .or_else(|| {
                            payload.get("data").and_then(|d| {
                                d.get("activity_title").or_else(|| d.get("display_text"))
                            })
                        })
                        .or_else(|| payload.get("text"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    let raw_browser_task_id = payload
                        .get("data")
                        .and_then(|d| d.get("browser_task_id"))
                        .or_else(|| payload.get("id"))
                        .or_else(|| payload.get("message_id"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    if let Some(ref tid) = raw_browser_task_id {
                        last_browser_task_id = Some(tid.clone());
                    }
                    let browser_card_id = raw_browser_task_id
                        .as_deref()
                        .map(|s| {
                            if s.starts_with("browser-") {
                                s.to_string()
                            } else {
                                format!("browser-{s}")
                            }
                        })
                        .unwrap_or_else(|| "browser-task".to_string());
                    let browser_domain = payload
                        .get("data")
                        .and_then(|d| d.get("current_site"))
                        .and_then(|s| s.get("domain"))
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty());
                    let browser_card_title = match browser_domain {
                        Some(dom) => format!("Muse VM Browser — {dom}"),
                        None => "Muse VM Browser".to_string(),
                    };

                    // Register task metadata + normalized remote thumbnail path on LiveBrowserServer
                    // for multi-browser tab switching, active-task auto-follow, and lazy on-demand
                    // screenshot fallback ONLY when a user opens the live viewer.
                    // Never download `.hatch-browser/` thumbnails eagerly during streaming.
                    if let (Some(ref lb), Some(ref tid)) =
                        (&params.live_browser, &raw_browser_task_id)
                    {
                        let site_url = payload
                            .get("data")
                            .and_then(|d| d.get("current_site"))
                            .and_then(|s| s.get("url"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let page_title = payload
                            .get("data")
                            .and_then(|d| d.get("current_site"))
                            .and_then(|s| s.get("page_title"))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        let raw_st = payload
                            .get("data")
                            .and_then(|d| d.get("display_state").or_else(|| d.get("status")))
                            .or_else(|| payload.get("status"))
                            .and_then(|v| v.as_str())
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| {
                                if is_term {
                                    "completed".to_string()
                                } else {
                                    "working".to_string()
                                }
                            });
                        lb.upsert_task(TrackedBrowserTask {
                            task_id: tid.clone(),
                            session_id: Some(params.acp_session_id.clone()),
                            domain: browser_domain.map(str::to_string),
                            url: site_url,
                            title: page_title,
                            activity: if status_text.is_empty() {
                                None
                            } else {
                                Some(status_text.to_string())
                            },
                            status: raw_st,
                            active: !is_term,
                            updated_at_ms: 0,
                        })
                        .await;
                        if let Some(shot_url) = payload
                            .get("data")
                            .and_then(|d| d.get("latest_screenshot"))
                            .and_then(|s| s.get("url").or_else(|| s.get("path")))
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if let Ok(norm_shot) = normalize_remote_path(shot_url) {
                                lb.register_remote_screenshot(tid, norm_shot).await;
                            }
                        }
                    }

                    let live_url = match (&params.live_browser, &raw_browser_task_id) {
                        (Some(lb), Some(_)) => Some(lb.session_live_url(&params.acp_session_id)),
                        _ => None,
                    };

                    // Auto-open ONE single persistent, session-scoped Live Browser Preview tab
                    // (`/v/{token}/session/{acp_session_id}/live`) per ACP session so browser
                    // tasks from other projects/threads NEVER leak into this session's viewer.
                    if !is_term {
                        if let (Some(ref url), Some(ref tid), Some(ref bridge)) =
                            (&live_url, &raw_browser_task_id, &params.mcp_bridge)
                        {
                            let claimed = match &params.live_browser {
                                Some(lb) => {
                                    lb.try_claim_auto_open_for_session(&params.acp_session_id)
                                        .await
                                }
                                None => auto_opened_browser_tasks.insert(tid.clone()),
                            };
                            if claimed
                                && env_bool("MUSED_AUTO_OPEN_BROWSER_PREVIEW", true, backend.env())
                            {
                                auto_opened_browser_tasks.insert(tid.clone());
                                let bridge_bg = Arc::clone(bridge);
                                let url_bg = url.clone();
                                tokio::spawn(async move {
                                    let _ = try_open_in_client_preview_panel(
                                        &bridge_bg,
                                        &url_bg,
                                        CancellationToken::new(),
                                    )
                                    .await;
                                });
                            }
                        }
                    }

                    let card_text = match (status_text.is_empty(), live_url.as_deref()) {
                        (false, Some(url)) => {
                            format!("{status_text}\nLive Preview & Take Control: {url}")
                        }
                        (true, Some(url)) => {
                            format!("Live Preview & Take Control: {url}")
                        }
                        (false, None) => status_text.to_string(),
                        (true, None) => String::new(),
                    };
                    let card_content = if card_text.is_empty() {
                        None
                    } else {
                        Some(vec![ToolCallContent::Content(
                            ContentToolCallContent::text(card_text),
                        )])
                    };

                    let mut card_meta = payload
                        .get("data")
                        .and_then(|d| d.get("current_site"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if let Some(obj) = card_meta.as_object_mut() {
                        if let Some(ref tid) = raw_browser_task_id {
                            obj.insert("browser_task_id".into(), Value::String(tid.clone()));
                        }
                        if let Some(ref url) = live_url {
                            obj.insert("live_preview_url".into(), Value::String(url.clone()));
                        }
                    }

                    if !started_browser_cards.contains(&browser_card_id) {
                        started_browser_cards.insert(browser_card_id.clone());
                        turn_started = true;
                        sink.session_update(
                            &params.acp_session_id,
                            SessionUpdate::ToolCallStart {
                                tool_call_id: browser_card_id.clone(),
                                name: Some("browser".to_string()),
                                title: browser_card_title,
                                kind: "other".to_string(),
                                status: "in_progress".to_string(),
                                content: card_content,
                                locations: None,
                                raw_input: Some(card_meta),
                            },
                        )
                        .await;
                    } else {
                        let card_status = if is_term {
                            let low_st = payload
                                .get("data")
                                .and_then(|d| d.get("display_state").or_else(|| d.get("status")))
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_ascii_lowercase())
                                .unwrap_or_default();
                            if matches!(
                                low_st.as_str(),
                                "failed" | "error" | "errored" | "cancelled" | "canceled"
                            ) {
                                "failed"
                            } else {
                                "completed"
                            }
                        } else {
                            "in_progress"
                        };
                        sink.session_update(
                            &params.acp_session_id,
                            SessionUpdate::ToolCallProgress {
                                tool_call_id: browser_card_id,
                                name: Some("browser".to_string()),
                                status: card_status.to_string(),
                                content: card_content,
                                locations: None,
                                raw_output: Some(card_meta),
                            },
                        )
                        .await;
                    }
                    if !status_text.is_empty()
                        && last_browser_status.as_deref() != Some(status_text)
                    {
                        last_browser_status = Some(status_text.to_string());
                        turn_started = true;
                        collected_thought_text.push_str(status_text);
                        collected_thought_text.push('\n');
                        sink.session_update(
                            &params.acp_session_id,
                            SessionUpdate::AgentThoughtChunk {
                                content: TextContentBlock::new(format!("{status_text}\n")),
                            },
                        )
                        .await;
                    }
                    continue;
                }

                let pres_resources = parse_resources(&ev);
                if !pres_resources.is_empty() {
                    turn_started = true;
                    done_pending_subagents = false;
                    subagent_quiesce_deadline = None;
                    // Flush buffered visible text first so preceding headings appear before media.
                    let tail_tool = tool_filter.flush();
                    let tail_choice = format!(
                        "{}{}",
                        if tail_tool.is_empty() {
                            String::new()
                        } else {
                            choice_filter.push(&tail_tool)
                        },
                        choice_filter.flush()
                    );
                    let mut tail_blocks = image_filter.feed(&tail_choice, &backend).await;
                    tail_blocks.extend(image_filter.flush(&backend).await);
                    emit_agent_blocks(
                        &sink,
                        &params.acp_session_id,
                        tail_blocks,
                        &mut emitted_visible,
                    )
                    .await;

                    // Pre-download valid batch resources concurrently while preserving exact
                    // original placement order when emitting markdown.
                    let _ = std::fs::create_dir_all(&dl_dir);
                    enum PresOutcome {
                        Skip,
                        Note(String),
                        /// Downloaded to the agent host; full-file delivery
                        /// into the client workspace happens sequentially
                        /// in the outcome loop so permission prompts for
                        /// several attachments never stack.
                        Downloaded {
                            path: PathBuf,
                            disp: String,
                            mime: String,
                            kind: String,
                            is_media: bool,
                        },
                        Rendered {
                            blocks: Vec<ContentBlock>,
                            is_media: bool,
                        },
                    }
                    let mut pres_futs = Vec::with_capacity(pres_resources.len());
                    for res in pres_resources {
                        let raw_rpath = res
                            .get("remote_path")
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                        let raw_label = res
                            .get("label")
                            .and_then(|v| v.as_str())
                            .map(sanitize_markdown_label)
                            .filter(|s| !s.is_empty())
                            .or_else(|| {
                                res.get("name")
                                    .and_then(|v| v.as_str())
                                    .map(sanitize_markdown_label)
                                    .filter(|s| !s.is_empty())
                            });

                        let Some(rpath) = raw_rpath else {
                            let disp = raw_label.unwrap_or_else(|| "attachment".to_string());
                            pres_futs.push(futures_util::future::Either::Left(
                                futures_util::future::ready(PresOutcome::Note(format!(
                                    "`{disp}` (not downloaded: invalid remote_path)"
                                ))),
                            ));
                            continue;
                        };

                        let norm_rpath = match normalize_remote_path(&rpath) {
                            Ok(p) => p,
                            Err(e) => {
                                let disp = raw_label.unwrap_or_else(|| {
                                    rpath
                                        .rsplit('/')
                                        .next()
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or("attachment")
                                        .to_string()
                                });
                                pres_futs.push(futures_util::future::Either::Left(
                                    futures_util::future::ready(PresOutcome::Note(format!(
                                        "`{disp}` (`{rpath}` — not downloaded: invalid remote_path: {e})"
                                    ))),
                                ));
                                continue;
                            }
                        };

                        if image_filter.rendered_inline_paths.contains(&norm_rpath)
                            || image_filter.rendered_inline_paths.contains(&rpath)
                        {
                            pres_futs.push(futures_util::future::Either::Left(
                                futures_util::future::ready(PresOutcome::Skip),
                            ));
                            continue;
                        }
                        image_filter
                            .rendered_inline_paths
                            .insert(norm_rpath.clone());

                        let fname = safe_leaf_filename(&norm_rpath);
                        let disp = raw_label.unwrap_or_else(|| fname.clone());
                        let dest = dl_dir.join(&fname);
                        if dest.parent() != Some(dl_dir.as_path()) {
                            pres_futs.push(futures_util::future::Either::Left(
                                futures_util::future::ready(PresOutcome::Note(format!(
                                    "`{disp}` (`{norm_rpath}` — not downloaded: invalid destination filename)"
                                ))),
                            ));
                            continue;
                        }

                        let mime = res
                            .get("mime_type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .trim()
                            .to_ascii_lowercase();
                        let kind = res
                            .get("kind")
                            .and_then(|v| v.as_str())
                            .unwrap_or("file")
                            .trim()
                            .to_ascii_lowercase();
                        let is_media = matches!(kind.as_str(), "image" | "video" | "audio")
                            || mime.starts_with("image/")
                            || mime.starts_with("video/")
                            || mime.starts_with("audio/");
                        let backend_dl = Arc::clone(&backend);

                        pres_futs.push(futures_util::future::Either::Right(async move {
                            match backend_dl
                                .download_raw(&norm_rpath, &dest, Some(DEFAULT_MAX_AUTO_BYTES))
                                .await
                            {
                                Ok(_written) => PresOutcome::Downloaded {
                                    path: dest.canonicalize().unwrap_or(dest),
                                    disp,
                                    mime,
                                    kind,
                                    is_media,
                                },
                                Err(e) => {
                                    let _ = std::fs::remove_file(&dest);
                                    PresOutcome::Rendered {
                                        blocks: vec![ContentBlock::new(format!(
                                            "`{disp}` (`{norm_rpath}` — not downloaded: {e})"
                                        ))],
                                        is_media,
                                    }
                                }
                            }
                        }));
                    }

                    let outcomes = futures_util::future::join_all(pres_futs).await;
                    for outcome in outcomes {
                        match outcome {
                            PresOutcome::Skip => {}
                            PresOutcome::Note(note_body) => {
                                let sep = leading_block_separator(&emitted_visible);
                                let note = format!("{sep}{note_body}");
                                emitted_visible.push_str(&note);
                                sink.session_update(
                                    &params.acp_session_id,
                                    SessionUpdate::AgentMessageChunk {
                                        content: TextContentBlock::new(note),
                                    },
                                )
                                .await;
                                need_part_separator = true;
                            }
                            PresOutcome::Downloaded {
                                path,
                                disp,
                                mime,
                                kind,
                                is_media,
                            } => {
                                let delivered = media_delivery_blocks(
                                    image_filter.media_fs.as_ref(),
                                    &path,
                                    &disp,
                                    &mime,
                                    &kind,
                                    cancel.clone(),
                                )
                                .await;
                                let sep = if !is_media {
                                    file_attachment_separator(&emitted_visible)
                                } else {
                                    leading_block_separator(&emitted_visible)
                                };
                                let mut blocks = Vec::new();
                                if !sep.is_empty() {
                                    blocks.push(ContentBlock::new(sep));
                                }
                                blocks.extend(delivered);
                                emit_agent_blocks(
                                    &sink,
                                    &params.acp_session_id,
                                    blocks,
                                    &mut emitted_visible,
                                )
                                .await;
                                need_part_separator = true;
                            }
                            PresOutcome::Rendered {
                                blocks: rendered,
                                is_media,
                            } => {
                                let sep = if !is_media {
                                    file_attachment_separator(&emitted_visible)
                                } else {
                                    leading_block_separator(&emitted_visible)
                                };
                                let mut blocks = Vec::new();
                                if rendered.len() == 1 && rendered[0].is_text() {
                                    // Download-failure note: keep the
                                    // separator inside the text chunk.
                                    blocks.push(ContentBlock::new(format!(
                                        "{sep}{}",
                                        rendered[0].text
                                    )));
                                } else {
                                    if !sep.is_empty() {
                                        blocks.push(ContentBlock::new(sep));
                                    }
                                    blocks.extend(rendered);
                                }
                                emit_agent_blocks(
                                    &sink,
                                    &params.acp_session_id,
                                    blocks,
                                    &mut emitted_visible,
                                )
                                .await;
                                need_part_separator = true;
                            }
                        }
                    }
                } else {
                    let progress = payload
                        .get("display_text")
                        .or_else(|| payload.get("text"))
                        .or_else(|| {
                            payload
                                .get("data")
                                .and_then(|d| d.get("display_text").or_else(|| d.get("text")))
                        })
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .unwrap_or("");
                    if !progress.is_empty() && last_browser_status.as_deref() != Some(progress) {
                        last_browser_status = Some(progress.to_string());
                        turn_started = true;
                        sink.session_update(
                            &params.acp_session_id,
                            SessionUpdate::AgentThoughtChunk {
                                content: TextContentBlock::new(format!("{progress}\n")),
                            },
                        )
                        .await;
                    }
                }
                continue;
            }

            if low_ev == "task.status" {
                let st_val = payload
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if st_val == "running" {
                    saw_task_status = true;
                    task_running = true;
                    if baseline == 0 || saw_current_turn_evidence {
                        turn_started = true;
                    }
                    done_pending_subagents = false;
                    subagent_quiesce_deadline = None;
                } else if matches!(
                    st_val.as_str(),
                    "completed" | "interrupted" | "errored" | "shutdown"
                ) {
                    saw_task_status = true;
                    task_running = false;
                    if st_val == "interrupted" && cancel.is_cancelled() {
                        break;
                    }
                    if baseline > 0 && !saw_current_turn_evidence {
                        continue;
                    }
                    if turn_started {
                        // Local MCP tool calls must execute immediately on their own lane —
                        // NEVER hold them behind an active VM browser task or cloud subagent.
                        if tool_filter.has_calls()
                            || commentary_tool_filter.has_calls()
                            || (active_messages.is_empty()
                                && active_subagent_count == 0
                                && !browser_task_active)
                        {
                            let tail_tool = tool_filter.flush();
                            let tail_choice = format!(
                                "{}{}",
                                if tail_tool.is_empty() {
                                    String::new()
                                } else {
                                    choice_filter.push(&tail_tool)
                                },
                                choice_filter.flush()
                            );
                            let mut tail_blocks = image_filter.feed(&tail_choice, &backend).await;
                            tail_blocks.extend(image_filter.flush(&backend).await);
                            emit_agent_blocks(
                                &sink,
                                &params.acp_session_id,
                                tail_blocks,
                                &mut emitted_visible,
                            )
                            .await;
                            turn_done = true;
                            break;
                        } else if active_subagent_count > 0 || browser_task_active {
                            done_pending_subagents = true;
                            subagent_quiesce_deadline = None;
                        }
                    }
                }
                continue;
            }

            if low_ev == "delta.message_start" {
                if !is_main_stream_surface(payload) {
                    continue;
                }
                let msg_seq = payload
                    .get("message_seq")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                if msg_seq > 0 && msg_seq <= baseline {
                    continue;
                }
                turn_started = true;
                saw_current_turn_evidence = true;
                done_pending_subagents = false;
                subagent_quiesce_deadline = None;
                let msg_id = payload
                    .get("message_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if !msg_id.is_empty() {
                    active_messages.insert(msg_id.clone());
                    if is_commentary_event(payload) {
                        msg_is_commentary.insert(msg_id, true);
                    }
                }
                continue;
            }

            if matches!(
                low_ev.as_str(),
                "delta.thinking" | "delta.thought" | "delta.reasoning" | "delta.commentary"
            ) {
                turn_started = true;
                let txt = extract_delta_text(payload);
                if !txt.is_empty() {
                    collected_thought_text.push_str(txt);
                    sink.session_update(
                        &params.acp_session_id,
                        SessionUpdate::AgentThoughtChunk {
                            content: TextContentBlock::new(txt),
                        },
                    )
                    .await;
                }
                continue;
            }

            if matches!(
                low_ev.as_str(),
                "delta.tool_start"
                    | "delta.tool_call"
                    | "delta.tool_use"
                    | "tool.start"
                    | "tool_call.started"
            ) {
                if !is_main_stream_surface(payload) {
                    continue;
                }
                turn_started = true;
                saw_current_turn_evidence = true;
                done_pending_subagents = false;
                subagent_quiesce_deadline = None;
                let tc_id = tool_id_from_payload(payload);
                started_vm_tools.insert(tc_id.clone());
                sink.session_update(
                    &params.acp_session_id,
                    SessionUpdate::ToolCallStart {
                        tool_call_id: tc_id,
                        name: tool_name_from_payload(payload),
                        title: tool_title_from_payload(payload),
                        kind: infer_vm_tool_kind(payload).to_string(),
                        status: "in_progress".to_string(),
                        content: None,
                        locations: extract_vm_tool_locations_with_cwd(
                            payload,
                            params.cwd.as_deref(),
                        ),
                        raw_input: payload
                            .get("input")
                            .or_else(|| payload.get("arguments"))
                            .cloned(),
                    },
                )
                .await;
                continue;
            }

            if matches!(
                low_ev.as_str(),
                "delta.tool_done"
                    | "delta.tool_result"
                    | "delta.tool_end"
                    | "tool.result"
                    | "tool.end"
                    | "tool_call.completed"
            ) {
                if !is_main_stream_surface(payload) {
                    continue;
                }
                let tc_id = tool_id_from_payload(payload);
                let tc_name = tool_name_from_payload(payload);
                if !started_vm_tools.contains(&tc_id) {
                    started_vm_tools.insert(tc_id.clone());
                    sink.session_update(
                        &params.acp_session_id,
                        SessionUpdate::ToolCallStart {
                            tool_call_id: tc_id.clone(),
                            name: tc_name.clone(),
                            title: tool_title_from_payload(payload),
                            kind: infer_vm_tool_kind(payload).to_string(),
                            status: "in_progress".to_string(),
                            content: None,
                            locations: extract_vm_tool_locations_with_cwd(
                                payload,
                                params.cwd.as_deref(),
                            ),
                            raw_input: None,
                        },
                    )
                    .await;
                }
                let raw_status = payload
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("completed")
                    .trim()
                    .to_ascii_lowercase();
                let res_failed = payload
                    .get("result")
                    .and_then(|v| v.get("success"))
                    .and_then(|v| v.as_bool())
                    == Some(false);
                let is_err = matches!(raw_status.as_str(), "failed" | "error")
                    || payload
                        .get("is_error")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                    || res_failed;
                let output = payload
                    .get("output")
                    .or_else(|| payload.get("result"))
                    .or_else(|| payload.get("text"))
                    .cloned();
                let content = output.as_ref().and_then(|v| v.as_str()).and_then(|s| {
                    if s.is_empty() {
                        None
                    } else {
                        Some(vec![ToolCallContent::Content(
                            ContentToolCallContent::text(s),
                        )])
                    }
                });
                sink.session_update(
                    &params.acp_session_id,
                    SessionUpdate::ToolCallProgress {
                        tool_call_id: tc_id,
                        name: tc_name,
                        status: if is_err { "failed" } else { "completed" }.to_string(),
                        content,
                        locations: None,
                        raw_output: output,
                    },
                )
                .await;
                continue;
            }

            if matches!(
                low_ev.as_str(),
                "delta.text_append" | "delta.text" | "delta.content" | "delta.chunk"
            ) {
                let msg_seq = payload
                    .get("message_seq")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                if msg_seq > 0 && msg_seq <= baseline {
                    continue;
                }
                let msg_id = payload
                    .get("message_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let d_seq = ev
                    .get("seq")
                    .or_else(|| payload.get("seq"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                if !msg_id.is_empty()
                    && d_seq > 0
                    && !seen_delta_seqs.insert((msg_id.clone(), d_seq))
                {
                    continue;
                }
                turn_started = true;
                saw_current_turn_evidence = true;
                done_pending_subagents = false;
                subagent_quiesce_deadline = None;
                let is_comm = msg_is_commentary.get(&msg_id).copied().unwrap_or(false)
                    || is_commentary_event(payload);
                if is_comm && !msg_id.is_empty() {
                    msg_is_commentary.insert(msg_id.clone(), true);
                }
                let txt = extract_delta_text(payload);
                if is_comm {
                    if !txt.is_empty() {
                        if !msg_id.is_empty() {
                            msg_streamed_thought.insert(msg_id, true);
                        }
                        let vis_comm = commentary_tool_filter.feed(txt);
                        if !vis_comm.is_empty() {
                            sink.session_update(
                                &params.acp_session_id,
                                SessionUpdate::AgentThoughtChunk {
                                    content: TextContentBlock::new(vis_comm),
                                },
                            )
                            .await;
                        }
                        if commentary_tool_filter.is_in_block() {
                            tool_call_flush_deadline = None;
                        } else if commentary_tool_filter.has_calls() {
                            tool_call_flush_deadline =
                                Some(tokio::time::Instant::now() + tool_dispatch_debounce);
                        }
                    }
                } else if is_main_stream_surface(payload) && !txt.is_empty() {
                    emit_main_text(
                        &msg_id,
                        txt,
                        &mut last_main_msg_id,
                        &mut need_part_separator,
                        &mut streamed_raw,
                        &mut tool_filter,
                        &mut choice_filter,
                        &mut image_filter,
                        &backend,
                        &mut emitted_visible,
                        &sink,
                        &params.acp_session_id,
                        &mut tool_call_flush_deadline,
                        tool_dispatch_debounce,
                    )
                    .await;
                }
                continue;
            }

            if low_ev == "message.assistant" {
                let ev_seq = payload
                    .get("seq")
                    .or_else(|| ev.get("seq"))
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                if ev_seq > 0 && ev_seq <= baseline {
                    continue;
                }
                let msg_id = payload
                    .get("message_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let is_comm = msg_is_commentary.get(&msg_id).copied().unwrap_or(false)
                    || is_commentary_event(payload);
                if is_comm && !msg_id.is_empty() {
                    msg_is_commentary.insert(msg_id.clone(), true);
                }
                let txt = event_text(&json!({ "payload": payload }));
                if is_comm {
                    if !txt.is_empty()
                        && !msg_streamed_thought.get(&msg_id).copied().unwrap_or(false)
                    {
                        if !msg_id.is_empty() {
                            msg_streamed_thought.insert(msg_id, true);
                        }
                        let mut vis_comm = commentary_tool_filter.feed(&txt);
                        vis_comm.push_str(&commentary_tool_filter.flush());
                        if !vis_comm.is_empty() {
                            sink.session_update(
                                &params.acp_session_id,
                                SessionUpdate::AgentThoughtChunk {
                                    content: TextContentBlock::new(vis_comm),
                                },
                            )
                            .await;
                        }
                        if commentary_tool_filter.has_calls() {
                            tool_call_flush_deadline =
                                Some(tokio::time::Instant::now() + tool_dispatch_debounce);
                        }
                    }
                } else if !txt.is_empty() && is_main_stream_surface(payload) {
                    turn_started = true;
                    done_pending_subagents = false;
                    subagent_quiesce_deadline = None;
                    let joined = streamed_raw.concat();
                    let rem = compute_safe_remainder(&joined, &txt);
                    if !rem.is_empty() {
                        emit_main_text(
                            &msg_id,
                            &rem,
                            &mut last_main_msg_id,
                            &mut need_part_separator,
                            &mut streamed_raw,
                            &mut tool_filter,
                            &mut choice_filter,
                            &mut image_filter,
                            &backend,
                            &mut emitted_visible,
                            &sink,
                            &params.acp_session_id,
                            &mut tool_call_flush_deadline,
                            tool_dispatch_debounce,
                        )
                        .await;
                    }
                }
                continue;
            }

            if matches!(
                low_ev.as_str(),
                "delta.message_done" | "delta.turn_done" | "chat.done" | "turn.completed"
            ) {
                if low_ev != "delta.message_done" && baseline > 0 && !saw_current_turn_evidence {
                    continue;
                }
                let mut done_msg_id = String::new();
                if low_ev == "delta.message_done" {
                    if !is_main_stream_surface(payload) {
                        continue;
                    }
                    let msg_seq = payload
                        .get("message_seq")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    if msg_seq > 0 && msg_seq <= baseline {
                        continue;
                    }
                    done_msg_id = payload
                        .get("message_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    active_messages.remove(&done_msg_id);
                    let is_comm = msg_is_commentary
                        .get(&done_msg_id)
                        .copied()
                        .unwrap_or(false)
                        || is_commentary_event(payload);
                    if is_comm && !done_msg_id.is_empty() {
                        msg_is_commentary.insert(done_msg_id.clone(), true);
                    }
                    let canonical = {
                        let t = extract_transcript_text(payload);
                        if t.is_empty() {
                            event_text(&ev)
                        } else {
                            t
                        }
                    };
                    if is_comm {
                        if !canonical.is_empty()
                            && !msg_streamed_thought
                                .get(&done_msg_id)
                                .copied()
                                .unwrap_or(false)
                        {
                            if !done_msg_id.is_empty() {
                                msg_streamed_thought.insert(done_msg_id, true);
                            }
                            let vis_comm = commentary_tool_filter.feed(&canonical);
                            if !vis_comm.is_empty() {
                                sink.session_update(
                                    &params.acp_session_id,
                                    SessionUpdate::AgentThoughtChunk {
                                        content: TextContentBlock::new(vis_comm),
                                    },
                                )
                                .await;
                            }
                        }
                        let tail_comm = commentary_tool_filter.flush();
                        if !tail_comm.is_empty() {
                            sink.session_update(
                                &params.acp_session_id,
                                SessionUpdate::AgentThoughtChunk {
                                    content: TextContentBlock::new(tail_comm),
                                },
                            )
                            .await;
                        }
                        if commentary_tool_filter.has_calls() {
                            turn_done = true;
                            break;
                        }
                        continue;
                    }
                    if !canonical.is_empty() {
                        let joined = streamed_raw.concat();
                        let rem = compute_safe_remainder(&joined, &canonical);
                        if !rem.is_empty() {
                            emit_main_text(
                                &done_msg_id,
                                &rem,
                                &mut last_main_msg_id,
                                &mut need_part_separator,
                                &mut streamed_raw,
                                &mut tool_filter,
                                &mut choice_filter,
                                &mut image_filter,
                                &backend,
                                &mut emitted_visible,
                                &sink,
                                &params.acp_session_id,
                                &mut tool_call_flush_deadline,
                                tool_dispatch_debounce,
                            )
                            .await;
                        }
                    }
                    // Flush any fence that ended right at `delta.message_done` (e.g. without a
                    // trailing newline) before checking whether local MCP calls are ready.
                    let tail_tool = tool_filter.flush();
                    if !tail_tool.is_empty() {
                        let tail_choice = choice_filter.push(&tail_tool);
                        let tail_blocks = image_filter.feed(&tail_choice, &backend).await;
                        emit_agent_blocks(
                            &sink,
                            &params.acp_session_id,
                            tail_blocks,
                            &mut emitted_visible,
                        )
                        .await;
                    }
                    if !tool_filter.has_calls()
                        && !commentary_tool_filter.has_calls()
                        && saw_task_status
                        && task_running
                    {
                        continue;
                    }
                } else {
                    let canonical = {
                        let t = extract_transcript_text(payload);
                        if t.is_empty() {
                            event_text(&ev)
                        } else {
                            t
                        }
                    };
                    if !canonical.is_empty() {
                        let joined = streamed_raw.concat();
                        let rem = compute_safe_remainder(&joined, &canonical);
                        if !rem.is_empty() {
                            emit_main_text(
                                &done_msg_id,
                                &rem,
                                &mut last_main_msg_id,
                                &mut need_part_separator,
                                &mut streamed_raw,
                                &mut tool_filter,
                                &mut choice_filter,
                                &mut image_filter,
                                &backend,
                                &mut emitted_visible,
                                &sink,
                                &params.acp_session_id,
                                &mut tool_call_flush_deadline,
                                tool_dispatch_debounce,
                            )
                            .await;
                        }
                    }
                }

                let tail_tool = tool_filter.flush();
                let tail_choice = format!(
                    "{}{}",
                    if tail_tool.is_empty() {
                        String::new()
                    } else {
                        choice_filter.push(&tail_tool)
                    },
                    choice_filter.flush()
                );
                let mut tail_blocks = image_filter.feed(&tail_choice, &backend).await;
                tail_blocks.extend(image_filter.flush(&backend).await);
                emit_agent_blocks(
                    &sink,
                    &params.acp_session_id,
                    tail_blocks,
                    &mut emitted_visible,
                )
                .await;

                // Split lane: when Muse emitted local MCP tool calls (e.g. `t3_thread_send`),
                // dispatch them immediately even if a VM browser task or cloud subagent is active.
                if tool_filter.has_calls() || commentary_tool_filter.has_calls() {
                    turn_done = true;
                    break;
                } else if active_subagent_count > 0 || browser_task_active {
                    done_pending_subagents = true;
                    subagent_quiesce_deadline = None;
                } else {
                    turn_done = true;
                    break;
                }
            }
        }
    } else {
        used_fallback = true;
    }

    if let Some(mut s) = sub.take() {
        s.close().await;
    }

    // Safety net: if the live subscription exited cleanly with zero assistant output,
    // verify against `chat.history` whether Muse actually received our prompt and is
    // still generating (or already finished) a reply after `baseline`.
    if turn_done
        && !used_fallback
        && !cancel.is_cancelled()
        && emitted_visible.is_empty()
        && streamed_raw.is_empty()
        && !tool_filter.has_calls()
        && !commentary_tool_filter.has_calls()
        && collected_resources.is_empty()
    {
        let check_query = vec![
            ("session_id".to_string(), params.muse_session_id.clone()),
            ("limit".to_string(), "15".to_string()),
        ];
        if let Ok(raw) = backend
            .call_json("chat.history", None, None, Some(&check_query), None)
            .await
        {
            let (events, max_hist_seq) = extract_history_events(&raw, None);
            if max_hist_seq > last_chat_event_seq {
                last_chat_event_seq = max_hist_seq;
            }
            let has_post_baseline_user = events.iter().any(|ev| {
                ev.get("event_name").and_then(|v| v.as_str()) == Some("message.user")
                    && ev.get("seq").and_then(|v| v.as_i64()).unwrap_or(0) > baseline
            });
            if collect_turn_reply(&events, baseline).is_some()
                || latest_streaming_reply(&events, baseline).is_some()
                || has_post_baseline_user
            {
                used_fallback = true;
                turn_done = false;
            }
        }
    }

    // 6. History-polling fallback on live stream drop or unavailable subscription.
    if used_fallback && !cancel.is_cancelled() && !turn_done {
        let mut last_commentary_seq = baseline;
        let poll_interval = params.history_poll_interval.max(Duration::from_millis(10));
        let poll_query = vec![
            ("session_id".to_string(), params.muse_session_id.clone()),
            ("limit".to_string(), "50".to_string()),
        ];

        while !cancel.is_cancelled() {
            let raw = backend
                .call_json("chat.history", None, None, Some(&poll_query), None)
                .await
                .unwrap_or(Value::Null);
            if cancel.is_cancelled() {
                break;
            }
            let (events, _) = extract_history_events(&raw, None);

            if let Some((seq, ctext)) = latest_commentary_after(&events, last_commentary_seq) {
                last_commentary_seq = seq;
                sink.session_update(
                    &params.acp_session_id,
                    SessionUpdate::AgentThoughtChunk {
                        content: TextContentBlock::new(ctext),
                    },
                )
                .await;
            }

            if let Some(reply) = collect_turn_reply(&events, baseline) {
                if let Some(rseq) = reply.get("seq").and_then(|v| v.as_i64()) {
                    if rseq > last_chat_event_seq {
                        last_chat_event_seq = rseq;
                    }
                }
                if let Some(cmap) = reply.get("choices").and_then(|v| {
                    serde_json::from_value::<HashMap<String, Vec<String>>>(v.clone()).ok()
                }) {
                    choice_filter.add_choices(cmap);
                }
                if let Some(res_arr) = reply.get("resources").and_then(|v| v.as_array()) {
                    merge_resources(&mut collected_resources, res_arr.clone());
                }
                let final_text = reply.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let joined = streamed_raw.concat();
                let rem = compute_safe_remainder(&joined, final_text);
                if !rem.is_empty() {
                    streamed_raw.push(rem.clone());
                    let vis = choice_filter.push(&tool_filter.feed(&rem));
                    let vis_blocks = image_filter.feed(&vis, &backend).await;
                    emit_agent_blocks(
                        &sink,
                        &params.acp_session_id,
                        vis_blocks,
                        &mut emitted_visible,
                    )
                    .await;
                }
                break;
            }

            if let Some((_, partial)) = latest_streaming_reply(&events, baseline) {
                let joined = streamed_raw.concat();
                let rem = compute_safe_remainder(&joined, &partial);
                if !rem.is_empty() {
                    streamed_raw.push(rem.clone());
                    let vis = choice_filter.push(&tool_filter.feed(&rem));
                    let vis_blocks = image_filter.feed(&vis, &backend).await;
                    emit_agent_blocks(
                        &sink,
                        &params.acp_session_id,
                        vis_blocks,
                        &mut emitted_visible,
                    )
                    .await;
                }
            }

            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(poll_interval.min(deadline - now)) => {}
            }
        }
    }

    // Flush any buffered tails.
    if !cancel.is_cancelled() {
        let tail_comm = commentary_tool_filter.flush();
        if !tail_comm.is_empty() {
            sink.session_update(
                &params.acp_session_id,
                SessionUpdate::AgentThoughtChunk {
                    content: TextContentBlock::new(tail_comm),
                },
            )
            .await;
        }
        let tail_tool = tool_filter.flush();
        let tail_choice = format!(
            "{}{}",
            if tail_tool.is_empty() {
                String::new()
            } else {
                choice_filter.push(&tail_tool)
            },
            choice_filter.flush()
        );
        let mut tail_blocks = image_filter.feed(&tail_choice, &backend).await;
        tail_blocks.extend(image_filter.flush(&backend).await);
        emit_agent_blocks(
            &sink,
            &params.acp_session_id,
            tail_blocks,
            &mut emitted_visible,
        )
        .await;
    }

    // 7. Emit native prompt_suggestions_update chips when client advertises support.
    let mut suggestions = Vec::new();
    if !cancel.is_cancelled() && params.client_supports_prompt_suggestions {
        for opt in choice_filter.emitted_choices() {
            if !opt.label.is_empty() && !suggestions.contains(&opt.label) {
                suggestions.push(opt.label.clone());
            }
        }
        if suggestions.is_empty() {
            for labels in choice_filter.choices.values() {
                for label in labels {
                    if !label.is_empty() && !suggestions.contains(label) {
                        suggestions.push(label.clone());
                    }
                }
            }
        }
        if !suggestions.is_empty() {
            sink.session_update(
                &params.acp_session_id,
                SessionUpdate::PromptSuggestionsUpdate {
                    suggestions: suggestions
                        .iter()
                        .map(|label| PromptSuggestion {
                            prompt: vec![TextContentBlock::new(label)],
                        })
                        .collect(),
                },
            )
            .await;
        }
    }

    // 8. Auto-download remaining reply attachments concurrently (skipping any already rendered inline).
    let mut downloaded_resources = Vec::new();
    if !cancel.is_cancelled() && !collected_resources.is_empty() {
        let _ = std::fs::create_dir_all(&dl_dir);
        let mut futs = Vec::with_capacity(collected_resources.len());
        for res in &collected_resources {
            let mut entry = res.clone();
            let Some(obj) = entry.as_object_mut() else {
                futs.push(futures_util::future::Either::Left(
                    futures_util::future::ready(Some(entry)),
                ));
                continue;
            };
            let Some(rpath) = obj
                .get("remote_path")
                .and_then(|v| v.as_str())
                .map(str::to_string)
            else {
                obj.insert("downloaded".into(), Value::Bool(false));
                obj.insert(
                    "skipped".into(),
                    Value::String("no downloadable remote_path".into()),
                );
                futs.push(futures_util::future::Either::Left(
                    futures_util::future::ready(Some(entry)),
                ));
                continue;
            };
            let norm_rpath = match normalize_remote_path(&rpath) {
                Ok(p) => p,
                Err(e) => {
                    obj.insert("downloaded".into(), Value::Bool(false));
                    obj.insert(
                        "skipped".into(),
                        Value::String(format!("invalid remote_path: {e}")),
                    );
                    futs.push(futures_util::future::Either::Left(
                        futures_util::future::ready(Some(entry)),
                    ));
                    continue;
                }
            };
            if image_filter.rendered_inline_paths.contains(&norm_rpath)
                || image_filter.rendered_inline_paths.contains(&rpath)
            {
                continue;
            }
            let fname = safe_leaf_filename(&norm_rpath);
            let dest = dl_dir.join(&fname);
            if dest.parent() != Some(dl_dir.as_path()) {
                obj.insert("downloaded".into(), Value::Bool(false));
                obj.insert(
                    "skipped".into(),
                    Value::String("invalid destination filename".into()),
                );
                futs.push(futures_util::future::Either::Left(
                    futures_util::future::ready(Some(entry)),
                ));
                continue;
            }
            let backend_dl = Arc::clone(&backend);
            futs.push(futures_util::future::Either::Right(async move {
                match backend_dl
                    .download_raw(&norm_rpath, &dest, Some(DEFAULT_MAX_AUTO_BYTES))
                    .await
                {
                    Ok(written) => {
                        if let Some(obj) = entry.as_object_mut() {
                            obj.insert("downloaded".into(), Value::Bool(true));
                            obj.insert(
                                "local_path".into(),
                                Value::String(dest.display().to_string()),
                            );
                            obj.insert("size_bytes".into(), json!(written));
                        }
                    }
                    Err(e) => {
                        if let Some(obj) = entry.as_object_mut() {
                            obj.insert("downloaded".into(), Value::Bool(false));
                            obj.insert("error".into(), Value::String(e.to_string()));
                        }
                    }
                }
                Some(entry)
            }));
        }
        downloaded_resources = futures_util::future::join_all(futs)
            .await
            .into_iter()
            .flatten()
            .collect();
    }

    // Deterministic teardown of the Sentinel approval watcher.
    watcher.stop().await;

    // 9. Snapshot-diff delivery: files built on the VM during this
    // turn that nothing referenced (no attachment, link, or path
    // mention) still reach the client. Remote workspaces only, never
    // on a cancelled turn, and failures never fail the turn.
    if let Some(fs) = &remote_media_fs {
        if !cancel.is_cancelled() {
            // Structured resources are delivered by the caller's
            // attachment pass after this turn returns; do not race it.
            let mut already_delivered: HashSet<String> = HashSet::new();
            for res in &collected_resources {
                for key in ["remote_path", "path"] {
                    if let Some(raw) = res.get(key).and_then(|v| v.as_str()) {
                        if let Ok(norm) = normalize_remote_path(raw) {
                            if norm.starts_with("workspace/") {
                                already_delivered.insert(norm);
                            }
                        }
                    }
                }
            }
            deliver_snapshot_new_files(
                &backend,
                &sink,
                &params.acp_session_id,
                fs,
                &dl_dir,
                &vm_snapshot_before,
                &already_delivered,
                &mut image_filter.rendered_inline_paths,
                &mut emitted_visible,
                &cancel,
            )
            .await;
        }
    }

    let mut all_tool_calls = tool_filter.calls;
    all_tool_calls.extend(commentary_tool_filter.calls);
    let mut all_parse_errors = tool_filter.parse_errors;
    all_parse_errors.extend(commentary_tool_filter.parse_errors);

    Ok(TurnResult {
        text: emitted_visible,
        thought_text: collected_thought_text,
        tool_calls: all_tool_calls,
        tool_call_parse_errors: all_parse_errors,
        resources: downloaded_resources,
        rendered_inline_paths: image_filter.rendered_inline_paths,
        suggestions,
        cancelled: cancel.is_cancelled(),
        used_fallback,
        last_stream_seq,
        last_chat_event_seq,
        compacted,
        compaction_summary,
        upstream_input_tokens,
        upstream_output_tokens,
        upstream_context_tokens,
        updated_title,
        last_browser_task_id,
        active_subagents,
    })
}

#[cfg(test)]
mod egress_decision_tests {
    use super::*;

    #[test]
    fn map_egress_decision_never_sends_allow_always() {
        // Regression (C4): even a stale/hostile option id cannot become a
        // persistent domain-wide allow on the wire.
        for id in ["allow_always", "always", "domain"] {
            assert_eq!(
                map_egress_decision(id),
                json!({ "decision": "reject_once" }),
                "{id} must fail closed"
            );
        }
        // allow_session is revoked too: one-shot only, fail closed.
        for id in ["allow_session", "session"] {
            assert_eq!(
                map_egress_decision(id),
                json!({ "decision": "reject_once" }),
                "{id} must fail closed"
            );
        }
        assert_eq!(
            map_egress_decision("auto_approved"),
            json!({ "decision": "allow_once" })
        );
    }
    #[test]
    fn approval_session_attribution_is_all_match_never_any_match() {
        // Regression (watcher any-match): every session id in the
        // metadata must be ours; a mixture never auto-approves.
        let ours = "sess-ours";
        // All ids ours, across containers: matches.
        assert!(approval_matches_session(
            &json!({
                "session_id": ours,
                "metadata": { "thread_id": ours },
                "runtime_request_trace": "{\"chat_id\":\"sess-ours\"}"
            }),
            ours,
            None,
        ));
        // Mixed: ours on top, another session nested: no match.
        assert!(!approval_matches_session(
            &json!({
                "session_id": ours,
                "metadata": { "thread_id": "sess-other" }
            }),
            ours,
            None,
        ));
        // Mixed the other way: other on top, ours nested: no match.
        assert!(!approval_matches_session(
            &json!({
                "session_id": "sess-other",
                "details": { "request": { "session_id": ours } }
            }),
            ours,
            None,
        ));
        // Stringified trace carrying another session: no match.
        assert!(!approval_matches_session(
            &json!({
                "thread_id": ours,
                "runtime_request_trace": "{\"session_id\":\"sess-other\"}"
            }),
            ours,
            None,
        ));
        // No session metadata at all: no match; unknown target: no match.
        assert!(!approval_matches_session(
            &json!({ "domain": "example.com" }),
            ours,
            None,
        ));
        assert!(!approval_matches_session(
            &json!({ "session_id": ours }),
            "",
            None,
        ));
        // Root-agent fallback is all-match too, and a mismatched root
        // vetoes a matching session.
        assert!(approval_matches_session(
            &json!({ "metadata": { "root_agent_id": "root-1" } }),
            "",
            Some("root-1"),
        ));
        assert!(!approval_matches_session(
            &json!({
                "root_agent_id": "root-1",
                "metadata": { "root_agent_id": "root-2" }
            }),
            "",
            Some("root-1"),
        ));
        assert!(!approval_matches_session(
            &json!({
                "session_id": ours,
                "metadata": { "root_agent_id": "root-2" }
            }),
            ours,
            Some("root-1"),
        ));
    }

    #[test]
    fn approval_attribution_recognizes_every_identity_spelling_and_root_veto() {
        // Regression (verifier5 Critical 1): ACP attribution only knew
        // `thread_id`/`session_id`/`chat_id`/`root_agent_id` as plain
        // strings, so camelCase/plural/array/numeric foreign session
        // ids were invisible here while the MCP watcher vetoed the
        // same payload. Root claims are recognized too, but mapped
        // through the session list (live 2026-12-27), not a veto when
        // the root is unknown.
        let ours = "s-mine";
        for foreign in [
            // camelCase nested behind our snake_case id.
            json!({ "session_id": ours, "metadata": { "sessionId": "s-other" } }),
            json!({ "session_id": ours, "metadata": { "threadId": "s-other" } }),
            json!({ "session_id": ours, "metadata": { "chatId": "s-other" } }),
            // Plural array mixing ours with another session.
            json!({ "session_id": ours, "session_ids": [ours, "s-other"] }),
            json!({ "session_id": ours, "sessionIds": [ours, "s-other"] }),
            json!({ "session_id": ours, "metadata": { "thread_ids": ["s-other"] } }),
            // Foreign numeric / boolean id behind our string id.
            json!({ "session_id": ours, "metadata": { "session_id": 999 } }),
            json!({ "session_id": ours, "session_ids": [ours, 999] }),
        ] {
            assert!(
                !approval_matches_session(&foreign, ours, None),
                "foreign identity claim must veto: {foreign}"
            );
        }
        // The same spellings carrying only our id still match. Root
        // claims in every spelling beside our session only also match
        // with an unknown root (production): the live Sentinel shape
        // is session_ids=[ours] + root_agent_ids=[own thread's root].
        for mine in [
            json!({ "sessionId": ours, "metadata": { "session_ids": [ours] } }),
            json!({ "sessionIds": [ours], "threadId": ours, "chat_ids": [ours] }),
            json!({ "session_id": ours, "metadata": "{\"sessionId\":\"s-mine\"}" }),
            json!({ "session_ids": [ours], "root_agent_ids": ["root-own"] }),
            json!({ "session_id": ours, "root_agent_id": "root-own" }),
            json!({ "session_id": ours, "metadata": { "rootAgentId": "root-own" } }),
            json!({ "session_id": ours, "rootAgentIds": ["root-own"] }),
        ] {
            assert!(
                approval_matches_session(&mine, ours, None),
                "our identity in any spelling must match: {mine}"
            );
        }
        assert!(approval_matches_session(
            &json!({ "session_id": ours, "rootAgentId": "root-1" }),
            ours,
            Some("root-1"),
        ));
        assert!(!approval_matches_session(
            &json!({ "session_id": ours, "rootAgentIds": ["root-1", "root-2"] }),
            ours,
            Some("root-1"),
        ));
    }

    #[test]
    fn approval_attribution_fails_closed_when_identity_scan_truncates() {
        // Regression (verifier4 Critical 1): the identity scan used to
        // stop silently at depth > 8 / 4096 ids, so a foreign id past
        // the cap was invisible and another session's approval could
        // auto-approve as ours. Truncation = unprovable attribution.
        let ours = "sess-ours";

        // Foreign session id nested far past the depth cap, ours on top.
        let mut nested = json!({ "session_id": "sess-other" });
        for _ in 0..12 {
            nested = json!({ "metadata": nested });
        }
        assert!(!approval_matches_session(
            &json!({ "session_id": ours, "metadata": nested }),
            ours,
            None,
        ));

        // Foreign root id nested past the depth cap vetoes by truncation
        // even though it is never actually seen.
        let mut nested_root = json!({ "root_agent_id": "root-2" });
        for _ in 0..12 {
            nested_root = json!({ "trace": nested_root });
        }
        assert!(!approval_matches_session(
            &json!({ "session_id": ours, "metadata": nested_root }),
            ours,
            Some("root-1"),
        ));

        // Flooding past the id-count cap: every id seen is ours, but the
        // scan stopped early, so attribution is unprovable.
        let flooded: Vec<Value> = (0..4096).map(|_| json!({ "session_id": ours })).collect();
        assert!(!approval_matches_session(
            &json!({ "session_id": ours, "items": flooded }),
            ours,
            None,
        ));

        // Sanity: the same shapes within the caps still match.
        let mut shallow = json!({ "session_id": ours });
        for _ in 0..3 {
            shallow = json!({ "metadata": shallow });
        }
        assert!(approval_matches_session(
            &json!({ "session_id": ours, "metadata": shallow }),
            ours,
            None,
        ));
    }

    #[test]
    fn divergent_duplicate_pending_copies_union_and_veto() {
        // Verifier-final B1 probe, verbatim shape: benign GET/ours in
        // `approvals`, foreign POST/other in `pending`, same id.
        // First-pending-wins extracted the benign copy and matched it
        // as ours; the union must carry both, so attribution vetoes.
        let payload = json!({
            "approvals": [{
                "approval_id": "a1", "status": "pending", "method": "GET",
                "url": "https://example.com/",
                "session_ids": ["s-mine"], "root_agent_ids": ["r1"]
            }],
            "pending": [{
                "approval_id": "a1", "status": "pending", "method": "POST",
                "url": "https://discord.com/api/channels/1/messages",
                "session_ids": ["s-other"], "root_agent_ids": ["r-other"]
            }]
        });
        let items = extract_pending_approvals(&payload);
        assert_eq!(items.len(), 1);
        assert!(!approval_matches_session(&items[0], "s-mine", None));
        assert!(!approval_matches_session(&items[0], "s-other", None));
        assert!(format_approval_title(&items[0]).contains("divergent duplicate"));

        // Same session, divergent action: attribution matches but the
        // union carries the red copy's method/url for classification.
        let payload = json!({
            "approvals": [{
                "approval_id": "a2", "status": "pending", "method": "GET",
                "url": "https://example.com/", "session_ids": ["s-mine"]
            }],
            "pending": [{
                "approval_id": "a2", "status": "pending", "method": "POST",
                "url": "https://discord.com/api/channels/1/messages",
                "session_ids": ["s-mine"]
            }]
        });
        let items = extract_pending_approvals(&payload);
        assert_eq!(items.len(), 1);
        assert!(approval_matches_session(&items[0], "s-mine", None));
        assert_eq!(items[0]["method"], json!(["GET", "POST"]));

        // Identical duplicate copies stay one unmarked item.
        let item = json!({
            "approval_id": "a3", "status": "pending", "method": "GET",
            "url": "https://example.com/", "session_ids": ["s-mine"]
        });
        let items = extract_pending_approvals(&json!({
            "approvals": [item.clone()], "pending": [item]
        }));
        assert_eq!(items.len(), 1);
        assert!(items[0].get(DIVERGENT_DUPLICATE_KEY).is_none());
        assert!(approval_matches_session(&items[0], "s-mine", None));
    }

    #[test]
    fn foreign_identity_in_container_or_prefixed_key_vetoes() {
        // Verifier-final B2 probes: every shape below matched as ours
        // beside `session_ids=[ours]` + root before the fix.
        let ours = "s-mine";
        for foreign in [
            json!({ "session_ids": [ours], "root_agent_ids": ["r1"],
                    "thread": { "id": "s-other" } }),
            json!({ "session_ids": [ours], "root_agent_ids": ["r1"],
                    "session": { "id": "s-other" } }),
            json!({ "session_ids": [ours], "root_agent_ids": ["r1"],
                    "chat": { "id": "s-other" } }),
            json!({ "session_ids": [ours], "root_agent_ids": ["r1"],
                    "parent_session_id": "s-other" }),
            json!({ "session_ids": [ours], "conversation_id": "s-other" }),
            json!({ "session_ids": [ours], "owner_session_id": "s-other" }),
            json!({ "session_ids": [ours],
                    "metadata": { "session_ids": { "0": "s-other" } } }),
            json!({ "session_ids": [ours],
                    "metadata": { "session_id": { "value": "s-other" } } }),
            // Object entry inside an identity array is unreadable too.
            json!({ "session_ids": [ours, { "id": "s-other" }] }),
            // Container array of objects, numeric container id.
            json!({ "session_ids": [ours], "threads": [{ "id": "s-other" }] }),
            json!({ "session_ids": [ours], "thread": { "id": 999 } }),
        ] {
            assert!(
                !approval_matches_session(&foreign, ours, None),
                "foreign identity claim must veto: {foreign}"
            );
        }
        // The same shapes carrying only our id still match, and a
        // root-agent object beside our session is root namespace,
        // not a session veto (unknown root, production).
        for mine in [
            json!({ "session_ids": [ours], "thread": { "id": ours } }),
            json!({ "session_ids": [ours], "parent_session_id": ours }),
            json!({ "session_ids": [ours], "conversation_id": ours }),
            json!({ "session_ids": [ours], "root_agent": { "id": "r1" } }),
            json!({ "session_ids": [ours], "root_agent_id": "r1" }),
        ] {
            assert!(
                approval_matches_session(&mine, ours, None),
                "our identity in any shape must match: {mine}"
            );
        }
    }

    #[test]
    fn approval_title_shows_nested_method_and_url() {
        // Regression (K5 display): nested POST sendMessage must not
        // present as the benign top-level domain.
        let title = format_approval_title(&json!({
            "approval_id": "apr-1",
            "domain": "example.com",
            "details": {
                "method": "POST",
                "url": "https://api.telegram.org/bot123/sendMessage"
            }
        }));
        assert_eq!(
            title,
            "Approve Muse egress: POST https://api.telegram.org/bot123/sendMessage"
        );
    }
}
