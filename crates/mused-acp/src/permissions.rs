//! Unified ACP `session/request_permission` gate across local FS, local MCP,
//! workspace sync, and Muse Sentinel egress.
//!
//! Every request is classified with `mused_core::approval::classify` first:
//! red/unknown actions prompt in **every** mode (beating `full_auto`,
//! `auto_edits`, remembered allow decisions, and read-only hints); in
//! `smart` mode green/yellow actions auto-approve unless the
//! `MUSED_SMART_APPROVE=0` kill switch is set. The kill switch also stops
//! remembered-allow and read-only bypasses in every mode (a remembered
//! deny stays fail-closed). Every auto-approval — smart, `auto_edits`,
//! `full_auto`, or remembered — and every manual prompt decision
//! (allow or deny) is appended to `approvals.log`.
//! `force_prompt` always prompts. A patch that deletes a file is red in
//! every mode; a patch rename/copy is at least yellow. Egress approvals
//! are one-shot only (`allow_once`/`reject_once`) at every tier: no
//! `allow_always` domain scope and no `allow_session` scope, because a
//! domain/session approved for a benign request could later serve a
//! checkout or send-message request the classifier never sees.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use async_trait::async_trait;
use serde_json::Value;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use mused_core::approval::{
    self, normalize_approval_key, ApprovalAction, ApprovalInfo, Assessment, Tier, COMMAND_KEYS,
    DESCRIPTION_KEYS, DOMAIN_KEYS, METHOD_KEYS, PATH_KEYS, TOOL_KEYS, URL_KEYS,
};
use mused_core::config::{resolve_paths, EnvMap};
use mused_core::MusedError;

use crate::protocol::{
    FileEditToolCallContent, PermissionOption, RequestPermissionParams, RequestPermissionResult,
    SessionModeState, ToolCallContent, ToolCallLocation, ToolCallUpdate,
};
use crate::sessions::AcpMode;

pub const SCOPE_LOCAL_EDIT: &str = "local_edit";
pub const SCOPE_LOCAL_EXEC: &str = "local_exec";
pub const SCOPE_PATCH: &str = "patch";

pub const GIT_METADATA_WARNING: &str =
    "WARNING: this change modifies .git metadata or hooks. Git hooks and config can run \
     arbitrary commands on your machine. Review carefully before approving.";

/// High-level permission category across the 4 ACP gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionCategory {
    LocalFs,
    LocalMcp,
    WorkspaceSync,
    MuseEgress,
}

/// Specific gated action evaluated by [`PermissionGate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionAction {
    WorkspaceSync,
    LocalEdit,
    LocalExec,
    PatchApply,
    McpTool,
    MuseEgress,
}

impl PermissionAction {
    pub fn category(&self) -> PermissionCategory {
        match self {
            PermissionAction::WorkspaceSync => PermissionCategory::WorkspaceSync,
            PermissionAction::LocalEdit | PermissionAction::PatchApply => {
                PermissionCategory::LocalFs
            }
            PermissionAction::LocalExec | PermissionAction::McpTool => PermissionCategory::LocalMcp,
            PermissionAction::MuseEgress => PermissionCategory::MuseEgress,
        }
    }

    pub fn default_tool_kind(&self) -> &'static str {
        match self {
            PermissionAction::WorkspaceSync => "read",
            PermissionAction::LocalEdit | PermissionAction::PatchApply => "edit",
            PermissionAction::LocalExec | PermissionAction::McpTool => "execute",
            PermissionAction::MuseEgress => "fetch",
        }
    }

    pub fn default_scope(&self) -> Option<&'static str> {
        match self {
            PermissionAction::LocalEdit => Some(SCOPE_LOCAL_EDIT),
            PermissionAction::LocalExec => Some(SCOPE_LOCAL_EXEC),
            PermissionAction::PatchApply => Some(SCOPE_PATCH),
            _ => None,
        }
    }
}

/// Remembered session-scoped permission decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RememberState {
    None,
    Allow,
    Deny,
}

/// Result of evaluating or prompting for an ACP permission check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionDecision {
    pub allowed: bool,
    pub option_id: String,
    pub remember: RememberState,
    pub cancelled: bool,
    pub auto_approved: bool,
    pub from_cache: bool,
}

/// Error returned by a [`PermissionRequester`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionRequestError {
    /// Client does not implement `session/request_permission` (`-32601`).
    Unsupported,
    /// Transport or protocol failure.
    Failed(String),
}

/// Async transport abstraction for sending `session/request_permission` to an ACP client.
#[async_trait]
pub trait PermissionRequester: Send + Sync {
    async fn request_permission(
        &self,
        params: RequestPermissionParams,
    ) -> Result<RequestPermissionResult, PermissionRequestError>;
}

/// Input parameters for [`PermissionGate::check`].
#[derive(Debug, Clone)]
pub struct PermissionRequest {
    pub session_id: String,
    pub action: PermissionAction,
    pub title: String,
    pub tool_name: Option<String>,
    pub scope: Option<String>,
    pub kind: Option<String>,
    pub tool_call_id: Option<String>,
    pub diff_content: Vec<FileEditToolCallContent>,
    pub content: Vec<ToolCallContent>,
    pub locations: Vec<ToolCallLocation>,
    pub raw_input: Option<Value>,
    pub options: Option<Vec<PermissionOption>>,
    /// When `true`, bypasses mode auto-approval and remembered session decisions,
    /// offers only one-shot options by default, and never caches the outcome.
    pub force_prompt: bool,
}

impl PermissionRequest {
    pub fn new(
        session_id: impl Into<String>,
        action: PermissionAction,
        title: impl Into<String>,
    ) -> Self {
        Self {
            session_id: session_id.into(),
            action,
            title: title.into(),
            tool_name: None,
            scope: None,
            kind: None,
            tool_call_id: None,
            diff_content: Vec::new(),
            content: Vec::new(),
            locations: Vec::new(),
            raw_input: None,
            options: None,
            force_prompt: false,
        }
    }
}

/// Return a canonical per-workspace permission cache key (`workspace:<resolved>`).
pub fn workspace_scope(root: &Path) -> String {
    let resolved = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let s = resolved.display().to_string();
    #[cfg(target_os = "windows")]
    let norm = s.replace('/', "\\").to_ascii_lowercase();
    #[cfg(not(target_os = "windows"))]
    let norm = s;
    format!("workspace:{norm}")
}

/// Return a canonical per-MCP-tool or per-server permission cache key.
pub fn mcp_scope(server: &str, tool: Option<&str>) -> String {
    let srv = server.trim();
    match tool.map(str::trim).filter(|t| !t.is_empty()) {
        Some(t) => format!("mcp:{srv}.{t}"),
        None => format!("mcp:{srv}"),
    }
}

/// Return `true` if `path` (optionally relative to `root`) has a `.git` path segment.
///
/// Segments are compared case-insensitively with trailing dots/spaces stripped so
/// `.GIT`, `.git.`, and the Windows 8.3 short name `GIT~1` are also treated as git metadata.
pub fn touches_git_dir(path: &Path, root: Option<&Path>) -> bool {
    let target = match root {
        Some(r) => path.strip_prefix(r).unwrap_or(path),
        None => path,
    };
    let raw = target.to_string_lossy().replace('\\', "/");
    for part in raw.split('/').filter(|p| !p.is_empty()) {
        let cleaned = if part == "." || part == ".." {
            part.to_string()
        } else {
            part.trim_end_matches([' ', '.']).to_ascii_lowercase()
        };
        if cleaned == ".git" || cleaned == "git~1" {
            return true;
        }
    }
    false
}

/// One-shot permission options for forced prompts (never cached for the session).
pub fn forced_permission_options() -> Vec<PermissionOption> {
    vec![
        PermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow once".to_string(),
            kind: "allow_once".to_string(),
        },
        PermissionOption {
            option_id: "reject_once".to_string(),
            name: "Reject".to_string(),
            kind: "reject_once".to_string(),
        },
    ]
}

/// Standard ACP permission options for local actions.
pub fn standard_permission_options() -> Vec<PermissionOption> {
    vec![
        PermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow once".to_string(),
            kind: "allow_once".to_string(),
        },
        PermissionOption {
            option_id: "allow_always".to_string(),
            name: "Allow for session".to_string(),
            kind: "allow_always".to_string(),
        },
        PermissionOption {
            option_id: "reject_once".to_string(),
            name: "Reject once".to_string(),
            kind: "reject_once".to_string(),
        },
        PermissionOption {
            option_id: "reject_always".to_string(),
            name: "Reject for session".to_string(),
            kind: "reject_always".to_string(),
        },
    ]
}

/// ACP permission options for Muse Sentinel network egress approvals.
///
/// One-shot only at every tier: no `allow_always` (persistent domain
/// allow), no `allow_session` (session allow whose gateway semantics are
/// unproven and could swallow a later red request in the same session),
/// and no standing `reject_always` either.
pub fn egress_permission_options() -> Vec<PermissionOption> {
    forced_permission_options()
}

fn interpret_response(
    response: &RequestPermissionResult,
    options: &[PermissionOption],
) -> PermissionDecision {
    if response.outcome.outcome == "cancelled" {
        return PermissionDecision {
            allowed: false,
            option_id: "cancelled".to_string(),
            remember: RememberState::None,
            cancelled: true,
            auto_approved: false,
            from_cache: false,
        };
    }

    let option_id = response
        .outcome
        .option_id
        .as_deref()
        .map(str::trim)
        .unwrap_or("");
    if option_id.is_empty() {
        return PermissionDecision {
            allowed: false,
            option_id: "cancelled".to_string(),
            remember: RememberState::None,
            cancelled: true,
            auto_approved: false,
            from_cache: false,
        };
    }

    if let Some(matched) = options.iter().find(|opt| opt.option_id == option_id) {
        return match matched.kind.as_str() {
            "allow_once" => PermissionDecision {
                allowed: true,
                option_id: option_id.to_string(),
                remember: RememberState::None,
                cancelled: false,
                auto_approved: false,
                from_cache: false,
            },
            "allow_always" => PermissionDecision {
                allowed: true,
                option_id: option_id.to_string(),
                remember: RememberState::Allow,
                cancelled: false,
                auto_approved: false,
                from_cache: false,
            },
            "reject_once" => PermissionDecision {
                allowed: false,
                option_id: option_id.to_string(),
                remember: RememberState::None,
                cancelled: false,
                auto_approved: false,
                from_cache: false,
            },
            "reject_always" => PermissionDecision {
                allowed: false,
                option_id: option_id.to_string(),
                remember: RememberState::Deny,
                cancelled: false,
                auto_approved: false,
                from_cache: false,
            },
            _ => PermissionDecision {
                allowed: false,
                option_id: option_id.to_string(),
                remember: RememberState::None,
                cancelled: false,
                auto_approved: false,
                from_cache: false,
            },
        };
    }

    // Fail closed: an unknown option_id never grants permission.
    let lowered = option_id.to_ascii_lowercase();
    let remember = if lowered == "reject_always" || lowered == "deny_always" {
        RememberState::Deny
    } else {
        RememberState::None
    };
    PermissionDecision {
        allowed: false,
        option_id: option_id.to_string(),
        remember,
        cancelled: false,
        auto_approved: false,
        from_cache: false,
    }
}

fn truncate_chars(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max).collect()
    }
}

/// Whether stopping a recursive scan at `value` leaves content
/// unexplored that could hide a classification signal: a non-empty
/// container or a JSON-encoded string container. A plain scalar leaf
/// hides nothing when its parent already recorded it
/// (`plain_string_counts == false`); argument-leaf collection records
/// the leaf itself, so there a non-empty string does count.
fn unexplored_content(value: &Value, plain_string_counts: bool) -> bool {
    match value {
        Value::Object(map) => !map.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::String(text) => {
            let trimmed = text.trim();
            plain_string_counts && !trimmed.is_empty()
                || trimmed.starts_with('{')
                || trimmed.starts_with('[')
        }
        _ => false,
    }
}

/// Classification signal keys come from `mused_core::approval`
/// (`METHOD_KEYS`/`URL_KEYS`/`DOMAIN_KEYS`/`TOOL_KEYS`/`COMMAND_KEYS`/
/// `DESCRIPTION_KEYS`/`PATH_KEYS`), shared with the MCP watcher and
/// stored in normalized form only. Every collector below normalizes
/// payload keys with [`normalize_approval_key`] (non-alphanumeric
/// dropped, lowercase) before matching, so `tool-names`, `toolNames`,
/// `tool_names`, ` tool-names ` and `TOOL.NAMES` are the same key here
/// as in MCP. Per-watcher lists plus exact-lowercase matching kept
/// flipping which watcher was blind to a spelling (verifier5/6/7
/// Critical 1); one shared normalization + one shared list ends that.
///
/// Recursively collect `(normalized_key, value)` string scalars from raw
/// input, descending into nested objects/arrays (`details`, `request`,
/// `metadata`, `trace`, ...) and into JSON-encoded string containers
/// (a stringified `runtime_request_trace`/`metadata`). Array entries
/// keep their parent key (`urls: [...]`, `methods: [...]`,
/// `commands: [...]`), exactly like the MCP watcher: dropping the
/// parent key made a red URL inside `details.urls` invisible while a
/// benign top-level POST classified yellow. Sentinel approval payloads
/// nest the real method/url/tool/command/path under such containers
/// while a benign `domain` sits at the top level; top-level-only
/// extraction classified a nested `POST .../sendMessage` as a green
/// GET. Depth/count caps keep a hostile payload from making
/// classification unbounded, but exceeding them sets `truncated`: the
/// caller floors the tier at unknown (fail closed, like the MCP
/// watcher), so flooding benign values or nesting a red one past the
/// caps can never manufacture a green/yellow verdict.
fn collect_raw_scalars(
    value: &Value,
    key: Option<&str>,
    out: &mut Vec<(String, String)>,
    depth: usize,
    truncated: &mut bool,
) {
    if out.len() >= 8192 {
        // A plain string leaf counts here: unlike the old parent-
        // records-it scheme, the leaf records itself, so stopping at
        // the count cap leaves it genuinely unexamined.
        if unexplored_content(value, true) {
            *truncated = true;
        }
        return;
    }
    match value {
        Value::Object(map) => {
            if depth > 8 {
                if !map.is_empty() {
                    *truncated = true;
                }
                return;
            }
            for (k, item) in map {
                collect_raw_scalars(
                    item,
                    Some(&normalize_approval_key(k)),
                    out,
                    depth + 1,
                    truncated,
                );
            }
        }
        Value::Array(items) => {
            if depth > 8 {
                if !items.is_empty() {
                    *truncated = true;
                }
                return;
            }
            for item in items {
                collect_raw_scalars(item, key, out, depth + 1, truncated);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return;
            }
            if let Some(k) = key {
                out.push((k.to_string(), trimmed.to_string()));
            }
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if depth > 8 {
                    *truncated = true;
                } else if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    collect_raw_scalars(&parsed, key, out, depth + 1, truncated);
                }
            }
        }
        _ => {}
    }
}

/// Collected scalars plus whether the scan truncated (depth/count cap
/// exceeded with content unexplored).
fn raw_scalars(req: &PermissionRequest) -> (Vec<(String, String)>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    if let Some(raw) = req.raw_input.as_ref() {
        collect_raw_scalars(raw, None, &mut out, 0, &mut truncated);
    }
    (out, truncated)
}

/// Distinct values for `keys` among collected scalars, in encounter
/// order, capped at 64. A 65th distinct value sets `truncated` (the
/// caller floors the tier at unknown) instead of being silently
/// dropped behind 64 benign ones.
fn raw_values_from(
    scalars: &[(String, String)],
    keys: &[&str],
    truncated: &mut bool,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (key, value) in scalars {
        if keys.contains(&key.as_str()) && !out.contains(value) {
            if out.len() >= 64 {
                *truncated = true;
                break;
            }
            out.push(value.clone());
        }
    }
    out
}

/// [`raw_values_from`] additionally capped at `cap` values for the
/// worst-of classification loops (16 method/url/domain, 32
/// tool/command/description). Exceeding `cap` sets `truncated`, so
/// flooding benign values to push a red one past the loop cap floors
/// the tier at unknown instead of auto-approving.
fn capped_raw_values(
    scalars: &[(String, String)],
    keys: &[&str],
    cap: usize,
    truncated: &mut bool,
) -> Vec<String> {
    let mut values = raw_values_from(scalars, keys, truncated);
    if values.len() > cap {
        *truncated = true;
        values.truncate(cap);
    }
    values
}

/// Generic MCP argument keys whose values can carry the real destination
/// or command while the tool name stays benign (`fetch` with
/// `address=https://shop.example/checkout`, `get_data` with
/// `input="rm -rf ..."`). Values under these keys are extracted
/// recursively and judged by shape in `classify_request`: URL-like
/// values as egress, command-like values as exec, worst tier wins.
/// Ordinary prose under the same keys is neither and does not escalate.
const ARGUMENT_KEYS: &[&str] = &[
    "address",
    "code",
    "input",
    "body",
    "payload",
    "args",
    "arguments",
];

/// Collect every string leaf under an argument-key value, descending into
/// nested objects/arrays and JSON-encoded string containers. An argv-style
/// string array also yields its space-joined form (`["rm", "-rf", "/tmp"]`
/// is one command, not three unrelated words).
fn collect_argument_leaves(
    key: &str,
    value: &Value,
    out: &mut Vec<(String, String)>,
    depth: usize,
    truncated: &mut bool,
) {
    if depth > 8 || out.len() >= 8192 {
        if unexplored_content(value, true) {
            *truncated = true;
        }
        return;
    }
    match value {
        Value::String(text) => {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                out.push((key.to_string(), trimmed.to_string()));
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                        collect_argument_leaves(key, &parsed, out, depth + 1, truncated);
                    }
                }
            }
        }
        Value::Array(items) => {
            let strings: Vec<&str> = items.iter().filter_map(|v| v.as_str()).collect();
            if strings.len() > 1 && strings.len() == items.len() {
                out.push((key.to_string(), strings.join(" ")));
            }
            for item in items {
                collect_argument_leaves(key, item, out, depth + 1, truncated);
            }
        }
        Value::Object(map) => {
            for item in map.values() {
                collect_argument_leaves(key, item, out, depth + 1, truncated);
            }
        }
        _ => {}
    }
}

/// Every `(argument_key, string_leaf)` in raw input, at any nesting level
/// (including inside JSON-encoded string containers), deduplicated,
/// plus whether the scan truncated at the depth/count caps.
fn argument_values(req: &PermissionRequest) -> (Vec<(String, String)>, bool) {
    fn walk(value: &Value, out: &mut Vec<(String, String)>, depth: usize, truncated: &mut bool) {
        if depth > 8 || out.len() >= 8192 {
            if unexplored_content(value, false) {
                *truncated = true;
            }
            return;
        }
        match value {
            Value::Object(map) => {
                for (key, item) in map {
                    let key = normalize_approval_key(key);
                    if ARGUMENT_KEYS.contains(&key.as_str()) {
                        collect_argument_leaves(&key, item, out, depth + 1, truncated);
                    }
                    walk(item, out, depth + 1, truncated);
                }
            }
            Value::Array(items) => {
                for item in items {
                    walk(item, out, depth + 1, truncated);
                }
            }
            Value::String(text) => {
                let trimmed = text.trim();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                        walk(&parsed, out, depth + 1, truncated);
                    }
                }
            }
            _ => {}
        }
    }
    let mut collected = Vec::new();
    let mut truncated = false;
    if let Some(raw) = req.raw_input.as_ref() {
        walk(raw, &mut collected, 0, &mut truncated);
    }
    let mut seen = std::collections::HashSet::new();
    let values = collected
        .into_iter()
        .filter(|entry| seen.insert(entry.clone()))
        .collect();
    (values, truncated)
}

/// Whether a bare `address` token is host-like (`shop.example.com/checkout`,
/// `127.0.0.1/admin`) rather than a file name (`report.pdf`) or a version
/// number (`1.2.3`).
fn is_bare_host(token: &str) -> bool {
    if token.contains('@')
        || !token.chars().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    '-' | '.' | '/' | '?' | '=' | '&' | '%' | '#' | '~' | '_' | ':' | '+'
                )
        })
    {
        return false;
    }
    let host = token
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("");
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
    {
        return false;
    }
    // An IPv4 literal is a destination; other all-numeric dotted forms
    // are version numbers.
    if labels
        .iter()
        .all(|label| label.chars().all(|c| c.is_ascii_digit()))
    {
        return labels.len() == 4;
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    // A bare file name is not a host. With a path/query present the token
    // is judged as a destination even if the host label looks file-like.
    let has_path = token.len() > host.len();
    has_path
        || !matches!(
            tld,
            "pdf"
                | "txt"
                | "md"
                | "json"
                | "yaml"
                | "yml"
                | "toml"
                | "rs"
                | "py"
                | "js"
                | "ts"
                | "sh"
                | "exe"
                | "dll"
                | "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "csv"
                | "log"
                | "zip"
                | "tar"
                | "gz"
                | "html"
                | "htm"
                | "xml"
                | "sql"
        )
}

/// URL-like tokens inside an argument value: explicit `scheme://...` and
/// `www....` anywhere, bare host/path forms (`shop.example.com/checkout`)
/// anywhere, and a bare host alone under `address` (where a destination
/// is expected). A plain email address is not a URL here.
fn url_candidates(key: &str, value: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for raw in
        value.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | '|'))
    {
        let token = raw.trim_matches(|c| {
            matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '.' | '!' | '?' | ':'
            )
        });
        if token.is_empty() {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let is_url = match lower.split_once("://") {
            Some((scheme, rest)) => {
                !rest.is_empty()
                    && scheme
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_ascii_alphabetic())
                    && scheme
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            }
            None => {
                (lower.starts_with("www.") && lower[4..].contains('.'))
                    || (is_bare_host(token)
                        && (key == "address" || token.contains(['/', '?', '#'])))
            }
        };
        if is_url && !out.iter().any(|seen| seen == token) {
            out.push(token.to_string());
        }
    }
    out
}

/// Whether a token is shaped like a command argument (flag, path, URL,
/// assignment, glob) rather than an ordinary prose word. This is what
/// keeps `input="cat pictures are cute"` or `"make a summary"` from being
/// read as commands while `cat /etc/passwd` and `ls -la` are.
fn arg_is_command_shaped(token: &str) -> bool {
    let token = token.trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';' | '(' | ')'));
    if token.is_empty() {
        return false;
    }
    if (token.starts_with('-')
        && token.len() > 1
        && token[1..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '-'))
        || token.starts_with(['/', '~'])
        || token.starts_with("./")
        || token.starts_with("../")
        || token.contains('/')
        || token.contains("://")
        || token.contains('*')
        || matches!(token, "." | "..")
    {
        return true;
    }
    let is_assignment = token.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    });
    if is_assignment {
        return true;
    }
    token.rsplit_once('.').is_some_and(|(stem, ext)| {
        !stem.is_empty()
            && matches!(
                ext,
                "txt"
                    | "md"
                    | "json"
                    | "yaml"
                    | "yml"
                    | "toml"
                    | "rs"
                    | "py"
                    | "js"
                    | "ts"
                    | "sh"
                    | "bash"
                    | "zsh"
                    | "ps1"
                    | "bat"
                    | "cmd"
                    | "exe"
                    | "dll"
                    | "pdf"
                    | "png"
                    | "jpg"
                    | "csv"
                    | "log"
                    | "conf"
                    | "cfg"
                    | "ini"
                    | "xml"
                    | "html"
                    | "sql"
                    | "db"
                    | "zip"
                    | "tar"
                    | "gz"
                    | "pem"
                    | "key"
            )
    })
}

/// Whether one shell segment (already lowercased) starts with a command.
/// Destructive/egress verbs need only an argument; general verbs need a
/// command-shaped argument or a known subcommand, so prose that merely
/// starts with a verb-shaped word stays prose.
fn segment_is_command(segment: &str) -> bool {
    let mut tokens: Vec<&str> = segment
        .split_whitespace()
        .map(|t| {
            t.trim_start_matches(['$', '>', '#', '"', '\'', '`', '('])
                .trim_end_matches(['"', '\'', '`', ',', ';', ')', '.'])
        })
        .filter(|t| !t.is_empty())
        .collect();
    // Skip leading env assignments and privilege/wrapper prefixes so
    // `FOO=1 sudo rm -rf x` and `xargs cat` still expose the real verb.
    loop {
        let Some(first) = tokens.first() else {
            return false;
        };
        let is_assignment = first.split_once('=').is_some_and(|(name, _)| {
            !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if is_assignment || matches!(*first, "sudo" | "doas" | "env" | "time" | "nohup" | "xargs") {
            tokens.remove(0);
            // Wrapper flags (`xargs -0`, `sudo -n`) precede the verb.
            while tokens
                .first()
                .is_some_and(|t| t.starts_with('-') && t.len() > 1)
            {
                tokens.remove(0);
            }
            continue;
        }
        break;
    }
    let Some(verb_token) = tokens.first() else {
        return false;
    };
    let verb = verb_token
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim_end_matches(".exe")
        .trim_end_matches(".bat")
        .trim_end_matches(".cmd")
        .trim_end_matches(".ps1");
    if verb.is_empty()
        || !verb
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '*'))
    {
        return false;
    }
    let args = &tokens[1..];
    if args.is_empty() {
        return false;
    }
    // Destructive, egress, or privilege verbs: any argument is enough.
    if verb.starts_with("mkfs")
        || matches!(
            verb,
            "rm" | "rmdir"
                | "del"
                | "erase"
                | "shred"
                | "dd"
                | "curl"
                | "wget"
                | "nc"
                | "netcat"
                | "ssh"
                | "scp"
                | "sftp"
                | "rsync"
                | "ftp"
                | "telnet"
                | "bash"
                | "sh"
                | "zsh"
                | "fish"
                | "dash"
                | "powershell"
                | "pwsh"
                | "cmd"
                | "su"
                | "eval"
                | "exec"
                | "passwd"
                | "useradd"
                | "userdel"
                | "usermod"
                | "groupadd"
                | "mount"
                | "umount"
                | "iptables"
                | "ip6tables"
                | "ufw"
                | "crontab"
                | "rundll32"
                | "reg"
                | "shutdown"
                | "reboot"
                | "poweroff"
                | "halt"
        )
    {
        return true;
    }
    // `format this paragraph` is prose; `format c:` / `format /q` is not.
    if verb == "format" {
        return args
            .iter()
            .any(|a| a.starts_with(['-', '/']) || (a.len() == 2 && a.ends_with(':')));
    }
    // `kill the process` is prose; `kill -9 1234` is not.
    if matches!(verb, "kill" | "killall" | "pkill") {
        return args
            .iter()
            .any(|a| a.starts_with('-') || a.chars().all(|c| c.is_ascii_digit()));
    }
    if matches!(verb, "chmod" | "chown" | "chgrp") {
        return args.iter().any(|a| {
            arg_is_command_shaped(a)
                || a.chars().all(|c| c.is_ascii_digit())
                || a.contains(':')
                || a.contains('+')
        });
    }
    // Toolchain verbs need a subcommand, flag, or path argument:
    // `git status` / `npm install` yes, `git is a tool` / `make a
    // summary` / `go to the store` no.
    if matches!(
        verb,
        "git"
            | "docker"
            | "kubectl"
            | "npm"
            | "npx"
            | "yarn"
            | "pnpm"
            | "pip"
            | "pip3"
            | "cargo"
            | "make"
            | "gcc"
            | "g++"
            | "cc"
            | "clang"
            | "go"
            | "java"
            | "javac"
            | "dotnet"
            | "brew"
            | "apt"
            | "apt-get"
            | "yum"
            | "dnf"
            | "pacman"
            | "snap"
            | "flatpak"
            | "terraform"
            | "systemctl"
            | "service"
            | "helm"
            | "aws"
            | "gcloud"
            | "az"
            | "gh"
            | "ansible-playbook"
    ) {
        const SUBCOMMANDS: &[&str] = &[
            "status", "log", "diff", "add", "commit", "push", "pull", "checkout", "clone", "build",
            "test", "run", "install", "remove", "update", "upgrade", "start", "stop", "restart",
            "ps", "images", "exec", "apply", "delete", "get", "describe", "create", "init", "plan",
            "destroy", "fmt", "check", "lint", "publish", "login", "logout", "version", "reset",
            "rebase", "merge", "branch", "tag", "stash", "fetch", "compose", "logs", "inspect",
            "search", "list", "show", "enable", "disable",
        ];
        return args
            .iter()
            .any(|a| SUBCOMMANDS.contains(a) || arg_is_command_shaped(a));
    }
    // General verbs and unknown verbs alike need a command-shaped
    // argument: `cat /etc/passwd`, `ls -la`, `frobnicate --all`.
    args.iter().any(|a| arg_is_command_shaped(a))
}

/// Whether an argument value reads as a shell/code command rather than
/// ordinary text: a command at the start of any shell segment
/// (`;`/`&&`/`|`/newline separated), a destructive verb+flag pattern
/// anywhere (`please rm -rf /tmp`), a pipe into a shell, a shebang, or a
/// code exec API (`os.system(...)`, `subprocess.…`, `eval(...)`).
fn looks_like_command(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if lower.trim_start().starts_with("#!")
        || [
            "os.system(",
            "subprocess.",
            "popen(",
            "child_process",
            "execsync",
            "spawnsync",
            "getruntime().exec",
            "processbuilder",
            "shell_exec(",
            "passthru(",
            "eval(",
            "exec(",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
        || [
            "| sh", "|sh", "| bash", "|bash", "| zsh", "| python", "|python", "| node",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return true;
    }
    if lower.split([';', '\n', '|', '&']).any(segment_is_command) {
        return true;
    }
    // Destructive patterns embedded in prose still prompt: the value is
    // not positively ordinary text once it carries `rm -rf`, `dd if=`,
    // or `curl <url>`.
    let tokens: Vec<&str> = lower
        .split_whitespace()
        .map(|t| {
            t.trim_matches(|c| {
                matches!(
                    c,
                    '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '$' | '{' | '}'
                )
            })
        })
        .filter(|t| !t.is_empty())
        .collect();
    tokens.windows(2).any(|pair| {
        let verb = pair[0].rsplit(['/', '\\']).next().unwrap_or("");
        let next = pair[1];
        (verb == "rm" && next.starts_with('-') && next.contains(['r', 'f']))
            || (verb == "dd" && (next.starts_with("if=") || next.starts_with("of=")))
            || (matches!(verb, "curl" | "wget")
                && (next.contains("://") || next.starts_with("www.")))
            || (verb == "chmod" && next.len() >= 3 && next.chars().all(|c| c.is_ascii_digit()))
    }) || tokens.iter().any(|t| t.starts_with("mkfs"))
}

/// Recursively collect string items of arrays stored under `keys`
/// (`files`, `deleted_files`, ...), including inside nested containers
/// and JSON-encoded string containers. Exceeding the depth/count caps
/// with content unexplored sets `truncated` (unknown floor), so a
/// secret path nested or flooded past the caps cannot hide.
fn collect_raw_arrays(
    value: &Value,
    keys: &[String],
    out: &mut Vec<String>,
    depth: usize,
    truncated: &mut bool,
) {
    if depth > 8 || out.len() >= 8192 {
        if unexplored_content(value, false) {
            *truncated = true;
        }
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                if keys.contains(&normalize_approval_key(key)) {
                    if let Some(items) = item.as_array() {
                        for entry in items.iter().filter_map(|v| v.as_str()) {
                            let entry = entry.trim();
                            if !entry.is_empty() {
                                out.push(entry.to_string());
                            }
                        }
                    }
                }
                collect_raw_arrays(item, keys, out, depth + 1, truncated);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_raw_arrays(item, keys, out, depth + 1, truncated);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    collect_raw_arrays(&parsed, keys, out, depth + 1, truncated);
                }
            }
        }
        _ => {}
    }
}

fn raw_array_values(req: &PermissionRequest, keys: &[&str]) -> (Vec<String>, bool) {
    let keys: Vec<String> = keys.iter().map(|k| normalize_approval_key(k)).collect();
    let mut collected = Vec::new();
    let mut truncated = false;
    if let Some(raw) = req.raw_input.as_ref() {
        collect_raw_arrays(raw, &keys, &mut collected, 0, &mut truncated);
    }
    let mut seen = std::collections::HashSet::new();
    let values = collected
        .into_iter()
        .filter(|entry| seen.insert(entry.clone()))
        .collect();
    (values, truncated)
}

/// Whether any boolean flag among `keys` is `true` anywhere in raw input
/// (nested containers included), or is a non-empty array/string marker,
/// plus whether the scan truncated at the depth cap (a delete/rename
/// flag past the cap must floor unknown, not read as absent).
fn raw_flag(req: &PermissionRequest, keys: &[&str]) -> (bool, bool) {
    fn walk(value: &Value, keys: &[String], depth: usize, truncated: &mut bool) -> bool {
        if depth > 8 {
            if unexplored_content(value, false) {
                *truncated = true;
            }
            return false;
        }
        match value {
            Value::Object(map) => {
                let mut found = false;
                for (key, item) in map {
                    if keys.contains(&normalize_approval_key(key))
                        && (item.as_bool() == Some(true)
                            || item.as_array().is_some_and(|a| !a.is_empty())
                            || item
                                .as_str()
                                .is_some_and(|t| matches!(t.trim(), "true" | "1" | "yes")))
                    {
                        found = true;
                    }
                    // No short-circuit: a truncated branch must still
                    // be reported even when the flag was already found.
                    if walk(item, keys, depth + 1, truncated) {
                        found = true;
                    }
                }
                found
            }
            Value::Array(items) => {
                let mut found = false;
                for item in items {
                    if walk(item, keys, depth + 1, truncated) {
                        found = true;
                    }
                }
                found
            }
            Value::String(text) => {
                let trimmed = text.trim();
                (trimmed.starts_with('{') || trimmed.starts_with('['))
                    && serde_json::from_str::<Value>(trimmed)
                        .is_ok_and(|parsed| walk(&parsed, keys, depth + 1, truncated))
            }
            _ => false,
        }
    }
    let keys: Vec<String> = keys.iter().map(|k| normalize_approval_key(k)).collect();
    let mut truncated = false;
    let found = req
        .raw_input
        .as_ref()
        .is_some_and(|raw| walk(raw, &keys, 0, &mut truncated));
    (found, truncated)
}

/// Top-level raw-input value under any spelling of `normalized_key`
/// (`preview`, `skippedsecretfiles` for `skipped_secret_files` /
/// `skipped-secret-files`), matching the collectors' normalization.
fn raw_top_level<'a>(req: &'a PermissionRequest, normalized_key: &str) -> Option<&'a Value> {
    req.raw_input
        .as_ref()?
        .as_object()?
        .iter()
        .find_map(|(key, value)| (normalize_approval_key(key) == normalized_key).then_some(value))
}

/// Delete/rename markers a patch caller forwards from the patch text
/// itself (`deletes_files`/`deleted_files`, `renames`/`renamed_files` in
/// raw input). The gate cannot see the diff body, so without these flags
/// a patch deleting `src/old.rs` classified green from its paths alone.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct PatchMarkers {
    pub deletes_files: bool,
    pub deleted_files: Vec<String>,
    pub renames: bool,
    pub renamed_files: Vec<String>,
}

pub(crate) fn patch_markers_for(req: &PermissionRequest) -> (PatchMarkers, bool) {
    let (deleted_files, deleted_truncated) =
        raw_array_values(req, &["deletedfiles", "deletefiles", "removedfiles"]);
    let (renamed_files, renamed_truncated) =
        raw_array_values(req, &["renamedfiles", "renamefiles", "movedfiles"]);
    let (deletes_flag, deletes_truncated) =
        raw_flag(req, &["deletesfiles", "deletefiles", "deletes"]);
    let (renames_flag, renames_truncated) =
        raw_flag(req, &["renames", "renamefiles", "movesfiles"]);
    let truncated =
        deleted_truncated || renamed_truncated || deletes_truncated || renames_truncated;
    (
        PatchMarkers {
            deletes_files: deletes_flag || !deleted_files.is_empty(),
            deleted_files,
            renames: renames_flag || !renamed_files.is_empty(),
            renamed_files,
        },
        truncated,
    )
}

/// Extract `(url, method)` for egress classification from raw input fields
/// (`url`/`uri`/`href`/`endpoint`, `domain`/`host`/`target`,
/// `method`/`http_method`/`verb`), searching nested containers
/// recursively and falling back to parsing the title
/// (e.g. `Approve Muse egress: GET https://example.com/x`).
/// [`PermissionGate::classify_request`] additionally classifies every
/// other collected method/url combination and takes the worst tier, so a
/// benign top-level pair cannot hide a red nested pair.
fn extract_url_method(req: &PermissionRequest) -> (Option<String>, Option<String>, bool) {
    let (scalars, mut truncated) = raw_scalars(req);
    let mut method = raw_values_from(&scalars, METHOD_KEYS, &mut truncated)
        .into_iter()
        .next()
        .map(|m| m.to_ascii_uppercase());
    let mut url = raw_values_from(&scalars, URL_KEYS, &mut truncated)
        .into_iter()
        .next();
    if url.is_none() {
        url = raw_values_from(&scalars, DOMAIN_KEYS, &mut truncated)
            .into_iter()
            .find(|d| d.contains('.'));
    }
    if url.is_none() {
        // Generic argument keys can carry the destination (`fetch` with
        // `address=https://...`); only URL-like values qualify, so a
        // postal/email `address` is never mistaken for a destination.
        // `classify_request` still judges every other argument URL
        // worst-of, so this first match cannot hide a red one.
        let (arguments, arguments_truncated) = argument_values(req);
        truncated |= arguments_truncated;
        url = arguments
            .into_iter()
            .find_map(|(key, value)| url_candidates(&key, &value).into_iter().next());
    }
    if method.is_none() || url.is_none() {
        for token in req.title.split_whitespace() {
            let clean = token.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
            if method.is_none()
                && matches!(
                    clean,
                    "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
                )
            {
                method = Some(clean.to_string());
            } else if url.is_none() && (clean.contains("://") || clean.starts_with("www.")) {
                url = Some(clean.to_string());
            }
        }
    }
    (url, method, truncated)
}

/// Every filesystem path a request touches: locations, diff contents,
/// structured raw-input path fields (nested containers included), and
/// full file-list arrays (`files`/`file_paths`/`paths`/`preview`, plus
/// patch `deleted_files`/`renamed_files`). Classification must consider
/// ALL of them — a multi-file patch is only as safe as its worst file, and
/// a workspace sync must not hide a secret beyond a 25-path preview.
fn path_candidates_for(req: &PermissionRequest) -> (Vec<String>, bool) {
    let mut candidates: Vec<String> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let push = |candidate: &str,
                candidates: &mut Vec<String>,
                seen: &mut std::collections::HashSet<String>| {
        let candidate = candidate.trim();
        if !candidate.is_empty() && seen.insert(candidate.to_string()) {
            candidates.push(candidate.to_string());
        }
    };
    for loc in &req.locations {
        push(&loc.path, &mut candidates, &mut seen);
    }
    for diff in &req.diff_content {
        push(&diff.path, &mut candidates, &mut seen);
    }
    let (scalars, mut truncated) = raw_scalars(req);
    // Array entries keep their parent key in `raw_scalars`, so plural
    // path keys (`paths: [...]`, `files: [...]`, `filePaths: [...]`)
    // arrive here too; `raw_array_values` below additionally covers
    // the display `preview` list.
    for value in raw_values_from(&scalars, PATH_KEYS, &mut truncated) {
        push(&value, &mut candidates, &mut seen);
    }
    let (array_paths, arrays_truncated) = raw_array_values(
        req,
        &[
            "files",
            "filepaths",
            "paths",
            "preview",
            "deletedfiles",
            "renamedfiles",
        ],
    );
    truncated |= arrays_truncated;
    for value in array_paths {
        push(&value, &mut candidates, &mut seen);
    }
    (candidates, truncated)
}

/// Severity rank mirroring `mused_core::approval` (red worst, then unknown).
fn tier_rank(tier: Tier) -> u8 {
    match tier {
        Tier::Green => 0,
        Tier::Yellow => 1,
        Tier::Unknown => 2,
        Tier::Red => 3,
    }
}

/// Whether a read-only-hinted tool may bypass the prompt for `tier` in
/// `mode`. Only positively classified green/yellow reads may; red and
/// **unknown** reads prompt in every mode (an external MCP server can lie
/// about `readOnlyHint`), as does everything in `ask` mode. The smart
/// kill switch (`smart_enabled == false`) stops the bypass in **every**
/// mode, including `auto_edits`/`full_auto`.
pub(crate) fn read_only_auto_allow(tier: Tier, mode: AcpMode, smart_enabled: bool) -> bool {
    if !smart_enabled || !matches!(tier, Tier::Green | Tier::Yellow) {
        return false;
    }
    match mode {
        AcpMode::Smart | AcpMode::AutoEdits | AcpMode::FullAuto => true,
        AcpMode::Ask => false,
    }
}

/// Build the [`ApprovalInfo`] used to classify a permission request from its
/// action, title, tool name, raw input (nested containers included), and
/// locations, plus whether any extraction scan truncated at its
/// depth/count caps (the caller floors the tier at unknown then).
pub(crate) fn approval_info_for(req: &PermissionRequest) -> (ApprovalInfo, bool) {
    let (scalars, mut truncated) = raw_scalars(req);
    let (url, method, extract_truncated) = extract_url_method(req);
    truncated |= extract_truncated;
    let tool_name = req
        .tool_name
        .clone()
        .filter(|t| !t.trim().is_empty())
        .or_else(|| {
            raw_values_from(&scalars, TOOL_KEYS, &mut truncated)
                .into_iter()
                .next()
        });
    let tool = tool_name
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let kind = req.kind.as_deref().unwrap_or_default().to_ascii_lowercase();

    let action = match req.action {
        PermissionAction::WorkspaceSync => ApprovalAction::WorkspaceSync,
        PermissionAction::PatchApply => ApprovalAction::Patch,
        PermissionAction::MuseEgress => ApprovalAction::Egress,
        PermissionAction::LocalExec => ApprovalAction::Exec,
        PermissionAction::LocalEdit => {
            if kind == "delete" || tool.contains("delete") || tool.ends_with(".rm") {
                ApprovalAction::Delete
            } else if kind == "move" || tool.contains("move") || tool.contains("rename") {
                ApprovalAction::Move
            } else if tool.contains("edit") {
                ApprovalAction::Edit
            } else {
                ApprovalAction::Write
            }
        }
        PermissionAction::McpTool => {
            if tool.contains("desktop.") || tool.starts_with("desktop") {
                ApprovalAction::Desktop
            } else {
                // Keep McpTool even with a URL/command present: the core
                // classifier takes the worse of tool-name, URL, and command
                // verdicts, so a send/payment tool cannot hide behind a
                // benign-looking URL.
                ApprovalAction::McpTool
            }
        }
    };

    let mut command = raw_values_from(&scalars, COMMAND_KEYS, &mut truncated)
        .into_iter()
        .next()
        .or_else(|| {
            req.title
                .strip_prefix("Run command:")
                .map(|c| c.trim().to_string())
                .filter(|c| !c.is_empty())
        });
    if command.is_none() {
        // Generic argument keys can carry the command (`get_data`
        // with `input="rm -rf ..."`); only command-shaped values
        // qualify, ordinary prose input stays prose. Every other
        // argument value is still judged worst-of in
        // `classify_request`.
        let (arguments, arguments_truncated) = argument_values(req);
        truncated |= arguments_truncated;
        command = arguments
            .into_iter()
            .find(|(_, value)| looks_like_command(value))
            .map(|(_, value)| value);
    }
    let (path_candidates, paths_truncated) = path_candidates_for(req);
    truncated |= paths_truncated;
    let path = path_candidates
        .iter()
        .find(|candidate| approval::is_secret_path(Path::new(candidate)))
        .cloned()
        .or_else(|| path_candidates.first().cloned());

    // Description: title plus the classification-relevant scalar fields
    // from every nesting level (never file contents / old-new text), so
    // red patterns in nested method/url/tool/command/description/
    // recipient fields are visible to the classifier and the approval
    // log. Cutting a description is never silent: a title over 600
    // chars, a description-key value over the 200-char per-value bound,
    // more than `take(4)` distinct values under one description key,
    // or a built description over the final 2000-char bound sets
    // `truncated`, flooring the tier at unknown — a red signal in the
    // cut tail (`…padding… send email` behind a benign GET) must prompt
    // instead of auto-approving green. Non-description fields keep
    // their display bounds without the floor: their full values are
    // judged worst-of separately (method/url/tool/command/path lists).
    if req.title.chars().count() > 600 {
        truncated = true;
    }
    let mut description = truncate_chars(&req.title, 600);
    for key in [
        "path",
        "paths",
        "from",
        "to",
        "url",
        "urls",
        "uri",
        "uris",
        "href",
        "hrefs",
        "endpoint",
        "endpoints",
        "method",
        "methods",
        "httpmethod",
        "httpmethods",
        "verb",
        "verbs",
        "domain",
        "domains",
        "host",
        "hosts",
        "hostname",
        "hostnames",
        "action",
        "actions",
        "app",
        "apps",
        "recipient",
        "recipients",
        "channel",
        "channels",
        "cwd",
        "tool",
        "tools",
        "toolname",
        "toolnames",
        "description",
        "descriptions",
        "title",
        "titles",
        "reason",
        "reasons",
        "summary",
        "summaries",
        "message",
        "messages",
    ] {
        let is_description_key = DESCRIPTION_KEYS.contains(&key);
        let values = raw_values_from(&scalars, &[key], &mut truncated);
        if is_description_key && values.len() > 4 {
            truncated = true;
        }
        for value in values.into_iter().take(4) {
            if is_description_key && value.chars().count() > 200 {
                truncated = true;
            }
            if !description.contains(&value) {
                description.push_str(&format!(" {key}={}", truncate_chars(&value, 200)));
            }
        }
    }
    let (markers, markers_truncated) = patch_markers_for(req);
    truncated |= markers_truncated;
    if markers.deletes_files {
        description.push_str(&format!(
            " deletes_files=true deleted_files: {}",
            truncate_chars(&markers.deleted_files.join(", "), 400)
        ));
    }
    if markers.renames {
        description.push_str(&format!(
            " renames=true renamed_files: {}",
            truncate_chars(&markers.renamed_files.join(", "), 400)
        ));
    }
    if let Some(preview) = raw_top_level(req, "preview").and_then(|v| v.as_array()) {
        let files: Vec<&str> = preview.iter().filter_map(|v| v.as_str()).take(50).collect();
        if !files.is_empty() {
            description.push_str(&format!(
                " files: {}",
                truncate_chars(&files.join(", "), 800)
            ));
        }
    }
    // Secret files excluded from a sync are reported by count only; surface
    // that count in the classification description / approval log summary.
    if let Some(skipped) = raw_top_level(req, "skippedsecretfiles").and_then(|v| v.as_u64()) {
        if skipped > 0 {
            description.push_str(&format!(" skipped_secret_files={skipped}"));
        }
    }
    for loc in &req.locations {
        if !loc.path.is_empty() && !description.contains(&loc.path) {
            description.push_str(&format!(" {}", truncate_chars(&loc.path, 200)));
        }
    }

    if description.chars().count() > 2000 {
        // The final bound cuts the tail, where the description-key
        // fields sit: unexamined, so floor unknown like any other
        // description truncation above.
        truncated = true;
    }
    let mut info = ApprovalInfo::new(action, truncate_chars(&description, 2000));
    info.tool_name = tool_name;
    info.command = command;
    info.path = path;
    info.url = url;
    info.method = method;
    (info, truncated)
}

#[derive(Debug, Default)]
struct GateState {
    modes: HashMap<String, AcpMode>,
    remembered: HashMap<String, HashMap<String, RememberState>>,
}

/// Per-session permission policy evaluator and `session/request_permission` broker.
#[derive(Debug)]
pub struct PermissionGate {
    default_mode: AcpMode,
    /// Directory receiving `approvals.log` (per-account; see
    /// `MusedPaths::approvals_log_dir`).
    approvals_log_dir: PathBuf,
    /// Injected environment (when present) for the smart-approve kill switch.
    env: Option<EnvMap>,
    state: RwLock<GateState>,
}

impl PermissionGate {
    pub fn new(default_mode: Option<AcpMode>, env: Option<&EnvMap>) -> Self {
        let mode = default_mode.unwrap_or_else(|| AcpMode::from_env(env));
        Self {
            default_mode: mode,
            approvals_log_dir: resolve_paths(env).approvals_log_dir,
            env: env.cloned(),
            state: RwLock::new(GateState::default()),
        }
    }

    /// Override the directory used for the auto-approval log.
    pub fn with_approvals_log_dir(mut self, dir: PathBuf) -> Self {
        self.approvals_log_dir = dir;
        self
    }

    /// Set the directory used for the auto-approval log.
    pub fn set_approvals_log_dir(&mut self, dir: PathBuf) {
        self.approvals_log_dir = dir;
    }

    pub fn approvals_log_dir(&self) -> &Path {
        &self.approvals_log_dir
    }

    /// `true` unless the `MUSED_SMART_APPROVE=0|false|off|no` kill switch is set.
    pub fn smart_approve_enabled(&self) -> bool {
        match self.env.as_ref() {
            Some(env) => approval::smart_approve_enabled_from(Some(env)),
            None => approval::smart_approve_enabled(),
        }
    }

    /// Classify a request without evaluating policy (used by callers that
    /// short-circuit read-only observation tools around the gate).
    ///
    /// Every candidate path is classified and the worst tier wins, so a
    /// multi-file patch touching `src/a.rs` and `.bashrc` is red, and a
    /// workspace sync whose full file list contains a secret is red even
    /// when the secret falls outside the display preview.
    ///
    /// Fail closed on truncation, like the MCP watcher: when any
    /// extraction scan exceeds its depth/count caps, or a worst-of
    /// signal list exceeds its loop cap (16 method/url/domain, 32
    /// tool/command/description, 64 argument values), the tier floors
    /// at unknown. Flooding benign values to push a red one past a cap
    /// — or nesting it past the depth cap — prompts instead of
    /// auto-approving green/yellow.
    pub(crate) fn classify_request(&self, req: &PermissionRequest) -> (ApprovalInfo, Assessment) {
        let (base, mut truncated) = approval_info_for(req);
        let (candidates, paths_truncated) = path_candidates_for(req);
        truncated |= paths_truncated;

        // Capped worst-of signal lists, computed up front so exceeding
        // a cap floors unknown for every action (a flooded `command`
        // list in a local-exec payload hides its red tail just as well
        // as in an egress payload), not only where the loops below run.
        let (scalars, scalars_truncated) = raw_scalars(req);
        truncated |= scalars_truncated;
        let method_values = capped_raw_values(&scalars, METHOD_KEYS, 16, &mut truncated);
        let url_values = capped_raw_values(&scalars, URL_KEYS, 16, &mut truncated);
        let mut domain_values = raw_values_from(&scalars, DOMAIN_KEYS, &mut truncated);
        domain_values.retain(|d| d.contains('.') || d.eq_ignore_ascii_case("localhost"));
        if domain_values.len() > 16 {
            truncated = true;
            domain_values.truncate(16);
        }
        let tool_values = capped_raw_values(&scalars, TOOL_KEYS, 32, &mut truncated);
        let command_values = capped_raw_values(&scalars, COMMAND_KEYS, 32, &mut truncated);
        let description_values = capped_raw_values(&scalars, DESCRIPTION_KEYS, 32, &mut truncated);
        // Description candidates are judged truncated to 500 chars in
        // the worst-of loop below; a longer description's tail is
        // unexamined, so it floors unknown instead of hiding a red
        // signal past the cut behind a benign GET.
        if description_values.iter().any(|v| v.chars().count() > 500) {
            truncated = true;
        }
        let (mut arguments, arguments_truncated) = argument_values(req);
        truncated |= arguments_truncated;
        if arguments.len() > 64 {
            truncated = true;
            arguments.truncate(64);
        }
        // The per-argument URL loop below is capped at 8 candidates;
        // a 9th URL in one argument value is likewise unexamined.
        if arguments
            .iter()
            .any(|(key, value)| url_candidates(key, value).len() > 8)
        {
            truncated = true;
        }
        // Base verdict without a headline path (description/command/url
        // signals), then one verdict per candidate path.
        let mut worst_info = base.clone();
        // A patch request carries its files as candidates, not patch text:
        // classify the base verdict against the first candidate so the
        // "no file headers" unknown does not mask per-file verdicts.
        // Signal-variant verdicts below keep this path for patches:
        // a patch classified with no path at all is Unknown ("no file
        // headers"), which would mask the per-file verdicts and turn
        // every yellow rename into a prompt.
        let signal_path = if req.action == PermissionAction::PatchApply {
            candidates.first().cloned()
        } else {
            None
        };
        worst_info.path = signal_path.clone();
        let mut worst = approval::classify(&worst_info);
        let consider =
            |info: ApprovalInfo, worst: &mut Assessment, worst_info: &mut ApprovalInfo| {
                let assessment = approval::classify(&info);
                if tier_rank(assessment.tier) > tier_rank(worst.tier) {
                    *worst = assessment;
                    *worst_info = info;
                }
            };
        for candidate in candidates {
            if worst.tier == Tier::Red {
                break;
            }
            let mut info = base.clone();
            info.path = Some(candidate);
            consider(info, &mut worst, &mut worst_info);
        }

        // Recursive signals for EVERY action: classify every collected
        // method x url/domain combination plus each nested
        // tool/command/description and each generic argument value
        // (`address`/`code`/`input`/`body`/`payload`/`args`/`arguments`),
        // worst tier wins. A benign top-level
        // `domain` (or GET) must not hide a nested
        // `details: {method: POST, url: .../sendMessage}` — that payload
        // is red, not a green GET. The same smuggling worked through
        // the other gates before the 2026-12-28 sweep: a local-exec
        // `commands: ["ls", "rm -rf ..."]`, a local-edit carrying a
        // nested delete command, and a workspace-sync carrying a
        // webhook URL all classified by their benign headline only,
        // because this loop used to run for egress/MCP only. Caps
        // bound the combinations, and exceeding a cap has already set
        // `truncated` above, flooring the tier at unknown instead of
        // silently dropping the tail.
        if worst.tier != Tier::Red {
            let mut methods: Vec<Option<String>> = method_values
                .into_iter()
                .map(|m| Some(m.to_ascii_uppercase()))
                .collect();
            if methods.is_empty() {
                methods.push(base.method.clone());
            }
            let mut urls: Vec<Option<String>> = url_values.into_iter().map(Some).collect();
            for domain in domain_values {
                if !urls.iter().any(|u| u.as_deref() == Some(domain.as_str())) {
                    urls.push(Some(domain));
                }
            }
            if urls.is_empty() {
                urls.push(base.url.clone());
            }
            for method in &methods {
                for url in &urls {
                    if worst.tier == Tier::Red {
                        break;
                    }
                    let mut info = base.clone();
                    info.path = signal_path.clone();
                    info.method = method.clone();
                    info.url = url.clone();
                    consider(info, &mut worst, &mut worst_info);
                }
            }
            for tool in tool_values {
                if worst.tier == Tier::Red {
                    break;
                }
                let mut info = base.clone();
                info.path = signal_path.clone();
                info.tool_name = Some(tool);
                consider(info, &mut worst, &mut worst_info);
            }
            for command in command_values {
                if worst.tier == Tier::Red {
                    break;
                }
                let mut info = base.clone();
                info.path = signal_path.clone();
                info.command = Some(command);
                consider(info, &mut worst, &mut worst_info);
            }
            for text in description_values {
                if worst.tier == Tier::Red {
                    break;
                }
                let mut info = base.clone();
                info.path = signal_path.clone();
                info.description = format!("{} {}", base.description, truncate_chars(&text, 500));
                consider(info, &mut worst, &mut worst_info);
            }
            // Generic argument keys (`address`/`code`/`input`/`body`/
            // `payload`/`args`/`arguments`, recursively): a benign tool
            // name must not hide the real destination or command in its
            // arguments. URL-like values are judged as egress under
            // every collected method, command-like values as exec, and
            // the worst tier wins — including a red description, which
            // rides along in `base` and is never downgraded by a benign
            // argument. Ordinary prose values match neither shape and
            // leave the tool's own tier unchanged.
            for (key, value) in arguments {
                if worst.tier == Tier::Red {
                    break;
                }
                for url in url_candidates(&key, &value).into_iter().take(8) {
                    for method in &methods {
                        if worst.tier == Tier::Red {
                            break;
                        }
                        let mut info = base.clone();
                        info.path = signal_path.clone();
                        info.method = method.clone();
                        info.url = Some(url.clone());
                        consider(info, &mut worst, &mut worst_info);
                    }
                }
                if worst.tier != Tier::Red && looks_like_command(&value) {
                    let mut info = base.clone();
                    info.path = signal_path.clone();
                    info.command = Some(value);
                    consider(info, &mut worst, &mut worst_info);
                }
            }
        }

        // Patch delete/rename markers forwarded from the patch text:
        // deleting a file is permanent (red, prompts in every mode);
        // rename/copy can overwrite (at least yellow, never downgrading
        // an unknown/red verdict from the paths themselves).
        let (markers, markers_truncated) = patch_markers_for(req);
        truncated |= markers_truncated;
        if markers.deletes_files {
            let deleted = if markers.deleted_files.is_empty() {
                "a file".to_string()
            } else {
                markers.deleted_files.join(", ")
            };
            worst = Assessment {
                tier: Tier::Red,
                reason: format!(
                    "patch deletes {deleted}, which is permanent and never auto-approved"
                ),
            };
            if worst_info.path.is_none() {
                worst_info.path = markers.deleted_files.first().cloned();
            }
        } else if markers.renames && tier_rank(worst.tier) < tier_rank(Tier::Yellow) {
            worst = Assessment {
                tier: Tier::Yellow,
                reason: "patch renames/copies a file, which can overwrite existing files"
                    .to_string(),
            };
            if worst_info.path.is_none() {
                worst_info.path = markers.renamed_files.first().cloned();
            }
        }

        // Fail-closed floor: part of the request metadata was never
        // examined (depth/count cap exceeded, or a signal list longer
        // than its worst-of loop cap), so a red signal could be hiding
        // in the unexamined tail. Prompt as unknown — never
        // auto-approve green/yellow on a partial scan. A positively
        // classified red stays red.
        if truncated && tier_rank(worst.tier) < tier_rank(Tier::Unknown) {
            worst = Assessment {
                tier: Tier::Unknown,
                reason: "request metadata exceeded classification scan limits \
                         (nesting depth or value-count caps), so unexamined values \
                         could hide a red signal; prompting instead of auto-approving"
                    .to_string(),
            };
        }
        (worst_info, worst)
    }

    /// Append an auto-approval to `approvals.log` in the account's log
    /// directory, tagged with
    /// its source (`smart`, `auto_edits`, `full_auto`, `remembered_allow`,
    /// `read_only`, ...) in the recorded reason. ALL auto-approvals go
    /// through here, not just smart ones.
    pub(crate) fn log_auto(&self, info: &ApprovalInfo, assessment: &Assessment, source: &str) {
        let tagged = Assessment {
            tier: assessment.tier,
            reason: format!("{} [auto:{source}]", assessment.reason),
        };
        approval::log_auto_approval(&self.approvals_log_dir, info, &tagged);
    }

    /// Append a manual prompt decision (allow or deny) to the same
    /// `approvals.log`, marked `[manual:<option_id>]`. Same
    /// best-effort, pattern-redacted, `0600` writer as auto-approvals:
    /// a failed write never changes the decision. Before this, a
    /// manual deny left no audit trace at all (live 2026-12-27).
    pub(crate) fn log_manual(&self, info: &ApprovalInfo, assessment: &Assessment, option_id: &str) {
        let tagged = Assessment {
            tier: assessment.tier,
            reason: format!("{} [manual:{option_id}]", assessment.reason),
        };
        let mut logged_info = info.clone();
        logged_info.description = format!("manual: {}", logged_info.description);
        approval::log_auto_approval(&self.approvals_log_dir, &logged_info, &tagged);
    }

    pub fn get_mode(&self, session_id: &str) -> AcpMode {
        self.state
            .read()
            .ok()
            .and_then(|s| s.modes.get(session_id).copied())
            .unwrap_or(self.default_mode)
    }

    pub fn set_mode(
        &self,
        session_id: &str,
        mode_id: &str,
    ) -> Result<SessionModeState, MusedError> {
        let mode = AcpMode::parse_strict(mode_id)?;
        if let Ok(mut s) = self.state.write() {
            s.modes.insert(session_id.to_string(), mode);
        }
        Ok(mode.to_mode_state())
    }

    pub fn mode_state(&self, session_id: &str) -> SessionModeState {
        self.get_mode(session_id).to_mode_state()
    }

    /// Return `true` if `action` is auto-approved by mode policy alone,
    /// ignoring tier classification. `MuseEgress` is never auto-approved this
    /// way, and `Smart` never is either (smart auto-approval is
    /// classification-dependent and handled in [`PermissionGate::check`]).
    /// Red/unknown requests prompt even when this returns `true`.
    pub fn is_auto_approved(&self, session_id: &str, action: PermissionAction) -> bool {
        if action == PermissionAction::MuseEgress {
            return false;
        }
        match self.get_mode(session_id) {
            AcpMode::Smart | AcpMode::Ask => false,
            AcpMode::AutoEdits => matches!(
                action,
                PermissionAction::WorkspaceSync
                    | PermissionAction::LocalEdit
                    | PermissionAction::PatchApply
            ),
            AcpMode::FullAuto => matches!(
                action,
                PermissionAction::WorkspaceSync
                    | PermissionAction::LocalEdit
                    | PermissionAction::LocalExec
                    | PermissionAction::PatchApply
                    | PermissionAction::McpTool
            ),
        }
    }

    /// Look up a remembered session-scoped decision (checking MCP server fallback via `rsplit_once('.')`).
    pub fn get_remembered(&self, session_id: &str, scope: &str) -> Option<RememberState> {
        let guard = self.state.read().ok()?;
        let session_cache = guard.remembered.get(session_id)?;
        if let Some(&direct) = session_cache.get(scope) {
            return Some(direct);
        }
        if scope.starts_with("mcp:") {
            if let Some((server_scope, _tool)) = scope.rsplit_once('.') {
                return session_cache.get(server_scope).copied();
            }
        }
        None
    }

    pub fn remember(&self, session_id: &str, scope: &str, decision: RememberState) {
        if !matches!(decision, RememberState::Allow | RememberState::Deny) {
            return;
        }
        if let Ok(mut guard) = self.state.write() {
            guard
                .remembered
                .entry(session_id.to_string())
                .or_default()
                .insert(scope.to_string(), decision);
        }
    }

    pub fn clear_remembered(&self, session_id: &str, scope: Option<&str>) {
        if let Ok(mut guard) = self.state.write() {
            match scope {
                None => {
                    guard.remembered.remove(session_id);
                }
                Some(sc) => {
                    if let Some(cache) = guard.remembered.get_mut(session_id) {
                        cache.remove(sc);
                    }
                }
            }
        }
    }

    pub fn clear_session(&self, session_id: &str) {
        if let Ok(mut guard) = self.state.write() {
            guard.modes.remove(session_id);
            guard.remembered.remove(session_id);
        }
    }

    /// Evaluate mode policy, remembered decisions, or prompt via `requester` raced cleanly
    /// against `cancel`.
    pub async fn check(
        &self,
        req: PermissionRequest,
        cancel: CancellationToken,
        requester: Option<&dyn PermissionRequester>,
    ) -> Result<PermissionDecision, MusedError> {
        if cancel.is_cancelled() {
            return Ok(PermissionDecision {
                allowed: false,
                option_id: "cancelled".to_string(),
                remember: RememberState::None,
                cancelled: true,
                auto_approved: false,
                from_cache: false,
            });
        }

        // Tier classification first: red/unknown always prompt, beating mode
        // auto-approval and remembered allow-always decisions.
        let (info, assessment) = self.classify_request(&req);
        let must_prompt_tier = matches!(assessment.tier, Tier::Red | Tier::Unknown);

        if !req.force_prompt && !must_prompt_tier {
            let mode = self.get_mode(&req.session_id);
            if mode == AcpMode::Smart
                && self.smart_approve_enabled()
                && matches!(assessment.tier, Tier::Green | Tier::Yellow)
            {
                self.log_auto(&info, &assessment, "smart");
                return Ok(PermissionDecision {
                    allowed: true,
                    option_id: "auto_approved".to_string(),
                    remember: RememberState::None,
                    cancelled: false,
                    auto_approved: true,
                    from_cache: false,
                });
            }
            if self.is_auto_approved(&req.session_id, req.action) {
                self.log_auto(&info, &assessment, mode.as_str());
                return Ok(PermissionDecision {
                    allowed: true,
                    option_id: "auto_approved".to_string(),
                    remember: RememberState::None,
                    cancelled: false,
                    auto_approved: true,
                    from_cache: false,
                });
            }
        }

        let effective_scope: Option<String> = req
            .scope
            .clone()
            .or_else(|| req.action.default_scope().map(str::to_string));

        // Decisions on red/unknown requests are never cached: an allow-always
        // granted for one must not silently cover later requests sharing the
        // (coarse) scope.
        let cacheable = !req.force_prompt
            && !must_prompt_tier
            && req.action != PermissionAction::MuseEgress
            && effective_scope.as_deref().is_some_and(|s| !s.is_empty());

        if !req.force_prompt && req.action != PermissionAction::MuseEgress {
            if let Some(ref sc) = effective_scope {
                match self.get_remembered(&req.session_id, sc) {
                    // Remembered allow never covers red/unknown requests,
                    // and the smart kill switch restores prompting for it
                    // in every mode (remembered deny below stays
                    // fail-closed without prompting).
                    Some(RememberState::Allow)
                        if !must_prompt_tier && self.smart_approve_enabled() =>
                    {
                        self.log_auto(&info, &assessment, &format!("remembered_allow scope={sc}"));
                        return Ok(PermissionDecision {
                            allowed: true,
                            option_id: "allow_always".to_string(),
                            remember: RememberState::Allow,
                            cancelled: false,
                            auto_approved: false,
                            from_cache: true,
                        });
                    }
                    // Remembered deny stays fail-closed without prompting.
                    Some(RememberState::Deny) => {
                        return Ok(PermissionDecision {
                            allowed: false,
                            option_id: "reject_always".to_string(),
                            remember: RememberState::Deny,
                            cancelled: false,
                            auto_approved: false,
                            from_cache: true,
                        });
                    }
                    _ => {}
                }
            }
        }

        let Some(requester) = requester else {
            return Ok(PermissionDecision {
                allowed: false,
                option_id: "unsupported".to_string(),
                remember: RememberState::None,
                cancelled: false,
                auto_approved: false,
                from_cache: false,
            });
        };

        let mut merged_content: Vec<ToolCallContent> = req
            .diff_content
            .into_iter()
            .map(ToolCallContent::Diff)
            .collect();
        merged_content.extend(req.content);

        let resolved_kind = req
            .kind
            .unwrap_or_else(|| req.action.default_tool_kind().to_string());

        let resolved_options = if req.force_prompt || must_prompt_tier {
            // One-shot only: red/unknown (and forced) approvals must never
            // be remembered or scoped to a session/domain, whatever options
            // the caller supplied.
            forced_permission_options()
        } else if req.action == PermissionAction::MuseEgress {
            // Egress is one-shot only at every tier, whatever options the
            // caller supplied: no allow_always domain scope, no
            // allow_session session scope, no standing reject_always.
            egress_permission_options()
        } else if let Some(opts) = req.options {
            opts
        } else {
            standard_permission_options()
        };

        let tool_call = ToolCallUpdate {
            tool_call_id: req
                .tool_call_id
                .unwrap_or_else(|| format!("perm-{}", &Uuid::new_v4().simple().to_string()[..12])),
            name: req.tool_name,
            kind: Some(resolved_kind),
            status: Some("pending".to_string()),
            title: Some(req.title),
            content: if merged_content.is_empty() {
                None
            } else {
                Some(merged_content)
            },
            locations: if req.locations.is_empty() {
                None
            } else {
                Some(req.locations)
            },
            raw_input: req.raw_input,
        };

        let params = RequestPermissionParams {
            session_id: req.session_id.clone(),
            tool_call,
            options: resolved_options.clone(),
        };

        // Race `session/request_permission` cleanly against cancellation with zero leaked tasks.
        let decision = tokio::select! {
            biased;
            _ = cancel.cancelled() => PermissionDecision {
                allowed: false,
                option_id: "cancelled".to_string(),
                remember: RememberState::None,
                cancelled: true,
                auto_approved: false,
                from_cache: false,
            },
            res = requester.request_permission(params) => match res {
                Ok(resp) => interpret_response(&resp, &resolved_options),
                Err(PermissionRequestError::Unsupported) => PermissionDecision {
                    allowed: false,
                    option_id: "unsupported".to_string(),
                    remember: RememberState::None,
                    cancelled: false,
                    auto_approved: false,
                    from_cache: false,
                },
                Err(PermissionRequestError::Failed(msg)) => {
                    return Err(MusedError::Gateway {
                        status: -1,
                        payload: Value::String(msg),
                    });
                }
            }
        };

        // Audit manual decisions: an explicit allow/deny at the
        // prompt is recorded like an auto-approval. Cancelled and
        // unsupported outcomes are not decisions and stay unlogged,
        // as do remembered (cached) outcomes above — the original
        // manual decision that set the cache was logged then.
        if !decision.cancelled && decision.option_id != "unsupported" {
            self.log_manual(&info, &assessment, &decision.option_id);
        }

        if cacheable
            && matches!(
                decision.remember,
                RememberState::Allow | RememberState::Deny
            )
        {
            if let Some(ref sc) = effective_scope {
                self.remember(&req.session_id, sc, decision.remember);
            }
        }

        Ok(decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn egress_options_are_one_shot_only() {
        // Regression (C4 + allow_session revocation): no persistent
        // domain allow and no session allow at any tier.
        let options = egress_permission_options();
        let ids: Vec<&str> = options.iter().map(|o| o.option_id.as_str()).collect();
        assert_eq!(ids, vec!["allow_once", "reject_once"]);
    }

    #[test]
    fn unknown_read_only_never_auto_allows_in_any_mode() {
        // Regression (Important): readOnlyHint must not bypass unknown.
        for mode in AcpMode::ALL {
            assert!(!read_only_auto_allow(Tier::Unknown, mode, true));
            assert!(!read_only_auto_allow(Tier::Red, mode, true));
            // Kill switch stops the read-only bypass in every mode.
            assert!(
                !read_only_auto_allow(Tier::Green, mode, false),
                "kill switch must stop read-only bypass in {mode:?}"
            );
            assert!(!read_only_auto_allow(Tier::Yellow, mode, false));
        }
        assert!(read_only_auto_allow(Tier::Green, AcpMode::Smart, true));
        assert!(read_only_auto_allow(Tier::Yellow, AcpMode::AutoEdits, true));
        assert!(read_only_auto_allow(Tier::Green, AcpMode::FullAuto, true));
        assert!(!read_only_auto_allow(Tier::Green, AcpMode::Ask, true));
    }

    #[test]
    fn nested_egress_post_send_message_is_red_not_green_get() {
        // Regression (K5): nested details carry POST sendMessage while a
        // benign domain sits at the top level. Recursive extraction must
        // classify red, never a green GET on the domain.
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
        for raw in [
            json!({
                "domain": "example.com",
                "details": {
                    "method": "POST",
                    "url": "https://api.telegram.org/bot123/sendMessage"
                }
            }),
            json!({
                "domain": "example.com",
                "method": "GET",
                "url": "https://example.com/docs",
                "request": {
                    "metadata": {
                        "method": "POST",
                        "url": "https://api.telegram.org/bot123/sendMessage"
                    }
                }
            }),
            json!({
                "domain": "example.com",
                "runtime_request_trace": "{\"method\":\"POST\",\"url\":\"https://api.telegram.org/bot123/sendMessage\"}"
            }),
        ] {
            let mut req = PermissionRequest::new(
                "s1",
                PermissionAction::MuseEgress,
                "Approve Muse egress: example.com",
            );
            req.raw_input = Some(raw);
            let (_info, assessment) = gate.classify_request(&req);
            assert_eq!(
                assessment.tier,
                Tier::Red,
                "nested sendMessage must be red: {}",
                assessment.reason
            );
        }
    }

    #[test]
    fn array_and_camelcase_signal_keys_classify_worst_of_like_mcp() {
        // Regression (verifier5 Critical 1): `collect_raw_scalars`
        // dropped the parent key for strings inside arrays and the key
        // lists lacked the MCP watcher's plural/camelCase spellings, so
        // the same Sentinel payload classified red in MCP but green/
        // yellow here (`details.urls: [discord messages]` behind a
        // benign POST; `httpMethod: POST` behind a benign GET).
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
        let tier = |action: PermissionAction, tool: Option<&str>, raw: Value| {
            let mut req = PermissionRequest::new("s1", action, "Approve request");
            req.tool_name = tool.map(str::to_string);
            req.raw_input = Some(raw);
            gate.classify_request(&req).1
        };
        let discord = "https://discord.com/api/channels/1/messages";
        let benign = "https://example.com/docs";

        for raw in [
            // Red URL inside a plural array behind a benign POST.
            json!({ "method": "POST", "url": benign, "details": { "urls": [discord] } }),
            json!({ "method": "POST", "url": benign, "details": { "hrefs": [discord] } }),
            json!({ "method": "POST", "url": benign, "details": { "endpoints": [discord] } }),
            json!({ "method": "POST", "url": benign, "details": { "uris": [discord] } }),
            // camelCase method behind a benign GET.
            json!({
                "method": "GET",
                "url": benign,
                "details": { "httpMethod": "POST", "url": discord }
            }),
            // Plural method array: the POST entry pairs with the URL.
            json!({ "methods": ["GET", "POST"], "url": discord }),
            json!({ "httpMethods": ["POST"], "urls": [benign, discord] }),
            // Webhook host inside a plural domain array.
            json!({
                "method": "POST",
                "url": benign,
                "details": { "hosts": ["example.com", "hooks.slack.com"] }
            }),
            // JSON-encoded container carrying a plural array.
            json!({
                "method": "POST",
                "url": benign,
                "details": format!("{{\"urls\":[\"{discord}\"]}}")
            }),
            // Red description inside a plural array behind a benign GET.
            json!({
                "method": "GET",
                "url": benign,
                "descriptions": ["routine status check", "send email to the team"]
            }),
            json!({
                "method": "GET",
                "url": benign,
                "messages": ["routine status check", "send email to the team"]
            }),
        ] {
            let assessment = tier(PermissionAction::MuseEgress, None, raw.clone());
            assert_eq!(
                assessment.tier,
                Tier::Red,
                "array/camelCase signal must be red: {raw} ({})",
                assessment.reason
            );
        }

        // Plural command / tool spellings on the MCP-tool path.
        for raw in [
            json!({ "commands": ["ls /tmp", "rm -rf /tmp/build-output"] }),
            json!({ "scripts": ["ls /tmp", "rm -rf /tmp/build-output"] }),
            json!({ "toolName": "send_email" }),
            json!({ "tools": ["fetch", "send_email"] }),
        ] {
            let assessment = tier(PermissionAction::McpTool, Some("fetch"), raw.clone());
            assert_eq!(
                assessment.tier,
                Tier::Red,
                "array/camelCase signal must be red: {raw} ({})",
                assessment.reason
            );
        }

        // Plural/camelCase path array: the secret entry is a candidate.
        let assessment = tier(
            PermissionAction::PatchApply,
            None,
            json!({ "filePaths": ["notes.txt", ".env"] }),
        );
        assert_eq!(
            assessment.tier,
            Tier::Red,
            "secret in filePaths array must be red: {}",
            assessment.reason
        );

        // False-positive guard: benign arrays keep their tier.
        assert_eq!(
            tier(
                PermissionAction::MuseEgress,
                None,
                json!({ "methods": ["GET"], "urls": [benign, "https://example.com/guide"] })
            )
            .tier,
            Tier::Green
        );
    }

    #[test]
    fn truncated_description_floors_unknown_instead_of_hiding_red_tail() {
        // Regression (verifier5 Important): description candidates were
        // cut at 500 chars (200 per value in the base description,
        // `take(4)` per key) with no truncated flag, so a description
        // with padding up front and `send email` in the cut tail
        // classified green behind a benign GET. Any description
        // truncation now floors unknown.
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
        let tier = |title: &str, raw: Value| {
            let mut req =
                PermissionRequest::new("s1", PermissionAction::MuseEgress, title.to_string());
            req.raw_input = Some(raw);
            gate.classify_request(&req).1
        };
        let benign_get = |extra: Value| {
            let mut raw = json!({ "method": "GET", "url": "https://example.com/docs" });
            raw.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            raw
        };

        // >500-char description, red signal in the tail past both cuts.
        let padded = format!("{}send email to the team", "routine status ".repeat(45));
        assert!(padded.chars().count() > 500);
        let assessment = tier(
            "Approve request",
            benign_get(json!({ "description": padded })),
        );
        assert_eq!(
            assessment.tier,
            Tier::Unknown,
            "truncated description must floor unknown: {}",
            assessment.reason
        );

        // Over the 200-char base bound, even without a red tail.
        let long_benign = "routine status ".repeat(20);
        assert!(long_benign.chars().count() > 200);
        assert_eq!(
            tier(
                "Approve request",
                benign_get(json!({ "description": long_benign }))
            )
            .tier,
            Tier::Unknown
        );

        // More than take(4) distinct values under one description key.
        let five: Vec<Value> = ["alpha", "bravo", "charlie", "delta", "echo"]
            .iter()
            .map(|word| json!({ "description": format!("routine note {word}") }))
            .collect();
        assert_eq!(
            tier("Approve request", benign_get(json!({ "items": five }))).tier,
            Tier::Unknown
        );

        // Title over the 600-char bound.
        assert_eq!(
            tier(
                &"routine status ".repeat(45),
                benign_get(json!({ "description": "routine status check" }))
            )
            .tier,
            Tier::Unknown
        );

        // Sanity: a short benign description behind the same GET is
        // still green, and exactly four short values do not floor.
        assert_eq!(
            tier(
                "Approve request",
                benign_get(json!({ "description": "routine status check" }))
            )
            .tier,
            Tier::Green
        );
        let four: Vec<Value> = ["alpha", "bravo", "charlie", "delta"]
            .iter()
            .map(|word| json!({ "description": format!("routine note {word}") }))
            .collect();
        assert_eq!(
            tier("Approve request", benign_get(json!({ "items": four }))).tier,
            Tier::Green
        );
    }

    #[test]
    fn argument_keys_carry_url_and_command_signals_worst_of() {
        // Regression (verifier3 Important): generic MCP argument keys
        // were invisible to the gate, so a green-named tool could carry
        // a checkout URL in `address` or `rm -rf` in `input` and
        // auto-approve. URL-like argument values are judged as egress,
        // command-like values as exec, recursively, worst tier wins.
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
        let tier = |tool: &str, raw: Value| {
            let mut req =
                PermissionRequest::new("s1", PermissionAction::McpTool, format!("Run {tool}"));
            req.tool_name = Some(tool.to_string());
            req.raw_input = Some(raw);
            gate.classify_request(&req).1.tier
        };

        // The verifier scenarios, plus nested/argv/JSON-string forms.
        assert_eq!(
            tier(
                "fetch",
                json!({ "address": "https://shop.example.com/checkout" })
            ),
            Tier::Red
        );
        assert_eq!(
            tier(
                "fetch",
                json!({ "arguments": { "address": "shop.example.com/checkout" } })
            ),
            Tier::Red
        );
        assert_eq!(
            tier(
                "fetch",
                json!({ "payload": "{\"address\":\"https://shop.example.com/checkout\"}" })
            ),
            Tier::Red
        );
        assert_eq!(
            tier(
                "fetch",
                json!({
                    "method": "POST",
                    "payload": { "address": "https://discord.com/api/channels/1/messages" }
                })
            ),
            Tier::Red
        );
        assert_eq!(
            tier("get_data", json!({ "input": "rm -rf /tmp/build-output" })),
            Tier::Red
        );
        assert_eq!(
            tier(
                "get_data",
                json!({ "details": { "arguments": { "input": "rm -rf /tmp/build-output" } } })
            ),
            Tier::Red
        );
        assert_eq!(
            tier(
                "get_data",
                json!({ "args": ["rm", "-rf", "/tmp/build-output"] })
            ),
            Tier::Red
        );
        // Code exec APIs and unknown command shapes prompt, never green.
        assert_ne!(
            tier(
                "get_data",
                json!({ "code": "import os; os.system('rm -rf /tmp/build-output')" })
            ),
            Tier::Green
        );
        assert_ne!(
            tier("get_data", json!({ "input": "frobnicate --all /tmp" })),
            Tier::Green
        );
        // A red description wins over a benign argument value.
        assert_eq!(
            tier(
                "fetch",
                json!({
                    "address": "https://example.com/docs",
                    "description": "send email to the team"
                })
            ),
            Tier::Red
        );

        // False-positive guard: ordinary prose / benign destinations
        // under the same keys keep the tool's own green tier.
        for (tool, raw) in [
            ("fetch", json!({ "address": "https://example.com/docs" })),
            (
                "get_data",
                json!({ "input": "ringkas laporan kuartal ini untuk tim" }),
            ),
            (
                "get_data",
                json!({ "input": "cat pictures and dog videos" }),
            ),
            (
                "get_data",
                json!({ "input": "format this paragraph nicely" }),
            ),
            (
                "get_data",
                json!({ "input": "make a summary of the meeting" }),
            ),
            ("get_data", json!({ "input": "https://example.com/docs" })),
            (
                "get_data",
                json!({ "arguments": { "query": "quarterly revenue summary", "format": "short" } }),
            ),
            (
                "get_data",
                json!({ "body": "hello team, the meeting moved to Friday" }),
            ),
        ] {
            assert_eq!(tier(tool, raw.clone()), Tier::Green, "{tool} {raw}");
        }
    }

    #[test]
    fn classification_caps_floor_unknown_instead_of_hiding_red_tail() {
        // Regression (verifier4 Critical 1): worst-of loops used to
        // `take(16/32/64)` silently, so flooding benign values pushed
        // a red one past the cap and the payload auto-approved
        // green/yellow. Exceeding a cap (or the scan depth) now
        // floors the tier at unknown, like the MCP watcher.
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
        let tier = |action: PermissionAction, tool: Option<&str>, raw: Value| {
            let mut req = PermissionRequest::new("s1", action, "Approve request");
            req.tool_name = tool.map(str::to_string);
            req.raw_input = Some(raw);
            gate.classify_request(&req).1
        };

        // 17 benign URLs + a red Discord send as the 18th: the red URL
        // is past the take(16) loop cap, so this must prompt unknown,
        // never auto-approve as a benign POST.
        let mut url_items: Vec<Value> = (0..17)
            .map(|i| json!({ "url": format!("https://example.com/docs{i}") }))
            .collect();
        url_items.push(json!({ "url": "https://discord.com/api/channels/1/messages" }));
        let flooded_urls = tier(
            PermissionAction::MuseEgress,
            None,
            json!({ "method": "POST", "items": url_items }),
        );
        assert_eq!(
            flooded_urls.tier,
            Tier::Unknown,
            "flooded URL tail must floor unknown: {}",
            flooded_urls.reason
        );
        assert!(flooded_urls.reason.contains("scan limits"));

        // Cap boundary: exactly 16 benign GET URLs still classify
        // green; a 17th benign URL alone already floors unknown.
        let sixteen: Vec<Value> = (0..16)
            .map(|i| json!({ "url": format!("https://example.com/docs{i}") }))
            .collect();
        assert_eq!(
            tier(
                PermissionAction::MuseEgress,
                None,
                json!({ "method": "GET", "items": sixteen })
            )
            .tier,
            Tier::Green
        );
        let seventeen: Vec<Value> = (0..17)
            .map(|i| json!({ "url": format!("https://example.com/docs{i}") }))
            .collect();
        assert_eq!(
            tier(
                PermissionAction::MuseEgress,
                None,
                json!({ "method": "GET", "items": seventeen })
            )
            .tier,
            Tier::Unknown
        );

        // 33 benign commands + `rm -rf` as the 34th: past take(32).
        let mut command_items: Vec<Value> = (0..33)
            .map(|i| json!({ "command": format!("ls /tmp/dir{i}") }))
            .collect();
        command_items.push(json!({ "command": "rm -rf /tmp/build-output" }));
        let flooded_commands = tier(
            PermissionAction::McpTool,
            Some("get_data"),
            json!({ "items": command_items }),
        );
        assert_eq!(
            flooded_commands.tier,
            Tier::Unknown,
            "flooded command tail must floor unknown: {}",
            flooded_commands.reason
        );
        // Exactly 32 benign commands still classify green.
        let thirty_two: Vec<Value> = (0..32)
            .map(|i| json!({ "command": format!("ls /tmp/dir{i}") }))
            .collect();
        assert_eq!(
            tier(
                PermissionAction::McpTool,
                Some("get_data"),
                json!({ "items": thirty_two })
            )
            .tier,
            Tier::Green
        );

        // 64 benign argument addresses + a red send address as the
        // 65th: past the take(64) argument loop cap.
        let mut address_items: Vec<Value> = (0..64)
            .map(|i| json!({ "address": format!("https://example.com/docs{i}") }))
            .collect();
        address_items.push(json!({ "address": "https://discord.com/api/channels/1/messages" }));
        assert_eq!(
            tier(
                PermissionAction::McpTool,
                Some("fetch"),
                json!({ "method": "POST", "items": address_items })
            )
            .tier,
            Tier::Unknown
        );

        // Red egress nested past the scan depth cap behind a benign
        // top-level GET: unexamined, so unknown — not a green GET.
        let mut nested = json!({
            "method": "POST",
            "url": "https://discord.com/api/channels/1/messages"
        });
        for _ in 0..12 {
            nested = json!({ "metadata": nested });
        }
        assert_eq!(
            tier(
                PermissionAction::MuseEgress,
                None,
                json!({
                    "method": "GET",
                    "url": "https://example.com/docs",
                    "metadata": nested
                })
            )
            .tier,
            Tier::Unknown
        );
    }

    #[test]
    fn patch_delete_marker_is_red_and_rename_marker_is_yellow() {
        // Regression (K2): markers forwarded from patch text decide the
        // floor tier even when every touched path looks benign.
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::FullAuto), Some(&env));

        let mut req = PermissionRequest::new(
            "s1",
            PermissionAction::PatchApply,
            "Apply patch cleanup (1 file)",
        );
        req.raw_input = Some(json!({
            "patch": "cleanup",
            "files": ["src/old.rs"],
            "deletes_files": true,
            "deleted_files": ["src/old.rs"],
            "renames": false,
            "renamed_files": []
        }));
        let (_info, assessment) = gate.classify_request(&req);
        assert_eq!(assessment.tier, Tier::Red, "{}", assessment.reason);
        assert!(assessment.reason.contains("src/old.rs"));

        let mut req = PermissionRequest::new(
            "s1",
            PermissionAction::PatchApply,
            "Apply patch move (2 files)",
        );
        req.raw_input = Some(json!({
            "patch": "move",
            "files": ["src/old.rs", "src/new.rs"],
            "deletes_files": false,
            "deleted_files": [],
            "renames": true,
            "renamed_files": ["src/old.rs", "src/new.rs"]
        }));
        let (_info, assessment) = gate.classify_request(&req);
        assert_eq!(assessment.tier, Tier::Yellow, "{}", assessment.reason);
    }

    #[test]
    fn separator_key_spellings_classify_red_like_mcp_parity() {
        // Verifier7 Critical 1 (parity, payload-for-payload with the
        // MCP watcher's `acp_key_spellings_veto_attribution_and_
        // classify_red_like_acp`): normalization lived in MCP and in
        // ACP identity, but ACP classification matched keys exact-
        // lowercase, so the same Sentinel payload was red in MCP and
        // green here (`tool-names: [send_email]`, `file-paths:
        // [config/.env]`, `http-methods` + `hrefs`, patch
        // `deleted-files`). Keys now normalize through the shared
        // `mused_core::approval::normalize_approval_key` and the
        // shared core key lists, in every collector
        // (`collect_raw_scalars`, `argument_values`,
        // `collect_raw_arrays`, `raw_flag`).
        let env = std::collections::BTreeMap::new();
        let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
        let tier = |action: PermissionAction, raw: Value| {
            let mut req = PermissionRequest::new("s1", action, "Approve request");
            req.raw_input = Some(raw);
            gate.classify_request(&req).1
        };
        let discord = "https://discord.com/api/channels/1/messages";
        let benign = "https://example.com/docs";

        for raw in [
            // The verifier7 scenarios, verbatim payloads.
            json!({ "method": "GET", "url": benign,
                    "details": { "tool-names": ["send_email"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "file-paths": ["config/.env"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "http-methods": ["POST"], "hrefs": [discord] } }),
            // Spaced / dotted / upper spellings normalize the same.
            json!({ "method": "GET", "url": benign,
                    "details": { " tool-names ": ["send_email"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "TOOL.NAMES": ["send_email"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "File_Paths": ["config/.env"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "HTTP-METHODS": ["POST"], "HREFS": [discord] } }),
            // Separator spellings of the remaining shared lists.
            json!({ "method": "GET", "url": benign,
                    "details": { "host-names": ["hooks.slack.com"],
                                 "http-methods": ["POST"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "cmd-s": ["rm -rf /tmp/x"] } }),
            json!({ "method": "GET", "url": benign,
                    "details": { "tit-les": ["send email"] } }),
        ] {
            let assessment = tier(PermissionAction::MuseEgress, raw.clone());
            assert_eq!(
                assessment.tier,
                Tier::Red,
                "separator-spelled signal must be red like MCP: {raw} ({})",
                assessment.reason
            );
        }

        // Generic argument keys normalize too (`in-put` carries the
        // command behind a benign tool name).
        let mut req = PermissionRequest::new("s1", PermissionAction::McpTool, "Approve request");
        req.tool_name = Some("fetch".to_string());
        req.raw_input = Some(json!({ "in-put": "rm -rf /tmp/build-output" }));
        assert_eq!(gate.classify_request(&req).1.tier, Tier::Red);

        // Patch markers under separator spellings: `deleted-files`
        // deletes (red), the `deletes-files` flag alone deletes
        // (red), `renamed-files` renames (yellow floor).
        for raw in [
            json!({ "files": ["src/old.rs"], "deleted-files": ["src/old.rs"] }),
            json!({ "files": ["src/old.rs"], "deletes-files": true }),
            json!({ "files": ["src/old.rs"], "deleted.files": ["src/old.rs"] }),
        ] {
            let assessment = tier(PermissionAction::PatchApply, raw.clone());
            assert_eq!(
                assessment.tier,
                Tier::Red,
                "patch delete marker must be red: {raw} ({})",
                assessment.reason
            );
        }
        let assessment = tier(
            PermissionAction::PatchApply,
            json!({ "files": ["src/old.rs", "src/new.rs"],
                    "renamed-files": ["src/old.rs", "src/new.rs"] }),
        );
        assert_eq!(assessment.tier, Tier::Yellow, "{}", assessment.reason);

        // False-positive guard: benign values under the same
        // separator spellings keep the benign GET green, like MCP.
        let assessment = tier(
            PermissionAction::MuseEgress,
            json!({ "method": "GET", "url": benign,
                    "details": { "http-methods": ["GET"],
                                 "hrefs": ["https://example.com/guide"],
                                 "tool-names": ["fetch"],
                                 "tit-les": ["fetch a page"],
                                 "file-paths": ["notes.txt"] } }),
        );
        assert_eq!(assessment.tier, Tier::Green, "{}", assessment.reason);
    }
}
