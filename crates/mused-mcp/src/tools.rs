//! Muse MCP registry with local path confinement, secret-path denylist,
//! delegate/full tool profiles, Sentinel approvals, and opt-in `muse_raw`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mused_core::approval::{
    classify, is_root_agent_id_key, is_root_container_key, is_secret_path,
    is_session_container_key, is_session_id_key, log_auto_approval, merge_approval_copies,
    normalize_approval_key, redact_summary, smart_approve_enabled, ApprovalAction, ApprovalInfo,
    Assessment, Tier, COMMAND_KEYS, DESCRIPTION_KEYS, DIVERGENT_DUPLICATE_KEY, DOMAIN_KEYS,
    METHOD_KEYS, PATH_KEYS, TOOL_KEYS, URL_KEYS,
};
use mused_core::{redact_sensitive, MuseClient, MusedError, SendOptions};
use serde_json::{json, Value};

use crate::protocol::McpToolDefinition;

/// MCP tool profile. `Full` (default) exposes every tool; `Delegate` exposes
/// only the core delegation subset ([`DELEGATE_TOOLS`]) so a supervising
/// agent can hand work to Muse without thread/memory/task administration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum McpProfile {
    #[default]
    Full,
    Delegate,
}

/// Tools exposed under the `delegate` profile, in registry order.
pub const DELEGATE_TOOLS: &[&str] = &[
    "muse_status",
    "muse_send",
    "muse_wait_reply",
    "muse_history",
    "muse_threads",
    "muse_thread_create",
    "muse_files",
    "muse_upload",
    "muse_download",
    "muse_approvals",
    "muse_approve",
];

impl McpProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            McpProfile::Full => "full",
            McpProfile::Delegate => "delegate",
        }
    }

    /// Parse `delegate` / `full` (case-insensitive, trimmed).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "full" => Some(McpProfile::Full),
            "delegate" => Some(McpProfile::Delegate),
            _ => None,
        }
    }

    /// Resolve from `MUSED_MCP_PROFILE`; unset/empty/invalid falls back to
    /// `Full` for compatibility. Kept for embedders that want the lenient
    /// behaviour; the CLI (`mused mcp` and `mused doctor`) must use
    /// [`Self::from_env_validated`] instead so a typo is an explicit error
    /// rather than a silent widening to the full tool set.
    pub fn from_env() -> Self {
        std::env::var("MUSED_MCP_PROFILE")
            .ok()
            .and_then(|v| Self::parse(&v))
            .unwrap_or_default()
    }

    /// Validate a raw `MUSED_MCP_PROFILE` value: unset/empty means the
    /// `Full` default, `delegate`/`full` parse, anything else is an error.
    pub fn parse_env_value(raw: Option<&str>) -> Result<Self, String> {
        match raw {
            None => Ok(McpProfile::Full),
            Some(value) if value.trim().is_empty() => Ok(McpProfile::Full),
            Some(value) => Self::parse(value).ok_or_else(|| {
                format!("Invalid MUSED_MCP_PROFILE {value:?}: expected delegate or full.")
            }),
        }
    }

    /// Resolve from `MUSED_MCP_PROFILE` with validation (see
    /// [`Self::parse_env_value`]). A non-UTF-8 value is also an error.
    pub fn from_env_validated() -> Result<Self, String> {
        match std::env::var("MUSED_MCP_PROFILE") {
            Ok(value) => Self::parse_env_value(Some(&value)),
            Err(std::env::VarError::NotPresent) => Ok(McpProfile::Full),
            Err(std::env::VarError::NotUnicode(_)) => Err(
                "Invalid MUSED_MCP_PROFILE: value is not valid UTF-8; expected delegate or full."
                    .to_string(),
            ),
        }
    }

    pub fn allows(self, tool: &str) -> bool {
        match self {
            McpProfile::Full => true,
            McpProfile::Delegate => DELEGATE_TOOLS.contains(&tool),
        }
    }
}

/// Whether the secret-path denylist is explicitly lifted (`=1` only).
fn secret_read_allowed() -> bool {
    std::env::var("MUSED_ALLOW_SECRET_READ")
        .map(|v| v.trim() == "1")
        .unwrap_or(false)
}

/// Confines MCP local file paths to the server working directory and download directory
/// unless `allow_any_path` is explicitly enabled.
///
/// Secret paths (per `mused_core::approval::is_secret_path`: `.env*`, `*.pem`,
/// `*.key`, `id_rsa*`, `.ssh`/`.aws`/`.gnupg`, auth/cookie files, ...) are
/// always rejected for upload/download/send — including under
/// `allow_any_path` and via symlink targets — unless
/// `MUSED_ALLOW_SECRET_READ=1` is set.
#[derive(Debug, Clone)]
pub struct LocalPathGuard {
    cwd: PathBuf,
    roots: Vec<PathBuf>,
    allow_any_path: bool,
    allow_secret_read: bool,
}

impl LocalPathGuard {
    pub fn new(cwd: PathBuf, download_dir: PathBuf, allow_any_path: bool) -> Self {
        let mut roots = Vec::new();
        for raw_root in [&cwd, &download_dir] {
            let expanded = expand_tilde(raw_root);
            let resolved = canonicalize_or_lexical(&expanded);
            if !roots.contains(&resolved) {
                roots.push(resolved);
            }
        }
        let resolved_cwd = roots
            .first()
            .cloned()
            .unwrap_or_else(|| canonicalize_or_lexical(&cwd));
        Self {
            cwd: resolved_cwd,
            roots,
            allow_any_path,
            allow_secret_read: secret_read_allowed(),
        }
    }

    /// Override the `MUSED_ALLOW_SECRET_READ=1` capture (tests/embedders).
    pub fn with_allow_secret_read(mut self, allow: bool) -> Self {
        self.allow_secret_read = allow;
        self
    }

    pub fn allow_any_path(&self) -> bool {
        self.allow_any_path
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Secret-path denylist check only (no root confinement). Used for remote
    /// VM paths, which are not local paths but must still not name secrets.
    /// Returns `Some(error_json)` if rejected, else `None`.
    pub fn secret_rejection(&self, raw: Option<&str>, label: &str) -> Option<Value> {
        let raw_str = raw?;
        if self.allow_secret_read {
            return None;
        }
        if is_secret_path(Path::new(raw_str)) {
            return Some(self.build_secret_error(raw_str, label));
        }
        None
    }

    /// Validate `raw` against the secret denylist and allowed roots.
    /// Returns `Some(error_json)` if rejected, else `None`.
    pub fn rejection(&self, raw: Option<&str>, label: &str) -> Option<Value> {
        let raw_str = raw?;
        if raw_str.contains('\0') || raw_str.trim().is_empty() {
            return Some(self.build_error(raw_str, label));
        }
        let resolved = self.resolve_checked(raw_str);

        // Confinement first: an outside path is `path_not_allowed` even when
        // its name also matches the secret denylist.
        if !self.allow_any_path {
            match resolved.as_deref() {
                Some(resolved) if self.is_within_roots(resolved) => {}
                _ => return Some(self.build_error(raw_str, label)),
            }
        }

        // Secret denylist applies even under allow_any_path.
        if let Some(err) = self.secret_rejection(Some(raw_str), label) {
            return Some(err);
        }
        // A symlink with an innocent name must not smuggle a secret target.
        if !self.allow_secret_read {
            if let Some(resolved_path) = resolved.as_deref() {
                if is_secret_path(resolved_path) {
                    return Some(self.build_secret_error(raw_str, label));
                }
            }
        }

        None
    }

    pub fn first_rejection(&self, values: &[String], label: &str) -> Option<Value> {
        for item in values {
            if let Some(err) = self.rejection(Some(item.as_str()), label) {
                return Some(err);
            }
        }
        None
    }

    fn build_secret_error(&self, raw: &str, label: &str) -> Value {
        json!({
            "ok": false,
            "code": "secret_path_blocked",
            "error": format!(
                "{label} {raw:?} names a secret path (credentials/keys/env files are never transferred via MCP)."
            ),
            "hint": "Set MUSED_ALLOW_SECRET_READ=1 on the MCP server process to explicitly allow secret paths."
        })
    }

    fn is_within_roots(&self, candidate: &Path) -> bool {
        self.roots
            .iter()
            .any(|root| path_is_within(candidate, root))
    }

    fn resolve_checked(&self, raw_str: &str) -> Option<PathBuf> {
        let expanded = expand_tilde(Path::new(raw_str));
        let joined = if expanded.is_absolute() {
            expanded
        } else {
            self.cwd.join(&expanded)
        };

        // First check if the direct path is a symlink or exists on disk.
        if let Ok(meta) = fs::symlink_metadata(&joined) {
            if meta.file_type().is_symlink() {
                // Reject dangling symlinks (canonicalize fails) or escaping symlinks.
                let canonical = fs::canonicalize(&joined).ok()?;
                return Some(canonical);
            }
            if let Ok(canonical) = fs::canonicalize(&joined) {
                return Some(canonical);
            }
        }

        // For non-existent targets (e.g. muse_download destination), walk up to the deepest
        // existing ancestor, verifying no component along the way is a dangling symlink.
        let lexical = lexical_normalize(&joined)?;
        let mut cursor = lexical.as_path();
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        loop {
            match fs::symlink_metadata(cursor) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        // Dangling symlink fails canonicalize -> returns None (rejected).
                        let canonical = fs::canonicalize(cursor).ok()?;
                        let mut out = canonical;
                        for part in tail.into_iter().rev() {
                            out.push(part);
                        }
                        return Some(out);
                    }
                    let canonical = fs::canonicalize(cursor).ok()?;
                    let mut out = canonical;
                    for part in tail.into_iter().rev() {
                        out.push(part);
                    }
                    return Some(out);
                }
                Err(_) => {
                    let name = cursor.file_name()?;
                    tail.push(name.to_os_string());
                    cursor = cursor.parent()?;
                }
            }
        }
    }

    fn build_error(&self, raw: &str, label: &str) -> Value {
        let allowed = if self.roots.is_empty() {
            "(none)".to_string()
        } else {
            self.roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        json!({
            "ok": false,
            "code": "path_not_allowed",
            "error": format!(
                "{label} {raw:?} resolves outside the allowed directories ({allowed}). Local paths are confined to the MCP server working directory and the mused download directory."
            ),
            "hint": "Restart the server with `mused mcp --allow-any-path` or set MUSED_MCP_ALLOW_ANY_PATH=1 to allow any local path."
        })
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn expand_tilde(path: &Path) -> PathBuf {
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if s == "~" {
        return home_dir().unwrap_or_else(|| path.to_path_buf());
    }
    if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
        if let Some(home) = home_dir() {
            return home.join(rest);
        }
    }
    path.to_path_buf()
}

fn lexical_normalize(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(p) => out.push(p),
        }
    }
    Some(out)
}

fn canonicalize_or_lexical(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    if let Some(norm) = lexical_normalize(path) {
        // Resolve the deepest existing ancestor so symlinked temp dirs (e.g. /var -> /private/var) match.
        let mut cursor = norm.as_path();
        let mut tail = Vec::new();
        while let Some(name) = cursor.file_name() {
            if let Ok(canon) = fs::canonicalize(cursor) {
                let mut out = canon;
                for part in tail.into_iter().rev() {
                    out.push(part);
                }
                return out;
            }
            tail.push(name.to_os_string());
            let Some(parent) = cursor.parent() else {
                break;
            };
            cursor = parent;
        }
        return norm;
    }
    path.to_path_buf()
}

fn path_is_within(path: &Path, root: &Path) -> bool {
    #[cfg(target_os = "windows")]
    {
        let p = path.display().to_string().to_ascii_lowercase();
        let r = root.display().to_string().to_ascii_lowercase();
        p == r || p.starts_with(&format!("{r}\\")) || p.starts_with(&format!("{r}/"))
    }
    #[cfg(not(target_os = "windows"))]
    {
        path.starts_with(root)
    }
}

/// Registry holding the Muse MCP tools for one profile, `MuseClient`,
/// path guard, and `muse_raw` gate. Definitions are filtered by profile at
/// construction so `tools/list`, validation, and dispatch stay consistent:
/// a tool outside the profile is indistinguishable from an unknown tool.
pub struct McpToolRegistry {
    client: Arc<MuseClient>,
    path_guard: LocalPathGuard,
    enable_raw: bool,
    profile: McpProfile,
    definitions: Vec<McpToolDefinition>,
}

impl McpToolRegistry {
    pub fn new(
        client: Arc<MuseClient>,
        cwd: PathBuf,
        download_dir: PathBuf,
        enable_raw: bool,
        allow_any_path: bool,
    ) -> Self {
        Self::new_with_profile(
            client,
            cwd,
            download_dir,
            enable_raw,
            allow_any_path,
            McpProfile::Full,
        )
    }

    pub fn new_with_profile(
        client: Arc<MuseClient>,
        cwd: PathBuf,
        download_dir: PathBuf,
        enable_raw: bool,
        allow_any_path: bool,
        profile: McpProfile,
    ) -> Self {
        let path_guard = LocalPathGuard::new(cwd, download_dir, allow_any_path);
        let definitions = build_tool_definitions()
            .into_iter()
            .filter(|t| profile.allows(&t.name))
            .collect();
        Self {
            client,
            path_guard,
            enable_raw,
            profile,
            definitions,
        }
    }

    pub fn profile(&self) -> McpProfile {
        self.profile
    }

    pub fn list_tools(&self) -> &[McpToolDefinition] {
        &self.definitions
    }

    pub fn has_tool(&self, name: &str) -> bool {
        self.definitions.iter().any(|t| t.name == name)
    }

    pub fn path_guard(&self) -> &LocalPathGuard {
        &self.path_guard
    }

    pub fn enable_raw(&self) -> bool {
        self.enable_raw
    }

    pub async fn call_tool(&self, name: &str, args: Value) -> Value {
        if !self.has_tool(name) {
            return json!({
                "ok": false,
                "code": "invalid_arguments",
                "error": format!("Unknown tool: {name}")
            });
        }
        match name {
            "muse_status" => self.tool_status(&args).await,
            "muse_usage" => self.tool_usage().await,
            "muse_wake" => self.tool_wake(&args).await,
            "muse_threads" => self.tool_threads(&args).await,
            "muse_thread_create" => self.tool_thread_create(&args).await,
            "muse_thread_rename" => self.tool_thread_rename(&args).await,
            "muse_thread_archive" => self.tool_thread_archive(&args).await,
            "muse_thread_pin" => self.tool_thread_pin(&args).await,
            "muse_thread_delete" => self.tool_thread_delete(&args).await,
            "muse_send" => self.tool_send(&args).await,
            "muse_wait_reply" => self.tool_wait_reply(&args).await,
            "muse_history" => self.tool_history(&args).await,
            "muse_feed" => self.tool_feed(&args).await,
            "muse_memory_search" => self.tool_memory_search(&args).await,
            "muse_memory_get" => self.tool_memory_get(&args).await,
            "muse_tasks" => self.tool_tasks().await,
            "muse_task_runs" => self.tool_task_runs(&args).await,
            "muse_task_delete" => self.tool_task_delete(&args).await,
            "muse_files" => self.tool_files(&args).await,
            "muse_upload" => self.tool_upload(&args).await,
            "muse_download" => self.tool_download(&args).await,
            "muse_raw" => self.tool_raw(&args).await,
            "muse_project_init" => self.tool_project_init(&args).await,
            "muse_project_resolve" => self.tool_project_resolve(&args).await,
            "muse_project_list" => self.tool_project_list().await,
            "muse_approvals" => self.tool_approvals(&args).await,
            "muse_approve" => self.tool_approve(&args).await,
            other => json!({
                "ok": false,
                "code": "invalid_arguments",
                "error": format!("Unknown tool: {other}")
            }),
        }
    }

    async fn tool_status(&self, args: &Value) -> Value {
        let check_vm = arg_bool(args, "check_vm", true);
        let include_usage = arg_bool(args, "include_usage", false);
        let mut res = self.client.status(check_vm, include_usage).await;
        if let Some(obj) = res.as_object_mut() {
            obj.insert(
                "smart_approve_enabled".to_string(),
                json!(smart_approve_enabled()),
            );
            obj.insert("mcp_profile".to_string(), json!(self.profile.as_str()));
        }
        res
    }

    async fn tool_usage(&self) -> Value {
        match self.client.usage().await {
            Ok(info) => serde_json::to_value(info).unwrap_or_else(|_| json!({"ok": true})),
            Err(e) => map_error(e),
        }
    }

    async fn tool_wake(&self, args: &Value) -> Value {
        let wait_ready = arg_bool(args, "wait_ready", true);
        let timeout_secs = arg_f64(args, "timeout", 60.0).max(0.1);
        match self
            .client
            .wake(wait_ready, Some(Duration::from_secs_f64(timeout_secs)))
            .await
        {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_threads(&self, args: &Value) -> Value {
        let include_archived = arg_bool(args, "include_archived", false);
        let limit = arg_usize(args, "limit");
        match self.client.threads(include_archived, limit).await {
            Ok(items) => json!({
                "ok": true,
                "count": items.len(),
                "threads": items,
            }),
            Err(e) => map_error(e),
        }
    }

    async fn tool_thread_create(&self, args: &Value) -> Value {
        let title = arg_str(args, "title");
        match self.client.thread_create(title).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_thread_rename(&self, args: &Value) -> Value {
        let Some(session_id) = arg_str(args, "session_id") else {
            return missing_arg("session_id");
        };
        let Some(title) = arg_str(args, "title") else {
            return missing_arg("title");
        };
        match self.client.thread_rename(session_id, title).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_thread_archive(&self, args: &Value) -> Value {
        let Some(session_id) = arg_str(args, "session_id") else {
            return missing_arg("session_id");
        };
        let archived = arg_bool(args, "archived", true);
        match self.client.thread_archive(session_id, archived).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_thread_pin(&self, args: &Value) -> Value {
        let Some(session_id) = arg_str(args, "session_id") else {
            return missing_arg("session_id");
        };
        let pinned = arg_bool(args, "pinned", true);
        match self.client.thread_pin(session_id, pinned).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_thread_delete(&self, args: &Value) -> Value {
        let Some(session_id) = arg_str(args, "session_id") else {
            return missing_arg("session_id");
        };
        match self.client.thread_delete(session_id).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_send(&self, args: &Value) -> Value {
        let message = arg_str(args, "message").unwrap_or("");
        let session_id = arg_str(args, "session_id").map(str::to_string);
        let files = arg_string_vec(args, "files");
        let images = arg_string_vec(args, "images");
        let download_dir = arg_str(args, "download_dir");

        if message.trim().is_empty() && files.is_empty() && images.is_empty() {
            return json!({
                "ok": false,
                "code": "invalid_arguments",
                "error": "Provide a non-empty message or at least one file/image path."
            });
        }

        if let Some(err) = self
            .path_guard
            .first_rejection(&files, "File")
            .or_else(|| self.path_guard.first_rejection(&images, "Image"))
            .or_else(|| {
                self.path_guard
                    .rejection(download_dir, "Download directory")
            })
        {
            return err;
        }

        let timeout_secs = arg_f64(args, "timeout", 120.0).max(0.0);
        let wait = arg_bool(args, "wait", true);
        let download_media = arg_bool(args, "download_media", true);

        // A blank session_id is unknown, not a session: the watcher must
        // auto-approve nothing until the send result names a real one.
        let watcher_session = session_id.clone().filter(|s| !s.trim().is_empty());
        let opts = SendOptions {
            session_id,
            files: files.into_iter().map(PathBuf::from).collect(),
            images: images.into_iter().map(PathBuf::from).collect(),
            timeout: Duration::from_secs_f64(timeout_secs),
            wait,
            download_media,
            download_dir: download_dir.map(PathBuf::from),
            ..SendOptions::default()
        };

        // While waiting, smart-approve green/yellow Sentinel egress requests
        // provably attributable to this session; red/unknown and unscoped
        // approvals stay pending and are reported. Without a session_id the
        // watcher auto-approves nothing until the send result names the
        // session, and then only that session's approvals (final sweep).
        // Pre-existing pendings are baselined out of auto-approve (they
        // may not be this turn's — one may also have raced in before the
        // first poll), but they are still reported in pending_approvals
        // marked preexisting, never silently dropped.
        let watcher = if wait {
            Some(ApprovalWatcher::start(
                Arc::clone(&self.client),
                watcher_session,
                true,
                true,
            ))
        } else {
            None
        };
        let result = match self.client.send(message, opts).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        };
        match watcher {
            Some(w) => w.finish(result).await,
            None => result,
        }
    }

    async fn tool_wait_reply(&self, args: &Value) -> Value {
        let session_id = arg_str(args, "session_id");
        let baseline = args.get("baseline").and_then(|v| v.as_i64()).unwrap_or(0);
        let timeout_secs = arg_f64(args, "timeout", 120.0).max(0.0);
        let download_media = arg_bool(args, "download_media", true);
        let download_dir = arg_str(args, "download_dir");

        if let Some(err) = self
            .path_guard
            .rejection(download_dir, "Download directory")
        {
            return err;
        }

        // Existing pendings count here: a blocked turn is often exactly why
        // the caller is waiting. Fail-closed attribution still applies:
        // only approvals provably belonging to `session_id` may be
        // auto-approved, so without a session_id nothing is auto-approved
        // (pendings are only reported) and the wait result never resolves
        // a session for the final sweep.
        let watcher = ApprovalWatcher::start(
            Arc::clone(&self.client),
            session_id
                .map(str::to_string)
                .filter(|s| !s.trim().is_empty()),
            false,
            false,
        );
        let result = match self
            .client
            .wait_reply(
                session_id,
                baseline,
                Duration::from_secs_f64(timeout_secs),
                Duration::from_millis(1500),
                download_media,
                download_dir.map(Path::new),
            )
            .await
        {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        };
        watcher.finish(result).await
    }

    async fn tool_history(&self, args: &Value) -> Value {
        let session_id = arg_str(args, "session_id");
        let limit = arg_usize(args, "limit").unwrap_or(20);
        match self.client.history(session_id, limit).await {
            Ok(events) => json!({
                "ok": true,
                "session_id": session_id,
                "count": events.len(),
                "events": events,
            }),
            Err(e) => map_error(e),
        }
    }

    async fn tool_feed(&self, args: &Value) -> Value {
        let limit = arg_usize(args, "limit");
        match self.client.feed(limit).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_memory_search(&self, args: &Value) -> Value {
        let Some(query) = arg_str(args, "query") else {
            return missing_arg("query");
        };
        let limit = arg_usize(args, "limit");
        match self.client.memory_search(query, limit).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_memory_get(&self, args: &Value) -> Value {
        let Some(path) = arg_str(args, "path") else {
            return missing_arg("path");
        };
        let start_line = arg_usize(args, "start_line");
        let end_line = arg_usize(args, "end_line");
        match self.client.memory_get(path, start_line, end_line).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_tasks(&self) -> Value {
        match self.client.tasks().await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_task_runs(&self, args: &Value) -> Value {
        let job_id = arg_str(args, "job_id");
        let limit = arg_usize(args, "limit");
        match self.client.task_runs(job_id, limit).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_task_delete(&self, args: &Value) -> Value {
        let Some(job_id) = arg_str(args, "job_id") else {
            return missing_arg("job_id");
        };
        match self.client.task_delete(job_id).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_files(&self, args: &Value) -> Value {
        let path = arg_str(args, "path").unwrap_or("workspace");
        match self.client.files(path).await {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_upload(&self, args: &Value) -> Value {
        let Some(local_path) = arg_str(args, "local_path") else {
            return missing_arg("local_path");
        };
        if let Some(err) = self.path_guard.rejection(Some(local_path), "Local path") {
            return err;
        }
        let remote_path = arg_str(args, "remote_path");
        if let Some(err) = self.path_guard.secret_rejection(remote_path, "Remote path") {
            return err;
        }
        let overwrite = arg_bool(args, "overwrite", true);
        match self
            .client
            .upload(Path::new(local_path), remote_path, overwrite)
            .await
        {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_download(&self, args: &Value) -> Value {
        let Some(remote_path) = arg_str(args, "remote_path") else {
            return missing_arg("remote_path");
        };
        let dest_path = arg_str(args, "dest_path");
        if let Some(err) = self
            .path_guard
            .secret_rejection(Some(remote_path), "Remote path")
            .or_else(|| self.path_guard.rejection(dest_path, "Destination path"))
        {
            return err;
        }
        match self
            .client
            .download(remote_path, dest_path.map(Path::new), None)
            .await
        {
            Ok(v) => normalize_result(v),
            Err(e) => map_error(e),
        }
    }

    async fn tool_approvals(&self, args: &Value) -> Value {
        let include_history = arg_bool(args, "include_history", false);
        match self.client.permissions_approvals(include_history).await {
            Ok(payload) => {
                let items = extract_approval_items(&payload);
                let approvals: Vec<Value> = items.iter().map(annotate_approval).collect();
                // Same extraction+filter as the watcher poll/sweep.
                let pending_count = pending_approval_items(&payload).len();
                let mut out = json!({
                    "ok": true,
                    "include_history": include_history,
                    "count": approvals.len(),
                    "pending_count": pending_count,
                    "smart_approve_enabled": smart_approve_enabled(),
                    "approvals": approvals,
                });
                // Unknown payload shape: keep the (redacted) raw payload so
                // nothing is silently dropped.
                let known_shape = payload.as_array().is_some()
                    || payload.as_object().is_some_and(|o| {
                        APPROVAL_LIST_KEYS
                            .iter()
                            .any(|k| o.get(*k).is_some_and(|v| v.is_array()))
                    });
                if !known_shape && payload.as_object().is_some_and(|o| !o.is_empty()) {
                    if let Some(obj) = out.as_object_mut() {
                        obj.insert("raw".to_string(), redact_sensitive(&payload));
                    }
                }
                out
            }
            Err(e) => map_error(e),
        }
    }

    async fn tool_approve(&self, args: &Value) -> Value {
        let Some(approval_id) = arg_str(args, "approval_id").or_else(|| arg_str(args, "id")) else {
            return missing_arg("approval_id");
        };
        let Some(decision) = arg_str(args, "decision") else {
            return missing_arg("decision");
        };
        let scope = arg_str(args, "scope");
        let Some((gateway_decision, gateway_scope)) = map_manual_decision(decision, scope) else {
            return json!({
                "ok": false,
                "code": "invalid_arguments",
                "error": format!(
                    "Invalid decision/scope: decision={decision:?} scope={scope:?}. \
                     Use decision allow|deny with scope once only; \
                     session/always/domain scope is never accepted."
                )
            });
        };
        // Broader-than-once scope is rejected for every tier, so reject
        // it before any gateway lookup: it must never reach the gateway,
        // and the caller gets the explicit error even if the lookup
        // would fail.
        if matches!(
            gateway_decision,
            "allow_session" | "allow_always" | "reject_always"
        ) {
            return json!({
                "ok": false,
                "code": "approval_scope_not_allowed",
                "error": BROADER_SCOPE_ERROR,
                "approval_id": approval_id,
                "decision": decision,
                "scope": scope,
            });
        }
        let note = arg_str(args, "note");

        // Classify from the pending payload when available so the manual
        // decision is logged with its tier. Manual allow_once/deny-once
        // is allowed for every tier (explicit supervisor action); every
        // broader scope was already rejected above. A failed lookup
        // downgrades the logged tier to unknown.
        let (info, assessment) = match self.client.permissions_approvals(false).await {
            Ok(payload) => {
                let found = extract_approval_items(&payload)
                    .into_iter()
                    .find(|i| approval_id_of(i) == approval_id);
                match found {
                    Some(item) => approval_assessment_of(&item),
                    None => {
                        let info = ApprovalInfo::new(
                            ApprovalAction::Egress,
                            format!("manual muse_approve for approval {approval_id} (not in pending list)"),
                        );
                        let assessment = Assessment {
                            tier: Tier::Unknown,
                            reason: "approval not found in pending list at decision time"
                                .to_string(),
                        };
                        (info, assessment)
                    }
                }
            }
            Err(_) => {
                let info = ApprovalInfo::new(
                    ApprovalAction::Egress,
                    format!(
                        "manual muse_approve for approval {approval_id} (pending lookup failed)"
                    ),
                );
                let assessment = Assessment {
                    tier: Tier::Unknown,
                    reason: "pending lookup failed before manual decision".to_string(),
                };
                (info, assessment)
            }
        };

        // Scope gate (defense in depth behind the early rejection):
        // reject, never silently downgrade, any broader-than-once
        // decision before anything reaches the gateway.
        if let Some(rejection) =
            manual_scope_rejection(assessment.tier, gateway_decision, gateway_scope)
        {
            return json!({
                "ok": false,
                "code": "approval_scope_not_allowed",
                "error": rejection,
                "approval_id": approval_id,
                "decision": decision,
                "scope": scope,
                "tier": assessment.tier.as_str(),
                "tier_reason": assessment.reason,
            });
        }

        match self
            .client
            .permissions_decide(approval_id, gateway_decision, gateway_scope, note)
            .await
        {
            Ok(resp) => {
                // Same approvals.log as auto-approvals, marked manual.
                let manual = Assessment {
                    tier: assessment.tier,
                    reason: format!(
                        "manual muse_approve decision={} scope={}; {}",
                        gateway_decision,
                        gateway_scope.unwrap_or("once"),
                        assessment.reason
                    ),
                };
                let mut logged_info = info;
                logged_info.description = format!("manual: {}", logged_info.description);
                log_auto_approval(&self.client.paths.approvals_log_dir, &logged_info, &manual);
                json!({
                    "ok": true,
                    "approval_id": approval_id,
                    "decision": decision,
                    "gateway_decision": gateway_decision,
                    "scope": gateway_scope,
                    "tier": assessment.tier.as_str(),
                    "tier_reason": assessment.reason,
                    "manual": true,
                    "result": redact_sensitive(&resp),
                })
            }
            Err(e) => map_error(e),
        }
    }

    async fn tool_raw(&self, args: &Value) -> Value {
        if !self.enable_raw {
            return json!({
                "ok": false,
                "code": "raw_disabled",
                "error": "muse_raw is disabled by default. Start the server with `mused mcp --enable-raw` or set MUSED_MCP_ENABLE_RAW=1 to enable it."
            });
        }
        let Some(method) = arg_str(args, "method") else {
            return missing_arg("method");
        };
        // The approval-decide route is blocked in raw: deciding through
        // raw would bypass muse_approve's once-only tier gate and its
        // audit log (a raw caller could grant allow_always/domain).
        if is_raw_blocked_route(method) {
            return json!({
                "ok": false,
                "code": "raw_route_blocked",
                "error": format!(
                    "muse_raw may not call {method:?}: approval decisions must go \
                     through muse_approve (scope once only, tier-classified and \
                     audit-logged). Broader scopes are not available on any path."
                ),
                "method": method,
            });
        }
        let path_params: Option<HashMap<String, String>> = args
            .get("path_params")
            .and_then(|v| v.as_object())
            .map(|obj| {
                obj.iter()
                    .map(|(k, v)| {
                        let s = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        (k.clone(), s)
                    })
                    .collect()
            });
        let body = args.get("body").filter(|v| !v.is_null());
        let query: Option<Vec<(String, String)>> =
            args.get("query").and_then(|v| v.as_object()).map(|obj| {
                obj.iter()
                    .map(|(k, v)| {
                        let s = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        (k.clone(), s)
                    })
                    .collect()
            });
        let timeout_secs = arg_f64(args, "timeout", 30.0).max(0.1);

        // Security invariant: muse_raw ALWAYS forces redact = true.
        match self
            .client
            .raw(
                method,
                path_params.as_ref(),
                body,
                query.as_deref(),
                Duration::from_secs_f64(timeout_secs),
                true,
            )
            .await
        {
            Ok(res) => json!({
                "ok": true,
                "method": method,
                "result": res,
            }),
            Err(e) => map_error(e),
        }
    }

    async fn tool_project_init(&self, args: &Value) -> Value {
        let Some(directory) = arg_str(args, "directory") else {
            return missing_arg("directory");
        };
        let title = arg_str(args, "title");
        let explicit_session = arg_str(args, "session_id");
        let force_new = arg_bool(args, "force_new", false);
        let dir_path = Path::new(directory);

        if !force_new && explicit_session.is_none() {
            match self.client.projects.entry_for(dir_path, true) {
                Ok(Some(existing)) => {
                    return json!({
                        "ok": true,
                        "created": false,
                        "project": existing,
                    });
                }
                Ok(None) => {}
                Err(e) => return map_error(e),
            }
        }

        let (session_id, created) = if let Some(sid) = explicit_session {
            (sid.to_string(), false)
        } else {
            let fallback_title = title.map(str::to_string).or_else(|| {
                dir_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
            });
            match self.client.thread_create(fallback_title.as_deref()).await {
                Ok(created_res) => {
                    let sid = created_res
                        .get("session_id")
                        .or_else(|| created_res.get("id"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    match sid {
                        Some(s) => (s, true),
                        None => {
                            return json!({
                                "ok": false,
                                "code": "gateway_error",
                                "error": "Muse did not return a session_id for the new thread."
                            });
                        }
                    }
                }
                Err(e) => return map_error(e),
            }
        };

        match self.client.projects.bind(dir_path, &session_id, title) {
            Ok(entry) => json!({
                "ok": true,
                "created": created,
                "project": entry,
            }),
            Err(e) => map_error(e),
        }
    }

    async fn tool_project_resolve(&self, args: &Value) -> Value {
        let Some(directory) = arg_str(args, "directory") else {
            return missing_arg("directory");
        };
        match self.client.projects.resolve_project(Path::new(directory)) {
            Ok(entry) => json!({
                "ok": true,
                "found": entry.is_some(),
                "project": entry,
            }),
            Err(e) => map_error(e),
        }
    }

    async fn tool_project_list(&self) -> Value {
        match self.client.projects.list_projects() {
            Ok(items) => json!({
                "ok": true,
                "count": items.len(),
                "projects": items,
            }),
            Err(e) => map_error(e),
        }
    }
}

// ---------------------------------------------------------------------------
// Sentinel egress approvals: extraction, classification, watcher
// ---------------------------------------------------------------------------

const APPROVAL_LIST_KEYS: &[&str] = &[
    "approvals",
    "pending",
    "items",
    "history",
    "decisions",
    "results",
    "data",
];

/// Extract approval items from a gateway payload (array root, or an
/// object wrapping lists under known keys). **All** list keys are
/// merged, deduplicated by approval id with the pending copy winning
/// over a decided one: first-key-wins let an empty `approvals: []`
/// (or a `history` list holding the decided copy) mask the live item
/// under `pending`, so a poll could report `pending_count=0` for an
/// approval another reader of the same endpoint could see (live
/// 2026-12-27). Two *pending* copies of one id with divergent
/// contents are unioned ([`merge_approval_copies`]): classifying the
/// benign copy would `allow_once` whatever the real approval is
/// (verifier-final B1). `muse_approvals`, the watcher poll, and the
/// final sweep all read through here plus [`pending_approval_items`],
/// so list and sweep can never disagree about what is pending in the
/// same payload.
fn extract_approval_items(payload: &Value) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::new();
    let mut push = |item: &Value| {
        if !item.is_object() {
            return;
        }
        let aid = approval_id_of(item);
        if !aid.is_empty() {
            if let Some(existing) = out.iter_mut().find(|e| approval_id_of(e) == aid) {
                if is_pending(item) && is_pending(existing) {
                    *existing = merge_approval_copies(existing, item);
                } else if is_pending(item) && !is_pending(existing) {
                    *existing = item.clone();
                }
                return;
            }
        }
        out.push(item.clone());
    };
    if let Some(arr) = payload.as_array() {
        for item in arr {
            push(item);
        }
    } else if let Some(obj) = payload.as_object() {
        for key in APPROVAL_LIST_KEYS {
            if let Some(arr) = obj.get(*key).and_then(|v| v.as_array()) {
                for item in arr {
                    push(item);
                }
            }
        }
    }
    out
}

/// The pending subset of a gateway payload — the single filter shared
/// by `muse_approvals`, the watcher poll, and the final sweep.
fn pending_approval_items(payload: &Value) -> Vec<Value> {
    extract_approval_items(payload)
        .into_iter()
        .filter(is_pending)
        .collect()
}

fn approval_id_of(item: &Value) -> String {
    for key in ["approval_id", "id"] {
        if let Some(val) = item.get(key) {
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

fn is_pending(item: &Value) -> bool {
    let status = item
        .get("status")
        .and_then(|v| v.as_str())
        .unwrap_or("pending")
        .trim()
        .to_ascii_lowercase();
    (status.is_empty() || status == "pending") && !approval_id_of(item).is_empty()
}

/// One string scalar found in an approval payload: (normalized key,
/// value, nesting depth). Depth only orders display preference (top
/// level first); classification and session attribution consider every
/// value at every depth.
type ApprovalScalar = (String, String, usize);

// Key normalization and the session/root-agent/classification key
// lists are shared with the ACP gate via `mused_core::approval`
// (`normalize_approval_key`, `is_session_id_key`, `is_root_agent_id_key`,
// `METHOD_KEYS`, `URL_KEYS`, `DOMAIN_KEYS`, `TOOL_KEYS`,
// `COMMAND_KEYS`, `DESCRIPTION_KEYS`, `PATH_KEYS`): the same Sentinel
// payload reaches both watchers, so a key one watcher recognizes must
// never be invisible to the other (verifier7 Critical 1). Root-agent
// ids live in a different namespace than session ids: a real Sentinel
// approval always carries the root agent of its own thread beside
// `session_ids` (live 2026-12-27), so a root claim is mapped through
// the approval's exhaustive session list, never compared against the
// session id itself (see `session_auto_approvable`).

/// Recursively collect every `(normalized_key, value)` string scalar in
/// an approval payload (keys normalized by [`normalize_approval_key`],
/// so `sessionIds`/`SESSION-ID`/`hrefs`/`httpMethods` match the same
/// lists the ACP watcher uses): top level, nested objects/arrays at any
/// depth (`details`, `request`, `metadata`, `trace`, ...), array
/// entries under their parent key (`session_ids: [...]`, `urls: [...]`),
/// and JSON-encoded string containers (a stringified
/// `runtime_request_trace`/`metadata`). Numeric/boolean session and
/// root-agent ids are collected too, so a foreign numeric id cannot
/// hide behind our string id. This replaces first-match-per-key
/// extraction: a benign top-level
/// `GET https://example.com` (or our `session_id`) must not mask a nested
/// `POST .../channels/1/messages` (or another session's id under the
/// same key inside `metadata`).
///
/// `truncated` is set when nesting exceeds the depth cap with content
/// still unexplored; callers then fail closed (tier at least unknown,
/// session attribution unprovable) instead of trusting a partial scan.
fn collect_approval_scalars(
    value: &Value,
    key: Option<&str>,
    depth: usize,
    out: &mut Vec<ApprovalScalar>,
    truncated: &mut bool,
) {
    match value {
        Value::Object(map) => {
            if depth > 8 {
                if !map.is_empty() {
                    *truncated = true;
                }
                return;
            }
            // An object under an identity key (`session_ids: {"0": …}`,
            // `session_id: {"value": …}`) is an unreadable claim: fail
            // closed (truncated) instead of interpreting a shape we
            // do not know (verifier-final B2). Children are still
            // scanned for any readable claim they carry.
            if key.is_some_and(|k| is_session_id_key(k) || is_root_agent_id_key(k)) {
                *truncated = true;
            }
            for (k, item) in map {
                let normalized = normalize_approval_key(k);
                // A session/thread/chat (or root-agent) object claims
                // attribution through its `id` child: `thread:
                // {"id": …}` is a session claim even though bare `id`
                // is not.
                let effective = match key {
                    Some(parent)
                        if is_session_container_key(parent)
                            && matches!(normalized.as_str(), "id" | "ids") =>
                    {
                        "sessionid".to_string()
                    }
                    Some(parent)
                        if is_root_container_key(parent)
                            && matches!(normalized.as_str(), "id" | "ids") =>
                    {
                        "rootagentid".to_string()
                    }
                    _ => normalized,
                };
                collect_approval_scalars(item, Some(&effective), depth + 1, out, truncated);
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
                collect_approval_scalars(item, key, depth + 1, out, truncated);
            }
        }
        Value::String(text) => {
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return;
            }
            if let Some(k) = key {
                out.push((k.to_string(), trimmed.to_string(), depth));
            }
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if depth > 8 {
                    *truncated = true;
                } else if let Ok(parsed) = serde_json::from_str::<Value>(trimmed) {
                    collect_approval_scalars(&parsed, key, depth + 1, out, truncated);
                }
            }
        }
        Value::Number(_) | Value::Bool(_) => {
            if let Some(k) = key.filter(|k| is_session_id_key(k) || is_root_agent_id_key(k)) {
                out.push((k.to_string(), value.to_string(), depth));
            }
        }
        Value::Null => {}
    }
}

fn approval_scalars(item: &Value) -> (Vec<ApprovalScalar>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    collect_approval_scalars(item, None, 0, &mut out, &mut truncated);
    (out, truncated)
}

/// Distinct values for `keys` among collected scalars, shallowest first
/// (then key priority, then encounter order), capped at `cap`. Exceeding
/// the cap sets `truncated`: the caller floors the tier at unknown, so
/// flooding benign values to push a red one past the cap can never
/// manufacture a green/yellow verdict.
fn approval_values(
    scalars: &[ApprovalScalar],
    keys: &[&str],
    cap: usize,
    truncated: &mut bool,
) -> Vec<String> {
    let mut matched: Vec<(usize, usize, usize, &str)> = scalars
        .iter()
        .enumerate()
        .filter_map(|(idx, (key, value, depth))| {
            keys.iter()
                .position(|k| *k == key.as_str())
                .map(|priority| (*depth, priority, idx, value.as_str()))
        })
        .collect();
    matched.sort();
    let mut out: Vec<String> = Vec::new();
    for (_, _, _, value) in matched {
        if !out.iter().any(|v| v == value) {
            out.push(value.to_string());
        }
    }
    if out.len() > cap {
        *truncated = true;
        out.truncate(cap);
    }
    out
}

/// Every session/thread/chat id an approval claims, at any nesting level
/// (same key repeated in nested containers included), sorted and
/// deduplicated. Empty = unscoped.
fn session_ids_from(scalars: &[ApprovalScalar]) -> Vec<String> {
    let mut out: Vec<String> = scalars
        .iter()
        .filter(|(key, _, _)| is_session_id_key(key))
        .map(|(_, value, _)| value.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn approval_session_ids(item: &Value) -> Vec<String> {
    let (scalars, _) = approval_scalars(item);
    session_ids_from(&scalars)
}

/// Every root-agent id an approval claims, at any nesting level, sorted
/// and deduplicated. Display/audit only: attribution maps these
/// through the session list (see [`session_auto_approvable`]).
fn root_agent_ids_from(scalars: &[ApprovalScalar]) -> Vec<String> {
    let mut out: Vec<String> = scalars
        .iter()
        .filter(|(key, _, _)| is_root_agent_id_key(key))
        .map(|(_, value, _)| value.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

fn approval_root_agent_ids(item: &Value) -> Vec<String> {
    let (scalars, _) = approval_scalars(item);
    root_agent_ids_from(&scalars)
}

/// Severity rank mirroring `mused_core::approval` (red worst, then
/// unknown, which must prompt rather than auto-approve).
fn tier_rank(tier: Tier) -> u8 {
    match tier {
        Tier::Green => 0,
        Tier::Yellow => 1,
        Tier::Unknown => 2,
        Tier::Red => 3,
    }
}

/// Join classification signal values for the aggregate candidate, capped
/// so a hostile payload cannot make classification unbounded. Cutting
/// anything sets `truncated` (unknown floor): per-value candidates still
/// see each full value, but a combined-token signal split across the cut
/// must not slip through as green/yellow.
fn joined_signals(
    values: &[String],
    separator: &str,
    cap_chars: usize,
    truncated: &mut bool,
) -> String {
    let joined = values.join(separator);
    if joined.chars().count() > cap_chars {
        *truncated = true;
        joined.chars().take(cap_chars).collect()
    } else {
        joined
    }
}

/// Generic MCP argument keys whose values can carry the real destination
/// or command while the tool name stays benign (`fetch` with
/// `address=https://shop.example/checkout`, `get_data` with
/// `input="rm -rf ..."`). Values under these keys are extracted
/// recursively and judged by shape in `approval_assessment_of`
/// (mirroring the ACP gate): URL-like values as egress under every
/// collected method, command-like values as exec, worst tier wins.
/// Ordinary prose under the same keys is neither and does not escalate.
/// Unlike the ACP caps, exceeding a depth/count cap here sets
/// `truncated`, flooring the tier at unknown: flooding benign argument
/// values to push a red one past a cap must not manufacture a
/// green/yellow verdict.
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
        let has_content = match value {
            Value::String(text) => !text.trim().is_empty(),
            Value::Array(items) => !items.is_empty(),
            Value::Object(map) => !map.is_empty(),
            _ => false,
        };
        if has_content {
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

/// Every `(argument_key, string_leaf)` in an approval payload, at any
/// nesting level (including inside JSON-encoded string containers),
/// deduplicated and capped at 64 distinct values. Exceeding the cap (or
/// the scan depth/count caps) sets `truncated`: the caller floors the
/// tier at unknown, so a red value pushed past the cap by flooding
/// benign ones can never auto-approve.
fn argument_values(item: &Value, truncated: &mut bool) -> Vec<(String, String)> {
    fn walk(value: &Value, out: &mut Vec<(String, String)>, depth: usize, truncated: &mut bool) {
        if depth > 8 || out.len() >= 8192 {
            let has_content = match value {
                Value::String(text) => !text.trim().is_empty(),
                Value::Array(items) => !items.is_empty(),
                Value::Object(map) => !map.is_empty(),
                _ => false,
            };
            if has_content {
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
    walk(item, &mut collected, 0, truncated);
    let mut seen = HashSet::new();
    let mut out: Vec<(String, String)> = collected
        .into_iter()
        .filter(|entry| seen.insert(entry.clone()))
        .collect();
    if out.len() > 64 {
        *truncated = true;
        out.truncate(64);
    }
    out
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

/// Classify a Sentinel approval payload item worst-of over **every**
/// method/url/domain/tool/command/description/path value and every
/// generic argument-key value (`address`/`code`/`input`/`body`/
/// `payload`/`args`/`arguments`) found at any nesting level, like the
/// ACP gate. These are egress requests, so the
/// action is always `Egress`. Candidates:
///
/// - the base (shallowest values; what a simple payload displays/logs),
/// - every method x url/domain combination (a `POST` in one container
///   paired with a messaging URL in another is still a send),
/// - an aggregate of all descriptions + all tool names per method
///   (combined-token signals split across fields),
/// - each tool and each description alone per method (a benign
///   "list messages" field must not mask a nested "message" field),
/// - each command and each path alone (independent worst signals),
/// - each generic argument value by shape: URL-like values as egress
///   under every collected method, command-like values as exec
///   (ordinary prose under those keys does not escalate).
///
/// The worst tier wins; ties keep the earliest candidate, so a uniformly
/// benign payload reports its shallowest method/url. Caps on distinct
/// values and on scan depth fail closed to at least `Unknown` when
/// exceeded. This single classification feeds the watcher
/// (`try_smart_approve`), `muse_approvals` tier annotation, approval
/// summaries, and the `muse_approve` manual-decision tier/log, so no
/// path can see a greener tier than another.
fn approval_assessment_of(item: &Value) -> (ApprovalInfo, Assessment) {
    let (scalars, mut truncated) = approval_scalars(item);
    let methods = approval_values(&scalars, METHOD_KEYS, 16, &mut truncated);
    let mut urls = approval_values(&scalars, URL_KEYS, 16, &mut truncated);
    // Domain/host/target values are url candidates too (a nested
    // `domain: discord.com` behind a benign top-level url still counts),
    // but only when they look like a host; a bare word under `target`
    // is not a destination.
    for domain in approval_values(&scalars, DOMAIN_KEYS, 16, &mut truncated) {
        if (domain.contains('.') || domain.eq_ignore_ascii_case("localhost"))
            && !urls.contains(&domain)
        {
            if urls.len() >= 16 {
                truncated = true;
            } else {
                urls.push(domain);
            }
        }
    }
    let tools = approval_values(&scalars, TOOL_KEYS, 32, &mut truncated);
    let commands = approval_values(&scalars, COMMAND_KEYS, 32, &mut truncated);
    let descriptions = approval_values(&scalars, DESCRIPTION_KEYS, 32, &mut truncated);
    let paths = approval_values(&scalars, PATH_KEYS, 32, &mut truncated);

    let method_opts: Vec<Option<String>> = if methods.is_empty() {
        vec![None]
    } else {
        methods.into_iter().map(Some).collect()
    };
    let url_opts: Vec<Option<String>> = if urls.is_empty() {
        vec![None]
    } else {
        urls.into_iter().map(Some).collect()
    };

    let base_description = match descriptions.first() {
        Some(d) => d.clone(),
        None => {
            let target = url_opts[0].as_deref().unwrap_or("network request");
            match method_opts[0].as_deref() {
                Some(m) => format!("egress {m} {target}"),
                None => format!("egress {target}"),
            }
        }
    };
    let make_info = |description: String,
                     tool_name: Option<String>,
                     command: Option<String>,
                     path: Option<String>,
                     url: Option<String>,
                     method: Option<String>| {
        let mut info = ApprovalInfo::new(ApprovalAction::Egress, description);
        info.tool_name = tool_name;
        info.command = command;
        info.path = path;
        info.url = url;
        info.method = method;
        info
    };
    // Neutral signals isolate the dimension under test: a benign public
    // GET url and a description/tool with no red tokens, so the
    // candidate verdict is that dimension's own (plus the method's).
    const NEUTRAL_DESCRIPTION: &str = "egress request";
    let benign_url = || Some("https://example.com/".to_string());

    let base = make_info(
        base_description.clone(),
        tools.first().cloned(),
        commands.first().cloned(),
        paths.first().cloned(),
        url_opts[0].clone(),
        method_opts[0].clone(),
    );
    let base_assessment = classify(&base);
    let mut worst = (base, base_assessment);
    if worst.1.tier == Tier::Red {
        return worst;
    }
    let consider = |info: ApprovalInfo, worst: &mut (ApprovalInfo, Assessment)| {
        let assessment = classify(&info);
        if tier_rank(assessment.tier) > tier_rank(worst.1.tier) {
            *worst = (info, assessment);
        }
    };

    // Every method x url/domain combination.
    for method in &method_opts {
        for url in &url_opts {
            consider(
                make_info(
                    base_description.clone(),
                    None,
                    None,
                    None,
                    url.clone(),
                    method.clone(),
                ),
                &mut worst,
            );
            if worst.1.tier == Tier::Red {
                return worst;
            }
        }
    }
    // Aggregate descriptions + tool names per method: combined-token
    // signals ("set" in one field, "permissions" in another; a sending
    // verb that only turns red with a submitting method) still count.
    if !descriptions.is_empty() || !tools.is_empty() {
        let aggregate_description = if descriptions.is_empty() {
            NEUTRAL_DESCRIPTION.to_string()
        } else {
            joined_signals(&descriptions, " ; ", 8000, &mut truncated)
        };
        let aggregate_tool = if tools.is_empty() {
            None
        } else {
            Some(joined_signals(&tools, " ", 2000, &mut truncated))
        };
        for method in &method_opts {
            consider(
                make_info(
                    aggregate_description.clone(),
                    aggregate_tool.clone(),
                    None,
                    None,
                    benign_url(),
                    method.clone(),
                ),
                &mut worst,
            );
            if worst.1.tier == Tier::Red {
                return worst;
            }
        }
    }
    // Each tool / description alone per method, so benign fields cannot
    // mask a red one in the aggregate (and vice versa).
    for tool in &tools {
        for method in &method_opts {
            consider(
                make_info(
                    NEUTRAL_DESCRIPTION.to_string(),
                    Some(tool.clone()),
                    None,
                    None,
                    benign_url(),
                    method.clone(),
                ),
                &mut worst,
            );
            if worst.1.tier == Tier::Red {
                return worst;
            }
        }
    }
    for description in &descriptions {
        for method in &method_opts {
            consider(
                make_info(
                    description.clone(),
                    None,
                    None,
                    None,
                    benign_url(),
                    method.clone(),
                ),
                &mut worst,
            );
            if worst.1.tier == Tier::Red {
                return worst;
            }
        }
    }
    // Each command / path alone: independent worst signals (a nested
    // `rm -rf` or secret path behind a benign GET is still red).
    for command in &commands {
        consider(
            make_info(
                base_description.clone(),
                None,
                Some(command.clone()),
                None,
                benign_url(),
                Some("GET".to_string()),
            ),
            &mut worst,
        );
        if worst.1.tier == Tier::Red {
            return worst;
        }
    }
    for path in &paths {
        consider(
            make_info(
                base_description.clone(),
                None,
                None,
                Some(path.clone()),
                benign_url(),
                Some("GET".to_string()),
            ),
            &mut worst,
        );
        if worst.1.tier == Tier::Red {
            return worst;
        }
    }

    // Generic argument keys (`address`/`code`/`input`/`body`/`payload`/
    // `args`/`arguments`, recursively, every string leaf under them): a
    // benign top-level GET must not hide the real destination or command
    // nested in `details: {address: "https://shop.example/checkout"}` or
    // `details: {input: "rm -rf ..."}`. URL-like values are judged as
    // egress under every collected method (a nested POST paired with a
    // messaging address is still a send), command-like values as exec,
    // worst tier wins. Caps fail closed via `truncated`, like every
    // other dimension above.
    let arguments = argument_values(item, &mut truncated);
    for (key, value) in &arguments {
        let mut argument_urls = url_candidates(key, value);
        if argument_urls.len() > 8 {
            truncated = true;
            argument_urls.truncate(8);
        }
        for url in argument_urls {
            for method in &method_opts {
                consider(
                    make_info(
                        NEUTRAL_DESCRIPTION.to_string(),
                        None,
                        None,
                        None,
                        Some(url.clone()),
                        method.clone(),
                    ),
                    &mut worst,
                );
                if worst.1.tier == Tier::Red {
                    return worst;
                }
            }
        }
        if looks_like_command(value) {
            consider(
                make_info(
                    NEUTRAL_DESCRIPTION.to_string(),
                    None,
                    Some(value.clone()),
                    None,
                    benign_url(),
                    Some("GET".to_string()),
                ),
                &mut worst,
            );
            if worst.1.tier == Tier::Red {
                return worst;
            }
        }
    }

    if truncated && tier_rank(worst.1.tier) < tier_rank(Tier::Unknown) {
        worst.1 = Assessment {
            tier: Tier::Unknown,
            reason: "approval metadata too large or deeply nested to classify exhaustively; fail closed and prompt"
                .to_string(),
        };
    }
    worst
}

/// Redacted approval item annotated with its classification tier.
fn annotate_approval(item: &Value) -> Value {
    let (_info, assessment) = approval_assessment_of(item);
    let mut out = redact_sensitive(item);
    if let Some(obj) = out.as_object_mut() {
        obj.insert("tier".to_string(), json!(assessment.tier.as_str()));
        obj.insert("tier_reason".to_string(), json!(assessment.reason));
        if let Some(url) = obj.get("url").and_then(|v| v.as_str()).map(str::to_string) {
            obj.insert("url".to_string(), json!(redact_summary(&url)));
        }
    }
    out
}

/// Compact pending summary for send/wait results (no raw payload).
/// `preexisting` marks approvals already pending at the watcher's first
/// poll (baseline): reported for a manual decision, never auto-approved.
/// `None` (JSON null) when the baseline was never established, so it is
/// unknown whether the approval predates this turn.
fn approval_summary(item: &Value, preexisting: Option<bool>) -> Value {
    let (info, assessment) = approval_assessment_of(item);
    json!({
        "approval_id": approval_id_of(item),
        // Two pending copies of this id diverged and were unioned;
        // method/url/session_ids below already cover every copy.
        "divergent_duplicate_copies": item
            .get(DIVERGENT_DUPLICATE_KEY)
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        "tier": assessment.tier.as_str(),
        "tier_reason": assessment.reason,
        "method": info.method,
        "url": info.url.as_deref().map(redact_summary),
        "description": redact_summary(&info.description),
        // Display only, capped; attribution checks every id.
        "session_ids": approval_session_ids(item).into_iter().take(32).collect::<Vec<_>>(),
        // Display only, capped; mapped via the session list, not a veto.
        "root_agent_ids": approval_root_agent_ids(item).into_iter().take(32).collect::<Vec<_>>(),
        "preexisting": preexisting,
        "hint": "Decide with muse_approve (manual; scope once only for every tier, \
                 session/always/domain never) or in the Muse app.",
    })
}

/// Map the tool-level `allow|deny` + optional scope onto gateway decision
/// values. Gateway vocabulary (proven in ACP `map_egress_decision` and the
/// CLI `permissions approve` default): `allow_once` (no scope),
/// `allow_session` + scope `session`, `allow_always` + scope `domain`,
/// `reject_once` (no scope), `reject_always` + scope `domain`.
///
/// Parsing a broader scope here does not authorise it:
/// [`manual_scope_rejection`] rejects every session/always/domain
/// decision for every tier before the gateway is called, so those
/// gateway values never leave this process via `muse_approve`. They are
/// parsed only so the caller gets that explicit error instead of a
/// generic argument error. Session scope was revoked because the
/// gateway's session-scope semantics are unproven: if it covers later
/// requests in the session regardless of tier/domain, one green
/// allow_session could silently swallow a later red request the
/// classifier never sees.
fn map_manual_decision(
    decision: &str,
    scope: Option<&str>,
) -> Option<(&'static str, Option<&'static str>)> {
    let decision = decision.trim().to_ascii_lowercase();
    let scope = scope.map(|s| s.trim().to_ascii_lowercase());
    let scope = scope.as_deref();
    match (decision.as_str(), scope) {
        ("allow" | "allow_once", None | Some("once" | "allow_once")) => Some(("allow_once", None)),
        ("allow" | "allow_session", Some("session" | "allow_session")) => {
            Some(("allow_session", Some("session")))
        }
        ("allow_session", None) => Some(("allow_session", Some("session"))),
        ("allow" | "allow_always", Some("always" | "domain" | "allow_always")) => {
            Some(("allow_always", Some("domain")))
        }
        ("allow_always", None) => Some(("allow_always", Some("domain"))),
        ("deny" | "reject" | "reject_once" | "deny_once", None | Some("once" | "reject_once")) => {
            Some(("reject_once", None))
        }
        (
            "deny" | "reject" | "reject_always" | "deny_always",
            Some("always" | "domain" | "reject_always"),
        ) => Some(("reject_always", Some("domain"))),
        ("reject_always" | "deny_always", None) => Some(("reject_always", Some("domain"))),
        _ => None,
    }
}

/// Why broader-than-once scope is never accepted via `muse_approve`.
const BROADER_SCOPE_ERROR: &str = "scope \"session\"/\"always\"/\"domain\" is not allowed \
    via muse_approve: a standing decision could silently cover future requests, \
    including red ones the classifier would never prompt for (the gateway's \
    session-scope semantics are unproven, and a domain can later serve red \
    requests). Use scope once instead. The broader scope was rejected, not \
    downgraded.";

/// Scope gate for a manual `muse_approve` decision, applied before the
/// gateway call. Returns `Some(error)` when the requested scope is not
/// permitted; the decision is then rejected outright, never silently
/// downgraded to a narrower scope.
///
/// Only once is permitted, for every tier (`allow_once` or deny-once,
/// including red/unknown as an explicit supervisor action).
/// Session/always/domain scope is rejected for every tier: a standing
/// decision could auto-allow later red requests the classifier never
/// sees.
fn manual_scope_rejection(
    _tier: Tier,
    gateway_decision: &str,
    gateway_scope: Option<&str>,
) -> Option<String> {
    match gateway_decision {
        "allow_once" | "reject_once" => None,
        "allow_session" | "allow_always" | "reject_always" => Some(BROADER_SCOPE_ERROR.to_string()),
        other => Some(format!(
            "decision {other:?} with scope {gateway_scope:?} is not allowed via muse_approve."
        )),
    }
}

/// Gateway routes `muse_raw` must never call: the approval-decide route
/// would bypass `muse_approve`'s once-only scope gate and audit log.
fn is_raw_blocked_route(method: &str) -> bool {
    method.trim() == "egress.approval.decide"
}

const WATCHER_POLL_INTERVAL: Duration = Duration::from_secs(2);
const WATCHER_MAX_DECIDE_ATTEMPTS: u32 = 3;

#[derive(Default)]
struct WatcherOutcome {
    auto_approved: Vec<Value>,
    last_pending: Vec<Value>,
    baseline_ids: HashSet<String>,
    /// True once the pre-existing baseline is known (or when pre-existing
    /// pendings count, i.e. wait_reply). The final sweep must not
    /// auto-approve for a send whose baseline was never established:
    /// it cannot tell this turn's approvals from pre-existing ones.
    baseline_established: bool,
    decided_ids: HashSet<String>,
    error: Option<String>,
}

/// Background smart-approve watcher for one send/wait call. Polls pending
/// Sentinel approvals; green/yellow (smart enabled) approvals provably
/// attributable to this call's session (every session id in their
/// metadata is ours) are allowed once and logged. Everything else —
/// red/unknown, unscoped, mixed/foreign-session, baseline (pre-existing)
/// approvals, and anything seen while our own session is unknown — is
/// left pending and reported in `pending_approvals`, never silently
/// dropped. Endpoint errors are recorded, never propagated. The task is
/// always stopped and joined (or aborted after a short grace) by
/// [`ApprovalWatcher::finish`].
pub(crate) struct ApprovalWatcher {
    stop: Arc<AtomicBool>,
    handle: tokio::task::JoinHandle<WatcherOutcome>,
    client: Arc<MuseClient>,
    session_id: Option<String>,
    exclude_preexisting: bool,
    /// Send only: when `session_id` was unknown up front, the send result
    /// may name it, and the final sweep may then auto-approve approvals
    /// attributable to that session. Wait_reply never resolves a session
    /// this way — without a session_id it auto-approves nothing.
    resolve_session_from_result: bool,
}

impl ApprovalWatcher {
    pub(crate) fn start(
        client: Arc<MuseClient>,
        session_id: Option<String>,
        exclude_preexisting: bool,
        resolve_session_from_result: bool,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_child = Arc::clone(&stop);
        let task_client = Arc::clone(&client);
        let task_session = session_id.clone();
        let handle = tokio::spawn(async move {
            let mut outcome = WatcherOutcome {
                baseline_established: !exclude_preexisting,
                ..WatcherOutcome::default()
            };
            let mut baseline: Option<HashSet<String>> = if exclude_preexisting {
                None
            } else {
                Some(HashSet::new())
            };
            let mut attempts: HashMap<String, u32> = HashMap::new();
            let mut decided: HashSet<String> = HashSet::new();
            loop {
                if stop_child.load(Ordering::Relaxed) {
                    break;
                }
                let poll = tokio::time::timeout(
                    Duration::from_secs(4),
                    task_client.permissions_approvals(false),
                )
                .await;
                match poll {
                    Ok(Ok(payload)) => {
                        outcome.error = None;
                        let pending: Vec<Value> = pending_approval_items(&payload);
                        if baseline.is_none() {
                            // First successful poll = baseline. These may
                            // predate the turn or have raced in before
                            // this poll, so none is auto-approved — but
                            // every one is reported (marked preexisting)
                            // so a red/unknown approval from this turn is
                            // never silently invisible.
                            let base: HashSet<String> =
                                pending.iter().map(approval_id_of).collect();
                            outcome.baseline_ids = base.clone();
                            outcome.baseline_established = true;
                            baseline = Some(base);
                            outcome.last_pending = pending
                                .iter()
                                .map(|item| approval_summary(item, Some(true)))
                                .collect();
                        } else {
                            let base = baseline.clone().unwrap_or_default();
                            let mut still_pending = Vec::new();
                            for item in &pending {
                                let aid = approval_id_of(item);
                                match watcher_pending_action(
                                    item,
                                    task_session.as_deref(),
                                    &base,
                                    true,
                                    &decided,
                                    true,
                                ) {
                                    WatcherPendingAction::Skip => {}
                                    WatcherPendingAction::Report { preexisting } => {
                                        still_pending.push(approval_summary(item, preexisting));
                                    }
                                    WatcherPendingAction::TryAuto => {
                                        match try_smart_approve(&task_client, item, &mut attempts)
                                            .await
                                        {
                                            SmartApprove::Approved(summary) => {
                                                decided.insert(aid.clone());
                                                outcome.decided_ids.insert(aid);
                                                outcome.auto_approved.push(summary);
                                            }
                                            SmartApprove::LeftPending => {
                                                still_pending
                                                    .push(approval_summary(item, Some(false)));
                                            }
                                        }
                                    }
                                }
                            }
                            outcome.last_pending = still_pending;
                        }
                    }
                    Ok(Err(e)) => {
                        outcome.error = Some(e.to_string());
                    }
                    Err(_elapsed) => {
                        outcome.error = Some("approval poll timed out after 4s".to_string());
                    }
                }
                // Interruptible sleep so finish() is prompt.
                let mut waited = Duration::ZERO;
                while waited < WATCHER_POLL_INTERVAL && !stop_child.load(Ordering::Relaxed) {
                    let step = Duration::from_millis(100);
                    tokio::time::sleep(step).await;
                    waited += step;
                }
            }
            outcome
        });
        Self {
            stop,
            handle,
            client,
            session_id,
            exclude_preexisting,
            resolve_session_from_result,
        }
    }

    /// Stop the watcher, run one final sweep, and merge
    /// `pending_approvals` (plus auto-approved/error fields when present)
    /// into the tool result. Never fails the result.
    pub(crate) async fn finish(self, mut result: Value) -> Value {
        self.stop.store(true, Ordering::Relaxed);
        let abort = self.handle.abort_handle();
        let mut outcome = match tokio::time::timeout(Duration::from_secs(5), self.handle).await {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(_)) => WatcherOutcome {
                error: Some("approval watcher task failed".to_string()),
                ..WatcherOutcome::default()
            },
            Err(_elapsed) => {
                // Stuck in a gateway request: abort so no task leaks.
                abort.abort();
                WatcherOutcome {
                    error: Some(
                        "approval watcher did not stop within 5s and was aborted".to_string(),
                    ),
                    ..WatcherOutcome::default()
                }
            }
        };

        // Effective session for the final sweep. A send that started
        // without a session_id auto-approved nothing while polling; if
        // its result names the session, the sweep may approve approvals
        // attributable to that session only. Wait_reply never resolves a
        // session from its result.
        let effective_session = self.session_id.clone().or_else(|| {
            if self.resolve_session_from_result {
                result_session_id(&result)
            } else {
                None
            }
        });
        // A send whose baseline poll never succeeded cannot distinguish
        // this turn's approvals from pre-existing ones: report only.
        let sweep_may_auto_approve = !self.exclude_preexisting || outcome.baseline_established;

        // Final sweep: accurate still-pending list, and one last chance to
        // smart-approve anything that appeared as the turn ended.
        let mut pending_summaries = outcome.last_pending.clone();
        let sweep = tokio::time::timeout(
            Duration::from_secs(4),
            self.client.permissions_approvals(false),
        )
        .await;
        match sweep {
            Ok(Ok(payload)) => {
                outcome.error = None;
                let mut attempts: HashMap<String, u32> = HashMap::new();
                let mut still_pending = Vec::new();
                // Baseline approvals are reported here too (marked
                // preexisting), not filtered out: one may be this
                // turn's approval that raced in before the first poll.
                let baseline_known = !self.exclude_preexisting || outcome.baseline_established;
                for item in pending_approval_items(&payload) {
                    match watcher_pending_action(
                        &item,
                        effective_session.as_deref(),
                        &outcome.baseline_ids,
                        baseline_known,
                        &outcome.decided_ids,
                        sweep_may_auto_approve,
                    ) {
                        WatcherPendingAction::Skip => {}
                        WatcherPendingAction::Report { preexisting } => {
                            still_pending.push(approval_summary(&item, preexisting));
                        }
                        WatcherPendingAction::TryAuto => {
                            match try_smart_approve(&self.client, &item, &mut attempts).await {
                                SmartApprove::Approved(summary) => {
                                    outcome.auto_approved.push(summary);
                                }
                                SmartApprove::LeftPending => {
                                    still_pending.push(approval_summary(&item, Some(false)));
                                }
                            }
                        }
                    }
                }
                pending_summaries = still_pending;
            }
            Ok(Err(e)) => {
                if outcome.error.is_none() {
                    outcome.error = Some(e.to_string());
                }
            }
            Err(_elapsed) => {
                if outcome.error.is_none() {
                    outcome.error = Some("final approval sweep timed out after 4s".to_string());
                }
            }
        }
        if let Some(obj) = result.as_object_mut() {
            obj.insert(
                "pending_approvals".to_string(),
                Value::Array(pending_summaries),
            );
            if !outcome.auto_approved.is_empty() {
                obj.insert(
                    "auto_approved_approvals".to_string(),
                    Value::Array(outcome.auto_approved),
                );
            }
            if let Some(err) = outcome.error {
                obj.insert(
                    "approval_watcher_error".to_string(),
                    json!(redact_summary(&err)),
                );
            }
        }
        result
    }
}

/// Fail-closed auto-approve attribution: an approval may be smart-approved
/// only when our session is known AND *every* session/thread/chat id in
/// the approval's metadata — every key, every nesting level, arrays and
/// JSON-encoded containers included, the same key repeated in a nested
/// container included — is ours. Any-match is not enough: another
/// session's approval can carry our id at the top level and its own
/// under `metadata.session_id`. Mixed or foreign metadata, unscoped
/// approvals (no session id at all), metadata too deeply nested to
/// scan exhaustively, and anything seen while our session is unknown
/// (`None`) are reported only, never auto-approved.
///
/// Root-agent ids are *not* a veto. They name the agent instance, not
/// the session — a different namespace — and a real Sentinel approval
/// always carries its own thread's root beside `session_ids` (live
/// 2026-12-27: `session_ids=["af06fc75…"]` exactly ours,
/// `root_agent_ids=["29dfccaa…"]`, yellow, preexisting=false; the old
/// any-root-claim veto therefore blocked every real approval until it
/// timed out). The mapping proof for a root id is the approval's own
/// exhaustive session list: Sentinel enumerates every session the
/// approval covers in `session_ids`, so when that list is non-empty
/// and entirely ours, every root in the same record is acting for our
/// session. A root claim with a foreign, mixed, or missing session
/// list still fails closed above. This trusts Sentinel's session
/// attribution completeness — the same trust a rootless approval
/// already required; disclosing the root adds information, not risk.
fn session_auto_approvable(item: &Value, session_id: Option<&str>) -> bool {
    let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return false;
    };
    let (scalars, truncated) = approval_scalars(item);
    if truncated {
        // Part of the metadata was too deeply nested to scan, so
        // all-match cannot be proven.
        return false;
    }
    let claimed = session_ids_from(&scalars);
    !claimed.is_empty() && claimed.iter().all(|c| c == sid)
}

/// What the watcher does with one pending approval.
#[derive(Debug, PartialEq, Eq)]
enum WatcherPendingAction {
    /// Already decided by this watcher; neither reported nor re-decided.
    Skip,
    /// Left pending and included in `pending_approvals`.
    Report { preexisting: Option<bool> },
    /// Eligible for a smart-approve attempt (tier/smart checks still run
    /// in `try_smart_approve`; red/unknown then fall back to reported).
    TryAuto,
}

/// Decide one pending approval's watcher action. Baseline approvals are
/// reported (marked preexisting) but never auto-approved, even when they
/// are provably ours and green/yellow: they may predate this turn, or
/// have raced in before the first poll — either way the supervisor sees
/// them in `pending_approvals` and decides manually.
fn watcher_pending_action(
    item: &Value,
    session_id: Option<&str>,
    baseline_ids: &HashSet<String>,
    baseline_known: bool,
    decided_ids: &HashSet<String>,
    may_auto_approve: bool,
) -> WatcherPendingAction {
    let aid = approval_id_of(item);
    if decided_ids.contains(&aid) {
        return WatcherPendingAction::Skip;
    }
    let preexisting = if baseline_known {
        Some(baseline_ids.contains(&aid))
    } else {
        None
    };
    if preexisting == Some(true) || !may_auto_approve || !session_auto_approvable(item, session_id)
    {
        return WatcherPendingAction::Report { preexisting };
    }
    WatcherPendingAction::TryAuto
}

/// Session id named by a send result (`session_id`/`thread_id`/`chat_id`,
/// top-level or under a wrapped `result` object), if any. A session-less
/// send now resolves and names the real session; null/empty values mean
/// resolution failed, the session is still unknown, and nothing may be
/// auto-approved.
fn result_session_id(result: &Value) -> Option<String> {
    fn pick(obj: &Value) -> Option<String> {
        ["session_id", "thread_id", "chat_id"]
            .iter()
            .find_map(|key| {
                obj.get(*key)
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            })
    }
    pick(result).or_else(|| {
        result
            .get("result")
            .filter(|v| v.is_object())
            .and_then(pick)
    })
}

enum SmartApprove {
    Approved(Value),
    LeftPending,
}

/// Smart-approve one pending item if smart mode is on and the tier is
/// green/yellow. Red/unknown and smart-off always stay pending.
async fn try_smart_approve(
    client: &MuseClient,
    item: &Value,
    attempts: &mut HashMap<String, u32>,
) -> SmartApprove {
    if !smart_approve_enabled() {
        return SmartApprove::LeftPending;
    }
    let (info, assessment) = approval_assessment_of(item);
    if !matches!(assessment.tier, Tier::Green | Tier::Yellow) {
        return SmartApprove::LeftPending;
    }
    let aid = approval_id_of(item);
    let count = attempts.entry(aid.clone()).or_insert(0);
    if *count >= WATCHER_MAX_DECIDE_ATTEMPTS {
        return SmartApprove::LeftPending;
    }
    *count += 1;
    let decide = tokio::time::timeout(
        Duration::from_secs(10),
        client.permissions_decide(&aid, "allow_once", None, Some("mused smart auto-approve")),
    )
    .await;
    match decide {
        Ok(Ok(_)) => {
            log_auto_approval(&client.paths.approvals_log_dir, &info, &assessment);
            SmartApprove::Approved(json!({
                "approval_id": aid,
                "tier": assessment.tier.as_str(),
                "tier_reason": assessment.reason,
                "decision": "allow_once",
                "url": info.url.as_deref().map(redact_summary),
            }))
        }
        Ok(Err(_)) | Err(_) => SmartApprove::LeftPending,
    }
}

fn normalize_result(v: Value) -> Value {
    if v.is_object() {
        v
    } else {
        json!({ "ok": true, "result": v })
    }
}

fn missing_arg(name: &str) -> Value {
    json!({
        "ok": false,
        "code": "invalid_arguments",
        "error": format!("Missing required argument '{name}'.")
    })
}

fn map_error(err: MusedError) -> Value {
    match err {
        MusedError::Auth(msg)
        | MusedError::BrowserNotFound(msg)
        | MusedError::HeadlessEnvironment(msg) => json!({
            "ok": false,
            "code": "auth_error",
            "error": msg,
            "hint": "Run `mused login` to authenticate with Muse."
        }),
        MusedError::VMUnavailable(msg) => json!({
            "ok": false,
            "code": "vm_unavailable",
            "error": msg,
            "hint": "Call `muse_wake` or run `mused wake` to wake the Muse VM."
        }),
        MusedError::Gateway { status, payload } => json!({
            "ok": false,
            "code": "gateway_error",
            "status_code": status,
            "error": format!("gateway status={status} payload={payload}")
        }),
        MusedError::Validation(msg) => json!({
            "ok": false,
            "code": "invalid_arguments",
            "error": msg
        }),
        MusedError::Timeout(msg) => json!({
            "ok": false,
            "code": "timeout",
            "error": msg
        }),
        MusedError::Config(msg) => json!({
            "ok": false,
            "code": "config_error",
            "error": msg
        }),
        MusedError::Io(e) => json!({
            "ok": false,
            "code": "io_error",
            "error": e.to_string()
        }),
    }
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

fn arg_bool(args: &Value, key: &str, default: bool) -> bool {
    args.get(key).and_then(|v| v.as_bool()).unwrap_or(default)
}

fn arg_f64(args: &Value, key: &str, default: f64) -> f64 {
    // Clamp to a sane finite range: every caller feeds this into
    // `Duration::from_secs_f64`, which panics on huge values — a
    // single `timeout: 1e308` tool argument used to kill the whole
    // MCP server process (2026-12-28 sweep). Non-finite JSON numbers
    // cannot arrive, but the filter keeps the invariant local.
    args.get(key)
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite())
        .unwrap_or(default)
        .clamp(0.0, 86_400.0)
}

fn arg_usize(args: &Value, key: &str) -> Option<usize> {
    args.get(key)
        .and_then(|v| v.as_u64())
        .and_then(|n| usize::try_from(n).ok())
}

fn arg_string_vec(args: &Value, key: &str) -> Vec<String> {
    match args.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn tool_def(name: &str, description: &str, input_schema: Value) -> McpToolDefinition {
    McpToolDefinition {
        name: name.to_string(),
        description: description.to_string(),
        input_schema,
    }
}

fn build_tool_definitions() -> Vec<McpToolDefinition> {
    vec![
        tool_def(
            "muse_status",
            "Check Muse authentication status, cloud VM health, identity, and active thread count.",
            json!({
                "type": "object",
                "properties": {
                    "check_vm": { "type": "boolean", "default": true },
                    "include_usage": { "type": "boolean", "default": false }
                }
            }),
        ),
        tool_def(
            "muse_usage",
            "Fetch live Muse plan tier, quota percentage used, reset countdown, and top-up balance.",
            json!({
                "type": "object",
                "properties": {}
            }),
        ),
        tool_def(
            "muse_wake",
            "Wake a sleeping personal Muse cloud VM and optionally wait until it is online.",
            json!({
                "type": "object",
                "properties": {
                    "wait_ready": { "type": "boolean", "default": true },
                    "timeout": { "type": "number", "default": 60.0 }
                }
            }),
        ),
        tool_def(
            "muse_threads",
            "List Muse conversation threads (active only by default).",
            json!({
                "type": "object",
                "properties": {
                    "include_archived": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "minimum": 1 }
                }
            }),
        ),
        tool_def(
            "muse_thread_create",
            "Create a new persistent Muse conversation thread.",
            json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "origin": { "type": "string", "default": "fresh" },
                    "lifecycle": { "type": "string", "default": "persistent" }
                }
            }),
        ),
        tool_def(
            "muse_thread_rename",
            "Rename an existing Muse thread.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "title": { "type": "string" }
                },
                "required": ["session_id", "title"]
            }),
        ),
        tool_def(
            "muse_thread_archive",
            "Archive or unarchive a Muse thread.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "archived": { "type": "boolean", "default": true }
                },
                "required": ["session_id"]
            }),
        ),
        tool_def(
            "muse_thread_pin",
            "Pin or unpin a Muse thread.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "pinned": { "type": "boolean", "default": true }
                },
                "required": ["session_id"]
            }),
        ),
        tool_def(
            "muse_thread_delete",
            "Delete a Muse thread and clean up any local project bindings pointing to it.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" }
                },
                "required": ["session_id"]
            }),
        ),
        tool_def(
            "muse_send",
            "Send a prompt (and optional local files/images) to a Muse thread and wait for the reply. \
             Without session_id the prompt goes to the default thread and the result names the real \
             session_id it landed in. While waiting, green/yellow Sentinel approvals whose session \
             metadata is entirely session_id are smart-approved; without session_id nothing is \
             auto-approved until the result names the session. Every other pending approval (unscoped, \
             mixed/foreign-session, red/unknown, and baseline approvals marked preexisting) is \
             reported in pending_approvals, never auto-approved.",
            json!({
                "type": "object",
                "properties": {
                    "message": { "type": "string", "default": "" },
                    "session_id": { "type": "string" },
                    "files": { "type": "array", "items": { "type": "string" } },
                    "images": { "type": "array", "items": { "type": "string" } },
                    "timeout": { "type": "number", "default": 120.0 },
                    "wait": { "type": "boolean", "default": true },
                    "download_media": { "type": "boolean", "default": true },
                    "download_dir": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "muse_wait_reply",
            "Continue waiting for an in-progress Muse turn using the thread ID and baseline cursor. \
             Without session_id the earliest reply after baseline is resolved and its real session_id \
             reported. Green/yellow Sentinel approvals whose session metadata is entirely session_id \
             are smart-approved; without session_id nothing is auto-approved and pendings are only reported.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "baseline": { "type": "integer", "default": 0 },
                    "timeout": { "type": "number", "default": 120.0 },
                    "download_media": { "type": "boolean", "default": true },
                    "download_dir": { "type": "string" }
                }
            }),
        ),
        tool_def(
            "muse_history",
            "Fetch recent message history events from a Muse thread.",
            json!({
                "type": "object",
                "properties": {
                    "session_id": { "type": "string" },
                    "limit": { "type": "integer", "default": 20, "minimum": 1 }
                }
            }),
        ),
        tool_def(
            "muse_feed",
            "Fetch Muse feed items (goals, ideas, and updates).",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "minimum": 1 },
                    "query": { "type": "object" }
                }
            }),
        ),
        tool_def(
            "muse_memory_search",
            "Search Muse's long-term personal memory.",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1 }
                },
                "required": ["query"]
            }),
        ),
        tool_def(
            "muse_memory_get",
            "Read a specific Muse long-term memory entry.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "start_line": { "type": "integer", "minimum": 1 },
                    "end_line": { "type": "integer", "minimum": 1 }
                },
                "required": ["path"]
            }),
        ),
        tool_def(
            "muse_tasks",
            "List scheduled Muse tasks.",
            json!({
                "type": "object",
                "properties": {}
            }),
        ),
        tool_def(
            "muse_task_runs",
            "Inspect recent scheduled task runs.",
            json!({
                "type": "object",
                "properties": {
                    "job_id": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1 }
                }
            }),
        ),
        tool_def(
            "muse_task_delete",
            "Delete a scheduled Muse task by job ID.",
            json!({
                "type": "object",
                "properties": {
                    "job_id": { "type": "string" }
                },
                "required": ["job_id"]
            }),
        ),
        tool_def(
            "muse_files",
            "List files inside the Muse VM workspace.",
            json!({
                "type": "object",
                "properties": {
                    "path": { "type": "string", "default": "workspace" }
                }
            }),
        ),
        tool_def(
            "muse_upload",
            "Upload a local file to the Muse VM.",
            json!({
                "type": "object",
                "properties": {
                    "local_path": { "type": "string" },
                    "remote_path": { "type": "string" },
                    "overwrite": { "type": "boolean", "default": true }
                },
                "required": ["local_path"]
            }),
        ),
        tool_def(
            "muse_download",
            "Download a remote file or media artifact from the Muse VM to local disk.",
            json!({
                "type": "object",
                "properties": {
                    "remote_path": { "type": "string" },
                    "dest_path": { "type": "string" }
                },
                "required": ["remote_path"]
            }),
        ),
        tool_def(
            "muse_raw",
            "Invoke a named Muse gateway route (opt-in via --enable-raw or MUSED_MCP_ENABLE_RAW=1). \
             The approval-decide route (egress.approval.decide) is blocked here: decisions must go \
             through muse_approve (scope once only, tier-classified, audit-logged).",
            json!({
                "type": "object",
                "properties": {
                    "method": { "type": "string" },
                    "path_params": { "type": "object" },
                    "body": {},
                    "query": { "type": "object" },
                    "timeout": { "type": "number", "default": 30.0 }
                },
                "required": ["method"]
            }),
        ),
        tool_def(
            "muse_project_init",
            "Bind a local project directory to a Muse thread, creating a thread if needed.",
            json!({
                "type": "object",
                "properties": {
                    "directory": { "type": "string" },
                    "title": { "type": "string" },
                    "session_id": { "type": "string" },
                    "force_new": { "type": "boolean", "default": false }
                },
                "required": ["directory"]
            }),
        ),
        tool_def(
            "muse_project_resolve",
            "Resolve the bound Muse thread for a local directory (walking parent directories).",
            json!({
                "type": "object",
                "properties": {
                    "directory": { "type": "string" }
                },
                "required": ["directory"]
            }),
        ),
        tool_def(
            "muse_project_list",
            "List all local directory-to-Muse-thread bindings.",
            json!({
                "type": "object",
                "properties": {}
            }),
        ),
        tool_def(
            "muse_approvals",
            "List pending Muse Sentinel egress approvals with smart-approve tier classification (green/yellow/red/unknown). Optionally include decision history.",
            json!({
                "type": "object",
                "properties": {
                    "include_history": { "type": "boolean", "default": false }
                }
            }),
        ),
        tool_def(
            "muse_approve",
            "Manually decide a pending Muse Sentinel egress approval (decision is audit-logged with its tier). \
             Scope once only, for every tier: allow_once (decision allow, scope once) or deny once. \
             Session/always/domain scope is rejected with an error, never silently downgraded — a standing \
             decision could silently cover future red requests.",
            json!({
                "type": "object",
                "properties": {
                    "approval_id": { "type": "string" },
                    "decision": { "type": "string", "enum": ["allow", "deny"] },
                    "scope": {
                        "type": "string",
                        "enum": ["once"],
                        "default": "once",
                        "description": "once = this request only (any tier). session/always/domain is never accepted."
                    },
                    "note": { "type": "string" }
                },
                "required": ["approval_id", "decision"]
            }),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_parse_and_delegate_allowlist() {
        assert_eq!(McpProfile::parse("delegate"), Some(McpProfile::Delegate));
        assert_eq!(McpProfile::parse(" Full "), Some(McpProfile::Full));
        assert_eq!(McpProfile::parse("bogus"), None);
        assert_eq!(McpProfile::default(), McpProfile::Full);
        for tool in DELEGATE_TOOLS {
            assert!(McpProfile::Delegate.allows(tool), "{tool}");
            assert!(McpProfile::Full.allows(tool), "{tool}");
        }
        for tool in [
            "muse_raw",
            "muse_memory_search",
            "muse_thread_delete",
            "muse_usage",
        ] {
            assert!(!McpProfile::Delegate.allows(tool), "{tool}");
            assert!(McpProfile::Full.allows(tool), "{tool}");
        }
        // Every delegate tool must exist in the full registry definitions.
        let names: Vec<String> = build_tool_definitions()
            .into_iter()
            .map(|t| t.name)
            .collect();
        for tool in DELEGATE_TOOLS {
            assert!(names.iter().any(|n| n == tool), "missing {tool}");
        }
        assert_eq!(names.len(), 27);
    }

    #[test]
    fn manual_decision_maps_to_gateway_vocabulary() {
        assert_eq!(
            map_manual_decision("allow", None),
            Some(("allow_once", None))
        );
        assert_eq!(
            map_manual_decision("allow", Some("once")),
            Some(("allow_once", None))
        );
        assert_eq!(
            map_manual_decision("allow", Some("session")),
            Some(("allow_session", Some("session")))
        );
        assert_eq!(
            map_manual_decision("allow", Some("always")),
            Some(("allow_always", Some("domain")))
        );
        assert_eq!(
            map_manual_decision("allow", Some("domain")),
            Some(("allow_always", Some("domain")))
        );
        assert_eq!(
            map_manual_decision("deny", None),
            Some(("reject_once", None))
        );
        assert_eq!(
            map_manual_decision("deny", Some("always")),
            Some(("reject_always", Some("domain")))
        );
        // Session-scoped deny and unknown values are invalid.
        assert_eq!(map_manual_decision("deny", Some("session")), None);
        assert_eq!(map_manual_decision("maybe", None), None);
        assert_eq!(map_manual_decision("allow", Some("forever")), None);
    }

    #[test]
    fn approval_extraction_and_session_attribution() {
        let payload = json!({
            "approvals": [
                { "approval_id": "a1", "status": "pending", "method": "GET",
                  "url": "https://example.com/x",
                  "runtime_request_trace": { "session_id": "s-mine" } },
                { "approval_id": "a2", "status": "pending",
                  "domain": "other.example",
                  "runtime_request_trace": "{\"session_id\":\"s-other\"}" },
                { "approval_id": "a3", "status": "approved" },
                { "id": "a4" }
            ]
        });
        let items = extract_approval_items(&payload);
        assert_eq!(items.len(), 4);
        assert!(is_pending(&items[0]));
        assert!(!is_pending(&items[2]));
        // Fail-closed auto-approve attribution: only an approval whose own
        // session metadata names our known session may be auto-approved.
        assert!(session_auto_approvable(&items[0], Some("s-mine")));
        assert!(!session_auto_approvable(&items[0], Some("s-other")));
        // Other session's approval: never auto-approved (reported only).
        assert!(!session_auto_approvable(&items[1], Some("s-mine")));
        // Unscoped approval (no session metadata): never auto-approved,
        // even when our session is known.
        assert!(!session_auto_approvable(&items[3], Some("s-mine")));
        // Unknown own session (send/wait without session_id): nothing is
        // auto-approved, whatever metadata the approval carries.
        assert!(!session_auto_approvable(&items[0], None));
        assert!(!session_auto_approvable(&items[1], None));
        assert!(!session_auto_approvable(&items[3], None));
        // Blank session ids are unknown, not a match.
        assert!(!session_auto_approvable(&items[0], Some("  ")));

        // Mixed metadata: our id in one container, another session's in
        // another. Any-match must not auto-approve; all ids must be ours.
        let mixed = json!({
            "approval_id": "a-mixed", "status": "pending",
            "thread_id": "s-mine",
            "metadata": { "session_id": "s-other" }
        });
        assert_eq!(
            approval_session_ids(&mixed),
            vec!["s-mine".to_string(), "s-other".to_string()]
        );
        assert!(!session_auto_approvable(&mixed, Some("s-mine")));
        assert!(!session_auto_approvable(&mixed, Some("s-other")));
        // Same id repeated across keys/containers is still entirely ours.
        let repeated = json!({
            "approval_id": "a-rep", "status": "pending",
            "thread_id": "s-mine",
            "metadata": { "session_id": "s-mine", "chat_id": "s-mine" }
        });
        assert!(session_auto_approvable(&repeated, Some("s-mine")));

        let (info, _) = approval_assessment_of(&items[0]);
        assert_eq!(info.method.as_deref(), Some("GET"));
        assert_eq!(info.url.as_deref(), Some("https://example.com/x"));
        let (info2, _) = approval_assessment_of(&items[1]);
        assert_eq!(info2.url.as_deref(), Some("other.example"));
    }

    #[test]
    fn same_key_mixed_session_ids_fail_all_match() {
        // Verifier ronde 3 Critical 1: the same key repeated in a nested
        // container. First-match extraction saw only the top-level
        // `s-mine` and auto-approved another session's approval.
        let same_key = json!({
            "approval_id": "a-same-key", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "metadata": { "session_id": "s-other" }
        });
        assert_eq!(
            approval_session_ids(&same_key),
            vec!["s-mine".to_string(), "s-other".to_string()]
        );
        assert!(!session_auto_approvable(&same_key, Some("s-mine")));
        assert!(!session_auto_approvable(&same_key, Some("s-other")));
        let empty: HashSet<String> = HashSet::new();
        assert_eq!(
            watcher_pending_action(&same_key, Some("s-mine"), &empty, true, &empty, true),
            WatcherPendingAction::Report {
                preexisting: Some(false)
            }
        );

        // Same class, other containers: array entries, a JSON-encoded
        // trace string, and a numeric foreign id behind our string id.
        for item in [
            json!({ "session_id": "s-mine", "session_ids": ["s-mine", "s-other"] }),
            json!({
                "session_id": "s-mine",
                "runtime_request_trace": "{\"session_id\":\"s-other\"}"
            }),
            json!({ "session_id": "s-mine", "details": [{ "chat_id": "s-other" }] }),
            json!({ "session_id": "s-mine", "metadata": { "session_id": 999 } }),
        ] {
            assert!(!session_auto_approvable(&item, Some("s-mine")), "{item}");
        }
        // Metadata nested past the scan depth cap: all-match cannot be
        // proven, so attribution fails closed instead of trusting the
        // top-level id alone.
        let mut deep = json!({ "session_id": "s-other" });
        for _ in 0..12 {
            deep = json!({ "metadata": deep });
        }
        deep["session_id"] = json!("s-mine");
        assert!(!session_auto_approvable(&deep, Some("s-mine")));

        // Our id repeated under the same key at several levels is still
        // entirely ours.
        let repeated = json!({
            "session_id": "s-mine",
            "metadata": { "session_id": "s-mine", "details": { "thread_id": "s-mine" } }
        });
        assert!(session_auto_approvable(&repeated, Some("s-mine")));
    }

    #[test]
    fn nested_red_egress_behind_benign_top_level_is_red() {
        // Verifier ronde 3 Critical 1 / K5 on the MCP path: benign
        // top-level GET, nested POST that sends a Discord message.
        // First-match extraction classified this green and the watcher
        // auto-approved it. The one worst-of classification feeds
        // try_smart_approve, muse_approvals annotation, summaries, and
        // muse_approve, so assert it through each surface.
        let nested_red = json!({
            "approval_id": "a-nested-red", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "details": {
                "method": "POST",
                "url": "https://discord.com/api/channels/1/messages"
            }
        });
        let (info, assessment) = approval_assessment_of(&nested_red);
        assert_eq!(assessment.tier, Tier::Red, "{}", assessment.reason);
        // Not auto-approvable by tier, even though attribution is ours
        // and the watcher would attempt smart-approve.
        assert!(!matches!(assessment.tier, Tier::Green | Tier::Yellow));
        assert!(session_auto_approvable(&nested_red, Some("s-mine")));
        let empty: HashSet<String> = HashSet::new();
        assert_eq!(
            watcher_pending_action(&nested_red, Some("s-mine"), &empty, true, &empty, true),
            WatcherPendingAction::TryAuto
        );
        assert_eq!(annotate_approval(&nested_red)["tier"], json!("red"));
        let summary = approval_summary(&nested_red, Some(false));
        assert_eq!(summary["tier"], json!("red"));
        assert_eq!(summary["session_ids"], json!(["s-mine"]));
        // The reported method/url are the worst combination, not the
        // benign top-level pair.
        assert_eq!(info.method.as_deref(), Some("POST"));
        assert_eq!(
            info.url.as_deref(),
            Some("https://discord.com/api/channels/1/messages")
        );

        // Method and URL split across different containers still pair
        // up: every method x url combination is classified.
        let split = json!({
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "details": { "method": "POST" },
            "metadata": { "url": "https://discord.com/api/channels/1/messages" }
        });
        assert_eq!(approval_assessment_of(&split).1.tier, Tier::Red);
        // A nested domain is a url candidate too.
        let nested_domain = json!({
            "method": "GET", "url": "https://example.com/x",
            "details": { "method": "POST", "domain": "hooks.example.com/webhooks/1" }
        });
        assert_eq!(approval_assessment_of(&nested_domain).1.tier, Tier::Red);

        // Nested tool/command/description red signals behind a benign
        // top level, including a benign "list messages" description
        // that must not mask a nested "message" one.
        for item in [
            json!({
                "method": "GET", "url": "https://example.com/x",
                "description": "fetch a page",
                "details": { "description": "send a message to the team" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "description": "list messages",
                "metadata": { "description": "message" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "details": { "tool_name": "send_email" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "details": { "command": "rm -rf /tmp/build-output" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "details": { "path": "config/.env" }
            }),
        ] {
            assert_eq!(approval_assessment_of(&item).1.tier, Tier::Red, "{item}");
        }

        // Uniformly benign nesting stays auto-approvable: worst-of must
        // not invent red/unknown for ordinary payloads.
        let benign = json!({
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "details": { "method": "GET", "url": "https://example.org/y" }
        });
        assert_eq!(approval_assessment_of(&benign).1.tier, Tier::Green);
        let nested_post = json!({
            "method": "GET", "url": "https://example.com/x",
            "details": { "method": "POST", "url": "https://example.com/submit" }
        });
        assert_eq!(approval_assessment_of(&nested_post).1.tier, Tier::Yellow);

        // Flooding distinct benign urls past the combination cap fails
        // closed to unknown instead of letting a later red url fall
        // off the end of the scan.
        let flooded = json!({
            "method": "GET",
            "urls": (0..17)
                .map(|i| format!("https://example{i}.com/x"))
                .collect::<Vec<_>>()
        });
        assert_eq!(approval_assessment_of(&flooded).1.tier, Tier::Unknown);
    }

    #[test]
    fn generic_argument_keys_carry_url_and_command_signals_worst_of() {
        // Verifier ronde 4 Important (MCP): generic argument keys were
        // invisible to the MCP watcher, so a benign top-level GET could
        // hide a nested checkout `address` or an `rm` `input` and
        // auto-approve, while the ACP gate already judged the same keys
        // worst-of. URL-like values are egress under every collected
        // method, command-like values are exec, prose does not escalate.
        let empty: HashSet<String> = HashSet::new();

        // Benign GET on top, nested checkout address: red, never auto,
        // through every surface fed by the one classification.
        let checkout = json!({
            "approval_id": "a-arg-checkout", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "details": { "address": "https://shop.example.com/checkout" }
        });
        let (info, assessment) = approval_assessment_of(&checkout);
        assert_eq!(assessment.tier, Tier::Red, "{}", assessment.reason);
        assert!(!matches!(assessment.tier, Tier::Green | Tier::Yellow));
        assert_eq!(
            info.url.as_deref(),
            Some("https://shop.example.com/checkout")
        );
        assert_eq!(annotate_approval(&checkout)["tier"], json!("red"));
        assert_eq!(
            approval_summary(&checkout, Some(false))["tier"],
            json!("red")
        );

        // The verifier's messaging form: nested POST + discord address.
        let messaging = json!({
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "details": {
                "method": "POST",
                "address": "https://discord.com/api/channels/1/messages"
            }
        });
        assert_eq!(approval_assessment_of(&messaging).1.tier, Tier::Red);

        // Benign GET on top, nested `rm` input: red, never auto.
        let rm = json!({
            "approval_id": "a-arg-rm", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "details": { "input": "rm -rf /tmp/build-output" }
        });
        let (info, assessment) = approval_assessment_of(&rm);
        assert_eq!(assessment.tier, Tier::Red, "{}", assessment.reason);
        assert!(!matches!(assessment.tier, Tier::Green | Tier::Yellow));
        assert_eq!(info.command.as_deref(), Some("rm -rf /tmp/build-output"));
        assert_eq!(annotate_approval(&rm)["tier"], json!("red"));
        assert_eq!(approval_summary(&rm, Some(false))["tier"], json!("red"));
        // Attribution is ours, so the watcher attempts smart-approve and
        // the red tier is what leaves it pending (try_smart_approve).
        assert_eq!(
            watcher_pending_action(&rm, Some("s-mine"), &empty, true, &empty, true),
            WatcherPendingAction::TryAuto
        );

        // Same class, other keys/forms: bare-host address under
        // `arguments`, JSON-string `payload`, argv `args`, a leaf under
        // `body`, code-exec API under `code`, case-variant keys.
        for item in [
            json!({
                "method": "GET", "url": "https://example.com/x",
                "arguments": { "address": "shop.example.com/checkout" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "payload": "{\"address\":\"https://shop.example.com/checkout\"}"
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "args": ["rm", "-rf", "/tmp/build-output"]
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "body": { "note": "see https://shop.example.com/checkout please" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "details": { "INPUT": "rm -rf /tmp/build-output" }
            }),
        ] {
            assert_eq!(approval_assessment_of(&item).1.tier, Tier::Red, "{item}");
        }
        let code_exec = json!({
            "method": "GET", "url": "https://example.com/x",
            "code": "import os; os.system('rm -rf /tmp/build-output')"
        });
        assert_ne!(approval_assessment_of(&code_exec).1.tier, Tier::Green);

        // False-positive guard: ordinary prose / benign destinations
        // under the same keys keep the benign GET green.
        for item in [
            json!({
                "method": "GET", "url": "https://example.com/x",
                "details": { "address": "https://example.com/docs" }
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "input": "ringkas laporan kuartal ini untuk tim"
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "input": "cat pictures and dog videos"
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "body": "hello team, the meeting moved to Friday"
            }),
            json!({
                "method": "GET", "url": "https://example.com/x",
                "arguments": { "query": "quarterly revenue summary", "format": "short" }
            }),
        ] {
            assert_eq!(approval_assessment_of(&item).1.tier, Tier::Green, "{item}");
        }

        // Flooding benign argument values past the distinct-value cap
        // fails closed to unknown instead of letting a later red value
        // fall off the end of the scan.
        let flooded = json!({
            "method": "GET", "url": "https://example.com/x",
            "arguments": (0..65)
                .map(|i| format!("benign value number {i}"))
                .collect::<Vec<_>>()
        });
        assert_eq!(approval_assessment_of(&flooded).1.tier, Tier::Unknown);
        // Same for URL candidates inside one argument value.
        let flooded_urls = json!({
            "method": "GET", "url": "https://example.com/x",
            "input": (0..9)
                .map(|i| format!("https://example{i}.com/docs"))
                .collect::<Vec<_>>()
                .join(" ")
        });
        assert_eq!(approval_assessment_of(&flooded_urls).1.tier, Tier::Unknown);
    }

    #[test]
    fn root_agent_id_maps_through_exhaustive_session_list() {
        // Live 2026-12-27 regression: a real Sentinel approval always
        // carries its own thread's root agent beside `session_ids`
        // (different namespace, different id). The old any-root-claim
        // veto blocked every real approval until it timed out after
        // 600s. The root is mapped through the exhaustive session
        // list: non-empty and entirely ours => the root acts for our
        // session. Foreign/mixed/missing session lists still fail
        // closed, root claim or not.
        let empty: HashSet<String> = HashSet::new();
        // Exact live shape (ids shortened): session exactly ours,
        // root a foreign-looking id that is this thread's own root,
        // yellow POST, not preexisting.
        let live = json!({
            "approval_id": "0df7190c", "status": "pending",
            "method": "POST", "url": "https://httpbin.org/post",
            "session_ids": ["af06fc75"],
            "root_agent_ids": ["29dfccaa"]
        });
        assert_eq!(approval_assessment_of(&live).1.tier, Tier::Yellow);
        assert!(session_auto_approvable(&live, Some("af06fc75")));
        assert_eq!(
            watcher_pending_action(&live, Some("af06fc75"), &empty, true, &empty, true),
            WatcherPendingAction::TryAuto
        );
        let summary = approval_summary(&live, Some(false));
        assert_eq!(summary["session_ids"], json!(["af06fc75"]));
        assert_eq!(summary["root_agent_ids"], json!(["29dfccaa"]));

        // Root claim in any container/form beside our session only:
        // still mapped, still approvable.
        for item in [
            json!({ "session_id": "s-mine", "root_agent_id": "root-1" }),
            json!({
                "session_id": "s-mine",
                "metadata": { "root_agent_id": "root-1" }
            }),
            json!({
                "session_id": "s-mine",
                "runtime_request_trace": "{\"root_agent_id\":\"root-1\"}"
            }),
            json!({ "session_ids": ["s-mine"], "root_agent_ids": ["root-1", "root-2"] }),
        ] {
            assert!(session_auto_approvable(&item, Some("s-mine")), "{item}");
            assert_eq!(
                watcher_pending_action(&item, Some("s-mine"), &empty, true, &empty, true),
                WatcherPendingAction::TryAuto,
                "{item}"
            );
        }

        // Fail-closed side: a root claim never rescues a foreign,
        // mixed, missing, or unknown session attribution.
        for item in [
            // Foreign session + any root.
            json!({ "session_ids": ["s-other"], "root_agent_ids": ["root-1"] }),
            json!({ "session_id": "s-other", "root_agent_id": "root-1" }),
            // Mixed sessions + root.
            json!({
                "session_ids": ["s-mine", "s-other"],
                "root_agent_ids": ["root-1"]
            }),
            json!({
                "session_id": "s-mine",
                "metadata": { "session_id": "s-other", "root_agent_id": "root-1" }
            }),
            // Root only, no session list: unscoped, never auto.
            json!({ "root_agent_ids": ["root-1"] }),
            json!({ "metadata": { "root_agent_id": "root-1" } }),
        ] {
            assert!(!session_auto_approvable(&item, Some("s-mine")), "{item}");
            assert_eq!(
                watcher_pending_action(&item, Some("s-mine"), &empty, true, &empty, true),
                WatcherPendingAction::Report {
                    preexisting: Some(false)
                },
                "{item}"
            );
        }
        // Unknown own session: nothing auto-approves, root or not.
        assert!(!session_auto_approvable(&live, None));
        assert!(!session_auto_approvable(&live, Some("  ")));

        // No root-agent claim: session all-match still auto-approves.
        let ours = json!({
            "approval_id": "a-ours-rootless", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine"
        });
        assert!(session_auto_approvable(&ours, Some("s-mine")));
        assert_eq!(
            approval_summary(&ours, Some(false))["root_agent_ids"],
            json!([])
        );
    }

    #[test]
    fn approval_extraction_merges_list_keys_pending_copy_wins() {
        // Live 2026-12-27: muse_approvals polls reported
        // pending_count=0 while the watcher sweep found the pending
        // approval. First-key-wins extraction let one list key mask
        // another; merging every key (pending copy wins on duplicate
        // id) plus one shared pending filter makes list and sweep
        // agree on the same payload by construction.
        let item = json!({
            "approval_id": "a-live", "status": "pending",
            "method": "POST", "url": "https://httpbin.org/post",
            "session_ids": ["af06fc75"], "root_agent_ids": ["29dfccaa"]
        });
        for payload in [
            // Empty approvals list masking the pending list.
            json!({ "approvals": [], "pending": [item.clone()] }),
            // Decided copy in approvals/history, live copy in pending.
            json!({
                "approvals": [{ "approval_id": "a-live", "status": "approved" }],
                "pending": [item.clone()],
                "history": [{ "approval_id": "a-live", "status": "approved" }]
            }),
            // Pending copy first, decided duplicate later: still one.
            json!({
                "pending": [item.clone()],
                "history": [{ "approval_id": "a-live", "status": "timed_out" }]
            }),
        ] {
            let pending = pending_approval_items(&payload);
            assert_eq!(pending.len(), 1, "{payload}");
            assert_eq!(approval_id_of(&pending[0]), "a-live");
            assert!(is_pending(&pending[0]));
            // The list tool's count and the sweep's set are the same
            // helper over the same payload.
            assert_eq!(
                extract_approval_items(&payload)
                    .iter()
                    .filter(|i| is_pending(i))
                    .count(),
                pending.len()
            );
        }
        // No pending anywhere stays zero.
        assert!(pending_approval_items(&json!({
            "approvals": [{ "approval_id": "a1", "status": "approved" }],
            "pending": []
        }))
        .is_empty());
    }

    #[test]
    fn divergent_duplicate_pending_copies_union_and_veto() {
        // Verifier-final B1 probe shape: benign GET/ours in
        // `approvals`, foreign POST/other in `pending`, same id.
        // First-pending-wins classified the benign copy green and
        // auto-approved whatever the real approval was.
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
        let pending = pending_approval_items(&payload);
        assert_eq!(pending.len(), 1);
        assert_eq!(
            approval_session_ids(&pending[0]),
            vec!["s-mine".to_string(), "s-other".to_string()]
        );
        assert!(!session_auto_approvable(&pending[0], Some("s-mine")));
        assert!(!session_auto_approvable(&pending[0], Some("s-other")));
        // Worst tier of any copy wins: the Discord send is red.
        let (_info, assessment) = approval_assessment_of(&pending[0]);
        assert_eq!(assessment.tier, Tier::Red, "{}", assessment.reason);
        let summary = approval_summary(&pending[0], Some(false));
        assert_eq!(summary["divergent_duplicate_copies"], json!(true));
        assert_eq!(summary["tier"], json!("red"));

        // Identical duplicate copies stay one unmarked item.
        let item = json!({
            "approval_id": "a3", "status": "pending", "method": "GET",
            "url": "https://example.com/", "session_ids": ["s-mine"]
        });
        let pending = pending_approval_items(&json!({
            "approvals": [item.clone()], "pending": [item]
        }));
        assert_eq!(pending.len(), 1);
        assert!(pending[0].get(DIVERGENT_DUPLICATE_KEY).is_none());
        assert!(session_auto_approvable(&pending[0], Some("s-mine")));
    }

    #[test]
    fn foreign_identity_in_container_or_prefixed_key_vetoes() {
        // Verifier-final B2 probes: every shape below was invisible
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
            json!({ "session_ids": [ours, { "id": "s-other" }] }),
            json!({ "session_ids": [ours], "threads": [{ "id": "s-other" }] }),
            json!({ "session_ids": [ours], "thread": { "id": 999 } }),
        ] {
            assert!(
                !session_auto_approvable(&foreign, Some(ours)),
                "foreign identity claim must veto: {foreign}"
            );
        }
        // The same shapes carrying only our id still match; a
        // root-agent object/id beside our session is root namespace,
        // mapped through the session list, not a session veto.
        for mine in [
            json!({ "session_ids": [ours], "thread": { "id": ours } }),
            json!({ "session_ids": [ours], "parent_session_id": ours }),
            json!({ "session_ids": [ours], "conversation_id": ours }),
            json!({ "session_ids": [ours], "root_agent": { "id": "r1" } }),
            json!({ "session_ids": [ours], "root_agent_id": "r1" }),
        ] {
            assert!(
                session_auto_approvable(&mine, Some(ours)),
                "our identity in any shape must match: {mine}"
            );
        }
        // Root ids are collected for display under the new shapes.
        assert_eq!(
            approval_root_agent_ids(&json!({ "root_agent": { "id": "r1" } })),
            vec!["r1".to_string()]
        );
    }

    #[test]
    fn acp_key_spellings_veto_attribution_and_classify_red_like_acp() {
        // Verifier6 Critical 1: the ACP key lists were completed but
        // not mirrored back, and MCP matched keys exactly lowercase
        // without normalization, so the same Sentinel payload vetoed /
        // classified red in ACP but auto-approved here. Keys are now
        // normalized (non-alphanumeric dropped, lowercase) and the
        // lists match the ACP gate's, plural/camelCase included.
        let empty: HashSet<String> = HashSet::new();

        // Attribution: a foreign id under any ACP spelling vetoes
        // all-match, even behind our own top-level `session_id`.
        let session_ids_other = json!({
            "approval_id": "a-session-ids-other", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine",
            "metadata": { "sessionIds": ["s-other"] }
        });
        assert_eq!(
            approval_session_ids(&session_ids_other),
            vec!["s-mine".to_string(), "s-other".to_string()]
        );
        assert!(!session_auto_approvable(&session_ids_other, Some("s-mine")));
        assert_eq!(
            watcher_pending_action(
                &session_ids_other,
                Some("s-mine"),
                &empty,
                true,
                &empty,
                true
            ),
            WatcherPendingAction::Report {
                preexisting: Some(false)
            }
        );
        for item in [
            json!({ "session_id": "s-mine", "metadata": { "threadIds": ["s-other"] } }),
            json!({ "session_id": "s-mine", "metadata": { "chatIds": ["s-other"] } }),
            json!({ "session_id": "s-mine", "metadata": { "SESSION-ID": "s-other" } }),
            json!({ "session_id": "s-mine", "metadata": { "sessionIds": [999] } }),
            json!({
                "session_id": "s-mine",
                "runtime_request_trace": "{\"sessionIds\":[\"s-other\"]}"
            }),
        ] {
            assert!(!session_auto_approvable(&item, Some("s-mine")), "{item}");
            assert_eq!(
                watcher_pending_action(&item, Some("s-mine"), &empty, true, &empty, true),
                WatcherPendingAction::Report {
                    preexisting: Some(false)
                },
                "{item}"
            );
        }
        // Root-agent claims under ACP spellings are recognized (for
        // display/audit) and mapped through the session list: beside
        // our session only they do not veto.
        for item in [
            json!({ "session_id": "s-mine", "root-agent-id": "root-1" }),
            json!({ "session_id": "s-mine", "metadata": { "rootAgentIds": ["root-1"] } }),
        ] {
            assert!(session_auto_approvable(&item, Some("s-mine")), "{item}");
        }
        assert_eq!(
            approval_root_agent_ids(&json!({
                "session_id": "s-mine", "root-agent-id": "root-1"
            })),
            vec!["root-1".to_string()]
        );
        // Our id under the same spellings is still entirely ours.
        let ours = json!({
            "sessionIds": ["s-mine"], "threadId": "s-mine", "chat_ids": ["s-mine"]
        });
        assert!(session_auto_approvable(&ours, Some("s-mine")));

        // Classification: red signals under ACP spellings behind a
        // benign top level classify worst-of, like the ACP gate.
        let discord = "https://discord.com/api/channels/1/messages";
        let benign = "https://example.com/docs";
        let hrefs_red = json!({
            "approval_id": "a-hrefs-red", "status": "pending",
            "method": "POST", "url": benign, "session_id": "s-mine",
            "details": { "hrefs": [discord] }
        });
        assert_eq!(approval_assessment_of(&hrefs_red).1.tier, Tier::Red);
        assert_eq!(annotate_approval(&hrefs_red)["tier"], json!("red"));
        assert_eq!(
            approval_summary(&hrefs_red, Some(false))["tier"],
            json!("red")
        );
        for item in [
            // `httpMethods` POST pairs with the `hrefs` discord URL
            // behind a benign GET (the verifier6 scenario).
            json!({
                "method": "GET", "url": benign,
                "details": { "httpMethods": ["POST"], "hrefs": [discord] }
            }),
            json!({ "method": "POST", "url": benign, "details": { "uris": [discord] } }),
            json!({ "method": "POST", "url": benign, "details": { "endpoints": [discord] } }),
            json!({ "methods": ["GET", "POST"], "url": discord }),
            json!({ "verbs": ["POST"], "urls": [discord] }),
            json!({
                "method": "POST", "url": benign,
                "details": { "hostnames": ["hooks.slack.com"] }
            }),
            // Separator/case spellings normalize onto the same lists.
            json!({
                "method": "GET", "url": benign,
                "details": { "HTTP-METHODS": ["POST"], "HREFS": [discord] }
            }),
            json!({ "method": "GET", "url": benign, "details": { "toolNames": ["send_email"] } }),
            json!({
                "method": "GET", "url": benign,
                "details": { "tools": ["fetch", "send_email"] }
            }),
            json!({ "method": "GET", "url": benign, "details": { "tool-names": ["send_email"] } }),
            json!({ "method": "GET", "url": benign, "details": { "cmds": ["rm -rf /tmp/x"] } }),
            json!({
                "method": "GET", "url": benign,
                "details": { "scripts": ["ls /tmp", "rm -rf /tmp/build-output"] }
            }),
            json!({
                "method": "GET", "url": benign,
                "details": { "shells": ["rm -rf /tmp/build-output"] }
            }),
            json!({ "method": "GET", "url": benign, "details": { "titles": ["send email"] } }),
            json!({
                "method": "GET", "url": benign,
                "details": { "messages": ["routine status check", "send email to the team"] }
            }),
            json!({
                "method": "GET", "url": benign,
                "details": { "descriptions": ["routine status check", "send email to the team"] }
            }),
            json!({ "method": "GET", "url": benign, "details": { "reasons": ["send email"] } }),
            json!({ "method": "GET", "url": benign, "details": { "summaries": ["send email"] } }),
            json!({
                "method": "GET", "url": benign,
                "details": { "filePaths": ["notes.txt", "config/.env"] }
            }),
            json!({ "method": "GET", "url": benign, "details": { "paths": ["config/.env"] } }),
            json!({ "method": "GET", "url": benign, "details": { "file-paths": ["config/.env"] } }),
        ] {
            assert_eq!(approval_assessment_of(&item).1.tier, Tier::Red, "{item}");
        }

        // False-positive guard: benign values under the same
        // spellings keep the benign GET green.
        let benign_spellings = json!({
            "method": "GET", "url": benign, "sessionIds": ["s-mine"],
            "details": {
                "httpMethods": ["GET"],
                "hrefs": ["https://example.com/guide"],
                "toolNames": ["fetch"],
                "titles": ["fetch a page"],
                "filePaths": ["notes.txt"]
            }
        });
        assert_eq!(
            approval_assessment_of(&benign_spellings).1.tier,
            Tier::Green
        );
        assert!(session_auto_approvable(&benign_spellings, Some("s-mine")));
    }

    #[test]
    fn profile_env_value_is_validated_not_silently_full() {
        // Unset/empty keeps the documented full default.
        assert_eq!(McpProfile::parse_env_value(None), Ok(McpProfile::Full));
        assert_eq!(McpProfile::parse_env_value(Some("")), Ok(McpProfile::Full));
        assert_eq!(
            McpProfile::parse_env_value(Some("  ")),
            Ok(McpProfile::Full)
        );
        assert_eq!(
            McpProfile::parse_env_value(Some("delegate")),
            Ok(McpProfile::Delegate)
        );
        assert_eq!(
            McpProfile::parse_env_value(Some(" Full ")),
            Ok(McpProfile::Full)
        );
        // A typo is an explicit error, never a silent fallback to full.
        let err = McpProfile::parse_env_value(Some("delegat")).unwrap_err();
        assert!(err.contains("Invalid MUSED_MCP_PROFILE"), "{err}");
        assert!(err.contains("delegat"), "{err}");
        assert!(McpProfile::parse_env_value(Some("bogus")).is_err());
    }

    #[test]
    fn manual_scope_gate_by_tier() {
        // Once is always permitted, every tier, allow and deny.
        for tier in [Tier::Green, Tier::Yellow, Tier::Red, Tier::Unknown] {
            assert_eq!(manual_scope_rejection(tier, "allow_once", None), None);
            assert_eq!(manual_scope_rejection(tier, "reject_once", None), None);
        }
        // Session/always/domain: rejected for every tier, allow and deny
        // alike — session-scope gateway semantics are unproven and a
        // domain granted today can serve a red request tomorrow.
        for tier in [Tier::Green, Tier::Yellow, Tier::Red, Tier::Unknown] {
            for (decision, scope) in [
                ("allow_session", Some("session")),
                ("allow_always", Some("domain")),
                ("reject_always", Some("domain")),
            ] {
                let err = manual_scope_rejection(tier, decision, scope)
                    .expect("broader-than-once scope must be rejected");
                assert!(err.contains("not allowed"), "{err}");
                assert!(err.contains("session"), "{err}");
                assert!(err.contains("not downgraded"), "{err}");
            }
        }
        // End-to-end through the parser: aliases that imply a broader
        // scope are caught by the gate, not waved through.
        for (decision, scope) in [
            ("allow", Some("session")),
            ("allow_session", None),
            ("allow", Some("always")),
            ("allow", Some("domain")),
            ("allow_always", None),
            ("deny", Some("domain")),
            ("reject_always", None),
        ] {
            let (gateway_decision, gateway_scope) =
                map_manual_decision(decision, scope).expect("parses");
            assert!(
                manual_scope_rejection(Tier::Green, gateway_decision, gateway_scope).is_some(),
                "{decision} {scope:?}"
            );
        }
    }

    #[test]
    fn watcher_baseline_and_foreign_approvals_are_reported_not_approved() {
        let ours = json!({
            "approval_id": "a-ours", "status": "pending",
            "method": "GET", "url": "https://example.com/x",
            "session_id": "s-mine"
        });
        let mixed = json!({
            "approval_id": "a-mixed", "status": "pending",
            "thread_id": "s-mine", "metadata": { "session_id": "s-other" }
        });
        let foreign = json!({
            "approval_id": "a-foreign", "status": "pending",
            "session_id": "s-other"
        });
        let unscoped = json!({ "approval_id": "a-unscoped", "status": "pending" });
        let empty: HashSet<String> = HashSet::new();

        // Baseline race: this turn's approval already pending at the
        // first poll is reported marked preexisting, never auto-approved
        // and never dropped — even though it is provably ours.
        let baseline: HashSet<String> = ["a-ours".to_string()].into_iter().collect();
        assert_eq!(
            watcher_pending_action(&ours, Some("s-mine"), &baseline, true, &empty, true),
            WatcherPendingAction::Report {
                preexisting: Some(true)
            }
        );
        let summary = approval_summary(&ours, Some(true));
        assert_eq!(summary["preexisting"], json!(true));
        assert_eq!(summary["approval_id"], json!("a-ours"));

        // Non-baseline, entirely ours: eligible for smart-approve.
        assert_eq!(
            watcher_pending_action(&ours, Some("s-mine"), &empty, true, &empty, true),
            WatcherPendingAction::TryAuto
        );
        // Mixed / foreign / unscoped: reported only.
        for item in [&mixed, &foreign, &unscoped] {
            assert_eq!(
                watcher_pending_action(item, Some("s-mine"), &empty, true, &empty, true),
                WatcherPendingAction::Report {
                    preexisting: Some(false)
                },
                "{item}"
            );
        }
        // Baseline never established: reported, preexisting unknown,
        // nothing auto-approved.
        assert_eq!(
            watcher_pending_action(&ours, Some("s-mine"), &empty, false, &empty, false),
            WatcherPendingAction::Report { preexisting: None }
        );
        assert_eq!(approval_summary(&ours, None)["preexisting"], Value::Null);
        // Already decided by this watcher: skipped entirely.
        let decided: HashSet<String> = ["a-ours".to_string()].into_iter().collect();
        assert_eq!(
            watcher_pending_action(&ours, Some("s-mine"), &empty, true, &decided, true),
            WatcherPendingAction::Skip
        );
    }

    #[test]
    fn muse_raw_blocks_approval_decide_route() {
        assert!(is_raw_blocked_route("egress.approval.decide"));
        assert!(is_raw_blocked_route(" egress.approval.decide "));
        // Read-only approval routes and unrelated routes stay available.
        assert!(!is_raw_blocked_route("egress.approvals"));
        assert!(!is_raw_blocked_route("egress.approval.history"));
        assert!(!is_raw_blocked_route("chat.history"));
        let defs = build_tool_definitions();
        let raw = defs
            .iter()
            .find(|t| t.name == "muse_raw")
            .expect("muse_raw");
        assert!(
            raw.description.contains("egress.approval.decide"),
            "{}",
            raw.description
        );
        assert!(
            raw.description.contains("muse_approve"),
            "{}",
            raw.description
        );
    }

    #[test]
    fn muse_approve_schema_offers_only_once_scope() {
        let defs = build_tool_definitions();
        let approve = defs
            .iter()
            .find(|t| t.name == "muse_approve")
            .expect("muse_approve definition");
        let scope_enum = &approve.input_schema["properties"]["scope"]["enum"];
        assert_eq!(scope_enum, &json!(["once"]));
        assert!(
            approve.description.contains("Session/always/domain"),
            "{}",
            approve.description
        );
        assert!(
            approve.description.contains("every tier"),
            "{}",
            approve.description
        );
    }

    #[test]
    fn result_session_id_only_when_result_names_one() {
        assert_eq!(
            result_session_id(&json!({ "session_id": "s-1" })),
            Some("s-1".to_string())
        );
        assert_eq!(
            result_session_id(&json!({ "thread_id": "s-2" })),
            Some("s-2".to_string())
        );
        assert_eq!(
            result_session_id(&json!({ "result": { "session_id": "s-3" } })),
            Some("s-3".to_string())
        );
        // What a send without session_id echoes back today: still unknown.
        assert_eq!(result_session_id(&json!({ "session_id": null })), None);
        assert_eq!(result_session_id(&json!({ "session_id": "  " })), None);
        assert_eq!(result_session_id(&json!({ "status": "completed" })), None);
        assert_eq!(result_session_id(&json!({ "id": "msg-1" })), None);
    }

    #[test]
    fn secret_guard_rejects_env_even_with_allow_any_path() {
        let guard = LocalPathGuard::new(PathBuf::from("/tmp"), PathBuf::from("/tmp"), true)
            .with_allow_secret_read(false);
        let err = guard
            .rejection(Some("/tmp/project/.env"), "Local path")
            .expect(".env must be rejected");
        assert_eq!(err["code"], json!("secret_path_blocked"));
        assert!(guard
            .secret_rejection(Some("workspace/.env"), "Remote path")
            .is_some());
        assert!(guard
            .rejection(Some("/tmp/project/notes.txt"), "Local path")
            .is_none());

        let lifted = guard.with_allow_secret_read(true);
        assert!(lifted
            .rejection(Some("/tmp/project/.env"), "Local path")
            .is_none());
    }
}
