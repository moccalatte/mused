//! Unified high-level `MuseClient` facade shared by CLI, MCP, and ACP layers.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::sync::Mutex;

use crate::activity::{build_activity_snapshot, extract_vm_activity, ActivitySnapshot};
use crate::auth::{check_cookies_valid, connect_gateway, wake_vm};
use crate::config::{
    config_vm_id, load_config_at, resolve_cookies_path, resolve_paths, EnvMap, MusedPaths,
};
use crate::error::MusedError;
use crate::gateway::{DuplexStream, Gateway, Subscription};
use crate::media::{
    collect_reply_after_prompt, collect_turn_reply, debug_event_classification, download_dir_for,
    download_reply_resources, event_message_ids, event_seq, find_prompt_event,
    latest_commentary_after, latest_streaming_reply, normalize_remote_path, replace_widget_tokens,
    upload_file_chunked,
};
use crate::projects::ProjectStore;
use crate::proto::routes;
use crate::usage::{extract_disk_info, fetch_usage, DiskInfo, UsageInfo};

const NON_CREDENTIAL_TOKEN_KEYS: &[&str] = &[
    "token_count",
    "token_limit",
    "token_usage",
    "page_token",
    "next_page_token",
    "continuation_token",
    "cookies_path",
    "cookie_path",
    "cookies_file",
    "cookie_file",
    "cookie_count",
    "cookies_count",
    "auth_error",
    "auth_ok",
    "auth_required",
    "auth_status",
];

fn camel_split_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"([a-z0-9])([A-Z])").unwrap())
}

fn sensitive_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[_\-.])(token|secret|cookie|cookies|password|passwd|authorization|api[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?key|bearer|credential|credentials|jwt|signature|otp|hatch_sess)(?:$|[_\-.])",
        )
        .unwrap()
    })
}

fn is_sensitive_key(key: &str) -> bool {
    let normalized = camel_split_re()
        .replace_all(key.trim(), "${1}_${2}")
        .to_ascii_lowercase();
    if normalized.is_empty() || NON_CREDENTIAL_TOKEN_KEYS.contains(&normalized.as_str()) {
        return false;
    }
    if matches!(
        normalized.as_str(),
        "token"
            | "secret"
            | "cookie"
            | "cookies"
            | "set-cookie"
            | "password"
            | "passwd"
            | "authorization"
            | "auth"
            | "credential"
            | "credentials"
            | "jwt"
            | "signature"
            | "otp"
            | "api_key"
            | "apikey"
            | "x-api-key"
            | "private_key"
            | "secret_key"
            | "access_token"
            | "refresh_token"
            | "client_secret"
            | "hatch_sess"
    ) {
        return true;
    }
    if normalized.contains("secret")
        || normalized.contains("cookie")
        || normalized.contains("password")
        || normalized.contains("passwd")
        || normalized.contains("authorization")
        || normalized.contains("api_key")
        || normalized.contains("apikey")
        || normalized.contains("private_key")
        || normalized.contains("hatch_sess")
    {
        return true;
    }
    if normalized.ends_with("_token")
        || normalized.ends_with("-token")
        || normalized.starts_with("token_")
    {
        return true;
    }
    sensitive_key_re().is_match(&normalized)
}

/// Recursively redact credential-like keys in nested JSON objects and arrays.
pub fn redact_sensitive(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_string()));
                } else {
                    out.insert(k.clone(), redact_sensitive(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(redact_sensitive).collect()),
        other => other.clone(),
    }
}

fn unwrap_list(payload: &Value, keys: &[&str]) -> Vec<Value> {
    if let Some(arr) = payload.as_array() {
        return arr.iter().filter(|v| v.is_object()).cloned().collect();
    }
    if let Some(obj) = payload.as_object() {
        for key in keys {
            if let Some(arr) = obj.get(*key).and_then(|v| v.as_array()) {
                return arr.iter().filter(|v| v.is_object()).cloned().collect();
            }
        }
    }
    Vec::new()
}

fn is_archived_session(session: &Value) -> bool {
    if session.get("archived").and_then(|v| v.as_bool()) == Some(true)
        || session.get("is_archived").and_then(|v| v.as_bool()) == Some(true)
    {
        return true;
    }
    session
        .get("status")
        .and_then(|v| v.as_str())
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("archived"))
}

/// Options for [`MuseClient::send`].
#[derive(Debug, Clone)]
pub struct SendOptions {
    pub session_id: Option<String>,
    pub files: Vec<PathBuf>,
    pub images: Vec<PathBuf>,
    pub timeout: Duration,
    pub poll_interval: Duration,
    pub wait: bool,
    pub download_media: bool,
    pub download_dir: Option<PathBuf>,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            session_id: None,
            files: Vec::new(),
            images: Vec::new(),
            timeout: Duration::from_secs(120),
            poll_interval: Duration::from_millis(1500),
            wait: true,
            download_media: true,
            download_dir: None,
        }
    }
}

/// How a session-less send/wait proves which thread it belongs to:
/// candidate `(session_id, baseline)` pairs plus, for sends, the exact
/// prompt text whose recorded user event identifies the thread.
struct ThreadDiscovery {
    prompt: Option<String>,
    candidates: Vec<(String, i64)>,
    /// Whether `candidates` provably covers every thread the prompt
    /// could have landed in: the thread list was not truncated by
    /// the discovery cap, every listed thread named a session id,
    /// and every candidate's baseline history was readable. Prompt
    /// uniqueness over an incomplete subset proves nothing — the
    /// real target may sit outside the cap (or behind a failed
    /// history read) while another thread records the same generic
    /// prompt (verifier-final B4) — so an incomplete set never
    /// resolves a prompt discovery.
    complete: bool,
    /// Global pre-send / caller baseline, used to rebuild candidates
    /// when the initial snapshot came back empty (threads list
    /// failed transiently). Per-thread baselines cannot be rebuilt
    /// after dispatch — they would sit after the prompt — but a
    /// shared baseline still proves the prompt thread, fail-closed
    /// on ambiguity.
    shared_baseline: i64,
}

/// Candidate session ids from a thread list, capped at `cap`, plus
/// whether the list is provably complete: more threads than the cap
/// (the caller fetches `cap + 1` so truncation is detectable) or a
/// thread naming no session id both make the set a subset, and
/// prompt uniqueness over a subset must not resolve (B4).
fn candidate_sids(threads: &[Value], cap: usize) -> (Vec<String>, bool) {
    let mut complete = threads.len() <= cap;
    let mut sids: Vec<String> = Vec::new();
    for thread in threads.iter().take(cap) {
        match thread
            .get("session_id")
            .or_else(|| thread.get("id"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sid) => {
                if !sids.iter().any(|existing| existing == sid) {
                    sids.push(sid.to_string());
                }
            }
            None => complete = false,
        }
    }
    (sids, complete)
}

/// Resolve one discovery scan. With a prompt, resolution requires a
/// provably complete candidate set and a scan with no failed history
/// reads: a generic prompt unique among the threads we managed to
/// read may also sit in the one we could not (B4). Without a prompt
/// (bare wait), the earliest reply among readable candidates wins,
/// as documented for that call.
fn resolve_discovery(
    scans: &[(String, i64, Vec<Value>)],
    prompt: Option<&str>,
    candidates_complete: bool,
    scan_errors: usize,
) -> Option<(String, i64)> {
    match prompt {
        Some(prompt) => {
            if !candidates_complete || scan_errors > 0 {
                return None;
            }
            pick_prompt_thread(scans, prompt)
        }
        None => pick_earliest_reply_thread(scans),
    }
}

/// True when the history window has slid past `baseline`: it is
/// full and its oldest event is already after the baseline, so a
/// prompt recorded just after the baseline may have aged out of
/// the window while its (later) reply is still inside.
fn prompt_aged_out(events: &[Value], baseline: i64) -> bool {
    events.len() >= 50
        && events
            .iter()
            .map(event_seq)
            .filter(|seq| *seq > 0)
            .min()
            .is_some_and(|oldest| oldest > baseline)
}

/// Reply collection for one wait poll. With a known prompt, only
/// the segment answering that exact prompt counts — a completed
/// final from an earlier or later turn in the same busy thread is
/// never taken. The unanchored fallback runs only when the session
/// is already proven ours and the prompt has aged out of a full
/// history window; while the prompt simply has not landed yet, a
/// previous turn's final after the baseline must not leak in.
fn collect_wait_reply(
    events: &[Value],
    baseline: i64,
    prompt: Option<&str>,
    session_proven: bool,
) -> Option<Value> {
    match prompt {
        Some(prompt) => collect_reply_after_prompt(events, baseline, prompt).or_else(|| {
            if session_proven && prompt_aged_out(events, baseline) {
                collect_turn_reply(events, baseline)
            } else {
                None
            }
        }),
        None => collect_turn_reply(events, baseline),
    }
}

/// Merge two history windows of the same thread, primary first:
/// an event present in both keeps the primary window's shape.
/// Dedupe key is `(seq, event_name)` for seq-bearing events;
/// seq-less events are all kept (collect sorts/filters anyway).
fn merge_history_windows(primary: Vec<Value>, extra: Vec<Value>) -> Vec<Value> {
    let mut seen: std::collections::HashSet<(i64, String)> = std::collections::HashSet::new();
    let mut merged = Vec::with_capacity(primary.len() + extra.len());
    for ev in primary.into_iter().chain(extra) {
        let seq = event_seq(&ev);
        if seq > 0 {
            let name = ev
                .get("event_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            if !seen.insert((seq, name)) {
                continue;
            }
        }
        merged.push(ev);
    }
    merged
}

/// Opt-in wait debugging: `MUSED_DEBUG_WAIT=1` logs one line per
/// poll to stderr (seq/role/status/collect decision only — never
/// message content or credentials), so a live retest shows exactly
/// which window/veto kept a completed reply unrecognized.
fn debug_wait_enabled() -> bool {
    std::env::var("MUSED_DEBUG_WAIT").is_ok_and(|v| v == "1")
}

fn debug_window_summary(label: &str, events: &[Value]) -> String {
    let seqs: Vec<i64> = events.iter().map(event_seq).filter(|s| *s > 0).collect();
    format!(
        "{label}_count={} {label}_min_seq={} {label}_max_seq={}",
        events.len(),
        seqs.iter().min().copied().unwrap_or(0),
        seqs.iter().max().copied().unwrap_or(0),
    )
}

fn still_running(
    session_id: &Option<String>,
    baseline: i64,
    partial_text: &str,
    last_commentary: &Option<String>,
    start: Instant,
) -> Value {
    json!({
        "status": "still_running",
        "session_id": session_id,
        "baseline": baseline,
        "partial_text": partial_text,
        "last_commentary": last_commentary,
        "elapsed_seconds": start.elapsed().as_secs_f64(),
    })
}

/// Pick the one candidate thread whose history records `prompt` as a
/// user event after its pre-send baseline. Zero matches (not landed
/// yet, or the server rewrote the prompt) and ambiguous matches (the
/// same prompt landed in two threads) both resolve to `None`: the
/// caller keeps polling / falls back instead of guessing a thread.
fn pick_prompt_thread(scans: &[(String, i64, Vec<Value>)], prompt: &str) -> Option<(String, i64)> {
    let mut matches = scans
        .iter()
        .filter(|(_, baseline, events)| find_prompt_event(events, *baseline, prompt).is_some())
        .map(|(sid, baseline, _)| (sid.clone(), *baseline));
    let first = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    Some(first)
}

/// Pick the candidate thread holding the earliest completed reply
/// after its baseline (bare wait without a session: the baseline is a
/// global seq cursor, so the first reply past it is the waited turn).
fn pick_earliest_reply_thread(scans: &[(String, i64, Vec<Value>)]) -> Option<(String, i64)> {
    scans
        .iter()
        .filter_map(|(sid, baseline, events)| {
            collect_turn_reply(events, *baseline)
                .and_then(|reply| reply.get("seq").and_then(|v| v.as_i64()))
                .map(|seq| (seq, sid.clone(), *baseline))
        })
        .min_by_key(|(seq, _, _)| *seq)
        .map(|(_, sid, baseline)| (sid, baseline))
}

/// Unified high-level Muse API facade shared by CLI, MCP, and ACP.
///
/// Uses two independent Noise-XX [`Gateway`] lanes in production:
/// - `gw`: low-latency Control / Chat / Agent RPC lane (`chat.stream`, `chat.subscribe`,
///   `chat.history`, `sessions.*`, `egress.*`, `model.*`).
/// - `media_gw`: dedicated Browser / RFB media lane (`browser_stream.attach`, `browser_task.*`,
///   and lazy VM browser screenshot fetches) so live noVNC traffic never starves chat/agent lanes.
pub struct MuseClient {
    pub env: Option<EnvMap>,
    pub paths: MusedPaths,
    pub auto_wake: bool,
    pub wake_timeout: Duration,
    pub projects: ProjectStore,
    gw: Mutex<Option<Arc<Gateway>>>,
    media_gw: Mutex<Option<Arc<Gateway>>>,
    pinned_single_gateway: bool,
}

impl MuseClient {
    pub fn new(env: Option<EnvMap>, auto_wake: bool, wake_timeout: Duration) -> Self {
        let paths = resolve_paths(env.as_ref());
        let projects = ProjectStore::new(paths.projects_file.clone());
        Self {
            env,
            paths,
            auto_wake,
            wake_timeout,
            projects,
            gw: Mutex::new(None),
            media_gw: Mutex::new(None),
            pinned_single_gateway: false,
        }
    }

    /// Construct a `MuseClient` pre-bound to an existing [`Gateway`] (useful for tests).
    pub fn with_gateway(env: Option<EnvMap>, gw: Arc<Gateway>) -> Self {
        let mut client = Self::new(env, false, Duration::from_secs(60));
        *client.gw.blocking_lock() = Some(Arc::clone(&gw));
        *client.media_gw.blocking_lock() = Some(gw);
        client.pinned_single_gateway = true;
        client
    }

    pub async fn close(&self) {
        let existing_gw = { self.gw.lock().await.take() };
        let existing_media = { self.media_gw.lock().await.take() };
        if let Some(gw) = existing_gw {
            gw.close().await;
        }
        if let Some(mgw) = existing_media {
            if !self.pinned_single_gateway {
                mgw.close().await;
            }
        }
    }

    /// Return a live cached Control/Chat [`Gateway`], connecting lazily (and optionally waking a sleeping VM).
    pub async fn gateway(
        &self,
        auto_wake_override: Option<bool>,
        on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<Arc<Gateway>, MusedError> {
        let mut guard = self.gw.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.is_alive() {
                return Ok(Arc::clone(existing));
            }
            if let Some(stale) = guard.take() {
                stale.close().await;
            }
        }
        let should_wake = auto_wake_override.unwrap_or(self.auto_wake);
        let connected = connect_gateway(
            &self.paths,
            self.env.as_ref(),
            should_wake,
            self.wake_timeout,
            on_waking,
        )
        .await?;
        let arc = Arc::new(connected);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Return a live dedicated Browser/Media [`Gateway`] lane isolated from the chat/control lane.
    ///
    /// Keeps high-bandwidth RFB/noVNC duplex frames, browser control heartbeats, and lazy VM
    /// browser screenshot fetches on their own Noise-XX WebSocket so they never contend with
    /// `chat.stream`, `chat.subscribe`, or agent messaging RPCs.
    ///
    /// Proactively recycles idle media sockets with no active streams after 45s to avoid
    /// silent NAT/proxy half-open drops before a large media transfer starts.
    pub async fn media_gateway(
        &self,
        auto_wake_override: Option<bool>,
        on_waking: Option<&(dyn Fn() + Send + Sync)>,
    ) -> Result<Arc<Gateway>, MusedError> {
        const MEDIA_IDLE_RECONNECT_SECS: u64 = 45;
        if self.pinned_single_gateway {
            return self.gateway(auto_wake_override, on_waking).await;
        }
        let mut guard = self.media_gw.lock().await;
        if let Some(existing) = guard.as_ref() {
            let idle_stale = !existing.has_active_streams()
                && existing.idle_duration() >= Duration::from_secs(MEDIA_IDLE_RECONNECT_SECS);
            if existing.is_alive() && !idle_stale {
                return Ok(Arc::clone(existing));
            }
            if let Some(stale) = guard.take() {
                stale.close().await;
            }
        }
        let should_wake = auto_wake_override.unwrap_or(self.auto_wake);
        let connected = connect_gateway(
            &self.paths,
            self.env.as_ref(),
            should_wake,
            self.wake_timeout,
            on_waking,
        )
        .await?;
        let arc = Arc::new(connected);
        *guard = Some(Arc::clone(&arc));
        Ok(arc)
    }

    /// Close and evict the cached media gateway only if it is still the exact same `Arc`.
    pub async fn reset_media_gateway_if_same(&self, target: &Arc<Gateway>) {
        if self.pinned_single_gateway {
            return;
        }
        let stale = {
            let mut guard = self.media_gw.lock().await;
            if guard
                .as_ref()
                .map(|cur| Arc::ptr_eq(cur, target))
                .unwrap_or(false)
            {
                guard.take()
            } else {
                None
            }
        };
        if let Some(gw) = stale {
            gw.close().await;
        }
    }

    /// Download a remote file over the dedicated media lane, reconnecting and retrying once
    /// if the cached WebSocket died mid-idle (e.g., keepalive ping timeout / half-open drop).
    pub async fn download_raw_with_retry(
        &self,
        remote_path: &str,
        dest: &Path,
        max_bytes: Option<u64>,
        timeout: Duration,
        auto_wake_override: Option<bool>,
    ) -> Result<u64, MusedError> {
        let gw = self.media_gateway(auto_wake_override, None).await?;
        match gw.download_raw(remote_path, dest, max_bytes, timeout).await {
            Ok(written) => Ok(written),
            Err(err)
                if !self.pinned_single_gateway
                    && crate::gateway::is_retryable_transport_error(&err) =>
            {
                self.reset_media_gateway_if_same(&gw).await;
                let fresh = self.media_gateway(auto_wake_override, None).await?;
                fresh
                    .download_raw(remote_path, dest, max_bytes, timeout)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    /// Subscribe to a live Muse NDJSON event stream (e.g. `chat.subscribe`).
    pub async fn subscribe(
        &self,
        method: &str,
        path_params: Option<&HashMap<String, String>>,
        body: Option<&Value>,
        query: Option<&[(String, String)]>,
        timeout: Duration,
    ) -> Result<Subscription, MusedError> {
        let gw = self.gateway(None, None).await?;
        gw.subscribe(method, path_params, body, query, timeout)
            .await
    }

    // -- status, usage & wake ----------------------------------------------

    pub async fn status(&self, check_vm: bool, include_usage: bool) -> Value {
        let cfg = load_config_at(&self.paths, self.env.as_ref()).unwrap_or_default();
        let cookies_path = resolve_cookies_path(Some(&self.paths), self.env.as_ref());
        let (authenticated, auth_error) = check_cookies_valid(&self.paths, self.env.as_ref()).await;

        let mut vm_status = "unknown".to_string();
        let mut vm_id = config_vm_id(&cfg, &self.paths, self.env.as_ref());
        let mut health = Value::Null;
        let mut identity = Value::Null;
        let mut thread_count: Option<usize> = None;
        let mut vm_error: Option<String> = None;

        if authenticated && check_vm {
            match self.gateway(Some(false), None).await {
                Ok(gw) => {
                    if !gw.vm_id().is_empty() {
                        vm_id = Some(gw.vm_id().to_string());
                    }
                    match gw
                        .request("vm.health", None, None, None, Duration::from_secs(20))
                        .await
                    {
                        Ok(h) => {
                            health = h;
                            vm_status = "online".to_string();
                            if let Ok(id) = gw
                                .request("identity", None, None, None, Duration::from_secs(15))
                                .await
                            {
                                identity = id;
                            }
                            if let Ok(sess) = gw
                                .request("sessions.list", None, None, None, Duration::from_secs(15))
                                .await
                            {
                                let items = unwrap_list(&sess, &["sessions", "items"]);
                                thread_count =
                                    Some(items.iter().filter(|s| !is_archived_session(s)).count());
                            }
                        }
                        Err(MusedError::VMUnavailable(e)) => {
                            vm_status = "sleeping".to_string();
                            vm_error = Some(e);
                        }
                        Err(e) => {
                            vm_status = "error".to_string();
                            vm_error = Some(e.to_string());
                        }
                    }
                }
                Err(MusedError::VMUnavailable(e)) => {
                    vm_status = "sleeping".to_string();
                    vm_error = Some(e);
                }
                Err(e) => {
                    vm_status = "error".to_string();
                    vm_error = Some(e.to_string());
                }
            }
        }

        let disk = extract_disk_info(&health);
        let activity = extract_vm_activity(&health);
        let mut res = json!({
            "ok": authenticated && (!check_vm || vm_status == "online"),
            "account": self.paths.account,
            "authenticated": authenticated,
            "auth_error": auth_error,
            "cookies_path": cookies_path.display().to_string(),
            "vm_id": vm_id,
            "vm_status": vm_status,
            "vm_error": vm_error,
            "disk": disk,
            "activity": activity,
            "health": health,
            "identity": identity,
            "thread_count": thread_count,
        });

        if include_usage {
            if authenticated {
                match self.usage().await {
                    Ok(u) => {
                        res["usage"] = serde_json::to_value(u).unwrap_or(Value::Null);
                    }
                    Err(e) => {
                        res["usage"] = Value::Null;
                        res["usage_error"] = Value::String(e.to_string());
                    }
                }
            } else {
                res["usage"] = Value::Null;
            }
        }

        redact_sensitive(&res)
    }

    pub async fn usage(&self) -> Result<UsageInfo, MusedError> {
        fetch_usage(self.env.as_ref(), None).await
    }

    /// Best-effort fetch of cloud VM disk usage without waking a sleeping VM.
    pub async fn disk_info_if_awake(&self) -> Option<DiskInfo> {
        let gw = self.gateway(Some(false), None).await.ok()?;
        let health = gw
            .request("vm.health", None, None, None, Duration::from_secs(5))
            .await
            .ok()?;
        extract_disk_info(&health)
    }

    /// Fetch a live 0-token Muse VM activity snapshot (`vm.health`, `sessions.list`,
    /// `subagents.status`, and `tasks.list` fetched concurrently over the gateway).
    pub async fn activity(&self, recent_limit: usize) -> Result<ActivitySnapshot, MusedError> {
        let gw = self.gateway(None, None).await?;
        let vm_id = if gw.vm_id().is_empty() {
            None
        } else {
            Some(gw.vm_id().to_string())
        };

        let (health_res, sessions_res, subagents_res, tasks_res) = tokio::join!(
            gw.request("vm.health", None, None, None, Duration::from_secs(15)),
            gw.request("sessions.list", None, None, None, Duration::from_secs(15)),
            gw.request(
                "subagents.status",
                None,
                None,
                None,
                Duration::from_secs(10)
            ),
            gw.request("tasks.list", None, None, None, Duration::from_secs(10)),
        );

        let health = health_res?;
        Ok(build_activity_snapshot(
            vm_id,
            &health,
            sessions_res.ok().as_ref(),
            subagents_res.ok().as_ref(),
            tasks_res.ok().as_ref(),
            recent_limit,
            chrono::Utc::now(),
        ))
    }

    pub async fn wake(
        &self,
        wait_ready: bool,
        timeout: Option<Duration>,
    ) -> Result<Value, MusedError> {
        wake_vm(
            &self.paths,
            self.env.as_ref(),
            wait_ready,
            timeout.unwrap_or(self.wake_timeout),
        )
        .await
    }

    // -- threads -----------------------------------------------------------

    pub async fn threads(
        &self,
        include_archived: bool,
        limit: Option<usize>,
    ) -> Result<Vec<Value>, MusedError> {
        let gw = self.gateway(None, None).await?;
        let raw = gw
            .request("sessions.list", None, None, None, Duration::from_secs(30))
            .await?;
        let mut items = unwrap_list(&raw, &["sessions", "items", "threads"]);
        if !include_archived {
            items.retain(|s| !is_archived_session(s));
        }
        if let Some(n) = limit {
            items.truncate(n);
        }
        Ok(items)
    }

    pub async fn thread_get(&self, session_id: &str) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("id".to_string(), session_id.to_string());
        gw.request(
            "sessions.get",
            Some(&params),
            None,
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn thread_create(&self, title: Option<&str>) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut start_params = json!({
            "origin": "fresh",
            "lifecycle": "persistent",
        });
        if let Some(t) = title {
            start_params["title"] = Value::String(t.to_string());
        }
        let body = json!({
            "method": "/api/session/start",
            "params": start_params,
        });
        let res = gw
            .request(
                "session.start",
                None,
                Some(&body),
                None,
                Duration::from_secs(30),
            )
            .await?;
        if let Some(obj) = res.as_object() {
            if let Some(nested) = obj.get("session").and_then(|v| v.as_object()) {
                let mut merged = obj.clone();
                for (k, v) in nested {
                    merged.insert(k.clone(), v.clone());
                }
                return Ok(Value::Object(merged));
            }
        }
        Ok(res)
    }

    /// Rename a Muse thread (flat payload, no `method` wrapper).
    pub async fn thread_rename(&self, session_id: &str, title: &str) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let body = json!({
            "session_id": session_id,
            "title": title,
        });
        gw.request(
            "session.rename",
            None,
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn thread_archive(
        &self,
        session_id: &str,
        archived: bool,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let (route, method_path) = if archived {
            ("session.archive", "/api/session/archive")
        } else {
            ("session.unarchive", "/api/session/unarchive")
        };
        let body = json!({
            "method": method_path,
            "session_id": session_id,
        });
        gw.request(route, None, Some(&body), None, Duration::from_secs(30))
            .await
    }

    pub async fn thread_pin(&self, session_id: &str, pinned: bool) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let (route, method_path) = if pinned {
            ("session.pin", "/api/session/pin")
        } else {
            ("session.unpin", "/api/session/unpin")
        };
        let body = json!({
            "method": method_path,
            "session_id": session_id,
        });
        gw.request(route, None, Some(&body), None, Duration::from_secs(30))
            .await
    }

    pub async fn thread_delete(&self, session_id: &str) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let body = json!({
            "method": "/api/session/delete",
            "session_id": session_id,
        });
        let res = gw
            .request(
                "session.delete",
                None,
                Some(&body),
                None,
                Duration::from_secs(30),
            )
            .await?;
        let _ = self.projects.unbind_by_session(session_id);
        Ok(res)
    }

    // -- chat, history & feed ----------------------------------------------

    pub async fn history(
        &self,
        session_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<Value>, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut query = vec![("limit".to_string(), limit.to_string())];
        if let Some(sid) = session_id {
            query.push(("session_id".to_string(), sid.to_string()));
        }
        let raw = gw
            .request(
                "chat.history",
                None,
                None,
                Some(&query),
                Duration::from_secs(30),
            )
            .await?;
        Ok(unwrap_list(
            &raw,
            &["chat_events", "events", "messages", "items"],
        ))
    }

    /// Candidate threads for resolving a send/wait that named no
    /// session: `(session_id, baseline_seq)` per thread, plus whether
    /// the set is provably complete (see [`ThreadDiscovery::complete`]).
    /// For a send, baselines are each thread's pre-send max seq; for a
    /// bare wait, every candidate shares the caller's global baseline
    /// cursor. Threads whose baseline history cannot be read are
    /// dropped from the set and mark it incomplete, so prompt
    /// uniqueness is never proven over the readable subset (B4).
    /// Capped so discovery stays a bounded poll, not a crawl; the cap
    /// is fetched as cap+1 so truncation is detectable.
    async fn thread_candidates(&self, shared_baseline: Option<i64>) -> (Vec<(String, i64)>, bool) {
        // 100, not 25: a real account easily has more than 25 threads
        // (27 on the live test account), and a cap below the real count
        // makes every session-less send fail closed. Baseline/scan
        // history reads run concurrently, so the cost stays bounded.
        const MAX_DISCOVERY_THREADS: usize = 100;
        let Ok(threads) = self.threads(false, Some(MAX_DISCOVERY_THREADS + 1)).await else {
            return (Vec::new(), false);
        };
        let (sids, mut complete) = candidate_sids(&threads, MAX_DISCOVERY_THREADS);
        if let Some(b) = shared_baseline {
            return (sids.into_iter().map(|sid| (sid, b)).collect(), complete);
        }
        // Per-thread baselines concurrently: sequential history reads
        // would add a round-trip per thread to every session-less send.
        let histories =
            futures_util::future::join_all(sids.iter().map(|sid| self.history(Some(sid), 50)))
                .await;
        let mut candidates = Vec::new();
        for (sid, history) in sids.into_iter().zip(histories) {
            match history {
                Ok(events) => {
                    let baseline = events.iter().map(event_seq).max().unwrap_or(0);
                    candidates.push((sid, baseline));
                }
                Err(_) => complete = false,
            }
        }
        (candidates, complete)
    }

    /// One discovery scan over candidate threads. With a prompt (send
    /// path) the thread is proven by the prompt event recorded after
    /// that thread's pre-send baseline, and only over a provably
    /// complete candidate set with every history readable this scan;
    /// without one (bare wait) the earliest completed reply after the
    /// shared baseline wins. Ambiguous prompt matches (same prompt
    /// landed in two threads) resolve to nothing rather than guessing.
    async fn discover_thread(
        &self,
        candidates: &[(String, i64)],
        prompt: Option<&str>,
        candidates_complete: bool,
    ) -> Option<(String, i64)> {
        if prompt.is_some() && !candidates_complete {
            // Uniqueness over a subset proves nothing; do not even
            // scan (B4).
            return None;
        }
        let histories = futures_util::future::join_all(
            candidates
                .iter()
                .map(|(sid, _)| self.history(Some(sid), 50)),
        )
        .await;
        let mut scans: Vec<(String, i64, Vec<Value>)> = Vec::new();
        let mut scan_errors = 0usize;
        for ((sid, baseline), history) in candidates.iter().zip(histories) {
            match history {
                Ok(events) => scans.push((sid.clone(), *baseline, events)),
                Err(_) => scan_errors += 1,
            }
        }
        resolve_discovery(&scans, prompt, candidates_complete, scan_errors)
    }

    pub async fn wait_reply(
        &self,
        session_id: Option<&str>,
        baseline: i64,
        timeout: Duration,
        poll_interval: Duration,
        download_media: bool,
        download_dir: Option<&Path>,
    ) -> Result<Value, MusedError> {
        let session_id = session_id.map(str::trim).filter(|s| !s.is_empty());
        // Without a session there is no single history to poll: the
        // unscoped history does not reliably name the thread the turn
        // landed in (live 2026-12-27: reply in the main thread, wait
        // hung the full timeout and echoed session_id:null). Discover
        // the thread from the reply itself instead.
        let discovery = if session_id.is_none() {
            let (candidates, complete) = self.thread_candidates(Some(baseline)).await;
            Some(ThreadDiscovery {
                prompt: None,
                candidates,
                complete,
                shared_baseline: baseline,
            })
        } else {
            None
        };
        self.wait_reply_inner(
            session_id,
            baseline,
            timeout,
            poll_interval,
            download_media,
            download_dir,
            discovery,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_reply_inner(
        &self,
        session_id: Option<&str>,
        baseline: i64,
        timeout: Duration,
        poll_interval: Duration,
        download_media: bool,
        download_dir: Option<&Path>,
        mut discovery: Option<ThreadDiscovery>,
        prompt: Option<String>,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let start = Instant::now();
        let deadline = start + timeout;
        let interval = poll_interval.max(Duration::from_millis(5));
        let mut effective_session: Option<String> = session_id.map(str::to_string);
        let mut effective_baseline = baseline;
        let mut last_commentary_seq = baseline;
        let mut last_commentary: Option<String> = None;
        let mut partial_text = String::new();
        let debug_wait = debug_wait_enabled();
        let mut poll_no: u64 = 0;

        loop {
            // No session yet: prove which thread this turn is in
            // before collecting anything. Collecting from the
            // unscoped history first could take another thread's
            // reply (or be vetoed by its streaming tail) — the
            // cross-thread leak this discovery exists to prevent.
            if effective_session.is_none() {
                if let Some(disc) = discovery.as_mut() {
                    if disc.candidates.is_empty() {
                        let (candidates, complete) =
                            self.thread_candidates(Some(disc.shared_baseline)).await;
                        disc.candidates = candidates;
                        disc.complete = complete;
                    }
                    if !disc.candidates.is_empty() {
                        if let Some((sid, thread_baseline)) = self
                            .discover_thread(
                                &disc.candidates,
                                disc.prompt.as_deref(),
                                disc.complete,
                            )
                            .await
                        {
                            effective_session = Some(sid);
                            effective_baseline = thread_baseline;
                            last_commentary_seq = thread_baseline;
                            discovery = None;
                            if debug_wait {
                                eprintln!(
                                    "[mused-wait] discovery resolved baseline={effective_baseline}"
                                );
                            }
                            continue;
                        }
                        let now = Instant::now();
                        if now >= deadline {
                            return Ok(still_running(
                                &effective_session,
                                effective_baseline,
                                &partial_text,
                                &last_commentary,
                                start,
                            ));
                        }
                        tokio::time::sleep(interval.min(deadline - now)).await;
                        continue;
                    }
                    if disc.prompt.is_some() {
                        // Prompt discovery unresolved and no candidates
                        // to prove it with (threads list failing): never
                        // fall through to the unscoped history, where a
                        // reply segment interleaved from another thread
                        // could be taken as ours before any prompt
                        // proof (verifier-final B4). Keep rebuilding
                        // candidates until the deadline, then report
                        // still_running with session_id null.
                        let now = Instant::now();
                        if now >= deadline {
                            return Ok(still_running(
                                &effective_session,
                                effective_baseline,
                                &partial_text,
                                &last_commentary,
                                start,
                            ));
                        }
                        tokio::time::sleep(interval.min(deadline - now)).await;
                        continue;
                    }
                    // Bare wait, candidates still empty (threads list
                    // failing): fall through to the unscoped history
                    // and take its earliest reply after the baseline,
                    // exactly as before discovery existed.
                }
            }

            // Primary window is limit 50 — the size discovery and
            // the CLI provably read live. A limit-200-only poll
            // (round 2's "deep window") never recognized the
            // completed reply in round 3 while limit 50/30 reads
            // of the same thread showed prompt and final plainly,
            // so the deep window is now only a supplement: when
            // the primary window does not collect, merge a
            // limit-200 read (busy thread: prompt/final may have
            // slid past 50 events) and collect again. A failed
            // supplementary read never fails the wait.
            poll_no += 1;
            let mut events = self.history(effective_session.as_deref(), 50).await?;
            let primary_summary = debug_window_summary("primary", &events);
            let mut deep_summary = String::from("deep=skipped");
            let mut reply = collect_wait_reply(
                &events,
                effective_baseline,
                prompt.as_deref(),
                effective_session.is_some(),
            );
            if reply.is_none() && effective_session.is_some() {
                match self.history(effective_session.as_deref(), 200).await {
                    Ok(deep) => {
                        deep_summary = debug_window_summary("deep", &deep);
                        events = merge_history_windows(events, deep);
                        reply = collect_wait_reply(
                            &events,
                            effective_baseline,
                            prompt.as_deref(),
                            true,
                        );
                    }
                    Err(e) => {
                        deep_summary = format!("deep=error:{e}");
                    }
                }
            }
            if debug_wait {
                let prompt_seq = prompt
                    .as_deref()
                    .and_then(|p| find_prompt_event(&events, effective_baseline, p));
                let decision = match &reply {
                    Some(r) => format!(
                        "completed seq={}",
                        r.get("seq").and_then(|v| v.as_i64()).unwrap_or(0)
                    ),
                    None => "none".to_string(),
                };
                eprintln!(
                    "[mused-wait] poll={poll_no} baseline={effective_baseline} \
                     session_known={} {primary_summary} {deep_summary} \
                     prompt_seq={} decision={decision}",
                    effective_session.is_some(),
                    prompt_seq.map_or_else(|| "-".to_string(), |s| s.to_string()),
                );
                // Segment context for the per-event classes: the
                // prompt event's ids, and whether the event sits in
                // the anchored segment after it (before the next
                // user message) — the same context collect used.
                let prompt_ids: Vec<String> = prompt_seq
                    .and_then(|ps| {
                        events.iter().find(|ev| {
                            event_seq(ev) == ps
                                && ev.get("event_name").and_then(|v| v.as_str())
                                    == Some("message.user")
                        })
                    })
                    .map(event_message_ids)
                    .unwrap_or_default();
                let segment_end = prompt_seq.and_then(|ps| {
                    events
                        .iter()
                        .filter(|ev| {
                            ev.get("event_name").and_then(|v| v.as_str()) == Some("message.user")
                                && event_seq(ev) > ps
                        })
                        .map(event_seq)
                        .min()
                });
                let post_baseline: Vec<&Value> = events
                    .iter()
                    .filter(|ev| event_seq(ev) > effective_baseline)
                    .collect();
                for ev in post_baseline.iter().take(30) {
                    let seq = event_seq(ev);
                    let anchored = prompt_seq
                        .is_some_and(|ps| seq > ps && segment_end.is_none_or(|end| seq < end));
                    eprintln!(
                        "[mused-wait]   {}",
                        debug_event_classification(ev, effective_baseline, &prompt_ids, anchored,)
                    );
                }
                if post_baseline.len() > 30 {
                    eprintln!("[mused-wait]   ... (more post-baseline events truncated)");
                }
            }
            if let Some(reply) = reply {
                let choices_map: HashMap<String, Vec<String>> = reply
                    .get("choices")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let raw_text = reply.get("text").and_then(|v| v.as_str()).unwrap_or("");
                let rendered_text = replace_widget_tokens(raw_text, &choices_map, false);
                let mut resources = reply
                    .get("resources")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                // Report (and download under) the real session: the
                // one we waited on, or the one the reply events name
                // when the caller never gave one.
                let resolved_session = effective_session.clone().or_else(|| {
                    reply
                        .get("session_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                });
                if download_media && !resources.is_empty() {
                    let dl_dir = download_dir.unwrap_or(self.paths.download_dir.as_path());
                    resources = download_reply_resources(
                        &gw,
                        &resources,
                        resolved_session.as_deref(),
                        Some(dl_dir),
                        None,
                        self.env.as_ref(),
                    )
                    .await;
                }
                return Ok(json!({
                    "status": "completed",
                    "session_id": resolved_session,
                    "seq": reply["seq"],
                    "baseline": effective_baseline,
                    "text": rendered_text,
                    "choices": choices_map,
                    "resources": resources,
                }));
            }

            if let Some((seq, text)) = latest_commentary_after(&events, last_commentary_seq) {
                last_commentary_seq = seq;
                last_commentary = Some(text);
            } else if let Some((_, partial)) = latest_streaming_reply(&events, effective_baseline) {
                partial_text = partial;
            }

            let now = Instant::now();
            if now >= deadline {
                return Ok(still_running(
                    &effective_session,
                    effective_baseline,
                    &partial_text,
                    &last_commentary,
                    start,
                ));
            }
            tokio::time::sleep(interval.min(deadline - now)).await;
        }
    }

    pub async fn send(&self, message: &str, mut opts: SendOptions) -> Result<Value, MusedError> {
        // A blank session_id is no session, not a thread named "".
        opts.session_id = opts
            .session_id
            .take()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let gw = self.gateway(None, None).await?;
        let prior = self.history(opts.session_id.as_deref(), 10).await?;
        let baseline = prior.iter().map(event_seq).max().unwrap_or(0);

        let mut uploaded = Vec::new();
        let mut notes = Vec::new();
        for p in &opts.files {
            let mut info = upload_file_chunked(&gw, p, None, true).await?;
            info["attachment_kind"] = Value::String("file".to_string());
            if let Some(rp) = info.get("remote_path").and_then(|v| v.as_str()) {
                notes.push(format!("[Attached file: {rp}]"));
            }
            uploaded.push(info);
        }
        for p in &opts.images {
            let mut info = upload_file_chunked(&gw, p, None, true).await?;
            info["attachment_kind"] = Value::String("image".to_string());
            if let Some(rp) = info.get("remote_path").and_then(|v| v.as_str()) {
                notes.push(format!("[Attached image: {rp}]"));
            }
            uploaded.push(info);
        }

        let prompt_text = if notes.is_empty() {
            message.to_string()
        } else if message.is_empty() {
            notes.join("\n")
        } else {
            format!("{message}\n\n{}", notes.join("\n"))
        };

        // Session-less send: snapshot every candidate thread's
        // baseline *before* dispatch, so the prompt event recorded
        // afterwards proves which thread (the main thread, live)
        // actually received it. Without this the wait polled the
        // unscoped history, never recognized the reply, and echoed
        // session_id:null after the full timeout.
        let discovery = if opts.session_id.is_none() {
            let (candidates, complete) = self.thread_candidates(None).await;
            Some(ThreadDiscovery {
                prompt: Some(prompt_text.clone()),
                candidates,
                complete,
                shared_baseline: baseline,
            })
        } else {
            None
        };

        let mut body = json!({ "message": prompt_text.clone() });
        if let Some(sid) = &opts.session_id {
            body["session_id"] = Value::String(sid.clone());
        }
        gw.open_stream(
            "chat.stream",
            None,
            Some(&body),
            None,
            Duration::from_secs(15),
        )
        .await?;

        if !opts.wait || opts.timeout.is_zero() {
            // Best-effort one-shot resolution so follow-up
            // wait_reply/approve calls get the real session + the
            // baseline cursor for that thread.
            let (session_id, baseline) = match &discovery {
                Some(disc) => match self
                    .discover_thread(&disc.candidates, disc.prompt.as_deref(), disc.complete)
                    .await
                {
                    Some((sid, thread_baseline)) => (Some(sid), thread_baseline),
                    None => (opts.session_id.clone(), baseline),
                },
                None => (opts.session_id.clone(), baseline),
            };
            return Ok(json!({
                "status": "still_running",
                "session_id": session_id,
                "baseline": baseline,
                "uploaded": uploaded,
            }));
        }

        let mut res = self
            .wait_reply_inner(
                opts.session_id.as_deref(),
                baseline,
                opts.timeout,
                opts.poll_interval,
                opts.download_media,
                opts.download_dir.as_deref(),
                discovery,
                Some(prompt_text),
            )
            .await?;
        res["uploaded"] = Value::Array(uploaded);
        Ok(res)
    }

    pub async fn feed(&self, limit: Option<usize>) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut query = Vec::new();
        if let Some(n) = limit {
            query.push(("limit".to_string(), n.to_string()));
        }
        let q = if query.is_empty() {
            None
        } else {
            Some(query.as_slice())
        };
        gw.request("feed.list", None, None, q, Duration::from_secs(30))
            .await
    }

    // -- memory ------------------------------------------------------------

    pub async fn memory_search(
        &self,
        query: &str,
        limit: Option<usize>,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut body = json!({ "query": query });
        if let Some(n) = limit {
            body["limit"] = json!(n);
        }
        gw.request(
            "memory.search",
            None,
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn memory_get(
        &self,
        path: &str,
        start_line: Option<usize>,
        end_line: Option<usize>,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut body = json!({ "path": path });
        if let Some(s) = start_line {
            body["start_line"] = json!(s);
        }
        if let Some(e) = end_line {
            body["end_line"] = json!(e);
        }
        gw.request(
            "memory.get",
            None,
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    // -- scheduled tasks ---------------------------------------------------

    pub async fn tasks(&self) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        gw.request("tasks.list", None, None, None, Duration::from_secs(30))
            .await
    }

    pub async fn task_runs(
        &self,
        job_id: Option<&str>,
        limit: Option<usize>,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut query = Vec::new();
        if let Some(id) = job_id {
            query.push(("job_id".to_string(), id.to_string()));
        }
        if let Some(n) = limit {
            query.push(("limit".to_string(), n.to_string()));
        }
        let q = if query.is_empty() {
            None
        } else {
            Some(query.as_slice())
        };
        gw.request("tasks.runs", None, None, q, Duration::from_secs(30))
            .await
    }

    pub async fn task_delete(&self, job_id: &str) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("job_id".to_string(), job_id.to_string());
        gw.request(
            "tasks.delete",
            Some(&params),
            None,
            None,
            Duration::from_secs(30),
        )
        .await
    }

    // -- Sentinel egress permissions & approvals ---------------------------

    pub async fn permissions_list(&self) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        gw.request(
            "egress.permissions",
            None,
            None,
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn permissions_approvals(&self, include_history: bool) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let route = if include_history {
            "egress.approval.history"
        } else {
            "egress.approvals"
        };
        gw.request(route, None, None, None, Duration::from_secs(30))
            .await
    }

    pub async fn permissions_decide(
        &self,
        approval_id: &str,
        decision: &str,
        scope: Option<&str>,
        note: Option<&str>,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("approval_id".to_string(), approval_id.to_string());
        let mut body = json!({ "decision": decision });
        if let Some(s) = scope {
            body["scope"] = Value::String(s.to_string());
        }
        if let Some(n) = note {
            body["note"] = Value::String(n.to_string());
        }
        gw.request(
            "egress.approval.decide",
            Some(&params),
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn permissions_revoke(
        &self,
        rule_id: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let mut body = Map::new();
        if let Some(r) = rule_id {
            body.insert("rule_id".into(), Value::String(r.to_string()));
        }
        if let Some(d) = domain {
            body.insert("domain".into(), Value::String(d.to_string()));
        }
        gw.request(
            "egress.permissions.revoke",
            None,
            Some(&Value::Object(body)),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn permissions_reset(&self) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        gw.request(
            "egress.permissions.reset",
            None,
            Some(&json!({})),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    // -- files, upload & download ------------------------------------------

    pub async fn files(&self, path: &str) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        gw.request(
            "fs.list",
            None,
            Some(&json!({ "path": path })),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn upload(
        &self,
        local_path: &Path,
        remote_path: Option<&str>,
        overwrite: bool,
    ) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        upload_file_chunked(&gw, local_path, remote_path, overwrite).await
    }

    pub async fn download(
        &self,
        remote_path: &str,
        dest_path: Option<&Path>,
        max_bytes: Option<u64>,
    ) -> Result<Value, MusedError> {
        let norm = normalize_remote_path(remote_path)?;
        let target = match dest_path {
            Some(p) => p.to_path_buf(),
            None => {
                let dl_dir =
                    download_dir_for(Some(&self.paths.download_dir), None, self.env.as_ref());
                fs::create_dir_all(&dl_dir)?;
                let fname = norm.rsplit('/').next().unwrap_or("download.bin");
                let mut cand = dl_dir.join(fname);
                if cand.exists() {
                    let stem = cand
                        .file_stem()
                        .and_then(|s| s.to_str())
                        .unwrap_or("download")
                        .to_string();
                    let ext = cand
                        .extension()
                        .and_then(|e| e.to_str())
                        .map(|e| format!(".{e}"))
                        .unwrap_or_default();
                    for idx in 1..1000 {
                        let alt = dl_dir.join(format!("{stem}-{idx}{ext}"));
                        if !alt.exists() {
                            cand = alt;
                            break;
                        }
                    }
                }
                cand
            }
        };

        let written = self
            .download_raw_with_retry(&norm, &target, max_bytes, Duration::from_secs(120), None)
            .await?;
        Ok(json!({
            "ok": true,
            "remote_path": norm,
            "local_path": target.display().to_string(),
            "size_bytes": written,
        }))
    }

    // -- config & model ----------------------------------------------------

    pub async fn model_get(&self) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        gw.request("model.get", None, None, None, Duration::from_secs(30))
            .await
    }

    pub async fn config_get(&self) -> Result<Value, MusedError> {
        let gw = self.gateway(None, None).await?;
        let model = gw
            .request("model.get", None, None, None, Duration::from_secs(30))
            .await;
        let config = gw
            .request("config.get", None, None, None, Duration::from_secs(30))
            .await;
        match (model, config) {
            (Err(e), Err(_)) => Err(e),
            (m, c) => Ok(json!({
                "model": m.ok(),
                "config": c.ok(),
            })),
        }
    }

    pub async fn config_update(
        &self,
        model: Option<&str>,
        thought_level: Option<&str>,
        config_patch: Option<&Value>,
    ) -> Result<Value, MusedError> {
        if model.is_none() && thought_level.is_none() && config_patch.is_none() {
            return Err(MusedError::Validation(
                "provide at least one of model, thought_level, or config_patch".into(),
            ));
        }
        let gw = self.gateway(None, None).await?;
        let mut model_res = Value::Null;
        let mut config_res = Value::Null;

        if model.is_some() || thought_level.is_some() {
            let mut body = Map::new();
            if let Some(m) = model {
                body.insert("model".into(), Value::String(m.to_string()));
            }
            if let Some(tl) = thought_level {
                body.insert("thought_level".into(), Value::String(tl.to_string()));
            }
            model_res = gw
                .request(
                    "model.set",
                    None,
                    Some(&Value::Object(body)),
                    None,
                    Duration::from_secs(30),
                )
                .await?;
        }

        if let Some(patch) = config_patch {
            config_res = gw
                .request(
                    "config.update",
                    None,
                    Some(patch),
                    None,
                    Duration::from_secs(30),
                )
                .await?;
        }

        Ok(json!({
            "ok": true,
            "model": model_res,
            "config": config_res,
        }))
    }

    // -- browser task live control & websockify stream (dedicated media lane) -

    pub async fn browser_task_get(&self, task_id: &str) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        gw.request(
            "browser_task.get",
            Some(&params),
            None,
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn browser_task_present(
        &self,
        task_id: &str,
        viewer: Option<&Value>,
    ) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        let body = match viewer {
            Some(v) if !v.is_null() => json!({ "viewer": v }),
            _ => json!({}),
        };
        gw.request(
            "browser_task.present",
            Some(&params),
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn browser_task_takeover(
        &self,
        task_id: &str,
        viewer: Option<&Value>,
    ) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        let body = match viewer {
            Some(v) if !v.is_null() => json!({ "viewer": v }),
            _ => json!({}),
        };
        gw.request(
            "browser_task.takeover",
            Some(&params),
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn browser_task_heartbeat(&self, task_id: &str) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        gw.request(
            "browser_task.heartbeat",
            Some(&params),
            Some(&json!({})),
            None,
            Duration::from_secs(20),
        )
        .await
    }

    pub async fn browser_task_release(
        &self,
        task_id: &str,
        takeover_id: Option<&str>,
    ) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        let body = match takeover_id.map(str::trim).filter(|s| !s.is_empty()) {
            Some(tid) => json!({ "takeover_id": tid }),
            None => json!({}),
        };
        gw.request(
            "browser_task.release",
            Some(&params),
            Some(&body),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn browser_task_stop(&self, task_id: &str) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        gw.request(
            "browser_task.stop",
            Some(&params),
            Some(&json!({})),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn browser_task_close(&self, task_id: &str) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        gw.request(
            "browser_task.close",
            Some(&params),
            Some(&json!({})),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    pub async fn browser_task_viewer(
        &self,
        task_id: &str,
        viewer: &Value,
    ) -> Result<Value, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        let body = json!({ "viewer": viewer });
        gw.request(
            "browser_task.viewer",
            Some(&params),
            Some(&body),
            None,
            Duration::from_secs(20),
        )
        .await
    }

    pub async fn browser_stream_attach(&self, task_id: &str) -> Result<DuplexStream, MusedError> {
        let task_id = task_id.trim();
        if task_id.is_empty() {
            return Err(MusedError::Validation("task_id must not be empty".into()));
        }
        let gw = self.media_gateway(None, None).await?;
        let mut params = HashMap::new();
        params.insert("task_id".to_string(), task_id.to_string());
        gw.open_duplex_stream(
            "browser_stream.attach",
            Some(&params),
            None,
            Duration::from_secs(30),
        )
        .await
    }

    // -- raw route ---------------------------------------------------------

    pub async fn raw(
        &self,
        method: &str,
        path_params: Option<&HashMap<String, String>>,
        body: Option<&Value>,
        query: Option<&[(String, String)]>,
        timeout: Duration,
        redact: bool,
    ) -> Result<Value, MusedError> {
        if !routes().contains_key(method) {
            return Err(MusedError::Validation(format!(
                "Unknown Muse route: {method:?}"
            )));
        }
        let gw = self.gateway(None, None).await?;
        let res = gw
            .request(method, path_params, body, query, timeout)
            .await?;
        Ok(if redact { redact_sensitive(&res) } else { res })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(seq: i64, text: &str) -> Value {
        json!({
            "seq": seq,
            "event_name": "message.user",
            "payload": { "display_text": text }
        })
    }

    fn assistant(seq: i64, text: &str) -> Value {
        json!({
            "seq": seq,
            "event_name": "message.assistant",
            "payload": { "display_text": text, "display_text_ready": true }
        })
    }

    #[test]
    fn prompt_discovery_picks_thread_where_prompt_landed_after_baseline() {
        // Live shape: prompt went to the main thread (baseline 1272,
        // user event 1273, reply 1274); another thread holds an older
        // identical prompt at/below its own baseline and must not win.
        let scans = vec![
            (
                "thread-other".to_string(),
                900,
                vec![user(900, "draw a red circle"), assistant(901, "old")],
            ),
            (
                "thread-main".to_string(),
                1272,
                vec![
                    user(1273, "draw a red circle"),
                    assistant(1274, "IMAGE-DONE"),
                ],
            ),
        ];
        assert_eq!(
            pick_prompt_thread(&scans, "draw a red circle"),
            Some(("thread-main".to_string(), 1272))
        );
        // Not landed anywhere yet: no guess.
        assert_eq!(pick_prompt_thread(&scans, "another prompt"), None);
        // Same prompt landed in two threads after both baselines:
        // ambiguous, resolve to nothing rather than guessing.
        let ambiguous = vec![
            ("a".to_string(), 10, vec![user(11, "hi")]),
            ("b".to_string(), 20, vec![user(21, "hi")]),
        ];
        assert_eq!(pick_prompt_thread(&ambiguous, "hi"), None);
    }

    #[test]
    fn discovery_candidates_report_completeness() {
        // Verifier-final B4: the cap and dropped threads must be
        // visible as an incomplete set, not silently subsetted.
        let threads: Vec<Value> = (0..26)
            .map(|i| json!({ "session_id": format!("s{i}") }))
            .collect();
        let (sids, complete) = candidate_sids(&threads, 25);
        assert_eq!(sids.len(), 25);
        assert!(!complete, "26 threads over a 25 cap is a subset");

        let (sids, complete) = candidate_sids(&threads[..25], 25);
        assert_eq!(sids.len(), 25);
        assert!(complete, "exactly at the cap is provably complete");

        // A thread naming no session id cannot be scanned: incomplete.
        let (sids, complete) = candidate_sids(
            &[json!({ "session_id": "s1" }), json!({ "title": "no id" })],
            25,
        );
        assert_eq!(sids, vec!["s1".to_string()]);
        assert!(!complete);

        // Duplicate listings of one thread do not fake ambiguity.
        let (sids, complete) =
            candidate_sids(&[json!({ "session_id": "s1" }), json!({ "id": "s1" })], 25);
        assert_eq!(sids, vec!["s1".to_string()]);
        assert!(complete);
    }

    #[test]
    fn prompt_discovery_never_resolves_from_an_incomplete_subset() {
        // Verifier-final B4 scenario: the real target is outside the
        // readable subset; another thread records the same generic
        // prompt after its baseline and looks unique among the subset.
        let scans = vec![("thread-other".to_string(), 20, vec![user(21, "hi")])];
        assert_eq!(
            resolve_discovery(&scans, Some("hi"), true, 0),
            Some(("thread-other".to_string(), 20)),
            "complete set, clean scan: unique prompt resolves"
        );
        assert_eq!(
            resolve_discovery(&scans, Some("hi"), false, 0),
            None,
            "incomplete candidate set must not resolve"
        );
        assert_eq!(
            resolve_discovery(&scans, Some("hi"), true, 1),
            None,
            "a failed history read this scan must not resolve"
        );
        // Bare wait keeps its documented earliest-reply semantics
        // over readable candidates.
        let scans = vec![(
            "thread-main".to_string(),
            10,
            vec![user(11, "x"), assistant(12, "done")],
        )];
        assert_eq!(
            resolve_discovery(&scans, None, false, 1),
            Some(("thread-main".to_string(), 10))
        );
    }

    #[test]
    fn earliest_reply_discovery_picks_first_reply_after_global_baseline() {
        let scans = vec![
            (
                "thread-late".to_string(),
                1062,
                vec![user(1300, "x"), assistant(1301, "late")],
            ),
            (
                "thread-main".to_string(),
                1062,
                vec![user(1273, "draw"), assistant(1274, "IMAGE-DONE")],
            ),
            ("thread-quiet".to_string(), 1062, vec![user(1200, "y")]),
        ];
        assert_eq!(
            pick_earliest_reply_thread(&scans),
            Some(("thread-main".to_string(), 1062))
        );
        // Reply at/below the baseline is not the waited turn.
        let stale = vec![(
            "thread-main".to_string(),
            1274,
            vec![assistant(1274, "IMAGE-DONE")],
        )];
        assert_eq!(pick_earliest_reply_thread(&stale), None);
    }

    #[test]
    fn wait_collect_anchors_to_our_prompt_segment() {
        // Live round-2 shape in the discovered main thread:
        // baseline 1281, our prompt, completed reply 1347, then
        // later work streaming in the same thread. Only the reply
        // answering our prompt is collected.
        let prompt = "Reply with exactly: SEND-NOSESSION-OK";
        let events = vec![
            assistant(1290, "previous turn final"),
            user(1346, prompt),
            json!({
                "seq": 1347, "chat_event_seq": 1347,
                "event_name": "message.assistant",
                "content": "SEND-NOSESSION-OK", "status": "completed"
            }),
            json!({
                "seq": 1348, "event_name": "message.assistant",
                "payload": {
                    "display_text": "later work streaming",
                    "metadata": { "streaming": true }
                }
            }),
        ];
        let reply = collect_wait_reply(&events, 1281, Some(prompt), true)
            .expect("anchored completed reply");
        assert_eq!(reply["text"], json!("SEND-NOSESSION-OK"));
        assert_eq!(reply["seq"], json!(1347));

        // Prompt not landed yet: a previous turn's final after the
        // baseline must not leak in while we wait for our prompt
        // to be recorded.
        let not_landed = vec![assistant(1290, "previous turn final")];
        assert!(collect_wait_reply(&not_landed, 1281, Some(prompt), true).is_none());
        // Nor may an unproven (unscoped) window collect unanchored.
        assert!(collect_wait_reply(&not_landed, 1281, Some(prompt), false).is_none());

        // Prompt aged out of a full window in a proven session:
        // fall back to the segment logic instead of hanging.
        let mut aged: Vec<Value> = (0..49)
            .map(|i| {
                json!({
                    "seq": 1300 + i, "event_name": "delta.text",
                    "payload": { "text": "x" }
                })
            })
            .collect();
        aged.push(json!({
            "seq": 1347, "event_name": "message.assistant",
            "content": "SEND-NOSESSION-OK", "status": "completed"
        }));
        assert!(prompt_aged_out(&aged, 1281));
        let reply =
            collect_wait_reply(&aged, 1281, Some(prompt), true).expect("aged-out prompt fallback");
        assert_eq!(reply["text"], json!("SEND-NOSESSION-OK"));
        // Same window, session not proven: no fallback, no leak.
        assert!(collect_wait_reply(&aged, 1281, Some(prompt), false).is_none());
        // Window not full or not slid past baseline: not aged out.
        assert!(!prompt_aged_out(&aged[..10], 1281));
        assert!(!prompt_aged_out(&aged, 1350));
    }

    #[test]
    fn wait_collect_merged_windows_round3() {
        // Live round 3: baseline 1358, prompt 1361, completed
        // final 1362 — visible in limit-50/30 reads, never
        // collected by the limit-200-only wait poll. The wait now
        // merges both windows; whichever window actually carries
        // prompt+final, the merged collect must recognize it, and
        // the primary window's shape wins on duplicates.
        let prompt = "Reply with exactly: SEND-NOSESSION-FINAL-OK";
        let old_segment = vec![user(1357, "older prompt"), assistant(1358, "older reply")];
        let turn = vec![
            user(1361, prompt),
            json!({
                "seq": 1362, "event_name": "message.assistant",
                "payload": { "content": "SEND-NOSESSION-FINAL-OK", "status": "completed" }
            }),
        ];

        // Deep window empty/stale (the round-3 suspicion): primary
        // alone collects through the merge.
        let mut primary = old_segment.clone();
        primary.extend(turn.clone());
        let merged = merge_history_windows(primary, old_segment.clone());
        let reply =
            collect_wait_reply(&merged, 1358, Some(prompt), true).expect("primary window final");
        assert_eq!(reply["text"], json!("SEND-NOSESSION-FINAL-OK"));
        assert_eq!(reply["seq"], json!(1362));

        // Primary window slid past the turn (busy thread): deep
        // window supplies prompt+final.
        let merged = merge_history_windows(old_segment.clone(), {
            let mut deep = old_segment.clone();
            deep.extend(turn.clone());
            deep
        });
        let reply =
            collect_wait_reply(&merged, 1358, Some(prompt), true).expect("deep window final");
        assert_eq!(reply["seq"], json!(1362));

        // Duplicate seq keeps the primary shape: a summary-shaped
        // deep copy of the final must not shadow the full one.
        let summary_final = vec![json!({
            "seq": 1362, "event_name": "message.assistant", "payload": {}
        })];
        let mut primary = vec![user(1361, prompt)];
        primary.extend(turn[1..].iter().cloned());
        let merged = merge_history_windows(primary, summary_final);
        assert_eq!(merged.len(), 2);
        let reply =
            collect_wait_reply(&merged, 1358, Some(prompt), true).expect("primary shape wins");
        assert_eq!(reply["text"], json!("SEND-NOSESSION-FINAL-OK"));
    }
}
