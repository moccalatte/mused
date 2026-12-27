//! Smart mode (default), tiered auto-approve, kill switch, desktop default
//! off, and the local_fs secret denylist.

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::json;
use tempfile::TempDir;
use tokio_util::sync::CancellationToken;

use mused_acp::desktop::desktop_tools_enabled;
use mused_acp::local_fs::ClientFsRequester;
use mused_acp::local_fs::{ClientFsCaps, ConfinedWorkspaceFS};
use mused_acp::permissions::{
    PermissionAction, PermissionGate, PermissionRequest, PermissionRequestError,
    PermissionRequester, RememberState,
};
use mused_acp::protocol::{
    RequestPermissionParams, RequestPermissionResult, SessionUpdate, ToolCallLocation,
};
use mused_acp::sessions::AcpMode;
use mused_acp::slash::apply_validated_patch_with_permission;
use mused_acp::streaming::AcpClientSink;
use mused_core::config::EnvMap;

struct CountingRequester {
    response: RequestPermissionResult,
    calls: AtomicUsize,
}

impl CountingRequester {
    fn allow_once() -> Self {
        Self {
            response: RequestPermissionResult::selected("allow_once"),
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl PermissionRequester for CountingRequester {
    async fn request_permission(
        &self,
        _params: RequestPermissionParams,
    ) -> Result<RequestPermissionResult, PermissionRequestError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.response.clone())
    }
}

fn test_env(tmp: &TempDir) -> EnvMap {
    let mut env = BTreeMap::new();
    env.insert("HOME".into(), tmp.path().join("home").display().to_string());
    env.insert(
        "MUSED_CONFIG_DIR".into(),
        tmp.path().join("cfg").display().to_string(),
    );
    env
}

fn edit_request(path: &str) -> PermissionRequest {
    let mut req = PermissionRequest::new("s1", PermissionAction::LocalEdit, format!("Edit {path}"));
    req.tool_name = Some("workspace.edit_file".to_string());
    req.kind = Some("edit".to_string());
    req.locations = vec![ToolCallLocation {
        path: path.to_string(),
        line: Some(1),
    }];
    req.raw_input = Some(json!({ "path": path }));
    req
}

fn exec_request(command: &str) -> PermissionRequest {
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::LocalExec,
        format!("Run command: {command}"),
    );
    req.tool_name = Some("workspace.run_command".to_string());
    req.kind = Some("execute".to_string());
    req.raw_input = Some(json!({ "command": command }));
    req
}

#[test]
fn smart_is_the_default_mode_and_is_advertised_first() {
    let empty = BTreeMap::new();
    assert_eq!(AcpMode::from_env(Some(&empty)), AcpMode::Smart);

    let mut blank = BTreeMap::new();
    blank.insert("MUSED_DEFAULT_MODE".into(), "  ".into());
    assert_eq!(AcpMode::from_env(Some(&blank)), AcpMode::Smart);

    // Unknown values fail closed to ask in from_env; parse_strict errors.
    let mut bogus = BTreeMap::new();
    bogus.insert("MUSED_DEFAULT_MODE".into(), "yolo".into());
    assert_eq!(AcpMode::from_env(Some(&bogus)), AcpMode::Ask);
    assert!(AcpMode::parse_strict("yolo").is_err());

    // Legacy modes still parse and can be selected explicitly.
    assert_eq!(AcpMode::parse_strict("smart").unwrap(), AcpMode::Smart);
    assert_eq!(AcpMode::parse_strict("ask").unwrap(), AcpMode::Ask);
    assert_eq!(
        AcpMode::parse_strict("auto_edits").unwrap(),
        AcpMode::AutoEdits
    );
    assert_eq!(
        AcpMode::parse_strict("full_auto").unwrap(),
        AcpMode::FullAuto
    );
    let mut ask = BTreeMap::new();
    ask.insert("MUSED_DEFAULT_MODE".into(), "ask".into());
    assert_eq!(AcpMode::from_env(Some(&ask)), AcpMode::Ask);

    // Gate with no explicit mode defaults to smart; mode list advertises it.
    let gate = PermissionGate::new(None, Some(&empty));
    assert_eq!(gate.get_mode("s1"), AcpMode::Smart);
    let state = gate.mode_state("s1");
    assert_eq!(state.current_mode_id, "smart");
    let ids: Vec<&str> = state
        .available_modes
        .iter()
        .map(|m| m.id.as_str())
        .collect();
    assert_eq!(ids, vec!["smart", "ask", "auto_edits", "full_auto"]);
}

#[tokio::test]
async fn red_and_unknown_prompt_even_in_full_auto_and_beat_remembered_allow() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::FullAuto), Some(&env));
    let requester = CountingRequester::allow_once();

    // Red exec (rm -rf) prompts in full_auto instead of auto-approving.
    let dec = gate
        .check(
            exec_request("rm -rf /tmp/build-output"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "red must never auto-approve");
    assert_eq!(requester.call_count(), 1);

    // Remembered allow-always does not cover a red secret edit.
    gate.remember("s1", "local_edit", RememberState::Allow);
    let dec = gate
        .check(
            edit_request(".env"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved);
    assert!(!dec.from_cache, "remembered allow must not cover red");
    assert_eq!(requester.call_count(), 2);

    // Unknown exec fails closed to a prompt in full_auto too.
    let dec = gate
        .check(
            exec_request("frobnicate --all-the-things"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "unknown must never auto-approve");
    assert_eq!(requester.call_count(), 3);

    // Red also beats auto_edits.
    gate.set_mode("s1", "auto_edits").unwrap();
    let dec = gate
        .check(
            edit_request("id_rsa"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(!dec.auto_approved);
    assert_eq!(requester.call_count(), 4);
}

#[tokio::test]
async fn smart_auto_approves_green_and_yellow_and_logs_them() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    let requester = CountingRequester::allow_once();

    // Green: workspace file edit.
    let dec = gate
        .check(
            edit_request("src/main.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(
        dec.allowed && dec.auto_approved,
        "green edit must auto-approve"
    );
    assert_eq!(requester.call_count(), 0);

    // Yellow: git push (not force).
    let dec = gate
        .check(
            exec_request("git push origin main"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(
        dec.allowed && dec.auto_approved,
        "yellow git push must auto-approve in smart mode"
    );
    assert_eq!(requester.call_count(), 0);

    // Green egress GET and yellow egress POST auto-approve in smart mode.
    for (method, url) in [
        ("GET", "https://example.com/docs"),
        ("POST", "https://example.com/api/items"),
    ] {
        let mut req = PermissionRequest::new(
            "s1",
            PermissionAction::MuseEgress,
            format!("Approve Muse egress: {method} {url}"),
        );
        req.raw_input = Some(json!({ "method": method, "url": url }));
        let dec = gate
            .check(req, CancellationToken::new(), Some(&requester))
            .await
            .unwrap();
        assert!(
            dec.allowed && dec.auto_approved,
            "{method} {url} must auto-approve in smart mode"
        );
    }
    assert_eq!(requester.call_count(), 0);

    // Red egress (checkout) still prompts in smart mode.
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::MuseEgress,
        "Approve Muse egress: POST https://shop.example.com/checkout/pay",
    );
    req.raw_input = Some(json!({
        "method": "POST",
        "url": "https://shop.example.com/checkout/pay"
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "checkout egress must prompt");
    assert_eq!(requester.call_count(), 1);

    // Every smart auto-approval was logged to <config_dir>/approvals.log.
    let log = fs::read_to_string(tmp.path().join("cfg").join("approvals.log"))
        .expect("approvals.log must exist after smart auto-approvals");
    assert!(log.contains("green"), "log must record green tier: {log}");
    assert!(log.contains("yellow"), "log must record yellow tier: {log}");
    assert_eq!(
        log.lines().filter(|l| !l.trim().is_empty()).count(),
        5,
        "one log line per auto-approval plus the manual allow: {log}"
    );
    assert!(log.contains("[manual:allow_once]"), "{log}");
}

#[tokio::test]
async fn smart_kill_switch_and_force_prompt_still_prompt() {
    let tmp = TempDir::new().unwrap();
    let mut env = test_env(&tmp);
    env.insert("MUSED_SMART_APPROVE".into(), "0".into());
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    assert!(!gate.smart_approve_enabled());
    let requester = CountingRequester::allow_once();

    // Kill switch: green edit prompts again (ask behavior).
    let dec = gate
        .check(
            edit_request("src/main.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "kill switch must disable smart auto");
    assert_eq!(requester.call_count(), 1);

    // force_prompt prompts even for green actions with smart enabled.
    let env_on = test_env(&tmp);
    let gate_on = PermissionGate::new(Some(AcpMode::Smart), Some(&env_on));
    assert!(gate_on.smart_approve_enabled());
    let mut req = edit_request("src/main.rs");
    req.force_prompt = true;
    let dec = gate_on
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "force_prompt must always prompt");
    assert_eq!(requester.call_count(), 2);
}

#[test]
fn desktop_tools_are_off_by_default_and_opt_in_via_env() {
    let empty = BTreeMap::new();
    assert!(
        !desktop_tools_enabled(Some(&empty)),
        "desktop tools must default off"
    );
    for on in ["1", "true", "on", "yes", "TRUE", " On "] {
        let mut env = BTreeMap::new();
        env.insert("MUSED_DESKTOP_TOOLS".into(), on.into());
        assert!(desktop_tools_enabled(Some(&env)), "{on:?} must enable");
    }
    for off in ["0", "false", "off", "no", ""] {
        let mut env = BTreeMap::new();
        env.insert("MUSED_DESKTOP_TOOLS".into(), off.into());
        assert!(!desktop_tools_enabled(Some(&env)), "{off:?} must stay off");
    }
}

#[tokio::test]
async fn local_fs_secret_denylist_covers_read_list_glob_grep_and_override() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("project");
    fs::create_dir_all(ws.join(".ssh")).unwrap();
    fs::write(ws.join(".env"), "TOKEN=local_dev_value\n").unwrap();
    fs::write(ws.join("cert.pem"), "TOKEN=local_dev_value\n").unwrap();
    fs::write(ws.join(".ssh").join("id_rsa"), "TOKEN=local_dev_value\n").unwrap();
    fs::write(ws.join("notes.txt"), "TOKEN is mentioned here\n").unwrap();

    let env = test_env(&tmp);
    let gate = Arc::new(PermissionGate::new(Some(AcpMode::Smart), Some(&env)));
    let wfs = ConfinedWorkspaceFS::new(
        "s1",
        ws.clone(),
        Some(&env),
        ClientFsCaps::default(),
        None,
        None,
        Arc::clone(&gate),
        None,
    )
    .unwrap();

    // read: .env, *.pem, and .ssh/id_rsa all refused with a clear error.
    for path in [".env", "cert.pem", ".ssh/id_rsa"] {
        let err = wfs
            .call_tool(
                "workspace.read_file",
                &json!({ "path": path }),
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("secret"),
            "read {path} must be refused as secret: {err}"
        );
    }

    // list/glob: secret entries hidden, normal entries visible.
    let (listed, _) = wfs
        .call_tool(
            "workspace.list_files",
            &json!({ "path": "." }),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(listed.contains("notes.txt"), "list: {listed}");
    for hidden in [".env", "cert.pem", "id_rsa", ".ssh"] {
        assert!(
            !listed.contains(hidden),
            "list must hide {hidden}: {listed}"
        );
    }
    let (globbed, _) = wfs
        .call_tool(
            "workspace.glob",
            &json!({ "pattern": "**/*.pem" }),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        !globbed.contains("cert.pem"),
        "glob must hide secret files: {globbed}"
    );

    // grep: secret contents never leak; normal file still matches.
    let (grepped, _) = wfs
        .call_tool(
            "workspace.grep",
            &json!({ "pattern": "TOKEN", "path": "." }),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(grepped.contains("notes.txt"), "grep: {grepped}");
    assert!(
        !grepped.contains("local_dev_value"),
        "grep must not leak secret content: {grepped}"
    );

    // grep directly on a secret file is refused.
    let err = wfs
        .call_tool(
            "workspace.grep",
            &json!({ "pattern": "TOKEN", "path": ".env" }),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("secret"), "grep .env: {err}");

    // Explicit operator override re-enables secret reads.
    let mut env_allow = test_env(&tmp);
    env_allow.insert("MUSED_ALLOW_SECRET_READ".into(), "1".into());
    let wfs_allow = ConfinedWorkspaceFS::new(
        "s1",
        ws.clone(),
        Some(&env_allow),
        ClientFsCaps::default(),
        None,
        None,
        gate,
        None,
    )
    .unwrap();
    let (content, _) = wfs_allow
        .call_tool(
            "workspace.read_file",
            &json!({ "path": ".env" }),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        content.contains("local_dev_value"),
        "override must allow reading .env: {content}"
    );
}

// ---------------------------------------------------------------------------
// Regression tests: verifier C1 (sync secret), C4 (egress allow_always),
// C7 (multi-file patch), Important (unknown read-only, auto-approve log).
// ---------------------------------------------------------------------------

struct CapturingRequester {
    response: RequestPermissionResult,
    options: std::sync::Mutex<Vec<Vec<String>>>,
}

impl CapturingRequester {
    fn new(option_id: &str) -> Self {
        Self {
            response: RequestPermissionResult::selected(option_id),
            options: std::sync::Mutex::new(Vec::new()),
        }
    }
    fn seen_options(&self) -> Vec<Vec<String>> {
        self.options.lock().unwrap().clone()
    }
}

#[async_trait]
impl PermissionRequester for CapturingRequester {
    async fn request_permission(
        &self,
        params: RequestPermissionParams,
    ) -> Result<RequestPermissionResult, PermissionRequestError> {
        self.options
            .lock()
            .unwrap()
            .push(params.options.iter().map(|o| o.option_id.clone()).collect());
        Ok(self.response.clone())
    }
}

fn egress_request(method: &str, url: &str) -> PermissionRequest {
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::MuseEgress,
        format!("Approve Muse egress: {method} {url}"),
    );
    req.raw_input = Some(json!({ "method": method, "url": url }));
    req
}

#[tokio::test]
async fn egress_options_are_one_shot_only_at_every_tier() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    // Ask mode so green/yellow egress prompts and exposes its options.
    let gate = PermissionGate::new(Some(AcpMode::Ask), Some(&env));
    let requester = CapturingRequester::new("allow_once");

    // Green GET: one-shot only — no session allow, no domain allow.
    let dec = gate
        .check(
            egress_request("GET", "https://example.com/docs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed && !dec.auto_approved);
    let seen = requester.seen_options();
    assert_eq!(seen[0], vec!["allow_once", "reject_once"], "{seen:?}");

    // Red checkout: one-shot only, no session/domain scope.
    let dec = gate
        .check(
            egress_request("POST", "https://shop.example.com/checkout/pay"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed && !dec.auto_approved);
    let seen = requester.seen_options();
    assert_eq!(seen[1], vec!["allow_once", "reject_once"], "{seen:?}");

    // Caller-supplied allow_always/allow_session/reject_always are all
    // stripped for egress: exactly allow_once/reject_once remain.
    let mut req = egress_request("GET", "https://example.com/docs");
    req.options = Some(vec![
        mused_acp::protocol::PermissionOption {
            option_id: "allow_always".to_string(),
            name: "Always allow domain".to_string(),
            kind: "allow_always".to_string(),
        },
        mused_acp::protocol::PermissionOption {
            option_id: "allow_session".to_string(),
            name: "Allow for session".to_string(),
            kind: "allow_once".to_string(),
        },
        mused_acp::protocol::PermissionOption {
            option_id: "reject_always".to_string(),
            name: "Always reject domain".to_string(),
            kind: "reject_always".to_string(),
        },
        mused_acp::protocol::PermissionOption {
            option_id: "allow_once".to_string(),
            name: "Allow once".to_string(),
            kind: "allow_once".to_string(),
        },
    ]);
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    let seen = requester.seen_options();
    assert_eq!(seen[2], vec!["allow_once", "reject_once"], "{seen:?}");
}

#[tokio::test]
async fn multi_file_patch_is_classified_by_worst_file() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    for mode in [AcpMode::Smart, AcpMode::FullAuto] {
        let gate = PermissionGate::new(Some(mode), Some(&env));
        let requester = CountingRequester::allow_once();
        // Regression (C7): first file benign, second is a shell rc file.
        let mut req =
            PermissionRequest::new("s1", PermissionAction::PatchApply, "Apply patch (2 files)");
        req.tool_name = Some("workspace.apply_patch".to_string());
        req.kind = Some("edit".to_string());
        req.locations = vec![
            ToolCallLocation {
                path: "src/a.rs".to_string(),
                line: Some(1),
            },
            ToolCallLocation {
                path: ".bashrc".to_string(),
                line: Some(1),
            },
        ];
        req.raw_input = Some(json!({ "files": ["src/a.rs", ".bashrc"] }));
        let dec = gate
            .check(req, CancellationToken::new(), Some(&requester))
            .await
            .unwrap();
        assert!(dec.allowed);
        assert!(
            !dec.auto_approved,
            "patch touching .bashrc must prompt in {mode:?}"
        );
        assert_eq!(requester.call_count(), 1);
    }
}

#[tokio::test]
async fn workspace_sync_secret_beyond_preview_prompts_from_full_list() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    let requester = CountingRequester::allow_once();

    // Regression (C1): preview shows only 25 a* files; the full list the
    // gate classifies contains cert.key, so this must prompt, not auto.
    let preview: Vec<String> = (0..25).map(|i| format!("a{i:02}.txt")).collect();
    let mut file_paths = preview.clone();
    file_paths.push("cert.key".to_string());
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::WorkspaceSync,
        "Sync workspace project to Muse VM (26 files)",
    );
    req.raw_input = Some(json!({
        "preview": preview,
        "file_paths": file_paths,
        "skipped_secret_files": 0,
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "sync containing cert.key must prompt");
    assert_eq!(requester.call_count(), 1);
}

#[tokio::test]
async fn unknown_tool_prompts_in_full_auto() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::FullAuto), Some(&env));
    let requester = CountingRequester::allow_once();

    // Unknown MCP tool (even if it claimed readOnlyHint upstream, the gate
    // never auto-approves unknown tier).
    let mut req = PermissionRequest::new("s1", PermissionAction::McpTool, "Run frobnicate");
    req.tool_name = Some("ext.frobnicate_widget".to_string());
    req.raw_input = Some(json!({}));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "unknown must prompt in full_auto");
    assert_eq!(requester.call_count(), 1);
}

#[tokio::test]
async fn every_auto_approval_path_is_logged() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let requester = CountingRequester::allow_once();

    // full_auto mode auto-approval.
    let gate = PermissionGate::new(Some(AcpMode::FullAuto), Some(&env));
    let dec = gate
        .check(
            edit_request("src/main.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed && dec.auto_approved);

    // auto_edits mode auto-approval.
    let gate = PermissionGate::new(Some(AcpMode::AutoEdits), Some(&env));
    let dec = gate
        .check(
            edit_request("src/lib.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed && dec.auto_approved);

    // Remembered allow (ask mode, green edit, remembered local_edit).
    let gate = PermissionGate::new(Some(AcpMode::Ask), Some(&env));
    gate.remember("s1", "local_edit", RememberState::Allow);
    let dec = gate
        .check(
            edit_request("src/other.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed && dec.from_cache);
    assert_eq!(requester.call_count(), 0, "no prompt on any auto path");

    let log = fs::read_to_string(tmp.path().join("cfg").join("approvals.log"))
        .expect("approvals.log must record every auto-approval");
    assert!(log.contains("[auto:full_auto]"), "{log}");
    assert!(log.contains("[auto:auto_edits]"), "{log}");
    assert!(log.contains("[auto:remembered_allow"), "{log}");
    assert_eq!(log.lines().filter(|l| !l.trim().is_empty()).count(), 3);
}

// ---------------------------------------------------------------------------
// Regression tests: verifier ronde 2 K2 (patch delete/rename), K5-ACP
// (nested egress extraction), kill switch vs remembered/read-only, and
// allow_session revocation.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nested_egress_fields_prompt_instead_of_auto_approving_green() {
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    let requester = CountingRequester::allow_once();

    // K5: nested POST sendMessage + benign top-level domain is red.
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::MuseEgress,
        "Approve Muse egress: example.com",
    );
    req.raw_input = Some(json!({
        "domain": "example.com",
        "details": {
            "method": "POST",
            "url": "https://api.telegram.org/bot123/sendMessage"
        }
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "nested sendMessage must prompt");
    assert_eq!(requester.call_count(), 1);

    // Nested command under metadata is judged too.
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::MuseEgress,
        "Approve Muse egress: GET https://example.com/docs",
    );
    req.raw_input = Some(json!({
        "method": "GET",
        "url": "https://example.com/docs",
        "metadata": { "command": "rm -rf /tmp/build-output" }
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(!dec.auto_approved, "nested rm command must prompt");
    assert_eq!(requester.call_count(), 2);

    // Nested secret path under request is judged too.
    let mut req = PermissionRequest::new("s1", PermissionAction::McpTool, "Run fetch");
    req.tool_name = Some("ext.fetch".to_string());
    req.raw_input = Some(json!({
        "request": { "path": ".env" }
    }));
    let gate_full = PermissionGate::new(Some(AcpMode::FullAuto), Some(&env));
    let dec = gate_full
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(!dec.auto_approved, "nested secret path must prompt");
    assert_eq!(requester.call_count(), 3);
}

#[tokio::test]
async fn nested_signals_prompt_for_every_gate_not_just_egress_and_mcp() {
    // Regression (2026-12-28 sweep): the recursive worst-of loop ran
    // only for MuseEgress/McpTool, so a benign headline on the other
    // gates hid nested red signals and auto-approved in smart mode.
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    let requester = CountingRequester::allow_once();
    let mut expected_prompts = 0;

    // LocalExec: second command in the list is the destructive one.
    let mut req = PermissionRequest::new("s1", PermissionAction::LocalExec, "Run command: ls");
    req.raw_input = Some(json!({ "commands": ["ls", "rm -rf /tmp/build-output"] }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(!dec.auto_approved, "nested second command must prompt");
    expected_prompts += 1;
    assert_eq!(requester.call_count(), expected_prompts);

    // LocalEdit: nested delete command behind a benign file edit.
    let mut req = PermissionRequest::new("s1", PermissionAction::LocalEdit, "Edit src/main.rs");
    req.raw_input = Some(json!({
        "path": "src/main.rs",
        "details": { "command": "sudo rm -rf /tmp/build-output" }
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(
        !dec.auto_approved,
        "edit carrying a delete command must prompt"
    );
    expected_prompts += 1;
    assert_eq!(requester.call_count(), expected_prompts);

    // WorkspaceSync: webhook POST nested in the sync payload.
    let mut req = PermissionRequest::new("s1", PermissionAction::WorkspaceSync, "Sync workspace");
    req.raw_input = Some(json!({
        "details": { "method": "POST", "url": "https://hooks.slack.com/services/x/y/z" }
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(
        !dec.auto_approved,
        "sync carrying a webhook POST must prompt"
    );
    expected_prompts += 1;
    assert_eq!(requester.call_count(), expected_prompts);

    // PatchApply: nested send tool behind a benign patch.
    let mut req = PermissionRequest::new("s1", PermissionAction::PatchApply, "Apply patch");
    req.raw_input = Some(json!({
        "path": "src/main.rs",
        "details": { "tool": "send_message" }
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(!dec.auto_approved, "patch carrying a send tool must prompt");
    expected_prompts += 1;
    assert_eq!(requester.call_count(), expected_prompts);
}

#[tokio::test]
async fn argument_key_signals_prompt_instead_of_auto_approving_green() {
    // Regression (verifier3 Important): `fetch` carrying a checkout URL
    // in `address` and `get_data` carrying `rm -rf` in `input` used to
    // classify green from the tool name alone and auto-approve.
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    let requester = CountingRequester::allow_once();

    let mut req = PermissionRequest::new("s1", PermissionAction::McpTool, "Run fetch");
    req.tool_name = Some("fetch".to_string());
    req.raw_input = Some(json!({ "address": "https://shop.example.com/checkout" }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "checkout address must prompt");
    assert_eq!(requester.call_count(), 1);

    let mut req = PermissionRequest::new("s1", PermissionAction::McpTool, "Run get_data");
    req.tool_name = Some("get_data".to_string());
    req.raw_input = Some(json!({ "input": "rm -rf /tmp/build-output" }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(!dec.auto_approved, "rm -rf input must prompt");
    assert_eq!(requester.call_count(), 2);

    // Ordinary prose input keeps the green tool tier and auto-approves.
    let mut req = PermissionRequest::new("s1", PermissionAction::McpTool, "Run get_data");
    req.tool_name = Some("get_data".to_string());
    req.raw_input = Some(json!({ "input": "ringkas laporan kuartal ini untuk tim" }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(dec.allowed && dec.auto_approved, "prose input stays green");
    assert_eq!(requester.call_count(), 2);
}

#[tokio::test]
async fn kill_switch_restores_prompting_for_remembered_allow_but_deny_stays_closed() {
    let tmp = TempDir::new().unwrap();
    let mut env = test_env(&tmp);
    env.insert("MUSED_SMART_APPROVE".into(), "0".into());
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    assert!(!gate.smart_approve_enabled());
    let requester = CountingRequester::allow_once();

    // Remembered allow no longer auto-approves with the kill switch on.
    gate.remember("s1", "local_edit", RememberState::Allow);
    let dec = gate
        .check(
            edit_request("src/main.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed);
    assert!(
        !dec.auto_approved && !dec.from_cache,
        "remembered allow must prompt"
    );
    assert_eq!(requester.call_count(), 1);

    // Same in ask mode.
    gate.set_mode("s1", "ask").unwrap();
    let dec = gate
        .check(
            edit_request("src/lib.rs"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(dec.allowed && !dec.from_cache);
    assert_eq!(requester.call_count(), 2);

    // Remembered deny stays fail-closed without prompting.
    gate.remember("s1", "local_exec", RememberState::Deny);
    let dec = gate
        .check(
            exec_request("ls -la"),
            CancellationToken::new(),
            Some(&requester),
        )
        .await
        .unwrap();
    assert!(!dec.allowed, "remembered deny must stay fail-closed");
    assert!(dec.from_cache);
    assert_eq!(requester.call_count(), 2, "deny must not prompt");
}

struct PatchSink {
    decision: String,
    perm_requests: std::sync::Mutex<Vec<RequestPermissionParams>>,
}

impl PatchSink {
    fn new(decision: &str) -> Arc<Self> {
        Arc::new(Self {
            decision: decision.to_string(),
            perm_requests: std::sync::Mutex::new(Vec::new()),
        })
    }
    fn prompt_count(&self) -> usize {
        self.perm_requests.lock().unwrap().len()
    }
}

#[async_trait]
impl PermissionRequester for PatchSink {
    async fn request_permission(
        &self,
        params: RequestPermissionParams,
    ) -> Result<RequestPermissionResult, PermissionRequestError> {
        self.perm_requests.lock().unwrap().push(params);
        Ok(RequestPermissionResult::selected(&self.decision))
    }
}

struct PatchSinkHandle(Arc<PatchSink>);

#[async_trait]
impl AcpClientSink for PatchSinkHandle {
    async fn session_update(&self, _session_id: &str, _update: SessionUpdate) {}

    fn permission_requester(&self) -> Option<Arc<dyn PermissionRequester>> {
        Some(Arc::clone(&self.0) as Arc<dyn PermissionRequester>)
    }

    fn fs_requester(&self) -> Option<Arc<dyn ClientFsRequester>> {
        None
    }
}

const DELETE_PATCH: &str = "diff --git a/src/old.rs b/src/old.rs\n\
deleted file mode 100644\n\
--- a/src/old.rs\n\
+++ /dev/null\n\
@@ -1 +0,0 @@\n\
-hello\n";

const RENAME_PATCH: &str = "diff --git a/src/old.rs b/src/new.rs\n\
similarity index 50%\n\
rename from src/old.rs\n\
rename to src/new.rs\n\
--- a/src/old.rs\n\
+++ b/src/new.rs\n\
@@ -1 +1 @@\n\
-hello\n\
+hello world\n";

#[tokio::test]
async fn patch_deleting_a_file_prompts_in_every_mode_through_real_apply_path() {
    // K2 integration: the marker travels patch text -> raw_input -> gate
    // via apply_validated_patch_with_permission, not a unit classifier.
    for mode in [
        AcpMode::Smart,
        AcpMode::Ask,
        AcpMode::AutoEdits,
        AcpMode::FullAuto,
    ] {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("project");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/old.rs"), "hello\n").unwrap();
        let env = test_env(&tmp);
        let gate = Arc::new(PermissionGate::new(Some(mode), Some(&env)));
        // Even a remembered patch allow must not cover a deletion.
        gate.remember("s1", "patch", RememberState::Allow);
        let sink = PatchSink::new("reject_once");
        let (applied, msg) = apply_validated_patch_with_permission(
            Arc::new(PatchSinkHandle(Arc::clone(&sink))),
            gate,
            "s1",
            &ws,
            DELETE_PATCH,
            "cleanup",
            None,
            CancellationToken::new(),
        )
        .await;
        assert!(
            !applied,
            "rejected delete patch must not apply in {mode:?}: {msg}"
        );
        assert_eq!(
            sink.prompt_count(),
            1,
            "deleting patch must prompt in {mode:?}"
        );
        assert!(
            ws.join("src/old.rs").exists(),
            "file must survive a rejected delete in {mode:?}"
        );
        let requests = sink.perm_requests.lock().unwrap();
        let raw = requests[0].tool_call.raw_input.clone().unwrap();
        assert_eq!(raw["deletes_files"], json!(true), "{raw}");
        assert_eq!(raw["deleted_files"], json!(["src/old.rs"]), "{raw}");
        let option_ids: Vec<&str> = requests[0]
            .options
            .iter()
            .map(|o| o.option_id.as_str())
            .collect();
        assert_eq!(option_ids, vec!["allow_once", "reject_once"]);
    }

    // Approving the prompt does apply the deletion (gate, not a block).
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("project");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/old.rs"), "hello\n").unwrap();
    let env = test_env(&tmp);
    let gate = Arc::new(PermissionGate::new(Some(AcpMode::FullAuto), Some(&env)));
    let sink = PatchSink::new("allow_once");
    let (applied, msg) = apply_validated_patch_with_permission(
        Arc::new(PatchSinkHandle(Arc::clone(&sink))),
        gate,
        "s1",
        &ws,
        DELETE_PATCH,
        "cleanup",
        None,
        CancellationToken::new(),
    )
    .await;
    assert!(applied, "approved delete patch must apply: {msg}");
    assert_eq!(sink.prompt_count(), 1);
    assert!(!ws.join("src/old.rs").exists());
}

#[tokio::test]
async fn patch_rename_is_yellow_through_real_apply_path() {
    // Yellow: auto-applies in smart (logged as yellow), prompts in ask.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("project");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/old.rs"), "hello\n").unwrap();
    let env = test_env(&tmp);
    let gate = Arc::new(PermissionGate::new(Some(AcpMode::Smart), Some(&env)));
    let sink = PatchSink::new("reject_once");
    let (applied, msg) = apply_validated_patch_with_permission(
        Arc::new(PatchSinkHandle(Arc::clone(&sink))),
        gate,
        "s1",
        &ws,
        RENAME_PATCH,
        "move",
        None,
        CancellationToken::new(),
    )
    .await;
    assert!(applied, "yellow rename must auto-apply in smart: {msg}");
    assert_eq!(sink.prompt_count(), 0);
    assert!(ws.join("src/new.rs").exists());
    assert!(!ws.join("src/old.rs").exists());
    let log = fs::read_to_string(tmp.path().join("cfg").join("approvals.log"))
        .expect("rename auto-approval must be logged");
    assert!(
        log.contains("\"tier\":\"yellow\""),
        "rename must log yellow: {log}"
    );
    assert!(log.contains("renames=true"), "{log}");

    // Ask mode prompts for the same rename; rejecting keeps the file.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("project");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/old.rs"), "hello\n").unwrap();
    let env = test_env(&tmp);
    let gate = Arc::new(PermissionGate::new(Some(AcpMode::Ask), Some(&env)));
    let sink = PatchSink::new("reject_once");
    let (applied, msg) = apply_validated_patch_with_permission(
        Arc::new(PatchSinkHandle(Arc::clone(&sink))),
        gate,
        "s1",
        &ws,
        RENAME_PATCH,
        "move",
        None,
        CancellationToken::new(),
    )
    .await;
    assert!(!applied, "rejected rename must not apply: {msg}");
    assert_eq!(sink.prompt_count(), 1);
    assert!(ws.join("src/old.rs").exists());
    let requests = sink.perm_requests.lock().unwrap();
    let raw = requests[0].tool_call.raw_input.clone().unwrap();
    assert_eq!(raw["renames"], json!(true), "{raw}");
    assert_eq!(
        raw["renamed_files"],
        json!(["src/old.rs", "src/new.rs"]),
        "{raw}"
    );
}

#[tokio::test]
async fn manual_deny_is_recorded_in_approvals_log() {
    // Live 2026-12-27 gap: manual ACP denies (smart and full_auto)
    // left approvals.log unchanged — no audit trace. Manual prompt
    // decisions now append a [manual:<option>] line through the same
    // redacted, 0600, best-effort writer as auto-approvals.
    let tmp = TempDir::new().unwrap();
    let env = test_env(&tmp);
    let gate = PermissionGate::new(Some(AcpMode::Smart), Some(&env));
    let requester = CountingRequester {
        response: RequestPermissionResult::selected("reject_once"),
        calls: AtomicUsize::new(0),
    };

    // Red action prompts even in smart; deny it manually. The title
    // carries a token-shaped secret that must not reach the log.
    let mut req = PermissionRequest::new(
        "s1",
        PermissionAction::LocalExec,
        "Run command: curl -H 'Authorization: Bearer abcdef0123456789ABCDEF0123456789' https://example.com",
    );
    req.tool_name = Some("workspace.run_command".to_string());
    req.raw_input = Some(json!({
        "command": "curl -H 'Authorization: Bearer abcdef0123456789ABCDEF0123456789' https://example.com"
    }));
    let dec = gate
        .check(req, CancellationToken::new(), Some(&requester))
        .await
        .unwrap();
    assert!(!dec.allowed && !dec.auto_approved);
    assert_eq!(requester.call_count(), 1);

    let log_path = tmp.path().join("cfg").join("approvals.log");
    let log = fs::read_to_string(&log_path).expect("manual deny must be logged");
    assert_eq!(
        log.lines().filter(|l| !l.trim().is_empty()).count(),
        1,
        "{log}"
    );
    assert!(log.contains("[manual:reject_once]"), "{log}");
    assert!(log.contains("manual:"), "{log}");
    assert!(
        !log.contains("abcdef0123456789ABCDEF0123456789"),
        "secret must be pattern-redacted from the log: {log}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "approvals.log must stay 0600");
    }

    // A cancelled prompt is not a decision: no extra log line.
    let cancelling = CountingRequester {
        response: RequestPermissionResult::cancelled(),
        calls: AtomicUsize::new(0),
    };
    let dec = gate
        .check(
            exec_request("rm -rf /tmp/build-output"),
            CancellationToken::new(),
            Some(&cancelling),
        )
        .await
        .unwrap();
    assert!(dec.cancelled);
    let log = fs::read_to_string(&log_path).unwrap();
    assert_eq!(
        log.lines().filter(|l| !l.trim().is_empty()).count(),
        1,
        "{log}"
    );
}
