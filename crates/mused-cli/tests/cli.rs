use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use mused_cli::formatters::{format_doctor_text, format_json, render_ascii_progress_bar};
use mused_core::{MusedError, VERSION};
use serde_json::{json, Value};
use tempfile::TempDir;

fn mused_cmd(tmp: &TempDir) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mused"));
    cmd.env("MUSED_CONFIG_DIR", tmp.path().join("config"));
    cmd.env("MUSED_STATE_DIR", tmp.path().join("state"));
    cmd.env("MUSED_CACHE_DIR", tmp.path().join("cache"));
    cmd.env("MUSED_DOWNLOAD_DIR", tmp.path().join("downloads"));
    cmd.env_remove("MUSED_AUTH_FILE");
    cmd.env_remove("MUSED_COOKIES_FILE");
    cmd.env_remove("MUSED_ACCOUNT");
    cmd
}

fn assert_no_ansi(text: &str) {
    assert!(
        !text.contains('\x1b'),
        "output must contain zero ANSI escape codes, got:\n{text}"
    );
}

#[test]
fn cli_version_and_help_contain_zero_ansi_escapes() {
    let tmp = TempDir::new().unwrap();

    let ver = mused_cmd(&tmp).arg("--version").output().unwrap();
    assert_eq!(ver.status.code(), Some(0));
    let ver_out = String::from_utf8(ver.stdout).unwrap();
    assert_no_ansi(&ver_out);
    assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
    assert_eq!(ver_out.trim(), format!("mused {VERSION}"));

    let help = mused_cmd(&tmp).arg("--help").output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_out = String::from_utf8(help.stdout).unwrap();
    assert_no_ansi(&help_out);
    assert!(help_out.contains("Unofficial muse ACP & MCP Server"));
    assert!(help_out.contains("login"));
    assert!(help_out.contains("doctor"));
    assert!(help_out.contains("acp"));
    assert!(help_out.contains("mcp"));
    assert!(help_out.contains("push-cwd"));
}

#[test]
fn cli_syntax_error_exits_with_code_1_not_2() {
    let tmp = TempDir::new().unwrap();

    let bad = mused_cmd(&tmp)
        .arg("--definitely-unknown-flag")
        .output()
        .unwrap();
    assert_eq!(
        bad.status.code(),
        Some(1),
        "CLI syntax errors must exit with code 1 (preserving 2 exclusively for AuthError)"
    );
    let stderr = String::from_utf8(bad.stderr).unwrap();
    assert_no_ansi(&stderr);

    let bad_json = mused_cmd(&tmp)
        .args(["--json", "--definitely-unknown-flag"])
        .output()
        .unwrap();
    assert_eq!(bad_json.status.code(), Some(1));
    let stdout = String::from_utf8(bad_json.stdout).unwrap();
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["ok"], json!(false));
    assert_eq!(parsed["code"], json!("invalid_arguments"));
}

#[test]
fn cli_auth_error_exits_with_code_2_and_sleeping_vm_exits_with_code_5() {
    let tmp = TempDir::new().unwrap();

    // Unauthenticated `doctor` with isolated empty MUSED_CONFIG_DIR exits with code 2
    let doc = mused_cmd(&tmp).args(["doctor", "--json"]).output().unwrap();
    assert_eq!(doc.status.code(), Some(2));
    let doc_out = String::from_utf8(doc.stdout).unwrap();
    let parsed: Value = serde_json::from_str(&doc_out).unwrap();
    assert_eq!(parsed["authenticated"], json!(false));

    // Unauthenticated `threads` exits with code 2
    let th = mused_cmd(&tmp).arg("threads").output().unwrap();
    assert_eq!(th.status.code(), Some(2));

    // Verify sleeping VM error maps to exit code 5 and formats cleanly without ANSI
    assert_eq!(MusedError::Auth("no cookies".into()).exit_code(), 2);
    assert_eq!(
        MusedError::VMUnavailable("VM is sleeping".into()).exit_code(),
        5
    );
    assert_eq!(MusedError::Validation("bad arg".into()).exit_code(), 1);

    let sleeping_doc = format_doctor_text(&json!({
        "ok": false,
        "authenticated": true,
        "cookies_path": "/tmp/auth.json",
        "vm_id": "vm-123",
        "vm_status": "sleeping",
        "vm_error": "HTTP 502",
        "usage_error": "temporary usage timeout"
    }));
    assert_no_ansi(&sleeping_doc);
    assert!(sleeping_doc.contains("sleeping"));
    assert!(sleeping_doc.contains("unavailable (temporary usage timeout)"));
}

#[test]
fn cli_global_json_flag_works_before_and_after_subcommands_and_redacts_secrets() {
    let tmp = TempDir::new().unwrap();
    let project_dir = tmp.path().join("my-project");
    fs::create_dir_all(&project_dir).unwrap();
    fs::write(project_dir.join("main.rs"), "fn main() {}\n").unwrap();

    // --json BEFORE subcommand
    let before = mused_cmd(&tmp).args(["--json", "logout"]).output().unwrap();
    assert_eq!(before.status.code(), Some(0));
    let before_val: Value =
        serde_json::from_slice(&before.stdout).expect("valid JSON before subcommand");
    assert_eq!(before_val["ok"], json!(true));

    // --json AFTER subcommand
    let after = mused_cmd(&tmp).args(["logout", "--json"]).output().unwrap();
    assert_eq!(after.status.code(), Some(0));
    let after_val: Value =
        serde_json::from_slice(&after.stdout).expect("valid JSON after subcommand");
    assert_eq!(after_val["ok"], json!(true));

    // --json with push-cwd --dry-run (before & after)
    let dry_after = mused_cmd(&tmp)
        .args([
            "push-cwd",
            "--dry-run",
            project_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(dry_after.status.code(), Some(0));
    let dry_val: Value = serde_json::from_slice(&dry_after.stdout).unwrap();
    assert_eq!(dry_val["dry_run"], json!(true));
    assert_eq!(dry_val["total_files"], json!(1));

    // Redaction check on format_json
    let rendered = format_json(&json!({
        "token": "secret-tok",
        "access_token": "acc-123",
        "cookie": "hatch_sess=xyz",
        "nested": {
            "api_key": "k-999",
            "password": "pw"
        },
        "token_count": 100,
        "cookies_path": "/safe/path/auth.json"
    }));
    let parsed: Value = serde_json::from_str(&rendered).unwrap();
    assert_eq!(parsed["token"], json!("[REDACTED]"));
    assert_eq!(parsed["access_token"], json!("[REDACTED]"));
    assert_eq!(parsed["cookie"], json!("[REDACTED]"));
    assert_eq!(parsed["nested"]["api_key"], json!("[REDACTED]"));
    assert_eq!(parsed["nested"]["password"], json!("[REDACTED]"));
    assert_eq!(parsed["token_count"], json!(100));
    assert_eq!(parsed["cookies_path"], json!("/safe/path/auth.json"));
}

#[test]
fn cli_login_help_exposes_cdp_url_and_no_attach_and_push_cwd_exposes_dry_run() {
    let tmp = TempDir::new().unwrap();

    let login_help = mused_cmd(&tmp).args(["login", "--help"]).output().unwrap();
    assert_eq!(login_help.status.code(), Some(0));
    let login_out = String::from_utf8(login_help.stdout).unwrap();
    assert_no_ansi(&login_out);
    assert!(login_out.contains("--cdp-url"));
    assert!(login_out.contains("--no-attach"));
    assert!(login_out.contains("--manual"));
    assert!(login_out.contains("--from-file"));
    assert!(login_out.contains("--stdin"));

    let push_help = mused_cmd(&tmp)
        .args(["push-cwd", "--help"])
        .output()
        .unwrap();
    assert_eq!(push_help.status.code(), Some(0));
    let push_out = String::from_utf8(push_help.stdout).unwrap();
    assert_no_ansi(&push_out);
    assert!(push_out.contains("--dry-run"));
    assert!(push_out.contains("--force"));
    assert!(push_out.contains("--remote-root"));
}

#[test]
fn cli_progress_bar_renders_plain_ascii_0_to_100_percent() {
    for pct in [0u8, 10, 50, 75, 100, 150] {
        let bar = render_ascii_progress_bar(pct, 10, None);
        assert!(bar.is_ascii(), "progress bar must be strictly ASCII: {bar}");
        assert_no_ansi(&bar);
        let labeled = render_ascii_progress_bar(pct, 10, Some("Downloading"));
        assert!(labeled.is_ascii());
        assert_no_ansi(&labeled);
        assert!(labeled.starts_with("Downloading ["));
    }

    assert_eq!(render_ascii_progress_bar(0, 10, None), "[          ]   0%");
    assert_eq!(render_ascii_progress_bar(50, 10, None), "[====>     ]  50%");
    assert_eq!(
        render_ascii_progress_bar(100, 10, None),
        "[==========] 100%"
    );
    assert_eq!(
        render_ascii_progress_bar(200, 10, None),
        "[==========] 100%"
    );
}

#[test]
fn cli_broken_pipe_exits_cleanly_without_panic() {
    let tmp = TempDir::new().unwrap();

    // 1. Piping `mused --help` into a closed stdout pipe exits 0 with zero panic output
    let mut help_child = mused_cmd(&tmp)
        .arg("--help")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(help_child.stdout.take());
    let help_out = help_child.wait_with_output().unwrap();
    let help_stderr = String::from_utf8_lossy(&help_out.stderr);
    assert!(
        !help_stderr.contains("panicked at") && !help_stderr.contains("Broken pipe"),
        "expected no broken-pipe panic on stderr, got: {help_stderr}"
    );
    assert_eq!(help_out.status.code(), Some(0));

    // 2. Large JSON output (`push-cwd --dry-run --json`) into a closed stdout pipe
    let project_dir = tmp.path().join("many-files");
    fs::create_dir_all(&project_dir).unwrap();
    for idx in 0..200 {
        fs::write(
            project_dir.join(format!("file_{idx:03}.txt")),
            "sample content\n",
        )
        .unwrap();
    }

    let mut json_child = mused_cmd(&tmp)
        .args([
            "push-cwd",
            "--dry-run",
            project_dir.to_str().unwrap(),
            "--json",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(json_child.stdout.take());
    let json_out = json_child.wait_with_output().unwrap();
    let json_stderr = String::from_utf8_lossy(&json_out.stderr);
    assert!(
        !json_stderr.contains("panicked at") && !json_stderr.contains("Broken pipe"),
        "expected no broken-pipe panic on stderr, got: {json_stderr}"
    );
    assert_eq!(json_out.status.code(), Some(0));
}

#[test]
fn cli_acp_help_exposes_append_prompt_without_ansi() {
    let tmp = TempDir::new().unwrap();

    let acp_help = mused_cmd(&tmp).args(["acp", "--help"]).output().unwrap();
    assert_eq!(acp_help.status.code(), Some(0));
    let out = String::from_utf8(acp_help.stdout).unwrap();
    assert_no_ansi(&out);
    assert!(
        out.contains("--append-prompt"),
        "mused acp --help must expose --append-prompt, got:\n{out}"
    );
    assert!(
        out.contains("smart") && out.contains("default: smart"),
        "mused acp --help must expose smart as the default mode, got:\n{out}"
    );
}

#[test]
fn cli_acp_binary_stdout_is_strictly_jsonrpc() {
    let tmp = TempDir::new().unwrap();

    let mut child = mused_cmd(&tmp)
        .args(["acp", "--verbose"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":1}}}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":2,"method":"mused/no_such_method","params":{{}}}}"#
    )
    .unwrap();
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":3,"method":"session/list","params":{{}}}}"#
    )
    .unwrap();
    stdin.flush().unwrap();

    // Read the 3 responses while stdin stays open (closing stdin triggers EOF shutdown).
    let mut raw_lines: Vec<String> = Vec::new();
    while raw_lines.len() < 3 {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        if !line.trim().is_empty() {
            raw_lines.push(line);
        }
    }

    // Close stdin to signal clean EOF shutdown, then drain any remaining stdout lines.
    drop(stdin);
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        if !line.trim().is_empty() {
            raw_lines.push(line);
        }
    }

    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(0));

    let mut responses: Vec<Value> = Vec::new();
    for line in &raw_lines {
        let parsed: Value = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!("non-JSON line leaked onto mused acp stdout: {line:?} ({e})")
        });
        assert_eq!(
            parsed["jsonrpc"],
            json!("2.0"),
            "every stdout line must be valid JSON-RPC 2.0: {parsed}"
        );
        responses.push(parsed);
    }

    assert!(
        responses.len() >= 3,
        "expected at least 3 JSON-RPC responses on stdout, got {}: {responses:?}",
        responses.len()
    );

    let init_resp = responses
        .iter()
        .find(|r| r["id"] == json!(1))
        .expect("missing initialize response");
    assert_eq!(init_resp["result"]["protocolVersion"], json!(1));

    let unknown_resp = responses
        .iter()
        .find(|r| r["id"] == json!(2))
        .expect("missing unknown method response");
    assert_eq!(unknown_resp["error"]["code"], json!(-32601));

    let list_resp = responses
        .iter()
        .find(|r| r["id"] == json!(3))
        .expect("missing session/list response");
    assert!(
        list_resp.get("result").is_some() || list_resp.get("error").is_some(),
        "session/list response must contain result or error: {list_resp}"
    );
}

#[test]
fn cli_desktop_permissions_plain_and_json_zero_ansi() {
    let tmp = TempDir::new().unwrap();

    let plain = mused_cmd(&tmp)
        .args(["desktop", "permissions"])
        .output()
        .unwrap();
    assert_eq!(plain.status.code(), Some(0));
    let plain_out = String::from_utf8(plain.stdout).unwrap();
    assert_no_ansi(&plain_out);
    assert!(
        plain_out.contains("### Desktop Permissions"),
        "expected Markdown heading, got:\n{plain_out}"
    );
    assert!(
        plain_out.contains("| Permission | Status | Relaunch | Detail |"),
        "expected Markdown table, got:\n{plain_out}"
    );

    let json_after = mused_cmd(&tmp)
        .args(["desktop", "permissions", "--json"])
        .output()
        .unwrap();
    assert_eq!(json_after.status.code(), Some(0));
    let json_out = String::from_utf8(json_after.stdout).unwrap();
    assert_no_ansi(&json_out);
    let parsed: Value = serde_json::from_str(&json_out).expect("valid JSON output");
    assert!(parsed["os"].is_string());
    assert_eq!(parsed["mode"], json!("check"));
    assert!(parsed["all_granted"].is_boolean());
    assert!(parsed["permissions"].is_array());
    assert!(!parsed["permissions"].as_array().unwrap().is_empty());

    let json_before = mused_cmd(&tmp)
        .args(["--json", "desktop", "permissions"])
        .output()
        .unwrap();
    assert_eq!(json_before.status.code(), Some(0));
    let json_before_out = String::from_utf8(json_before.stdout).unwrap();
    assert_no_ansi(&json_before_out);
    let parsed_before: Value = serde_json::from_str(&json_before_out).expect("valid JSON output");
    assert_eq!(parsed_before["mode"], json!("check"));

    let bad = mused_cmd(&tmp)
        .args([
            "desktop",
            "permissions",
            "--request",
            "invalid_perm_xyz",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let bad_out = String::from_utf8(bad.stdout).unwrap();
    assert_no_ansi(&bad_out);
    let bad_parsed: Value = serde_json::from_str(&bad_out).expect("valid error JSON");
    assert_eq!(bad_parsed["ok"], json!(false));
    assert_eq!(bad_parsed["code"], json!("invalid_arguments"));
}

#[test]
fn cli_mcp_help_exposes_profile_and_no_smart_approve_flags() {
    let tmp = TempDir::new().unwrap();

    let help = mused_cmd(&tmp).args(["mcp", "--help"]).output().unwrap();
    assert_eq!(help.status.code(), Some(0));
    let help_out = String::from_utf8(help.stdout).unwrap();
    assert_no_ansi(&help_out);
    assert!(help_out.contains("--profile"), "{help_out}");
    assert!(help_out.contains("delegate"), "{help_out}");
    assert!(help_out.contains("full"), "{help_out}");
    assert!(help_out.contains("--no-smart-approve"), "{help_out}");

    // Invalid profile value is a syntax error (exit 1), never a server start.
    let bad = mused_cmd(&tmp)
        .args(["mcp", "--profile", "bogus"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn cli_doctor_reports_smart_approve_state() {
    let tmp = TempDir::new().unwrap();

    // Default: smart approve on.
    let doc = mused_cmd(&tmp)
        .env_remove("MUSED_SMART_APPROVE")
        .env_remove("MUSED_MCP_PROFILE")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let parsed: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(parsed["smart_approve_enabled"], json!(true));
    assert_eq!(parsed["mcp_profile"], json!("full"));
    assert!(parsed.get("mcp_profile_error").is_none());

    // Kill-switch env: off.
    let doc_off = mused_cmd(&tmp)
        .env("MUSED_SMART_APPROVE", "0")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let parsed_off: Value = serde_json::from_slice(&doc_off.stdout).unwrap();
    assert_eq!(parsed_off["smart_approve_enabled"], json!(false));

    // --no-smart-approve flag: off (sets MUSED_SMART_APPROVE=0 for process).
    let doc_flag = mused_cmd(&tmp)
        .env_remove("MUSED_SMART_APPROVE")
        .args(["--no-smart-approve", "doctor", "--json"])
        .output()
        .unwrap();
    let parsed_flag: Value = serde_json::from_slice(&doc_flag.stdout).unwrap();
    assert_eq!(parsed_flag["smart_approve_enabled"], json!(false));

    // Plain-text doctor shows the row.
    let text = format_doctor_text(&json!({
        "authenticated": true,
        "cookies_path": "/tmp/auth.json",
        "vm_status": "online",
        "smart_approve_enabled": true,
        "mcp_profile": "delegate"
    }));
    assert!(text.contains("Smart approve:"), "{text}");
    assert!(text.contains("on (green/yellow auto"), "{text}");
    assert!(text.contains("MCP profile:"), "{text}");
    assert!(text.contains("delegate"), "{text}");
}

#[test]
fn cli_doctor_invalid_mcp_profile_env_is_explicit_error_not_full() {
    let tmp = TempDir::new().unwrap();

    // Valid env profile is reported as-is.
    let doc = mused_cmd(&tmp)
        .env("MUSED_MCP_PROFILE", "delegate")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let parsed: Value = serde_json::from_slice(&doc.stdout).unwrap();
    assert_eq!(parsed["mcp_profile"], json!("delegate"));
    assert!(parsed.get("mcp_profile_error").is_none());

    // Invalid env profile: explicit error field + exit 1, never a silent
    // fallback report of "full".
    let bad = mused_cmd(&tmp)
        .env("MUSED_MCP_PROFILE", "delegat")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(1));
    let parsed_bad: Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(parsed_bad["mcp_profile"], Value::Null);
    let err = parsed_bad["mcp_profile_error"].as_str().unwrap_or("");
    assert!(err.contains("Invalid MUSED_MCP_PROFILE"), "{err}");
    assert!(err.contains("delegat"), "{err}");

    // Plain-text doctor shows the invalid profile, not "full".
    let text = format_doctor_text(&json!({
        "authenticated": true,
        "cookies_path": "/tmp/auth.json",
        "vm_status": "online",
        "smart_approve_enabled": true,
        "mcp_profile": null,
        "mcp_profile_error": "Invalid MUSED_MCP_PROFILE \"delegat\": expected delegate or full."
    }));
    assert!(text.contains("MCP profile:"), "{text}");
    assert!(text.contains("INVALID"), "{text}");
    assert!(!text.contains("MCP profile: full"), "{text}");
}

#[test]
fn cli_permissions_approve_rejects_broader_scope_before_gateway() {
    // No auth/config in the temp dir: if the scope gate did not run
    // before the gateway, these would fail with an auth/VM error
    // instead of the explicit scope rejection.
    let tmp = TempDir::new().unwrap();
    for args in [
        vec![
            "permissions",
            "approve",
            "a1",
            "allow_always",
            "--scope",
            "domain",
        ],
        vec![
            "permissions",
            "approve",
            "a1",
            "allow",
            "--scope",
            "session",
        ],
        vec!["permissions", "approve", "a1", "allow_session"],
        vec!["permissions", "approve", "a1", "deny", "--scope", "domain"],
    ] {
        let out = mused_cmd(&tmp).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("not allowed"), "{args:?}: {stderr}");
        assert!(stderr.contains("not downgraded"), "{args:?}: {stderr}");
        assert_no_ansi(&stderr);
    }
}

#[test]
fn cli_accounts_lists_active_and_auth_presence_without_cookie_contents() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config");
    let beta_dir = cfg.join("accounts").join("beta");
    fs::create_dir_all(&beta_dir).unwrap();
    fs::write(beta_dir.join("auth.json"), "DUMMY-SECRET-COOKIE").unwrap();
    fs::create_dir_all(cfg.join("accounts").join("alpha")).unwrap();

    // Default active: beta shows an auth file present, default is the active row.
    let out = mused_cmd(&tmp).arg("accounts").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8(out.stdout).unwrap();
    assert_no_ansi(&text);
    assert!(text.contains("beta"), "{text}");
    assert!(text.contains("auth file present"), "{text}");
    assert!(text.contains("alpha"), "{text}");
    assert!(text.contains("no auth"), "{text}");
    assert!(!text.contains("DUMMY-SECRET-COOKIE"), "{text}");

    // --account after the subcommand (global flag) marks beta active.
    let out = mused_cmd(&tmp)
        .args(["accounts", "--account", "beta", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["active_account"], json!("beta"));
    let accounts = val["accounts"].as_array().unwrap();
    let beta = accounts.iter().find(|a| a["name"] == "beta").unwrap();
    assert_eq!(beta["active"], json!(true));
    assert_eq!(beta["auth_present"], json!(true));
    let alpha = accounts.iter().find(|a| a["name"] == "alpha").unwrap();
    assert_eq!(alpha["active"], json!(false));
    assert_eq!(alpha["auth_present"], json!(false));

    // MUSED_ACCOUNT env selects the same way.
    let out = mused_cmd(&tmp)
        .env("MUSED_ACCOUNT", "alpha")
        .args(["--json", "accounts"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["active_account"], json!("alpha"));
}

#[test]
fn cli_invalid_account_name_is_a_clean_error_not_a_fallback() {
    let tmp = TempDir::new().unwrap();
    for args in [
        vec!["--account", "../escape", "accounts"],
        vec!["accounts", "--account", "a/b"],
        vec!["--account", ".hidden", "doctor"],
        vec!["--account", "", "accounts"],
    ] {
        let out = mused_cmd(&tmp).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(
            stderr.contains("invalid account name"),
            "{args:?}: {stderr}"
        );
        assert_no_ansi(&stderr);
    }
    // Invalid env value is rejected the same way.
    let out = mused_cmd(&tmp)
        .env("MUSED_ACCOUNT", "..")
        .arg("accounts")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("invalid account name"));
    // Nothing was created outside (or inside) the config dir.
    assert!(!tmp.path().join("escape").exists());
}

#[test]
fn cli_login_and_logout_are_scoped_to_the_selected_account() {
    let tmp = TempDir::new().unwrap();
    let cfg = tmp.path().join("config");
    let jar = tmp.path().join("jar.txt");
    fs::write(&jar, "hatch_sess=dummy-beta-cookie\n").unwrap();

    // Manual login with a dummy cookie, no live verification.
    let out = mused_cmd(&tmp)
        .args([
            "--account",
            "beta",
            "login",
            "--from-file",
            jar.to_str().unwrap(),
            "--no-verify",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["account"], json!("beta"));
    let beta_auth = cfg.join("accounts").join("beta").join("auth.json");
    assert!(beta_auth.exists(), "beta auth.json must exist");
    assert!(
        !cfg.join("accounts")
            .join("default")
            .join("auth.json")
            .exists(),
        "default account must stay logged out"
    );
    let payload: Value = serde_json::from_str(&fs::read_to_string(&beta_auth).unwrap()).unwrap();
    assert_eq!(payload["account"], json!("beta"));

    // Default-account logout must not touch beta's session.
    let out = mused_cmd(&tmp).arg("logout").output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(beta_auth.exists());

    // Beta logout removes only beta's session.
    let out = mused_cmd(&tmp)
        .args(["--account", "beta", "logout"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(!beta_auth.exists());
}

#[test]
fn cli_float_flags_reject_non_finite_and_absurd_values_without_panicking() {
    // Regression (2026-12-28 sweep): `serve --timeout inf` panicked in
    // Duration::from_secs_f64 and `--timeout nan` silently became 1s.
    let tmp = TempDir::new().unwrap();
    for args in [
        vec!["serve", "--timeout", "inf"],
        vec!["serve", "--timeout", "nan"],
        vec!["serve", "--timeout=1e308"],
        vec!["serve", "--timeout=-5"],
        vec!["wake", "--timeout", "inf"],
        vec!["send", "--timeout", "nan", "hi"],
        vec!["activity", "--interval", "inf"],
        vec!["login", "--timeout", "nan"],
        vec!["push-cwd", "--max-mb", "inf"],
        vec!["push-cwd", "--max-mb", "-1"],
    ] {
        let out = mused_cmd(&tmp).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert_no_ansi(&stderr);
    }
}

#[test]
fn cli_transfer_secret_guard_and_local_validation_precede_auth() {
    // Regression (2026-12-28 sweep): the CLI had no secret-path guard
    // on upload/send/download (MCP did), and a missing local file
    // surfaced as an auth error instead of a local validation error.
    let tmp = TempDir::new().unwrap();
    let secret = tmp.path().join(".env");
    fs::write(&secret, "DUMMY=1\n").unwrap();
    let secret_arg = secret.to_str().unwrap().to_string();

    for args in [
        vec!["upload", secret_arg.as_str()],
        vec!["send", "--file", secret_arg.as_str(), "hi"],
        vec!["send", "--image", secret_arg.as_str(), "hi"],
        vec!["download", "workspace/report.txt", secret_arg.as_str()],
        vec!["download", "workspace/.env"],
    ] {
        let out = mused_cmd(&tmp).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("secret path"), "{args:?}: {stderr}");
    }

    // Missing local file: validation error (1), not auth error (2).
    let missing = tmp.path().join("nope.bin");
    let missing_arg = missing.to_str().unwrap().to_string();
    for args in [
        vec!["upload", missing_arg.as_str()],
        vec!["send", "--file", missing_arg.as_str(), "hi"],
    ] {
        let out = mused_cmd(&tmp).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("does not exist"), "{args:?}: {stderr}");
    }
}
