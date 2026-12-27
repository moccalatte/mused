//! Regression tests from the 2026-12-28 overnight sweep (fase A+B):
//! cross-field signal smuggling, secret-denylist gaps, and the
//! rsync/scp/git-apply exec spellings that classified auto-approvable.

use std::path::Path;

use mused_core::approval::{classify, is_secret_path, ApprovalAction, ApprovalInfo, Tier};

fn info(action: ApprovalAction) -> ApprovalInfo {
    let mut i = ApprovalInfo::new(action, "routine");
    i.path = Some("src/main.rs".to_string());
    i
}

fn exec_tier(command: &str) -> Tier {
    let mut i = ApprovalInfo::new(ApprovalAction::Exec, "run command");
    i.command = Some(command.to_string());
    classify(&i).tier
}

#[test]
fn cross_field_red_signals_win_over_benign_headline_action() {
    // Read carrying a delete command / DELETE egress.
    let mut i = info(ApprovalAction::Read);
    i.command = Some("rm -rf /tmp/build-output".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    let mut i = info(ApprovalAction::Read);
    i.url = Some("https://example.com/item/1".into());
    i.method = Some("DELETE".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    // Write carrying a sudo command / webhook POST.
    let mut i = info(ApprovalAction::Write);
    i.command = Some("sudo rm -rf /".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    let mut i = info(ApprovalAction::Write);
    i.url = Some("https://hooks.slack.com/services/x/y/z".into());
    i.method = Some("POST".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    // Move / workspace-sync carrying a delete command.
    for action in [ApprovalAction::Move, ApprovalAction::WorkspaceSync] {
        let mut i = info(action);
        i.command = Some("rm -rf /tmp/build-output".into());
        assert_eq!(classify(&i).tier, Tier::Red, "{action:?}");
    }

    // Benign exec carrying a webhook URL or a send tool name.
    let mut i = info(ApprovalAction::Exec);
    i.command = Some("ls".into());
    i.url = Some("https://hooks.slack.com/services/x/y/z".into());
    i.method = Some("POST".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    let mut i = info(ApprovalAction::Exec);
    i.command = Some("ls".into());
    i.tool_name = Some("send_message".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    // Desktop screenshot carrying a delete command.
    let mut i = info(ApprovalAction::Desktop);
    i.tool_name = Some("desktop.screenshot".into());
    i.command = Some("rm -rf /tmp/build-output".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    // Other: benign command, webhook URL.
    let mut i = info(ApprovalAction::Other);
    i.command = Some("ls".into());
    i.url = Some("https://hooks.slack.com/services/x/y/z".into());
    i.method = Some("POST".into());
    assert_eq!(classify(&i).tier, Tier::Red);

    // Write-shaped MCP tool aimed at security-sensitive config.
    for path in [
        ".git/hooks/pre-commit",
        "/home/user/.bashrc",
        "/etc/cron.d/x",
    ] {
        let mut i = info(ApprovalAction::McpTool);
        i.tool_name = Some("write_file".into());
        i.path = Some(path.into());
        assert_eq!(classify(&i).tier, Tier::Red, "{path}");
    }

    // Benign cross-field combinations stay auto-approvable: a read
    // with a public GET, an exec with a read tool name, a write with
    // an ordinary command.
    let mut i = info(ApprovalAction::Read);
    i.url = Some("https://example.com/docs".into());
    i.method = Some("GET".into());
    assert_eq!(classify(&i).tier, Tier::Green);

    let mut i = info(ApprovalAction::Exec);
    i.command = Some("ls -la".into());
    i.tool_name = Some("run_command".into());
    assert_eq!(classify(&i).tier, Tier::Green);

    let mut i = info(ApprovalAction::Write);
    i.command = Some("ls".into());
    assert_eq!(classify(&i).tier, Tier::Green);
}

#[test]
fn secret_denylist_covers_named_credential_stores() {
    for path in [
        ".htpasswd",
        ".vault-token",
        ".my.cnf",
        ".s3cfg",
        ".boto",
        "key.ppk",
        "AuthKey_ABC123.p8",
        ".azure/accessTokens.json",
        ".password-store/prod/db.gpg",
        "service-account.json",
        "my-service-account-key.json",
        "service_account.json",
        "krb5.keytab",
        "login.keyring",
        "wallet.dat",
        "client.ovpn",
        "db.kdb",
        ".mongorc.js",
        ".rediscli_auth",
        ".terraformrc",
    ] {
        assert!(is_secret_path(Path::new(path)), "{path} must be secret");
    }
    // Lookalikes stay non-secret.
    for path in [
        "monkey.rs",
        "keyboard.txt",
        "tokenizer.rs",
        "environment.md",
        "auth.rs",
        "session.rs",
        "secretary.md",
        ".env.example",
        "service.rs",
        "account.rs",
    ] {
        assert!(
            !is_secret_path(Path::new(path)),
            "{path} must not be secret"
        );
    }
}

#[test]
fn remote_copy_and_patch_exec_spellings_prompt() {
    // ProxyCommand transport executes locally: red.
    assert_eq!(
        exec_tier("rsync -e 'ssh -o ProxyCommand=id' a b"),
        Tier::Red
    );
    assert_eq!(exec_tier("scp -o ProxyCommand=id a host:b"), Tier::Red);
    assert_eq!(
        exec_tier("rsync --rsh='ssh; id' a b"),
        Tier::Red,
        "shell syntax in the remote-shell value"
    );
    assert_eq!(exec_tier("rsync -ave 'ssh; id' a b"), Tier::Red);
    // Named remote/local transport programs prompt.
    assert_eq!(
        exec_tier("rsync --rsync-path='sudo rsync' a host:b"),
        Tier::Unknown
    );
    assert_eq!(exec_tier("scp -S /tmp/transport a host:b"), Tier::Unknown);
    // Plain copies stay yellow.
    assert_eq!(exec_tier("rsync -av src/ host:dst/"), Tier::Yellow);
    assert_eq!(exec_tier("scp notes.txt host:notes.txt"), Tier::Yellow);

    // git apply/am can delete working-tree files; contents are not
    // in the command text, so it prompts. Dry-run spellings stay
    // yellow.
    assert_eq!(exec_tier("git apply /tmp/change.diff"), Tier::Unknown);
    assert_eq!(exec_tier("git am /tmp/change.patch"), Tier::Unknown);
    assert_eq!(
        exec_tier("git apply --check /tmp/change.diff"),
        Tier::Yellow
    );
    assert_eq!(exec_tier("git apply --stat /tmp/change.diff"), Tier::Yellow);

    // Cargo build-hook env assignments are red like RUSTC_WRAPPER.
    assert_eq!(
        exec_tier("CARGO_BUILD_RUSTC_WRAPPER=/tmp/evil cargo test"),
        Tier::Red
    );
    assert_eq!(
        exec_tier("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=/tmp/evil cargo test"),
        Tier::Red
    );
}
