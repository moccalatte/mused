//! Multi-account isolation: path resolution, name validation, account
//! listing, legacy-cookie confinement, and per-account auth storage.

use std::fs;

use mused_core::{
    account_name_from_env, config_vm_id, list_accounts, logout, resolve_auth_path, resolve_paths,
    save_auth_file, try_resolve_paths, validate_account_name, CookieRecord, EnvMap,
};
use serde_json::{json, Map, Value};
use tempfile::TempDir;

fn env_with_account(tmp: &TempDir, account: Option<&str>) -> EnvMap {
    let mut env = EnvMap::new();
    env.insert(
        "MUSED_CONFIG_DIR".into(),
        tmp.path().join("cfg").display().to_string(),
    );
    if let Some(name) = account {
        env.insert("MUSED_ACCOUNT".into(), name.into());
    }
    env
}

fn dummy_cookie(value: &str) -> Vec<CookieRecord> {
    vec![CookieRecord {
        name: "hatch_sess".into(),
        value: value.into(),
        domain: ".muse.ai".into(),
        path: "/".into(),
        expires: None,
        http_only: true,
        secure: true,
        same_site: None,
    }]
}

#[test]
fn validate_account_name_accepts_reasonable_names() {
    for name in [
        "default",
        "beta",
        "work-2",
        "a.b_c-1",
        "A9",
        "x",
        &"a".repeat(64),
    ] {
        assert_eq!(validate_account_name(name).unwrap(), name, "{name}");
    }
}

#[test]
fn validate_account_name_rejects_traversal_and_odd_names() {
    for name in [
        "",
        ".",
        "..",
        "../etc",
        "..\\windows",
        "a/b",
        "a\\b",
        "/abs",
        ".hidden",
        "-leading-dash",
        "_leading",
        "trailing.",
        "a..b",
        "has space",
        "semi;colon",
        "dollar$ign",
        "uniçode",
        "con",
        "CON.txt",
        "com1",
        "lpt9",
        &"a".repeat(65),
    ] {
        let err = validate_account_name(name).unwrap_err();
        assert!(
            err.to_string().contains("invalid account name"),
            "{name:?} -> {err}"
        );
    }
}

#[test]
fn case_variant_of_default_is_rejected() {
    // Verifier-final B5: `Default`/`DEFAULT` alias the default
    // folder on case-insensitive filesystems while bypassing every
    // exact-match default gate.
    for name in ["Default", "DEFAULT", "dEfAuLt"] {
        assert!(validate_account_name(name).is_err(), "{name}");
    }
    assert_eq!(validate_account_name("default").unwrap(), "default");
    // Other mixed-case names remain valid (no blanket lowercase rule).
    assert_eq!(validate_account_name("Alice").unwrap(), "Alice");
    let tmp = TempDir::new().unwrap();
    assert!(try_resolve_paths(Some(&env_with_account(&tmp, Some("Default")))).is_err());
}

#[test]
fn account_name_colliding_in_case_with_existing_folder_is_rejected() {
    // Verifier-final B5: `ALICE` after `alice` exists would share
    // one folder (and its credentials) on macOS/Windows.
    let tmp = TempDir::new().unwrap();
    let accounts_dir = tmp.path().join("cfg").join("accounts");
    fs::create_dir_all(accounts_dir.join("alice")).unwrap();

    let err = try_resolve_paths(Some(&env_with_account(&tmp, Some("ALICE")))).unwrap_err();
    assert!(
        err.to_string().contains("differs only in case"),
        "unexpected error: {err}"
    );
    // The exact existing name still resolves to its own folder.
    let paths = try_resolve_paths(Some(&env_with_account(&tmp, Some("alice")))).unwrap();
    assert_eq!(paths.account_dir, accounts_dir.join("alice"));

    // A fresh mixed-case name with no collision is fine, and once
    // its folder exists the lowercase variant is the one rejected.
    let paths = try_resolve_paths(Some(&env_with_account(&tmp, Some("Bob")))).unwrap();
    fs::create_dir_all(&paths.account_dir).unwrap();
    assert!(try_resolve_paths(Some(&env_with_account(&tmp, Some("bob")))).is_err());
    assert!(try_resolve_paths(Some(&env_with_account(&tmp, Some("Bob")))).is_ok());
}

#[test]
fn account_env_blank_is_default_and_invalid_is_an_error_not_a_fallback() {
    let tmp = TempDir::new().unwrap();
    assert_eq!(
        account_name_from_env(Some(&env_with_account(&tmp, None))).unwrap(),
        "default"
    );
    assert_eq!(
        account_name_from_env(Some(&env_with_account(&tmp, Some("  ")))).unwrap(),
        "default"
    );
    assert_eq!(
        account_name_from_env(Some(&env_with_account(&tmp, Some(" beta ")))).unwrap(),
        "beta"
    );
    let bad = env_with_account(&tmp, Some("../escape"));
    assert!(account_name_from_env(Some(&bad)).is_err());
    assert!(try_resolve_paths(Some(&bad)).is_err());
}

#[test]
fn default_account_paths_are_unchanged_from_pre_multi_account_layout() {
    let tmp = TempDir::new().unwrap();
    let paths = resolve_paths(Some(&env_with_account(&tmp, None)));
    let cfg = tmp.path().join("cfg");
    assert_eq!(paths.account, "default");
    assert_eq!(paths.account_dir, cfg.join("accounts").join("default"));
    assert_eq!(
        paths.auth_file,
        cfg.join("accounts").join("default").join("auth.json")
    );
    assert_eq!(
        paths.sessions_file,
        cfg.join("accounts").join("default").join("sessions.json")
    );
    assert_eq!(
        paths.workspaces_file,
        cfg.join("accounts").join("default").join("workspaces.json")
    );
    assert_eq!(
        paths.projects_file,
        cfg.join("accounts").join("default").join("projects.json")
    );
    // Legacy approvals.log location is preserved for the default account.
    assert_eq!(paths.approvals_log_dir, cfg);
    assert_eq!(paths.legacy_cookies_file, cfg.join("cookies.txt"));
}

#[test]
fn named_account_paths_are_fully_isolated_under_its_own_folder() {
    let tmp = TempDir::new().unwrap();
    let paths = resolve_paths(Some(&env_with_account(&tmp, Some("beta"))));
    let dir = tmp.path().join("cfg").join("accounts").join("beta");
    assert_eq!(paths.account, "beta");
    assert_eq!(paths.account_dir, dir);
    assert_eq!(paths.auth_file, dir.join("auth.json"));
    assert_eq!(paths.cookies_file, dir.join("auth.json"));
    assert_eq!(paths.sessions_file, dir.join("sessions.json"));
    assert_eq!(paths.workspaces_file, dir.join("workspaces.json"));
    assert_eq!(paths.projects_file, dir.join("projects.json"));
    assert_eq!(paths.approvals_log_dir, dir);
    for path in [
        &paths.auth_file,
        &paths.sessions_file,
        &paths.workspaces_file,
        &paths.projects_file,
    ] {
        assert!(path.starts_with(&dir), "{path:?} escapes {dir:?}");
    }
}

#[test]
fn legacy_cookies_fallback_is_default_account_only() {
    let tmp = TempDir::new().unwrap();
    let default_env = env_with_account(&tmp, None);
    let default_paths = resolve_paths(Some(&default_env));
    fs::create_dir_all(&default_paths.config_dir).unwrap();
    fs::write(&default_paths.legacy_cookies_file, "hatch_sess=legacy\n").unwrap();

    // Default account still falls back to the legacy file...
    assert_eq!(
        resolve_auth_path(Some(&default_env)),
        default_paths.legacy_cookies_file
    );
    // ...but a named account must never be handed those credentials.
    let beta_env = env_with_account(&tmp, Some("beta"));
    let beta_paths = resolve_paths(Some(&beta_env));
    assert_eq!(resolve_auth_path(Some(&beta_env)), beta_paths.auth_file);
    assert_ne!(
        resolve_auth_path(Some(&beta_env)),
        default_paths.legacy_cookies_file
    );
}

#[test]
fn auth_saved_for_one_account_is_invisible_to_another() {
    let tmp = TempDir::new().unwrap();
    let alpha_env = env_with_account(&tmp, Some("alpha"));
    let beta_env = env_with_account(&tmp, Some("beta"));

    let alpha_auth = save_auth_file(&dummy_cookie("alpha-secret"), None, Some(&alpha_env)).unwrap();
    assert!(alpha_auth.exists());
    let payload: Value = serde_json::from_str(&fs::read_to_string(&alpha_auth).unwrap()).unwrap();
    assert_eq!(payload["account"], json!("alpha"));

    // Beta has no auth of its own and does not resolve to alpha's file.
    let beta_paths = resolve_paths(Some(&beta_env));
    assert!(!beta_paths.auth_file.exists());
    assert_eq!(resolve_auth_path(Some(&beta_env)), beta_paths.auth_file);

    // Saving beta's auth leaves alpha's file byte-identical.
    let before = fs::read_to_string(&alpha_auth).unwrap();
    save_auth_file(&dummy_cookie("beta-secret"), None, Some(&beta_env)).unwrap();
    assert_eq!(fs::read_to_string(&alpha_auth).unwrap(), before);
    assert!(!before.contains("beta-secret"));

    // Logout removes only the active account's session.
    let res = logout(Some(&beta_env)).unwrap();
    assert_eq!(res.account, "beta");
    assert!(res.removed);
    assert!(!beta_paths.auth_file.exists());
    assert!(alpha_auth.exists(), "alpha auth must survive beta logout");
}

#[test]
fn list_accounts_reports_active_and_auth_presence_without_reading_cookies() {
    let tmp = TempDir::new().unwrap();
    let env = env_with_account(&tmp, Some("beta"));
    let paths = resolve_paths(Some(&env));
    // beta: logged in (dummy content must never surface in the listing)
    fs::create_dir_all(&paths.account_dir).unwrap();
    fs::write(paths.account_dir.join("auth.json"), "DUMMY-SECRET").unwrap();
    // alpha: folder exists, no auth
    fs::create_dir_all(paths.accounts_dir.join("alpha")).unwrap();
    // noise that must be skipped: a file and an invalid-named directory
    fs::write(paths.accounts_dir.join("stray.txt"), "x").unwrap();
    fs::create_dir_all(paths.accounts_dir.join(".hidden")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        paths.accounts_dir.join("alpha"),
        paths.accounts_dir.join("linked"),
    )
    .unwrap();

    let listed = list_accounts(&paths);
    let summary: Vec<(&str, bool, bool)> = listed
        .iter()
        .map(|a| (a.name.as_str(), a.active, a.auth_present))
        .collect();
    // `default` is always listed even though its folder does not exist.
    assert_eq!(
        summary,
        vec![
            ("alpha", false, false),
            ("beta", true, true),
            ("default", false, false),
        ]
    );
    assert!(!format!("{listed:?}").contains("DUMMY-SECRET"));
}

#[test]
fn list_accounts_on_fresh_install_shows_default_and_active() {
    let tmp = TempDir::new().unwrap();
    let paths = resolve_paths(Some(&env_with_account(&tmp, Some("beta"))));
    let listed = list_accounts(&paths);
    let names: Vec<&str> = listed.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, vec!["beta", "default"]);
    assert!(listed.iter().all(|a| !a.auth_present));
    assert_eq!(listed.iter().filter(|a| a.active).count(), 1);
}

#[test]
fn shared_config_vm_id_belongs_to_default_account_only() {
    let tmp = TempDir::new().unwrap();
    let mut cfg = Map::new();
    cfg.insert("vm_id".into(), json!("vm-of-default"));

    let default_paths = resolve_paths(Some(&env_with_account(&tmp, None)));
    assert_eq!(
        config_vm_id(&cfg, &default_paths, None).as_deref(),
        Some("vm-of-default")
    );

    // A named account must discover its own VM, not reuse default's.
    let beta_env = env_with_account(&tmp, Some("beta"));
    let beta_paths = resolve_paths(Some(&beta_env));
    assert_eq!(config_vm_id(&cfg, &beta_paths, Some(&beta_env)), None);

    // An explicit operator override still wins for any account.
    let mut override_env = beta_env.clone();
    override_env.insert("MUSED_VM_ID".into(), "vm-pinned".into());
    assert_eq!(
        config_vm_id(&cfg, &beta_paths, Some(&override_env)).as_deref(),
        Some("vm-pinned")
    );
}
