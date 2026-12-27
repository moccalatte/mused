//! Cross-platform paths, environment overrides, file locking, and atomic 0600 storage.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fs2::FileExt;
use rand::RngCore;
use serde::Serialize;
use serde_json::{Map, Value};
use tempfile::Builder as TempFileBuilder;

use crate::error::MusedError;

/// Default account folder name under `<config_dir>/accounts/`.
pub const DEFAULT_ACCOUNT: &str = "default";

/// Environment variable selecting the active account (`--account` sets it).
pub const ACCOUNT_ENV: &str = "MUSED_ACCOUNT";

/// Maximum account name length (characters; the allowlist is ASCII-only).
pub const MAX_ACCOUNT_NAME_LEN: usize = 64;

/// Validate an account name strictly (allowlist, no path traversal).
///
/// Rules: 1..=64 chars from `[A-Za-z0-9._-]`, must start with an ASCII
/// alphanumeric (so no leading dot/dash/underscore), must not contain `..`,
/// must not end with a dot, and must not be a Windows reserved device name
/// (`con`, `prn`, `aux`, `nul`, `com1`-`com9`, `lpt1`-`lpt9`, with or
/// without an extension). A case variant of `default` (`Default`,
/// `DEFAULT`) is also rejected: on a case-insensitive filesystem
/// (macOS/Windows defaults) it aliases the default account's folder
/// while every default-only gate compares the name exactly, so it
/// would read/overwrite default credentials without the legacy/vm_id
/// rules ever applying (verifier-final B5). Other mixed-case names
/// stay valid; [`try_resolve_paths`] additionally rejects a name that
/// case-insensitively collides with an account folder already on
/// disk. Anything else — slashes, backslashes, whitespace, NUL,
/// non-ASCII — is rejected with an honest error naming the rule.
pub fn validate_account_name(name: &str) -> Result<String, MusedError> {
    let invalid = |why: &str| {
        Err(MusedError::Validation(format!(
            "invalid account name {name:?}: {why} (allowed: 1-{MAX_ACCOUNT_NAME_LEN} chars of \
             [A-Za-z0-9._-], starting with a letter or digit, no \"..\")"
        )))
    };
    if name.is_empty() {
        return invalid("name is empty");
    }
    if name.len() > MAX_ACCOUNT_NAME_LEN {
        return invalid("name is too long");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return invalid("only letters, digits, '.', '_' and '-' are allowed");
    }
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
    {
        return invalid("name must start with a letter or digit");
    }
    if name.contains("..") {
        return invalid("name must not contain \"..\"");
    }
    if name.ends_with('.') {
        return invalid("name must not end with a dot");
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_lowercase();
    let reserved = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
        || ((stem.starts_with("com") || stem.starts_with("lpt"))
            && stem.len() == 4
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    if reserved {
        return invalid("name is a reserved device name");
    }
    if name != DEFAULT_ACCOUNT && name.eq_ignore_ascii_case(DEFAULT_ACCOUNT) {
        return invalid(
            "name is a case variant of \"default\" and would alias its folder \
             on a case-insensitive filesystem; use \"default\" itself",
        );
    }
    Ok(name.to_string())
}

/// Resolve the active account name from `MUSED_ACCOUNT` (default: `default`).
///
/// An unset or blank value means the default account, preserving the
/// pre-multi-account layout. A non-blank invalid value is an error, never
/// a silent fallback to another account.
pub fn account_name_from_env(env: Option<&EnvMap>) -> Result<String, MusedError> {
    match get_env(env, ACCOUNT_ENV) {
        Some(raw) => validate_account_name(&raw),
        None => Ok(DEFAULT_ACCOUNT.to_string()),
    }
}

/// Injectable environment variable map for deterministic, thread-safe path resolution.
pub type EnvMap = BTreeMap<String, String>;

/// Resolved filesystem paths for `mused` configuration, state, caches, and downloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MusedPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub download_dir: PathBuf,
    pub config_file: PathBuf,
    /// Active account name (`MUSED_ACCOUNT` / `--account`, default `default`).
    pub account: String,
    pub accounts_dir: PathBuf,
    /// `<config_dir>/accounts/<account>/` — all per-account state lives here.
    pub account_dir: PathBuf,
    /// Directory receiving `approvals.log`: the account dir, except the
    /// default account keeps the legacy `<config_dir>/approvals.log`.
    pub approvals_log_dir: PathBuf,
    pub auth_file: PathBuf,
    pub cookies_file: PathBuf,
    pub legacy_cookies_file: PathBuf,
    pub sessions_file: PathBuf,
    pub workspaces_file: PathBuf,
    pub projects_file: PathBuf,
}

fn get_env(env: Option<&EnvMap>, name: &str) -> Option<String> {
    let raw = match env {
        Some(map) => map.get(name).cloned(),
        None => env::var(name).ok(),
    }?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(crate) fn home_from_env(env: Option<&EnvMap>) -> PathBuf {
    if let Some(val) = get_env(env, "HOME").or_else(|| get_env(env, "USERPROFILE")) {
        return PathBuf::from(val);
    }
    dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
}

pub(crate) fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    if raw == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

/// Resolve all `mused` paths using `MUSED_*` -> `XDG_*` -> home defaults.
///
/// Per-account state (`auth.json`, `sessions.json`, `workspaces.json`,
/// `projects.json`, and `approvals.log` for non-default accounts) lives
/// under `<config_dir>/accounts/<account>/`, where `<account>` comes from
/// `MUSED_ACCOUNT` (default `default`, the pre-multi-account layout).
/// Shared, account-independent state stays at the config root:
/// `config.json` (node identity), `AGENTS.md`/`append.md`, `skills/`, and
/// the default account's legacy `approvals.log` / `cookies.txt`.
///
/// # Panics
/// Panics if `MUSED_ACCOUNT` is set to an invalid account name. That is
/// fail-closed on purpose: silently using another account's credentials
/// would be worse. The CLI validates `--account`/`MUSED_ACCOUNT` up front
/// and reports a clean error; embedders should use [`try_resolve_paths`]
/// or [`validate_account_name`] when the name is untrusted.
pub fn resolve_paths(env: Option<&EnvMap>) -> MusedPaths {
    match try_resolve_paths(env) {
        Ok(paths) => paths,
        Err(err) => panic!("{err}"),
    }
}

/// Fallible [`resolve_paths`]: an invalid `MUSED_ACCOUNT` is an error.
pub fn try_resolve_paths(env: Option<&EnvMap>) -> Result<MusedPaths, MusedError> {
    let account = account_name_from_env(env)?;
    let home = home_from_env(env);

    let config_dir = if let Some(v) = get_env(env, "MUSED_CONFIG_DIR") {
        expand_tilde(&v, &home)
    } else if let Some(v) = get_env(env, "XDG_CONFIG_HOME") {
        expand_tilde(&v, &home).join("mused")
    } else {
        home.join(".config").join("mused")
    };

    let data_dir = if let Some(v) = get_env(env, "MUSED_DATA_DIR") {
        expand_tilde(&v, &home)
    } else if let Some(v) = get_env(env, "XDG_DATA_HOME") {
        expand_tilde(&v, &home).join("mused")
    } else {
        home.join(".local").join("share").join("mused")
    };

    let state_dir = if let Some(v) = get_env(env, "XDG_STATE_HOME") {
        expand_tilde(&v, &home).join("mused")
    } else {
        home.join(".local").join("state").join("mused")
    };

    let cache_dir = if let Some(v) = get_env(env, "XDG_CACHE_HOME") {
        expand_tilde(&v, &home).join("mused")
    } else {
        home.join(".cache").join("mused")
    };

    let download_dir = if let Some(v) = get_env(env, "MUSED_DOWNLOAD_DIR") {
        expand_tilde(&v, &home)
    } else {
        data_dir.join("downloads")
    };

    let accounts_dir = config_dir.join("accounts");
    // Case-insensitive folder collision (verifier-final B5): on
    // macOS/Windows `accounts/ALICE` and `accounts/alice` are the
    // same folder, so a name differing only in case from an account
    // already on disk would silently share that account's
    // credentials. Reject it; the exact existing name stays valid,
    // and a fresh mixed-case name with no collision stays valid.
    // `default` is exempt: its case variants are rejected by
    // validation, and a pre-existing `Default` folder on a
    // case-insensitive filesystem *is* the default folder.
    if account != DEFAULT_ACCOUNT {
        if let Ok(entries) = fs::read_dir(&accounts_dir) {
            for entry in entries.flatten() {
                let existing = entry.file_name();
                let Some(existing) = existing.to_str() else {
                    continue;
                };
                if existing != account && existing.eq_ignore_ascii_case(&account) {
                    return Err(MusedError::Validation(format!(
                        "invalid account name {account:?}: an account folder \
                         {existing:?} already exists and differs only in case; \
                         on a case-insensitive filesystem they would share one \
                         folder and its credentials — use the existing spelling \
                         {existing:?}, or rename one folder if both exist"
                    )));
                }
            }
        }
    }
    let account_dir = accounts_dir.join(&account);
    // The default account keeps its historical log location so existing
    // history is not orphaned; every other account logs inside its own
    // folder and never touches the shared/default log.
    let approvals_log_dir = if account == DEFAULT_ACCOUNT {
        config_dir.clone()
    } else {
        account_dir.clone()
    };

    let auth_file = if let Some(v) =
        get_env(env, "MUSED_AUTH_FILE").or_else(|| get_env(env, "MUSED_COOKIES_FILE"))
    {
        expand_tilde(&v, &home)
    } else {
        account_dir.join("auth.json")
    };

    let legacy_cookies_file = config_dir.join("cookies.txt");

    Ok(MusedPaths {
        config_file: config_dir.join("config.json"),
        sessions_file: account_dir.join("sessions.json"),
        workspaces_file: account_dir.join("workspaces.json"),
        projects_file: account_dir.join("projects.json"),
        cookies_file: auth_file.clone(),
        auth_file,
        legacy_cookies_file,
        account,
        accounts_dir,
        account_dir,
        approvals_log_dir,
        config_dir,
        data_dir,
        state_dir,
        cache_dir,
        download_dir,
    })
}

/// One account folder under `<config_dir>/accounts/`, for `mused accounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    pub name: String,
    /// `true` for the account selected by `--account` / `MUSED_ACCOUNT`.
    pub active: bool,
    /// Whether an `auth.json` exists for this account. Existence only —
    /// the file is never read, so no cookie material can leak here.
    pub auth_present: bool,
    pub account_dir: PathBuf,
}

/// List accounts: every valid-named directory under `accounts/`, plus the
/// active account and `default` even if their folders do not exist yet
/// (so a fresh install still reports where login would go). Entries with
/// invalid names, plain files, and symlinks are skipped. Sorted by name.
pub fn list_accounts(paths: &MusedPaths) -> Vec<AccountInfo> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir(&paths.accounts_dir) {
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue; // skips files and symlinks (is_dir follows neither)
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if validate_account_name(&name).is_ok() && !names.contains(&name) {
                names.push(name);
            }
        }
    }
    for required in [paths.account.as_str(), DEFAULT_ACCOUNT] {
        if !names.iter().any(|n| n == required) {
            names.push(required.to_string());
        }
    }
    names.sort();
    names
        .into_iter()
        .map(|name| {
            let account_dir = paths.accounts_dir.join(&name);
            let active = name == paths.account;
            // For the active account, an explicit MUSED_AUTH_FILE override
            // is the real credential location; report that file's presence.
            let auth_present = if active {
                paths.auth_file.is_file()
            } else {
                account_dir.join("auth.json").is_file()
            };
            AccountInfo {
                name,
                active,
                auth_present,
                account_dir,
            }
        })
        .collect()
}

/// Return the active account's auth/cookies path (`accounts/<account>/auth.json`).
///
/// Default account only: if no explicit `MUSED_AUTH_FILE` /
/// `MUSED_COOKIES_FILE` override is set and `accounts/default/auth.json`
/// does not exist yet, falls back read-only to a legacy
/// `<config_dir>/cookies.txt` if present. Non-default accounts never see
/// the legacy file — it belongs to whoever logged in before accounts
/// existed, i.e. `default`.
pub fn resolve_auth_path(env: Option<&EnvMap>) -> PathBuf {
    let resolved = resolve_paths(env);
    resolve_cookies_path(Some(&resolved), env)
}

/// Companion helper matching the Python `resolve_cookies_path(paths, env)` signature.
pub fn resolve_cookies_path(paths: Option<&MusedPaths>, env: Option<&EnvMap>) -> PathBuf {
    let owned;
    let resolved = match paths {
        Some(p) => p,
        None => {
            owned = resolve_paths(env);
            &owned
        }
    };
    let explicit =
        get_env(env, "MUSED_AUTH_FILE").is_some() || get_env(env, "MUSED_COOKIES_FILE").is_some();
    if !explicit
        && resolved.account == DEFAULT_ACCOUNT
        && resolved.auth_file == resolved.account_dir.join("auth.json")
        && !resolved.auth_file.exists()
        && resolved.legacy_cookies_file.exists()
    {
        return resolved.legacy_cookies_file.clone();
    }
    resolved.auth_file.clone()
}

/// Create `path` (and missing parents) and apply POSIX `0700` permissions.
pub fn ensure_private_dir(path: &Path) -> Result<(), MusedError> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Acquire an exclusive advisory file lock on `<path>` (or `<path>.lock` if a target file is passed)
/// and execute `f` while holding it.
pub fn file_lock<T>(
    path: &Path,
    f: impl FnOnce() -> Result<T, MusedError>,
) -> Result<T, MusedError> {
    let lock_path = if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e == "lock")
    {
        path.to_path_buf()
    } else {
        let mut s = path.as_os_str().to_os_string();
        s.push(".lock");
        PathBuf::from(s)
    };

    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            ensure_private_dir(parent)?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    FileExt::lock_exclusive(&file)?;

    struct UnlockGuard<'a>(&'a fs::File);
    impl Drop for UnlockGuard<'_> {
        fn drop(&mut self) {
            let _ = FileExt::unlock(self.0);
        }
    }
    let _guard = UnlockGuard(&file);
    f()
}

/// Write UTF-8 text atomically via a same-directory temporary file, `sync_all`, and rename.
pub fn atomic_write_text(path: &Path, content: &str, mode_0600: bool) -> Result<(), MusedError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        ensure_private_dir(parent)?;
    }

    let mut tmp = TempFileBuilder::new()
        .prefix(".mused-tmp-")
        .tempfile_in(parent)?;

    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = mode_0600;

    tmp.as_file_mut().write_all(content.as_bytes())?;
    tmp.as_file_mut().sync_all()?;
    tmp.persist(path).map_err(|e| MusedError::Io(e.error))?;

    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

/// Serialize `value` as pretty JSON with trailing newline and write atomically.
pub fn atomic_write_json<T: Serialize>(
    path: &Path,
    value: &T,
    mode_0600: bool,
) -> Result<(), MusedError> {
    let mut content = serde_json::to_string_pretty(value)
        .map_err(|e| MusedError::Config(format!("failed to serialize JSON: {e}")))?;
    content.push('\n');
    atomic_write_text(path, &content, mode_0600)
}

/// Read and parse a JSON file, returning `None` if missing or malformed.
pub fn read_json_file(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

fn generate_node_id() -> String {
    let mut bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Load `config.json`, initializing a persistent 16-hex `node_id` on first run.
pub fn load_config(env: Option<&EnvMap>) -> Result<Map<String, Value>, MusedError> {
    let paths = resolve_paths(env);
    load_config_at(&paths, env)
}

/// Load `config.json` from an explicit `MusedPaths`.
pub fn load_config_at(
    paths: &MusedPaths,
    env: Option<&EnvMap>,
) -> Result<Map<String, Value>, MusedError> {
    let lock_path = paths.config_dir.join(".config.lock");
    let mut cfg = file_lock(&lock_path, || {
        let raw = read_json_file(&paths.config_file);
        let mut dirty = !paths.config_file.exists();
        let mut map = match raw {
            Some(Value::Object(m)) => m,
            _ => {
                dirty = true;
                Map::new()
            }
        };

        let needs_node_id = match map.get("node_id") {
            Some(Value::String(s)) => s.trim().is_empty(),
            _ => true,
        };
        if needs_node_id {
            map.insert("node_id".to_string(), Value::String(generate_node_id()));
            dirty = true;
        }

        if dirty {
            atomic_write_json(&paths.config_file, &map, true)?;
        }
        Ok(map)
    })?;

    if let Some(node_id) = get_env(env, "MUSED_NODE_ID") {
        cfg.insert("node_id".to_string(), Value::String(node_id));
    }
    if let Some(vm_id) = get_env(env, "MUSED_VM_ID") {
        cfg.insert("vm_id".to_string(), Value::String(vm_id));
    }
    Ok(cfg)
}

/// The `vm_id` the active account may target, if any is pinned.
///
/// `config.json` is shared across accounts, so a `vm_id` stored there
/// predates multi-account and belongs to the `default` account only;
/// handing it to another account would aim that account's cookies at the
/// wrong VM. An explicit `MUSED_VM_ID` env override is the operator's
/// choice for this process and always wins. When this returns `None`,
/// callers discover the VM from the account's own session instead.
pub fn config_vm_id(
    cfg: &Map<String, Value>,
    paths: &MusedPaths,
    env: Option<&EnvMap>,
) -> Option<String> {
    if let Some(vm_id) = get_env(env, "MUSED_VM_ID") {
        return Some(vm_id);
    }
    if paths.account != DEFAULT_ACCOUNT {
        return None;
    }
    cfg.get("vm_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Persist `config.json` atomically under the config file lock with `0600` mode.
pub fn save_config(cfg: &Map<String, Value>, env: Option<&EnvMap>) -> Result<(), MusedError> {
    let paths = resolve_paths(env);
    save_config_at(cfg, &paths)
}

/// Persist `config.json` at an explicit `MusedPaths`.
pub fn save_config_at(cfg: &Map<String, Value>, paths: &MusedPaths) -> Result<(), MusedError> {
    let lock_path = paths.config_dir.join(".config.lock");
    file_lock(&lock_path, || {
        atomic_write_json(&paths.config_file, cfg, true)
    })
}

/// Parse a boolean environment variable.
pub fn env_bool(name: &str, default: bool, env: Option<&EnvMap>) -> bool {
    match get_env(env, name).map(|s| s.to_ascii_lowercase()) {
        Some(ref v) if matches!(v.as_str(), "1" | "true" | "yes" | "on") => true,
        Some(ref v) if matches!(v.as_str(), "0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

/// Parse an integer environment variable, falling back to `default` on error.
pub fn env_int(name: &str, default: i64, env: Option<&EnvMap>) -> i64 {
    get_env(env, name)
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(default)
}

/// Parse a float environment variable, falling back to `default` on error.
/// Non-finite values (`inf`, `NaN`) count as errors: callers feed the
/// result into `Duration::from_secs_f64` / byte-size math, where an
/// infinite timeout panics the process at startup.
pub fn env_float(name: &str, default: f64, env: Option<&EnvMap>) -> f64 {
    get_env(env, name)
        .and_then(|s| s.parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .unwrap_or(default)
}
