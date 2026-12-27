//! Plain-text `mused` CLI entrypoint with strict exit code contract (0, 1, 2, 5).

use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{Args, ColorChoice, CommandFactory, Parser, Subcommand, ValueEnum};
use mused_acp::live_browser::{LiveBrowserServer, MuseClientLiveBrowserBackend};
use mused_acp::{run_acp_stdio, AcpServerConfig};
use mused_cli::formatters::{
    format_accounts_text, format_activity_text, format_config_text, format_doctor_text,
    format_files_text, format_generic_text, format_history_text, format_json, format_login_text,
    format_logout_text, format_memory_text, format_permissions_text, format_push_cwd_dry_run_text,
    format_push_cwd_text, format_send_text, format_skills_text, format_task_runs_text,
    format_tasks_text, format_threads_text, format_transfer_text, format_update_text,
    format_usage_text, format_wake_text, render_ascii_progress_bar,
};
use mused_core::approval::{
    classify, is_secret_path, log_auto_approval, smart_approve_enabled, ApprovalAction,
    ApprovalInfo, Assessment, Tier,
};
use mused_core::{
    account_name_from_env, discover_local_skills_with_extras, env_bool, get_auto_push_max_bytes,
    is_syncable_project_dir, list_accounts, login_manual, login_via_cdp, logout, push_cwd_to_vm,
    resolve_paths, scan_workspace_files, sync_skills_to_vm, try_resolve_paths,
    validate_account_name, CdpLoginOptions, MuseClient, MusedError, SendOptions,
    WorkspaceStateStore, ACCOUNT_ENV, VERSION,
};
use mused_mcp::{serve_mcp, serve_openai, McpProfile, McpServerConfig, McpTransport, ServeConfig};
use serde_json::{json, Value};

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_AUTH: i32 = 2;
const EXIT_VM_UNAVAILABLE: i32 = 5;

/// Clap value parser for second-valued flags. Rejects non-finite
/// (`inf`/`NaN`), negative, and absurd values at parse time:
/// `serve --timeout inf` used to panic in `Duration::from_secs_f64`
/// and `--timeout nan` silently became a 1-second timeout
/// (2026-12-28 sweep).
fn parse_seconds(raw: &str) -> Result<f64, String> {
    let value: f64 = raw
        .parse()
        .map_err(|_| format!("'{raw}' is not a number of seconds"))?;
    if !value.is_finite() || !(0.0..=86_400.0).contains(&value) {
        return Err(format!(
            "'{raw}' is not a finite number of seconds between 0 and 86400"
        ));
    }
    Ok(value)
}

/// Clap value parser for megabyte-valued flags (finite, positive).
fn parse_max_mb(raw: &str) -> Result<f64, String> {
    let value: f64 = raw
        .parse()
        .map_err(|_| format!("'{raw}' is not a number of megabytes"))?;
    if !value.is_finite() || value <= 0.0 || value > 1_000_000.0 {
        return Err(format!(
            "'{raw}' is not a finite number of megabytes between 0 and 1000000"
        ));
    }
    Ok(value)
}

/// Secret-path guard for CLI file transfers, mirroring the MCP
/// `LocalPathGuard`: `mused upload .env` / `send --file id_rsa` /
/// `download x .env` must not move credential files unless the
/// operator explicitly sets `MUSED_ALLOW_SECRET_READ=1`. A symlink
/// with an innocent name pointing at a secret is blocked too.
/// (The CLI had no guard at all before the 2026-12-28 sweep.)
fn check_transfer_secret(path: &std::path::Path, label: &str) -> Result<(), MusedError> {
    if std::env::var("MUSED_ALLOW_SECRET_READ").is_ok_and(|v| v.trim() == "1") {
        return Ok(());
    }
    let canonical_secret = std::fs::canonicalize(path)
        .map(|c| is_secret_path(&c))
        .unwrap_or(false);
    if is_secret_path(path) || canonical_secret {
        return Err(MusedError::Validation(format!(
            "{label} {} names a secret path (credentials/keys/env files are never transferred; set MUSED_ALLOW_SECRET_READ=1 to explicitly allow)",
            path.display()
        )));
    }
    Ok(())
}

/// Validate a local file the CLI is about to upload: secret guard
/// first, then existence — both before any auth/network work, so a
/// typo'd path or a secret file fails locally and honestly instead
/// of surfacing as an auth error.
fn check_local_upload_file(path: &std::path::Path, label: &str) -> Result<(), MusedError> {
    check_transfer_secret(path, label)?;
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => Ok(()),
        Ok(_) => Err(MusedError::Validation(format!(
            "{label} {} is not a regular file",
            path.display()
        ))),
        Err(_) => Err(MusedError::Validation(format!(
            "{label} {} does not exist",
            path.display()
        ))),
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "mused",
    about = "Unofficial muse ACP & MCP Server for personal Muse (muse.ai) cloud agents",
    color = ColorChoice::Never,
    disable_version_flag = true
)]
struct Cli {
    /// Show version and exit
    #[arg(short = 'V', long = "version")]
    version: bool,

    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    /// Enable debug logging to stderr
    #[arg(long, global = true)]
    verbose: bool,

    /// Fail with exit code 5 instead of automatically waking a sleeping Muse VM
    #[arg(long, global = true)]
    no_wake: bool,

    /// Disable smart auto-approve (green/yellow approvals then wait for a
    /// human; equivalent to MUSED_SMART_APPROVE=0 for this process)
    #[arg(long = "no-smart-approve", global = true)]
    no_smart_approve: bool,

    /// Account to use: isolated state under <config_dir>/accounts/<name>/
    /// (default: "default", or MUSED_ACCOUNT). Applies to every command,
    /// including login/logout/acp/mcp.
    #[arg(long, global = true, value_name = "NAME")]
    account: Option<String>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AcpModeArg {
    Smart,
    Ask,
    #[value(name = "auto_edits")]
    AutoEdits,
    #[value(name = "full_auto")]
    FullAuto,
}

impl AcpModeArg {
    fn as_str(self) -> &'static str {
        match self {
            AcpModeArg::Smart => "smart",
            AcpModeArg::Ask => "ask",
            AcpModeArg::AutoEdits => "auto_edits",
            AcpModeArg::FullAuto => "full_auto",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum McpTransportArg {
    Stdio,
    #[value(name = "streamable-http")]
    StreamableHttp,
    Sse,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum McpProfileArg {
    Delegate,
    Full,
}

impl From<McpProfileArg> for McpProfile {
    fn from(v: McpProfileArg) -> Self {
        match v {
            McpProfileArg::Delegate => McpProfile::Delegate,
            McpProfileArg::Full => McpProfile::Full,
        }
    }
}

impl From<McpTransportArg> for McpTransport {
    fn from(v: McpTransportArg) -> Self {
        match v {
            McpTransportArg::Stdio => McpTransport::Stdio,
            McpTransportArg::StreamableHttp => McpTransport::StreamableHttp,
            McpTransportArg::Sse => McpTransport::Sse,
        }
    }
}

#[derive(Debug, Subcommand)]
enum DesktopAction {
    /// Check or request local OS desktop permissions
    Permissions {
        /// Request OS permission grants for comma-separated permissions (or OS defaults if empty)
        #[arg(long, value_name = "PERMS", num_args = 0..=1, default_missing_value = "")]
        request: Option<String>,
        /// Open OS privacy settings (optionally for a specific permission)
        #[arg(long = "open-settings", value_name = "PERM", num_args = 0..=1, default_missing_value = "")]
        open_settings: Option<String>,
        /// Poll up to N seconds (0-30) after --request for grants to take effect
        #[arg(long, default_value_t = 0)]
        wait: u64,
    },
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Sign in to Muse via browser or manual cookie import
    Login(LoginArgs),

    /// Remove the saved Muse session (active account only)
    Logout,

    /// List accounts and which one is active (auth presence only)
    Accounts,

    /// Check authentication, session info, usage summary, and Muse VM health
    Doctor,

    /// Show Muse plan, quota usage, reset countdown, and additional token balance
    Usage,

    /// Show live Muse VM activity (0-token: active turns, subagents, chats, jobs, disk)
    Activity {
        /// Continuously poll and refresh live activity until Ctrl-C
        #[arg(long)]
        watch: bool,
        /// Refresh interval in seconds when --watch is enabled (min 2s, default 5s)
        #[arg(long, default_value_t = 5.0, value_parser = parse_seconds)]
        interval: f64,
        /// Maximum number of recent chats to include (default: 8)
        #[arg(long, default_value_t = 8)]
        limit: usize,
    },

    /// Wake a sleeping Muse cloud VM
    Wake {
        /// Send wake request without waiting for the VM to come online
        #[arg(long)]
        no_wait: bool,
        /// Maximum seconds to wait for the VM to become ready (default: 60)
        #[arg(long, default_value_t = 60.0, value_parser = parse_seconds)]
        timeout: f64,
    },

    /// Open a local live VM browser viewer with Take Control / Give Back Control
    Browser {
        /// Muse browser task ID
        task_id: String,
        /// Take control of the browser task and exit
        #[arg(long)]
        takeover: bool,
        /// Give control back to Muse and exit
        #[arg(long)]
        release: bool,
        /// Optional takeover_id when releasing control
        #[arg(long)]
        takeover_id: Option<String>,
        /// Stop the browser task and exit
        #[arg(long)]
        stop: bool,
        /// Open the live viewer URL in your default system browser
        #[arg(long)]
        open: bool,
    },

    /// Check for and install mused updates (explicit only)
    Update {
        /// Check for updates without installing
        #[arg(short = 'c', long)]
        check: bool,
        /// Reinstall even if already on the latest version
        #[arg(short = 'f', long)]
        force: bool,
        /// Switch update channel to canary (main branch) and update
        #[arg(long)]
        canary: bool,
        /// Switch update channel to stable (latest release) and update
        #[arg(long)]
        stable: bool,
        /// Install a specific GitHub Release tag (e.g. v0.2.0)
        #[arg(long = "version")]
        target_version: Option<String>,
    },

    /// Run the ACP v1 server over stdio (Zed, T3 Code, JetBrains, Neovim)
    Acp {
        /// Default ACP permission mode (default: smart)
        #[arg(long, value_enum)]
        mode: Option<AcpModeArg>,
        /// Sign in to Muse via browser or manual cookie import (ACP terminal auth helper)
        #[arg(long)]
        login: bool,
        /// Additional instruction text or path to a file appended to the ACP session preamble
        #[arg(long = "append-prompt", value_name = "TEXT_OR_PATH")]
        append_prompt: Option<String>,
    },

    /// Run the general MCP server (stdio default, or streamable-http/sse)
    Mcp {
        /// MCP transport mode (default: stdio)
        #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
        transport: McpTransportArg,
        /// Bind host for HTTP/SSE transport (default: 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Bind port for HTTP/SSE transport (default: 8765)
        #[arg(long, default_value_t = 8765)]
        port: u16,
        /// Bearer token for HTTP/SSE transport (or set MUSED_MCP_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// Allow binding non-loopback HTTP/SSE without a bearer token
        #[arg(long)]
        allow_unauthenticated: bool,
        /// Enable the muse_raw gateway route tool (disabled by default)
        #[arg(long)]
        enable_raw: bool,
        /// Allow muse_upload/muse_send/muse_download to use any local path
        #[arg(long)]
        allow_any_path: bool,
        /// Tool profile: delegate (core delegation tools only) or full
        /// (default: full, or MUSED_MCP_PROFILE)
        #[arg(long, value_enum)]
        profile: Option<McpProfileArg>,
    },

    /// Run the OpenAI-compatible model endpoint (muse/muse-side/muse-main/muse-ephemeral)
    Serve {
        /// Bind host (default: 127.0.0.1)
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Bind port (default: 18612)
        #[arg(long, default_value_t = 18612)]
        port: u16,
        /// Bearer token (or set MUSED_SERVE_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// Allow binding non-loopback without a bearer token
        #[arg(long)]
        allow_unauthenticated: bool,
        /// Seconds to wait for one Muse turn (default: 600)
        #[arg(long, default_value_t = 600.0, value_parser = parse_seconds)]
        timeout: f64,
    },

    /// List, create, rename, pin, archive, or delete Muse threads
    Threads(ThreadsArgs),

    /// Send a message (with optional files/images) to a Muse thread
    Send {
        /// Message text to send
        #[arg(default_value = "")]
        message: String,
        /// Target Muse thread session ID
        #[arg(short = 't', long = "thread", alias = "session-id")]
        session_id: Option<String>,
        /// Local file to upload and attach (repeatable)
        #[arg(short = 'f', long = "file")]
        files: Vec<PathBuf>,
        /// Local image to upload and attach (repeatable)
        #[arg(short = 'i', long = "image")]
        images: Vec<PathBuf>,
        /// Seconds to wait for Muse reply (default: 120)
        #[arg(long, default_value_t = 120.0, value_parser = parse_seconds)]
        timeout: f64,
        /// Return immediately without waiting for the reply
        #[arg(long)]
        no_wait: bool,
        /// Do not automatically download reply media/files
        #[arg(long)]
        no_download: bool,
        /// Destination directory for downloaded reply media
        #[arg(long)]
        download_dir: Option<PathBuf>,
    },

    /// Read messages from a Muse thread
    History {
        /// Optional thread session ID
        session_id: Option<String>,
        /// Target Muse thread session ID
        #[arg(short = 't', long = "thread", alias = "session-id")]
        thread_flag: Option<String>,
        /// Maximum number of history events to return (default: 20)
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },

    /// Search or read Muse long-term memory entries
    Memory {
        #[command(subcommand)]
        action: Option<MemoryAction>,
    },

    /// List scheduled Muse tasks, inspect runs, or delete a job
    Tasks {
        #[command(subcommand)]
        action: Option<TasksAction>,
    },

    /// List/revoke Muse Sentinel egress rules or decide pending approvals
    Permissions {
        #[command(subcommand)]
        action: Option<PermissionsAction>,
    },

    /// Local desktop computer-use diagnostics and OS permissions
    Desktop {
        #[command(subcommand)]
        action: DesktopAction,
    },

    /// List files inside the Muse VM workspace
    Files {
        /// Remote directory path (default: workspace)
        #[arg(default_value = "workspace")]
        path: String,
    },

    /// Upload a local file to the Muse VM
    Upload {
        /// Local file path
        local_path: PathBuf,
        /// Destination path inside the Muse VM
        #[arg(long = "remote", alias = "remote-path")]
        remote_path: Option<String>,
        /// Fail if the remote path already exists
        #[arg(long)]
        no_overwrite: bool,
    },

    /// Download a file or media artifact from the Muse VM
    Download {
        /// Remote path inside the Muse VM
        remote_path: String,
        /// Local destination path
        dest_path: Option<PathBuf>,
        /// Local destination path
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },

    /// Show or update Muse model and reasoning effort
    Config {
        /// Set Muse model identifier
        #[arg(long)]
        model: Option<String>,
        /// Set reasoning effort / thought level
        #[arg(long)]
        thought_level: Option<String>,
    },

    /// List or sync local SKILL.md skills to the Muse VM
    Skills(SkillsArgs),

    /// Upload a local project directory to the Muse VM
    #[command(name = "push-cwd")]
    PushCwd {
        /// Local project directory to sync (default: current working directory)
        directory: Option<PathBuf>,
        /// Target remote root directory on the Muse VM
        #[arg(long)]
        remote_root: Option<String>,
        /// Re-upload all matching files regardless of cached hashes
        #[arg(long)]
        force: bool,
        /// Override maximum total sync size in MB
        #[arg(long, value_parser = parse_max_mb)]
        max_mb: Option<f64>,
        /// List the files that would be uploaded without contacting Muse
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Debug, Args, Default)]
struct LoginArgs {
    /// Import cookies manually via stdin
    #[arg(long)]
    manual: bool,
    /// Read manual cookie input from a file
    #[arg(long)]
    from_file: Option<PathBuf>,
    /// Read manual cookie input from stdin
    #[arg(long)]
    stdin: bool,
    /// Path to a Chromium-based browser executable (forces isolated launch)
    #[arg(long)]
    browser: Option<PathBuf>,
    /// Connect to an already-running browser DevTools endpoint (e.g. http://127.0.0.1:9222)
    #[arg(long)]
    cdp_url: Option<String>,
    /// Always launch an isolated Chromium window instead of attaching to a running browser
    #[arg(long)]
    no_attach: bool,
    /// Browser sign-in timeout in seconds (default: 300)
    #[arg(long, default_value_t = 300.0, value_parser = parse_seconds)]
    timeout: f64,
    /// Skip live verification against muse.ai/api/auth/check
    #[arg(long)]
    no_verify: bool,
}

#[derive(Debug, Args)]
struct ThreadsArgs {
    /// Include archived threads
    #[arg(long, alias = "include-archived")]
    archived: bool,
    /// Limit number of threads returned
    #[arg(long)]
    limit: Option<usize>,
    #[command(subcommand)]
    action: Option<ThreadsAction>,
}

#[derive(Debug, Subcommand)]
enum ThreadsAction {
    /// List Muse threads
    List {
        /// Include archived threads
        #[arg(long, alias = "include-archived")]
        archived: bool,
        /// Limit number of threads returned
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Create a new thread
    Create {
        /// Optional thread title
        title: Option<String>,
    },
    /// Rename a thread
    Rename {
        /// Thread session ID
        session_id: String,
        /// New thread title
        title: String,
    },
    /// Pin a thread
    Pin {
        /// Thread session ID
        session_id: String,
    },
    /// Unpin a thread
    Unpin {
        /// Thread session ID
        session_id: String,
    },
    /// Archive a thread
    Archive {
        /// Thread session ID
        session_id: String,
    },
    /// Unarchive a thread
    Unarchive {
        /// Thread session ID
        session_id: String,
    },
    /// Delete a thread
    Delete {
        /// Thread session ID
        session_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum MemoryAction {
    /// Search Muse memory
    Search {
        /// Search query
        query: String,
        /// Maximum results
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Read a Muse memory entry
    Get {
        /// Memory entry path
        path: String,
        /// Start line (1-based)
        #[arg(long)]
        start_line: Option<usize>,
        /// End line (1-based)
        #[arg(long)]
        end_line: Option<usize>,
    },
}

#[derive(Debug, Subcommand)]
enum TasksAction {
    /// List scheduled tasks
    List,
    /// Inspect recent task runs
    Runs {
        /// Optional job ID filter
        job_id: Option<String>,
        /// Maximum runs to return
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Delete a scheduled task
    Delete {
        /// Scheduled task job ID
        job_id: String,
    },
}

#[derive(Debug, Subcommand)]
enum PermissionsAction {
    /// List active Sentinel egress rules
    List,
    /// List pending Sentinel egress approvals
    Approvals {
        /// Show historical approval decisions instead of pending approvals
        #[arg(long)]
        history: bool,
    },
    /// Approve or reject a pending Sentinel egress approval
    Approve {
        /// Approval ID
        approval_id: String,
        /// Decision value: allow_once (default) or reject_once.
        /// Session/always/domain scope is rejected for every tier.
        decision: Option<String>,
        /// Decision value: allow_once or reject_once
        #[arg(long = "decision")]
        decision_flag: Option<String>,
        /// Approval scope: once only (session/always/domain is rejected)
        #[arg(long)]
        scope: Option<String>,
        /// Optional decision note
        #[arg(long)]
        note: Option<String>,
    },
    /// Revoke a Sentinel egress permission rule
    Revoke {
        /// Rule ID to revoke
        rule_id: Option<String>,
        /// Rule ID to revoke
        #[arg(long = "rule-id")]
        rule_id_flag: Option<String>,
        /// Domain to revoke
        #[arg(long)]
        domain: Option<String>,
    },
    /// Reset Sentinel egress permissions
    Reset,
}

#[derive(Debug, Args)]
struct SkillsArgs {
    /// Additional local directory to scan for SKILL.md skills (repeatable)
    #[arg(long = "dir")]
    extra_dirs: Vec<PathBuf>,
    #[command(subcommand)]
    action: Option<SkillsAction>,
}

#[derive(Debug, Subcommand)]
enum SkillsAction {
    /// List local SKILL.md skills
    List {
        /// Additional local directory to scan for SKILL.md skills (repeatable)
        #[arg(long = "dir")]
        extra_dirs: Vec<PathBuf>,
    },
    /// Upload local skills to Muse VM workspace/custom-skills/
    Sync {
        /// Specific skill names to sync (default: all)
        names: Vec<String>,
        /// Additional local directory to scan for SKILL.md skills (repeatable)
        #[arg(long = "dir")]
        extra_dirs: Vec<PathBuf>,
    },
}

fn write_stdout_raw(s: &str) {
    let mut out = io::stdout().lock();
    if let Err(err) = out.write_all(s.as_bytes()).and_then(|()| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(EXIT_OK);
        }
        let _ = writeln!(io::stderr(), "Error: failed writing to stdout: {err}");
        std::process::exit(EXIT_ERROR);
    }
}

fn write_stdout_line(s: &str) {
    let mut out = io::stdout().lock();
    if let Err(err) = writeln!(out, "{s}").and_then(|()| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(EXIT_OK);
        }
        let _ = writeln!(io::stderr(), "Error: failed writing to stdout: {err}");
        std::process::exit(EXIT_ERROR);
    }
}

fn emit(data: &Value, plain: &str, as_json: bool) {
    if as_json {
        write_stdout_line(&format_json(data));
    } else {
        write_stdout_line(plain);
    }
}

fn emit_error(message: &str, code: &str, as_json: bool) {
    if as_json {
        write_stdout_line(&format_json(&json!({
            "ok": false,
            "error": message,
            "code": code
        })));
    } else {
        eprintln!("Error: {message}");
    }
}

fn init_tracing(verbose: bool) {
    let level = if verbose {
        tracing::Level::DEBUG
    } else {
        tracing::Level::WARN
    };
    let _ = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_ansi(false)
        .with_max_level(level)
        .try_init();
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let want_json = raw_args.iter().any(|a| a == "--json");

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            match err.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                    write_stdout_raw(&err.to_string());
                    std::process::exit(EXIT_OK);
                }
                _ => {
                    if want_json {
                        emit_error(err.to_string().trim(), "invalid_arguments", true);
                    } else {
                        eprint!("{err}");
                    }
                    // Map clap syntax errors to exit code 1 (preserving 2 exclusively for AuthError).
                    std::process::exit(EXIT_ERROR);
                }
            }
        }
    };

    if cli.version {
        emit(
            &json!({ "version": VERSION }),
            &format!("mused {VERSION}"),
            cli.json,
        );
        std::process::exit(EXIT_OK);
    }

    let Some(command) = cli.command else {
        let mut cmd = Cli::command();
        let help = cmd.render_help().to_string();
        write_stdout_line(&help);
        std::process::exit(EXIT_OK);
    };

    if cli.no_smart_approve {
        std::env::set_var("MUSED_SMART_APPROVE", "0");
    }

    // Resolve the account before any command runs: --account wins over
    // MUSED_ACCOUNT, both are validated strictly, and an invalid name is
    // a clean error here instead of a silent fallback to another
    // account's credentials. The validated name is exported back into
    // the environment so every library path resolution agrees.
    let account = match &cli.account {
        Some(name) => validate_account_name(name),
        None => account_name_from_env(None),
    };
    match account {
        Ok(name) => std::env::set_var(ACCOUNT_ENV, name),
        Err(err) => {
            emit_error(&err.to_string(), "invalid_arguments", cli.json);
            std::process::exit(EXIT_ERROR);
        }
    }
    // Path resolution can still reject the account (a case-variant
    // folder already on disk would alias another account on a
    // case-insensitive filesystem); surface that as the same clean
    // error instead of a panic deep inside a command.
    if let Err(err) = try_resolve_paths(None) {
        emit_error(&err.to_string(), "invalid_arguments", cli.json);
        std::process::exit(EXIT_ERROR);
    }

    init_tracing(cli.verbose);

    let as_json = cli.json;
    let no_wake = cli.no_wake;
    // Windows defaults to a 1 MiB main-thread stack, which can overflow debug async futures.
    // Run the Tokio runtime and boxed CLI dispatch with an explicit 8 MiB stack on all platforms.
    const STACK_SIZE: usize = 8 * 1024 * 1024;
    let handle = std::thread::Builder::new()
        .name("mused-main".to_string())
        .stack_size(STACK_SIZE)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(STACK_SIZE)
                .build()
                .expect("failed to initialize Tokio runtime");
            rt.block_on(async move {
                match Box::pin(dispatch(command, as_json, no_wake)).await {
                    Ok(exit_code) => exit_code,
                    Err(err) => {
                        let err_code = match &err {
                            MusedError::Auth(_)
                            | MusedError::BrowserNotFound(_)
                            | MusedError::HeadlessEnvironment(_) => "auth_error",
                            MusedError::VMUnavailable(_) => "vm_unavailable",
                            MusedError::Validation(_) => "invalid_arguments",
                            _ => "runtime_error",
                        };
                        emit_error(&err.to_string(), err_code, as_json);
                        err.exit_code()
                    }
                }
            })
        })
        .expect("failed to spawn mused main thread");

    let code = handle.join().unwrap_or(EXIT_ERROR);
    std::process::exit(code);
}

async fn dispatch(command: Commands, as_json: bool, no_wake: bool) -> Result<i32, MusedError> {
    match command {
        Commands::Login(args) => cmd_login(args, as_json).await,
        Commands::Desktop { action } => match action {
            DesktopAction::Permissions {
                request,
                open_settings,
                wait,
            } => {
                let args = mused_acp::desktop::PermissionRequestArgs::from_cli_flags(
                    request,
                    open_settings,
                    wait,
                )?;
                let desktop = mused_acp::desktop::BuiltInDesktop::new(None);
                let mut report = desktop.evaluate_permissions(&args).await?;
                if report.os == "macos" {
                    let warning =
                        mused_acp::desktop::MACOS_CLI_HOST_ATTRIBUTION_WARNING.to_string();
                    if !report.warnings.contains(&warning) {
                        report.warnings.push(warning);
                    }
                }
                let payload = report.to_json_value();
                let text = report.format_markdown(true);
                emit(&payload, &text, as_json);
                Ok(EXIT_OK)
            }
        },
        Commands::Accounts => {
            let paths = resolve_paths(None);
            let accounts: Vec<Value> = list_accounts(&paths)
                .into_iter()
                .map(|a| {
                    json!({
                        "name": a.name,
                        "active": a.active,
                        "auth_present": a.auth_present,
                        "account_dir": a.account_dir.display().to_string(),
                    })
                })
                .collect();
            let val = json!({
                "ok": true,
                "active_account": paths.account,
                "accounts": accounts,
            });
            emit(&val, &format_accounts_text(&val), as_json);
            Ok(EXIT_OK)
        }
        Commands::Logout => {
            let res = logout(None)?;
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({"ok": true}));
            emit(&val, &format_logout_text(&val), as_json);
            Ok(EXIT_OK)
        }
        Commands::Doctor => {
            let client = MuseClient::new(None, false, Duration::from_secs(60));
            let mut res = client.status(true, true).await;
            client.close().await;
            // Report the validated env profile: an invalid
            // MUSED_MCP_PROFILE is an explicit doctor error, never a
            // silent fallback to "full" (that is only the lenient
            // embedder behaviour of McpProfile::from_env).
            let profile_invalid = match McpProfile::from_env_validated() {
                Ok(profile) => {
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("mcp_profile".to_string(), json!(profile.as_str()));
                    }
                    false
                }
                Err(err) => {
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("mcp_profile".to_string(), Value::Null);
                        obj.insert("mcp_profile_error".to_string(), json!(err));
                    }
                    true
                }
            };
            if let Some(obj) = res.as_object_mut() {
                obj.insert(
                    "smart_approve_enabled".to_string(),
                    json!(smart_approve_enabled()),
                );
            }
            emit(&res, &format_doctor_text(&res), as_json);

            if profile_invalid {
                return Ok(EXIT_ERROR);
            }
            if res.get("authenticated").and_then(|v| v.as_bool()) != Some(true) {
                return Ok(EXIT_AUTH);
            }
            if res.get("vm_status").and_then(|v| v.as_str()) == Some("sleeping") {
                return Ok(EXIT_VM_UNAVAILABLE);
            }
            if res.get("ok").and_then(|v| v.as_bool()) != Some(true) {
                return Ok(EXIT_ERROR);
            }
            Ok(EXIT_OK)
        }
        Commands::Usage => {
            let client = MuseClient::new(None, false, Duration::from_secs(60));
            let (usage_res, disk_opt) = tokio::join!(client.usage(), client.disk_info_if_awake());
            let info = usage_res?;
            client.close().await;
            let mut val = serde_json::to_value(&info).unwrap_or_else(|_| json!({}));
            if let (Some(obj), Some(disk)) = (val.as_object_mut(), disk_opt) {
                obj.insert(
                    "disk".to_string(),
                    serde_json::to_value(disk).unwrap_or(Value::Null),
                );
            }
            emit(&val, &format_usage_text(&val), as_json);
            Ok(EXIT_OK)
        }
        Commands::Activity {
            watch,
            interval,
            limit,
        } => {
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let sleep_dur = Duration::from_secs_f64(interval.max(2.0));
            let mut tick = 0usize;
            loop {
                let snap = client.activity(limit.max(1)).await?;
                let val = serde_json::to_value(&snap).unwrap_or_else(|_| json!({}));
                if !watch {
                    client.close().await;
                    emit(&val, &format_activity_text(&val), as_json);
                    return Ok(EXIT_OK);
                }
                if tick > 0 && !as_json {
                    write_stdout_line("\n---");
                }
                emit(&val, &format_activity_text(&val), as_json);
                tick += 1;
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {
                        client.close().await;
                        return Ok(EXIT_OK);
                    }
                    _ = tokio::time::sleep(sleep_dur) => {}
                }
            }
        }
        Commands::Wake { no_wait, timeout } => {
            let client = MuseClient::new(None, false, Duration::from_secs(60));
            let res = client
                .wake(!no_wait, Some(Duration::from_secs_f64(timeout.max(0.1))))
                .await?;
            client.close().await;
            emit(&res, &format_wake_text(&res), as_json);
            Ok(EXIT_OK)
        }
        Commands::Browser {
            task_id,
            takeover,
            release,
            takeover_id,
            stop,
            open,
        } => {
            let client = Arc::new(MuseClient::new(None, !no_wake, Duration::from_secs(60)));
            if stop {
                let res = client.browser_task_stop(&task_id).await?;
                client.close().await;
                emit(&res, &format!("Browser task {task_id} stopped."), as_json);
                return Ok(EXIT_OK);
            }
            if release {
                let mut tid = takeover_id;
                if tid.is_none() {
                    if let Ok(state) = client.browser_task_get(&task_id).await {
                        tid = state
                            .get("lease")
                            .and_then(|l| l.get("takeover_id"))
                            .and_then(|v| v.as_str())
                            .map(str::to_string);
                    }
                }
                let res = client
                    .browser_task_release(&task_id, tid.as_deref())
                    .await?;
                client.close().await;
                emit(
                    &res,
                    &format!("Handed browser control back to Muse for {task_id}."),
                    as_json,
                );
                return Ok(EXIT_OK);
            }
            if takeover {
                let _ = client.browser_task_present(&task_id, None).await;
                let res = client.browser_task_takeover(&task_id, None).await?;
                client.close().await;
                let tid = res
                    .get("lease")
                    .and_then(|l| l.get("takeover_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let txt = if tid.is_empty() {
                    format!("Took control of browser task {task_id}.")
                } else {
                    format!("Took control of browser task {task_id} (takeover_id: {tid}).")
                };
                emit(&res, &txt, as_json);
                return Ok(EXIT_OK);
            }

            let backend = Arc::new(MuseClientLiveBrowserBackend::new(Arc::clone(&client)));
            let server = LiveBrowserServer::start(backend).await?;
            let url = server.viewer_url(&task_id);
            let payload = json!({
                "ok": true,
                "task_id": task_id,
                "url": url,
                "listen": server.addr().to_string(),
            });
            emit(
                &payload,
                &format!(
                    "Muse VM Live Browser ready for {task_id}\nOpen in browser: {url}\nPress Ctrl-C to stop."
                ),
                as_json,
            );
            if open {
                open_url_in_system_browser(&url);
            }
            let _ = tokio::signal::ctrl_c().await;
            server.shutdown().await;
            client.close().await;
            Ok(EXIT_OK)
        }
        Commands::Update {
            check,
            force,
            canary,
            stable,
            target_version,
        } => {
            if canary && stable {
                return Err(MusedError::Validation(
                    "Cannot combine --canary and --stable.".into(),
                ));
            }
            let opts = mused_core::UpdateOptions {
                check_only: check,
                canary,
                target_version,
                force,
                github_token: std::env::var("GITHUB_TOKEN")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
                ..mused_core::UpdateOptions::default()
            };

            let progress_cb: Option<mused_core::ProgressCallback> = if !as_json && !check {
                let is_tty = io::stderr().is_terminal();
                let last_pct = Arc::new(AtomicI32::new(-1));
                Some(Arc::new(move |downloaded: u64, total: Option<u64>| {
                    let pct: u8 = match total {
                        Some(t) if t > 0 => ((downloaded.saturating_mul(100)) / t).min(100) as u8,
                        _ => 0,
                    };
                    let prev = last_pct.swap(pct as i32, Ordering::Relaxed);
                    if prev == pct as i32 {
                        return;
                    }
                    let line = render_ascii_progress_bar(pct, 24, Some("Downloading"));
                    let mut err = io::stderr();
                    if is_tty {
                        let suffix = if pct >= 100 { "\n" } else { "" };
                        let _ = write!(err, "\r{line}{suffix}");
                        let _ = err.flush();
                    } else if pct == 0 || pct == 100 {
                        let _ = writeln!(err, "{line}");
                    }
                }))
            } else {
                None
            };

            // Explicit-only updater invocation: never called from any other subcommand.
            let res = mused_core::run_update(opts, progress_cb).await?;
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({}));
            emit(&val, &format_update_text(&val), as_json);
            Ok(EXIT_OK)
        }
        Commands::Acp {
            mode,
            login,
            append_prompt,
        } => {
            if login {
                return cmd_login(
                    LoginArgs {
                        timeout: 300.0,
                        ..LoginArgs::default()
                    },
                    as_json,
                )
                .await;
            }
            let default_mode = mode
                .map(|m| m.as_str().to_string())
                .or_else(|| {
                    std::env::var("MUSED_DEFAULT_MODE")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                })
                .unwrap_or_else(|| "smart".to_string());
            let config = AcpServerConfig {
                default_mode,
                no_wake,
                append_prompt,
            };
            let client = Arc::new(MuseClient::new(None, !no_wake, Duration::from_secs(60)));
            run_acp_stdio(config, client).await?;
            Ok(EXIT_OK)
        }
        Commands::Mcp {
            transport,
            host,
            port,
            token,
            allow_unauthenticated,
            enable_raw,
            allow_any_path,
            profile,
        } => {
            let effective_profile = match profile {
                Some(p) => McpProfile::from(p),
                None => McpProfile::from_env_validated().map_err(MusedError::Validation)?,
            };
            let effective_token = token
                .or_else(|| std::env::var("MUSED_MCP_TOKEN").ok())
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
            let effective_raw = enable_raw || env_bool("MUSED_MCP_ENABLE_RAW", false, None);
            let effective_any_path =
                allow_any_path || env_bool("MUSED_MCP_ALLOW_ANY_PATH", false, None);
            let paths = resolve_paths(None);
            let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

            let config = McpServerConfig {
                transport: transport.into(),
                host,
                port,
                token: effective_token,
                allow_unauthenticated,
                enable_raw: effective_raw,
                allow_any_path: effective_any_path,
                profile: effective_profile,
                cwd,
                download_dir: paths.download_dir,
            };
            let client = Arc::new(MuseClient::new(None, !no_wake, Duration::from_secs(60)));
            serve_mcp(config, client).await?;
            Ok(EXIT_OK)
        }

        Commands::Serve {
            host,
            port,
            token,
            allow_unauthenticated,
            timeout,
        } => {
            let effective_token = token
                .or_else(|| std::env::var("MUSED_SERVE_TOKEN").ok())
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty());
            let paths = resolve_paths(None);
            let config = ServeConfig {
                host,
                port,
                token: effective_token,
                allow_unauthenticated,
                state_dir: paths.account_dir,
                timeout: Duration::from_secs_f64(timeout.max(1.0)),
            };
            let client = Arc::new(MuseClient::new(None, !no_wake, Duration::from_secs(60)));
            serve_openai(config, client).await?;
            Ok(EXIT_OK)
        }
        Commands::Threads(args) => {
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = match args.action {
                None => {
                    let items = client.threads(args.archived, args.limit).await?;
                    let val = Value::Array(items.clone());
                    emit(&val, &format_threads_text(&items), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::List { archived, limit }) => {
                    let items = client
                        .threads(archived || args.archived, limit.or(args.limit))
                        .await?;
                    let val = Value::Array(items.clone());
                    emit(&val, &format_threads_text(&items), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Create { title }) => {
                    let r = client.thread_create(title.as_deref()).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Rename { session_id, title }) => {
                    let r = client.thread_rename(&session_id, &title).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Pin { session_id }) => {
                    let r = client.thread_pin(&session_id, true).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Unpin { session_id }) => {
                    let r = client.thread_pin(&session_id, false).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Archive { session_id }) => {
                    let r = client.thread_archive(&session_id, true).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Unarchive { session_id }) => {
                    let r = client.thread_archive(&session_id, false).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                Some(ThreadsAction::Delete { session_id }) => {
                    let r = client.thread_delete(&session_id).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
            };
            client.close().await;
            res
        }
        Commands::Send {
            message,
            session_id,
            files,
            images,
            timeout,
            no_wait,
            no_download,
            download_dir,
        } => {
            if message.trim().is_empty() && files.is_empty() && images.is_empty() {
                return Err(MusedError::Validation(
                    "Provide a message or at least one --file / --image.".into(),
                ));
            }
            for f in &files {
                check_local_upload_file(f, "File")?;
            }
            for f in &images {
                check_local_upload_file(f, "Image")?;
            }
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let opts = SendOptions {
                session_id,
                files,
                images,
                timeout: Duration::from_secs_f64(timeout.max(0.0)),
                wait: !no_wait,
                download_media: !no_download,
                download_dir,
                ..SendOptions::default()
            };
            let res = client.send(&message, opts).await?;
            client.close().await;
            emit(&res, &format_send_text(&res), as_json);
            Ok(EXIT_OK)
        }
        Commands::History {
            session_id,
            thread_flag,
            limit,
        } => {
            let sid = thread_flag.or(session_id);
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let events = client.history(sid.as_deref(), limit).await?;
            client.close().await;
            let val = Value::Array(events.clone());
            emit(&val, &format_history_text(&events), as_json);
            Ok(EXIT_OK)
        }
        Commands::Memory { action } => {
            let Some(action) = action else {
                return Err(MusedError::Validation(
                    "Specify a memory action: 'mused memory search <query>' or 'mused memory get <path>'.".into(),
                ));
            };
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = match action {
                MemoryAction::Search { query, limit } => {
                    client.memory_search(&query, limit).await?
                }
                MemoryAction::Get {
                    path,
                    start_line,
                    end_line,
                } => client.memory_get(&path, start_line, end_line).await?,
            };
            client.close().await;
            emit(&res, &format_memory_text(&res), as_json);
            Ok(EXIT_OK)
        }
        Commands::Tasks { action } => {
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = match action.unwrap_or(TasksAction::List) {
                TasksAction::List => {
                    let r = client.tasks().await?;
                    emit(&r, &format_tasks_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                TasksAction::Runs { job_id, limit } => {
                    let r = client.task_runs(job_id.as_deref(), limit).await?;
                    emit(&r, &format_task_runs_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                TasksAction::Delete { job_id } => {
                    let r = client.task_delete(&job_id).await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
            };
            client.close().await;
            res
        }
        Commands::Permissions { action } => {
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = match action.unwrap_or(PermissionsAction::List) {
                PermissionsAction::List => {
                    let r = client.permissions_list().await?;
                    emit(&r, &format_permissions_text(&r, "rules"), as_json);
                    Ok(EXIT_OK)
                }
                PermissionsAction::Approvals { history } => {
                    let r = client.permissions_approvals(history).await?;
                    emit(&r, &format_permissions_text(&r, "approvals"), as_json);
                    Ok(EXIT_OK)
                }
                PermissionsAction::Approve {
                    approval_id,
                    decision,
                    decision_flag,
                    scope,
                    note,
                } => {
                    // Scope gate first, before any gateway call: only
                    // once is accepted, for every tier (red/unknown
                    // included). Session/always/domain is rejected
                    // explicitly, never silently downgraded — a standing
                    // decision could cover future red requests.
                    let requested = decision_flag.or(decision);
                    let (gateway_decision, gateway_scope) =
                        normalize_permissions_decision(requested.as_deref(), scope.as_deref())
                            .map_err(MusedError::Validation)?;
                    // Tier from the pending lookup for the audit log;
                    // not found / lookup failed = unknown.
                    let (info, assessment) =
                        cli_manual_approval_assessment(&client, &approval_id).await;
                    let r = client
                        .permissions_decide(
                            &approval_id,
                            gateway_decision,
                            gateway_scope,
                            note.as_deref(),
                        )
                        .await?;
                    // Same approvals.log as auto-approvals, marked manual.
                    let manual = Assessment {
                        tier: assessment.tier,
                        reason: format!(
                            "manual CLI permissions approve decision={} scope={}; {}",
                            gateway_decision,
                            gateway_scope.unwrap_or("once"),
                            assessment.reason
                        ),
                    };
                    let mut logged_info = info;
                    logged_info.description = format!("manual: {}", logged_info.description);
                    log_auto_approval(&client.paths.approvals_log_dir, &logged_info, &manual);
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                PermissionsAction::Revoke {
                    rule_id,
                    rule_id_flag,
                    domain,
                } => {
                    let rid = rule_id_flag.or(rule_id);
                    if rid.is_none() && domain.is_none() {
                        return Err(MusedError::Validation(
                            "Specify a rule ID or --domain to revoke.".into(),
                        ));
                    }
                    let r = client
                        .permissions_revoke(rid.as_deref(), domain.as_deref())
                        .await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
                PermissionsAction::Reset => {
                    let r = client.permissions_reset().await?;
                    emit(&r, &format_generic_text(&r), as_json);
                    Ok(EXIT_OK)
                }
            };
            client.close().await;
            res
        }
        Commands::Files { path } => {
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = client.files(&path).await?;
            client.close().await;
            emit(&res, &format_files_text(&res), as_json);
            Ok(EXIT_OK)
        }
        Commands::Upload {
            local_path,
            remote_path,
            no_overwrite,
        } => {
            check_local_upload_file(&local_path, "Upload path")?;
            if let Some(remote) = remote_path.as_deref() {
                check_transfer_secret(std::path::Path::new(remote), "Remote path")?;
            }
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = client
                .upload(&local_path, remote_path.as_deref(), !no_overwrite)
                .await?;
            client.close().await;
            emit(&res, &format_transfer_text(&res, "upload"), as_json);
            Ok(EXIT_OK)
        }
        Commands::Download {
            remote_path,
            dest_path,
            output,
        } => {
            let dest = output.or(dest_path);
            check_transfer_secret(std::path::Path::new(&remote_path), "Remote path")?;
            if let Some(d) = dest.as_deref() {
                check_transfer_secret(d, "Destination path")?;
            }
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = client.download(&remote_path, dest.as_deref(), None).await?;
            client.close().await;
            emit(&res, &format_transfer_text(&res, "download"), as_json);
            Ok(EXIT_OK)
        }
        Commands::Config {
            model,
            thought_level,
        } => {
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let res = if model.is_some() || thought_level.is_some() {
                client
                    .config_update(model.as_deref(), thought_level.as_deref(), None)
                    .await?
            } else {
                client.config_get().await?
            };
            client.close().await;
            emit(&res, &format_config_text(&res), as_json);
            Ok(EXIT_OK)
        }
        Commands::Skills(args) => {
            let cwd = std::env::current_dir().ok();
            match args.action {
                None => {
                    let skills =
                        discover_local_skills_with_extras(cwd.as_deref(), &args.extra_dirs, None);
                    let payload = json!({
                        "skills": skills.iter().map(|s| json!({
                            "name": s.name,
                            "path": s.path.display().to_string(),
                        })).collect::<Vec<_>>()
                    });
                    emit(&payload, &format_skills_text(&payload), as_json);
                    Ok(EXIT_OK)
                }
                Some(SkillsAction::List { extra_dirs }) => {
                    let mut all_dirs = args.extra_dirs;
                    all_dirs.extend(extra_dirs);
                    let skills = discover_local_skills_with_extras(cwd.as_deref(), &all_dirs, None);
                    let payload = json!({
                        "skills": skills.iter().map(|s| json!({
                            "name": s.name,
                            "path": s.path.display().to_string(),
                        })).collect::<Vec<_>>()
                    });
                    emit(&payload, &format_skills_text(&payload), as_json);
                    Ok(EXIT_OK)
                }
                Some(SkillsAction::Sync { names, .. }) => {
                    let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
                    let gw = client.gateway(None, None).await?;
                    let wanted = if names.is_empty() {
                        None
                    } else {
                        Some(names.as_slice())
                    };
                    let res = sync_skills_to_vm(&gw, cwd.as_deref(), wanted, None).await?;
                    client.close().await;
                    emit(&res, &format_skills_text(&res), as_json);
                    Ok(if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(true) {
                        EXIT_OK
                    } else {
                        EXIT_ERROR
                    })
                }
            }
        }
        Commands::PushCwd {
            directory,
            remote_root,
            force,
            max_mb,
            dry_run,
        } => {
            let target_dir = match directory {
                Some(d) => d,
                None => std::env::current_dir()?,
            };
            let max_bytes = max_mb.map(|mb| (mb.max(0.0) * 1024.0 * 1024.0) as u64);

            if dry_run {
                let resolved = target_dir.canonicalize().map_err(|e| {
                    MusedError::Validation(format!(
                        "directory not found {}: {e}",
                        target_dir.display()
                    ))
                })?;
                if !is_syncable_project_dir(&resolved, None) {
                    return Err(MusedError::Validation(format!(
                        "directory is not a syncable project workspace: {}",
                        resolved.display()
                    )));
                }
                let cap = max_bytes.unwrap_or_else(|| get_auto_push_max_bytes(None));
                let scanned = scan_workspace_files(&resolved, cap, cap)?;
                let total_bytes: u64 = scanned.iter().map(|f| f.size).sum();
                let preview = json!({
                    "ok": true,
                    "dry_run": true,
                    "cwd": resolved.display().to_string(),
                    "total_files": scanned.len(),
                    "total_bytes": total_bytes,
                    "files": scanned.iter().map(|f| json!({
                        "path": f.path,
                        "size": f.size,
                    })).collect::<Vec<_>>()
                });
                emit(&preview, &format_push_cwd_dry_run_text(&preview), as_json);
                return Ok(EXIT_OK);
            }

            let paths = resolve_paths(None);
            let store = WorkspaceStateStore::new(paths.workspaces_file);
            let client = MuseClient::new(None, !no_wake, Duration::from_secs(60));
            let gw = client.gateway(None, None).await?;
            let res = push_cwd_to_vm(
                &gw,
                &target_dir,
                Some(&store),
                remote_root.as_deref(),
                max_bytes,
                force,
                None,
            )
            .await?;
            client.close().await;
            emit(&res, &format_push_cwd_text(&res), as_json);
            Ok(if res.get("ok").and_then(|v| v.as_bool()).unwrap_or(true) {
                EXIT_OK
            } else {
                EXIT_ERROR
            })
        }
    }
}

async fn cmd_login(args: LoginArgs, as_json: bool) -> Result<i32, MusedError> {
    let verify = !args.no_verify;

    if let Some(path) = args.from_file {
        let raw = fs::read_to_string(&path)?;
        let res = login_manual(&raw, verify, None).await?;
        let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({"ok": true}));
        emit(&val, &format_login_text(&val), as_json);
        return Ok(EXIT_OK);
    }

    if args.manual || args.stdin {
        if args.manual && !args.stdin && io::stdin().is_terminal() {
            eprintln!(
                "Warning: cookies pasted into an interactive terminal may remain visible in your terminal scrollback. To avoid that, use 'mused login --from-file <path>' or pipe cookies to 'mused login --stdin'."
            );
            eprintln!(
                "Paste a Muse Cookie header, Copy as cURL, Netscape cookies.txt, or JSON cookie export, then press Ctrl-D (Ctrl-Z on Windows):"
            );
        }
        let mut raw = String::new();
        io::stdin().read_to_string(&mut raw)?;
        let res = login_manual(&raw, verify, None).await?;
        let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({"ok": true}));
        emit(&val, &format_login_text(&val), as_json);
        return Ok(EXIT_OK);
    }

    let on_status: Option<mused_core::auth::StatusCallback> = if as_json {
        None
    } else {
        Some(Arc::new(|msg: &str| {
            eprintln!("{msg}");
        }))
    };

    let opts = CdpLoginOptions {
        browser_path: args.browser,
        cdp_url: args.cdp_url,
        attach_existing: !args.no_attach,
        timeout: Duration::from_secs_f64(args.timeout.max(1.0)),
        verify,
        env: None,
        on_status,
        base_url_override: None,
    };

    match login_via_cdp(opts).await {
        Ok(res) => {
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({"ok": true}));
            emit(&val, &format_login_text(&val), as_json);
            Ok(EXIT_OK)
        }
        Err(err @ (MusedError::HeadlessEnvironment(_) | MusedError::BrowserNotFound(_))) => {
            if !as_json && io::stdin().is_terminal() {
                eprintln!("{err}");
                eprintln!(
                    "Falling back to manual cookie import. Paste a Cookie header, Copy as cURL, Netscape cookies.txt, or JSON cookie export, then press Ctrl-D (or leave empty to cancel):"
                );
                let mut raw = String::new();
                io::stdin().read_to_string(&mut raw)?;
                if !raw.trim().is_empty() {
                    let res = login_manual(&raw, verify, None).await?;
                    let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({"ok": true}));
                    emit(&val, &format_login_text(&val), as_json);
                    return Ok(EXIT_OK);
                }
            }
            Err(MusedError::Auth(format!(
                "{err} Run 'mused login --manual', 'mused login --from-file <path>', or pipe cookies to 'mused login --stdin'."
            )))
        }
        Err(other) => Err(other),
    }
}

/// Why broader-than-once scope is never accepted by
/// `mused permissions approve` (same gate as MCP `muse_approve`).
const CLI_BROADER_SCOPE_ERROR: &str = "scope \"session\"/\"always\"/\"domain\" is not allowed \
    via `mused permissions approve`: a standing decision could silently cover future \
    requests, including red ones the classifier would never prompt for (the gateway's \
    session-scope semantics are unproven, and a domain can later serve red requests). \
    Use allow_once/reject_once (scope once) instead. The broader scope was rejected, \
    not downgraded.";

/// Normalise a CLI `permissions approve` decision/scope onto gateway
/// vocabulary, enforcing the once-only gate for every tier. Broader
/// scopes are parsed only so they can be rejected with the explicit
/// error above, before any gateway call.
fn normalize_permissions_decision(
    decision: Option<&str>,
    scope: Option<&str>,
) -> Result<(&'static str, Option<&'static str>), String> {
    let decision = decision
        .map(|d| d.trim().to_ascii_lowercase())
        .unwrap_or_else(|| "allow_once".to_string());
    let scope = scope.map(|s| s.trim().to_ascii_lowercase());
    let broader = matches!(
        decision.as_str(),
        "allow_session" | "allow_always" | "reject_always" | "deny_always"
    ) || matches!(
        scope.as_deref(),
        Some("session" | "always" | "domain" | "allow_session" | "allow_always" | "reject_always")
    );
    if broader {
        return Err(CLI_BROADER_SCOPE_ERROR.to_string());
    }
    match (decision.as_str(), scope.as_deref()) {
        ("allow" | "allow_once", None | Some("once" | "allow_once")) => Ok(("allow_once", None)),
        ("deny" | "reject" | "reject_once" | "deny_once", None | Some("once" | "reject_once")) => {
            Ok(("reject_once", None))
        }
        _ => Err(format!(
            "Invalid decision/scope: decision={decision:?} scope={scope:?}. \
             Use allow_once or reject_once with scope once only; \
             session/always/domain scope is never accepted."
        )),
    }
}

/// Approval items from a gateway payload (array root, or an object
/// wrapping lists under known keys). All list keys are merged, like
/// the MCP/ACP extraction: first-list-wins could hide a divergent
/// pending copy of the same id under another key (verifier-final B1).
/// Copies are kept separate here; the caller classifies every copy
/// of the decided id and keeps the worst tier.
fn cli_approval_items(payload: &Value) -> Vec<Value> {
    if let Some(arr) = payload.as_array() {
        return arr.iter().filter(|i| i.is_object()).cloned().collect();
    }
    let mut out = Vec::new();
    if let Some(obj) = payload.as_object() {
        for key in [
            "approvals",
            "pending",
            "items",
            "history",
            "decisions",
            "results",
            "data",
        ] {
            if let Some(arr) = obj.get(key).and_then(|v| v.as_array()) {
                out.extend(arr.iter().filter(|i| i.is_object()).cloned());
            }
        }
    }
    out
}

/// First non-empty string field among `keys`, searching the item and its
/// nested detail/request/metadata containers (trace may be a JSON string).
fn cli_approval_field(item: &Value, keys: &[&str]) -> Option<String> {
    fn pick(obj: &Value, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|k| {
            obj.get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
    }
    if let Some(v) = pick(item, keys) {
        return Some(v);
    }
    for container in ["details", "request", "approval", "metadata"] {
        if let Some(nested) = item.get(container).filter(|v| v.is_object()) {
            if let Some(v) = pick(nested, keys) {
                return Some(v);
            }
        }
    }
    if let Some(trace) = item.get("runtime_request_trace") {
        let parsed;
        let trace_obj = if trace.is_object() {
            Some(trace)
        } else if let Some(s) = trace.as_str() {
            parsed = serde_json::from_str::<Value>(s).ok();
            parsed.as_ref().filter(|v| v.is_object())
        } else {
            None
        };
        if let Some(obj) = trace_obj {
            if let Some(v) = pick(obj, keys) {
                return Some(v);
            }
        }
    }
    None
}

/// Classifier input from a pending Sentinel approval item (egress).
fn cli_approval_info(item: &Value) -> ApprovalInfo {
    let method = cli_approval_field(item, &["method", "http_method"]);
    let domain = cli_approval_field(item, &["domain", "host", "target"]);
    let url = cli_approval_field(item, &["url", "uri"]).or_else(|| domain.clone());
    let description = cli_approval_field(
        item,
        &["description", "title", "reason", "summary", "message"],
    )
    .unwrap_or_else(|| {
        let target = url.as_deref().unwrap_or("network request");
        match method.as_deref() {
            Some(m) => format!("egress {m} {target}"),
            None => format!("egress {target}"),
        }
    });
    let mut info = ApprovalInfo::new(ApprovalAction::Egress, description);
    info.tool_name = cli_approval_field(item, &["tool_name", "tool"]);
    info.command = cli_approval_field(item, &["command", "cmd"]);
    info.path = cli_approval_field(item, &["path", "file_path"]);
    info.url = url;
    info.method = method;
    info
}

/// Worst-tier assessment over every copy of `approval_id` in the
/// payload, across every list key: a benign duplicate must not
/// relabel a divergent red copy in the decision log
/// (verifier-final B1).
fn cli_worst_approval_assessment(
    payload: &Value,
    approval_id: &str,
) -> Option<(ApprovalInfo, Assessment)> {
    let rank = |tier: Tier| match tier {
        Tier::Green => 0,
        Tier::Yellow => 1,
        Tier::Unknown => 2,
        Tier::Red => 3,
    };
    let mut worst: Option<(ApprovalInfo, Assessment)> = None;
    for item in cli_approval_items(payload).into_iter().filter(|item| {
        ["approval_id", "id"].iter().any(|key| {
            item.get(*key).is_some_and(|v| {
                v.as_str().map(str::trim).is_some_and(|s| s == approval_id) || *v == approval_id
            })
        })
    }) {
        let info = cli_approval_info(&item);
        let assessment = classify(&info);
        if worst
            .as_ref()
            .is_none_or(|(_, current)| rank(assessment.tier) > rank(current.tier))
        {
            worst = Some((info, assessment));
        }
    }
    worst
}

/// Tier assessment for a manual CLI decision, from the pending list.
/// Approval not found or lookup failed = unknown tier (the once-only
/// decision still proceeds as an explicit human action, logged as such).
async fn cli_manual_approval_assessment(
    client: &MuseClient,
    approval_id: &str,
) -> (ApprovalInfo, Assessment) {
    let unknown = |reason: &str| {
        (
            ApprovalInfo::new(
                ApprovalAction::Egress,
                format!("manual CLI permissions approve for approval {approval_id} ({reason})"),
            ),
            Assessment {
                tier: Tier::Unknown,
                reason: reason.to_string(),
            },
        )
    };
    match client.permissions_approvals(false).await {
        Ok(payload) => match cli_worst_approval_assessment(&payload, approval_id) {
            Some(found) => found,
            None => unknown("approval not found in pending list at decision time"),
        },
        Err(_) => unknown("pending lookup failed before manual decision"),
    }
}

fn open_url_in_system_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permissions_decision_once_only_gate() {
        // Default and explicit once, allow and deny.
        assert_eq!(
            normalize_permissions_decision(None, None),
            Ok(("allow_once", None))
        );
        assert_eq!(
            normalize_permissions_decision(Some("allow_once"), Some("once")),
            Ok(("allow_once", None))
        );
        assert_eq!(
            normalize_permissions_decision(Some("allow"), None),
            Ok(("allow_once", None))
        );
        assert_eq!(
            normalize_permissions_decision(Some("reject_once"), None),
            Ok(("reject_once", None))
        );
        assert_eq!(
            normalize_permissions_decision(Some("deny"), Some("once")),
            Ok(("reject_once", None))
        );
        // Session/always/domain rejected explicitly in every spelling,
        // allow and deny alike — never downgraded to once.
        for (decision, scope) in [
            (Some("allow_always"), Some("domain")),
            (Some("allow_always"), None),
            (Some("allow"), Some("always")),
            (Some("allow"), Some("domain")),
            (Some("allow_session"), None),
            (Some("allow"), Some("session")),
            (Some("reject_always"), None),
            (Some("deny"), Some("domain")),
            (Some("deny"), Some("session")),
        ] {
            let err = normalize_permissions_decision(decision, scope)
                .expect_err("broader scope must be rejected");
            assert!(err.contains("not allowed"), "{err}");
            assert!(err.contains("not downgraded"), "{err}");
        }
        // Unknown values are an explicit argument error.
        assert!(normalize_permissions_decision(Some("maybe"), None).is_err());
        assert!(normalize_permissions_decision(Some("allow"), Some("forever")).is_err());
    }

    #[test]
    fn cli_approval_info_classifies_pending_item() {
        let payload = json!({
            "approvals": [{
                "approval_id": "a1", "status": "pending",
                "details": { "method": "GET", "url": "https://example.com/x" }
            }]
        });
        let items = cli_approval_items(&payload);
        assert_eq!(items.len(), 1);
        let info = cli_approval_info(&items[0]);
        assert_eq!(info.method.as_deref(), Some("GET"));
        assert_eq!(info.url.as_deref(), Some("https://example.com/x"));
    }

    #[test]
    fn cli_manual_assessment_keeps_worst_divergent_copy() {
        // Verifier-final B1 on the CLI manual path: benign copy in
        // `approvals`, red copy of the same id in `pending` — the
        // logged tier must be the red copy's, not the first found.
        let payload = json!({
            "approvals": [{
                "approval_id": "a1", "status": "pending", "method": "GET",
                "url": "https://example.com/"
            }],
            "pending": [{
                "approval_id": "a1", "status": "pending", "method": "POST",
                "url": "https://discord.com/api/channels/1/messages"
            }]
        });
        let (info, assessment) = cli_worst_approval_assessment(&payload, "a1").expect("a1 found");
        assert_eq!(assessment.tier, Tier::Red, "{}", assessment.reason);
        assert_eq!(info.method.as_deref(), Some("POST"));
        assert!(cli_worst_approval_assessment(&payload, "nope").is_none());
    }
}
