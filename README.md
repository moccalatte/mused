# mused

[![CI](https://github.com/moccalatte/mused/actions/workflows/ci.yml/badge.svg)](https://github.com/moccalatte/mused/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/rust-1.85%2B-orange.svg)](https://www.rust-lang.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](https://github.com/moccalatte/mused/blob/main/LICENSE)
[![Latest Release](https://img.shields.io/github/v/release/moccalatte/mused)](https://github.com/moccalatte/mused/releases/latest)

**Unofficial muse ACP & MCP Server for personal Muse (muse.ai) cloud agents.**

This repository is the `moccalatte/mused` fork of the upstream
[yodeput/mused](https://github.com/yodeput/mused) project (MIT). Releases,
installers, and the built-in updater point at this fork; see
[This fork](#this-fork-moccalattemused) for what differs.

> **Unofficial:** `mused` is an independent open-source project and is not affiliated with, endorsed by, or officially supported by Meta AI or `muse.ai`. It uses Muse's unversioned web protocol with your own authenticated session cookies, which may violate terms of service and result in account restriction or banning. Use at your own risk.

## This fork (moccalatte/mused)

Differences from upstream, all aimed at delegating work to Muse with fewer
permission prompts without going allow-all:

- **Smart auto-approve (default ON, tiered).** The new default ACP mode is
  `smart`. The classifier is a **string-matching heuristic, not a sandbox
  and not proof of safety**. It is fail-closed by default: anything not
  proven to match the narrow green allowlist prompts as Unknown, and
  recognized danger patterns classify red/yellow. Each permission request
  is classified into a tier:
  - **Green** — auto-approved: allowlisted reads (only explicit
    read families proven non-secret; cloud/infra CLI reads such as
    `aws`/`az`/`gcloud` are **not** green in general — other
    `describe`/`list`/`show`-style commands prompt), web research/GET, creating
    or editing working files in the workspace, media generation,
    tests/builds/lint, `git status`/`diff`/`log`, `git add <named paths>`,
    `git commit`.
  - **Yellow** — auto-approved in the same supervising session and
    recorded (see logging below): package installs, non-security config
    changes, `git push` commands the classifier recognizes as non-force
    (a recognized pattern, not a guarantee about the push), downloads,
    ordinary POSTs, create/update MCP tools, desktop screenshots,
    writing build/test entry points
    (`package.json`, `Makefile`, `build.rs`, scripts), and patches that
    rename/copy a file (a patch that deletes a file is red, below). Yellow
    is **not** a workspace-scope guarantee for shell commands or network
    egress: the
    gate does not confine where a yellow command or POST may reach. The
    actual scope mechanisms are `cwd` confinement for the local file
    tools, session attribution in the approval watcher, and the log.
  - **Red** — **never auto-approved at the gate, in any mode** (including
    `full_auto`, remembered allows, and read-only hints), for the patterns
    the classifier recognizes: checkout/payment/purchase/transfer,
    opening or sending credentials or secrets (`.env`, `*.pem`, `*.key`,
    `id_rsa*`, cookies, `auth.json`, `.ssh`/`.aws`/`.gnupg`,
    passwords/tokens/API keys), recognized permanent-deletion or
    force-push patterns (`rm -rf`, `drop`, format, force-push spellings
    the classifier knows — not a guarantee that every destructive form
    is caught as red; unrecognized forms fall to Unknown and prompt),
    sending messages/posts/email to third parties,
    `sudo`/`chmod`/`chown`, permission/security/account changes, `curl|sh`,
    clipboard reads, a patch that deletes a file, a content-reading glob
    that can expand to a secret file (or a bare `*` dump), and a dangerous
    environment assignment (loader/pager/startup-hook hijack).
  - **Unknown/ambiguous** — the fail-closed default for anything not
    proven to match the narrow green allowlist (or a recognized
    yellow/red pattern): prompts a human; unknown is
    not auto-approved in any mode. Examples: `git add .`/`-A`/`--all`
    (can sweep in secret files), archiving a whole directory tree
    (`.`/`~`/`/`/`..`), uploading an archive, and an environment
    assignment whose name is not on the safe allowlist.
  - **Explicit exception — project code execution:** tests, builds, and
    installs run the project's own code, and smart mode trusts workspace
    code. The tier judges the direct action (`cargo test`, `npm test`,
    install), not the contents of the script/test/build it executes, so
    code inside a test or build script can have effects that would be red
    if requested directly. "Red never auto" is a property of the gate,
    not a guarantee about those downstream effects. Writing
    `package.json`/`Makefile`/`build.rs`/scripts is yellow and recorded.
  - **One-shot egress allows only:** there is no always/domain/session
    allow scope on any decide path, including the CLI and `muse_raw`.
    ACP egress options are `allow_once`/`reject_once` only, slash
    `/approve` offers no session allow, MCP `muse_approve` accepts scope
    `once` only, `mused permissions approve` accepts once only (and logs
    the manual decision), and `muse_raw` is blocked from the
    `egress.approval.decide` route. Every tier, red/unknown included, can
    only be allowed manually, once. Two limits: the raw block covers only
    the decide route — `egress.permissions.revoke`/`reset` through an
    enabled `muse_raw` are not blocked — and slash `/approve` still
    offers `reject_always`, a standing reject, which is not an allow.
  - Kill switch: `MUSED_SMART_APPROVE=0` (also `false`/`off`/`no`) or
    `--no-smart-approve` stops
    smart approval, remembered-allow auto-approval, and the read-only
    bypass in every mode (a remembered deny stays fail-closed). It does
    **not** switch off the `auto_edits`/`full_auto` modes themselves:
    confined green/yellow actions those modes auto-approve still
    auto-approve with the kill switch on (red/unknown still prompt).
    Use `ask` mode to prompt for everything. Auto-approvals (smart,
    `auto_edits`, `full_auto`, remembered, and read-only bypass) and
    manual `muse_approve`/CLI decisions are recorded as JSONL in
    `approvals.log` in the config directory (mode `0600` on Unix; a
    symlink at that path is followed). Logging is
    best-effort: a failed log write does not block the approval, so the
    log is not an absolute record. Summaries are pattern-redacted, but
    that is not a guarantee that a short plain secret in a command or
    URL is removed — treat the log as sensitive. `mused doctor` and the
    ACP `/status` command show whether smart approve is on or off and
    which profile is active.
- **MCP delegate profile.** `mused mcp --profile delegate` (or
  `MUSED_MCP_PROFILE=delegate`) exposes only the 11 core delegation tools:
  `muse_status`, `muse_send`, `muse_wait_reply`, `muse_history`,
  `muse_threads`, `muse_thread_create`, `muse_files`, `muse_upload`,
  `muse_download`, `muse_approvals`, `muse_approve`. The default profile is
  `full` (all 27 tools). Tools outside the active profile are not listed
  and cannot be called. The profile is a tool subset, **not a sandbox**:
  the tools it does expose keep their full effect.
- **Approval tools.** `muse_approvals` lists pending Muse permission
  requests; `muse_approve` decides one explicitly (`allow`/`deny`) — a
  manual decision by the supervising agent/human, logged with its tier,
  scope `once` only at every tier (no session/always/domain allow scope;
  broader scope is rejected, not downgraded). While
  `muse_send`/`muse_wait_reply` wait, the watcher is fail-closed: it
  auto-approves only green/yellow approvals where **every** session id
  in the approval metadata equals the session being sent to / waited on
  (all-match, not any-match). Approvals that are unscoped, mixed- or
  foreign-session, or from an unknown session are only reported as
  pending, as are red/unknown ones. Approvals already pending at the
  watcher's first poll (baseline) are reported marked `preexisting` and
  are never auto-approved, even if they are green/yellow and ours.
  An approval carrying a `root_agent_id` is likewise never auto-approved
  by the watcher, on either the MCP or ACP path (fail-closed: it is only
  reported as pending, and can still be approved manually).
  Watcher auto-approve is not yet live-proven; the attribution rules
  above are covered by tests, and a real approval has not yet been
  triggered through it live.
- **Desktop tools default OFF.** The 19 built-in `desktop.*` computer-use
  tools are not exposed unless `MUSED_DESKTOP_TOOLS=1` is set.
- **Secret-path denylist.** Local file read/list/glob/grep tools and MCP
  upload/download refuse secret paths (`.env`, `*.pem`, `*.key`, `id_rsa*`,
  cookie/auth files, `.ssh`/`.aws`/`.gnupg`, and similar) unless
  `MUSED_ALLOW_SECRET_READ=1` is set explicitly. Workspace sync
  (`/push-cwd`) and skill sync apply the same denylist: secret files are
  skipped, only their count is reported, and their names are not sent.
  The denylist matches names/paths only — it does not inspect inodes or
  archive contents, so a hardlink with an innocuous name pointing at a
  secret file, or an archive that contains a secret file, is **not**
  caught and can be read, synced, uploaded, or downloaded.
- **MCP HTTP DNS-rebinding guard.** HTTP/SSE requests with a non-loopback
  `Host` header, or a present non-loopback `Origin` header, are rejected
  with `403`. A request with no `Host` header is accepted (non-browser
  clients; browsers always send `Host`), as is one with no `Origin`.
  Non-loopback binds still require a Bearer token.
- **Fork releases.** `mused update` and both installers download from
  `moccalatte/mused` releases (SHA-256 verified as before). There is no
  environment override for the update repository; the installers keep the
  existing `MUSED_GITHUB_API_URL` / `MUSED_RELEASES_BASE_URL` base-URL
  overrides.
- **Media.** Media generation is classified green, and generation/download
  paths exist, but live generation (image or video) is not yet proven:
  availability depends on the Muse account and region (video in
  particular), so generation is not guaranteed to succeed.

### Known limitations

- The tier classifier is a string-matching heuristic, not a sandbox and
  not proof of safety. New spellings or commands can slip past a pattern
  or be overblocked; the mitigation is that anything not proven to match
  the narrow green allowlist prompts as Unknown — that is a mitigation,
  not a guarantee.
- Tests, builds, and installs run the project's own code: smart mode
  trusts workspace code, and the tier judges the direct action, not the
  contents of the script/test/build it executes.
- The secret denylist matches names/paths only: a hardlink with an
  innocuous name pointing at a secret file, or an archive containing a
  secret file, is not caught.
- The approvals log is best-effort and pattern-redacted (redaction is
  not a guarantee), mode `0600` on Unix, and a symlink at the log path
  is followed.
- The delegate profile is a tool subset, not a sandbox.
- The HTTP Host/Origin guard accepts a request with no `Host` header.
- Watcher auto-approve live, live media generation (image/video), and
  the real T3 Code UI are not yet live-proven.
- Multi-account support does not exist yet.

## Install

`mused` ships as a single native static/standalone executable with zero Python, `uv`, or Node.js runtime dependencies (Linux `x86_64`/`aarch64`, macOS Apple Silicon/Intel, and Windows `x86_64`). Both installers display the unofficial Meta AI / Muse disclaimer and ask you to agree before installing (pass `--yes` / `-Yes` or set `MUSED_ACCEPT_DISCLAIMER=1` for non-interactive use).

**Linux / macOS:**

```sh
curl -fsSL https://raw.githubusercontent.com/moccalatte/mused/main/install.sh | sh
```

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/moccalatte/mused/main/install.ps1 | iex
```

**Build from source (Rust 1.85+):**

```sh
git clone https://github.com/moccalatte/mused.git
cd mused
cargo build --release --bin mused
install -m 0755 target/release/mused ~/.local/bin/mused
```

**Update (explicit only, no background checks):**

```sh
mused update             # latest GitHub Release (SHA-256 verified)
mused update --check     # check without installing
mused update --canary    # track canary release (--version v0.2.0 for a pinned release)
```

Existing `0.1.x` users can upgrade to `v0.2.0` seamlessly via either `mused update` or re-running `install.sh` / `install.ps1` with zero re-login required.

## Quick Start

```sh
# 1. Sign in via your already-running browser (remote debugging enabled: opens https://muse.ai/
#    in a new tab) or falls back to launching an isolated Chrome/Chromium/Brave/Edge window
mused login
mused login --cdp-url http://127.0.0.1:9222   # attach to a specific local DevTools port

# Or import cookies manually (SSH, headless, Firefox, Safari)
mused login --manual            # paste Cookie header, Copy as cURL, Netscape, or JSON
mused login --from-file jar.txt

# 2. Check auth, VM health, and quota usage
mused doctor
mused usage
```

## CLI Commands

Every command prints plain text (no TUI/ANSI) and accepts `--json`, `--verbose`, and `--no-wake`.

| Command | Description |
| :--- | :--- |
| `mused login` / `logout` | Sign in (browser CDP or `--manual`) or clear saved session |
| `mused doctor` / `usage` / `wake` | Check health, inspect plan/quota usage, or wake sleeping VM |
| `mused update` | Check for or install updates (`--check`, `--force`, `--canary`, `--version`) |
| `mused threads` / `send` / `history` | Manage Muse threads, send prompts/files, and read history |
| `mused memory` / `tasks` / `permissions` | Search memory, inspect scheduled tasks, or manage Sentinel egress rules |
| `mused files` / `upload` / `download` | Browse and transfer files with the Muse VM workspace |
| `mused browser <task_id>` | Open the live VM browser viewer with Take Control / Give Back Control (`--open`, `--takeover`, `--release`, `--stop`) |
| `mused config` / `skills` / `push-cwd` | Set model/effort, sync local `SKILL.md` skills, or delta-sync a project |
| `mused acp` / `mcp` | Run the ACP v1 server or MCP server |

Run `mused` or `mused <command> --help` for full options. Exit codes: `0` ok, `1` error, `2` auth required, `5` VM sleeping.

## ACP Setup (`mused acp`)

Works with **Zed**, **T3 Code**, **JetBrains**, **Neovim**, and any ACP v1 client. Always pass `acp` as an argument. (Compatibility is at the ACP protocol level; the T3 Code UI in particular is not yet live-tested with this fork.)

**Zed (`~/.config/zed/settings.json`):**

```json
{
  "agent_servers": {
    "Muse": {
      "command": "mused",
      "args": ["acp"],
      "env": { "MUSED_DEFAULT_MODE": "smart" }
    }
  }
}
```

**T3 Code / JetBrains / Neovim:** configure command `mused` with args `["acp"]` (optional: `["acp", "--append-prompt", "/path/to/instructions.md"]`).

### Permission Modes & Safety Rails

- **Modes** (`--mode` / `MUSED_DEFAULT_MODE`):
  - `smart` *(default)*: tiered smart auto-approve (see [This fork](#this-fork-moccalattemused)) — a fail-closed string-matching heuristic (not a sandbox): green/yellow actions auto-approve and are recorded (best-effort log); red and unknown actions always prompt at the gate. `MUSED_SMART_APPROVE=0` / `--no-smart-approve` stops smart approval, remembered-allow auto-approval, and the read-only bypass in every mode. Note: an unrecognized `MUSED_DEFAULT_MODE` value fails closed to `ask` (see SECURITY.md).
  - `ask`: prompts before workspace sync, local file edits/deletes/moves/patches, local shell execution, local MCP calls, and Muse egress approvals.
  - `auto_edits`: auto-approves workspace sync and confined local file edits/patches; still prompts for shell commands, local MCP tools, and Muse egress. The kill switch does not disable this mode itself.
  - `full_auto`: auto-approves confined local actions, but recognized red-tier patterns (payments, secrets, recognized irreversible-deletion/force-push patterns, external sends, privilege changes) and unknown actions **always** prompt at the gate — in every mode, even with a remembered allow or read-only hint. The kill switch does not disable this mode itself. There is no always/domain/session allow scope on any egress decide path, including the CLI and `muse_raw`; every tier can only be allowed manually once.
- **Hard safety rails:**
  - Any edit, write, delete, move, or patch targeting `.git/**` **always** prompts (even in `full_auto`).
  - A patch that deletes a file is red at the gate in every mode; a patch rename/copy is at least yellow.
  - Sessions whose `cwd` is a filesystem root, `$HOME`, or `~/.ssh` / `~/.aws` / `~/.gnupg` / `~/.config` receive zero local workspace tools.
  - `/push-cwd` lists files before approval (`mused push-cwd --dry-run` previews from a terminal). Workspace and skill sync skip secret-denylisted files (count reported, names withheld); local read/list/glob/grep tools and MCP upload/download refuse secret paths (`.env`, keys, cookie/auth files, `.ssh`/`.aws`/`.gnupg`) unless `MUSED_ALLOW_SECRET_READ=1`.
  - The 19 built-in `desktop.*` computer-use tools are **off by default**; set `MUSED_DESKTOP_TOOLS=1` to expose them.

### Built-in Local Workspace Tools (10 Confined Tools)

All local tools are strictly confined to the active session's `cwd` (blocking `..` traversal, outside paths, NUL bytes, and escaping symlinks) and support standard short aliases (`read`, `edit`, `write`, `delete`/`rm`, `move`/`mv`/`rename`, `find`/`find_files`, `search`, `bash`/`exec`).

| Tool | Description |
| :--- | :--- |
| `workspace.read_file` | Bounded line-by-line streaming read (default 2,000 lines / 256 KiB cap, 8 KiB binary guard, continuation footer, `[file_hash: ...]` tag, `line`/`limit` & `start_line`/`end_line` slicing; routes via native ACP `fs/read_text_file` when supported) |
| `workspace.edit_file` | Exact-match replace with inline ACP diff, unique whitespace-normalized fuzzy fallback, actionable line-number errors, and optional `expected_hash` stale-file guard |
| `workspace.write_file` | Atomic create/overwrite with inline ACP diff, optional `expected_hash` guard, and native ACP `fs/write_text_file` routing |
| `workspace.delete_file` | Delete an existing file inside `cwd` with diff preview and `.git/**` protection |
| `workspace.move_file` | Rename or move files/directories inside `cwd` with `.git/**` protection |
| `workspace.list_files` | List files and directories with optional glob filter and depth controls |
| `workspace.glob` | Recursive file finder supporting `*`, `?`, and `**` patterns (e.g. `src/**/*.rs`) |
| `workspace.grep` | Pure-Rust regex/literal content search with `context_lines`, file glob filter, and automatic binary skipping |
| `workspace.run_command` | Run shell commands inside `cwd` via native ACP `terminal/*` RPCs (with confined local shell fallback), gated by `PermissionAction::LocalExec` |
| `workspace.read_skill` | Read discovered workspace or user-space `SKILL.md` files by skill name only (never arbitrary paths) |

### Context Files, Custom Instructions & Skills

- **Context files (`AGENTS.md` / `CLAUDE.md`):** automatically walks up from `cwd` to the repository root (preferring `AGENTS.md`, falling back to `CLAUDE.md` per directory) plus `~/.config/mused/AGENTS.md` (disable with `MUSED_AUTO_CONTEXT_FILES=0`, cap with `MUSED_CONTEXT_FILES_MAX_CHARS`).
- **Custom instructions (`APPEND`):** merges `~/.config/mused/append.md`, `<cwd>/.mused/APPEND.md`, `MUSED_APPEND_PROMPT`, and `mused acp --append-prompt <TEXT_OR_PATH>`.
- **Auto-cataloged local skills:** discovers `SKILL.md` across workspace and user-space directories (`.agents/skills`, `.claude/skills`, `.codex/skills`, `.gemini/config/skills`; workspace overrides user) and injects a compact `[Available Local Skills]` catalog on Turn 1 (`MUSED_AUTO_SKILLS_CATALOG=1`, `MUSED_AUTO_SKILLS_MAX=60`) loaded on demand via `workspace.read_skill`.
- **Static-first preamble & anti-rot refresh:** orders static protocol rules ahead of dynamic project context, deduplicates unchanged preambles across idle `session/close` → `session/load` (`preamble_hash`), automatically re-anchors instructions after Muse server compaction, and surfaces missed proactive background updates (`last_delivered_seq`).

### ACP Capabilities, Streaming & Live VM Browser

- **Turn semantics & concurrency:** advertises `_meta.steering.supported = true` with FIFO prompt queueing for overlapping `followUp` prompts and preemptive mid-turn steering (`_session/steering` or `mode: "steering"`). Splits chat streaming, local MCP tool execution (unlimited rounds by default; cap via `MUSED_MCP_MAX_ROUNDS=N`, auto-repairing minor missing closing braces and feeding parse errors back for self-correction), and browser/media I/O onto separate lanes.
- **Session & UI protocol:** `session/new`, `session/load`, `session/resume`, `session/fork`, `session/list`, `session/close`, `session/delete`, `archive`/`unarchive`, `set_title` (plus auto-title sync via `session_info_update`), dynamic model/effort `configOptions`, live context window meter (`usage_update` + `PromptResponse.usage` + `/context` per-block breakdown), structured `plan` checklists, typed VM tool-call kinds with local `cwd` path mapping, cloud subagent cards, native prompt suggestion chips (plain-text fallback), and inline media/file rewriting for `![alt](sandbox://workspace/...)` and `[label](sandbox://workspace/...)`.
- **Live VM Browser Preview & Control:** starts a single-port, session-scoped loopback (`127.0.0.1`), 256-bit token-authenticated live RFB/noVNC viewer over Noise-XX (`browser_stream.attach`) with auto-routing to the active browser, multi-browser tab switcher, Standby Live Snapshots, compact collapsible toolbar, and **Take Control** / **Give Back Control** / **Stop** controls. Auto-opens in the client's browser side panel when `preview_open` is available (`MUSED_AUTO_OPEN_BROWSER_PREVIEW=0` to disable), and works standalone via `/browser` or `mused browser <task_id> --open`.

### ACP Slash Commands (18)

| Command | Description |
| :--- | :--- |
| `/status` | Show session info, active mode, smart approve on/off, active profile, context window summary, and MCP status |
| `/activity` | Show live VM activity (turns, subagents, tool calls, scheduled jobs, disk) |
| `/usage` | Show Muse plan quota usage, reset countdown, and additional token balance |
| `/context` | Show compaction-aware context window usage and per-block preamble token breakdown |
| `/reload` | Re-discover local MCP tools, skills, context files, and `APPEND` instructions mid-session |
| `/browser [open\|takeover\|release\|stop] [task_id]` | Open or control the live VM browser viewer |
| `/wake` | Wake a sleeping Muse cloud VM |
| `/upload <local_path>` | Upload a local file into the session's Muse VM directory |
| `/files [path]` | List files inside the Muse VM workspace |
| `/download <remote_path>` | Download a file from the Muse VM into the local download directory |
| `/tools` | List connected local MCP servers and discovered tools |
| `/approve [id] [allow_once\|reject_once\|reject_always]` | Inspect or decide pending Muse Sentinel egress approvals (allows are one-shot `allow_once` at every tier; no session/always/domain allow scope; `reject_always` is a standing reject) |
| `/sync-skills [names...]` | Upload local `SKILL.md` directories to `workspace/custom-skills/` |
| `/skill [name] [message]` | List workspace & user skills or inject a skill into the current/next message |
| `/skills` | List discovered workspace & user skills |
| `/desktop-permissions` | Inspect or request OS permissions for the desktop tools (when enabled) |
| `/push-cwd [--force]` | Preview and delta-sync the local project directory to the Muse VM |
| `/pull-patch` | Fetch and apply a validated unified diff from the Muse VM |

## MCP Setup (`mused mcp`)

Exposes 27 Muse tools over `stdio` *(default)*, `streamable-http`, or `sse`. Use `--profile delegate` (or `MUSED_MCP_PROFILE=delegate`) to expose only the 11 core delegation tools; the default `--profile full` exposes all 27.

**Claude Code:**

```sh
claude mcp add mused -- mused mcp
```

**Cursor (`.cursor/mcp.json`) / Claude (`.mcp.json`) / T3 Code:**

```json
{
  "mcpServers": {
    "mused": { "command": "mused", "args": ["mcp"] }
  }
}
```

**Codex (`~/.codex/config.toml`):**

```toml
[mcp_servers.mused]
command = "mused"
args = ["mcp"]
```

**Streamable HTTP / SSE:**

```sh
export MUSED_MCP_TOKEN="$(openssl rand -base64 32)"
mused mcp --transport streamable-http --host 0.0.0.0 --port 8765
```

Non-loopback HTTP/SSE hosts require `--token` / `MUSED_MCP_TOKEN` (unless `--allow-unauthenticated` is explicitly passed). Requests with a non-loopback `Host` header, or a present non-loopback `Origin` header, are rejected (`403`, DNS-rebinding protection); requests with no `Host` header (non-browser clients) or no `Origin` are accepted.

**Tools (27):**
- **Status & VM:** `muse_status`, `muse_usage`, `muse_wake`
- **Threads & Chat:** `muse_threads`, `muse_thread_create`, `muse_thread_rename`, `muse_thread_archive`, `muse_thread_pin`, `muse_thread_delete`, `muse_send`, `muse_wait_reply`, `muse_history`, `muse_feed`
- **Memory & Tasks:** `muse_memory_search`, `muse_memory_get`, `muse_tasks`, `muse_task_runs`, `muse_task_delete`
- **Files & Projects:** `muse_files`, `muse_upload`, `muse_download`, `muse_project_init`, `muse_project_resolve`, `muse_project_list`
- **Approvals:** `muse_approvals`, `muse_approve`
- **Advanced:** `muse_raw` *(disabled by default; enable with `--enable-raw` or `MUSED_MCP_ENABLE_RAW=1`; the `egress.approval.decide` route is blocked here, while `egress.permissions.revoke`/`reset` are not)*

Local paths passed to `muse_upload`, `muse_send`, and `muse_download` must resolve inside the server's working directory or the mused download directory. Pass `--allow-any-path` (or set `MUSED_MCP_ALLOW_ANY_PATH=1`) to lift this restriction for trusted clients.

## Configuration & Security

- State and credentials (`0600`) live in `~/.config/mused/` (`config.json` + `accounts/default/{auth.json,sessions.json,workspaces.json,projects.json}`; override via `MUSED_CONFIG_DIR`, `MUSED_AUTH_FILE`, or `MUSED_COOKIES_FILE`); downloads go to `~/.local/share/mused/downloads/` (`MUSED_DOWNLOAD_DIR`).
- Key environment variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `MUSED_DEFAULT_MODE` | `smart` | Default ACP permission mode (`smart`, `ask`, `auto_edits`, `full_auto`); unrecognized values fail closed to `ask` |
| `MUSED_SMART_APPROVE` | `1` | Tiered smart auto-approve; set `0`/`false`/`off`/`no` (or pass `--no-smart-approve`) for the kill switch (stops smart, remembered-allow, and read-only bypass; does not disable `auto_edits`/`full_auto` mode itself) |
| `MUSED_DESKTOP_TOOLS` | `0` | Expose the 19 `desktop.*` computer-use tools only when set to `1` |
| `MUSED_MCP_PROFILE` | `full` | MCP tool profile (`full` = 27 tools, `delegate` = 11 core tools) |
| `MUSED_ALLOW_SECRET_READ` | `0` | Allow local tools, MCP transfer, and workspace/skill sync to include secret-denylisted paths when set to `1` |
| `MUSED_MCP_MAX_ROUNDS` | `0` *(unlimited)* | Optional cap on local MCP tool rounds per turn |
| `MUSED_AUTO_CONTEXT_FILES` | `1` | Auto-discover `AGENTS.md` / `CLAUDE.md` into Turn 1 preamble |
| `MUSED_CONTEXT_FILES_MAX_CHARS` | `24576` | Total character cap for discovered context files |
| `MUSED_APPEND_PROMPT` | *(unset)* | Extra instructions text or file path appended to the ACP preamble |
| `MUSED_AUTO_SKILLS_CATALOG` | `1` | Auto-catalog workspace & user `SKILL.md` skills on Turn 1 |
| `MUSED_AUTO_SKILLS_MAX` | `60` | Maximum skills included in the Turn 1 catalog |
| `MUSED_AUTO_OPEN_BROWSER_PREVIEW` | `1` | Auto-open live VM browser viewer in client side panel (`preview_open`) |
| `MUSED_SESSION_ISOLATION` | `1` | Include Turn 1 thread/project isolation & ACP turn-lifecycle rules |
| `MUSED_MCP_TOKEN` | *(unset)* | Bearer token required for non-loopback `mused mcp` HTTP/SSE hosts |

- See [SECURITY.md](https://github.com/moccalatte/mused/blob/main/SECURITY.md) and [CONTRIBUTING.md](https://github.com/moccalatte/mused/blob/main/CONTRIBUTING.md).

## TODO

- Multi Account support

## License

[MIT](https://github.com/moccalatte/mused/blob/main/LICENSE), as is the upstream [yodeput/mused](https://github.com/yodeput/mused) project this fork is based on. The embedded in-browser RFB viewer bundles [`@novnc/novnc`](https://github.com/novnc/noVNC) under the [MPL-2.0 License](https://github.com/moccalatte/mused/blob/main/crates/mused-acp/assets/NOVNC-LICENSE.txt).
