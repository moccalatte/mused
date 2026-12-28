# Changelog

All notable changes to `mused` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Fork changes in `moccalatte/mused` (based on upstream `yodeput/mused` v0.3.0):

### Added

- **Multi-account:** `--account <name>` (global flag, every command incl. `login`/`logout`/`acp`/`mcp`) or `MUSED_ACCOUNT` selects an account; per-account state (`auth.json`, `sessions.json`, `projects.json`, `workspaces.json`, and `approvals.log` for non-default accounts) is fully isolated under `<config_dir>/accounts/<name>/`. The default account keeps the exact pre-multi-account layout, including the legacy `<config_dir>/approvals.log` location and the read-only legacy `cookies.txt` fallback, which non-default accounts never see. A `vm_id` stored in the shared `config.json` likewise belongs to the default account only (other accounts discover their own VM; `MUSED_VM_ID` still pins explicitly). Account names are validated strictly (`[A-Za-z0-9._-]`, 1-64 chars, must start alphanumeric, no `..`, no Windows reserved names); an invalid flag/env value is a clean error, never a silent fallback to another account. New `mused accounts` lists account folders with the active one marked and auth presence only (cookie files are never read). `login`/`logout`/`doctor` report the account they acted on, and the ACP terminal-auth helper pins `--account` explicitly. Shared across accounts by design: `config.json` node identity, user `AGENTS.md`/`append.md`, `skills/`, downloads. Not yet proven live with two real accounts.
- **Smart auto-approve (tiered, default on):** New default ACP mode `smart` classifies permission requests as green/yellow/red/unknown. The classifier is a string-matching heuristic, not a sandbox and not proof of safety, and is fail-closed by default: anything not proven to match the narrow green allowlist prompts as unknown, and recognized danger patterns classify red/yellow. Green (allowlisted reads — only explicit read families proven non-secret; cloud/infra CLI reads such as `aws`/`az`/`gcloud` are not green in general, and other `describe`/`list`/`show`-style commands prompt — research/GET, workspace edits, media generation, tests/builds, `git status`/`diff`/`log`, `git add <named paths>`, `git commit`) and yellow (package installs, `git push` commands recognized as non-force — a recognized pattern, not a guarantee about the push — downloads, ordinary POSTs, create/update MCP tools, desktop screenshots, writing `package.json`/`Makefile`/`build.rs`/scripts, patch rename/copy) auto-approve in the same supervising session and are logged; yellow does not confine shell/egress reach (scope = local-file `cwd` confinement, watcher session attribution, and the log). Recognized red patterns — payments/checkout, credentials/secrets, recognized irreversible-deletion or force-push patterns (not a guarantee that every destructive form is caught as red; unrecognized forms fall to unknown and prompt), external sends, `sudo`/`chmod`/`chown`, security/account changes, `curl|sh`, clipboard reads, a patch that deletes a file, a content-reading glob that can expand to a secret file (or a bare `*` dump), a dangerous environment assignment — are never auto-approved at the gate in any mode, including `full_auto`, remembered allows, and read-only hints; unknown actions fail closed and never auto-approve, including `git add .`/`-A`/`--all`, archiving a whole directory tree, uploading an archive, and a non-allowlist environment assignment. Explicit exception: tests/builds/installs run the project's own code — smart mode trusts workspace code and the tier judges the direct action, not script/test contents, so downstream effects are not guaranteed non-red. Egress allows are one-shot only: no always/domain/session allow scope on any decide path, including the CLI and `muse_raw` (ACP egress options are `allow_once`/`reject_once` only, slash `/approve` offers no session allow, MCP `muse_approve` and `mused permissions approve` accept scope `once` only, and `muse_raw` is blocked from `egress.approval.decide`; the raw block does not cover `egress.permissions.revoke`/`reset`, and slash `/approve` still offers `reject_always`, a standing reject). Auto-approvals (smart/`auto_edits`/`full_auto`/remembered/read-only bypass), manual `muse_approve`/CLI decisions, and manual ACP prompt decisions (allow and deny) are recorded in `approvals.log` (`0600` on Unix, symlink at the log path followed, pattern-redacted summaries); logging is best-effort — a failed write does not block the approval — and redaction is not a guarantee of removing short plain secrets. Kill switch: `MUSED_SMART_APPROVE=0` / `--no-smart-approve` stops smart approval, remembered-allow auto-approval, and the read-only bypass in every mode, but does not switch off the `auto_edits`/`full_auto` modes themselves; smart on/off and the active profile are shown by `mused doctor` and ACP `/status`. An unrecognized `MUSED_DEFAULT_MODE` fails closed to `ask`. Media generation is green in the classifier but live generation (image/video) is not yet proven (account/region-dependent, esp. video). Known limitations: heuristic spellings can slip past or overblock (unknown-prompt is the mitigation, not a guarantee); secret denylist is name/path-based (innocuously named hardlinks and archives containing secrets are not caught); delegate profile is a tool subset, not a sandbox; HTTP guard accepts an absent `Host` header; watcher auto-approve live and the real T3 Code UI are not yet live-proven.
- **MCP delegate profile:** `mused mcp --profile delegate` (or `MUSED_MCP_PROFILE=delegate`) exposes only 11 core delegation tools; the default `full` profile exposes all 27. Tools outside the profile are neither listed nor callable. The profile is a tool subset, not a sandbox.
- **MCP approval tools:** `muse_approvals` lists pending Muse permission requests and `muse_approve` decides one explicitly (logged with its tier; scope `once` only at every tier, broader allow scope rejected rather than downgraded). During `muse_send`/`muse_wait_reply`, the watcher is fail-closed: only green/yellow approvals where every session id in the metadata equals the send/wait session auto-approve (all-match); unscoped, mixed/foreign-session, unknown-session, red, and unknown approvals stay pending and are reported in the tool result, as are baseline approvals already pending at the first poll, reported marked `preexisting` and never auto-approved. A `root_agent_id` claim does not veto attribution: root ids name the agent instance, not the session, and real Sentinel approvals always carry their own thread's root beside `session_ids`, so the exhaustive entirely-ours session list maps the root (foreign/mixed/missing session lists still fail closed). Watcher auto-approve failed live 2026-12-27 on the previous root veto; the fix is test-covered, live retest pending.
- **Secret-path denylist:** Local read/list/glob/grep tools and MCP upload/download refuse secret paths (`.env`, `*.pem`, `*.key`, `id_rsa*`, cookie/`auth.json` files, `.ssh`/`.aws`/`.gnupg`) unless `MUSED_ALLOW_SECRET_READ=1`. Workspace and skill sync skip secret-denylisted files, report only the skipped count, and do not send their names. The denylist matches names/paths only: a hardlink with an innocuous name to a secret file, or an archive containing a secret file, is not caught (no inode or archive-content inspection).
- **MCP HTTP DNS-rebinding guard:** HTTP/SSE requests with a non-loopback `Host` header, or a present non-loopback `Origin` header, are rejected with `403` before Bearer auth. Requests with no `Host` header (non-browser clients) or no `Origin` are accepted; non-loopback binds still require a token.

### Fixed

- **Overnight sweep fase A+B (ACP/MCP/CLI/classifier):** cross-field signal smuggling closed — a benign headline action no longer hides a dangerous command/URL/tool in another structured field (`read` + `rm -rf` command, `write` + webhook URL, `ls` exec + `send_message` tool, screenshot + delete command, `write_file` tool aimed at `.git/hooks/*` all classified green/yellow; now worst-field wins), and the ACP gate's recursive nested-signal worst-of now runs for every gate, not just egress/MCP (a local-exec `commands: ["ls", "rm -rf ..."]` auto-approved before). Secret denylist extended (`.htpasswd`, `.vault-token`, `.my.cnf`, `*.ppk`/`*.p8`/`*.keytab`, service-account keys, `.azure/`, `.password-store/`, …). `rsync -e 'ssh -o ProxyCommand=...'`/`scp -o ProxyCommand=...` are red, `--rsync-path`/`scp -S` and `git apply`/`git am` prompt, Cargo build-hook env assignments are red. Robustness: an MCP `timeout: 1e308` argument no longer panics/kills the server, CLI float flags reject `inf`/`NaN`/absurd values instead of panicking or silently becoming 1 s, non-finite float env vars fall back to defaults, CLI `upload`/`send --file`/`download` enforce the secret-path denylist and validate local files before auth, `mused serve` non-loopback refusal names the right token env var, `accounts` says "auth file present" instead of claiming "logged in" for a corrupt cookie file, and an empty ACP prompt is rejected instead of burning an upstream turn. Personal identifiers removed from test fixtures.
- **`mused serve` endpoint QA sweep:** reply media (generated images, assembled video, files) was silently dropped — the endpoint now downloads resources to `serve-media/` in the account state dir, embeds files up to 1 MB as markdown `data:` URIs, names larger ones with their size, and rewrites dead `sandbox://` links instead of leaking them or host paths. Streaming validation errors (unknown model, bad messages) return real HTTP statuses instead of a 200 stream carrying an error chunk; unknown paths/methods return OpenAI-shaped 404/405 JSON and oversize bodies 413. A divergent assistant reply branches into a fresh side thread instead of polluting the stored one, an exact resend of the last answered history returns the cached reply, tool-result follow-ups resolve the tool name by `tool_call_id`, tool-schema changes re-send the tools preamble, legacy `functions`/`function_call` are accepted, `data:` URI image parts are uploaded (http image URLs are not fetched), pending red/unknown approvals are surfaced in the reply or the 504 instead of a bare timeout, upstream error detail no longer leaks to API clients, ephemeral/fresh side threads are deleted on turn failure instead of leaking, the main chat serializes globally while ephemeral requests no longer serialize against each other, and conversation/lock state is bounded. Sampling parameters remain accepted-and-ignored (documented in README); the endpoint is now covered by a 22-test mock-backend HTTP matrix.
- **Generated media never rendered in remote ACP clients:** media outputs were downloaded to the agent host and sent as markdown embeds pointing at that host's local path (`![label](/home/.../file.webp)`), so a client on another machine (e.g. a desktop ACP UI spawning mused over SSH) showed only a dead label chip. Media now travels as native ACP content blocks: `image`/`audio` blocks with base64 data (MIME sniffed from magic bytes), embedded `resource` blobs for video/files, and `resource_link` only when bytes cannot travel inline. Inline blocks are kept to a 52,428-character serialized-JSON budget (80% of a strict client's 64 KiB live-block bound, measured on the whole JSON including base64): oversize PNG/JPEG/WebP/GIF/BMP images are downscaled and re-encoded as JPEG until they fit, and oversize audio/video/files degrade to `resource_link` instead of being replaced by the client with an oversized-content marker. Applies to presentation resources, inline `sandbox://` markdown links, final reply attachments, and session-load replay.
- **Watcher never auto-approved a real Sentinel approval:** attribution vetoed any approval carrying `root_agent_id(s)`, which every real approval does (its own thread's root, a different namespace than the session id), so a yellow approval with `session_ids` exactly matching the waited session timed out after 600s live. Root ids are now mapped through the approval's exhaustive session list on both the MCP and ACP paths; foreign/mixed/missing session attribution still fails closed, as does a root disagreeing with a known root on the ACP path.
- **`muse_send`/`muse_wait_reply` without `session_id` hung to the full timeout:** the wait polled only the unscoped history and echoed `session_id: null`, and a streaming placeholder left beside a media turn's final reply vetoed completion forever. A final reply now supersedes an earlier streaming placeholder (streaming after the last final still blocks); a session-less send snapshots candidate threads before dispatch and proves the target thread from the recorded prompt event, a session-less wait resolves the earliest reply after its baseline cursor, and both report the real `session_id` (media downloads run under it).
- **`muse_approvals` could report `pending_count=0` for a pending approval:** extraction took the first list key only, so an empty/decided list masked the live item under another key. All list keys are now merged (deduplicated by approval id, pending copy wins) and the list tool, watcher poll, and final sweep share one extraction+pending filter.
- **Manual ACP denies left no audit trace:** manual prompt decisions (allow and deny) now append a `[manual:<option>]` line to `approvals.log` through the same best-effort, pattern-redacted, `0600` writer as auto-approvals; cancelled/unsupported outcomes and remembered-cache outcomes are not logged as new decisions.

### Changed

- **Conditional scaffold (ACP):** plain quick-chat prompts with no local-work signal (e.g. pure image generation) now carry zero scaffold bytes — the user's words only. The scaffold stays pending and is injected on the first prompt signaling local work (file/folder/path/extension/code terms, ID+EN, conservative); project cwds always scaffold on turn 1. Media file delivery is deterministic mused-side and does not need the scaffold.
- **Minimal Turn-1 scaffold, lazy heavy context (ACP):** The first user message now carries only a <400-byte scaffold after the prompt for a plain quick-chat (cwd-is-local/thread scope, numbered choices, `[Local tools]` protocol with a fenced JSON example, one-line-per-server catalog of tool names + required arguments). Full isolation (scratch dir, sandbox-link delivery), the full tool catalog (optional args, descriptions, server instructions, diagnostics), context files, the skills catalog and custom instructions moved to a lazy flush sent with the first local tool result, on `/reload`, or after compaction; `/reload` after a flush still injects only changed blocks. `lazy_context_pending` persists in `sessions.json`, and any prior scaffold version in a thread counts as sent on resume. Trade-off: context-file/skill/custom instructions do not steer a first turn that never calls a local tool (use `/reload` to force them in).

- **Desktop tools default off:** The 19 `desktop.*` computer-use tools are exposed only with `MUSED_DESKTOP_TOOLS=1`.
- **Fork release channel:** The self-updater (`mused update`), `install.sh`, and `install.ps1` now download releases, checksums, and attestations from `moccalatte/mused` instead of upstream. Installers keep the `MUSED_GITHUB_API_URL` / `MUSED_RELEASES_BASE_URL` base-URL overrides; there is no environment override for the update repository itself.
- **Docs:** README rewritten short, with a usage guide (supervisor/MCP delegate setup, ACP, smart-approve tiers, CLI, config, limitations). It states plainly that no fork release exists yet, so building from source is the only working install path and the installers/`mused update` have nothing to download until a release is published. SECURITY.md says the same. Workspace version is `0.4.0-dev.1` so fork builds are distinguishable from upstream `0.3.0` via `--version`.

## [0.3.0] - 2026-12-24

### Added

- **Built-in Cross-Platform Computer-Use Engine (`desktop.*`, 19 tools):**
  - Replaced external desktop MCP dependency with a zero-runtime, pure-Rust built-in `desktop.*` toolset (`doctor`, `request_permissions`, `observe`, `act`, `wait_for`, `open_app`, `list_displays`, `list_windows`, `screenshot`, `listen`, `clipboard`, `click`, `move`, `scroll`, `type`, `key`, `focus_window`, `wait`, `run_steps`) running on its own non-blocking concurrency lane.
  - **Semantic Accessibility Perception & Action (`desktop.observe`, `desktop.act`, `desktop.wait_for`, `desktop.open_app`):** Session-stable element refs (`e1`, `e2`, ...), incremental snapshot diffing, and native accessibility backends — direct D-Bus AT-SPI (`zbus`) on Linux, native Rust `AXUIElement` FFI (`ApplicationServices` + `CoreFoundation`, with `AXEnhancedUserInterface`, `AXStandardWindow` preference, and menu-bar pruning) on macOS, and PowerShell UIA on Windows.
  - **High-Speed Native Input & Capture:** Split persistent `/dev/uinput` virtual keyboard and pointer devices (`mused-virtual-keyboard`, `mused-virtual-pointer`) + detached `wl-copy` on Linux Wayland; native Rust `CoreGraphics` `CGEvent` FFI, `NSScreen.screens` logical-point multi-monitor coordinates, `CGWindowListCopyWindowInfo` window discovery, `com.apple.loginwindow` lock-screen detection, and in-process Rust crop/resize/JPEG encoding with frame hashing (`sha2`) on macOS.
  - **System & Microphone Audio Capture (`desktop.listen`):** Captures system loopback or microphone audio (PipeWire/PulseAudio on Linux, `ffmpeg`/AVFoundation on macOS, WASAPI/DirectShow on Windows) with peak/RMS dBFS telemetry and WAV attachment output.
- **Unified Cross-Platform Desktop Permissions Engine (`desktop.request_permissions`, `/desktop-permissions`, `mused desktop permissions`):**
  - Centralized OS permission inspection, interactive consent prompts, Settings deep links, bounded polling (`wait_secs`), and remediation guidance across tool, ACP slash command (zero-LLM-turn), and CLI surfaces.
  - macOS pure-FFI preflight (`AXIsProcessTrusted`, `CGPreflight/Request{PostEvent,ScreenCapture}Access`), ancestor-PID responsible-app attribution, `Info.plist` usage-description preflight gating, lock-screen guards, and upgraded silent `desktop.doctor` diagnostics (`responsible_app`, `post_event_trusted`, `screen_capture_trusted`, `usage_descriptions`).
- **ACP Host-Tool Integration & Protocol Extensions (`mused-acp`):**
  - **Live Terminal Streaming (`ToolCallContent::Terminal`):** Emits ACP `{"type":"terminal","terminalId":"..."}` immediately after `terminal/create` before `wait_for_exit`, with strict error/timeout status fidelity (`failed`) and cleanup.
  - **Rich Tool Metadata, Locations & Diffs:** Populates absolute 1-based `locations` on `ToolCallStart`, `PermissionRequest`, and `ToolCallProgress`; adds programmatic `name`, concise human-readable `title`, annotation-aware `kind` mapping, and ACP-spec multi-diff content with `_meta.unifiedDiff`.
  - **Host Tool Priority & Diagnostics:** Renames colliding external `"workspace"` MCP servers to `"host-workspace"`, disambiguates duplicate tool names, emits `[MCP Diagnostics]` and `[Host Tool Priority]` guidance, and supports `MUSED_DESKTOP_AUTO_YIELD` when a host browser/device tool is present.
  - **Native ACP Subagent Sessions (`ToolCallContent::Session`):** Streams Muse cloud subagents as linked child sessions (`<parent>::subagent-<id>`) when the client advertises `subagents` capability (preserving v1 card fallback) and surfaces active background subagents in `/status`.
  - **Plan Operations, Compaction & Session Notices:** Adds `planId`, `title`, and incremental `operation` (`replace`/`upsert`/`clear`) to `SessionUpdate::Plan`, plus capability-gated `SessionUpdate::Compaction` and `SessionUpdate::SessionNotice` (MCP diagnostics, compaction events, and ≥80% high-context warnings).
- **Agent Skills Autocomplete (`$skill`), Monorepo Discovery & Subfile Reading (`mused-core`, `mused-acp`):**
  - Advertises discovered workspace and user skills as `$<skill-name>` in `available_commands_update` (enabling `$` skill autocomplete in ACP clients like T3 Code) and auto-expands `$<skill-name>` prompt mentions into injected `[Skill: ...]` context blocks while ignoring shell variables.
  - Added `/skills` ACP slash command (18 commands total), monorepo walk-up `.agents/skills` discovery up to `.git`, confined `sub_path` loading in `workspace.read_skill`, and active `AGENTS.md`/`CLAUDE.md` reporting in `/context`.

### Fixed

- **ACP Stale Stream Replay & Proactive Catch-Up (`mused-acp`):**
  - Separated per-session `last_chat_event_seq` from VM-global `last_stream_seq` so `deliver_missed_proactive_updates` accurately catches up missed background replies instead of filtering them out against the higher outer stream sequence.
  - Guarded `task.status` and `turn.completed`/`chat.done`/`delta.turn_done` against pre-turn replayed lifecycle events that lack `chat_event_seq`, and added a post-loop `chat.history` safety net so stale stream backlogs can no longer terminate `session/prompt` early with empty output.
- **ACP Steering & Queued Prompt Orchestration (`mused-acp`):**
  - Awaited the preempted turn's `chat.cancel` RPC (bounded to 3s) before dispatching the steering turn's `chat.stream`, eliminating a race where a delayed cancel could abort the new steering turn.
  - Advertised `steering.supported` and `promptQueueing` on `agentCapabilities._meta` alongside `InitializeResult._meta`, and accepted `queued` / `queue_after_active` / `restart_active` / `_meta.steering: true` prompt-mode aliases.
- **macOS Desktop Backends & Clippy Hygiene (`mused-acp`):**
  - Replaced stalling `Finder` and `System Events` AppleScripts with native CoreGraphics/AppKit/AXUIElement backends, reducing macOS `observe` and `list_windows`/`list_displays` latency from 4–30s timeouts to ~90–310ms, and fixed Retina logical-point coordinate mapping and `total_ms` capture accounting.

## [0.2.2] - 2026-12-23

### Added

- **Live VM Activity Telemetry (`mused activity`, ACP `/activity`):** Added a 0-token live activity snapshot built from `vm.health`, `sessions.list`, `subagents.status`, and `tasks.list`, showing active turns, subagents, tool calls, subprocesses, browser tasks, recent chats, scheduled jobs, and cloud disk. The CLI supports `--watch` polling (`--interval` in seconds, default 5, minimum 2) and `--limit` for recent chats (default 8), and ACP `/status` includes a one-line activity summary.
- **Cloud VM Disk Info (`mused-core`, `mused-cli`, `mused-acp`):** Extracted cloud disk telemetry from `vm.health` (used, total, and available bytes, usage percent, and home-directory quota when reported) and showed it as a `Cloud disk` line in `mused usage`, `mused doctor`, and ACP `/usage`, `/activity`, and `/status`.

### Fixed

- **Media Download Auto-Reconnect (`mused-core`, `mused-acp`):** The dedicated media lane now reconnects proactively after 45 seconds idle and retries a download once after a retryable transport error, instead of failing the transfer on a stale gateway connection.

## [0.2.1] - 2026-12-23

### Fixed

- **Usage & Status Self-Healing (`mused-core`):** Treated Next.js HTTP `409` (`"Server Action unavailable."`) as a stale `Next-Action` response, updated the default `fetchSubscriptionAction` ID, and raised chunk discovery from 80 sequential fetches to 250 concurrent batched fetches so `/usage` and `/status` self-heal cleanly after Muse web deployments.
- **POSIX Installer (`install.sh`):** Fixed GitHub Release asset extraction when release JSON contains nested asset objects (such as `"uploader": {...}`), preventing false missing-archive errors on real GitHub API responses.
- **Native Updater (`mused update`):** Mapped locally built Linux `*-unknown-linux-gnu*` target triples to the published static `*-unknown-linux-musl` release archives so `cargo build` / `cargo install` binaries can self-update cleanly.
- **Windows CLI & Test Stability (`mused-cli`, `mused-core`):** Increased the CLI Tokio runtime and main dispatch stack size to 8 MiB with `Box::pin` dispatch (resolving `STATUS_STACK_OVERFLOW` / `0xC00000FD` on Windows default 1 MiB stacks) and populated `LOCALAPPDATA`/`USERPROFILE` in Windows CDP discovery tests.

## [0.2.0] - 2026-12-23

Pure-Rust native executable migration of `mused`, an unofficial muse ACP & MCP Server for personal Muse (`muse.ai`) cloud agents. Preserves full CLI, MCP, and ACP v1 parity while eliminating all Python, `uv`, and Node.js runtime dependencies.

### Added

- **ACP Harness & Context Engineering (`mused-core`, `mused-acp`, `mused-cli`):**
  - **Context Files & Custom Append Instructions:** Automatic discovery and bounded loading of `AGENTS.md` / `CLAUDE.md` (user `<config_dir>/AGENTS.md` plus project walk-up from `cwd` to repository root) and custom append instructions (`~/.config/mused/append.md`, `<cwd>/.mused/APPEND.md`, `MUSED_APPEND_PROMPT`, and `mused acp --append-prompt <TEXT_OR_PATH>`).
  - **Static-First Preamble Ordering & Per-Block Token Breakdown:** Ordered Turn-1 preamble blocks statically first (`tool_rules`, `no_widget`) followed by dynamic blocks (`session_isolation`, `mcp_tools`, `context_files`, `skills_catalog`, `custom_instructions`) for better prompt cache reuse, persisted per-block hashes (`preamble_block_hashes`) in `sessions.json`, and surfaced per-block token estimates in `/context`.
  - **Post-Compaction Anti-Rot Refresh:** Automatically re-anchors project scope, local tool-calling rules, active context files, and custom instructions on the first prompt after a Muse compaction event (`[Post-Compaction Session Refresh]`).
  - **`/reload` Slash Command (15th command):** Re-discovers local MCP tools, skills, context files, and custom append instructions mid-session and injects only changed preamble blocks on the next turn.
  - **Turn Queueing & Steering Preemption (`_meta.steering`):** Advertises `_meta.steering.supported: true` in `initialize`; overlapping `session/prompt` calls now queue strictly FIFO (`mode: "followUp"` default), while `_session/steering` / `session/steering` or `session/prompt` with `mode: "steering"` preempts the active turn and stale queued follow-ups cleanly with a `[Steering Redirect]` prefix.
  - **Hardened Local FS Tools (`mused-acp`):** Bounded streaming `workspace.read_file` with `[file_hash: ...]` headers, optimistic concurrency checking via `expected_hash`, and whitespace-tolerant fuzzy fallback in `workspace.edit_file`.
  - **ACP Conformance Test Suite (`acp_conformance.rs`):** End-to-end verification of `stdout` JSON-RPC 2.0 purity over real OS stdio pipes, golden `initialize` capability contract, mid-prompt `session/close` cancellation, FIFO prompt queueing + steering preemption, and `session/load` replay hygiene.
- **Full Standard ACP Workspace Toolset (`mused-acp`):**
  - Expanded built-in `cwd`-confined workspace tools to 10 canonical tools: `workspace.read_file` (supporting `line`/`limit` and `start_line`/`end_line`/`offset` range slicing), `workspace.edit_file`, `workspace.write_file`, `workspace.delete_file`, `workspace.move_file`, `workspace.list_files`, `workspace.glob` (`**` recursive matching), `workspace.grep` (regex/literal content search with context lines, glob filtering, and binary skipping), `workspace.run_command` (backed by native ACP `terminal/*` RPCs with confined local shell fallback and `PermissionAction::LocalExec` gating), and `workspace.read_skill` — plus standard short aliases (`read`, `edit`, `write`, `delete`/`rm`, `move`/`mv`/`rename`, `find`/`find_files`, `search`, `bash`/`exec`).
  - Added ACP `session/fork` (`sessionCapabilities.fork`) to fork an existing session into a new Muse thread seeded with parent transcript context.
- **Automatic Workspace & User-Space Skills Catalog (`mused-core`, `mused-acp`):**
  - Automatically discovers and catalogs `SKILL.md` skills from both workspace and user-space directories (prioritizing workspace overrides) into the Turn-1 `[Available Local Skills]` preamble (`MUSED_AUTO_SKILLS_CATALOG=1`, `MUSED_AUTO_SKILLS_MAX=60`) with on-demand confined loading via `workspace.read_skill` and grouped workspace/user listings in `/skill`.
- **Live VM Browser Viewer (`mused browser` & ACP `/browser`):**
  - Added a single-port, session-scoped loopback-only (`127.0.0.1`), 256-bit token-authenticated live noVNC/RFB viewer (`/v/{token}/session/{session_id}/live`) bridging WebSocket RFB frames over Noise-XX (`browser_stream.attach`) with auto-routing to the active VM browser, multi-browser tab switcher, Standby Live Snapshots, compact collapsible toolbar, `1x` desktop viewport metrics, and **Take Control** / **Give Back Control** / **Stop** controls (`browser_task.{get,present,takeover,heartbeat,release,stop,close,viewer}`), auto-opening in ACP client browser side panels (`preview_open`) when available.

### Changed

- **Pure-Rust Single Binary Workspace (`crates/mused-core`, `mused-mcp`, `mused-acp`, `mused-cli`):**
  - Replaced the Python prototype with a standalone native Rust binary built across 5 prebuilt release targets (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`, `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-pc-windows-msvc`) with compile-time embedded protobuf descriptors and route tables.
  - Native Chromium CDP authentication (`tokio-tungstenite`), Noise-XX WebSocket gateway (`snow` + `prost`, including full-duplex binary streams), live `delta_stream` & history parser, self-healing `usage` client, POSIX `0600` atomic state/cookie storage with `fs2` locking, 25-tool MCP server (`stdio`, `streamable-http`, `sse` with constant-time bearer auth), and full ACP v1 server (14 slash commands including `/context` and `/browser`, unlimited-round local MCP bridge, inline VM media & attachments, live context window meter via `usage_update` + `PromptResponse.usage`, auto-title sync via `session_info_update`, structured `plan` checklists, typed VM tool-call kinds with local `cwd` path mapping, cloud subagent cards, and native prompt suggestions).
- **Split Concurrency Lanes (`mused-core`, `mused-acp`):**
  - Separated chat streaming, local MCP tool execution, and browser/media I/O onto independent lanes (`media_gw` dedicated Noise-XX gateway, full-duplex multiplexed `StdioMcpClient`, immediate local MCP tool-call dispatch while VM browser/subagents run, concurrent permitted MCP tool calls, overlapping `session/prompt` cancellation, and concurrent media downloads).
- **Strict Thread & Project Context Isolation (`mused-core`, `mused-acp`):**
  - Added Turn-1 `[Session & Project Isolation Scope]` + ACP turn-lifecycle guidance, expanded `event_session_id` stream filtering, session-scoped live browser views, per-session VM upload paths, preamble deduplication across idle `session/close` -> `session/load` (`preamble_hash`), and automatic catch-up delivery of missed proactive Muse background updates (`last_delivered_seq`).
- **Zero-Dependency Native Installers (`install.sh`, `install.ps1`):**
  - Rewrote both POSIX and PowerShell installers to download and verify prebuilt native archives against `SHA256SUMS.txt` with tar/zip-slip validation, atomic binary installation, and zero Python/`uv`/Node.js dependencies.
- **Self-Replacing Native Updater (`mused update`):**
  - Replaced `uv`/`pipx`/`pip` updater backend with direct GitHub Releases native archive download, constant-time SHA-256 verification, tar/zip-slip checks, and atomic executable replacement.
- **Upgrading from `0.1.x`:**
  - Existing `0.1.x` users can upgrade seamlessly via either `mused update` (via the stdlib-only `0.2.0` migration bridge wheel) or re-running `install.sh` / `install.ps1`, preserving `~/.config/mused/` credentials with zero re-login required.
- **Serial Staged CI & Release Workflows:**
  - Migrated `.github/workflows/ci.yml` (`lint` -> serial `test` on Linux/macOS/Windows) and `.github/workflows/release.yml` (`test` -> serial 5-target `build` with static musl checks & macOS ad-hoc `codesign` -> `release` with `SHA256SUMS.txt` and Sigstore SLSA build provenance attestations). Every action is pinned to a 40-character commit SHA.

### Fixed

- **ACP Tool-Call & Media Streaming Reliability:**
  - Captured `` ```mused-tool-call `` blocks emitted inside `commentary` messages, inline mid-line fences (`prose: ```mused-tool-call`), and single-line JSON fences (`` ```mused-tool-call {...} ``` `` with space instead of newline, including nested backticks inside JSON strings and multi-block lines) across arbitrary chunk splits.
  - Auto-repaired minor structural JSON omissions (such as missing trailing closing braces on large `workspace.write_file` payloads) and returned actionable parse errors to Muse for automatic self-correction instead of silently dropping malformed tool-call blocks.
  - Rewrote plain Markdown `[label](sandbox://workspace/...)` links inline alongside `![alt](...)` image links (embedding media inline and linking non-media files locally), and reported errors cleanly on empty HTTP `202` MCP responses.

### Removed

- Removed legacy Python package sources (`mused/`, `tests/`, `pyproject.toml`) and PyPI publishing job.

## [0.1.1] - 2026-12-22

### Added

- **Auth:** `mused login` now attaches to an already-running Chromium browser with remote debugging enabled by default (`DevToolsActivePort` or `127.0.0.1:9222`), opens `https://muse.ai/` in a new tab, and leaves the browser open after capturing cookies.
- **Auth:** Added `--cdp-url` (`MUSED_CDP_URL`) and `--no-attach` flags to `mused login`.

### Fixed

- **Auth:** Isolated Chromium fallback now passes `--use-mock-keychain` (macOS) and `--password-store=basic` (Linux) to avoid OS keyring stalls, and captures browser `stderr` diagnostics on startup errors.
- **ACP:** Downloaded Muse media attachments now render as clean Markdown embeds and bullet links under `**Attachments:**` instead of raw `ResourceContentBlock` chunks.

## [0.1.0] - 2026-12-22

Initial public release of `mused`, an unofficial muse ACP & MCP Server for personal Muse (`muse.ai`) cloud agents.

### Security

- ACP: edits, writes, and patches targeting `.git/**` always require an explicit permission prompt (never auto-approved or cached); unknown permission option IDs now fail closed; MCP server-level remembered decisions work for dotted server names.
- ACP: sessions whose `cwd` is a filesystem root, `$HOME`, or `~/.ssh` / `~/.aws` / `~/.gnupg` / `~/.config` no longer get local workspace tools or automatic patch application.
- ACP: `/push-cwd` permission prompts include a preview of the files to upload; `/approve <id>` now requires an explicit decision.
- CLI: new `mused push-cwd --dry-run` lists files, count, and total size without contacting Muse; sensitive home subdirectories are refused as sync roots; `mused login --manual` warns about terminal scrollback; `--json` output redacts credential-like keys.
- MCP: `muse_upload`, `muse_send`, and `muse_download` local paths are confined to the working directory and the download directory unless `--allow-any-path` / `MUSED_MCP_ALLOW_ANY_PATH=1` is set.
- Auth: CDP login only accepts a loopback DevTools WebSocket URL on the launched port; cookie-bearing muse.ai requests no longer follow redirects; a verified login removes the stale `cookies.txt.bak`.
- Installer: `install.sh` passes `GITHUB_TOKEN` to `curl` via a temporary `0600` config file instead of the command line and disables redirects for the `wget` fallback.
- Release: all GitHub Actions are pinned to commit SHAs; releases publish `install.sh` and `install.ps1` covered by `SHA256SUMS.txt` plus build provenance attestations.

### Added

- **Core Gateway & Client (`mused/core/`):**
  - Noise-XX WebSocket and protobuf gateway with bundled protocol descriptors loaded via `importlib.resources`.
  - Zero-Node.js authentication via local Chromium CDP WebSocket plus `--manual` cookie import (`Cookie:` header, cURL, Netscape `cookies.txt`, JSON) and `mused logout`.
  - Live `delta_stream` and history parser with commentary classification, interactive choice/widget extraction, and chunked file upload/download.
  - Self-healing live usage/quota client (`fetchSubscriptionAction`) with automatic `Next-Action` ID rediscovery and reset countdown formatting.
  - Cross-platform configuration and state storage (`MUSED_*`, `XDG_*`) with POSIX `0600` atomic writes and cross-platform file locking.
  - Local project registry, `SKILL.md` discovery and VM sync, `.gitignore`-aware workspace delta sync, and `git apply` patch workflow.
  - Explicit-only self-updater (`mused update`) supporting stable/canary channels, installer method detection (`uv`, `pipx`, editable git, `pip` venv, system), and `SHA256SUMS.txt` verification.
- **Plain-Text CLI (`mused/cli/`):**
  - Full `mused` command suite with strictly plain-text output and `--json` support across all subcommands (`login`, `logout`, `doctor`, `usage`, `wake`, `update`, `acp`, `mcp`, `threads`, `send`, `history`, `memory`, `tasks`, `permissions`, `files`, `upload`, `download`, `config`, `skills`, `push-cwd`).
- **MCP Server (`mused/mcp/`):**
  - Harness-agnostic FastMCP server exposing 25 general tools over `stdio`, `streamable-http`, and `sse`.
  - Non-loopback HTTP/SSE bearer-token authentication guard (`--token` / `MUSED_MCP_TOKEN`) and opt-in `muse_raw` tool (`--enable-raw` / `MUSED_MCP_ENABLE_RAW=1`) with credential redaction.
- **ACP v1 Server (`mused/acp/`):**
  - Modular ACP v1 agent (`mused acp`) with persistent session mapping, native modes (`ask`, `auto_edits`, `full_auto`), and unified `session/request_permission` gating.
  - Confined local workspace tools (`workspace.read_file`, `workspace.edit_file`, `workspace.write_file`, `workspace.list_files`) supporting native ACP `fs/*` capabilities and inline diff previews.
  - Client-neutral local MCP bridge (`stdio`, `http`, `sse`), ACP slash command router, and native `prompt_suggestions_update` emission.
- **Distribution, CI & Repository Hygiene:**
  - Cross-platform `uv`-backed one-liner installers (`install.sh` and `install.ps1`) with `--canary`, `--version`, `--dry-run`, and SHA-256 verification.
  - GitHub Actions CI matrix (Linux, macOS, Windows × Python 3.10–3.13), wheel smoke test, and tag-triggered GitHub Release workflow with `SHA256SUMS.txt` and opt-in PyPI Trusted Publishing.
  - MIT License, `SECURITY.md`, `CONTRIBUTING.md`, issue forms, and pull request template.

[Unreleased]: https://github.com/moccalatte/mused/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/yodeput/mused/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/yodeput/mused/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/yodeput/mused/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/yodeput/mused/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/yodeput/mused/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/yodeput/mused/releases/tag/v0.1.0
