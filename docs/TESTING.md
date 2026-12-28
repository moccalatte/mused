# Testing evidence

What has actually been exercised live, and what has not. Automated
tests: `cargo test --workspace` (425 tests), plus `cargo fmt --check`
and `cargo clippy --workspace --all-targets -- -D warnings`, all green
on Linux.

Live checks below were run on 2026-12-27 against a real Muse account
on a Linux home server. They prove the paths worked that day; the Muse
protocol is unversioned and can change without notice.

## Proven live

| Area | Evidence |
| --- | --- |
| Login / doctor | Saved cookies reused across days; `doctor` authenticated, smart-approve on. |
| MCP delegate (11 tools) | Send, wait, follow-up in the same thread, file download byte-exact. |
| MCP full (27 tools) | Tool list exact; read-only sweep (status, threads, files, memory search, tasks, approvals, projects, usage, feed) all OK. |
| Supervisor delegation | A non-Muse model (via a local gateway) drove mused MCP, received the result, sent a correction in the same thread, got the corrected answer. |
| ACP direct prompt | Session opens in `smart` mode; slash commands listed (18) and run. |
| T3 Code UI | mused registered as a local ACP provider; prompt typed and submitted in the web UI, reply shown; thread history survived a server restart. |
| Troupe UI | mused added as a custom ACP agent through Settings; prompt submitted in the UI, reply shown; chat survived a server restart. |
| Cancel mid-turn | Long streaming reply cancelled from the UI; output stopped, next prompt answered normally. |
| Red tier | Permanent-delete request prompted for permission in both `smart` and `full_auto`; denying left the file intact. A dummy `.env` read was refused. |
| Approval watcher | A real Sentinel egress approval (HTTP POST, yellow) for the delegated session was auto-approved once and the request completed; the decision was written to `approvals.log`. |
| Approvals poll / manual decide | A pending approval (smart-approve off) appeared in `muse_approvals`, was allowed once via `muse_approve`, and the task completed. |
| Image generation | Generated image downloaded and verified (WebP, 1600×1600). |
| ACP media render | Remote-client simulation over SSH (Windows cwd, client fs caps): image prompt returned a native ACP `image` block compressed to fit strict client block budgets (JPEG 512×512, 25,032 bytes, 33,426 serialized JSON chars vs a 64 KiB client bound; before compression a 379,962-byte WebP was a ~507 KB block and was replaced by an oversized-content marker). Also proven visually in a Troupe web UI (separate Chrome profile): the generated solar-panel image rendered inline at 512×384 with no oversized marker. |
| ACP full-file media delivery | Generated media on a remote (client-side) workspace is written byte-identical into `<cwd>/mused-media/` on the client (base64 parts via `fs/write_text_file`, one client-terminal decode, hash-suffixed name, never overwrites) and returned as a `resource_link` to the client path plus a plain-text location line, so clients that render local media links show full resolution instead of the compressed preview. Live simulation: 340,082-byte WebP delivered to a Windows quick-chat cwd, smart mode auto-approved the save, no preview duplicate. Preview encoding also spends the full block budget (photo-like fixture 768px/45,194 wire chars → 896px/51,306; text/screenshot → 1024px lossless WebP). Fallback when the client terminal is unavailable: compressed preview plus an honest note. |
| Video assembly (not generation) | One delegated prompt had Muse assemble a 6 s kinetic-typography MP4 with code/FFmpeg on its VM (3 scenes, 1280×720, H.264, 30 fps, 180 frames, 88,340 bytes); downloaded via `mused download`, ffprobe-verified, and frames at 1/3/5 s checked readable. Turn took 30 s. |
| Research / browser | Web research and a small browser task completed in one delegated prompt. |
| Files | Upload then download round-trip, identical MD5. |
| Memory | Read-only memory search via MCP and CLI. |
| Scheduled tasks | A task created by prompt appeared in `muse_tasks`, was deleted via `muse_task_delete`, list returned to baseline. There is no direct create tool; creation goes through a prompt. |
| Threads | List, create, history via MCP and CLI. |
| Desktop tools | Off by default (not listed). With `MUSED_DESKTOP_TOOLS=1`, 19 tools listed and a desktop screenshot was captured and verified as a valid JPEG. |
| Multi-account | Dummy second account: isolated `auth.json`, `accounts` listing, invalid names rejected, default logout left the other account untouched, main account still authenticated. |
| Session-less send | `muse_send` without `session_id` resolves the destination thread and returns its real `session_id` with the completed reply. |
| Remote (client-side) workspace | ACP client simulated over SSH with a Windows cwd (`C:\Users\...\project`) while mused ran on Linux: initialize 3.6 s, session in `smart` mode, `workspace.read_file`/`write_file` routed through client `fs/*` with Windows paths and the written content verified client-side. Text read/write/edit route this way; list/glob/grep/delete/move are refused with a clear error, and `run_command` requires the client terminal capability (`allowTerminal`) instead of running on the mused host. |
| Minimal first-message scaffold + lazy context | Turn 1 carries only a minimal scaffold after the user prompt (cwd-is-local + thread scope, numbered choices, one-line tool protocol with JSON example, names+required-args catalog): 399 bytes after the prompt for a plain quick-chat (was ~1,366; verified via `history`, image prompt total 429 bytes). Heavy blocks (full isolation/sandbox-link rule, full catalog with descriptions/server instructions/diagnostics, context files, skills catalog, custom instructions) are lazy: they ride the first local tool result, `/reload`, or post-compaction refresh. Conditional since 8ad8a2a: a plain quick-chat prompt with no local-work signal (file/folder/path/extension/code terms, ID+EN) carries NO scaffold at all — the user's words only; the scaffold is injected on the first prompt that signals local work, and project cwds always scaffold on turn 1. Live over SSH ACP (Troupe-sim, Windows cwd): image prompt returned an image block; client-fs read+write succeeded with the lazy flush in the tool result, exact reply, and numbered choices were followed. Names-only catalog and an inline one-line protocol both proved too weak live (model searched its own VM / distrusted the format); required args + `[Local tools]` fenced example is the smallest proven form. Follow-ups carry no scaffold. |
| OpenAI-compatible endpoint (`mused serve`) | Live on loopback with bearer auth: unauthenticated 401, `/v1/models` lists `muse`/`muse-side`/`muse-main`/`muse-ephemeral`, side-chat turn 13.3 s exact reply, incremental follow-up recalled the code in 5.1 s (only the new message sent), SSE streaming chunks + `[DONE]`, client-tool emulation with one repair turn when `tool_choice=required` is ignored. Ephemeral = fresh thread per request (account long-term memory is shared across threads, so it is not amnesia). Streaming delivers content at turn end, not token-by-token. |
| `mused serve` exhaustive QA (2026-12-28) | Mock-backend matrix in `crates/mused-mcp/src/openai.rs` (22 tests, real HTTP on loopback): models list/get/alias/case/404, bearer + `x-api-key` + Origin/Host rebinding guards, OpenAI-shaped 400/404/405/413 errors with `param`, stream chunk order + `include_usage` + validation-as-HTTP-status, side incremental/cache-retry/divergent-branch, parallel conversations not crossing, ephemeral create+delete (incl. on error/timeout), main serialized, state persistence across restart at `0600`, tools auto/parallel/required+repair/forced/none/legacy `functions`, tool-result naming by `tool_call_id`, schema-change preamble resend, content parts + `data:` image upload + http-image placeholder, sampling params accepted-and-ignored, `response_format` json fence-strip, reply media embed-or-name with no `sandbox://`/host-path leak, pending-approval surfacing, sanitized upstream errors, disconnect-mid-stream cache recovery, non-loopback-without-token refusal, port-conflict error, `conversation_id` traversal hashed. Fresh binary on an alt port: 18/18 protocol checks. Live via the OpenAI Python SDK (3.76.1) against the deployed endpoint: models, wrong-token 401, ephemeral exact reply 20.5 s, stream + usage 5.8 s, side code recall across turns, required tool call + tool-result follow-up; curl authed 200 / unauthed 401; token absent from the service log. Live image request on the pre-QA binary returned text only (media resources were dropped) — the download-and-embed fix is mock-proven and needs a live retest after deploy. Gateway (9Router/Pi) re-check also belongs after deploy. |

| Overnight sweep fase A+B (2026-12-28) | ACP/MCP/CLI/classifier/resilience sweep against the debug binary with isolated dummy accounts plus mock-backend tests. Fixed and regression-tested: cross-field approval smuggling (benign headline hiding a delete command / webhook URL / send tool — was green/yellow, now worst-field wins on every gate), secret-denylist gaps (`.htpasswd`, `.vault-token`, service-account keys, `.azure/`, …), `rsync`/`scp` ProxyCommand transports (red), `git apply`/`am` (prompt), an MCP `timeout: 1e308` argument that killed the server process, CLI float flags panicking on `inf` / silently accepting `nan`, CLI transfers lacking the secret-path guard, and empty ACP prompts burning an upstream turn. Pi (coding agent) through a local gateway to `mused serve`: request captured at a local sink is small (5.5 KB: 2.4 KB system, 4 tools, streaming with usage), history matching is sound within a session, and a live tiny prompt through the gateway answered exactly in 4.7 s — the earlier 240 s timeouts were a long/approval-stalled upstream turn outliving the client/gateway timeout (server default 600 s), with the retry queueing behind the still-running turn; README documents the timeout alignment. A non-streaming gateway appending `data: [DONE]` to a JSON body is a gateway-side bug, not mused's (direct non-streaming returns clean JSON). |

## Proven impossible / blocked (with evidence)

- **Video generation** on the test account: the service replied
  "Video generation isn't available in your country or region." This
  is an account/region restriction, not something mused can bypass.
  Assembling video with code/FFmpeg is a different path and is proven
  above.
- **Windows/macOS builds of this fork**: cross-checking from Linux
  stops at the C toolchain (`ring` needs `x86_64-w64-mingw32-gcc` for
  Windows and a macOS SDK/clang for Darwin targets), neither available
  on the test machine. The codebase is cross-platform upstream, but
  this fork's binaries are only proven on Linux.

## Not yet proven

- Two real accounts live at the same time (multi-account isolation is
  proven with a dummy account; a second real login was not available).
- Steering with a correction message mid-turn (cancel is proven).
- `delegate_task` inside T3 targeting mused (supervisor delegation is
  proven via MCP instead).
- Session-less send on accounts with more than 100 active threads: by
  design it fails closed (`still_running`, no guessed session) rather
  than risk resolving the wrong thread; name the session instead.
- ACP `session/load`/`session/resume` for an unknown session id
  attaches a local session by that id (history replay is best-effort)
  instead of erroring, so a client can reattach after a restart
  without mused knowing the thread; the id only proves itself on the
  first prompt. Ghost ids therefore appear in `session/list` until
  deleted. Approval prompts have no server-side timeout: they wait
  for the client to answer, cancel, or disconnect.
