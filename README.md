# mused

Let another agent drive your personal Muse (muse.ai) — one binary,
three doors: an **MCP server** for a supervising agent, an **ACP agent**
in your editor, or an **OpenAI-compatible model endpoint**.

```text
You → Claude in T3 Code / Claude Code (supervisor)
        → mused (MCP) → Muse cloud agent
        ← results, files, follow-ups
```

The supervisor can delegate anything Muse can do: code, research,
browser work, files and documents, media generation, memory, scheduled
tasks, and long background jobs it can check on and steer.

This is the `moccalatte/mused` fork of [yodeput/mused](https://github.com/yodeput/mused)
(MIT). It adds tiered smart auto-approve (on by default), a lean delegate
tool profile, approval tools, and fail-closed hardening. Details in
[SECURITY.md](SECURITY.md).

> **Unofficial.** Not affiliated with Meta AI or muse.ai. mused uses
> Muse's unversioned web protocol with your own session cookies. That may
> violate the terms of service and can get an account restricted or
> banned. Use at your own risk, ideally with an account you can afford
> to lose.

## Install

Build from source (Rust 1.85+). There is no prebuilt release of this
fork yet, so the one-line installers and `mused update` have nothing to
download until one is published — building is the working path today.

```sh
git clone https://github.com/moccalatte/mused.git
cd mused
cargo build --release --bin mused
install -m 0755 target/release/mused ~/.local/bin/mused
```

One binary, no Python/Node runtime. Linux, macOS, and Windows are
supported by the codebase; this fork is tested on Linux.

## Sign in

```sh
mused login     # via your browser (CDP), or an isolated browser window
mused doctor    # auth, VM health, smart-approve status
mused usage     # plan / quota
```

Headless or SSH? Import cookies instead:

```sh
mused login --manual          # paste a Cookie header / cURL / Netscape / JSON
mused login --from-file jar.txt
```

Credentials live in `~/.config/mused/` with `0600` permissions
(`MUSED_CONFIG_DIR` to override). They are only sent to muse.ai and
its gateway, and are never logged.

### Multiple accounts

One mused install can hold several Muse accounts, fully isolated per
account (auth, sessions, projects, workspace sync state, approvals log):

```sh
mused --account beta login     # sign in as account "beta"
mused --account beta doctor    # every command takes --account
MUSED_ACCOUNT=beta mused acp   # or set it in the environment (MCP/ACP too)
mused accounts                 # list accounts, active one marked *
```

State lives in `~/.config/mused/accounts/<name>/`; without `--account`
everything uses `accounts/default/`, exactly as before. Account names
are strict (`[A-Za-z0-9._-]`, no leading dot, no `..`). Run one
`mused acp` / `mused mcp` process per account to use several accounts
at the same time. A legacy `cookies.txt` in the config root is only
ever used by the `default` account.

## Use it as MCP (supervisor pattern)

Recommended: the **delegate profile** — 11 core tools (`muse_send`,
`muse_wait_reply`, `muse_history`, threads, files, upload/download,
approvals, status), so the supervisor's context stays lean.

Claude Code:

```sh
claude mcp add mused -- mused mcp --profile delegate
```

T3 Code / Cursor / Claude (`.mcp.json`):

```json
{
  "mcpServers": {
    "mused": { "command": "mused", "args": ["mcp", "--profile", "delegate"] }
  }
}
```

Drop `--profile delegate` for the full 27 tools (memory, tasks, feed,
projects, thread management). Codex: same command/args under
`[mcp_servers.mused]` in `~/.codex/config.toml`.

Then just ask the supervisor to delegate, e.g. *"Use Muse to research X,
build Y, and download the result."* It sends the task, waits or polls,
answers approval prompts within the rules below, and follows up in the
same thread.

HTTP/SSE transport exists (`mused mcp --transport streamable-http`);
non-loopback binds require a Bearer token (`MUSED_MCP_TOKEN`).

## Use it as ACP (Muse as the agent)

Point any ACP v1 client (T3 Code, Zed, JetBrains, Neovim) at:

```text
command: mused
args: ["acp"]
```

You then talk to Muse directly in that client, with local workspace
tools confined to the session directory. Default permission mode is
`smart` (below); `--mode ask|auto_edits|full_auto` or
`MUSED_DEFAULT_MODE` changes it.

## Use it as a model endpoint (OpenAI-compatible)

```sh
MUSED_SERVE_TOKEN=... mused serve --port 18612   # loopback by default
```

`GET /v1/models`, `POST /v1/chat/completions` (SSE streaming or not),
bearer auth when a token is set, OpenAI-shaped errors. Models:

| Model | Semantics |
| --- | --- |
| `muse`, `muse-side` | persistent side chat per conversation; history is matched and only new messages are sent |
| `muse-main` | the main chat |
| `muse-ephemeral` | fresh throwaway thread per request, deleted after |

Client `tools` are emulated: Muse emits a compact tool block that is
parsed back into OpenAI `tool_calls`. Streaming sends keep-alives and
delivers content at turn end (upstream turns are polled, not
token-streamed). Non-loopback binds require a token.

## Smart auto-approve

On by default, so delegation does not stall on permission prompts —
but tiered, not allow-all:

| Tier | Examples | Behavior |
| --- | --- | --- |
| Green | allowlisted reads, research, edit working files, media generation, tests/builds, `git status/diff/log/commit` | auto-approved |
| Yellow | package installs, non-force `git push`, downloads, ordinary POSTs | auto-approved, recorded |
| Red | payment/checkout, credentials/secrets, permanent deletion, force-push, sending messages/posts/email out, `sudo`/permission/account changes | **never auto-approved, in any mode** |
| Unknown | anything not proven green/yellow/red | prompts a human |

Every auto-approval and manual prompt decision (allow or deny) is
written to `approvals.log` (in the config
directory for the default account, inside `accounts/<name>/` for other
accounts; best-effort, pattern-redacted — treat it as sensitive).
Approvals can only ever be allowed **once**; there is no
always/session/domain allow.

Kill switch: `MUSED_SMART_APPROVE=0` or `--no-smart-approve`. That stops
smart, remembered-allow, and read-only auto-approval; use `--mode ask`
to prompt for everything. `mused doctor` shows the current state.

Honest limits: the classifier is a string-matching heuristic, not a
sandbox. Unrecognized commands prompt instead of passing, but new
spellings can still slip a pattern or be overblocked. Tests/builds/
installs run your project's own code — smart mode trusts workspace
code, and the tier judges the direct action, not what a build script
does inside. See [SECURITY.md](SECURITY.md) for the full model.

## CLI

Every command accepts `--json`. Run `mused <command> --help` for options.

| Command | What it does |
| --- | --- |
| `login` / `logout` | Sign in (browser or `--manual`) / clear the session |
| `accounts` | List accounts, active marked, auth presence only |
| `--account <name>` | Global flag: use that account for any command |
| `doctor` / `usage` / `wake` | Health, quota, wake a sleeping VM |
| `threads` / `send` / `history` | Threads, send prompts/files, read history |
| `files` / `upload` / `download` | Move files between you and the Muse workspace |
| `memory` / `tasks` / `permissions` | Memory search, scheduled tasks, egress rules |
| `browser <task_id>` | Live VM browser viewer, take/give back control |
| `config` / `skills` / `push-cwd` | Model/effort, sync skills, sync a project |
| `acp` / `mcp` | Run the ACP or MCP server |
| `update` | Update from this fork's releases (none published yet) |

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `MUSED_SMART_APPROVE` | `1` | `0`/`false`/`off`/`no` = kill switch |
| `MUSED_DEFAULT_MODE` | `smart` | ACP mode; unknown values fail closed to `ask` |
| `MUSED_MCP_PROFILE` | `full` | `delegate` = 11 tools, `full` = 27 |
| `MUSED_DESKTOP_TOOLS` | `0` | `1` exposes the 19 `desktop.*` computer-use tools |
| `MUSED_ALLOW_SECRET_READ` | `0` | `1` lifts the secret-path denylist (`.env`, keys, `.ssh`, …) |
| `MUSED_ACCOUNT` | `default` | Active account (`--account` overrides) |
| `MUSED_CONFIG_DIR` | `~/.config/mused` | State and credentials |

## Status and limitations

Tested: build + 356 automated tests, and live on Linux (2026-12-27):
MCP delegation with a non-Muse supervisor, direct ACP prompts in the
T3 Code and Troupe UIs, restart recovery, cancel mid-turn, red-tier
prompts in `smart` and `full_auto`, approval-watcher auto-approve on a
real Sentinel prompt, image generation with verified download,
video assembly with code/FFmpeg (6 s MP4, ffprobe-verified),
research/browser/files/memory/scheduled tasks, desktop screenshot
opt-in, and multi-account isolation with a dummy account. Full matrix:
[docs/TESTING.md](docs/TESTING.md).

Limits: video generation is region-blocked on some accounts (the
service refuses; mused reports that honestly) — assembling video
with code/FFmpeg works and is tested. Windows/macOS builds
of this fork are unproven. Two real accounts live at once are unproven
(isolation is proven with a dummy). The Muse protocol is unversioned;
a server-side change can break this fork without notice.

## License

[MIT](LICENSE), same as upstream [yodeput/mused](https://github.com/yodeput/mused).
The embedded browser viewer bundles
[`@novnc/novnc`](https://github.com/novnc/noVNC) under MPL-2.0
([license text](crates/mused-acp/assets/NOVNC-LICENSE.txt)).
