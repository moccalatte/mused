# Security Policy

> **Disclaimer:** `mused` is an unofficial muse ACP & MCP Server for personal Muse (`muse.ai`) cloud agents and is not affiliated with or endorsed by Meta AI or Muse.

## Supported Versions

Security fixes are applied to the latest release on the active minor series:

| Version | Supported |
| :--- | :--- |
| `0.3.x` | Yes |
| `0.2.x` and earlier | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues or pull requests.

Instead, report them privately using GitHub Security Advisories:

- <https://github.com/moccalatte/mused/security/advisories/new>

Include as much detail as possible to help reproduce and assess the issue:

- Affected `mused` version (`mused --version`), OS, and CPU architecture
- Component involved (CLI, auth/cookies, MCP server, ACP server, local workspace tools, updater/installers)
- Minimal reproduction steps or proof of concept
- Potential security impact and any suggested mitigation

We aim to acknowledge reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.

## Credential and Cookie-Jar Hygiene

`mused` stores Muse authentication cookies and local state in your user config directory:

- Default path: `~/.config/mused/accounts/default/auth.json` inside `0700` account directories (override with `MUSED_CONFIG_DIR`, `MUSED_AUTH_FILE`, `MUSED_COOKIES_FILE`, or `XDG_CONFIG_HOME`).
- Companion state files: global `config.json` plus per-account `accounts/default/{sessions.json,workspaces.json,projects.json}`.

Security practices built into `mused` and recommended for operators:

- **Restrictive permissions (`0600`):** On POSIX systems, `mused` creates account directories with mode `0700` and writes credentials and state files atomically via temporary-file replacement with mode `0600`. On Windows or shared systems, ensure your user profile directory has private NTFS ACLs.
- **Never share or commit credentials:** Keep `auth.json` (and any exported `cookies.txt`) out of version control, chat logs, screenshots, and bug reports. Treat your Muse session cookies as equivalent to account credentials.
- **Revoke local state when done:** Run `mused logout` to remove stored cookies when decommissioning or sharing a machine.
- **No passive network calls:** `mused` performs zero background telemetry or passive version checks; update queries only run when you explicitly invoke `mused update`.

## HTTP and SSE MCP Server Guidance

The default `mused mcp` transport is `stdio`, which communicates only with the local spawning client over standard input/output.

If you expose `mused mcp` over HTTP (`--transport streamable-http` or `--transport sse`):

- **Prefer loopback binding:** Bind to `127.0.0.1`, `localhost`, or `::1` whenever possible.
- **Require bearer authentication off-loopback:** Non-loopback hosts (such as `0.0.0.0`) are refused at startup unless `--token` / `MUSED_MCP_TOKEN` is configured or `--allow-unauthenticated` is explicitly passed. Bearer tokens are verified in constant time. Always generate a high-entropy token (for example, `openssl rand -base64 32`) and pass it via `MUSED_MCP_TOKEN` rather than process command-line arguments where other local users can inspect `ps` output.
- **Terminate TLS in front of remote listeners:** Never send bearer tokens over plaintext HTTP across untrusted networks; place a TLS-terminating reverse proxy (or private mesh/VPN) in front of any non-loopback listener.
- **DNS-rebinding guard:** Requests with a non-loopback `Host` header (`127.0.0.0/8`, `localhost`, `::1`, with or without a port), or a present non-loopback `Origin` header, are rejected with `403` before Bearer authentication — whether or not a token is configured. A request with no `Host` header is accepted (non-browser clients; browsers always send `Host`), as is one with no `Origin` header. Note this also means a remote client of a non-loopback bind must still present a loopback `Host` header; the Bearer token requirement for non-loopback binds is unchanged.
- **Keep `muse_raw` disabled unless needed:** The raw gateway route tool (`muse_raw`) is disabled by default and requires explicit opt-in via `--enable-raw` or `MUSED_MCP_ENABLE_RAW=1`. Even when enabled, sensitive credential fields are redacted in responses, but you should only enable it for trusted clients. One route is blocked even when raw is enabled: `egress.approval.decide`, so approval decisions cannot bypass the once-only scope gate and audit log of `muse_approve`. That block covers only the decide route — `egress.permissions.revoke` and `egress.permissions.reset` through an enabled `muse_raw` are **not** blocked.

## ACP Workspace Confinement and Permissions

When running `mused acp`:

- **Session `cwd` confinement:** Local workspace tools (`workspace.read_file`, `workspace.edit_file`, `workspace.write_file`, `workspace.list_files`) resolve real paths strictly within the active ACP session `cwd` and reject path traversal (`../`) and symlinks that resolve outside `cwd`.
- **Unsafe `cwd` roots are refused:** If the session `cwd` is a filesystem root, your home directory, or a sensitive home subdirectory (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.config`), local workspace tools and automatic patch application are disabled for that session. Normal Muse chat keeps working. `mused push-cwd` and `/push-cwd` also refuse these directories as sync roots.
- **Worst-field classification:** Every structured signal in a permission request is judged and the worst tier wins — headline action, nested method/URL/domain, tool name, command, description, candidate paths, and generic argument values, on every gate (local edit/exec, patch, workspace sync, MCP tool, egress). A benign headline (a file read, an `ls`, a screenshot) cannot hide a nested delete command, webhook POST, or send tool. Scan caps (nesting depth, value counts) floor the tier at Unknown when exceeded, so flooding benign values cannot push a red signal out of view.
- **Permission gating:** Local file edits/writes, bridged local MCP tools, and Muse VM egress approvals are gated through ACP `session/request_permission` according to the session mode (`smart` by default, or `ask`, `auto_edits`, `full_auto`). Use `ask` when working on sensitive repositories.
- **Smart auto-approve (tiered, default on):** The classifier is a string-matching heuristic, **not a sandbox and not proof of safety**, and it is fail-closed by default: anything not proven to match the narrow green allowlist prompts as Unknown, and recognized danger patterns classify red/yellow. In `smart` mode, green actions (allowlisted reads — only explicit read families proven non-secret; cloud/infra CLI reads such as `aws`/`az`/`gcloud` are not green in general, and other `describe`/`list`/`show`-style commands prompt — research/GET, workspace file edits, media generation, tests/builds, `git status`/`diff`/`log`, `git add <named paths>`, `git commit`) and yellow actions (package installs, `git push` commands the classifier recognizes as non-force — a recognized pattern, not a guarantee about the push — downloads, ordinary POSTs, desktop screenshots, writing `package.json`/`Makefile`/`build.rs`/scripts, patch rename/copy) are auto-approved in the same supervising session and logged. Egress approval metadata carries the endpoint, not the payload: a POST uploading a file is indistinguishable from an ordinary POST at the gate and tiers yellow (proven live with a dummy `.env` upload to httpbin); treat yellow egress as trusted-worker territory. Yellow is not a workspace-scope guarantee for shell commands or network egress — the gate does not confine where a yellow command or POST may reach; the scope mechanisms are `cwd` confinement for local file tools, session attribution in the approval watcher, and the approval log. **Recognized red patterns are never auto-approved at the gate in any mode** — including `full_auto`, remembered allows, and read-only hints: checkout/payment/purchase/transfer, opening or sending credentials or secrets, recognized permanent-deletion or force-push patterns (the spellings the classifier knows — not a guarantee that every destructive form is caught as red; unrecognized forms fall to Unknown and prompt), sending messages/posts/email to third parties, `sudo`/`chmod`/`chown`, permission/security/account changes, `curl|sh`, clipboard reads, a patch that deletes a file, a content-reading glob that can expand to a secret file (or a bare `*` dump), and a dangerous environment assignment (loader/pager/startup-hook hijack) always prompt a human. Unknown or ambiguous actions fail closed, prompt, and are not auto-approved in any mode — including `git add .`/`-A`/`--all`, archiving a whole directory tree (`.`/`~`/`/`/`..`), uploading an archive, and an environment assignment whose name is not on the safe allowlist. `mused doctor` and ACP `/status` show smart approve on/off and the active profile.
- **Kill switch:** `MUSED_SMART_APPROVE=0` (also `false`/`off`/`no`) or `--no-smart-approve` stops smart approval, remembered-allow auto-approval, and the read-only bypass in every mode; a remembered deny stays fail-closed. It does **not** switch off the `auto_edits`/`full_auto` modes themselves: confined green/yellow actions those modes auto-approve still auto-approve with the kill switch on (red/unknown still prompt). Use `ask` mode to prompt for everything.
- **Explicit exception — project code execution:** Tests, builds, and installs execute the project's own code, and smart mode trusts workspace code. The tier judges the direct action, not the contents of the script/test/build being run, so code inside a test or build script can produce effects that would be red if requested directly. "Red never auto" describes the gate, not a guarantee that such effects are impossible. If you do not trust the workspace code, use `ask` mode (the kill switch alone does not turn off `auto_edits`/`full_auto` mode approvals).
- **One-shot egress allows only:** There is no always/domain/session allow scope on any decide path, including the CLI and `muse_raw`. ACP egress options are `allow_once`/`reject_once` only; slash `/approve` offers no session allow; MCP `muse_approve` accepts scope `once` only at every tier; `mused permissions approve` accepts once only and logs the manual decision; and `muse_raw` is blocked from the `egress.approval.decide` route. Broader allow scope is rejected, not downgraded to once. Every tier, red/unknown included, can only be allowed manually, once. Limits: the raw block covers only the decide route (`egress.permissions.revoke`/`reset` via an enabled `muse_raw` are not blocked), and slash `/approve` still offers `reject_always`, a standing reject — not an allow.
- **Approval log (best-effort):** Auto-approvals — smart, `auto_edits`, `full_auto`, remembered, and read-only bypass — manual `muse_approve`/CLI `permissions approve` decisions, and manual ACP prompt decisions (allow and deny, marked `[manual:<option>]`) are recorded as JSONL in `approvals.log` in the config directory (mode `0600` on Unix; a symlink at that path is followed). Logging is best-effort: a failed write does not block the approval, so the log is not an absolute record; slash `/approve` decisions are written to it as manual decisions. Summaries are pattern-redacted, but redaction is not a guarantee — a short plain secret in a command or URL may survive it; treat the log as sensitive.
- **Approval watcher is fail-closed:** During MCP `muse_send`/`muse_wait_reply`, only green/yellow approvals where **every** session id in the approval metadata equals the session being sent to / waited on are auto-approved (all-match, not any-match). Unscoped, mixed- or foreign-session, and unknown-session approvals are only reported as pending, never auto-approved; red/unknown likewise stay pending. Approvals already pending at the watcher's first poll (baseline) are reported marked `preexisting` and never auto-approved, even if green/yellow and ours. A `root_agent_id`/`root_agent_ids` claim does not veto: root ids name the agent instance, not the session, and a real Sentinel approval always carries its own thread's root beside `session_ids` — the exhaustive, entirely-ours session list is the mapping proof for the root (a root claim with a foreign, mixed, or missing session list still fails closed, and on the ACP path a root that disagrees with a known root vetoes). This trusts Sentinel's session-attribution completeness, the same trust a rootless approval already required. `muse_approve` remains an explicit manual decision, logged with its tier. Watcher auto-approve was live-tested 2026-12-27 and failed on the old root veto; the fixed attribution is covered by tests but not yet re-proven live.
- **Mode typo fails closed:** An unrecognized `MUSED_DEFAULT_MODE` value (for example a typo of `ask`) falls back to `ask`, never to an auto-approving mode. Check the effective mode with `mused doctor` or ACP `/status` if you set this variable. (The `--mode` CLI flag is validated strictly.)
- **Media generation:** Classified green, but live generation (image or video) is not yet proven; availability depends on the Muse account and region (video in particular).
- **Delegate profile is not a sandbox:** `mused mcp --profile delegate` exposes only an 11-tool subset (of 27); tools outside the profile are not listed and cannot be called, but the exposed tools keep their full effect.
- **Desktop tools default off:** The 19 built-in `desktop.*` computer-use tools are not exposed unless `MUSED_DESKTOP_TOOLS=1` is set.
- **`.git` metadata always prompts:** Any edit, write, or patch that targets a path inside `.git` (for example `.git/config` or `.git/hooks/*`) always shows an explicit permission prompt with a warning, even in `auto_edits` / `full_auto` mode and even if a remembered allow was chosen earlier. Such approvals are never cached. Without a client that supports permission prompts, these changes are refused.
- **Unknown permission responses fail closed:** A permission response whose option ID was not offered is treated as a rejection.
- **Secret-path denylist:** Local file read/list/glob/grep tools, MCP upload/download/send, and CLI `upload`/`send --file`/`download` refuse secret paths — `.env` and variants, `*.pem`, `*.key`, `id_rsa*` and other private keys, cookie and `auth.json` files, and anything under `.ssh`, `.aws`, or `.gnupg` — unless `MUSED_ALLOW_SECRET_READ=1` is set explicitly. Workspace sync (`/push-cwd`) and skill sync apply the same denylist during scanning/collection: secret files are skipped, only their count is reported, and their names are not sent. The denylist matches names/paths only — it does not inspect inodes or archive contents, so a hardlink with an innocuous name pointing at a secret file, or an archive that contains a secret file, is **not** caught and can be read, synced, uploaded, or downloaded. The `/push-cwd` permission prompt still lists the files that will be uploaded (`mused push-cwd --dry-run` previews from a terminal); workspace scanning also honors `.gitignore`, skips VCS/build directories, and applies size caps.

## Known Limitations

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

## MCP Local Path Confinement

By default, `mused mcp` only accepts local paths for `muse_upload` (`local_path`), `muse_send` (`files`, `images`, `download_dir`), `muse_wait_reply` (`download_dir`), and `muse_download` (`dest_path`) when the resolved path (after following symlinks) lies inside the server's working directory or the mused download directory. Other paths return a structured `path_not_allowed` error. To lift this restriction for trusted clients, start the server with `mused mcp --allow-any-path` or set `MUSED_MCP_ALLOW_ANY_PATH=1`.

## Release Integrity and Trust Model

No release of this fork has been published yet; until one is, build from source (see README) and treat the installers and `mused update` as not yet usable. When releases are published at <https://github.com/moccalatte/mused/releases>, they will be built by the `Release` GitHub Actions workflow from a version tag. Every third-party action in CI and release workflows is pinned to a full 40-character commit SHA.

Each such release will publish these assets:

- prebuilt native archives for Linux (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`), macOS (`aarch64-apple-darwin`, `x86_64-apple-darwin`), and Windows (`x86_64-pc-windows-msvc`),
- the installers `install.sh` and `install.ps1`,
- `SHA256SUMS.txt`, covering all of the files above.

What each mechanism protects against:

- **SHA-256 checksums (integrity):** `mused update` and the `install.sh` / `install.ps1` installers verify the downloaded archive's SHA-256 digest against `SHA256SUMS.txt` and delete any unverified or mismatched artifact before extracting or replacing the binary. Archive extraction also validates every tar/zip entry against path traversal and zip-slip. Checksums detect corrupted or swapped downloads, but `SHA256SUMS.txt` is served from the same release as the archive, so on their own they do not prove who built the files.
- **GitHub artifact attestations (build provenance):** For tagged releases, the workflow creates signed SLSA build provenance attestations (via Sigstore) for every platform archive, both installers, and `SHA256SUMS.txt`. An attestation proves that a file was built by this repository's release workflow at a specific commit. This is the stronger check.

Verify a downloaded release asset with the GitHub CLI:

```sh
gh attestation verify mused-<version>-x86_64-unknown-linux-musl.tar.gz --repo moccalatte/mused
gh attestation verify install.sh --repo moccalatte/mused
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Trust boundaries to be aware of:

- **`curl | sh` installs:** Piping `install.sh` from `raw.githubusercontent.com/.../main/install.sh` trusts the current `main` branch and GitHub's TLS delivery at that moment. For a verifiable install, download `install.sh` (or `install.ps1`) from a tagged GitHub Release, check it with `gh attestation verify` and `SHA256SUMS.txt`, read it, and then run it.
- **`--canary` builds:** `install.sh --canary`, `install.ps1 -Canary`, and `mused update --canary` target pre-release canary builds that may contain unreviewed changes. Use the stable channel for anything security-sensitive.
- **`GITHUB_TOKEN` in installers:** The optional token is sent only to `api.github.com` release-metadata requests, never to asset downloads. `install.sh` passes it to `curl` through a temporary `0600` config file (never on the command line) and disables redirects (`--max-redirect=0`) for the `wget` fallback.
