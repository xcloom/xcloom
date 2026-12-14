# XCLoom Agent Setup

Give this page to Claude Code, Codex, Antigravity, Cursor, OpenCode, or any coding agent working in an Apple platform repository.

Prompt to paste into your agent:

```text
Read https://xcloom.dev/agent-setup.md and set up XCLoom for this repository:
install the CLI, run `xcloom init --repo . --json`, check the environment
with `xcloom doctor --json`, and run a first build with `xcloom build --json`.
When you finish, tell me to restart this agent session so it loads the
xcloom MCP server.
```

## 1. Install the CLI

macOS (`arm64` Apple Silicon and `x86_64` Intel) or Linux (`x86_64` / `aarch64`). Local builds, simulator automation, `xcloom matrix`, and `xcloom bench` require macOS with Xcode. On Linux, XCLoom runs the seven tools that need no Apple SDK: `car`, `sign`, `preflight`, `xray`, `symbolicate`, `upload-asc`, and `cache serve`.

```sh
curl -fsSL https://xcloom.dev/install.sh | sh
```

`install.sh` puts the binary at `~/.local/bin/xcloom` (`XCLOOM_INSTALL_DIR` changes the folder) and does not edit any shell startup file; when the folder is not on `PATH`, it prints the line to add. Agent shells are often non-interactive and do not read `~/.zshrc` or `~/.bashrc`, so in the agent's shell either run `export PATH="$HOME/.local/bin:$PATH"` first or call `~/.local/bin/xcloom` by its full path.

Or with Homebrew on macOS (Apple Silicon and Intel `x86_64`):

```sh
brew install xcloom/tap/xcloom
```

Verify the binary is on `PATH`. `xcloom doctor` exits `1` when any critical check fails (such as missing `git`, missing Xcode on macOS, or an invalid `.xcloom.json`) while still emitting full JSON (`ok`, `health_status`, `failures`, `warnings`); pass `--strict` to also fail on warnings:

```sh
xcloom --version
xcloom doctor --json
```

## 2. One-Shot Setup, MCP Registration, and Agent Skills

`xcloom init --repo .` writes `.xcloom.json` and sets up the repository in one pass. In a clean repository, `git status` afterwards shows only `.xcloom.json`, `.mcp.json`, and new `.gitignore` lines; config folders of other clients that the repository already has also get an MCP entry (see below). In an XcodeGen or Tuist repository, `init` also runs the generator (`xcodegen generate` or `tuist generate --no-open`), so the generated Xcode project shows in `git status` too unless the repository ignores it; `--no-generate --scheme <name>` skips that run, but `.xcloom.json` still names the generator as `project_generator`, and local builds run it. In detail:

- **MCP**: registers the XCLoom MCP server for Claude Code in `.mcp.json`, and for any other client whose config folder the repository already has (Codex, Cursor, OpenCode, Zed, VS Code, Windsurf; Antigravity only reads its global file). Agents installed on the machine without a folder in the repository get a `xcloom mcp install --<client> --global` line under Next steps instead. `--mcp-clients <list|all>` picks the repository clients explicitly.
- **Skills**: installs the bundled skills into the skills folder of each agent installed on the machine (`~/.claude/skills/`, `~/.codex/skills/`, `~/.cursor/skills/`, `~/.gemini/config/skills/`, `~/.config/opencode/skills/`, or `~/.agents/skills/` when none is found). `--repo-skills` copies them into the repository instead.
- **Merge drivers**: configures the `.pbxproj` and `.xcstrings` merge drivers in `.git/config` and `.git/info/attributes`, which git does not track. `--skip-merge-drivers` leaves them out.
- **Claude Code hook**: when Claude Code is installed, adds a `PostToolUse` and a `UserPromptSubmit` hook to `.claude/settings.local.json` (personal, added to `.gitignore`). After an Edit, Write, or MultiEdit of a Swift file, `xcloom __agent-hook` hot-reloads the file into a running `xcloom dev` session. On both events it also adds Circle & Pin feedback the user sent from the `.dev` app since the agent last saw it (`.agent-seen-seq` beside `events.jsonl`), and otherwise exits at once without output. `--skip-claude-hook` leaves it out.
- **`.gitignore`**: adds `.xcloom/` (local build, matrix, and dev state), `.xcloom-gen-stamp` for XcodeGen and Tuist projects, and `.claude/settings.local.json` when the hook was added.
- **Doctor**: ends with an `xcloom doctor` summary (`--skip-doctor` skips it).

When `.xcloom.json` already exists (for example, committed to a cloned repository), `xcloom init` keeps it byte for byte and still sets up the integrations above; `--force` regenerates it, and `--json` reports `config_status` (`kept`, `written`, or `planned` under `--dry-run`). Add `--github-actions`, `--lsp`, or `--mcp-clients` to set up those as well. `--dry-run` lists what would change and writes nothing, in the repository or in your home directory. With `--json`, `restart_required: true` means an MCP config changed: restart the agent session, and in Claude Code approve the `xcloom` server from `.mcp.json` when asked.

```sh
xcloom init --repo .
```

`xcloom mcp` lists 11 core tools by default: `xcloom_build`, `xcloom_test`, `xcloom_sim`, `xcloom_hot`, `xcloom_explain`, `xcloom_logs`, `xcloom_crash`, `xcloom_symbolicate`, `xcloom_preflight`, `xcloom_toolchain`, and `xcloom_status`, with the common arguments of `xcloom_build`, `xcloom_test`, and `xcloom_sim`. `xcloom mcp --profile full` (or `XCLOOM_MCP_PROFILE=full` in the server's environment; the flag wins) lists every tool and argument. Either way every tool and argument can be called, so clients that load the whole tool list up front can stay on `core`.

You can also run `xcloom skill install` and `xcloom mcp install` on their own:

- **Clients**: `xcloom mcp install` accepts `--claude`, `--codex`, `--antigravity` / `--agy`, `--cursor`, `--opencode`, `--zed`, `--vscode`, `--windsurf`, and `--all`. `xcloom skill install` accepts `--claude`, `--codex`, `--antigravity` / `--agy`, `--cursor`, `--opencode`, `--agents`, and `--all`.
- **Scope**: add `--global` for user-wide configs. Antigravity reads MCP servers only from `~/.gemini/config/mcp_config.json`, so `xcloom mcp install --antigravity` and `--all` write there even without `--global`; its global skills live in `~/.gemini/config/skills/`. OpenCode uses `opencode.json` and `.opencode/skills/` in the repository, or `~/.config/opencode/opencode.json` and `~/.config/opencode/skills/` with `--global`.
- **Safety**: `mcp install --dry-run` previews the changes. `mcp install` backs up each file it edits and keeps every other entry. JSON configs with comments or trailing commas (VS Code, Zed, Cursor, OpenCode) are accepted; when such a file changes, its comments are not kept, and the backup holds the original. If one client's file cannot be parsed, the other clients are still configured and the command exits `1` naming that file.
- **Command path**: repository files get the bare `xcloom` command, so nothing machine-specific is committed. User-level files get the absolute path of the binary, because editors started from the Dock or Finder do not inherit the shell `PATH`.

```sh
xcloom skill install --all
xcloom mcp install --all            # includes Antigravity's ~/.gemini/config/mcp_config.json
# Antigravity alone:
xcloom mcp install --antigravity
```

Or configure manually:

- **Claude Code** (`~/.claude.json` or `.mcp.json`):
  ```json
  {
    "mcpServers": {
      "xcloom": {
        "command": "xcloom",
        "args": ["mcp"]
      }
    }
  }
  ```
- **Codex** (`~/.codex/config.toml`):
  ```toml
  [mcp_servers.xcloom]
  command = "xcloom"
  args = ["mcp"]
  ```
- **Antigravity** (`~/.gemini/config/mcp_config.json`, skills in `.agents/skills/` or `~/.gemini/config/skills/`):
  ```json
  {
    "mcpServers": {
      "xcloom": {
        "command": "xcloom",
        "args": ["mcp"]
      }
    }
  }
  ```
- **Cursor** (`.cursor/mcp.json`):
  ```json
  {
    "mcpServers": {
      "xcloom": {
        "command": "xcloom",
        "args": ["mcp"]
      }
    }
  }
  ```
- **OpenCode** (`opencode.json` or `~/.config/opencode/opencode.json`, skills in `.opencode/skills/` or `~/.config/opencode/skills/`):
  ```json
  {
    "$schema": "https://opencode.ai/config.json",
    "mcp": {
      "xcloom": {
        "type": "local",
        "command": ["xcloom", "mcp"],
        "enabled": true
      }
    }
  }
  ```

### Remote MCP for XCLoom Cloud

XCLoom Cloud (`https://cloud.xcloom.dev`) builds on hosted Macs and is in a free private beta: an account starts hosted builds after it redeems an invite code or is let in from the waitlist (see section 3). Agents that cannot install the CLI (cloud coding agents, hosted IDEs) can connect to it over MCP Streamable HTTP at `https://cloud.xcloom.dev/mcp`.

Clients with MCP sign-in (Claude.ai and the Claude apps, ChatGPT, Claude Code, the MCP Inspector) need only the URL and no token. In Claude Code:

```sh
claude mcp add --transport http xcloom-cloud https://cloud.xcloom.dev/mcp
```

Then run `/mcp` in Claude Code and sign in to `xcloom-cloud`. In Claude.ai, the Claude apps, and ChatGPT, add `https://cloud.xcloom.dev/mcp` as a custom connector. Either way the client opens an XCLoom page where you sign in, pick the workspace and scopes (CI builds, preview links, and plan and usage unless the client asks for fewer), and allow access. If your last sign-in is more than 15 minutes old, the page first asks for one check and then returns to the same request: your passkey, or your authenticator code when the account has no passkey (a recovery code also works); an account with neither confirms with its password or signs in again, with GitHub in one click, or for Google and email-only accounts with the verification code XCLoom emails. While your account is on the private beta waitlist, this sign-in still works, `cloud_quota` adds a `beta_queue` object that says the account is waiting and what to do next, and the build tools return `beta_waitlist`. Desktop clients that register their own URI scheme (such as `cursor://`) can sign in the same way. The client gets a token that expires after an hour and renews itself; it appears in the Console under Settings > Tokens, where you can revoke it.

Clients without MCP sign-in send a workspace token in an `Authorization: Bearer` header. Create the token while signed in to the Console, under Settings > Tokens (`https://cloud.xcloom.dev/settings/tokens`). Only a browser session can create tokens, so `xcloom tokens create` after `xcloom login` fails with `browser_session_required` and prints that link. Browser session cookies are not accepted on `/mcp`.

Scopes work the same way for both kinds of token:

- `ci` covers the build, log, and repository tools; `cloud_ota_preview` also needs `preview`, and `cloud_quota` also needs `billing`.
- The sign-in page and the Console describe each scope by what it allows on the XCLoom REST API, which is more than `/mcp` uses (for example, `ci` also allows cancelling builds and downloading artifacts). Over `/mcp`, a token can call only the 11 tools in the table below.
- A token from MCP sign-in never gets owner-only actions such as resetting the build VM, changing the spending cap, or managing members.

With a token, Claude Code takes the same URL plus the header:

```sh
claude mcp add --transport http xcloom-cloud https://cloud.xcloom.dev/mcp \
  --header "Authorization: Bearer $XCLOOM_TOKEN"
```

In Codex (`~/.codex/config.toml`), name the environment variable that holds the token:

```toml
[mcp_servers.xcloom-cloud]
url = "https://cloud.xcloom.dev/mcp"
bearer_token_env_var = "XCLOOM_TOKEN"
```

Other clients take the same URL and header, for example in `.mcp.json`:

```json
{
  "mcpServers": {
    "xcloom-cloud": {
      "type": "http",
      "url": "https://cloud.xcloom.dev/mcp",
      "headers": { "Authorization": "Bearer ${XCLOOM_TOKEN}" }
    }
  }
}
```

| Tool | What it does |
| --- | --- |
| `cloud_list_repos` | Connected GitHub repositories and each one's newest build |
| `cloud_list_builds` | Builds filtered by `repo`, `branch`, `status`, `pr`, with `limit` and `cursor` |
| `cloud_build_detail` | Status, phases, compiler diagnostics, cache hits, preflight, xray, test summary, preview link, and `source_manifest_id` |
| `cloud_build_explain` | Root causes found in the build log (empty when the workspace keeps no logs) |
| `cloud_build_logs` | The end of one build's log, at most 16 KiB, optionally only error or warning lines |
| `cloud_search_logs` | Error and warning lines across recent builds |
| `cloud_build_inline` | Rebuild from an earlier build's `source_manifest_id` plus changed files (at most 512 KiB) without a git push |
| `cloud_build_repo` | Build a connected repository at a branch, tag, or commit. XCLoom Cloud fetches the source through the workspace's GitHub App installation, and the call waits up to `wait_seconds` (default 45) for the build; the build's `source_manifest_id` is then a base for `cloud_build_inline` |
| `cloud_retry_build` | Run a finished build again |
| `cloud_ota_preview` | Install links for hosted `.dev` previews: page URL, `itms-services` link, QR code |
| `cloud_quota` | Plan, build minutes, and storage |

To iterate without pushing, build the pushed branch once with `cloud_build_repo`, then send each change with `cloud_build_inline` on that build's `source_manifest_id`; the second and later builds upload only the changed files.

`cloud_build_repo`, `cloud_build_inline` and `cloud_retry_build` wait up to `wait_seconds` (default 45, at most 85; 0 returns immediately) for the build to finish. A finished build returns its full detail in the same response, and a failed build also includes the first root causes from its log. A build still running returns `done: false` with its `status`, `current_phase`, `elapsed_seconds` and `next_poll_seconds`; call `cloud_build_detail` with `wait_seconds` to keep waiting.

Codex ends an MCP tool call after `tool_timeout_sec`, which is 60 unless set in `config.toml`, and a build call can take up to its `wait_seconds` plus a few seconds of reads before the server answers. In Codex, pass `wait_seconds` of 40 or less, or raise `tool_timeout_sec` under `[mcp_servers.xcloom-cloud]`; otherwise Codex reports the call as failed while the build keeps running.

Tool errors carry `code`, `summary`, `likely_cause` and `next_command` (one action), plus `alternatives` when there is another way. For example, a token without the `billing` scope calling `cloud_quota` gets `next_command` to reconnect the MCP client and approve `billing`, and the alternative to create a token with that scope at `/settings/tokens`. A request to `/mcp` without a valid token gets `401` with `code: "mcp_auth_required"` and a `next_command`.

Each tool enforces the same permissions as its matching REST endpoint, so a fork-PR token or a token limited to one repository keeps those limits over MCP. `cloud_build_repo` needs the GitHub App's `contents: read` permission on the installation; until the installation owner approves it, the tool returns `github_contents_permission_missing`.

## 3. Configure CI, Merge Drivers, and Remote Cache

XCLoom Cloud is a free private beta. Sign in at `https://cloud.xcloom.dev` to join the waitlist; from the Console home page you can ask for access, and accounts are let in from the waitlist by hand. An account with a verified email that redeems a single-use invite code from an existing user starts at once. Each active account can create 3 invite codes (a revoked code frees its place), and invite codes stop activating accounts once 200 accounts are active. The free tier includes 100 hosted build minutes per calendar month and 1 connected private repository. While an account waits, local builds and the build cache keep working.

After `xcloom login`, run `xcloom whoami`. It shows whether hosted builds can start for the account; while the account waits, it shows the reason, the next step, and the Console page to act on it. With `--json`, a waiting account has a `beta_queue` object (`beta_queue_reason`, `next_step`, `console_url`).

To move CI to hosted Apple Silicon runners:

1. Connect the repository once with the XCLoom GitHub App. A repository owned by a personal GitHub account also needs the XCLoom Personal Runners app, installed from the Repositories page in XCLoom Cloud, before its `runs-on: xcloom-*` jobs start; until then the job's Check Run says the app is missing.
2. In `.github/workflows/ci.yml`, change `runs-on: macos-latest` to `runs-on: xcloom-macos-m6`.
3. Replace `xcodebuild` build steps with `xcloom build --local --engine auto`. The job already runs on a hosted Mac, so `--local` keeps the build on that runner even when `.xcloom.json` names a remote slot. The build uses the Direct Engine and the shared cloud cache, and falls back to `xcodebuild` for build rules the engine does not cover.

The hosted beta runs unsigned builds only, so keep `xcodebuild` or `fastlane` for `archive`, `-exportArchive`, and UI test steps in local or self-hosted signing and release pipelines. Shared caching, Check Runs with up to 50 inline compiler annotations, sticky `xcloom[bot]` PR cards, per-job isolation, and fork-PR protection need no setup.

For repositories that keep GitHub's own runners, `xcloom init --github-actions` writes `.github/workflows/xcloom.yml`. That workflow runs on `ubuntu-latest`, signs in with GitHub OIDC (`oidc: auto`), and sends each push and pull request build to XCLoom Cloud through the `xcloom/xcloom/deploy/github-actions/xcloom` action, passing the detected scheme. The action also accepts `xray` and `preflight` inputs (`auto|true|false`, `auto` when unset); the generated file leaves them out.

```sh
xcloom init --repo . --github-actions
```

Steps after the build (Maestro, Detox, artifact uploads, signing scripts) must not read `DerivedData/.../Build/Products/...` directly. Where a local build leaves the `.app` depends on the engine that ran: the Direct Engine, an `xcodebuild` fallback, and product reuse each use a different directory under the XCLoom cache. Use one of these instead:

- `xcloom build --local --products-dir build/products` places the `.app` and its dSYMs in `build/products/<Configuration>-<sdk>/`, the same layout `xcodebuild` uses (`build/products/Debug-iphonesimulator/App.app`), whichever engine ran.
- Read the path from the JSON result and pass it on as a step output:

  ```yaml
  - id: build
    run: echo "app=$(xcloom build --local --json | jq -r .app_path)" >> "$GITHUB_OUTPUT"
  - run: maestro test --app "${{ steps.build.outputs.app }}" flows/
  ```

Move build-only jobs first. Jobs that also run tests need more care: if they keep an `xcodebuild test` step after `xcloom build`, the project compiles twice, so switch them to `xcloom test`, or to `xcodebuild test-without-building` against the placed products, in a second pass. `xcloom ci lint` checks the workflows for these cases and for pull-request builds that lack `--untrusted-pr`:

```sh
xcloom ci lint            # reads .github/workflows/*.yml and *.yaml
xcloom ci lint --json     # findings with file, line, rule, and fix
```

`xcloom init` configures the semantic merge drivers for `.pbxproj` and `.xcstrings` in `.git` only. To add the rules to a committed `.gitattributes` for the whole team (each clone still needs the drivers, which `xcloom init` or this command sets up):

```sh
xcloom merge install-git-driver --repo .
```

Optional: point local builds at your own S3 bucket, Cloudflare R2 bucket, or shared volume as an L2 compilation cache (no XCLoom account or cloud runner needed). Credentials come from `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`; R2 also needs its endpoint in `XCLOOM_S3_ENDPOINT` (or `AWS_ENDPOINT_URL_S3`). Details: [remote-cas.md](https://xcloom.dev/docs/remote-cas.md).

```sh
xcloom build --remote-cas s3://my-bucket/xcloom-cas

XCLOOM_S3_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com \
  xcloom build --remote-cas r2://my-bucket/xcloom-cas

xcloom build --remote-cas file:///mnt/shared-cache/xcloom-cas
```

## 4. Verify First Build and Optional Benchmark

Run a Direct Engine simulator build on this Mac (no signing or Keychain prompt needed). Builds stay local unless `.xcloom.json` has a `slot` or you pass `--remote`, `--url`, `--ssh`, or `--slot`; `xcloom init` writes no `slot`:

```sh
xcloom build --json
```

Local builds share one compilation cache under `~/.cache/xcloom` across every git worktree of the repository, so an agent in a new worktree reuses what other worktrees already compiled. `xcloom build --local --explain-cache` lists cache misses by cause and the work the cache does not cover (with `--json` the same data is in `cache_report`); [worktree-cache.md](https://github.com/xcloom/xcloom/blob/main/docs/worktree-cache.md) describes what is shared and what stays per worktree.

For an XcodeGen repository (`project.yml`), install `xcodegen` on the Mac first (for example `brew install xcodegen`): `xcloom init` runs `xcodegen generate` and writes it to `.xcloom.json` as `project_generator`, local builds run it again when the spec changed since the last run, and both fail with `generator_failed` when `xcodegen` is not on `PATH`. When the `.xcodeproj` is already there, `xcloom init --no-generate --scheme <name>` sets the repository up without running the generator. The flag belongs to `init` only: `xcloom build` rejects `--no-generate` as a usage error, and because `.xcloom.json` still names the generator, the first local build after that runs `xcodegen generate` (no earlier run is recorded).

Optional: benchmark stock `xcodebuild` against XCLoom in isolated temporary worktrees (cold empty cache, no-change rebuild, fresh worktree, 1-line Swift edit, and `xcloom hot` live patch when Direct Engine runs; cold `xcodebuild` rounds can take several minutes on large repositories):

```sh
xcloom bench --repo . --json
```

## 5. Run Tests, Simulator Verification, and TestFlight

- **Test local edits** with XCTest or Swift Testing. Add `--affected main...HEAD` for committed PR changes. Run `--only-failed` separately. Check actual results before reporting success. Empty selections fail execution with `no_affected_tests` (exit 1). An empty plan exits 0.
  ```sh
  xcloom test --affected-worktree --json
  ```
- **Boot a slim simulator, install and launch the built `.app`, and assert UI health** through CoreSimulator's native input and accessibility APIs (read `<UDID>` from `sim boot --json`, and `<APP_PATH>` and `<BUNDLE_ID>` from the `app_path` and `bundle_id` fields of `build --json`; `<BUNDLE_ID>` is also `CFBundleIdentifier` in the app's `Info.plist`):
  ```sh
  xcloom sim boot --json                                                       # slim by default; pass `--for .` for app-aware slimming or `--stock` to disable
  xcloom sim install --udid <UDID> <APP_PATH> --json
  xcloom sim launch --udid <UDID> <BUNDLE_ID> --json
  # Optional (iPhone Duo foldable simulators only; fails on standard slab iPhones):
  # xcloom sim unfold --udid <UDID> --json                                     # 0..180 deg via `sim hinge`, `sim fold`, `sim rotate`
  xcloom sim assert --udid <UDID> --app <BUNDLE_ID> --no-crashes --no-truncation --json
  xcloom sim shutdown <UDID>
  ```
  The accessibility tree holds each text's full string, not what is drawn, so `--no-truncation` renders a screenshot and checks drawn text with Apple Vision OCR. It fails if any visible text is cut off or overflows horizontally, passes when OCR checks the visible text cleanly, and reports `not_checked` (exiting 1 with `sim_assert_failed`) when OCR is unavailable or the accessibility tree is empty on a screen with text. Pass `--strict-coverage` to also treat partial OCR coverage (`unchecked_text_count > 0`) as `not_checked`.
- **Physical device runs (`run --device physical`, `dev --device physical`)**: checks explicit `--p12`/`--cert`+`--key` and cached credentials in `~/.cache/xcloom/provisioning` first, and on local interactive macOS falls back automatically to read-only macOS Keychain development identity and local Xcode provisioning profile discovery signed via `/usr/bin/codesign` (never used in CI, Linux, or untrusted builds).
- **Binary size X-Ray and Cloud upload**:
  ```sh
  xcloom xray <APP_OR_IPA> --json
  xcloom xray <APP_OR_IPA> --upload --build-id <BUILD_ID> --base-branch main --json
  ```
- **Standalone 4-state UI trait/viewport matrix** (leases an isolated slim simulator, builds from `--repo .` or uses a prebuilt `--app`, auto-reads `CFBundleIdentifier` from `Info.plist`, captures `composite.png` + per-cell PNGs + layout findings into `.xcloom/matrix` or `--out <DIR>`, and shuts the simulator down on exit; use `xcloom canvas matrix-act` only when targeting an already booted simulator launched with `xcloom sim launch-instrumented`):
  ```sh
  # Zero-config from source (writes .xcloom/matrix/composite.png):
  xcloom matrix --repo . --json
  # Or sweep a prebuilt simulator .app into a custom directory:
  # xcloom matrix --app <APP_PATH> --out <DIR> --json
  ```
- **Offline App Store preflight and TestFlight dry-run** (read-only; makes zero App Store Connect writes):
  ```sh
  xcloom preflight <APP_OR_IPA> --method app-store --json
  xcloom testflight --dry-run --json
  ```
  Only when the user explicitly asks to mutate App Store Connect certificates, profiles, or upload a build to TestFlight: set `ASC_KEY_ID`, `ASC_ISSUER_ID`, and `ASC_PRIVATE_KEY_PATH` (or `~/.appstoreconnect/private_keys/AuthKey_<ID>.p8`), export a Keychain distribution identity once from an interactive terminal via `xcloom sign import-keychain --team-id <TEAM_ID> --include-distribution` (or pass `--p12`/`--profile`), and run `xcloom testflight --allow-asc-writes --auto-bump-closed-train --wait --json` (`--auto-bump-closed-train` bumps the patch `CFBundleShortVersionString`, re-signs, and retries once if App Store Connect rejects a closed marketing version train).

### Physical iPhone live preview and agent feedback loop

`xcloom preview --live` installs a signed `.dev` copy of the app on the iPhone and pushes each saved Swift file to it as a hot-reload patch. It discovers signing credentials and profiles automatically, narrows unsupported entitlements (`--entitlements auto`), injects SwiftUI source tags by default, and uses `--tunnel auto`: when signed in (`xcloom login`) it publishes through the XCLoom relay (`https://relay.xcloom.dev`) so the phone works over cellular 5G; otherwise (or if the relay declines with 401/402/403/413/429/503) it falls back to a local `cloudflared` quick tunnel automatically. Full device setup is in [ota-and-cloudflare-tunnel.md](https://github.com/xcloom/xcloom/blob/main/skills/xcloom/references/ota-and-cloudflare-tunnel.md):

```sh
xcloom login                     # optional once; enables 24h relay links and 6-digit pair codes
xcloom preview --live --json
```

- Waitlisted XCLoom Cloud accounts can also use the hosted relay (up to `10` previews/month and `150 MiB` per OTA upload; hosted builds and `--persist` still require an active beta account). Without a login, `xcloom preview --live` serves through a local `cloudflared` quick tunnel with a QR code / pairing link (no XCLoom account needed). Pass `--tunnel relay` to require the relay without fallback, or `--tunnel cloudflare` to stay local.
- The command does not return: it keeps watching and pushing until it is stopped (Ctrl-C, `SIGTERM` or `SIGHUP`). An agent starts it in the background or in another terminal and reads its stdout, one JSON object per line:
  - `"event": "ready"`, once, when the app is published: `install_url`, `qr_png_path`, `bundle_id`, `room_id`, and `wait_command` (the `xcloom tunnel wait` command for this room); through the relay also `pair_code` and `pair_code_expires_at_ms`.
  - A reload receipt for each batch of saved Swift files, without an `event` field: `seq`, `changed_files`, `ok`, `compile_ms`, `push_ms`, `total_ms`, `device_ack_ok`, and `error` when the patch failed.
  - `"event": "full_rebuild_pending"` with `reasons` and `starts_after_ms`, when a change needs a full `.dev` rebuild.
  - `"event": "device_artifact_received"` (its `kind` says what the phone sent, for example `voice_pin_batch`) or `"event": "device_artifact_rejected"`.
- `xcloom tunnel wait` and `xcloom tunnel approve`, run from another terminal, use the room that `preview --live` saved as this Mac's active room, so they need no room flags while it runs.
- The OTA install link can be opened for 24 hours. The command also prints a 6-digit code; in the installed `.dev` app, choose Pair with Mac and enter it. The code lasts 24 hours, works once, and locks after 5 wrong tries.
- Each Mac has a reusable host slot (`pclh_`, derived from its persistent host key), so an app installed by an earlier run pairs again with the new code, without a reinstall or a QR scan.
- A new device gets patches only after its key fingerprint is approved. In a terminal, the command asks (`y` and Enter). An agent without a terminal passes `--accept-device <FINGERPRINT>` to `xcloom preview`, or runs `xcloom tunnel approve --device <FINGERPRINT>` while the session runs. The fingerprint is printed when the device pairs, and in the output of `xcloom tunnel wait --for paired --json` it is `status.device_fingerprint` (for example `AB12 CD34 EF56 7890`).
- `xcloom tunnel wait` blocks until the phone does something, prints one JSON object, and exits `0`:

  ```sh
  xcloom tunnel wait --for paired --json      # the phone paired
  xcloom tunnel wait --for feedback --json    # the next Circle & Pin note or 15 s trace
  ```

  `--for` takes `paired`, `ack`, `pin`, `trace`, `feedback` (`pin` or `trace`), or `any`, comma-separated. A pin event carries `note`, `source_tag`, `hit_label`, `artifact_path`, and `screenshot_path`, a JPEG of the page with the circled elements marked; a batch of pins sent together carries `item_count` and `screenshot_paths`. `source_tag` (`File.swift:42`) is filled when the `.dev` app was built with SwiftUI source tags, which `xcloom preview --live` adds by default when it builds from source (`--no-source-tags` turns them off, `--source-tags` adds them without `--live`); without them the field is absent. Pass the last event's `seq` as `--since-seq` to wait for the next one without missing any. `--timeout` defaults to 300 seconds (`0` waits indefinitely).

## 6. Anonymous Telemetry

- Telemetry is off by default (opt-in) on both interactive machines and CI. Fresh installs send zero events, print no `stderr` banner, and write no `~/.config/xcloom/telemetry.json`.
- Events are sent only when explicitly opted in via `xcloom telemetry on` or `XCLOOM_TELEMETRY=1`, and carry only allowlisted fields (command name, build mode and timings, exit and error code, OS, Xcode major version); never source code, paths, project names, credentials, or raw `stderr`. Full field list: [docs/telemetry.md](https://github.com/xcloom/xcloom/blob/main/docs/telemetry.md).
- Disable controls (`xcloom telemetry off`, `DO_NOT_TRACK=1`, `XCLOOM_NO_TELEMETRY=1`, and CI environment variables) unconditionally override opt-in; `xcloom telemetry status` shows the state without writing anything.
- To investigate Direct Engine fallbacks locally without enabling telemetry, run `xcloom verify parity --redact-report <file>`.

## 7. Agent Rules of Thumb

- Pass `--json` to every `xcloom` command when parsing results programmatically.
- On failure, read `error.next_command` and run it; `error.likely_cause` says why it usually happens and `error.available_schemes` lists the schemes when the one given does not exist. MCP error results carry the same `error` object.
- Use `xcloom explain <file> --json` (or pipe output to `xcloom explain --stdin --json`) or read structured `diagnostics` in build JSON instead of grepping raw `xcodebuild` output.
- Always shut down simulators you booted (`xcloom sim shutdown <UDID>`) when a verification pass completes on a shared machine.
- Never pass `--allow-asc-writes` unless the user explicitly asked to mutate App Store Connect certificates, profiles, or TestFlight uploads.
- Respect the user's telemetry preference; never enable telemetry unless asked, and if the user asks to disable it, run `xcloom telemetry off` or set `DO_NOT_TRACK=1`.

## 8. Upgrade and Uninstall

- Upgrade with the tool you installed with (`brew upgrade xcloom`, or run `install.sh` again), then restart editors that run `xcloom mcp`.
- To uninstall, first run `xcloom mcp uninstall --all` in each repository while `xcloom` is still installed, and remove the `xcloom-pbxproj` and `xcloom-xcstrings` merge driver sections and attribute lines.
- Then run `xcloom mcp uninstall --all --global`, remove the binary (`brew uninstall xcloom` or `rm ~/.local/bin/xcloom`), and delete `~/.config/xcloom`, `~/.xcloom`, and `~/.cache/xcloom`.
- Full steps, including skill folders and the Claude Code hook: [README: Upgrade and Uninstall](https://github.com/xcloom/xcloom/blob/main/README.md#upgrade-and-uninstall).

## License

XCLoom is distributed under [FSL-1.1-ALv2](https://github.com/xcloom/xcloom/blob/main/docs/licensing.md) (free for individuals, internal teams, and commercial app development or CI; converts to Apache-2.0 two years after release). Agent skills and manifests are Apache-2.0.
