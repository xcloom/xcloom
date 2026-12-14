# XCLoom

A single-binary CLI for Apple-platform builds, Swift hot-patching, slim simulators, signing, and App Store release (`iOS`, `iPadOS`, `macOS`, `visionOS`, `tvOS`, `watchOS`). XCLoom drives `swiftc`, `clang`, `actool`, `ibtool`, `metal`, and `xcstringstool` directly with an APFS `clonefile(2)` cache shared across git worktrees, compiles edited Swift files into signed `.dylib` patches, trims unused simulator daemons before boot, and runs signing, `Assets.car` compilation, preflight, and TestFlight uploads on macOS and Linux.

[xcloom.dev](https://xcloom.dev) · [English](README.md) · [简体中文](README.zh-CN.md) · [Direct Engine](docs/direct-engine.md) · [Benchmarks](#benchmarks) · [Docs](#documentation)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xcloom-hero-worktree.en-dark@2x.png">
  <img src="docs/assets/xcloom-hero-worktree.en-light@2x.png" width="1200" alt="First build in a new git worktree: xcloom vs xcodebuild on six public iOS apps (Xcode 27.1), 3.96x to 51.5x faster">
</picture>

*First build in a fresh git worktree across six public iOS apps (`xcodebuild` vs `xcloom`, Xcode 27.1, 3-round median). On Xcode 27.2 across `34` native iOS apps, `28/34` (`82.4%`) compile valid signed `.app` bundles with the direct engine, `19/34` (`55.9%`) match `xcodebuild`'s recursive `.app` file list with zero diffs, and `30/34` (`88.2%`) pass under `--engine auto` ([full matrix](#benchmarks) and [claims ledger](docs/claims-ledger.md)).*

Local iOS and macOS compilation uses macOS with Xcode SDKs and compilers. Supported projects compile directly; build rules the direct engine does not cover fall back to `xcodebuild` and print the reason. Works on existing repositories with no config file, project edits, account, or agent setup required.

## Install & Quickstart

```sh
brew install xcloom/tap/xcloom
```

Other install methods: SHA-256 verified `install.sh` (macOS `arm64`/`x86_64` and Linux `x86_64`/`aarch64`) or Cargo (requires Rust 1.98, pinned in `rust-toolchain.toml`):

```sh
curl -fsSL https://xcloom.dev/install.sh | sh
# cargo install --git https://github.com/xcloom/xcloom.git xcloom-cli --no-default-features --locked
```

Prefer Homebrew or `install.sh` to downloading the release `.tar.gz` in a browser: macOS quarantines browser downloads and then checks notarization online, which fails on an offline Mac.

Run directly inside any directory with an `.xcodeproj`, `.xcworkspace`, XcodeGen `project.yml`, Tuist `Project.swift`, or `Package.swift`. No `xcloom init` or repository changes are needed:

```sh
xcloom build                             # compile with the direct engine and local cross-worktree cache
xcloom verify parity --repo .            # compare direct engine settings against xcodebuild (add --full for binary diff)
xcloom run                               # build, boot a slim simulator, install, launch, and stream logs
xcloom hot --file App/Home.swift         # compile one edited Swift file into a signed .dylib patch (add --reload for a running sim)
```

To test the cross-worktree cache, build once, then build again in a second worktree of the same repository. Local builds share one content-addressed cache under `~/.cache/xcloom` keyed by repository-relative paths, so a fresh worktree reuses compiled actions and runs only misses ([docs/direct-engine.md](docs/direct-engine.md)); `xcloom build --local --explain-cache` prints each miss and its cause.

```sh
git worktree add --detach ../wt2 && cd ../wt2 && xcloom build
```

Run `xcloom doctor` to check Xcode versions, signing identities, and App Store Connect credentials. Build and release commands accept `--dry-run`, and every command accepts `--json` (`0` ok, `1` failure, `2` usage error).

## Four Core Workflows

- **Cross-worktree builds, parity & remote CAS (`build`, `bench`, `verify parity`, `cache serve`):** Drives Xcode's `swiftc`, `clang`, `actool`, `ibtool`, `metal`, and `xcstringstool` directly with an APFS `clonefile(2)` content-addressed cache shared across git worktrees (`3.96x`–`51.5x` faster fresh worktree builds in the Xcode 27.1 matrix; `28/34` valid signed direct `.app` builds and `30/34` `--engine auto` pass rate on Xcode 27.2), compares settings and outputs against `xcodebuild` (`verify parity`), and supports self-hosted HTTP or S3/R2 remote L2 caching ([docs/direct-engine.md](docs/direct-engine.md), [docs/remote-cas.md](docs/remote-cas.md)).
- **Live device preview & single-file `.dylib` hot patches (`preview --live`, `hot`, `ota`, `tunnel`, `provision --dev-for`):** Compiles edited Swift files into signed `.dylib` patches (`0.37 s` warm on Food Truck; `1.93 s` vs `27.37 s`, `14.2x` on Signal-iOS), routes live `.xcstrings`/`.strings` and asset edits on `--hot-ready` builds (`14/14` `iOS >= 17.0` apps verified), and installs a side-by-side `.dev` companion app over HTTPS QR without touching your TestFlight or production install ([skills/xcloom/references/ota-and-cloudflare-tunnel.md](skills/xcloom/references/ota-and-cloudflare-tunnel.md)).
- **Queued slim simulators, run & tests (`sim`, `run`, `test`, `matrix`, `diff-ui`):** Queues cold boots so parallel runs do not overload the Mac, and trims `150` unused background daemons before boot by default (keeping push, StoreKit, photos, and `24` core daemons on, and re-enabling `widgets` automatically when inspecting an app that uses WidgetKit or ActivityKit), cutting `iPhone 18 Pro` (`iOS 27.3`) boot memory from `2.72 GiB` to `1.01 GiB` (`-63.0%`) and daemons from `218` to `91` (`-58.3%`). Runs XCTest and SwiftPM suites, 4-state contact sheets (Light, Dark, Compact SE, Dark + AX-XXXL by default; RTL and other states via `--states`), and PR visual-diff cards.
- **Release preflight, signing & TestFlight (`testflight`, `preflight`, `sign`, `pack-ipa`, `car`, `xray`, `symbolicate`):** Packs an `85 MB` archive in `0.70 s` (`pack-ipa`), signs Mach-O `CS_SuperBlob` and CMS structures in memory in `0.43 s` without Keychain (`sign`), compiles and inspects `Assets.car` (`car`), runs offline `ITMS-*` / Privacy Manifest / `2.5.2` checks (`preflight`), analyzes binary reachability (`xray`, `0.37 s`), and symbolicates `.ips` crashes (`symbolicate`, `41 ms` vs `501 ms` `atos`); the timings are from macOS. Verified natively on Linux `x86_64`: `car`, `sign`, `preflight`, `xray`, `symbolicate`, `upload-asc --dry-run`, and `cache serve`.

## Benchmarks

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/xcloom-sim-slim.en-dark@2x.png">
  <img src="docs/assets/xcloom-sim-slim.en-light@2x.png" width="1200" alt="Memory and processes per booted simulator on iPhone 18 Pro iOS 27.3: default xcloom sim boot cuts physical footprint from 2.72 GiB to 1.01 GiB (-63.0%) and daemons from 218 to 91 (-58.3%)">
</picture>

*Memory and running daemons per booted `iPhone 18 Pro` simulator (`iOS 27.3`, `12 s` settle, 2-round alternating median, `ri_phys_footprint`, default `xcloom sim boot` with zero extra flags; [docs/claims-ledger.md](docs/claims-ledger.md)).*

### Four Public iOS Apps (`xcloom` vs `xcodebuild`)

3-round median timings from Mac15,14 (Apple M3 Ultra, macOS 26.6.2, Xcode 27.1, `iphonesimulator` `arm64` Debug, `XCLOOM_NO_GLOBAL_CAS=1`, pre-resolved SwiftPM packages). On Xcode 27.2 (`27B52`), `tests/corpus/corpus.json` tracks `41` pinned repositories (`34` native iOS apps attempted): `28/34` (`82.4%`) compile valid signed `.app` bundles with the direct engine, `19/34` (`55.9%`) match `xcodebuild`'s recursive `.app` file list with zero diffs (up from `5/18` to `13/18`, `72.2%`, on the initial 18-app set), and `30/34` (`88.2%`) pass under `--engine auto`, with `14/14` `iOS >= 17.0` apps compiling cleanly under `--hot-ready`. Raw TSVs and per-app diffs live in [tests/corpus/bench/large-oss-direct-engine/](tests/corpus/bench/large-oss-direct-engine/) and [tests/corpus/bench/v0.11.2-baselines/](tests/corpus/bench/v0.11.2-baselines/); benchmark your own repo with `xcloom bench --repo . --rounds 2 --markdown`.

| Repository (Pinned SHA) | Cold A (`wt1`) `xcloom` vs `native` | No-Change B (`wt1`) `xcloom` vs `native` | New Worktree C (`wt2`) `xcloom` vs `native` | 1-Line Edit D (`wt2`) `xcloom` vs `native` |
| --- | ---: | ---: | ---: | ---: |
| `apple/sample-food-truck` (`3954a769e99f`) | `7.78 s` vs `23.90 s` (`3.07x`) | `0.22 s` vs `3.63 s` (`16.5x`) | `0.45 s` (`11/0`) vs `23.16 s` (`51.5x`) | `1.51 s` vs `5.43 s` (`3.60x`) |
| `Dimillian/IceCubesApp` (`98098b9c4b59`) | `26.85 s` vs `45.68 s` (`1.70x`) | `0.63 s` vs `12.08 s` (`19.2x`) | `1.00 s` (`63/0`) vs `45.97 s` (`46.0x`) | `3.30 s` vs `12.94 s` (`3.92x`) |
| `jellyfin/Swiftfin` (`5d48ca973c9e`) | `56.65 s` vs `70.55 s` (`1.25x`) | `2.03 s` vs `11.74 s` (`5.78x`) | `3.03 s` (`78/0`) vs `58.70 s` (`19.4x`) | `18.28 s` vs `32.83 s` (`1.80x`) |
| `wikimedia/wikipedia-ios` (`11a763dea0c8`) | `48.37 s` vs `62.34 s` (`1.29x`) | `9.70 s` vs `23.50 s` (`2.42x`) | `11.95 s` (`311/0`) vs `47.36 s` (`3.96x`) | `16.00 s` vs `23.96 s` (`1.50x`) |

### Tooling & Native Linux Verification

Every measurement below has a runnable script and recorded row in [docs/claims-ledger.md](docs/claims-ledger.md) (macOS M3 Ultra, Xcode 27.1/27.2; Linux `x86_64`, 32 cores, `186 GiB` RAM, `rustc 1.98.0`).

| Subsystem | Baseline | XCLoom |
| --- | --- | --- |
| Single-file `.dylib` hot patch (`xcloom hot`) | `xcodebuild` Signal-iOS rebuild (`85.4 MB`): `27.37 s` | Food Truck warm: `0.37 s`; Signal-iOS `89 KB` `.dylib`: `1.93 s` (`14.2x`) |
| `.xcarchive -> .ipa` pack (`85 MB`, 26 bundles) | `ditto` + `codesign -s -` + `ditto`: `1.40 s` | `pack-ipa` (`64 MB` wave SIMD `zlib-rs`, ad-hoc): `0.70 s` (`2.0x`) |
| Mach-O & CMS signing (`85 MB`, 27 bundles) | `/usr/bin/codesign --force --deep -s -`: `0.35 s` | `xcloom sign`: `0.43 s` CMS / `0.35 s` ad-hoc (macOS); verified on Linux `x86_64` |
| Simulator pre-boot slimming (`iPhone 18 Pro`, `iOS 27.3`) | Stock: `2.72 GiB`, `218` daemons | Default (`xcloom sim boot`): `1.01 GiB` (`-63.0%`), `91` daemons (`-58.3%`); auto-enables needed services with `--for` |
| Remote L2 CAS cold-machine hit (`xcloom cache serve`) | Cold build: `10.62 s` Food Truck, `38.11 s` IceCubesApp | Warm L2 hit: `5.67 s` (`1.87x`) Food Truck, `10.50 s` (`3.63x`) IceCubesApp |
| Binary X-Ray (`149 MB` synthetic `.ipa`) | External SaaS or `bloaty` + `periphery` | `xcloom xray`: `0.37 s` (macOS); verified on Linux `x86_64` |
| Crash symbolication (`78 MB` `.dSYM`, 64 addrs) | `/usr/bin/atos`: `501 ms` per launch | `xcloom symbolicate`: `41 ms`, exact name match (macOS); verified on Linux `x86_64` |
| Monorepo delta scan (`4,953` files, `78 MB`) | `git archive`: `295 ms` | `xcloom build --scan-only`: `85 ms` (warm git index) |

## Test local changes

Run `xcloom test --affected-worktree --json` after editing. Add `--affected main...HEAD` to include committed PR changes. Use `--dry-run` to inspect the plan. If selection yields no tests, execution reports `no_affected_tests` and exits 1. An empty plan exits 0. [Test selection details](skills/xcloom/references/canvas-and-hot-reload.md)

## Device & Release

These commands use Apple signing material and run without any prior `xcloom init`:

- `xcloom preview --team-id <TEAM_ID>` builds a side-by-side `.dev` copy of the app, signs it, and prints an install QR for an iPhone. Before the first run, export your Development identity once from an interactive terminal with `xcloom sign import-keychain --team-id <TEAM_ID>`, and register the phone's UDID in a Development provisioning profile ([device prerequisites](skills/xcloom/references/ota-and-cloudflare-tunnel.md)).
- `xcloom testflight` runs the offline preflight checks and plans the upload; it uploads only with `--allow-asc-writes`. It reads an App Store Connect API key from `ASC_KEY_ID`, `ASC_ISSUER_ID`, and `ASC_PRIVATE_KEY_PATH`, and needs a distribution identity (`xcloom sign import-keychain --team-id <TEAM_ID> --include-distribution`, or `--p12` and `--profile`).

For live preview on a physical iPhone, `xcloom preview --live` serves the `.dev` app and hot-reload tunnel through a local Cloudflare quick tunnel with no login (or through the XCLoom relay after `xcloom login` so the phone can stay on cellular away from the Mac). The OTA install link and the 6-digit Pair with Mac code last 24 hours. Each saved Swift file reaches the running app as a hot-reload patch; in the app, Compare shows before/after screens and Circle & Pin sends annotated screenshots back to `xcloom tunnel wait --for feedback --json` ([details](docs/agent-setup.md#physical-iphone-live-preview-and-agent-feedback-loop)). On Apple's Food Truck sample, three single-file edits on one iPhone over 5G took a median `560 ms` to compile and `4.45 s` from compile start to device acknowledgement, with most of the time on the cellular link ([record](tests/corpus/bench/author-production-app/food-truck-5g-hot-reload-2026-12-04.tsv)).

## Optional Integrations

Everything above runs from the plain CLI with zero repository files or accounts. The sections below are opt-in.

### Coding Agents, MCP & Semantic Git Merge

XCLoom bundles a JSON-RPC 2.0 stdio MCP server, agent skills, and semantic `.pbxproj` / `.xcstrings` git merge drivers for Claude Code, Codex, Antigravity, Cursor, OpenCode, Zed, VS Code, and Windsurf (full guide: [docs/agent-setup.md](docs/agent-setup.md)). Works alongside Apple's `xcrun mcpbridge`.

If you want a coding agent to install and wire up the repository automatically:

```text
Read https://xcloom.dev/agent-setup.md and set up XCLoom for this repository.
```

Or configure selectively from the CLI:

```sh
xcloom init                                  # optional: writes .xcloom.json, .mcp.json, merge drivers, and user-level skills
xcloom mcp install --antigravity             # writes global ~/.gemini/config/mcp_config.json
# or install explicitly across every supported client (repo files plus Antigravity's user-level file):
# xcloom mcp install --all
# xcloom skill install --all                 # or --claude --codex --antigravity --cursor --opencode
```

Manual MCP snippet for Claude Code (`.mcp.json` / `~/.claude.json`), Antigravity (`~/.gemini/config/mcp_config.json`), and Cursor (`.cursor/mcp.json`):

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

For Codex (`.codex/config.toml` or `~/.codex/config.toml`):

```toml
[mcp_servers.xcloom]
command = "xcloom"
args = ["mcp"]
```

For OpenCode (`opencode.json` and `.opencode/skills/`), run `xcloom mcp install --opencode` and `xcloom skill install --opencode` (or `--all`). `xcloom mcp install` backs up files before editing and `xcloom mcp uninstall` removes only the `xcloom` entry. Repo files get the bare `xcloom`; user-level files (`--global`, Antigravity) get the absolute path, because editors started from the Dock or Finder do not see your shell `PATH`.

In a clean repository, `xcloom init` leaves three changes in `git status`: `.xcloom.json`, `.mcp.json`, and new `.gitignore` lines; a repository that already has another agent's config folder (such as `.cursor/` or `.codex/`) also gets the MCP entry there. Skills go to the skills folder of each agent installed on the machine (`--repo-skills` copies them into the repository instead), the `.pbxproj` and `.xcstrings` merge drivers are configured in `.git`, and when Claude Code is installed a hook in `.claude/settings.local.json` hot-reloads edited Swift files into a running `xcloom dev` session (`--skip-claude-hook` leaves it out). Restart the agent afterwards so it loads the MCP server.

`xcloom mcp` lists 11 core tools by default (build, test, simulator, hot reload, explain, logs, crash, symbolicate, preflight, toolchain, status). `xcloom mcp --profile full` or `XCLOOM_MCP_PROFILE=full` lists all of them; every tool can be called under either profile.

### XCLoom Cloud and Remote MCP

XCLoom Cloud (`https://cloud.xcloom.dev`) builds on hosted Macs and is in a free private beta. Sign in there to join the waitlist, or redeem a single-use invite code from an existing user to start at once. Each active account can create 3 invite codes, and invite codes stop activating accounts once 200 are active. The free tier includes 100 hosted build minutes per month, 1 private repository, and a 5 GiB build cache, and needs no credit card or other payment method. Each hosted build stops after 15 min. Once your account is active, sign in with `xcloom login`; `xcloom build --remote` then sends the build there.

Hosted builds take no signing keys: `xcloom build --remote` refuses `--p12`, `--cert`, `--key`, and `--profile`, and signing for a device or TestFlight runs on your own Mac. `xcloom preview --remote`, for example, compiles in the Cloud and signs the `.dev` app locally.

For GitHub Actions jobs on hosted Macs, set `runs-on: xcloom-macos-m6` as the job's only label and connect the repository with the XCLoom GitHub App; a repository owned by a personal GitHub account also needs the XCLoom Personal Runners app, installed from the Repositories page in XCLoom Cloud.

Agents that cannot run the CLI can use the remote MCP endpoint at `https://cloud.xcloom.dev/mcp` (MCP Streamable HTTP) with its `cloud_*` tools for builds, logs, previews, and quota. Clients with MCP sign-in (Claude.ai and the Claude apps, ChatGPT, Claude Code) need only the URL and no token. In Claude Code:

```sh
claude mcp add --transport http xcloom-cloud https://cloud.xcloom.dev/mcp
```

Then run `/mcp` and sign in to `xcloom-cloud` on the XCLoom page that opens. In the Claude apps and ChatGPT, add the URL as a custom connector.

Other clients send a workspace token in an `Authorization: Bearer` header. Create the token in the Console under Settings > Tokens (`https://cloud.xcloom.dev/settings/tokens`); the credential from `xcloom login` cannot create tokens. The `ci` scope covers builds, logs, and repositories; add `preview` for `cloud_ota_preview` and `billing` for `cloud_quota`.

```sh
claude mcp add --transport http xcloom-cloud https://cloud.xcloom.dev/mcp \
  --header "Authorization: Bearer $XCLOOM_TOKEN"
```

For Codex (`~/.codex/config.toml`):

```toml
[mcp_servers.xcloom-cloud]
url = "https://cloud.xcloom.dev/mcp"
bearer_token_env_var = "XCLOOM_TOKEN"
```

Codex ends an MCP tool call after `tool_timeout_sec` (60 unless set), so in Codex pass `wait_seconds` of 40 or less to the build tools, or raise `tool_timeout_sec` for `xcloom-cloud`.

<details>
<summary>Full command and MCP tool reference</summary>

| Domain | CLI Subcommands (`69`, via `xcloom help --all`) | MCP Tools (`37`, via `xcloom mcp --profile full`) |
| --- | --- | --- |
| Setup, Diagnostics & Skill | `init`, `doctor`, `disk`, `explain`, `trace`, `toolchain`, `frameworks`, `lsp`, `bsp`, `completions`, `mcp`, `skill`, `telemetry`, `login`, `logout`, `whoami`, `context` | `xcloom_disk`, `xcloom_explain`, `xcloom_trace`, `xcloom_toolchain`, `xcloom_frameworks`, `xcloom_skill` |
| Build, Hot-Patch & Test | `build`, `xcodebuild`, `bench`, `hot`, `bisect`, `run`, `dev`, `test`, `clean` | `xcloom_build`, `xcloom_hot`, `xcloom_test` |
| UI Matrix, Diff-UI & Canvas | `matrix`, `diff-ui`, `canvas` | `xcloom_matrix`, `xcloom_diff_ui`, `xcloom_canvas` |
| Merge, Feel, Repro & Sandbox | `merge`, `feel`, `repro`, `branch`, `sandbox` | `xcloom_merge`, `xcloom_feel`, `xcloom_repro`, `xcloom_branch`, `xcloom_sandbox` |
| Remote `.dev` Preview & Tunnel | `preview`, `ota`, `tunnel` | `xcloom_ota`, `xcloom_tunnel` |
| Simulator, E2E, UX & Logs | `sim`, `e2e`, `ux`, `logs`, `macos-ui`, `device` | `xcloom_sim`, `xcloom_e2e`, `xcloom_ux`, `xcloom_logs`, `xcloom_device` |
| Asset Catalogs & SPM | `bundle-spm`, `car` | `xcloom_car` |
| Provisioning, Sign & Pack | `provision`, `sign`, `stamp-archive`, `pack-ipa` | `xcloom_provision`, `xcloom_sign` |
| Preflight, Verify, CI & Ship | `preflight`, `verify`, `ci`, `archive`, `testflight`, `upload-asc`, `record` | `xcloom_preflight`, `xcloom_verify`, `xcloom_ci`, `xcloom_testflight` |
| Binary X-Ray, Order & Crash | `xray`, `order-profile`, `crash`, `symbolicate` | `xcloom_xray`, `xcloom_order_profile`, `xcloom_crash`, `xcloom_symbolicate` |
| Cloud Builds, Status & CAS | `builds`, `cache` (older names `cache-why`, `cas`, `cas-serve`, `cas-gc` still run), `usage`, `tokens`, `status` | `xcloom_status`, `xcloom_cas_gc` |

</details>

## Upgrade and Uninstall

Upgrade with the tool you installed with, then restart the editors that run `xcloom mcp` (a running server keeps the old binary until it restarts):

```sh
brew upgrade xcloom                              # Homebrew
curl -fsSL https://xcloom.dev/install.sh | sh    # install.sh replaces ~/.local/bin/xcloom
```

To remove XCLoom, clean each repository you set up with `xcloom init` while the binary is still installed, then remove the user-level entries, the binary, and its state:

```sh
xcloom mcp uninstall --all                       # in each repository
git config --remove-section merge.xcloom-pbxproj
git config --remove-section merge.xcloom-xcstrings
xcloom mcp uninstall --all --global              # once, for user-level configs
brew uninstall xcloom                            # or: rm ~/.local/bin/xcloom
rm -rf ~/.config/xcloom ~/.xcloom ~/.cache/xcloom
```

<details>
<summary>Merge rules, the Claude Code hook, skills, and other files</summary>

- In each repository, delete the lines `*.pbxproj merge=xcloom-pbxproj` and `*.xcstrings merge=xcloom-xcstrings` from `.git/info/attributes` (written by `xcloom init`) or `.gitattributes` (written by `xcloom merge install-git-driver`). Without this, `git merge` reports a conflict for every changed `.pbxproj` or `.xcstrings` file once `xcloom merge` is gone.
- Delete the `__agent-hook` entry from `.claude/settings.local.json`, and `.xcloom.json` if you no longer want it.
- `~/.config/xcloom` holds `config.json` and `telemetry.json`, `~/.xcloom` holds the Cloud login (`cloud.json`), and `~/.cache/xcloom` holds build caches, signing material, and helper binaries. Delete the `XCLOOM_CACHE_DIR` directory too if you set one.
- Skills are the `xcloom*` folders in `~/.claude/skills/`, `~/.codex/skills/`, `~/.cursor/skills/`, `~/.gemini/config/skills/`, `~/.config/opencode/skills/`, and `~/.agents/skills/` (from `xcloom init` or `xcloom skill install --global`), or in `.claude/skills/`, `.agents/skills/`, `.cursor/skills/`, and `.opencode/skills/` inside a repository (from `xcloom init --repo-skills` or `xcloom skill install`).
- Edited editor configs have `*.xcloom-backup-<unix-seconds>` copies next to them.

</details>

## Documentation

- **[xcloom.dev](https://xcloom.dev):** product overview, benchmarks, and install script.
- **[Agent Setup](docs/agent-setup.md):** set up the CLI, MCP server, and skills for Claude Code, Codex, Antigravity, Cursor, and OpenCode.
- **[Direct Build Engine](docs/direct-engine.md):** how `xcloom build` compiles a project without `xcodebuild`, and which build rules it covers.
- **[Remote L2 CAS](docs/remote-cas.md):** share build outputs across machines and CI with `xcloom cache serve` or an S3, R2, or shared-volume store.
- **[Architecture](docs/architecture.md):** how the subsystems fit together, for contributors.
- **[Remote OTA & Tunnel](skills/xcloom/references/ota-and-cloudflare-tunnel.md):** install `.dev` builds on a phone outside your network and push live patches to it.
- **[Claims Ledger](docs/claims-ledger.md):** the script and recorded measurement behind every number in these docs.
- **[Worktree Cache](docs/worktree-cache.md)** & **[Testing](docs/testing.md):** the `xcodebuild`-engine cache across worktrees, and how to run the benchmark and verification scripts.
- **[Telemetry](docs/telemetry.md)** & **[Licensing](docs/licensing.md):** opt-in telemetry controls and what is collected when enabled, and which license covers which part.

## Scope, Telemetry & License

**Platforms & layouts.** Supports `ios` (`ipados` is accepted as another name for it), `ios-simulator`, `visionos`, `tvos`, `macos`, and `watchos` across `app-store`, `ad-hoc`, `development`, and `enterprise` exports. Selects Xcode from `/Applications/Xcode*.app` via `.xcode-version`, `.xcloom.json`, or `--xcode`, preferring Release GM over Beta for releases. Detects `.xcodeproj`, `.xcworkspace`, XcodeGen `project.yml`, Tuist `Project.swift`, pre-generated CocoaPods, SwiftPM `Package.swift`, and `ios/` / `iosApp/` / `apple/` / `macos/` subdirectories (React Native, Expo, Flutter, and KMP repos are discovered by directory name only, without running their toolchains).

**Experimental.** The headless Canvas DAG (`canvas`) and `iPhone Duo` dual-display checks (iOS 27.1 SDK) are verified with fixtures and simulated inputs rather than live device or Apple service CI.

**Telemetry.** CLI telemetry is opt-in (`enabled: false` by default on interactive machines and in CI). Fresh installs send zero events, print no `stderr` notice, and create no `~/.config/xcloom/telemetry.json`. Opt in with `xcloom telemetry on` or `XCLOOM_TELEMETRY=1`; disable controls (`xcloom telemetry off`, `DO_NOT_TRACK=1`, `XCLOOM_NO_TELEMETRY=1`, and CI variables) always take precedence. When enabled, events follow a strict 32-field allowlist with 90-day deletion and never include code, file paths, project names, credentials, raw `stderr`, or client IPs ([crates/xcloom-cli/src/telemetry.rs](crates/xcloom-cli/src/telemetry.rs), [docs/telemetry.md](docs/telemetry.md)). To investigate Direct Engine fallbacks locally without enabling telemetry, run `xcloom verify parity --redact-report <file>`.

**License.** Tiered by component (see [docs/licensing.md](docs/licensing.md) and [NOTICE](NOTICE)):
- **Agent skills (`skills/`) and plugin manifests:** Apache-2.0 ([skills/LICENSE-APACHE](skills/LICENSE-APACHE), [LICENSE-APACHE](LICENSE-APACHE)).
- **CLI and core engine:** FSL-1.1-ALv2 (Fair Source; converts automatically to Apache-2.0 two years after release; [LICENSE](LICENSE), [LICENSE-FSL-1.1-ALv2](LICENSE-FSL-1.1-ALv2)). Free for personal use, open-source projects, and internal commercial development or CI; excludes competing commercial products or hosted services without a commercial license.
- **Commercial extensions (outside this repository):** Proprietary (`LicenseRef-XCLoom-Proprietary`). Commercial inquiries: `maintainers@xcloom.dev`.

**Contributing.** See [CONTRIBUTING.md](CONTRIBUTING.md) for the checks to run before opening a pull request.
