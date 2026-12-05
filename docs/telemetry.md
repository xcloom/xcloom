# Anonymous CLI Telemetry

XCLoom CLI telemetry is **opt-out** (`enabled: true` by default on interactive developer machines, **disabled by default in CI**). On your first run, XCLoom prints a one-line notice to `stderr` (never on `--json` or MCP stdio) and sends **zero** events on that first invocation so you can opt out before any telemetry request leaves your machine.

When enabled, XCLoom collects a strict 32-field allowlist of anonymous command and build-performance statistics so maintainers can see which subcommands are used, how often Direct Engine succeeds versus falling back to `xcodebuild`, how compilation caches perform, and which structured error codes occur in the field.

The entire client implementation lives in a single file: [crates/xcloom-cli/src/telemetry.rs](../crates/xcloom-cli/src/telemetry.rs). You can audit every field, every opt-out check, and the exact HTTP payload in that file.

## How to Opt Out or Inspect State

Inspecting status is strictly read-only and never writes `~/.config/xcloom/telemetry.json`, the local diagnostic log, or an `install_id` on disk.

```sh
xcloom telemetry status [--json]   # read-only: show enabled/disabled state, local log path, and collected fields (writes nothing to disk)
xcloom telemetry off [--json]      # disable persistently (writes ~/.config/xcloom/telemetry.json with 0600 permissions)
xcloom telemetry on [--json]       # re-enable persistently
```

Telemetry can be disabled immediately in three standard ways:

1. Run `xcloom telemetry off` (persists `"enabled": false` in `~/.config/xcloom/telemetry.json` with `0600` permissions).
2. Set `DO_NOT_TRACK=1` (any non-empty value other than `0`).
3. Set `XCLOOM_NO_TELEMETRY=1` (any non-empty value other than `0`).

CI environments (`CI=true`, `GITHUB_ACTIONS`, `GITLAB_CI`, `BUILDKITE`, `CIRCLECI`, `BITRISE_IO`, `TRAVIS`, `JENKINS_URL`, `TEAMCITY_VERSION`, `TF_BUILD`, `XCODE_CLOUD`, `CI_XCODE_CLOUD`) are **disabled by default** and send zero telemetry requests without creating a config file.

## First-Run Transparency Notice

- On the first interactive (non-`--json`, non-MCP-stdio, non-CI) command on a fresh install, XCLoom prints a single one-line notice to `stderr` explaining what is collected and how to disable it, and **does not send a telemetry event on that first run**.
- Machine-readable `--json` output and MCP stdio JSON-RPC streams are never modified by telemetry notices. Because they never print the notice, `--json` and MCP stdio runs send nothing until an interactive command has shown it once (or you ran `xcloom telemetry on`).

## Strict 32-Field Allowlist

Every event emitted by the official CLI uses schema version `1` and contains only fields from this 32-field allowlist. Unmeasured optional performance fields are omitted rather than filled with zeros. The Cloudflare edge endpoint validates all known fields strictly, preserves up to `32` forward-compatible flat scalar fields from newer CLIs without dropping them, and caps request bodies at `32 KiB`:

| Field | Type / Values | Purpose |
| --- | --- | --- |
| `schema_version` | integer (`1`) | Wire format version |
| `install_id` | UUID v4 string | Random local identifier generated in `~/.config/xcloom/telemetry.json` on first run |
| `event_ts` | Unix timestamp (seconds) | Event time |
| `xcloom_version` | string | CLI version (e.g. `0.10.0`) |
| `os` | `macos`, `linux`, `windows`, `freebsd`, `other` | Host operating system |
| `os_version` | `major.minor` string | OS major and minor version only |
| `arch` | `aarch64`, `x86_64`, `arm`, `other` | CPU architecture |
| `xcode_major` | optional integer | Active Xcode major version on macOS |
| `is_ci` | boolean | Whether standard CI environment variables are present |
| `invocation_surface` | `cli`, `mcp` | Command invocation channel |
| `command` | static command name | Normalized subcommand or MCP tool name (e.g. `build`, `sim.boot`, `merge.pbxproj`, `e2e.run`) |
| `duration_ms` | integer | Command wall duration in milliseconds |
| `exit_code` | integer | Process exit code (`0` for success) |
| `error_code` | optional structured code | Machine code such as `XCLOOM-CAR-UNSUPPORTED` or `project_not_found`; never raw `stderr` |
| `engine` | optional `direct`, `xcodebuild` | Build engine used |
| `fallback_reason_code` | optional closed enum | Categorized Direct Engine fallback reason (never raw target names or paths) |
| `slim_mode` | optional `safe`, `app-aware`, `stock` | Simulator slimming mode |
| `remote_cas` | optional `none`, `byo`, `cloud` | Remote compilation cache mode |
| `cas_hits` / `cas_misses` | optional integers | Compilation cache hit and miss counts |
| `compile_ms` / `link_ms` / `assets_ms` / `bundle_sign_ms` | optional integers | Direct Engine phase timings (omitted when not measured) |
| `cas_pull_ms` / `cas_push_ms` | optional integers | Remote CAS transfer durations (omitted when remote CAS is unused) |
| `cas_hits_with_cost` / `cas_saved_recompute_ms` | optional integers | Local CAS hits carrying producer cost and their summed amortized compile time |
| `pcm_outcome` | optional `hit`, `warm`, `miss`, `disabled` | Precompiled module seed outcome |
| `primary_buckets_built` / `aux_dep_buckets_built` | optional integers | Primary app vs auxiliary dependency `.pcm` bucket counts |
| `swift_target_count_bucket` | optional closed bucket | Coarse bucket of Swift target count (omitted when zero) |

## What Is Never Collected

XCLoom never collects or transmits:

- Source code, Swift/ObjC/C files, or asset contents
- File paths, working directories, or hostnames
- Project, workspace, scheme, or target names
- Bundle IDs, team IDs, or App Store Connect identifiers
- Git URLs, branch names, or commit hashes
- Environment variable values
- Certificates, provisioning profiles, tokens, or Keychain items
- Free-text CLI arguments, compiler diagnostics, raw `stderr`, or crash symbols
- Persisted client IP addresses or User-Agent headers (the edge endpoint records only coarse Cloudflare geo metadata `cf_country`/`cf_continent`/`cf_colo` and never writes client IP, cookies, Authorization, or User-Agent)

## Endpoint, Local Diagnostic Ring, and Retention

- **Ingestion endpoint**: `https://telemetry.xcloom.dev/v1/telemetry` (`POST`, JSON body capped at `32 KiB`, isolated from `cloud.xcloom.dev`). The legacy control-plane endpoint (`https://cloud.xcloom.dev/v1/telemetry`) remains active for older `v0.10.0` 20-field clients (`4 KiB` cap, strict `deny_unknown_fields`); pointing `XCLOOM_TELEMETRY_URL` at a legacy control-plane endpoint with the 32-field CLI returns HTTP `422`.
- **Storage**: validated events are recorded in Cloudflare Workers Analytics Engine and flushed in batches to private R2 bucket `xcloom-observability` (`cli_telemetry/` prefix) with no client IP, hostname, or user-agent columns.
- **Retention**: raw telemetry objects in R2 are automatically expired after `90` days by bucket lifecycle rules.
- **Local diagnostic log**: when telemetry is enabled, the CLI also appends the exact same allowlisted JSON event to `<cache_root>/telemetry/events.jsonl` (`0600` permissions, atomic `O_APPEND` writes, `flock` rotation capped at a small rotating budget). Nothing is written when telemetry is disabled (`xcloom telemetry off`, `DO_NOT_TRACK=1`, `XCLOOM_NO_TELEMETRY=1`, or CI). `xcloom telemetry status` displays the log path without creating or modifying it.

## Zero-Blocking Behavior

- When enabled, CLI invocations (after the initial notice run) hand the single serialized event to a detached short-lived `xcloom __telemetry-send` helper subprocess and exit immediately without waiting on network I/O; MCP tool events dispatch asynchronously after the JSON-RPC response is queued.
- Outbound delivery uses a `150ms` connect timeout and a `300ms` total request timeout, so the detached helper always terminates promptly.
- Offline hosts, corporate firewalls, DNS failures, and HTTP errors are dropped silently without altering command output or exit codes.
- Cargo unit tests disable outbound telemetry by default unless `XCLOOM_TELEMETRY_URL` is explicitly set (for example, pointing to a local loopback server during end-to-end verification).
