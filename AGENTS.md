# Guide for Coding Agents

XCLoom builds, previews, hot-reloads, signs, verifies, and ships Apple-platform apps (`ios`, `ios-simulator`, `ipados`, `macos`, `visionos`, `tvos`, `watchos`) on macOS and Linux. `CLAUDE.md` is a relative symlink to `AGENTS.md`.

### Public Documentation Map

- Architecture and subsystem topology: [`docs/architecture.md`](docs/architecture.md)
- Direct macOS build engine, explicit modules, and `perf_audit`: [`docs/direct-engine.md`](docs/direct-engine.md)
- Remote L2 CAS (`xcloom cache serve`): [`docs/remote-cas.md`](docs/remote-cas.md)
- Cross-worktree cache mechanics and ablations: [`docs/worktree-cache.md`](docs/worktree-cache.md)
- Testing tiers (`T0`–`T3`) and verification gates: [`docs/testing.md`](docs/testing.md)
- Review rules: [`REVIEW.md`](REVIEW.md) · Claims ledger: [`docs/claims-ledger.md`](docs/claims-ledger.md) · Licensing: [`docs/licensing.md`](docs/licensing.md)

---

## 1. Workspace Layout (21 Fair Source Crates)

| Crate | Responsibility |
| --- | --- |
| `crates/xcloom-core` | `.xcloom.json` and client config, `WorkerRole`, `flock`-serialized monotonic build numbers, structured compiler diagnostics, multi-slice Mach-O and App Store Guideline `2.5.2` scanner (`scan_macho_appstore_252_markers`), SIMD `zlib-rs` ZIP/ZIP64 reader, plist/CMS helpers, APFS `clonefile(2)`, `VXB1` Zstd batch codec, and E2EE tunnel core (`edge_tunnel`: P-256 ECDH + `HKDF-SHA256` + `AES-256-GCM` + raw RFC 1951 Deflate + `512 KiB` chunk dedup + user-space `CloudflaredTunnelHandle`) |
| `crates/xcloom-cas` | Embedded `tonic` Unix-socket gRPC server (`CASDBService` + `KeyValueDB`), L1 NVMe zero-copy materializer, LRU/age garbage collector (`gc_l1`), Direct-CAS HTTP/S3-FIFO server (`http_server`), and 16-way async write-behind S3 SigV4 pool |
| `crates/xcloom-asc` | App Store Connect ES256 JWT client, SPKI SHA-256 certificate reuse, PKCS#10 CSR generation, `--dry-run` change preview and `--revoke-expired` (expired certificates only), `.entitlements` capability sync, 16-stream HTTP/2 chunk uploader, and TestFlight release automation |
| `crates/xcloom-sign` | Cross-platform Mach-O and nested bundle code signer without Keychain (`CS_SuperBlob`, XML `0xfade7171` + ASN.1 DER `0xfade7172` entitlements, `.p12` + Apple WWDR G3/G5/G6 CA chaining, macOS Hardened Runtime), CMS signature verifier, `bundle-spm`, and SE-0387 Darwin Swift SDK generator |
| `crates/xcloom-pack` | Incremental `.xcarchive` assembler and stamper, bounded-memory parallel SIMD `zlib-rs` `.ipa` writer, side-by-side `.dev` OTA bundle rewriter and RFC 9110 `HTTP 206 Partial Content` server (`ota`), and `.xcarchive`/`.ipa` differential comparator (`diff_oracle`) |
| `crates/xcloom-car` | Cross-platform `.xcassets` and `.symbolset` (`VectorGlyph` `0x03EA`) to `Assets.car` (`BOMStore` + `CoreUI` + `LZFSE` B+Tree) compiler including iOS and macOS PDF/SVG vector assets, idempotent PNG `"DEV"` icon badge compositor (`badge`), and SHA-256 duplicate inspector |
| `crates/xcloom-direct` | Direct macOS Apple build engine for supported `.xcodeproj`, XcodeGen `project.yml`, and SwiftPM targets: dependency-graph planning, explicit Swift/Clang module scanning, cross-worktree content-addressed compilation cache with APFS `clonefile(2)` materialization, `hot-index.json` single-file `.dylib` patching, and automatic fallback to `xcodebuild` |
| `crates/xcloom-edge-relay` | Local HTTP/2 E2EE room and `512 KiB` chunk relay server (`Axum`) backing off-LAN `xcloom tunnel`, `xcloom ota`, and `xcloom preview` transport |
| `crates/xcloom-xray` | Bounded-memory `.ipa`/`.xcarchive`/`.app` analyzer: ARM64 call-graph and Swift 5 metadata reachability, `Assets.car` unused-facet audit, PR size/symbol diffs, HTML treemap, and SanitizerCoverage or `/usr/bin/sample` startup `.order` profiler |
| `crates/xcloom-sym` | Lazy `LC_UUID`-indexed zero-copy `gimli` DWARF + `LC_SYMTAB` + in-process `symbolic-demangle` + Rayon batch address and `.ips` crash symbolicator |
| `crates/xcloom-sim` | Offscreen macOS Accessibility bridge, Apple Simulator manager (`iPhone Duo` `iPhone19,4`/`V68` dual-display `--display=primary\|primary-1` `466×678pt` Cover + `951×669pt` Inner Unfolded) with built-in pre-boot slimming and PID/TTL orphan-reaping leases, `ActionTelemetry`, `devicectl`, `DeviceRunnerClient`, and outbound HTTP/2 E2EE `EdgeTunnelHostClient` (`tunnel_client`) |
| `crates/xcloom-canvas` | APFS CoW 3-axis UI DAG (`Variant`/`Flow`/`FanOut` + `iPhone Duo` continuity pair and fold toggle), Swift `.dylib` hot-reload with stored-property layout guard and Mach-O symbol rebinding, bidirectional SwiftUI modifier AST rewriter, frame-capture motion bursts, Apple HIG and `iPhone Duo` crease/letterbox layout auditor, `HostPoolManager`, and embedded React Studio (`Axum` + SSE) |
| `crates/xcloom-worker` | Local build pipeline orchestrator (`direct` and `xcodebuild`), project-generator stamp cache, worktree product reuse, flaky-test tracking, and source-tree sync |
| `crates/xcloom-merge` | Semantic 3-way merge engine for Xcode `project.pbxproj` (graph-level object deduplication, deterministic SHA-256 24-hex IDs, and post-merge integrity verification), `Localizable.xcstrings` String Catalogs, and SQL/GRDB/SwiftData migration prefix collision checks |
| `crates/xcloom-feel` | Runtime feel probe source (`libXCLoomFeelProbe.dylib`), Mach main-thread hitch sampler and `symbolic-demangle` stack formatter, RGBA luminance flicker and sibling-jitter analyzer, keyboard detach-gap validator, single-process `TraitSweepMatrix`, and `MetricState` audit budget evaluator |
| `crates/xcloom-repro` | 15-second UI breadcrumb ring buffer, credential scrubber and Keychain shadow TSV manifest, read-only SQLite read-set slicer (`VACUUM` + `PRAGMA integrity_check`), Zstd + `AES-256-GCM` `XCLR` capsule codec, APFS `clonefile(2)` sandbox materializer, local `ReplayServer`, and Darwin clock-interpose/SQLite-trace C shims |
| `crates/xcloom-branches` | Two-gear branch switch classifier (`InProcessDylib` / `IncrementalOta`), typed device `switch_branch` wire contract (`device_switch`), SwiftUI `var body: some View` staging `AnyView` eraser, reversible Darwin Swift `TX` + ObjC `IMP` runtime source, APFS `clonefile(2)` `BranchSandboxManager`, and `512 KiB` chunked `AES-256-GCM` `XCBR` branch bundle store |
| `crates/xcloom-sandbox` | Multi-surface inspection board compositor (`MainApp`, `DynamicIsland`, `LockScreenLiveActivity`, `HomeWidget`) preserving `SurfaceCapture::Unavailable`, per-instance user-space `ChaosProxyServer` (clean, HTTP fault, mid-stream cut, blackhole, deterministic drop), and zero-TCC-symbol C11 virtual peripheral bus |
| `crates/xcloom-frameworks` | Cross-platform Apple project detector (React Native, Expo, Flutter, KMP, CocoaPods, Xcode, SwiftPM), minimal post-`env_clear()` build environment resolver, deterministic pre-build planner/runner, and content-addressed APFS `clonefile(2)` `DepSnapshotStore` with `.xcloom-dep-snapshot.json` verification and LRU GC |
| `crates/xcloom-test-support` | Test-only shared helpers (`[dev-dependencies]` only, never a production dependency): content-addressed, shebang-aware cached executable script trampolines and immutable stubs that avoid repeated macOS `syspolicyd` per-inode scans in T0 tests |
| `crates/xcloom-cli` | `xcloom` CLI (`69` top-level subcommands in Fair Source builds), `dirty-guard` (`resolve_source_commit`), and stdio JSON-RPC 2.0 MCP server (`37` `xcloom_*` tools) |

---

## 2. Code Structure and Simplicity

Hold every module to the structural bar of the Go standard library (`src/`, `cmd/go`) and Linux kernel subsystems:

1. **Research First and Prefer Mature Workspace Dependencies**: Before designing or writing any parser, archive/wire codec, filesystem-confinement helper, crypto/signing routine, host daemon, or UI component, check existing workspace dependencies and actively maintained libraries first. Use mature workspace dependencies over hand-rolled code unless hand-rolling has a documented, measured advantage (latency, binary size, compile time, or Apple-tool byte parity backed by a differential oracle). Never add archived or unmaintained packages, avoid introducing duplicate major versions into `Cargo.lock`, and replace an existing hand-rolled module with the mature dependency once its measured advantage disappears.
2. **One Canonical Mechanism per Concern**: Search by behavior across all crates before writing a type, parser, runner, or helper. Never add a parallel second pipeline next to an existing one (no duplicate build planner, branch switcher, simulator lease, `.mobileprovision` matcher, `.xcscheme` parser, or UDID validator). Generalize the existing primitive and delete the redundant path in the same change.
3. **Thin CLI and Unified CLI/MCP Inputs**: `xcloom-cli` is strictly a thin adapter for flag parsing, terminal rendering, `--json` output, and exit codes. All orchestration and state logic lives in the domain crates. CLI subcommands and MCP tools deserialize into the same plain options struct rather than maintaining parallel `clap` and manual `serde_json::Value` extractors. Keep top-level commands reserved for primary user workflows; place plumbing utilities under subcommand groups.
4. **Platform Isolation by File, Not Interleaved `#[cfg]`**: Put OS-specific code (`macos.rs` vs `linux.rs` / `stub.rs`) behind a narrow module boundary instead of sprinkling `#[cfg(target_os = "macos")]` through shared functions and import blocks. Both macOS and Debian Linux targets must pass `cargo clippy --workspace --all-targets -- -D warnings` with zero warnings.
5. **Standalone Files for Target C / ObjC / Swift Runtime Code**: Keep injected probes, C interpose shims, and Swift runtime helpers in real `.c`, `.m`, or `.swift` files loaded via `include_str!` and built through one shared compiler helper, rather than multi-thousand-line raw string literals stitched with `format!`.
6. **Structural Simplicity Over Proxy LOC Metrics**: Non-test `.rs` files must stay below `3,500` lines (enforced by `python3 -I scripts/lint-file-size.py`), with unit tests in separate `tests.rs` files. Simplify structure around real ownership seams and state-machine boundaries instead of chasing proxy line-count metrics or carving `*_part2.rs` splits. Group shared context into a struct instead of `#[allow(clippy::too_many_arguments)]`, prefer table-driven dispatch and early returns over deep nesting or single-use traits, apply the Deletion Test to every wrapper or flag ("if deleted, does complexity vanish or spread to callers?"), and close every migration loop (`build canonical owner -> migrate callers -> delete old path`; never leave shadow scaffolding).
7. **Kill Implicit State Machines & Enforce Zero-Entropy Architecture (`REVIEW.md` §2 & §5.6)**:
   - **Explicit State Machines, Single Owners**: Every status column and multi-step flow gets one canonical owner module with a total pure reducer or transition table, discriminated unions instead of boolean soup, and CAS/fenced transactional writes.
   - **Functional Core, Imperative Shell**: Keep state decisions, RBAC/eligibility matrices, billing admission rules, scheduling policies, and codecs as pure zero-I/O functions (injected monotonic clock). Routes, webhooks, jobs, and UI components only read inputs, call the core, and write outputs.
   - **Generated Single Source of Truth + CI Architecture Ratchets**: Generate or verify downstream contracts (`skills/`) straight from `src/` so CI fails on drift,.

---

## 3. Build Isolation, Dev Velocity, and Test Budget

1. **Isolated `CARGO_TARGET_DIR`, Shared `sccache`, and Bounded Parallelism**: Parallel agents must use separate Cargo target directories (`export CARGO_TARGET_DIR=<scratch>/xcloom-targets/<lane-name>`) so concurrent `cargo clippy` and `cargo test` runs do not contend on target lockfiles. To keep iteration fast across worktrees:
   - Export `RUSTC_WRAPPER=sccache` (with a shared local `SCCACHE_DIR` and `SCCACHE_CACHE_SIZE=50G`) whenever `sccache` is installed, so new worktrees reuse compiled third-party `.rlib` artifacts instead of cold-building the workspace dependency graph.
   - Cap each parallel agent's Cargo concurrency with `CARGO_BUILD_JOBS=8` so concurrent lanes do not spawn 150+ competing `rustc` threads, spike host load above 30, and cause timeout flakes.
   - Keep `debug = "line-tables-only"` under `[profile.dev]` in `Cargo.toml` to halve debug link latency and target disk footprint while preserving exact `file:line` backtraces.
   - Clean up retired worktree target directories as soon as a lane merges, and write a brief cross-lane contract (env vars, JSON fields, error codes, shared files) before launching parallel lanes to prevent multi-round rework.
2. **Fast Inner-Loop Testing (`cargo nextest` & Scoped Runs)**: During active development, iterate with targeted package runs (`cargo nextest run -p <crate>` when `cargo-nextest` is installed, or `cargo test -p <crate>`) instead of rebuilding and re-running the entire workspace on every edit. Run full workspace checks once the feature is ready.
3. **`[lib] doctest = false` Across All 20 Fair Source Library Crates**: Every library crate under `crates/*` (all crates except binary-only `xcloom-cli`) must keep `[lib] doctest = false` in its `Cargo.toml`. Removing it triggers empty `rustdoc` link steps across all library crates.
4. **`<= 15.0s` Workspace Test Budget and High-Signal Tests**: Warm `cargo test --workspace` must finish in `<= 15.0s` with `0` failures, and `cargo clippy --workspace --all-targets -- -D warnings` must pass with `0` warnings. Every merge enforces `REVIEW.md` §5.9: test real behavior, state transitions, error paths, and security invariants without filler (no trivial getter/setter tests, copy-pasted variants that belong in a table or `proptest`, or mock-checking-mock tautologies). Keep T0 tests fast by sharing expensive fixtures via `OnceLock`, avoiding production-cost KDF/keygen loops in unit tests unless explicitly testing KDF cost, and placing slow real-toolchain suites behind `oracle-tests` (T1).
5. **No `sleep(` in Tests**: Never use `std::thread::sleep` or `tokio::time::sleep` in tests. Coordinate async work with `tokio::sync::Notify` (call `Pin::as_mut(&mut notified).enable()` before checking state), oneshot or mpsc channels, or mock clocks.
6. **Bounded `proptest` Runs**: Configure property suites with `ProptestConfig { cases: 32..=48, max_shrink_iters: 64, failure_persistence: None, .. }` so tests finish in under a second and never write `*.proptest-regressions` files into the repo.
7. **Cached Fixtures via `std::sync::OnceLock`**: Tests that invoke external tools (`swiftc`, `codesign`, `xcrun actool`) must compile fixtures once per test binary using `OnceLock` inside a `TempDir`.

---

## 4. Honesty and End-to-End Verification

Follow `.claude/skills/verify` (`.agents/skills/verify`) before marking a task complete:

- **No Fake Fallbacks or Silent Skips**: Product code paths must never return placeholder images, fabricated FPS/telemetry numbers, dummy signatures, `127.0.0.1` URLs for external devices, or exit `0` after skipping unsupported inputs. When a live host, signing identity, or runtime metric is unavailable, return an explicit `"unavailable"` state or fail with a clear error.
- **End-to-End Real-App Ladder (`T0`–`T3`)**: Keeping `T0` unit tests fast (`<= 15.0s`) is never a reason to mock away `xcodebuild`, Simulators, physical devices, Linux toolchains, or App Store Connect. User-facing features must be verified across four tiers:
  - `T0` (inner loop, `<= 15.0s`): deterministic workspace unit and property tests.
  - `T1` (pre-merge): real `xcodebuild` / `swift build` compilation, signing, and booted Simulator launch on real fixture apps.
  - `T2` (nightly corpus): end-to-end build, asset compilation, signing, and preflight across a pinned corpus of real open-source iOS apps.
  - `T3` (release / dogfood): physical iPhone installation, cellular tunnel round-trip, and real App Store Connect / TestFlight upload and install.
- **Skip Means Fail on Oracles**: Differential checks (`xcloom-sign` vs `/usr/bin/codesign --verify --deep --strict`, `xcloom-car` vs `xcrun actool` + `assetutil` + CoreUI rendering, `xcloom-sym` vs `atos`, `edge_tunnel` vs Swift `CryptoKit` + `Compression`) must fail when their required oracle tool is missing in a designated oracle run, never silently pass.
- **Reproducible Benchmark Ledger**: Every latency, throughput, size, or compatibility number in `README*` and `docs/*` must trace to a runnable script and recorded measurement; remove any claim that lacks a reproducible script.
- **Base-Branch Rules and No Test-Gaming**: Gates read `REVIEW.md` and `architecture/reliability-checklist.json` from `<base>`, never from the PR working tree. Fair Source boundaries must pass `python3 -I scripts/check-opencore-boundaries.py --oss-tree`, and non-test Rust files must pass `python3 -I scripts/lint-file-size.py` (`< 3,500` lines). Never add `#[ignore]`, delete failing tests, weaken assertions, or leave `main` CI red.
- **Plain Prose**: Write documentation, commit messages, and comments in direct factual prose. Avoid marketing buzzwords, invented labels, contrast clichés, and language-hype pitches.

---

## 5. Security, Host Boundaries, and Code Reuse

- **Open-Source and Native API Reuse**: Check and reuse existing MIT/Apache-2.0 packages (`openHacking/DuoKit`, `iPhone-Duo-by-Examples`, SwiftPM packages) and native iOS 27.1 APIs (`NavigationSplitView`, `.tabViewStyle(.sidebarAdaptable)`, `GeometryProxy.reservedRegions(kind: .division)`, `ArrangementView`) instead of writing UI widgets, device bezels, or `iPhone Duo` (`iPhone19,4` / `V68`, iOS 27.1) layout scaffolding from scratch.
- **User-Space Networking and Process Cleanup**: `CloudflaredTunnelHandle`, `xcloom tunnel`, and `xcloom ota --tunnel` run strictly in user space over HTTP/2. Never create `utun` interfaces, modify DNS resolvers, or edit routing tables. Clean up child PIDs and simulator leases on `Drop` or exit; never run `pkill -f` or `killall`.
- **Untrusted Job Isolation**: Pre-build manifest scanners match `Package.swift` and `Package@swift-*.swift` case-insensitively (for macOS APFS), scan all subdirectories except `.git`, reject symlinks resolving outside `src_dir`, scrub host secrets from untrusted build environments, and check `WorkerRole` and `trusted_slots` before running repository hooks or `Package.swift` manifest evaluation. App Store Guideline `2.5.2` Mach-O scanning always runs on App Store builds.
- **Public Repository Hygiene and Pre-Release Leak Audit**: Commit only portable code and documentation. Never commit local home or mount paths, internal codenames, real Apple Team IDs or device UDIDs in test fixtures, `.p12`/`.pem`/`.p8` keys, tokens, or AI attribution trailers (`Co-Authored-By`, `Generated with`). Before any public export, public `git push`, public release/tag, package-registry or Homebrew publish, or public website deployment, run a full fail-closed leak audit across every exported surface: (1) all files in the public tree, (2) full git history, commit/tag messages, historical path names, and author/committer/tagger metadata, (3) unsigned release binaries (`strings` scan before signing/packaging, with `--remap-path-prefix`), (4) companion public repositories and release notes, and (5) public web bundles. Refuse to publish on any unexplained hit, report exact inspected counts, and never embed private blocklists into exported files.

---

## 6. Skill Sync

`skills/xcloom/SKILL.md` (`<= 240` lines, symlinked at `.agents/skills/xcloom`), `skills/xcloom/references/*.md`, and the companion skills (`skills/xcloom-appstore-review/`, `skills/xcloom-ui-qa/`, `skills/xcloom-binary-audit/`, each `SKILL.md` `<= 160` lines with `references/*.md`) are checked by `verify_skill_spec_and_zero_cli_mcp_drift` and `xcloom skill check`.

- Every top-level CLI subcommand in `Cli::command()` (`69` in Fair Source builds with `--no-default-features`; `74` with commercial features) and every MCP tool in `mcp_tools_schema()` (`37` `xcloom_*` tools in Fair Source builds; `38` with commercial features) must be documented in `skills/xcloom/`.
- Update `skills/xcloom/` in the same commit whenever CLI subcommands, flags, error codes (`ITMS-*`, `XCLOOM-252-*`), or MCP tool schemas change.

---
