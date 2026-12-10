# Testing XCLoom

XCLoom has three kinds of tests:

- **Unit and property tests (T0).** `cargo test --workspace` runs them. The
  whole set must finish in `15 seconds` or less, so they run in-process only: no
  test in this set may start a compiler, a signer, an Apple tool, the built
  `xcloom` binary, a simulator, a device, or Apple's servers. Under `#[cfg(test)]`,
  `xcloom-cli` unit tests skip macOS `F_FULLFSYNC` platter flushes in
  `durable::sync_to_disk` while keeping all writes, atomic renames, and error
  paths intact (integration tests under `tests/` and release builds still flush).
- **Oracle tests (T1).** Rust tests that put a real tool in the judge's seat:
  they compile fixtures (including the iOS device hot-agent `.dylib` in
  `xcloom-sim`) with `swiftc`, `swift-frontend`, or `clang`, or check
  XCLoom's output against `codesign`, `actool`, `assetutil`, `atos`, `momc`,
  `plutil`, `ld`, `xcodebuild`, or run the built `xcloom` binary end to end.
  Missing SDKs or toolchains fail closed rather than skipping.
  They sit behind the `oracle-tests` cargo feature and run with
  `cargo test --workspace --features oracle-tests` (see
  [Which tier a test belongs to](#which-tier-a-test-belongs-to)).
- **End-to-end tests on real apps.** These build small, real apps with Apple's
  toolchain and then put XCLoom's output in front of Apple's own tools:
  `xcodebuild`, `codesign`, `atos`, `assetutil`, `simctl`, `devicectl`, and App
  Store Connect. Unit tests cannot catch bugs that only show up when XCLoom
  handles a real app, such as a preflight gate rejecting CgBI icons that Xcode
  writes into every app.

The oracle tests and the end-to-end tests are split into tiers behind
`scripts/test-tier.sh` and are never part of the default `cargo test --workspace`.

| Tier | When | What | Typical time |
| --- | --- | --- | --- |
| `T0` | every edit (inner loop) | `cargo test --workspace` | <= `15 seconds` warm |
| `T1` | before every commit | `cargo test --workspace --features oracle-tests`, then 4 fixture apps × L0–L2 (build, artifacts, simulator) | `~0.5 min` + `~1.5 min` warm, a few minutes cold |
| `T2` | nightly | all fixtures × L0–L2 + 41 pinned open-source apps (34 attempted native iOS apps) × L0–L1 | hours |
| `T3` | before a release | L3 physical device + L4 App Store upload | `15–60 min` |
| `linux` | on a Linux build host | `xcloom linux-build` + artifact checks | minutes |

```sh
scripts/test-tier.sh T0                          # cargo test --workspace
scripts/test-tier.sh T1                          # oracle tests, then the full pre-commit ladder
scripts/test-tier.sh T1 --oracle-only            # only cargo test --workspace --features oracle-tests
scripts/test-tier.sh T1 --changed-from origin/main   # only what your diff touches
scripts/test-tier.sh T1 --fast --seed 7          # deterministic half sample
scripts/test-tier.sh T1 --apps spm-local --levels L1
scripts/test-tier.sh T2 --self-test              # corpus runner on local fixtures
scripts/test-tier.sh T2 --allow-third-party-code # real corpus (see below)
scripts/test-tier.sh T3                          # needs device / ASC env
scripts/test-tier.sh list                        # fixtures and corpus apps
```

Common flags:

| Flag | Effect |
| --- | --- |
| `--json` | Prints the summary as JSON instead of the table. |
| `--fast --seed N --fraction F` | Keeps a deterministic share of the (app, level) pairs. The same seed gives the same sample. |
| `--apps a,b` | Runs only these apps. |
| `--levels L0,L1` | Runs only these levels. |
| `--jobs N` | Runs N apps in parallel (default 2). Simulator steps always run one at a time. |
| `--work DIR` | Where fixtures, DerivedData, artifacts, and logs go. Defaults to `$TMPDIR/xcloom-e2e`. |
| `--xcloom-bin PATH` | Uses this binary. Without it the harness runs `cargo build --bin xcloom`. |
| `--oracle-only` | T1 only: runs `cargo test --workspace --features oracle-tests` and stops; the app ladder is not run. |

Requirements: macOS with Xcode for T1–T3, and Python 3.9 or later (standard
library only). [XcodeGen](https://github.com/yonaskolb/XcodeGen) is optional;
without it, the fixtures are written by the harness's own `.xcodeproj` writer.
Without it, T1 also reports a SKIP for the generator checks, and a SKIP fails T1
(see below). For the L2 accessibility judge, install
[`axe`](https://github.com/cameroncooke/AXe) or set `XCLOOM_E2E_AX_CMD`.

## Which tier a test belongs to

The rule is about what a test starts, not about how long it happens to take.

- **T1 (`oracle-tests`).** The test, or the code it calls, starts an external
  program that does real compiling, linking, signing, asset compiling,
  symbolication, or packaging, or that asks the host toolchain for anything:
  `swiftc`, `swift-frontend`, `swift`, `clang`, `ld`, `xcodebuild`, any
  `xcrun ...`, `actool`, `assetutil`, `atos`, `dsymutil`, `momc`, `mapc`, `nm`,
  `otool`, `strip`, `codesign`, `lipo`, `ditto`, `plutil`, `sandbox-exec`, or a
  helper binary built by one of those. Starting the built `xcloom` binary
  (`CARGO_BIN_EXE_xcloom`) for an end-to-end command is T1 too. So is a probe
  such as `swiftc --version`: it starts the real toolchain and depends on what
  the host has installed.
- **T0 (default).** Everything else: in-process parsing, encoding, state
  machines, servers on loopback, property tests. Fast utility helpers stay in
  T0: `git`, `sh`/`bash` running a script the test wrote, `tar`, `unzip`, `cat`,
  and fake tools (a shell script named `swiftc` or `clang` in a temp directory)
  that stand in for the toolchain.
- **Neither tier asserts elapsed time.** T0 and T1 tests must not assert how
  long something took (`XCL-REL-038`): a bound like that fails on a loaded
  host while the behaviour is right. Latency and throughput are measured by scripts
  under `scripts/bench/` and recorded in `docs/claims-ledger.md`.

Mechanics:

- Each crate with T1 tests declares `oracle-tests = []` under `[features]`
  (off by default). `cargo test --workspace --features oracle-tests` turns it
  on in every crate that has it.
- A T1 test function or test module gets `#[cfg(feature = "oracle-tests")]`.
  An existing platform condition stays and is combined with it:
  `#[cfg(all(target_os = "macos", feature = "oracle-tests"))]`. Helpers,
  fixtures, and imports used only by T1 tests carry the same condition, so
  clippy `-D warnings` passes with and without the feature.
- An integration test file whose tests are all T1 is gated in its crate's
  `Cargo.toml` with `[[test]] ... required-features = ["oracle-tests"]` (or
  uses `#![cfg(feature = "oracle-tests")]`). To run one suite alone:
  `cargo test -p xcloom-direct --features oracle-tests --test direct_perfile_abi_oracle`.
  A name filter that only matches T1 tests (such as `differential_codesign` or
  `differential_swift_e2ee`) matches nothing without `--features oracle-tests`.
- Never move a test to T1 by deleting it, by `#[ignore]`, or by returning early
  when an environment variable is unset. Gated tests still count: with the
  feature on, the test count must not drop.
- T1 is strict on macOS: a T1 test that needs a missing tool fails; it does not
  skip.

Both configurations and the Fair Source (`--no-default-features`) build must stay clean:

```sh
cargo test --workspace                                   # T0, <= 35.0s warm
cargo test --workspace --features oracle-tests           # T0 + T1 oracle tests
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --features oracle-tests -- -D warnings
cargo check -p xcloom-cli -p xcloom-worker -p xcloom-canvas -p xcloom-direct -p xcloom-edge-relay \
  --no-default-features --all-targets --locked
```

To find a new slow or tool-using test, run a test binary with
`--test-threads=1` and libtest's `--report-time`. On stable that needs
`RUSTC_BOOTSTRAP=1 <test-binary> -Z unstable-options --report-time`; use it only
for local measurement.

## T0 and T1 coverage by subsystem

### T1 real-compiler and Apple-tool oracle suites (`--features oracle-tests`)

| Crate | Suite / Test | What Apple tool or real artifact it verifies |
| --- | --- | --- |
| `xcloom-direct` | `direct_explicit_modules_oracle` | Real `swift-frontend -scan-dependencies` explicit module graph (cold miss, fresh-worktree CAS hit, opt-out), persistent scan-graph cache hits on body-only edits and invalidation on new imports, script-phase `script_env` propagation, SwiftPM `<Module>-Swift.h` ObjC header emission, and Core Data SwiftPM `momc --action generate` + `.momd` compilation (`direct_spm_coredata_momc_generate_class_and_momd_oracle`). |
| `xcloom-direct` | `direct_perfile_abi_oracle` | Swift ABI boundary pruning (body-only upstream edits skip downstream recompiles while updated binaries run), ABI soundness forcing downstream recompiles on API, layout, `@inlinable`, non-resilient class vtable, `@objc enum`, and magic-default edits, cross-worktree per-file Swift and C/ObjC `-MD -MF` CAS, SwiftPM generated-header invalidation, and mergeable/incremental Debug linking verified with `codesign --verify --deep --strict`. |
| `xcloom-direct` | `direct_incremental_metamorphic_oracle` | Metamorphic equivalence between clean cold Direct builds and incremental edited Direct builds. |
| `xcloom-direct` | `direct_actool_flags_oracle` | Real `xcrun actool` (`--widget-background-color`, `--accent-color`, `--optimization space`, `provides-namespace: true`, `--generate-swift-asset-symbols`, `--generate-swift-asset-symbol-extensions`) and `xcloom-car` fast-path parity on an iOS Simulator WidgetKit `.appex` bundle, verified with `xcrun assetutil --info` (`Authoring Tool` + color renditions), reference `actool` partial `Info.plist` keys, and `codesign --verify --deep --strict`. |
| `xcloom-xray` | `order_verify_oracle` | Real `clang` + `ld -order_file` page packing, cold-start page-in A/B verification, LinkMap package launch leaderboard, honest failure on unknown UDID or non-zero exit, and byte-for-byte Darwin `rusage` FFI struct parity. |
| `xcloom-car` | `differential_actool`, `actool_parity_regressions`, `macos_vector_oracle`, `pdf_clip_oracle` | `Assets.car` output compared against `xcrun actool` and `xcrun assetutil --info`. |
| `xcloom-sign` | `differential_codesign`, `nested_code_regressions` | In-memory `CS_SuperBlob` and CMS signatures verified by `/usr/bin/codesign --verify --deep --strict`. |
| `xcloom-sim` | `differential_swift_e2ee`, `ios_sim_runtime_oracle`, `lease_chaos_oracle` | 20-vector Swift `CryptoKit` E2EE bidirectional parity, simulator runtime launch, and lease reaping. |
| `xcloom-merge` | `xcodebuild_oracle` | Semantic `.pbxproj` and `.xcstrings` merge outputs compiled by real `xcodebuild`. |
| `xcloom-cli` | `direct_release_and_xctest_oracle`, `cache_why_oracle`, `untrusted_pr_security_oracle`, `cli_dx`, `mcp_install_cli`, `mcp_stdio`, `matrix_and_smoke_oracle`, `tunnel_wait_binary` | Real `xcloom` binary end-to-end CLI, MCP stdio, `tunnel wait` against a loopback edge relay, Release archive/XCTest, cache attribution, and `--untrusted-pr` gates. |
| `xcloom-canvas` / `xcloom-branches` / `xcloom-feel` / `xcloom-frameworks` / `xcloom-repro` / `xcloom-sandbox` | `matrix_act_oracle`, `ios_sim_tier3_oracle`, `darwin_*_oracle` | Real simulator matrix sweeps, feel probes, branch switching, encrypted repro capsules, and sandbox isolation. |

### T0 in-process subsystem suites (`cargo test --workspace`)

- **`xcloom-direct`**: `affected_tests` dependency-graph target attribution and fail-closed `AllTests` rules (`project.pbxproj`, `Package.swift`, `*.xcconfig`, unmapped files), Layer 2 `hybrid_delegate` eligibility and cache keys, `explicit_scan_cache` import/conditional fingerprinting, `swift_abi` CST supplement rules, `dump_package`, `plutil_frontend`, CocoaPods graph/resource planning, and `xcconfig` evaluation.
- **`xcloom-worker`**: `test_flakes` durable history persistence (`test-history/<repo_id>.json`), `--only-failed` filtering, and `--retry-flakes` state transitions (`Passed`, `Skipped`, `Flaky`, `Failed`).
- **`xcloom-canvas`**: `diff_ui_baseline` `.xcloom-ui-baseline.json` discovery, `ios-status-bar`/`ios-home-indicator` presets, per-state threshold overrides, pixel masking with hatched overlay verification, and `diff_ui_pr` idempotent Markdown card rendering + `gh` `POST`/`PATCH`/dry-run/auth-error state machine.
- **`xcloom-sym`**: `crash` report discovery (`.ips`/`.crash`), bounded reads, `LC_UUID` `.dSYM` scanning, root-cause classification, and terminal card rendering.
- **`xcloom-sim`**: `logs` unified-log JSON parsing and Apple framework noise folding (never folding `error`/`fault`), `parallel_matrix` waterline-safe shard planning (load ceiling 60.0, effective weight waterline 4.0, deterministic state ordering), `snapshot` APFS clone/digest/confinement/rollback logic, and `slim_profiles`/`app_analyzer` invariants (`19` categories, `160` managed / `147` default-disabled, `24` `ALWAYS_PROTECTED_DAEMONS`).
- **`xcloom-core`**: `trace` gzipped SLF0 `.xcactivitylog` parser (enforcing the `64 MiB` decompressed cap, token cap, and depth cap), critical-path and slow Swift type-check extraction, Chrome Trace JSON export, `disk` 8-category scanner and safe pruning rules, `explain` error classifier and root-confined `SafeAutoFix` whitelist, `swift_syntax` (`tree-sitter-swift` CST), and `macho` (`object` crate).

## Deterministic verification gate (`scripts/verify-gate.sh`)

`scripts/verify-gate.sh [--mode observe|enforce] [--base <git-ref>]` is a thin deterministic
local/CI parity runner (recording results to a JSONL audit ledger):

1. **Protected governance immutability**: verifies `REVIEW.md`, `architecture/reliability-checklist.json`,
   `scripts/verify-gate.sh`, and `.github/workflows/ci.yml` match `--base` unless
   `XCLOOM_ALLOW_RULE_EDIT=1` is set with human sign-off.
2. **Workspace & crash hygiene**: verifies zero leftover `*.proptest-regressions` files, ensures
   library crates keep `[lib] doctest = false` in `Cargo.toml`, and runs
   `scripts/lint-no-test-crashes.sh` and `scripts/lint-no-fabricated-results.sh`.
3. **Claims ledger drift check**: runs `python3 -I scripts/check-claims-ledger.py` and
   `scripts/test_check_claims_ledger.py` so every unit-bearing token in `README.md`,
   `README.zh-CN.md`, `docs/**/*.md`, and `skills/**/*.md` maps to a row in `docs/claims-ledger.md`.
4. **File-size and Fair Source boundary lints**:
   - `python3 -I scripts/lint-file-size.py` keeps non-test `.rs` source files under 3500 lines.
   - `python3 -I scripts/check-opencore-boundaries.py` verifies via Cargo's resolved graph that none
     of the `20` Fair Source crates transitively depend on closed-source commercial crates (`xcloom-server`,
     `xcloom-linux`) under `--no-default-features`, closed crates set `publish = false`, and the
     commercial web UI for the canvas service is compiled only into commercial builds.
5. **Formatting, lints, Fair Source compile, and timed T0 budget**: runs `cargo fmt --all -- --check`,
   `cargo clippy --workspace --all-targets -- -D warnings`, the `--no-default-features` Fair Source
   compilation gate (`xcloom-cli`, `xcloom-worker`, `xcloom-canvas`, `xcloom-direct`,
   `xcloom-edge-relay`), and pre-linked `cargo test --workspace` bounded by `<= 35.0s` (logging
   the slowest test binaries).
6. **Skill parity, checklist, privacy, and secrets**: enforces `SKILL.md` line budgets, runs
   `xcloom skill check --repo .` and `xcloom verify checklist --base <ref>` (the single canonical
   Rust diff check for `reliability-checklist.json` plus mechanical anti-test-gaming flags:
   `#[ignore]`, `#[cfg_attr(..., ignore)]`, test `sleep`, net `#[test]` drop, and removed
   `doctest = false`), scans for private words, and runs `gitleaks`.

Mechanical diff flags live in `xcloom verify checklist`, where slow real-toolchain oracles must use
`#[cfg(feature = "oracle-tests")]` (never `#[ignore]`), while human and agent reviewers own the
semantic checks under `REVIEW.md` and `skills/verify/SKILL.md` (weakened assertions, T0 test-design
cost such as uncached keygen or toolchain calls, oracle scheduling, and justified test
consolidation).

`bash scripts/lint-no-fabricated-results.sh` can also be invoked standalone to check product
Rust and TypeScript sources against rules `FAB001`–`FAB009` (placeholder frames or sample trees,
hardcoded telemetry numbers, fallback success on missing responses, discarded dispatch results, and
silent ad-hoc signing fallbacks).

## Reading the output

The e2e harness prints a compact terminal summary and writes full command output to log files:

```
xcloom e2e T1  apps=4 levels=L0,L1,L2  run_dir=/tmp/xcloom-e2e/runs/T1-20261119-023300
swiftui-basic     prep PASS   0.0s   L0 FAIL  10.8s   L1 FAIL   5.4s   L2 PASS  30.0s
uikit-storyboard  prep PASS   0.0s   L0 PASS   5.7s   L1 FAIL   7.3s   L2 PASS  26.0s
...
ERROR T1 swiftui-basic L1 preflight-zero-false-positive: false positive(s) on Xcode's own unsigned output: ITMS-90023 corrupt PNG header in icon file 'AppIcon60x60@2x.png' [known defect: preflight-cgbi-icon-itms-90023] (log: .../swiftui-basic.L1.log)
...
TOTAL levels pass=11 fail=5 skip=0 | checks pass=91 fail=16 blocked=0 skip=0 | known-defect failures=3 | wall=1m16s | RESULT=FAIL
logs: /tmp/xcloom-e2e/runs/T1-20261119-023300  (summary.json, summary.txt, <app>.<level>.log)
```

- **Grid rows.** There is one row per app. Each cell gives a level's
  `PASS`/`FAIL`/`SKIP` result and its wall time.
- **`ERROR` lines.** There is one line per failed check:
  `ERROR <tier> <app> <level> <check>: <reason> [known defect: id] (log: path)`.
  The reason is always on the same line, so `grep ^ERROR` is enough to triage.
- **BLOCKED checks.** A check that depends on a failed check is marked
  `BLOCKED` and does not run. One root cause therefore gives one real `ERROR`.
- **`SKIP` checks.** Skips are counted on their own and printed with their
  reason. **On macOS, T1 allows zero skips.** A skip there is printed as `ERROR`
  and fails the tier: if a judge such as `axe` or XcodeGen is missing, a check
  that did not run cannot count as passed. T2 and T3 report skips but do not
  fail on them.
- **Known defects.** `[known defect: id]` marks failures that are already filed
  in `tests/e2e/known-defects.json`. This only annotates the failure. It is
  still a FAIL and the tier still fails. If a listed check passes everywhere it
  ran, the summary prints a `NOTE` so the entry can be removed.
- **Logs.** `<app>.<level>.log` holds every command, its full output, and its
  exit code. `summary.json` holds the per-check evidence: atos frame chains,
  preflight issues, screenshot statistics, and accessibility text.

The T1 oracle-test step prints the same way before the ladder starts:

```
TOTAL T1 cargo test --workspace --features oracle-tests: passed=1195 failed=0 time=26.8s | RESULT=PASS
logs: /tmp/xcloom-e2e/t1-oracle-tests.log
```

On failure it prints `ERROR T1 oracle-tests: ...` with the exit code and the log
path, one `ERROR T1 oracle-tests: test <name> ... FAILED` line per failed test
(at most 10), then `ERROR T1: oracle tests failed; app ladder not run`. The app
ladder does not run after a failed oracle step.

Exit codes: `0` means everything passed, `1` means something failed, and `2`
means the tier could not run as requested (for example a missing consent flag,
missing T3 environment variables, or the wrong OS).

## The ladder

Each level asks Apple's tools for a verdict. XCLoom never judges its own output.

### L0: build

| Check | Judge |
| --- | --- |
| `native-xcodebuild` | `xcodebuild build` exits 0 (unsigned, generic iOS device). This is the control. |
| `xcloom-build` | `xcloom build --local` exits 0 and produces a `.app`. |
| `xcloom-matches-native` | The bundle file tree and the identity keys in `Info.plist` match the control. |
| `incremental-rebuild` | A string literal is changed in one source file and the app is rebuilt. The new literal must be in the rebuilt Mach-O. |
| `generator-skip-unchanged` | XcodeGen fixtures: after a content-only edit, the project generator is skipped and the mtime of `project.pbxproj` stays the same. |
| `generator-reruns-on-structure` | XcodeGen fixtures: after a source file is added, the generator runs again and the regenerated project references the file. |
| `dry-run-does-not-build` | `xcloom build --local --dry-run` with empty DerivedData must not leave a build product behind. |

### L1: artifacts

L1 starts from an unsigned Release device archive (`xcodebuild archive
CODE_SIGNING_ALLOWED=NO`, `dwarf-with-dsym`).

| Check | Judge |
| --- | --- |
| `preflight-zero-false-positive` | `xcloom preflight` on Xcode's own unsigned output may report only missing-signature errors. Any other error is a false positive. |
| `sign-adhoc+codesign-verify` | `xcloom sign --adhoc`, then `/usr/bin/codesign --verify --deep --strict` on the app and on every nested extension. |
| `pack-ipa` | `xcloom pack-ipa --signing-identity - --rust-sign --no-fallback`. This never touches the Keychain, App Store Connect, or `-exportArchive`. |
| `ipa-structure` | `unzip -t` and `zipinfo` succeed. Every entry is under `Payload/` with no stray metadata. The main executable keeps its `+x` bit. The `.ipa` holds exactly the files of the signed `.app`, including appex and SwiftPM bundles. `codesign` accepts the app after it is unpacked. |
| `diff-ipa-equal` | `xcloom verify diff-ipa` judges the same archive packed twice as equivalent. |
| `diff-ipa-detects-change` | After one resource changes and the app is re-signed and repacked, `diff-ipa` must report a difference. |
| `symbolicate-vs-atos` | For about 10 addresses, chosen deterministically and preferring the deepest inline chains (up to 5 frames), `xcloom symbolicate --addrs` must give the same frames, in the same order, as `atos -i`, plus the innermost line. |
| `symbolicate-crash-frames-vs-atos` | The same addresses go through a synthetic `.ips` file and `xcloom symbolicate --crash`. Every printed frame must carry the `file:line` that `atos -i` gives for that frame. That means call sites for outer frames, not the innermost location repeated. |
| `xray-run` | `xcloom xray --json` exits 0. |
| `xray-entry-reachable` | The dead functions xray reports are named through `atos`. None may be the entry view's `body` or a lifecycle method or conformance (for example `ContentView.body`, `viewDidLoad`, `App.body`). |
| `xray-used-assets` | Assets and resources that the code loads by name, such as `Color("BrandColor")` or `Bundle.main.url(forResource:)`, must not be reported as unused. |
| `car-inspect-vs-assetutil` | The facet names from `xcloom car inspect` must equal the names from `xcrun assetutil --info` for the `Assets.car` Xcode built. |

### L2: simulator

`sim-build` runs `xcloom build --local --platform ios-simulator`. The app is then
installed with `simctl install` and started with `simctl launch`. Then:

- `process-alive`: the process must still be alive at least `5 seconds` after
  launch.
- `ax-tree-expected-text`: the accessibility tree is not empty and contains the
  fixture's expected on-screen text. For some fixtures that text proves more
  than the launch: SwiftPM resource bundles loaded, xib instantiated.
- `screenshot-not-black`: a `simctl io screenshot` is not black.

**Shared simulators.** The harness boots exactly one simulator per run and
shuts it down only if the run booted it. It never erases, deletes, or shuts down
any other simulator. It also refuses to use a device that is already booted
unless `XCLOOM_E2E_SIM_REUSE_BOOTED=1` is set. Never use `xcloom run` or
`xcloom sim lease` for this, because they manage simulators on their own.

| Variable | Default | Meaning |
| --- | --- | --- |
| `XCLOOM_E2E_SIM_UDID` | newest shut-down `iPhone*` | Which simulator to use. |
| `XCLOOM_E2E_SIM_NAME` | (none) | Picks a device by name instead of by UDID. |
| `XCLOOM_E2E_SIM_BOOT_CMD` | `xcrun simctl boot {udid}` | How to boot it. Point it at a queueing wrapper on shared machines. |
| `XCLOOM_E2E_SIM_SHUTDOWN_CMD` | `xcrun simctl shutdown {udid}` | How to shut it down. |
| `XCLOOM_E2E_AX_CMD` | `axe describe-ui --udid {udid}` | The accessibility-tree dumper. It must print JSON. |

### T3: pre-release (L3 device, L4 App Store) {#t3-pre-release}

T3 never runs unless the variables below are set, and it never runs as part of
T1 or T2. It reuses the L1 archive from the same run, so its default level list
is `L1,L3,L4` on `swiftui-basic`.

**L3, physical device.** The judge is the kernel (AMFI and installd), not a
tool.

| Variable | Meaning |
| --- | --- |
| `XCLOOM_E2E_DEVICE_ID` | `devicectl` device identifier (`xcrun devicectl list devices`). |
| `XCLOOM_E2E_DEV_P12` | Apple Development `.p12`. Put its password in `XCLOOM_E2E_DEV_P12_PASSWORD`. |
| `XCLOOM_E2E_DEV_PROFILE` | Development profile whose App ID covers `dev.xcloom.e2e.*` (wildcard) and that includes the device. |

The steps are: `xcloom pack-ipa --method development --p12 ... --profile ...`, then
`devicectl device install app`, then `devicectl device process launch`, then
check that the process appears in `devicectl device info processes`.

**L4, App Store.** It uploads to a dedicated sandbox app record that is never
released. Do not point it at a real product.

| Variable | Meaning |
| --- | --- |
| `XCLOOM_E2E_ASC_ALLOW_UPLOAD=1` | Explicit permission to talk to App Store Connect. |
| `XCLOOM_E2E_ASC_BUNDLE_ID` | Bundle ID of the sandbox app record. The fixture's bundle ID must match it, so set the fixture's `PRODUCT_BUNDLE_IDENTIFIER` override before the run. |
| `XCLOOM_E2E_DIST_P12` and `XCLOOM_E2E_DIST_P12_PASSWORD` | Apple Distribution identity. |
| `XCLOOM_E2E_DIST_PROFILE` | App Store profile for that bundle ID. |
| `ASC_KEY_ID`, `ASC_ISSUER_ID`, and the key file | App Store Connect API key. Only this step can see these. Every other step runs with the `ASC_*` variables removed and with a sandboxed `HOME`. |

The steps are: `stamp-archive` with a timestamped build number, then
`pack-ipa --method app-store`, then `xcloom upload-asc --wait`. The check fails
unless the build reaches `VALID`. Installing the TestFlight build back onto the
L3 device is still a manual step. Apple has no public API for a
TestFlight install, so record the result in the release checklist.

## Fixtures

`scripts/e2e/e2e_fixtures.py` generates the fixtures; none are checked in. Each
fixture spec drives two backends: an XcodeGen `project.yml` and the harness's
own deterministic `.xcodeproj` writer (`e2e_pbxproj.py`). Every fixture
therefore builds without XcodeGen as well.

| Fixture | Generator | Shape |
| --- | --- | --- |
| `swiftui-basic` | XcodeGen | SwiftUI app with `AppIcon`, color assets, `en` and `zh-Hans` `Localizable.strings`, `PrivacyInfo.xcprivacy`, a JSON resource loaded by name, and a Release inline chain for symbolication. |
| `uikit-storyboard` | plain `.xcodeproj` | UIKit app with a scene delegate, `Main` and `LaunchScreen` storyboards (Base.lproj), a xib-loaded view, and an in-memory Core Data model. |
| `widget-ext` | XcodeGen | SwiftUI app plus an embedded WidgetKit extension, a shared App Group in both entitlements files, and a custom URL scheme (`xcloomfixture://`). |
| `spm-local` | XcodeGen | App depending on a local SwiftPM package that has a processed resource bundle and a C target. |

**Adding a fixture:**

1. Write a `fixture_<name>()` in `e2e_fixtures.py` that returns a `Fixture`
   with its files, targets, and `expect` block. The `expect` keys are:
   - `entry_types`: types whose `body` or lifecycle code must never be called
     dead.
   - `ax_text`: strings that must appear on the first screen.
   - `assets`: names that must appear in `Assets.car`.
   - `used_assets` and `used_resources`: names the code loads by name.
   - `mutate_resource`: the resource that `diff-ipa-detects-change` modifies.
   - `incremental_file`: a source file containing the literal
     `incremental-marker-0`.
   - `appex` and `bundles`: nested items the `.ipa` must contain.
   - `dry_run_check`: whether to run the dry-run check on this fixture.
2. Add it to `ALL`.
3. Add it to the relevant entries in `tests/e2e/impact.json`.
4. Run `scripts/test-tier.sh T1 --apps <name>` and check it on both generator
   backends. Then run with `--no-xcodegen` too.

## T2 corpus (`tests/corpus/corpus.json`)

The corpus is 41 well-known open-source iOS apps (`16` Wave 1 + `10` Wave 2 + `15` Wave 3).
Each one is pinned to a 40-hex commit and covers shapes the fixtures don't:
SwiftUI multiplatform, UIKit, SwiftPM-heavy builds, CocoaPods, widget, share
and Watch extensions, XcodeGen, React Native, and Flutter. Each entry records:

- the license and the archived flag;
- the Xcode container and the scheme;
- whether the scheme name was confirmed by a committed `.xcscheme`;
- its `setup` commands, as an argv list, with a flag saying whether they were
  confirmed or inferred.

**How entries were checked.** Wave 1 (`16` apps) were pinned from
`git ls-remote` (default branch and HEAD SHA) and read-only GitHub REST
metadata (license, archived flag, and directory listings at the pinned SHA).
Wave 2 (`10` apps) and Wave 3 (`15` apps) were cloned and verified cleanly
buildable on Xcode `27.2` (`27B52`) and `xcloom 0.11.2`. Re-check metadata
and buildability when you bump a pin.

**Consent is required.** Building a third-party app runs its scripts: Podfile
hooks, npm lifecycle scripts, Flutter tooling, and Xcode run-script phases. The
runner refuses to fetch or build anything without `--allow-third-party-code`
(or `XCLOOM_E2E_CORPUS_CONSENT=1`). Use it only on a machine whose owner has
agreed to this, ideally a dedicated, disposable build VM.

**What the runner does:**

1. Fetches each pinned commit into `--corpus-cache`
   (`git fetch --depth 1 origin <sha>`, detached checkout, `git clean -ffdx`)
   and checks that `HEAD` equals the pin.
2. Runs the `setup` steps. A step's `cwd` may not leave the checkout.
3. Writes a fallback `.xcloom.json` outside the repo, then runs L0 and L1.
   For L1, `xray-entry-reachable` is skipped unless the entry declares
   `expect.entry_types`.

**Self-test.** `scripts/test-tier.sh T2 --self-test` turns the fixtures into
local `file://` git repos (XcodeGen fixtures publish only `project.yml` and use
`xcodegen generate` as their setup step), writes a manifest pinned to them, and
runs the same fetch -> pin -> setup -> ladder path. This exercises the runner
without reaching the network.

**Nightly CI schedule (`.github/workflows/e2e.yml`).** `t1-macos-oracles` and
`t1-linux-tunnel-wait` run nightly at `04:17 UTC` (and on `workflow_dispatch`
with `tier: T1`), and `real-app-ladder` runs on demand via `workflow_dispatch`
with `tier: T1`. T2 corpus runs remain opt-in locally via `scripts/test-tier.sh T2`
(`--self-test` or `--allow-third-party-code`). All checkout steps set
`persist-credentials: false`, and overlapping runs are serialized via the
workflow `concurrency` group.

**Adding a corpus app.** Append an entry (and keep the list sorted by `id`),
pin it to a full SHA, check its metadata with `git ls-remote` and the REST API,
and set `levels` (`["L0","L1"]` by default). `load_manifest` rejects short
SHAs, duplicate ids, and unknown container kinds.

## Linux ladder {#linux-ladder}

For this Fair Source repository, native Linux `x86_64`/`aarch64` verification runs `scripts/verify-linux-nonsdk.sh` (non-SDK `car`, `sign`, `preflight`, `xray`, `symbolicate`, `upload-asc --dry-run`, and `cache serve` / `cache serve-plugin` flows; the script calls them by their older names `cas serve` and `cas-serve`, which still run).

`scripts/test-tier.sh linux` covers the commercial `xcloom-linux` cross-compilation extension (`xcloom sdk` and `xcloom linux-build`, not built from this Fair Source repository) and runs only on a Linux host that has the cross toolchain from `xcloom toolchain setup-script`. It needs one of these:

- `XCLOOM_E2E_IOS_SDK`: an `iPhoneOS.sdk` directory extracted with
  `xcloom sdk`;
- `XCLOOM_E2E_SWIFT_SDK`: an installed SE-0387 Swift SDK id.

For `swiftui-basic` and `uikit-storyboard` (or the apps given with `--apps`),
generated with the built-in `.xcodeproj` writer, it checks that:

- `xcloom linux-build` succeeds;
- two builds of the same tree are equivalent under `diff-ipa --no-codesign`;
- `unzip -t` passes;
- `xcloom sign --verify-only` accepts the output;
- preflight reports no false positives.

Linux has no `codesign`, `atos`, or `assetutil`. To get Apple's verdict, copy
the `.ipa` to a Mac and run its L1 checks there. A missing toolchain variable
counts as a failure, not a skip.

## Crate -> ladder impact map

`tests/e2e/impact.json` maps each crate, and a few paths, to the minimum
levels and fixtures to run before you commit. `--changed-from <ref>` selects
from it using the files changed since `<ref>`, plus any untracked files. If
nothing relevant changed, it falls back to a `swiftui-basic` L0 smoke test.
Most changes then run in under two minutes; a full T1 runs everything.

## Pending owner approval

These optional steps wire the e2e ladder into protected governance files that
require explicit human sign-off (`XCLOOM_ALLOW_RULE_EDIT=1`):

**1. Pre-commit T1 in the verify skill** (`skills/verify/SKILL.md`, after the
targeted crate tests):

```diff
+4. **Real-app ladder (T1)** on macOS before committing any crate change:
+   `scripts/test-tier.sh T1 --changed-from <base>` (full `T1` when touching
+   `xcloom-core`, `xcloom-pack`, `xcloom-sign` or `scripts/e2e/`). `RESULT=PASS`
+   is required; a SKIP fails T1. Known-defect annotations do not excuse a FAIL.
```

**2. An opt-in local gate stage** (`scripts/verify-gate.sh`, after the
`cargo_test` stage, keeping the `35.0s` T0 budget untouched):

```diff
+# 4b. Real-app E2E ladder (opt-in: XCLOOM_GATE_E2E=1, macOS only)
+if [ "${XCLOOM_GATE_E2E:-0}" = "1" ] && [ "$(uname -s)" = "Darwin" ]; then
+  if scripts/test-tier.sh T1 --changed-from "$BASE" > "$TMP_DIR/e2e.out" 2>&1; then
+    echo "PASS [e2e_t1]: $(grep '^TOTAL' "$TMP_DIR/e2e.out")"
+  else
+    grep '^ERROR' "$TMP_DIR/e2e.out" | head -20
+    record_failure "e2e_t1" "real-app ladder failed: $(grep '^TOTAL' "$TMP_DIR/e2e.out")"
+  fi
+fi
```

**3. CI** (`.github/workflows/ci.yml`): macOS T1 job and a nightly T2 corpus job
on an owner-approved disposable runner:

```diff
+  real-app-ladder:
+    runs-on: macos-latest
+    steps:
+      - uses: actions/checkout@v4
+        with: { fetch-depth: 0 }
+      - uses: dtolnay/rust-toolchain@stable
+      - run: brew install xcodegen cameroncooke/axe/axe
+      - run: scripts/test-tier.sh T1 --json > t1.json || (grep -h '"reason"' t1.json | head -40; exit 1)
+      - uses: actions/upload-artifact@v4
+        if: always()
+        with: { name: e2e-t1-logs, path: ${{ runner.temp }}/xcloom-e2e/runs }
```

```diff
+on:
+  schedule: [{ cron: "0 3 * * *" }]
+jobs:
+  nightly-corpus:
+    runs-on: [self-hosted, macos, xcloom-corpus]   # disposable VM, owner-approved
+    env: { XCLOOM_E2E_CORPUS_CONSENT: "1" }
+    steps:
+      - uses: actions/checkout@v4
+      - run: scripts/test-tier.sh T2 --jobs 3
```

**4. `architecture/reliability-checklist.json`.** Add a rule that changes to
`scripts/e2e/**` or `tests/e2e/known-defects.json` must not delete checks or
loosen `UNSIGNED_ALLOWED`.
