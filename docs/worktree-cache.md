# Cross-Worktree Compilation Cache (`xcloom build --local`)

[README](../README.md) · [Architecture](architecture.md)

Several coding agents working on one iOS app usually each get their own git worktree on the same
Mac. With Xcode defaults, every new worktree rebuilds almost everything, and an agent picking up
another agent's worktree re-runs dozens of link and metadata tasks even when nothing changed. This
page records what `xcloom build --local` does about it on Xcode 27.1, how each measure was proven
on a reproducible benchmark, what was rejected, and what is still uncached.

This page covers the cache of the `xcodebuild` engine, which `xcloom build` uses with
`--engine xcodebuild` and when a project falls back from the Direct Engine. By default
`xcloom build` compiles supported projects with the Direct Engine, which has its own
content-addressed cache and much shorter fresh-worktree builds; see
[direct-engine.md](direct-engine.md) and the README benchmarks.

Everything below was measured on one machine; rerun `scripts/bench/worktree-cache.sh` to get
numbers for yours.

## 1. What is shared, what stays per worktree

| State | Where | Shared? |
| --- | --- | --- |
| Embedded CAS (Swift/Clang compilation results) | `~/.cache/xcloom/cas-l1` | all worktrees |
| CAS-plugin local store (Xcode's `CompilationCache.noindex`) | `~/.cache/xcloom/xcode-shared/CompilationCache.noindex` | all worktrees |
| SDK explicit modules, SDK stat cache, module cache | `~/.cache/xcloom/xcode-shared/` | all worktrees |
| Direct Engine implicit module cache | `module-cache` under the Direct-CAS root (`global-direct-cas` for trusted builds when the global cache is on, `untrusted/direct-cas` for `--untrusted-pr`) | all worktrees on that root |
| SwiftPM checkouts (`SourcePackages`) | snapshot `~/.cache/xcloom/source-packages/<key>`, cloned copy-on-write into each DerivedData | snapshot shared, copy private |
| DerivedData (build database, intermediates, products) | `~/.cache/xcloom/derived-data/<worktree-id>` | private |
| Miss-attribution ledger | `~/.cache/xcloom/cache-explain/<repo-family>.json` | per repository (all its worktrees) |
| Stored builds for product reuse (section 7, opt-in) | `~/.cache/xcloom/product-store/<repo-family>/<key>` | per repository (all its worktrees) |
| Products cloned from a stored build (section 7) | `<DerivedData>/ReusedProducts/<Configuration>-<platform>` | private |

`<key>` is a digest of the `Package.resolved` bytes and the Xcode build version. All paths move
with `XCLOOM_CACHE_DIR` (for example to a larger external volume) or the hermetic
`XCLOOM_LOCAL_CACHE_DIR`, which takes precedence.

### 1.1 Trust boundary

All local caches under `~/.cache/xcloom` (the dependency snapshot store, embedded CAS, Xcode
shared caches, DerivedData, and product-reuse store) are owned by the invoking OS user. Untrusted
code running under the same OS UID can read or modify any cache owned by that UID; in-process
checks or user-owned key files cannot stop same-UID cache tampering. Untrusted builds therefore
neither read nor write the dependency snapshot store, and real isolation requires running untrusted
code under a separate OS user or on a separate machine (such as a remote untrusted worker slot).

## 2. Measures, one by one

Each measure has an off switch and was measured with the others on (`worktree-cache.sh ablate`).

### 2.1 Worktree-independent cache keys (prefix mapping)

Facts established on Xcode 27.1 by decoding cache keys (a Swift/Clang cache key is a CAS object
whose tree holds the compiler command line; `llvm-cas --fcas-plugin-path=libToolchainCASPlugin.dylib`
reads it):

* `SWIFT_ENABLE_PREFIX_MAPPING` / `CLANG_ENABLE_PREFIX_MAPPING` map the SDK, toolchain and
  `DEVELOPER_DIR` only.
* Xcode 27.1 also has `SWIFT_ENABLE_PROJECT_PREFIX_MAPPING` / `CLANG_ENABLE_PROJECT_PREFIX_MAPPING`
  (`PROJECT_DIR`->`/^src`, `PROJECT_TEMP_DIR`->`/^derived`, `BUILT_PRODUCTS_DIR`->`/^built`). With
  them, app-project targets hit across worktrees, but SwiftPM package targets still miss: their key
  contains `-file-compilation-dir <worktree>/<App>.xcodeproj`, which is not under the package's
  `PROJECT_DIR`. Every target's `PROJECT_DIR` also becomes the same `/^src`, so debug info of the
  app and of a local package cannot be mapped back with one lldb source map.
* SwiftPM reports resolved paths (`/private/tmp/...`) while Xcode normalizes project paths to
  `/tmp/...`; a mapping written for one spelling misses the other.

`xcloom build --local` therefore turns the project mapping off and passes one unambiguous mapping
on the command line (`SWIFT_OTHER_PREFIX_MAPPINGS` / `CLANG_OTHER_PREFIX_MAPPINGS`, which reach
SwiftPM targets, unlike xcconfig files): every spelling of the worktree root -> `/^wt`, every
spelling of its DerivedData -> `/^dd`, longest prefix first.

Side effects and how they are handled:

| Affected | Behavior | Handling |
| --- | --- | --- |
| Compiler diagnostics | Real paths (verified: an injected error is reported at `<worktree>/CoreModel/Model3.swift`) | none needed |
| Debug info | `DW_AT_comp_dir` = `/^wt` | `<DerivedData>/xcloom-lldbinit` contains `settings set target.source-map /^wt <worktree> /^dd <DerivedData>`; also in `cache_setup.lldb_source_map` |
| `#filePath` | Literal becomes `/^wt/...` | Mapping is off automatically for coverage/test requests (below); `XCLOOM_CACHE_PREFIX_MAP=off` for apps that read `#filePath` at runtime |
| Coverage reports | Source paths in coverage mappings would be virtual | Mapping off when `ENABLE_CODE_COVERAGE`, `CLANG_COVERAGE_MAPPING`, `CLANG_ENABLE_CODE_COVERAGE`, `GCC_GENERATE_TEST_COVERAGE_FILES`, `GCC_INSTRUMENT_PROGRAM_FLOW_ARCS`, `-enableCodeCoverage YES`, coverage flags in `OTHER_*`, or a `test` / `build-for-testing` action is requested |
| App Intents metadata | `appintentsmetadataprocessor` gets real source paths and produced complete metadata; its inputs (`.swiftconstvalues`) are byte-identical between a cold and a cache-borrowing build | none needed on 27.1 (the 26.6 failure reported with manual source mapping did not reproduce) |

Remaining limit: targets that use a macro from a SwiftPM package still miss across worktrees.
Xcode passes the macro as `-load-plugin-executable <DerivedData>/Build/Products/Debug/<Macro>#<Macro>`
and the scanner's prefix mapping does not rewrite that argument (`--explain-cache` reports these
as `absolute_path_in_key` with the exact argument). Within one worktree they hit normally.
Server-side macro path normalization (`macro_norm`) was tried in `crates/xcloom-cas` and dropped
after Xcode 27.1 testing: Xcode 27.1's CAS gRPC client does not
upload compile-action key objects to remote `CASDBService` (`kv_key_in_raw=0` in `cas-l1/raw`),
decoding keys locally from `COMPILATION_CACHE_CAS_PATH` still hits embedded producer worktree
plugin paths inside `.swiftmodule` outputs (`embedded_path_detections=2` on `MacroKit.swiftmodule`
and `BenchApp.swiftmodule`), which default fail-closed rejection blocks from sharing, and local
`llvm-cas` key decoding added `+7.5s` to cold builds (`29.4s -> 36.9s`) for only `-1.0s..-1.8s`
on a single borrowed worktree.

### 2.2 Shared Xcode caches that Xcode itself keeps at the DerivedData root

Xcode's default layout keeps `CompilationCache.noindex`, `SDKExplicitPrecompiledModules`,
`SDKStatCaches.noindex` and `ModuleCache.noindex` at the DerivedData *root*, shared by every
project. A per-worktree `-derivedDataPath` silently makes them per worktree. XCLoom points
`COMPILATION_CACHE_CAS_PATH`, `SDK_EXPLICIT_MODULES_OUTPUT_PATH`, `SDK_STAT_CACHE_DIR` and
`MODULE_CACHE_DIR` at `~/.cache/xcloom/xcode-shared` (only when the user did not set them). These
stores are the ones Xcode shares between concurrent builds by default; scenario E exercises
concurrent use. `XCLOOM_CACHE_SHARED_MODULES=off` keeps the SDK modules, stat cache and module
cache per worktree; the CAS-plugin store follows a user-set `COMPILATION_CACHE_CAS_PATH`.

### 2.3 SwiftPM checkouts keyed by `Package.resolved`

Sharing one writable `SourcePackages` between worktrees would let a resolution in one worktree
change checkouts another worktree is compiling from. Instead, after a successful build the
worktree's `SourcePackages` is published (APFS clone + atomic rename) as a snapshot keyed by
`Package.resolved` content and Xcode build; a new worktree with the same key gets a private
copy-on-write clone before `xcodebuild` starts, so resolution finds everything checked out and
the checkout paths sit under `/^dd` (mapped). Eight snapshots are kept. Off:
`XCLOOM_CACHE_SHARED_SPM=off`.

### 2.4 Stable build environment

`xcodebuild` imports the environment as build settings and folds it into task signatures. Measured
on the benchmark with plain `xcodebuild`: a different `PATH` re-runs every `Ld`,
`ExtractAppIntentsMetadata` and `GenerateTAPI` task of an unchanged build; one extra session
variable re-runs the app and extension link tasks. `PATH` was already fixed by XCLoom; now only a
fixed allowlist (`HOME`, `USER`, `LOGNAME`, `SHELL`, `__CF_USER_TEXT_ENCODING`, `TMPDIR`, `LANG`, `LC_*`, `SDKROOT`, `DEVELOPER_DIR`,
`CPATH`, `LIBRARY_PATH`, `SOURCE_DATE_EPOCH`, `ZERO_AR_DATE`, `SSH_AUTH_SOCK`, `*_PROXY`, `CI`,
`GIT_*`, `SWIFTPM_*`) plus `.xcloom.json` `build_env` and `XCLOOM_BUILD_ENV_PASS=VAR1,VAR2` reach
`xcodebuild`. Off: `XCLOOM_BUILD_ENV=inherit`. Untrusted-PR builds keep their stricter scrubbed
environment. The local pipeline starts `xcodebuild` with `env_clear()` before adding the filtered
map (`Command::envs` alone only adds to the inherited environment), so both the stable
environment and the untrusted-PR scrub apply to local builds.

### 2.5 Stable CAS socket per worktree

The embedded CAS server used to listen on a fresh random socket directory per build, and the
socket path reaches Xcode as the build setting `COMPILATION_CACHE_REMOTE_SERVICE_PATH`. A setting
that changes every build re-runs `ProcessInfoPlistFile` for every target on an unchanged rebuild
(17 tasks instead of 11 in scenario B) and changes swift-driver arguments. The socket is now
`/tmp/xcloom-<uid>/<digest of the DerivedData path>/c.sock` (per-user `0700` directory, ownership
checked, exclusive lock; a concurrent second build of the same worktree falls back to a random
directory).

### 2.6 Bounded disk

* XCLoom L1 CAS: after a successful local build, at most once an hour and only when no other local
  build holds the shared activity lock, `gc_l1` runs with `XCLOOM_CAS_MAX_GB` (default 20, `0`
  disables) and `XCLOOM_CAS_MAX_AGE_DAYS` (default 30). L1 reads now refresh entry mtimes (at most
  hourly), so the size pass evicts least recently used entries instead of the oldest written ones.
* CAS-plugin local store (now one store instead of one per worktree): Xcode's
  `SwiftCachingPruneData` / `ClangCachingPruneData` tasks honor `COMPILATION_CACHE_LIMIT_SIZE`
  enough to report `cache size (134610714 bytes) larger than size limit (104857600 bytes)` for
  `100M`, but the store did not shrink over three further builds. The same automatic collection
  therefore drops the whole store when it exceeds the budget; it only duplicates what the
  embedded CAS serves and is refilled on demand.
* DerivedData folders whose worktree no longer exists are removed after 24 hours idle (only
  folders carrying XCLoom's owner marker).

### Entry validity and garbage collection

A Direct-CAS entry is valid when its sidecar seal (`<entry>.xcloom-seal`: format, producer version, and the size of every file) matches what is on disk. Every write goes through one publish step (`xcloom_core::cas_entry`): it renames a finished stage into place, keeps an existing entry only when its seal checks out, and moves a damaged or unsealed one aside before replacing it. Entries written before seals existed stay usable until they are next republished. Lookups that find a sealed entry with a missing or resized file treat it as a miss and move it aside (`cas_quarantined` in build JSON). Remote pulls publish through the same step; remote pushes skip entries that fail their seal.

Each root has a `<root>/.gc.lock`. Builds and remote pushes hold it shared for every root they read; the collector takes it exclusive without waiting, skips busy roots, moves victims into `<root>/.trash` while it holds the lock, and deletes them after releasing it. Cache hits refresh the seal's mtime at most once an hour and the collector orders entries by the newer of entry and seal, so eviction follows use. Generated Swift and Objective-C sources from the cache are cloned into `<work_dir>/cas-mat/` (normalized to one token in cache keys) before a compiler reads them; object files, module directories and link inputs are still read from the cache root under the shared lock.

Why those reads stay in place: clang and Swift per-file objects (`perfile-swift/objs`, `clang`) are cloned to the target's work directory before `ld` sees them; whole-target Swift objects, `inc-deps` / `inc-mm` header and module-map directories and `spm-mm` module maps are passed by path. Every tool only reads them: compiler and linker outputs, `-object_path_lto` and index stores are written to the build's work directory or to dot-prefixed scratch directories (`.<key>.<pid>.<seq>.tmp.dir`, `.stage-*`, `.work-*`) that are never entries. While a build holds the root's shared `.gc.lock`, the collector cannot remove them; the only remaining writer is `publish`, which replaces an entry only after its seal fails (or it predates seals), so a reader can lose an entry only when that entry was already damaged. The implicit module cache (`<root>/module-cache`, `<root>/watchos-module-cache`) is Clang's own directory, not an entry: Clang serializes its writers with lock files, and the collector skips it.

## 3. Miss attribution (`--explain-cache` and `xcloom cache why`)

Every successful local build computes `cache_report`, saves it to `<work_dir>/cache-why.json`
along with a snapshot of the pre-build ledger (`<work_dir>/cache-why-prior-ledger.json`), and
prints it when `--explain-cache` is passed. `xcloom cache why [TARGET] [--repo DIR] [--log PATH] [--json]`
reads that same saved report without re-running `xcodebuild`, can scope the output to a single
Xcode target, and can re-analyze the latest local build's log read-only via `--log` against the
saved pre-build ledger snapshot. If the latest build failed, `cache why` exits non-zero and points
to the saved `xcodebuild.log`; if a log has no compilation cache lines or no matching pre-build
ledger snapshot, `cache why` reports `status: "unavailable"` and exits non-zero.

Sources: the `xcodebuild` log (cache keys printed by `COMPILATION_CACHE_ENABLE_DIAGNOSTIC_REMARKS`,
`Cache hit` / `Cache miss` per cacheable task with cache-machinery helper blocks such as
`SwiftCachingUpload` excluded, `-showBuildTimingSummary`), the command line stored inside each
cache key, and a ledger shared by all worktrees of the repository that keeps the last key(s) and
primary-input digest of each task identity (paths normalized to `$WT` / `$DD`).

| Reason | Rule |
| --- | --- |
| `input_changed` | The task's own primary source file digest differs from the last build of the task |
| `same_module_changed` | The task's primary source and flags are unchanged, but another file in the same module changed (such as `SwiftEmitModule` or sibling files rescheduled after a cache-replayed build) |
| `absolute_path_in_key` | The two keys' command lines differ only by arguments that name the worktree / DerivedData root of their own build |
| `settings_changed` | The command lines differ in other arguments (shown) |
| `upstream_changed` | Identical command lines and primary input, different key: an imported module, header or generated file changed |
| `evicted_or_not_stored` | Same key as last time, but no stored result |
| `unknown` | No prior ledger record for this task, key missing, or key not decodable; never guessed, share reported as `unknown_share` |

Key comparison decodes one representative per (target, task type) (at most 32 groups per build).
Uncacheable work is reported per category from the timing summary (task-seconds): `link`,
`resources`, `scripts`, `app_intents`, `signing_packaging`, `planning_bookkeeping`.

Note on dependency snapshot keys (`xcloom frameworks snapshot`): CLI and MCP snapshot capture and
restore derive v2 keys (`DepSnapshotKey::from_lockfile_v2`) incorporating `derive_env_tag_from_resolved_env`,
`patches/`, `package.json` `scripts`, and React Native `Pods` `node_modules_key`. Existing pre-v2
snapshot stores miss once on upgrade before populating v2 keys.

## 4. Benchmark

`scripts/bench/worktree-cache.sh` generates the fixture, commits it, creates worktrees with
`git worktree add`, and builds with `generic/platform=iOS Simulator`, `ARCHS=arm64`,
`CODE_SIGNING_ALLOWED=NO` (no simulator is booted). Fixture: 2 Swift frameworks (36 files each,
Codable/generic and SwiftUI heavy), a mixed Objective-C / C / Swift framework, a WidgetKit
extension, an app with App Intents, an asset catalog, a storyboard, `#filePath`, a run-script
phase, a local SwiftPM package with processed resources and localization, and a local SwiftPM
package with a Swift macro that depends on `swift-syntax` (pinned in `Package.resolved`, fetched
from a local mirror of the SwiftPM repository cache when present).

Configurations: `native` (plain `xcodebuild`, Xcode's default DerivedData layout relocated under
the bench root), `native-cache` (plus `COMPILATION_CACHE_ENABLE_CACHING=YES` only),
`xcloom-base` (`xcloom build --local` from the base revision, with a one-line log hook),
`xcloom` (`xcloom build --local` with every measure on this page).

### 4.1 Results (Xcode 27.1, 32-core shared Mac under load 12-25)

Median of two cold-started rounds (`xcloom`: A and C over five rounds); `hits/misses` are the
`Cache hit` / `Cache miss` lines of the log, `t` is executed tasks (target tasks plus module
precompilation; cache-query pseudo blocks and the cache machinery's own bookkeeping excluded).

| Scenario | `native` | `native-cache` | `xcloom-base` | `xcloom` |
| --- | --- | --- | --- | --- |
| A cold, first worktree | 23.2 s, t=1541 | 19.9 s, 0/584, t=1280 | 20.5 s, 0/584, t=1285 | 22.6 s, 0/584, t=1287 |
| B no-change rebuild | 3.0 s, t=11 | 3.3 s, t=11 | 4.0 s, t=17 | 3.1 s, t=11 |
| H no-change rebuild, other session env | 8.5 s, t=93 | 8.3 s, t=83 | 4.5 s, t=9 | **2.8 s, t=1** |
| C first build, new worktree | 17.5 s, t=1341 | 17.2 s, 37/322, t=1060 | 18.1 s, 358/226, t=1282 | **12.4 s, 352/6, t=1070** |
| D one-line edit, rebuild | 3.8 s, t=21 | 4.0 s, 0/2, t=21 | 5.6 s, 0/33, t=63 | 5.5 s, 0/33, t=60 |
| E two new worktrees at once (each) | 23.8 / 23.3 s | 20.1 / 20.1 s, 37/322 | 21.6 / 21.6 s, 358/226 | **13.8 / 13.7 s, 352/6** |
| E both (wall) | 23.9 s | 20.4 s | 21.9 s | **14.2 s** |

Wall times on this shared machine vary by about +-15 % between rounds (C for `xcloom` ranged
11.1-18.4 s over five rounds); hit, miss and task counts are deterministic.

Reading the table:

* **C** is the case this work targets: compilation misses drop from 322 (`native-cache`) / 226
  (`xcloom-base`) to 6, and the remaining wall time is planning and uncached tail (section 6).
  It is not yet a warm build: compare the B row (no-change rebuild) in the same table.
* **H**: plain `xcodebuild` re-runs 83-93 tasks when the next agent's shell has a different
  `PATH` and session variables; `xcloom` runs only the always-run script phase.
* **B** was 17 tasks in `xcloom-base` because of the per-build random CAS socket (section 2.5).
* **D** is slower than plain `xcodebuild` because the edited module was replayed from the cache
  in C (section 6); with `native-cache` the same happens after a cache-hit build.
* **A** is the first build, so the cache is still empty and has nothing to share.

Ablation (`worktree-cache.sh ablate`, xcloom with one measure off, scenario C unless noted):

| Variant | C | Notes |
| --- | --- | --- |
| all measures | 11.4 s, 352/6, t=1074 | |
| prefix mapping off | 17.4 s, 37/322, t=1059 | the main lever |
| shared Xcode caches off | 13.4 s, 552/6, t=1277 | ~200 SDK-module tasks re-run (as cache hits) per worktree |
| SwiftPM seeding off (local mirror remote) | 11.9 s, 352/6 | within noise when the remote is a local mirror |
| SwiftPM seeding off, `BENCH_SPM_REMOTE=github` (2 rounds) | 10.8 s vs 7.6 s with seeding | without seeding every new worktree runs `Fetching from https://github.com/...` and a checkout |
| stable environment off (`XCLOOM_BUILD_ENV=inherit`), scenario H | 4.4 s, t=9 vs 2.5 s, t=1 | |
| index store off (3 rounds, scenario A) | 19.1 s vs 19.0 s | no effect; not adopted |

Disk (benchmark state after A-E): DerivedData per worktree 1.0 GB in `xcloom-base` (each held a
full copy of the CAS-plugin store) versus 0.32 GB in `xcloom` (0.31 GB for plain Xcode). With
the collection budget set to `XCLOOM_CAS_MAX_GB=0.1` (the variable counts binary gigabytes, so
0.1 GiB), automatic collection after a real build reduced the L1 CAS from 262 MB to 105 MB and
dropped a 465 MB plugin store; the next worktree's build succeeded with 207 hits / 377 misses.

### 4.2 Real open-source app (`apple/sample-food-truck`)

Measured on 2026-11-20 against Apple's open-source SwiftUI sample
`https://github.com/apple/sample-food-truck` pinned at commit
`3954a769e99f3cc53297d94f2b960ceb2665b3d6` (`Food Truck.xcodeproj`, scheme `Food Truck`, local
SwiftPM package `FoodTruckKit`, WidgetKit extension `Widgets.appex`).

* **Environment**: `Mac15,14` (Apple M3 Ultra, 32 cores), macOS `26.6.2` (`25G83`), Xcode `27.1`
  (`27A9275`), `xcloom 0.10.0` (with
  `XCLOOM_CACHE_FIX_PRIORS` enabled by default for trusted local builds and the fixed-overhead
  reductions in section 4.3).
* **Committed raw evidence**:
  * Per-round TSV tables: [`tests/corpus/bench/apple-food-truck-worktree-cache/results-round1.tsv`](../tests/corpus/bench/apple-food-truck-worktree-cache/results-round1.tsv),
    [`results-round2.tsv`](../tests/corpus/bench/apple-food-truck-worktree-cache/results-round2.tsv),
    [`results-round3.tsv`](../tests/corpus/bench/apple-food-truck-worktree-cache/results-round3.tsv)
  * 3-round median table: [`tests/corpus/bench/apple-food-truck-worktree-cache/summary.txt`](../tests/corpus/bench/apple-food-truck-worktree-cache/summary.txt)
  * Per-round `uptime` samples: [`tests/corpus/bench/apple-food-truck-worktree-cache/load.txt`](../tests/corpus/bench/apple-food-truck-worktree-cache/load.txt)
  * Per-round `xcloom` phase timings:
    [`phase-timings-xcloom-round1.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/phase-timings-xcloom-round1.json),
    [`phase-timings-xcloom-round2.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/phase-timings-xcloom-round2.json),
    [`phase-timings-xcloom-round3.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/phase-timings-xcloom-round3.json)
  * Round 1 `cache_report` JSONs:
    [`cache-report-xcloom-C.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/cache-report-xcloom-C.json),
    [`cache-report-xcloom-D.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/cache-report-xcloom-D.json),
    [`cache-report-xcloom-no-priors-C.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/cache-report-xcloom-no-priors-C.json),
    [`cache-report-xcloom-no-priors-D.json`](../tests/corpus/bench/apple-food-truck-worktree-cache/cache-report-xcloom-no-priors-D.json)
* **Load**: 3 cold-started rounds, each gated by `--wait-load 15` (exact `uptime` 1-min / 5-min /
  15-min recorded in `load.txt`):
  * Round 1: start `14.85 / 15.10 / 16.03`, end `17.88 / 18.19 / 17.37`
  * Round 2: start `14.99 / 17.43 / 17.12`, end `16.07 / 18.52 / 17.90`
  * Round 3: start `14.68 / 18.10 / 17.76`, end `78.21 / 42.65 / 27.97` (a concurrent host load spike hit the final `xcloom-no-priors` config in Round 3)
* **Build hygiene**: every `git`, `xcodebuild`, and `xcloom` command ran with `env -i`, an empty
  ephemeral `HOME`, minimal `PATH`, `CODE_SIGNING_ALLOWED=NO`, `ARCHS=arm64`, `ONLY_ACTIVE_ARCH=YES`,
  scrubbed `git` (`core.hooksPath=/dev/null`, `core.fsmonitor=false`, `core.sshCommand=false`), an
  ephemeral `--fallback-config`, and `--cleanup` (so the temporary checkout and DerivedData root is
  removed automatically on script exit; `0` simulators booted). After auditing
  `apple/sample-food-truck` for zero `.xcloom.json` and zero shell build phases, this run passed
  `BENCH_UNTRUSTED_PR=0` so default `XCLOOM_CACHE_FIX_PRIORS=on` ran. Without
  `BENCH_UNTRUSTED_PR=0`, the script builds with `--untrusted-pr`.
* **Reproducible command**:

```sh
BENCH_UNTRUSTED_PR=0 bash scripts/bench/worktree-cache.sh run \
  --root /tmp/xcloom-bench-oss-foodtruck \
  --oss-repo https://github.com/apple/sample-food-truck \
  --oss-commit 3954a769e99f3cc53297d94f2b960ceb2665b3d6 \
  --xcodeproj "Food Truck.xcodeproj" \
  --scheme "Food Truck" \
  --edit-file "App/Orders/OrderRow.swift" \
  --configs "native,native-cache,xcloom,xcloom-no-priors" \
  --scenarios "A,B,H,C,D" \
  --rounds 3 \
  --wait-load 15 \
  --xcloom "$XCLOOM_BIN" \
  --untrusted \
  --export-dir tests/corpus/bench/apple-food-truck-worktree-cache \
  --cleanup
```

Median of 3 cold-started rounds (min–max in parentheses from `results-round{1,2,3}.tsv`); hit,
miss, and target counts are deterministic across rounds:

| Scenario | `native` | `native-cache` | `xcloom` (default, `PRIORS=on`) | `xcloom-no-priors` (`PRIORS=off`) |
| --- | --- | --- | --- | --- |
| A cold, first worktree | 23.3 s (23.0–25.0 s), t=507 | 23.4 s (22.9–23.5 s), 0/303 (100.0% miss), t=430 | 23.1 s (22.5–23.5 s), 0/303 (100.0% miss), t=430 | 22.6 s (22.5–28.0 s), 0/303 (100.0% miss), t=430 |
| B no-change rebuild | 2.6 s (2.6–2.7 s), t=7 | 2.7 s (2.7–2.7 s), 0/0, t=7 | 2.6 s (2.6–2.6 s), 0/0, t=7 | 2.7 s (2.7–3.9 s), 0/0, t=7 |
| H no-change rebuild, other session env | 4.2 s (4.2–4.7 s), t=18 | 5.0 s (4.6–7.7 s), 0/0, t=18 | 2.0 s (2.0–2.3 s), 0/0, t=0 | 2.0 s (2.0–3.3 s), 0/0, t=0 |
| C first build, new worktree | 24.6 s (23.7–25.2 s), t=281 | 22.7 s (21.8–23.5 s), 0/77 (100.0% miss), t=204 | 21.8 s (21.2–22.2 s), 77/0 (0.0% miss), t=204 | 23.2 s (21.2–42.5 s), 77/0 (0.0% miss), t=204 |
| D one-line edit (`App/Orders/OrderRow.swift`) | 4.3 s (4.0–4.6 s), t=23 | 5.2 s (4.3–5.2 s), 0/4, t=20 | 4.4 s (4.2–4.6 s), 0/4, t=21 (20–21) | 5.3 s (5.0–12.7 s), 0/33, t=64 (62–65) |

Reading the real-app table:

* **Default Scenario D behavior (`XCLOOM_CACHE_FIX_PRIORS=on` by default)**: on Scenario C,
  `priors_fix` scanned 3 `.priors` files, patched 3, and marked 86 replayed inputs in `6.0 ms`
  (`0.006 s`, recorded in `cache-report-xcloom-C.json`). On the first one-line edit in Scenario D,
  `xcloom` matches `native-cache`'s incremental compilation work (`0/4` misses, `t=20–21`,
  `input_changed: 1` for `$WT/App/Orders/OrderRow.swift` and `same_module_changed: 3`,
  `unknown_share=0.0` in `cache-report-xcloom-D.json`), with median wall time `4.4 s` (`4.2–4.6 s`)
  versus `native` `4.3 s` (`4.0–4.6 s`) and `native-cache` `5.2 s` (`4.3–5.2 s`). When `PRIORS` is
  disabled (`xcloom-no-priors`), Scenario D regresses to `0/33` misses (`input_changed: 1`,
  `same_module_changed: 32` in `cache-report-xcloom-no-priors-D.json`), `t=62–65`, and median wall
  time `5.3 s` (`5.0–12.7 s`).
* **No-change rebuild (Scenario B) and session handoff (Scenario H)**: `xcloom` matches `native` on
  Scenario B (`2.6 s`, `2.6–2.6 s`, `t=7` vs `2.6 s` `native` and `2.7 s` `native-cache`) and runs
  `0` tasks in `2.0 s` (`2.0–2.3 s`) on Scenario H versus `18` tasks in `4.2 s` (`native`) and
  `5.0 s` (`native-cache`).
* **Cross-worktree hit rate and wall time (Scenario C)**: `xcloom` and `xcloom-no-priors` hit all
  `77 / 77` cacheable compilation tasks (`0.0%` miss rate) across every target (`Food Truck` 33/33,
  `FoodTruckKit` 33/33, `Widgets` 11/11), whereas `native-cache` missed all `77 / 77` (`100.0%` miss
  rate). Wall time in Scenario C (`21.8 s` `xcloom` vs `22.7 s` `native-cache` and `24.6 s`
  `native`) is limited by uncached asset compilation: in Round 1 (`cache-report-xcloom-C.json`),
  `CompileAssetCatalogVariant` totaled `19.383 s` summed across 3 tasks (`Food Truck`,
  `FoodTruckKit`, and `Widgets` catalogs), so the 77 parallel Swift compile tasks on 32 cores
  largely overlap with that uncached asset-catalog work.
* **Scope caveat**: `apple/sample-food-truck` has no SwiftPM macro targets; repositories that use
  SwiftPM macros still incur `absolute_path_in_key` misses across worktrees on macro-consuming
  targets (section 2.1). Concurrent Scenario E wall times are omitted because running two builds at
  once pushes host load above 15.

### 4.3 Per-build fixed overhead (`phase_timings_ms`)

`xcloom build --local --json` emits `phase_timings_ms` breaking down every pre-build, `xcodebuild`,
and post-build stage to millisecond resolution. Profiling `apple/sample-food-truck` across 3 rounds
at load `< 15` before fixed-overhead optimization identified five sources of fixed wrapper overhead outside `xcodebuild`:

1. **Sequential `llvm-cas` key decoding in `cache_explain` (`172.07 ms` on Scenario D)**: `KeyDecoder`
   ran `--cat-node-data` and `--ls-node-refs` sequentially for every BFS node and decoded `old`/`new`
   keys sequentially per group. Running `--cat-node-data` and `--ls-node-refs` concurrently, jumping
   directly to the `command-line` ref in `llvm::cas::schema::tree::v1` directory nodes, and decoding
   all unique keys concurrently across groups cut `explain_eval_ms` to `30.93 ms` with identical
   attribution (`keys_compared: 2`, `unknown_share: 0.0`).
2. **Subprocess `git rev-parse --git-common-dir` in `repo_family_id` (`16.66–25.44 ms`)**: reading
   `<worktree>/.git` (`gitdir:` + `commondir`) directly in Rust (with `git` fallback for
   subdirectories) cut `repo_family_ms` to `0.08 ms`.
3. **Unused archive probes on `mode == "build"` (`20.93–22.49 ms`)**: skipping `git rev-parse HEAD`,
   `AscCredentials::discover_local()`, and `SdkManifest::load_or_probe()` when `mode == "build"`
   (retaining `SdkManifest` when `minimum_deployment_target` is set) cut `git_and_sdk_probe_ms` to
   `0.13–0.19 ms`.
4. **Eager `xcode-select -p` and double `/Applications` scan (`11.77–12.28 ms`)**: making the
   `xcode-select -p` fallback lazy (invoked only when `/Applications` has no matching Xcode) and
   scanning `/Applications` once cut `xcode_resolve_ms` to `3.93–4.14 ms`.
5. **Redundant `xcode_build_version` plist re-parse (`4.07–4.48 ms`)**: reusing the already-resolved
   `product_build_version` in `LocalCacheSession::prepare` and skipping unchanged `xcloom-lldbinit`
   rewrites cut `cache_prepare_ms` to `0.18–0.25 ms`.

`scripts/bench/worktree-cache.sh` takes `t1=$(now)` right after the `xcloom` process exits and
before it copies `xcodebuild_log` with `python3`, so that copy (roughly `100–140 ms`, done only for
`xcloom` configs) does not count toward reported `xcloom` wall times.

3-round median `phase_timings_ms` on `apple/sample-food-truck` (before vs after fixed-overhead
reduction, recorded in `phase-timings-xcloom-round{1,2,3}.json`):

| Phase | Scenario B before | Scenario B after | Scenario D before | Scenario D after |
| --- | ---: | ---: | ---: | ---: |
| `cli_init_ms` | 1.68 ms | 1.45 ms | 1.64 ms | 1.53 ms |
| `xcode_resolve_ms` | 12.28 ms | 3.93 ms | 11.77 ms | 4.10 ms |
| `cas_server_ready_ms` | 0.75 ms | 0.70 ms | 0.72 ms | 0.67 ms |
| `git_and_sdk_probe_ms` | 22.49 ms | 0.19 ms | 21.19 ms | 0.15 ms |
| `cache_prepare_ms` | 4.48 ms | 0.18 ms | 4.07 ms | 0.19 ms |
| `priors_fix_ms` | 1.69 ms | 1.64 ms | 3.90 ms | 3.43 ms |
| `after.repo_family_ms` | 16.66 ms | 0.08 ms | 25.44 ms | 0.08 ms |
| `after.explain_eval_ms` | 0.79 ms | 0.62 ms | 172.07 ms | 30.93 ms |
| `cas_shutdown_ms` | 0.31 ms | 0.21 ms | 0.22 ms | 0.18 ms |
| **Total wrapper overhead** (`process_total_ms - xcodebuild_ms`) | **63.28 ms** | **10.39 ms** | **234.32 ms** | **43.17 ms** |
| `xcodebuild_ms` | 2827.52 ms | 2566.00 ms | 4728.99 ms | 4301.79 ms |
| `process_total_ms` | 2888.72 ms | 2579.37 ms | 4963.31 ms | 4344.96 ms |

After these changes, XCLoom's wrapper overhead is `10.39 ms` on Scenario B (`0.4%` of total build
time), `20.82 ms` on Scenario C (`0.1%`), and `43.17 ms` on Scenario D (`1.0%`), with `xcodebuild`
accounting for `99.0%` of Scenario D wall time. On same-host interleaved 1-line edit runs, Apple's
`COMPILATION_CACHE_ENABLE_CACHING=YES` itself adds roughly `0.3–0.4 s` inside `SwiftDriver`,
`SwiftCompile`, and `SwiftEmitModule` (`native` `3.4 s` vs `native-cache` `3.8 s` and `xcloom`
`xcodebuild_ms` `3.8 s`).

## 5. Correctness differential

`worktree-cache.sh diff`: a cold build with an empty cache root versus a build in a brand-new
worktree that borrows a second worktree's cache. Mach-O files are compared after zeroing
`LC_UUID` and the code-signature blob and replacing build-root paths with equal-length
placeholders.

Result on the benchmark fixture (cold build: 0/584; borrowing build in another worktree:
352 hits / 6 misses):

* 38 files in `BenchApp.app` (6.7 MB): 35 byte-identical after normalization, including every
  Mach-O (app, debug dylib, frameworks, package product, widget extension), `Assets.car`, nib,
  `Info.plist`s and resource bundles. Debug binaries embed the DerivedData path in their debug map
  (`N_OSO`), which is the expected difference.
* 3 files differ: App Intents outputs (`Metadata.appintents/extract.actionsdata`,
  `Metadata.appintents/nlu/nlu.lzfse`, `Base.lproj/nlu.appintents/nlu.lzfse`; on other runs also
  `root.ssu.yaml`). They also differ between two independent cold builds with no cache at all
  (element ordering), and `ExtractAppIntentsMetadata` is never cached. The JSON/YAML ones are equal
  order-insensitively; the FlatBuffers `.lzfse` ones cannot be canonicalized, so their inputs were
  compared instead: all 328 `.swiftconstvalues` files are byte-identical.
* An error injected into a cache-borrowing worktree is reported at
  `<worktree>/CoreModel/Model3.swift`, with no `/^wt` path in any error line.

### 5.1 `--explain-cache` sample (abridged, same fixture)

New worktree, unchanged commit:

```text
cache: 355 hit / 8 miss of 363 cacheable tasks; 1047 total tasks (355 cached, 692 executed)
misses by reason:
  absolute_path_in_key       6 (75.0%)  A path outside the prefix-mapped roots reaches the cache key; ...
      e.g. MacroKit: DerivedData path in key: `-load-plugin-executable $DD/Build/Products/Debug/MacroKitMacros#MacroKitMacros`
  first_seen                 2 (25.0%)  Expected once per task: the next build in any worktree of this repo can hit.
unattributed (unknown): 0.0% of misses
not covered by the compilation cache (task-seconds):
  planning_bookkeeping    371 tasks    32.37s  ScanDependencies, SwiftDriver, WriteAuxiliaryFile, CpHeader, ...
  link                     37 tasks     2.32s  Ld, GenerateTAPI
  app_intents              31 tasks     1.86s  ExtractAppIntentsMetadata, AppIntentsSSUTraining
  resources               151 tasks     1.53s  CompileAssetCatalogVariant, Copy, ProcessInfoPlistFile, ...
  scripts                   1 tasks     0.77s  PhaseScriptExecution
```

New worktree with a public method added to `CoreModel/Model3.swift`:

```text
cache: 285 hit / 78 miss of 363 cacheable tasks; 1047 total tasks (285 cached, 762 executed)
misses by reason:
  upstream_changed          35 (44.9%)  e.g. FeatureKit: same flags, inputs differ via upstream target(s) CoreModel
  input_changed             33 (42.3%)  e.g. CoreModel: $WT/CoreModel/Model3.swift changed (same module)
  absolute_path_in_key       6 ( 7.7%)  e.g. BenchApp: DerivedData path in key: `-load-plugin-executable ...`
  first_seen                 4 ( 5.1%)
unattributed (unknown): 0.0% of misses
```

Attribution cost 0.01-0.4 s per build (`cache_report.attribution_seconds`). `input_changed`
compares with the most recent build of the same task in any worktree of the repository.

## 6. What is still not cached (scenario C, `xcloom`)

Task-seconds from `-showBuildTimingSummary` of the second-worktree build (summed over parallel
tasks, so larger than wall time):

| Work | Task-seconds | Notes |
| --- | --- | --- |
| `SwiftDriver` planning + `ScanDependencies` | 8.9 + 6.7 | Not covered by the compilation cache; the largest remaining cost |
| `SwiftCompile` / `SwiftEmitModule` cache-hit replay | 8.4 + 1.0 | Materializing cached outputs |
| `Ld` + `GenerateTAPI` | 1.9 | |
| App Intents (`ExtractAppIntentsMetadata`, `AppIntentsSSUTraining`) | 1.8 | |
| Resources (`CompileAssetCatalogVariant`, `CompileStoryboard`, `Copy`, ...) | 1.3 | |
| `ValidateEmbeddedBinary`, `CopySwiftLibs`, `RegisterExecutionPolicyException`, `Touch` | 0.6 | |
| `PhaseScriptExecution` | 0.15 | always-run script |

Content-addressed reuse of the post-link steps was evaluated and not built:

* Inside `xcodebuild`, the only way to skip `Ld`, `actool` or `ibtool` is to replace the tools
  through `*_EXEC` / `LD` settings with wrappers. Their combined cost here is about 3-4
  task-seconds, and a linked Debug binary embeds the DerivedData paths of its object files in the
  debug map, so a reused output would point into another worktree's DerivedData. Not worth the
  risk for this gain.
* `CodeSign` and `GenerateDSYMFile` do not run in simulator builds with
  `CODE_SIGNING_ALLOWED=NO`. For `archive` / `testflight`, XCLoom already signs and packages
  itself, but every archive is stamped with a new monotonic build number, so a whole-artifact
  content key would never repeat. The useful next step there is per-entry reuse inside the `.ipa`
  writer (skip re-deflating files whose content digest is unchanged); the cache described here
  does not do that.
* The largest remaining cost is planning (`SwiftDriver`, `ScanDependencies`), which
  Xcode 27.1 only reuses within one DerivedData (`SWIFT_ENABLE_INCREMENTAL_SCAN`).

Two Xcode behaviors also limit what a borrowing worktree gets, both reproduced with plain
`xcodebuild` and a shared CAS:

* Targets using a macro from a SwiftPM package miss across worktrees (section 2.1).
* After a build that replayed a Swift module entirely from the cache, the first edit in that
  module recompiles the whole module under plain `xcodebuild` (scenario D: 33 cache queries instead
  of 2); section 8 restores the module's `.priors` incremental status by default on verified
  `swift-driver` format versions.

## 7. Product reuse for an identical tree (opt-in)

Section 4 leaves two costs that the compilation cache cannot remove: a no-change rebuild still
pays for `xcodebuild` start-up and planning (row B in section 4.1), and the first build in a new
worktree still replays every task (about 12 s here with 6 misses). With `XCLOOM_CACHE_REUSE_PRODUCTS=on`, a local
`build` whose inputs equal those of an earlier successful build does not run `xcodebuild` at all.
It is off by default. It applies to `build` only: `archive` and `testflight` always build.

### 7.1 What is compared

The key is a digest of:

* the git checkout: the HEAD commit, the content of every changed tracked file and every untracked
  file, and the content of every git-ignored file. Entries named `.DS_Store`, `xcuserdata`,
  `*.xcuserstate`, `*.xcresult`, `DerivedData`, `.build`, `.swiftpm`, `.xcloom*`,
  `.claude`, `.codex`, `.cursor`, `.idea` and `.vscode` are left out when they are untracked or
  ignored (tracked files always count), and so is another worktree of the same repository kept
  inside the checkout;
* the complete `xcodebuild` command line and the build environment, with the worktree, DerivedData,
  cache and socket paths replaced by placeholders, plus the resolved tool identity (canonical path,
  file metadata, and executable digest) of any `NODE_BINARY`, `POD_BINARY`, `FLUTTER_ROOT`, or
  `JAVA_HOME` in the build environment so upgrading a tool at the same path invalidates reuse;
* the Xcode build version, the macOS build, the CPU architecture and the XCLoom version.

In trusted local builds (never `--untrusted-pr`), when `tree_fingerprint` encounters a git-ignored
`Pods/` or `node_modules/` directory that has a matching store-side restore record under
`<cache>/dep-snapshots/restores/`, it verifies the directory through `verify_snapshot_stamp`
(checking lockfile SHA-256, symlink confinement, and per-entry `stat` signatures including
`st_ctime`, `st_ino`, and `st_mode`; worktree JSON files are ignored). On a verified match, the
directory is recorded as `snap:<kind>:<tree_digest>` and excluded from the 20,000-file / 512 MB
loose-file cap. Any modification, permission change, atomic rename, lockfile change, or missing
store record falls back to normal file hashing and cap enforcement.

A checkout the key cannot describe is built normally and `product_reuse.reason` says why:
submodules, files marked skip-worktree or assume-unchanged (sparse checkouts), a Git LFS file that
is still a pointer, unmerged paths, a symlink that leaves the checkout, or more than 20,000
untracked and ignored files (or 512 MB) to hash.

A successful build is stored only if the tree's fingerprint is the same after the build as before
it, remote Swift packages are pinned by a `Package.resolved` in the checkout, and no compiler
dependency file (`.d`) names an existing file outside the checkout, DerivedData, the cache
directory and Xcode. A dependency file restored from the compilation cache lists the paths of the
worktree that compiled it, so a path inside another worktree of the same repository is accepted
when the same relative file exists in this one. `product_reuse.not_stored_reason` reports a
refusal. At most `XCLOOM_CACHE_REUSE_KEEP` (default 4) builds are kept per repository, least
recently used first, and a stored build unused for `XCLOOM_CAS_MAX_AGE_DAYS` is removed by the
automatic collection of section 2.6.

### 7.2 What is returned

`product_reuse.state` in the JSON result:

* `current`: this worktree's own products match the key and their listing (paths, sizes,
  modification times) is unchanged since XCLoom recorded it. Nothing is copied.
* `cloned`: a stored build matches. Its `Build/Products/<Configuration>-<platform>` is cloned with
  `clonefile(2)` to `<DerivedData>/ReusedProducts/`. `Build/` is never written, so cloned files
  cannot mix with a real build's: a real build over cloned products was tried and leaves files in
  the app bundle that the new build no longer produces.
* `miss`, `unavailable`, `off`: `xcodebuild` runs.

Callers must install the returned `app_path`. `xcloom dev` takes its module search paths from the
directory of that app.

Two things in a Debug product name the DerivedData that linked it:

* **Run paths.** A binary that links a dynamic SwiftPM product carries
  `LC_RPATH <DerivedData>/Build/Products/<Configuration>-<platform>/PackageFrameworks`, placed
  before `@executable_path/Frameworks`. On the Simulator and on macOS a plain clone would load the
  package framework from the other worktree's DerivedData. After cloning, every such run path is
  rewritten to the clone's own directory and the changed Mach-O files are re-signed ad hoc with
  the same identifier and entitlements (`run_paths_rewritten`, `binaries_resigned`). Xcode leaves
  little header padding (48 bytes in the app's main executable here), so a clone whose path is
  more than about 40 characters longer than the original's cannot be rewritten; that clone is
  discarded and `xcodebuild` runs.
* **Debug information.** The debug map (`OSO`) names the object files in the original
  DerivedData. Breakpoints and variables resolve while that DerivedData is unchanged, and not
  after it is rebuilt or deleted. `product_reuse.debug_info` reports the directory and whether it
  exists. A real build in the worktree (section 7.3) removes the dependency.

### 7.3 Background build after a clone

A clone has no build database behind it, so the first edit after it replays every task (scenario D
in the `xcloom-reuse` column). With `XCLOOM_CACHE_PREWARM=on`, the `xcloom build` command that
returned a clone starts itself again in the background (`product_reuse.background_build`: `pid`,
`log`). That process waits while the 1-minute load average is 60 or more, runs one real build of
the worktree, records it and exits. It leaves the clone in place.

One local build runs per worktree at a time (a lock file under `local-work/`). A build that
arrives while another runs waits for it. The exception is a request identical to the one that was
given the clone: it gets the clone again without waiting. An edit made while the background build
runs therefore costs up to that build's duration (11.4-13.8 s here) plus scenario D.

Only the `build` command starts a background build; `xcloom dev` and the MCP server do not.

### 7.4 Results

Same fixture, scenarios and machine as section 4 (Xcode 27.1, load 15-18), median of three
cold-started rounds: `worktree-cache.sh run --configs xcloom,xcloom-reuse,xcloom-prewarm --rounds 3`.
The script measures the whole command to 0.1 s.

| Scenario | `xcloom` | `xcloom-reuse` | `xcloom-prewarm` |
| --- | --- | --- | --- |
| A cold, first worktree | 23.9 s, 0/584, t=1288 | 22.2 s, 0/584, t=1287 | 21.4 s, 0/584, t=1286 |
| B no-change rebuild | 3.9 s, t=11 | 0.2 s, t=0 | 0.2 s, t=0 |
| H no-change rebuild, other session env | 2.8 s, t=1 | 0.2 s, t=0 | 0.2 s, t=0 |
| C first build, new worktree | 12.1 s, 352/6, t=1070 | 0.2 s, t=0 | 0.2 s, t=0 |
| D one-line edit, rebuild | 5.2 s, 0/33, t=60 | 12.0 s, 319/39, t=1081 | 4.9 s, 0/33, t=59 |
| E two new worktrees at once (each) | 13.1 / 13.3 s | 0.3 / 0.3 s | 0.3 / 0.3 s |
| E both (wall) | 13.5 s | 0.4 s | 0.4 s |

Inside those commands, deciding that products are current took 25-31 ms and cloning with run path
rewriting 72-84 ms (`product_reuse.seconds`).

#### Dependency-stamped `node_modules/` timing (20,001 files)

Measured in release mode on `Mac15,14` (macOS `25G83`, load average `10.22 / 15.75 / 16.10`) using
a git repository with 200 npm packages (20,001 files, 881,724 bytes in `node_modules/`) captured
and APFS-cloned through `DepSnapshotStore` (5 runs each):

| Step | 5 runs (ms) | Median (ms) | Notes |
| --- | --- | --- | --- |
| `verify_snapshot_stamp` | `144.40, 148.55, 150.00, 163.81, 178.13` | `150.00` | stat walk over 20,001 entries + lockfile SHA-256 |
| `tree_fingerprint` | `158.92, 161.32, 165.01, 167.08, 167.54` | `165.01` | `git status` + `verify_snapshot_stamp`, `hashed_files=0` |
| `product_reuse` `current` wall | `166.65, 166.78, 172.74, 181.82, 192.59` | `172.74` | `product_reuse.seconds` median `172.71 ms` vs `25-31 ms` native baseline |

Without a verified store-side stamp, 20,001 ignored files exceed the 20,000-file loose cap and
disable product reuse. Inside a local build, the pre-lock `tree_fingerprint` is passed into
`ReuseSession` (`prefetched_tree`) so `try_reuse` does not repeat the stat walk before
`xcodebuild` (it is discarded if the build waited on the per-worktree lock or ran a project
generator, and `after_real_build` always walks freshly after a real build).

Reading the table:

* **B, H, C, E** no longer run `xcodebuild` (`t=0`).
* **D without the background build is worse than without reuse** (12.0 s against 5.2 s): the cost
  of the first build moved to the first edit. With the background build it is 4.9 s. Use the two
  switches together unless worktrees are built once and discarded.
* **D still recompiles the whole edited module** (33 cache queries). That is the behavior
  described at the end of section 6 and is unchanged.

### 7.5 Checks

* Unit tests (`product_reuse`, `macho_rpath` in `xcloom-worker`): fingerprint and key rules,
  refusals, store, clone, background-build mode; Mach-O run path rewriting on synthetic images.
* Oracle tests (`--features oracle-tests`): `clang`-built executables load the dylib from the new
  directory after a same-length, shorter and longer rewrite (they load the old one before it),
  pass `codesign --verify --strict`, and a universal binary is rewritten in both slices.
* `worktree-cache.sh diff` compares a cold build with a clone made in another worktree: of the
  app's 38 files, 35 are byte-identical after replacing build roots and cutting off the
  signature blob (the clone's is a different size), and the other 3 are the App Intents files of
  section 5. All 10 Mach-O files of the clone pass `codesign --verify --strict` and none names a
  run path in the other worktree.
* Manual check (the script boots no Simulator): a cloned app was installed and launched on an
  iPhone 17 simulator with `DYLD_PRINT_LIBRARIES=1`. The package framework was
  loaded from the clone's own `ReusedProducts/.../PackageFrameworks`; no loaded image named the
  other worktree's DerivedData.

### 7.6 Limits

* Any difference in an ignored file misses, including files that are not build inputs
  (`fastlane/report.xml`, `vendor/bundle`). `product_reuse.reason` lists up to five of them.
* A project generated by XcodeGen or Tuist keeps `Package.resolved` inside the generated,
  usually ignored project. A new worktree does not have it until packages are resolved, so its
  first build misses.
* Run-script phases are not inspected. A script that embeds the time, the branch name or data
  from the network produces the same output in a clone as in the build it came from.
* Not measured on a real project, on a physical device, or with more than one repository
  sharing a cache directory.

## 8. Swift incremental state after cache-replayed builds (default on)

After a cache-replayed build in a new worktree (scenario C), the first one-line edit in a Swift
module recompiles the entire module under plain `xcodebuild` (33 cache queries in `CoreModel`
instead of 2; section 6). Inspecting the build with `-driver-show-incremental` shows that the
`.swiftdeps` files and the dependency graph inside `<Module>-primary.priors` are already present
and intact, but every input replayed from the compilation cache is recorded in the `.priors`
bitstream with status `1` (`needsNonCascadingBuild`) rather than `0` (`upToDate`). On the next
edit, `swift-driver` schedules all 36 files in the module because of that status bit.

By default (`XCLOOM_CACHE_FIX_PRIORS=on`; disable with `XCLOOM_CACHE_FIX_PRIORS=off`, `0`, `false`,
or `no`), `xcloom build --local` runs a post-build pass (`crates/xcloom-worker/src/swift_priors.rs`)
after every successful, trusted local build:

* It scans only `<DerivedData>/Build/Intermediates.noindex/**/*.priors` files whose modification
  time is at or after the start of the current build.
* It parses the LLVM bitstream header and patches only files whose format version is in
  `swift_priors::SUPPORTED_VERSIONS` (currently `1.6`, verified on Xcode 27.1). Any unverified
  format version (such as `1.7` or `2.0`) or unparseable `.priors` file is left byte-for-byte
  untouched without failing the build, and emits a notice to `stderr`, `priors_fix.notices` /
  `priors_fix.skipped`, and `xcloom cache why` (e.g.
  `priors fix skipped: format version 1.7 unverified` or
  `priors fix skipped: failed to parse priors file (<reason>)`).
* For each input record whose status is `1` (`needsNonCascadingBuild`) and whose recorded source
  modification time still matches the file on disk, it flips the 3-bit status field in place to `0`
  (`upToDate`), keeping the file size and `.priors` modification time unchanged. Before writing, it
  re-checks that the `.priors` file's modification time and bytes have not changed since reading; if
  another build (such as Xcode sharing the same `DerivedData`) modifies the file concurrently, the
  patch is skipped and the file is left untouched.
* It never runs on failed builds or untrusted PR builds (`--untrusted-pr`, which records
  `skipped_reason: "untrusted_pr"` and keeps its `DerivedData`, L1 CAS, and shared Xcode module/SwiftPM
  caches isolated from trusted local caches; separate `--untrusted-pr` runs still share the local
  `untrusted/` namespace and can poison one another's cache entries). Note that `--untrusted-pr` is experimental best-effort
  preflight and is **not** a security boundary: do not build untrusted code on a host holding signing
  or account credentials (use VM isolation such as Firecracker on Linux or a disposable host). Both
  `cache_setup` and `cache_report` include a `priors_fix`
  object with `enabled`, `active`, `supported_versions`, `files_scanned`, `files_patched`,
  `inputs_marked`, `skipped_unsupported_version`, `skipped_other`, `skipped`, `notices`, and
  `seconds`.

### 8.1 Results (Xcode 27.1, 32-core Mac15,14, macOS 26.6.2)

Same fixture and scenarios as section 4, median of three cold-started rounds under shared-machine
load average 16.77 at start and 17.53 at finish (5-minute 21.1-22.7). To reproduce, run
`scripts/bench/worktree-cache.sh run --configs xcloom-no-priors,xcloom --scenarios A,B,C,D --rounds 3`
(the rows were recorded when the fix was still opt-in, under the config names `xcloom` and
`xcloom-priors`):

| Scenario | priors fix off (`xcloom-no-priors`) | priors fix on (default `xcloom`) |
| --- | --- | --- |
| A cold, first worktree | 38.8 s (31.1-52.2 s), 0/584, t=1302 | 31.0 s (26.0-31.5 s), 0/584, t=1290 |
| B no-change rebuild | 3.7 s (3.4-5.1 s), 0/0, t=11 | 4.2 s (4.0-4.8 s), 0/0, t=11 |
| C first build, new worktree | 17.8 s (16.4-50.6 s), 352/6, t=1068 | 13.2 s (12.3-20.6 s), 352/6, t=1081 |
| D one-line edit, rebuild | 6.3 s (5.8-6.6 s), 0/33, t=61 | **5.5 s (4.8-7.6 s), 0/2, t=20** |

Reading the table:

* On scenario D, cache queries drop from 33 to 2 and executed tasks from 58-61 (`61, 58, 58` across
  the three rounds) to 20 (`20, 20, 20`) on every round, matching plain Xcode's incremental rebuild
  (`0/2, t=21` in section 4.1).
* On scenario C, `priors_fix` scanned 27 `.priors` files, patched 25 of them, and marked 324
  replayed inputs in 30 ms (`0.030 s`, 0 skipped). On scenario D, it scanned 1 file and patched 0
  in 6 ms (`0.006 s`).
* Wall time in rounds 1-3 reflects shared-machine load variation (for example, scenario D ran in
  4.8 s vs 5.8 s in round 3); the miss and task reductions are deterministic.

### 8.2 Correctness differential and tests

* **Scenario D cold-build differential (`diff_app.py`)**: comparing an empty-cache cold build of
  the edited tree (`CoreModel/Model7.swift` one-line body edit, `0/584`) against a cache-replayed
  worktree built with `XCLOOM_CACHE_FIX_PRIORS=on` (`352/6`, 324 inputs marked) and then rebuilt
  incrementally after the identical edit (`0/2`):
  * `BenchApp.app`: 38 files (6,728,736 bytes), 34 byte-identical after normalization (all Mach-O
    binaries, `Assets.car`, nib, `Info.plist`s, and resource bundles). The remaining 4 files are
    the uncached App Intents outputs (`Metadata.appintents/extract.actionsdata` equal
    order-insensitively as JSON, `Metadata.appintents/root.ssu.yaml` equal order-insensitively as
    text lines, and the two FlatBuffers `.lzfse` files that also differ between two independent
    cold builds of the edited tree). `diff_app.py` reported
    `RESULT: identical (modulo LC_UUID, code signature, build-root paths)`.
  * App Intents inputs: all 328 `.swiftconstvalues` files (11,045 bytes) are 328/328
    byte-identical.
* **Unit and oracle tests (`xcloom-worker`)**: unit tests in `swift_priors`, `worktree_cache`, and
  `cache_explain` cover bitstream parsing, bit-level status patching, default-on behavior, explicit
  opt-out (`off` / `0` / `false` / `no`), version refusal (`1.7` / `2.0` left untouched with
  `stderr`, JSON, and `cache why` notices), malformed/corrupt `.priors` safe skip, untrusted-PR
  bypass, failed-build bypass, and build-start mtime filtering. Under `--features oracle-tests`, 4
  real `swiftc` oracle tests verify that the system Swift driver writes version `1.6`, records
  status `1` on failed compiles, and skips inputs marked status `0` on the next incremental run.

### 8.3 Limits

* `.priors` is an internal `swift-driver` binary format that can change across Xcode versions.
  Because `SUPPORTED_VERSIONS` is strict (`1.6`), a newer Xcode that bumps the format version
  leaves the `.priors` file untouched without failing the build and reports
  `priors fix skipped: format version <major>.<minor> unverified` on `stderr`, in `priors_fix`,
  and in `xcloom cache why`.
* This pass is only needed until Xcode ships the upstream `swift-build` change that reports
  cache-hit compile tasks as completed to the driver's build record.


