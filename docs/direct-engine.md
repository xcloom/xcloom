# Native macOS Direct Build Engine (`--engine direct`)

`xcloom build --local --engine direct`, `xcloom archive --local --engine direct`, and
`xcloom test --local --engine direct` compile, link, assemble, test, and sign Xcode, `.xcworkspace`,
CocoaPods, XcodeGen, and SwiftPM apps on macOS without invoking whole-project `xcodebuild` or
`SWBBuildService`. The engine drives Xcode's own `swiftc`, `swift-frontend`, `clang`, `ar`,
`actool`, `ibtool`, `metal`, `momc`, `mapc`, `xcstringstool`, `appintentsmetadataprocessor`,
`intentbuilderc`, `coremlc`, `scntool`, `dsymutil`, `strip`, `lipo`, and `Agents/xctest` binaries
directly, signs bundles in memory with `xcloom-sign`, and caches clean actions in a cross-worktree
content-addressed store backed by APFS `clonefile(2)`.

## Usage

On macOS, `--engine` (or `XCLOOM_BUILD_ENGINE`) defaults to `auto` for local Debug `build`, `run`,
`hot`, and `test`. You can also force `direct` or `xcodebuild` explicitly, including for `Release`
archives:

```bash
# Automatic engine selection (default on macOS local Debug): picks direct when eligible,
# or falls back to xcodebuild with an explicit engine_fallback_reason
xcloom build --local --repo . --scheme "Food Truck" --platform ios-simulator --json

# Explicit direct engine for iOS Simulator
xcloom build --local --engine direct --repo . --scheme "Food Truck" --platform ios-simulator --json

# Physical iphoneos arm64 device build + optional .ipa packaging with Keychain-less xcloom-sign
xcloom build --local --engine direct --platform ios --team-id TEAM123456 \
  --p12 ./AppleDevelopment.p12 --profile ./AppDev.mobileprovision \
  --extension-profile ./WidgetDev.mobileprovision --out ./App.ipa --json

# Release .xcarchive + parallel dSYMs + Keychain-less App Store .ipa without xcodebuild
xcloom archive --local --engine direct --platform ios --team-id TEAM123456 \
  --p12 ./AppleDistribution.p12 --profile ./AppStore.mobileprovision \
  --extension-profile ./WidgetAppStore.mobileprovision \
  --archive-out ./App.xcarchive --out ./App.ipa --json

# Unit tests (.xctest supporting XCTestCase and Swift Testing @Test) on iOS Simulator without xcodebuild
xcloom test --local --engine direct --repo . --scheme MyAppTests --platform ios-simulator --json

# Run only tests affected by changes since main (fail-closed AllTests on config/unmapped edits)
xcloom test --local --affected main..HEAD --json

# Physical iphoneos arm64 hot-patch .dylib (omit --file to compile all modified Swift files into patch-<sha12>.dylib)
xcloom hot --local --engine direct --platform ios --team-id TEAM123456 --json

# With pre-seeded remote SwiftPM checkouts / artifacts
xcloom build --local --engine direct --cloned-source-packages-dir ./SourcePackages \
  --repo . --scheme MyApp --platform ios-simulator --json

# Strict Package.resolved pinning for xcodebuild paths (automatic on archive/testflight when Package.resolved exists)
xcloom build --local --engine xcodebuild --locked-packages --repo . --scheme MyApp --json
```

## Two-Layer Zero Whole-Project Fallback

When `--engine auto` runs a local macOS Debug build, `preflight_direct_macos_eligibility` evaluates
the project graph using the same filter rules as `build_macos_direct` (`filter_direct_plan_unsupported_inputs`)
so preflight and execution stay aligned across two layers:

### Layer 1: Native macOS Rules

Layer 1 handles standard and advanced Apple build inputs natively inside `crates/xcloom-direct`:

- **Core compilers and resource tools**: `swiftc` / `swift-frontend`, `clang` (C/C++/ObjC/ObjC++
  and `.s`/`.S` assembly), `ar`, `actool` (`.xcassets`, `.icon`, `.xcstickers`, `.spriteatlas`,
  `GeneratedAssetSymbols.swift`), `ibtool` (`.xib`, `.storyboard`, localized `.lproj`), `metal`,
  `xcstringstool`, `appintentsmetadataprocessor`, `intentbuilderc` (`.intentdefinition`), `coremlc`
  (`.mlmodel`, `.mlpackage`), `scntool` (`.scnassets`), `mapc` (`.xcmappingmodel`), `lipo`,
  `dsymutil`, `strip`, and `Agents/xctest`.
- **Core Data compilation and source generation (`momc`)**: compiles `.xcdatamodeld` and
  `.xcdatamodel` bundles into `.momd`/`.cdm` outputs and runs CAS-cached `momc --action generate`
  (`generate_momc_sources_cached`) to emit Swift and Objective-C managed-object classes and
  properties for both `.xcodeproj` targets and SwiftPM resource targets.
- **CocoaPods workspaces (`direct_macos/cocoapods.rs`)**: parses `Pods/Pods.xcodeproj` and hashes
  `Pods/Manifest.lock` plus `Pods/**/*.xcconfig` into a worktree-independent state digest, executes
  standard `[CP]` boilerplate script phases natively, and compiles CocoaPods uncompiled resources
  (`.xib`, `.storyboard`, `.xcassets`, `.xcdatamodeld`, `.xcmappingmodel`) through native Apple
  compilers instead of raw file copies.
- **Custom build rules and legacy targets (`extra_compilers.rs`, `pbxproj_build/rules.rs`)**: runs
  custom `PBXBuildRule` scripts matching source file patterns and `PBXLegacyTarget` external build
  dependencies on trusted builds (`allow_run_scripts == true`), with outputs cached by input digest.
- **Dependency product types (`direct_macos/non_app.rs`, `direct_macos/bundle.rs`)**: supports
  frameworks, static/dynamic libraries, classic and ExtensionKit `.appex` extensions,
  `messages-sticker-pack`, `com.apple.product-type.application.watchapp2`,
  `com.apple.product-type.watchkit2-extension`, App Clips
  (`com.apple.product-type.application.on-demand-install-capable`), Messages apps
  (`com.apple.product-type.application.messages`), XPC services
  (`com.apple.product-type.xpc-service`), resource bundles (`com.apple.product-type.bundle`), and
  UI test bundles (`com.apple.product-type.bundle.ui-testing`).
- **Recursive sub-`.xcodeproj` merging (`pbxproj_build/workspace.rs`)**: expands nested
  `wrapper.pb-project` and `projectReferences` entries recursively (confined strictly to the
  workspace root) into one topological `PbxProject` graph with resolved cross-project edges.
- **Audited CAS-cached Swift `.macro` host plugins (`spm_macros/mod.rs`)**: compiles SwiftPM
  `.macro(...)` host executables once into CAS while stripping cross-compilation and compiler-driver
  environment variables (`HOST_MACRO_STRIPPED_ENV_VARS`), passing
  `-load-plugin-executable <path>#<Module>` to dependent targets. Disabled under `--untrusted-pr`.

### Layer 2: Per-Target Hybrid Delegation (`direct_macos/hybrid_delegate.rs`)

When a non-app dependency target still contains a rare unsupported build rule after Layer 1
filtering, Direct Engine avoids whole-project fallback on trusted builds (`allow_run_scripts == true`).
Instead, `find_delegatable_dep_targets` isolates only that dependency target:

1. Direct Engine invokes `xcodebuild -target <Target> -derivedDataPath <isolated>` for that single
   dependency target.
2. The produced `.framework`, `.appex`, `.bundle`, `.a`, `.dylib`, `.swiftmodule`, and public
   headers are committed into Direct CAS (`hybrid-delegate-v1/<sha256>/`) keyed by Xcode/SDK
   versions, platform, configuration, target settings, sources, resources, and `project.pbxproj`
   digest.
3. The host app and every other target continue compiling, linking, and signing natively on Direct
   Engine, consuming the cached delegated artifact.
4. Every delegated target name is reported explicitly in `MacosDirectBuildResult.delegated_targets`.

Layer 2 delegation is disabled under `--untrusted-pr` (`allow_run_scripts == false`) and never
delegates project-level issues, main-target issues, or unresolved remote SwiftPM packages.

Whole-project fallback under `--engine auto` occurs only when an unresolved remote SwiftPM package
has no pre-seeded checkout, when `--untrusted-pr` blocks script phases, legacy targets, custom build
rules, or macros, on `testflight` (or `archive` when `--xcode-archive`, `--xcode-export`,
`--allow-asc-writes`, `.xcloom.json` `archive_strategy`/`export.signing_style`, simulator archive, or
Keychain-only signing applies) unless `--engine direct` is requested, or on a physical `ios` build
without signing credentials or `--adhoc-inspect`. The exact cause is recorded in
`engine_fallback_reason` (JSON) and on `stderr`. When `--engine direct` is requested explicitly,
unsupported inputs fail closed with an error and never fall back to whole-project `xcodebuild`.

### Script Phases, App Intents, Release Archives, Tests, and Physical Device Signing

Trusted local builds execute `PBXShellScriptBuildPhase` entries (and XcodeGen `preBuildScripts`,
`postCompileScripts`, and `postBuildScripts`) across the main app, `.appex` extensions, frameworks,
static/dynamic libraries, and watchOS companion targets in their `pbxproj` phase order relative to
`Sources` and `Frameworks`. Script phases receive `SCRIPT_INPUT_FILE_0..N`,
`SCRIPT_OUTPUT_FILE_0..N`, `DERIVED_FILE_DIR`, `EXECUTABLE_PATH`, and platform-accurate
`UNLOCALIZED_RESOURCES_FOLDER_PATH` (`Contents/Resources` on macOS bundles). Script execution is
cached only when `outputPaths` (or `outputFileListPaths`) are non-empty and dependency analysis is
enabled (`alwaysOutOfDate != 1`); scripts with empty outputs re-run on every build.

Targets whose Swift sources import `AppIntents` (or conform to `AppIntent` / `AppShortcutsProvider`)
compile with `-emit-const-values` and run `appintentsmetadataprocessor` (cached in CAS by binary,
`.swiftconstvalues`, source, and SDK digests) to emit `<Bundle>/Metadata.appintents/`. When
`appintentsmetadataprocessor` is absent from `DEVELOPER_DIR`, `--engine direct` fails with
`XCLOOM-DIRECT-UNSUPPORTED` and `--engine auto` falls back to `xcodebuild`.

For `xcloom archive --local --engine direct`:
- Evaluates `.xcloom.json` and CLI `build_settings` overrides at the top of the project's
  `SettingsStack` before target resolution (matching `xcodebuild KEY=VAL` variable expansion for
  entitlements, bundle identifiers, and `Info.plist` keys including `$(AppIdentifierPrefix)`).
- Compiles Swift targets (Xcode and SwiftPM) with Release optimization flags (`-O` /
  `SWIFT_OPTIMIZATION_LEVEL`, multi-threaded `-whole-module-optimization -num-threads` when
  whole-module mode is selected, or LPT `singlefile` batches when `SWIFT_COMPILATION_MODE=singlefile`
  is set, omitting `-enable-testing` unless `ENABLE_TESTABILITY=YES`), Clang targets with
  `GCC_OPTIMIZATION_LEVEL` (`-O2`/`-Os`), `ENABLE_DEBUG_DYLIB=NO`, and `-dead_strip` when
  `DEAD_CODE_STRIPPING` is enabled.
- Compiles embedded watchOS companion applications (`Watch/*.app`) and Watch app extensions
  (`Watch/*.app/PlugIns/*.appex`) against `WatchOS.sdk` for both `arm64` and `arm64_32`, combines
  slices with CAS-cached `lipo -create`, overlaps Watch compilation concurrently with iOS SwiftPM
  compilation, embeds Watch provisioning profiles and entitlements, and seals the Watch bundle tree.
- Generates `.dSYM` bundles in parallel via `dsymutil` (cached in CAS by unstripped Mach-O SHA-256)
  for the main `.app` executable, every embedded `.appex`, dynamic `.framework`, and universal
  watchOS companion binary, then honors `STRIP_INSTALLED_PRODUCT` by running `strip -S -x` on
  copied bundle executables before code signing.
- Assembles and stamps `.xcarchive` (`Products/Applications/<App>.app`, `dSYMs/*.dSYM`, root
  `Info.plist` with `ApplicationProperties`, `.xcloom-archive` sentinel) via `xcloom-pack`, and
  exports a signed `.ipa` when `--out` and signing credentials are provided.

For `xcloom test --local --engine direct` (and `--engine auto` for eligible `.xcodeproj`,
`project.yml`, or standalone `Package.swift` unit-test packages):
- Compiles `com.apple.product-type.bundle.unit-test` targets and standalone SwiftPM `testTarget`
  modules (along with their reachable library targets and `Bundle.module` resource bundles) into
  signed `MH_BUNDLE` `.xctest` bundles (`-bundle`, `-parse-as-library`, `-framework XCTest`,
  `-lXCTestSwiftSupport`, `-framework Testing`, `-external-plugin-path` for `libTestingMacros.dylib`,
  and optional `-bundle_loader <HostAppBinary>` when `TEST_HOST` is set), supporting both
  `XCTestCase` and Swift Testing `@Test` / `#expect` on `macosx` and `iphonesimulator`.
- Runs macOS `.xctest` bundles directly through Xcode's `Agents/xctest`, or boots an iOS Simulator
  when no booted simulator is provided (through `XCLOOM_SIM_BOOT_CMD` or a `sim-boot` queue on
  `PATH` when one is set up, otherwise `xcrun simctl boot`), executes
  via `xcrun simctl spawn <udid> .../Agents/xctest` (or host-app injection via
  `libXCTestBundleInject.dylib` for `TEST_HOST` bundles), returns structured JSON (`passed`,
  `failed`, `executed`, `duration_seconds`, `engine: "direct"`, `failures`), and shuts down any
  simulator it booted before exiting.

For physical `--platform ios` (`iphoneos` `arm64`) direct builds:
- Resolves credentials from explicit `--p12` / `--cert` + `--key` flags or from the team-partitioned
  local provisioning store (`~/.cache/xcloom/provisioning/<team_id>/manifest.json`, inferring
  `team_id` from `DEVELOPMENT_TEAM` when `--team-id` is omitted and verifying `team_id == cert.team_id
  == profile.team_id`). When no store entry exists and a valid matching identity is present in the
  macOS Keychain, XCLoom fails with `XCLOOM-SIGN-KEYCHAIN-UNIMPORTED` and prints
  `xcloom sign import-keychain --team-id <TEAM_ID>` without triggering a Keychain prompt.
- Matches per-bundle provisioning profiles via `xcloom-sign` (`select_best_profile`,
  `validate_entitlements_subset`, and `expand_entitlements_app_identifier_prefix` using the
  profile's `ApplicationIdentifierPrefix`), embeds `embedded.mobileprovision` into the host `.app`
  and each nested `.appex`, includes per-bundle profile UUIDs in the signing digest, and signs
  deepest-first. Pass `--out <path.ipa>` to pack a deterministic `.ipa` verifiable with
  `xcloom preflight --method development`.

## Architecture

### 1. Direct Toolchain Probe and Official Frontends

- **Direct toolchain probe (`probe_macos_direct_toolchain`)**: resolves `swiftc`, `swift`, `clang`,
  `ld`, `ar`, `actool`, `ibtool`, `metal`, `momc`, `mapc`, `xcstringstool`, `intentbuilderc`,
  `coremlc`, `scntool`, `dsymutil`, `Agents/xctest`, and the platform SDK (`iPhoneSimulator.sdk`,
  `iPhoneOS.sdk`, `MacOSX.sdk`, `WatchOS.sdk`, `AppleTVOS.sdk`, `XROS.sdk`) directly under
  `DEVELOPER_DIR` (default `/Applications/Xcode.app/Contents/Developer`) without calling `xcrun`.
  Compiler version strings are cached by `(ProductBuildVersion, mtime, size)` under
  `<cache_dir>/toolchain-meta/`.
- **CAS-cached `swift package dump-package` (`spm_graph/dump_package.rs`)**: simple declarative
  `Package.swift` manifests take the zero-subprocess in-process parser (`spm_graph/declarative.rs`).
  Whenever declarative parsing declines a manifest (helper functions, imperative builders, plugins,
  or macros), XCLoom evaluates it authoritatively through `swift package dump-package`, caching the
  JSON output on disk under `spm-dump/<sha256>.json` keyed by `(active manifest bytes, swift_version)`
  and memoizing it in-process. Manifests that read host environment or filesystem state
  (`ProcessInfo.processInfo.environment`, `Context.environment`, `FileManager`) bypass global CAS
  sharing. Offline Linux hosts and `--untrusted-pr` retain structural in-process parsing.
- **CAS-cached `plutil -convert json` (`pbxproj_build/plutil_frontend.rs`)**: `OpenStepParser`
  handles standard OpenStep `.pbxproj` files in memory without spawning subprocesses (and runs
  exclusively on Linux). On macOS, XML plists, binary plists, or unusual OpenStep syntax fall back
  to `/usr/bin/plutil -convert json -o -`, cached under `plutil-pbxproj-v1/<sha256>.json` by raw
  file SHA-256 and converted into the same `PbxValue` AST.
- **Mature parsing crates (`xcloom-core`, `xcloom-direct`, `xcloom-sign`, `xcloom-pack`, `xcloom-cas`)**: Swift source inspection (imports, `#if` conditionals, and ABI-erased surface extraction) uses `tree-sitter-swift` CST parsing via `xcloom_core::swift_syntax`; thin/FAT Mach-O, static archive, and load-command parsing uses `object` via `xcloom_core::macho`; XcodeGen `project.yml` parsing uses pure-Rust `serde-saphyr` (`forbid(unsafe)` with depth/alias budgets); ZIP I/O uses `zip`; S3 SigV4 signing and retries use `aws-sigv4` and `backon`; and ASN.1 DER / X.509 / CMS / RFC 3161 signing and verification use `der`, `x509-cert`, and `cms`.

### 2. Explicit Module Builds and Scan-Graph Cache (`explicit_modules.rs`, `explicit_scan_cache.rs`)

Implicit Clang/Swift module caches race under parallel builds and miss across worktrees. Direct
Engine replaces implicit module discovery with explicit content-addressed module graphs (enabled by
default; opt out via `XCLOOM_DIRECT_EXPLICIT_MODULES=off`):

1. `swift-frontend -frontend -scan-dependencies` computes Apple's `ModuleDependencyGraph` (Swift
   `.swiftinterface` modules, prebuilt binary `.swiftmodule`s, Clang `.pcm` modules, and bridging
   headers).
2. `explicit_scan_cache.rs` caches normalized scan JSON graphs under
   `<cache_dir>/explicit-scans/<sha256>.json`, keyed by compiler and SDK versions, normalized
   frontend flags, bridging-header/modulemap/non-SDK search-dir digests, and the exact sorted Swift
   `import` set extracted via `xcloom_core::swift_syntax::extract_swift_imports` plus `#if` /
   `#elseif` / `#else` / `#endif` directives. Body-only edits hit the scan cache and skip spawning
   `swift-frontend -scan-dependencies`.
3. Missing Clang `.pcm` and Swift `.swiftmodule` dependency nodes are topologically sorted (with
   cycle detection), compiled in parallel waves into `<cas>/explicit-modules/<hash>.{pcm,swiftmodule}`,
   and restored via APFS `clonefile(2)`.
4. Target compilations receive `-disable-implicit-swift-modules`,
   `-explicit-swift-module-map-file <path>`, `-Xcc -fno-implicit-modules`, and explicit
   `-Xcc -fmodule-file=...` arguments.

Build JSON reports `explicit_module_hits`, `explicit_module_misses`, `explicit_scan_cache_hits`,
and `explicit_module_fallback`.

### 3. Per-File `.o` CAS, Swift ABI Boundary Pruning, and Mergeable Linking (`perfile_cas.rs`, `swift_abi.rs`, `link.rs`)

- **C / ObjC / C++ per-file `.o` CAS (`perfile_cas.rs`, `depcache.rs`)**: consumes `clang -MD -MF`
  dependency files normalized with worktree-independent tokens (`@src/`, `@repo/`, `@direct-build/`,
  `@cas/`, `@spm-checkouts/`, `@spm-artifacts/`), including Swift-generated `<Module>-Swift.h`
  headers and normalized search-dir order. Editing an unrelated header leaves unaffected translation
  units cached across worktrees, while editing an included header or referenced Swift API forces a
  recompile.
- **Two-tier Swift per-file `.o` CAS (`perfile_cas.rs`)**: enabled by default (opt out via
  `XCLOOM_DIRECT_PERFILE_CAS=off`) and keyed on normalized flags, source digest, `.d` external
  header/modulemap deps, and intra-module declarations:
  - **Tier 1 (module-interface match)**: keys on `intra_module_iface_digest` so body-only edits hit
    CAS for unchanged files in O(1) across any worktree.
  - **Tier 2 (`.swiftdeps` + `ABIRoot` symbol graph)**: parses Swift's native `DEPS` LLVM bitcode
    (`.swiftdeps`) emitted by `-emit-reference-dependencies-path` and checks each file's exact
    `topLevel`, `nominal`, `potentialMember`, `member`, and `dynamicLookup` dependencies against
    the current `ABIRoot` symbol fingerprints. Adding an unreferenced declaration or editing an
    unrelated type recompiles only the edited file and its intra-module dependents while restoring
    all other `.o` and `.swiftconstvalues` outputs via `clonefile(2)`.
- **Swift ABI boundary pruning (`swift_abi.rs`)**: enabled by default (opt out via
  `XCLOOM_DIRECT_ABI_PRUNE=off`). Combines `swift-frontend -emit-abi-descriptor-path` (`ABIRoot`
  JSON stripped of volatile `filePath`, `offset`, and `length` fields) with a fail-closed
  `tree-sitter-swift` CST source supplement covering compiler-erased or cross-module-inlined
  declarations (`@inlinable`, `@_transparent`, `@_alwaysEmitIntoClient`, `typealias`, `operator`,
  `precedencegroup`, `macro`, `@_spi`, `@objc enum` raw values, magic default arguments, and
  non-`final` `class`/`actor` vtable member skeletons). Body-only edits in an upstream Swift module
  keep its canonical ABI digest unchanged and skip downstream Swift recompilation.
- **Incremental and mergeable Debug/Release linking (`link.rs`)**: handles Xcode mergeable
  libraries (`MERGEABLE_LIBRARY=YES` emits `-make_mergeable`; `MERGED_BINARY_TYPE` passes
  `-Xlinker -merge_library` in Release while linking dynamically in Debug), computes Mach-O
  dynamic export-surface digests from unstripped `LC_DYLD_EXPORTS_TRIE` / `LC_DYLD_INFO` and
  `LC_SYMTAB` export flags, links Debug executables with `-Xlinker -no_deduplicate`, and caches
  linked Mach-O outputs by sorted input digests.

Build JSON reports `abi_pruned_targets`, `perfile_o_hits`, and `perfile_o_misses`.

### 4. Cross-Worktree CAS, Scheduling, Incremental State, and Hot-Patching

1. **Cross-worktree content-addressed keys**: every Swift, Clang, SwiftPM, `actool`, `ibtool`,
   `metal`, `momc`, `mapc`, `intentbuilderc`, `coremlc`, `scntool`, `.xcstrings`, `dsymutil`, and
   link key hashes repo-relative paths (`display_rel`), sorted file digests, normalized compiler
   flags, dependency `.swiftmodule` or ABI digests, and the toolchain domain. Worktree roots are
   remapped with `-fdebug-prefix-map` for Clang inputs and normalized repo-relative key paths for
   Swift inputs.
2. **Full-action CAS with APFS `clonefile(2)`**:
   - Resource compilers (`actool`, `ibtool`, `metal`, `momc`, `mapc`, `intentbuilderc`, `coremlc`,
     `scntool`, `xcstringstool`), `lipo -create`, and parallel `dsymutil` are cached per input
     digest and platform/SDK/Xcode build.
   - Full transitive SwiftPM graph (`spm_graph/`): resolves local and pre-seeded remote checkouts
     (`--cloned-source-packages-dir` / `XCLOOM_SPM_SOURCE_PACKAGES_DIR`), evaluates
     platform/configuration/trait conditions (SE-0450 `-D<Trait>` and `-package-name`), supports
     C/C++/ObjC/Assembly/system-library/binary `.xcframework` targets and cached SwiftPM
     `BuildToolPlugin` execution, and schedules targets on an event-driven 2-stage pipelined DAG
     with a 4-tier hybrid `CoreBudget` (`EmitModule` at Tier 0 on performance cores, Xcode `actool`
     and `.o` compiles overlapped with SwiftPM Stage-2 codegen, LPT `swift-frontend -c` batches,
     and batched C/C++/Assembly compiles on spare efficiency cores).
   - Persistent binary stat-hash cache (`stat-hash-v1.bin`) and resolved `.xcodeproj` snapshot cache
     (`pbx-plan-v1/`) skip re-reading unchanged files and re-parsing unchanged manifests on warm
     runs. Subprocess output capture uses atomic `O_CLOEXEC` regular files rather than pipes so
     long-lived helper daemons (`ibtoold`) cannot inherit pipe write-ends across concurrent spawns.
3. **Swift 6 concurrency settings and per-worktree incremental state**:
   - Expands `SWIFT_DEFAULT_ACTOR_ISOLATION`, `SWIFT_APPROACHABLE_CONCURRENCY`
     (`InferIsolatedConformances` and `NonisolatedNonsendingByDefault`), and
     `SWIFT_UPCOMING_FEATURE_*` build settings directly into `swiftc` flags.
   - Multi-file Debug targets maintain `<derived-data>/<repo_id>/direct-build/targets/<platform>/<Module>/swift-inc/`
     with `<8-hex-path-sha256>_<stem>.o` and `.swiftdeps` filenames, stale artifact pruning,
     `-file-prefix-map` / `-debug-prefix-map` remapping, and a two-second `mtime` re-hash guard in
     `StatHashCache`. Imported `.swiftmodule` files and C modulemaps are materialized into
     content-addressed `inc-deps/<hash>/` and `inc-mm/<hash>/` directories so `master.priors`
     replays across CAS-cloned worktrees.
4. **Incremental `.app` assembly, global CAS, and fast signing**:
   - Bundle state digests live outside `.app` under `direct-build/state/`. Filters cross-platform
     companion targets, routes ExtensionKit extensions into `Extensions/` and classic extensions
     into `PlugIns/`, strips device-restricted entitlements from ad-hoc Simulator
     `LC_CODE_SIGNATURE` blobs for Apple Silicon AMFI, and uses CommonCrypto hardware
     `CC_SHA1`/`CC_SHA256` with `sign_single_item_reusing_code_resources_pure` when only the host
     executable changed.
   - Trusted local builds optionally share content-addressed artifacts under
     `~/.cache/xcloom/global-direct-cas` (`XCLOOM_GLOBAL_CAS_DIR`; follows `XCLOOM_CACHE_DIR`; disabled via
     `XCLOOM_NO_GLOBAL_CAS=1`, and always disabled under `--untrusted-pr` and `#[cfg(test)]`).
5. **Direct multi-file `.dylib` hot-patch (`xcloom hot --local --engine direct`) and guarded `xcloom preview --live`**:
   - Persists `direct-build/hot-index.json` recording per-file SHA-256 digests, nominal
     stored-property baselines, `enable_testability`, `default_platform`, and content-addressed
     `inc-deps`/`inc-mm` search paths. `xcloom hot --local` (`--file` optional) compiles all dirty
     `.swift` files of a target into a content-hashed `patch-<sha12>.dylib` with
     `@rpath/patch-<sha12>.dylib` `install_name`, or returns `requires_full_rebuild: true` when
     stored properties or added/deleted files changed. Newly added `.swift` files in live sessions
     are registered in `hot-index.json` only after device confirmation (`defer_index_additions` +
     `commit_hot_index_additions`) so canceled or failed pushes never leave a file unpatched.
   - `xcloom preview --live` drives hot-patch compilation through a pure anti-starvation scheduler
     (`crates/xcloom-pack/src/live_preview/scheduler.rs`): adaptive exponential debounce, host-load
     deferral via shared `xcloom_core::host_load` bounded by `max_defer` (load defers but never
     vetoes), single-flight process-group cancellation via `waitid(WNOWAIT)` + `nice +5` +
     per-compile timeout so newer edits immediately kill stale `swift-frontend`/`clang` trees
     without PID-reuse races, and sticky `full_rebuild_pending` notices for non-Swift edits (auto
     full rebuild runs only when a preview hub is active, quiet window elapses, load settles or
     `max_defer` fires, up to the per-session cap; without a hub, prompts `xcloom preview`). Live
     NDJSON receipts include `cancels` and `deferrals`, stats include `total_cancels` and
     `total_deferrals`, and pending non-Swift edits emit `full_rebuild_pending` (`reasons`,
     `starts_after_ms`). `--once` exits after the first receipt or a preview-only notice.
6. **Remote cross-VM Direct CAS, dual-platform SDK `.pcm` seeding, and latency observability**:
   - Direct Engine supports pre-baked SDK `.pcm` module caches (`direct_macos/pcm_seed.rs`)
     for both `ios-simulator` and `ios` platforms, eliminating per-machine Clang module prewarm
     on fresh or ephemeral macOS build hosts.
   - Remote builds attach structured `perf_audit` (`spm`, `pcm`, `swift`, `dispatch`, `vm`,
     `app_upload`) and `silly_fallbacks[]` (surfacing any unexpected fallback instead of hiding
     slow paths), splitting `pcm.buckets_built` into `primary_buckets_built` and
     `aux_dep_buckets_built` so dependency targets compiled under distinct Swift/preprocessor flags
     do not trigger false `pcm_seed_context_mismatch` flags. For `--download-app` builds, workers
     upload missing `.app` file blobs and a manifest to Direct-CAS alongside `.app.zip` (disabled
     independently via `XCLOOM_WORKER_APP_TREE=0`), reporting `perf_audit.app_upload` (`uploaded`,
     `skipped`, or `failed` with structured reason; failures append `app_tree_upload_failed:<reason>`
     to `silly_fallbacks[]`). The CLI reconstructs `.app` from local Direct-CAS clones plus missing
     file fetches, falls back cleanly to `.app.zip` on any error, and records
     `perf_audit.app_download` (`transfer` and `fallback_reason`: `manifest_missing`, `auth_denied`,
     `server_error`, `network`, `invalid_manifest`, `invalid_blob`, `blob_missing`, `hash_mismatch`,
     `local_io`, or `config`). Local Direct Engine builds also record `cas_entries_reused` (compiled
     entries taken from the cache; outputs the worktree already held are not counted),
     `cas_hits_with_cost` (those whose seal records the producer's compile time), and
     `cas_saved_recompute_ms` (the sum of those times, amortized per output). Entries pulled from a
     remote cache or written by older versions carry no cost; when `cas_hits_with_cost` is below
     `cas_entries_reused` the build summary prints the saving as a lower bound (`saved ≥4.0s`).
     `xcloom build --remote --json` attaches monotonic client-side spans
     in `client_phases` (`crates/xcloom-cli/src/client_phases.rs`: `prepare_ms`, `scan_ms`,
     `inline_delta_fallback_ms`, `upload_ms`, `create_ms`, `queue_wait_ms`, `stream_ms`,
     `explain_ms`, `download_ms`, `cli_total_ms`).

### 5. Affected Test Graph (`crates/xcloom-direct/src/affected_tests.rs`)

`xcloom test --affected <git-range>` maps repo-relative changed files through `.xcodeproj`,
`.xcworkspace`, `project.yml`, and local SwiftPM package dependency graphs (`compute_affected_test_targets`)
to select the minimal set of unit-test, UI-test (`com.apple.product-type.bundle.ui-testing`), and
SwiftPM `.testTarget` targets (`AffectedTestsMode::Selected`).

Safety is fail-closed: modifying any global build definition (`project.pbxproj`, `Package.swift`,
`Package@swift-*.swift`, `Package.resolved`, `Podfile`, `Podfile.lock`, `Manifest.lock`,
`*.xcconfig`, `project.yml`, `contents.xcworkspacedata`, `*.xcscheme`) or any source, header, or
build-input file that cannot be attributed to a known target sets `AffectedTestsMode::AllTests`
with an explicit `fallback_reason` so CI never skips tests erroneously.

## Measured Results: Apple Food Truck (`apple/sample-food-truck`)

Measured on `apple/sample-food-truck` pinned at `3954a769e99f3cc53297d94f2b960ceb2665b3d6`
(`Food Truck.xcodeproj`, scheme `Food Truck`, `iphonesimulator` `arm64`, local SwiftPM package
`FoodTruckKit` with asset catalog resources, embedded `Widgets.appex` extension) using
`scripts/bench/worktree-cache.sh`:

```bash
BENCH_UNTRUSTED_PR=0 bash scripts/bench/worktree-cache.sh run \
  --root /tmp/xcloom-bench-oss-foodtruck-direct \
  --oss-repo https://github.com/apple/sample-food-truck \
  --oss-commit 3954a769e99f3cc53297d94f2b960ceb2665b3d6 \
  --xcodeproj "Food Truck.xcodeproj" \
  --scheme "Food Truck" \
  --edit-file "App/Orders/OrderRow.swift" \
  --configs "native,xcloom,xcloom-direct" \
  --scenarios "A,B,H,C,D,E" \
  --rounds 3 \
  --wait-load 15 \
  --untrusted \
  --export-dir tests/corpus/bench/apple-food-truck-direct-engine \
  --cleanup
```

Raw per-round TSV files, `summary.txt`, `load.txt`, and cache reports are stored in
[`tests/corpus/bench/apple-food-truck-direct-engine/`](../tests/corpus/bench/apple-food-truck-direct-engine/summary.txt).

3-round medians (min-max across rounds, load gated below 15 at each round start):

| Scenario | `native` (`xcodebuild`) | `xcloom` (`xcodebuild`) | `xcloom-direct` (`--engine direct`) |
| --- | ---: | ---: | ---: |
| A: cold, first worktree | `25.4 s` (`22.9-26.4 s`) | `22.5 s` (`21.6-23.2 s`) | `27.9 s` (`26.9-28.3 s`) |
| B: no-change rebuild | `2.6 s` (`2.6-4.1 s`) | `2.7 s` (`2.7-2.7 s`) | `0.2 s` (`0.2-0.2 s`) |
| H: no-change rebuild, other session env | `4.0 s` (`4.0-6.5 s`) | `2.0 s` (`2.0-2.1 s`) | `0.2 s` (`0.2-0.2 s`) |
| C: first build, new worktree | `23.4 s` (`23.3-36.0 s`) | `21.3 s` (`21.2-21.8 s`) | `0.7 s` (`0.7-0.7 s`) |
| D: one-line edit (`OrderRow.swift`) | `3.9 s` (`3.9-7.0 s`) | `4.6 s` (`4.5-4.6 s`) | `1.9 s` (`1.8-1.9 s`) |
| E: two concurrent new worktrees (wall) | `27.0 s` (`26.9-28.9 s`) | `21.7 s` (`21.4-22.4 s`) | `0.9 s` (`0.8-0.9 s`) |

### End-to-End Verification

- `codesign --verify --deep --strict`: passed on both the cold/warm `.app` and the Scenario D
  rebuilt `.app` (`Food Truck.app`, `PlugIns/Widgets.appex`, `FoodTruckKit_FoodTruckKit.bundle`).
- `otool -L`: linked against iOS Simulator system frameworks and `/usr/lib/swift/`.
- `plutil -lint` and `xcrun assetutil --info`: valid `Info.plist` (`CFBundleIdentifier`,
  `CFBundleExecutable`, `DTPlatformName=iphonesimulator`, `MinimumOSVersion=16.4`) and valid
  Xcode 27.1 `Assets.car`.
- Scenario D edit check: appending a marker constant to `App/Orders/OrderRow.swift` caused an
  incremental recompile whose output binary contained the new marker string.
- iOS Simulator launch: installed via `xcrun simctl install` and launched via `xcrun simctl launch`
  on a slim-booted iPhone Simulator; the process remained running, rendered the Food Truck UI
  including `FoodTruckKit` asset catalog images and charts, and produced zero new `.ips` crash
  reports.
