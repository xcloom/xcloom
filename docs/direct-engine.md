# Native macOS Direct Build Engine (`--engine direct`)

`xcloom build --local --engine direct`, `xcloom archive --local --engine direct`, and
`xcloom test --local --engine direct` compile, link, assemble, test, and sign Xcode, `.xcworkspace`,
CocoaPods, XcodeGen, and SwiftPM apps on macOS without invoking whole-project `xcodebuild` or
`SWBBuildService`. The engine drives Xcode's own `swiftc`, `swift-frontend`, `clang`, `ar`,
`actool`, `ibtool`, `metal`, `momc`, `mapc`, `xcstringstool`, `appintentsmetadataprocessor`,
`intentbuilderc`, `coremlc`, `scntool`, `dsymutil`, `strip`, `lipo`, and `Agents/xctest` binaries
directly, signs bundles in memory with `xcloom-sign`, and caches clean actions in a cross-worktree
content-addressed store backed by APFS `clonefile(2)`.

## Auto-Detection vs Agent Onboarding Boundary

- **Apple official build specs (spec-driven auto-detection)**: Parse `.xcodeproj`, `.xcworkspace`,
  `.xcscheme`, `.xcconfig`, `Package.swift`, CocoaPods, and Xcode `.xcspec` tables through Apple's
  own frontends or in-process spec-driven and table-driven parsers so standard Apple repositories
  build with zero configuration and keep `git status` clean. Per-repository hardcoded patches and
  heuristic guesses for repo-private workflows are out of scope.
- **Repo-private conventions (declarative contract for the project's agent)**: XCLoom handles
  standard CocoaPods (`prepare`) and XcodeGen/Tuist generation (`project_generator`), while
  repo-private workflows (`make setup`, secret-fetching scripts, custom code generation),
  non-standard scheme or workspace selection, and signing configuration belong to the repository's
  own coding agent. XCLoom exposes machine-readable diagnostics (`--dry-run --json`, `init --json`,
  `fallbacks[]`), a thin declarative `.xcloom.json` contract, and parity verification (`verify`) so
  the project's agent can onboard once cleanly; anything outside the modeled Apple spec fails closed
  to `xcodebuild`.
- **PR attribution**: Keep diagnostic output clear enough for coding agents to tell where a fix
  belongs: missing Apple-spec coverage or an XCLoom bug belongs in an XCLoom issue or PR;
  `project_generator`, scheme or workspace selection, and signing configuration belong in a thin
  `.xcloom.json` PR in the app repository; repo-private setup and side-effect scripts stay documented
  and run in the app repository outside XCLoom.
- **Maximum granular reuse**: Fallback in one command never disables unrelated XCLoom capabilities;
  a `build` fallback still lets `test`, `sim`, `cache`, `sign`, `verify`, and `hot` run through
  XCLoom, an `xcodebuild` fallback attaches local XCLoom CAS when enabled, and future engine work
  minimizes fallback scope to the smallest unsupported boundary.

### Xcode JSON projects

Xcode 27 can store a project in `project.xcproj` inside the usual `.xcodeproj` directory. For a trusted local build on macOS, use `--engine auto` and an Xcode version that can read the project. XCLoom delegates the build to `xcodebuild` when the project graph includes a JSON manifest. Forced Direct cannot read this format. Warm slots cannot check its paths for relocation.

Both the strict source scanner and the hosted ephemeral VM scanner reject `project.xcproj` anywhere in a scanned tree. They require path confinement checks that currently cover legacy projects only. A discovery or dry-run result does not grant permission to execute a build.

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
  `xcstringstool`, `appintentsmetadataprocessor`, `intentbuilderc` (`.intentdefinition`, including
  localized `PBXVariantGroup` entries in `PBXSourcesBuildPhase` and `PBXProject.attributes.CLASSPREFIX`),
  `coremlc` (`.mlmodel`, `.mlpackage`), `scntool` (`.scnassets`), `mapc` (`.xcmappingmodel`),
  `lipo`, `dsymutil`, `strip`, and `Agents/xctest`.
- **Core Data and SiriKit Intents (`momc`, `intentbuilderc`)**: `momc` compiles `.xcdatamodeld`
  and `.xcdatamodel` bundles into `.momd`/`.cdm` outputs and runs CAS-cached `momc --action
  generate` (`generate_momc_sources_cached`) using two-argument `--<platform>-deployment-target
  <min_os>` flags (`xcloom-direct-momc-v2`, `xcloom-direct-momc-gen-v2`) so generated Swift
  Core Data extensions retain platform-gated conformances such as `Identifiable`. `intentbuilderc
  compile` writes into an existing output directory (`-output <dir>`, preserving `.lproj`
  subdirectories for localized definitions) and verifies that the compiled `.intentdefinition`
  artifact is produced before committing to CAS.
- **Header search isolation, synchronized SwiftPM roots, and DerivedData `SourcePackages` paths
  (`pbxproj_build/plan/header_search.rs`, `pbxproj_build/plan/sync_folder.rs`,
  `direct_macos/objc_fw.rs`, `direct_macos/swift_compile/prepare.rs`)**: when
  `ALWAYS_SEARCH_USER_PATHS` is `NO` or unset, implicit project header directories and
  `USER_HEADER_SEARCH_PATHS` pass through `-iquote` (and `-Xcc -iquote` for Swift bridging
  headers) while explicit `HEADER_SEARCH_PATHS` (resolved against target `SRCROOT`), exported
  dependency headers, and modulemap directories stay on `-I`, preventing vendored shims
  (`stdint.h`, `stdbool.h`) from shadowing Darwin SDK headers. `PBXFileSystemSynchronizedRootGroup`
  walks prune subdirectories containing a `Package.swift` manifest while still discovering those
  local SwiftPM packages. Confined `$(BUILD_DIR)/../../SourcePackages/(checkouts|artifacts)/...`
  header search tokens remap into XCLoom's confined SwiftPM `SourcePackages` roots and reject
  escaping paths or symlinked repo-local roots.
- **Deferred Info.plist preprocessing and trusted script environment
  (`direct_macos/infoplist_preprocess.rs`, `direct_macos/bundle/script_phases.rs`,
  `direct_macos/bundle/scheme_actions.rs`)**: targets depending on a `PBXAggregateTarget` or
  `PBXLegacyTarget` defer `INFOPLIST_PREPROCESS = YES` until those script targets finish writing
  generated prefix headers. `PBXSourcesBuildPhase` skips build-output `PBXFileReference` nodes
  (`BUILT_PRODUCTS_DIR`, `BUILD_DIR`, `DERIVED_FILE_DIR`, `CONFIGURATION_BUILD_DIR`,
  `TARGET_BUILD_DIR`) only when a `PreCompile` shell script phase explicitly declares that `.swift`
  output in `outputPaths` or `outputFileListPaths`, failing closed on undeclared or non-Swift
  build-output source references. Trusted shell script phases expand `${HOME}` (staying closed
  under untrusted or sandboxed builds), materialize Xcode-compatible resolved
  `.xcfilelistResolved` files (expanding variables, stripping comments, and collapsing `..`) for
  `SCRIPT_{INPUT,OUTPUT}_FILE_LIST_*`, symlink `<work_root>/Build/Products` and
  `<work_root>/SourcePackages` so `BUILD_DIR` supports both `$(BUILD_DIR)/...` outputs and
  `${BUILD_DIR%/Build/*}/SourcePackages/...` scripts, and export `DWARF_DSYM_FOLDER_PATH`,
  `DWARF_DSYM_FILE_NAME`, `FRAMEWORKS_FOLDER_PATH`, `PLUGINS_FOLDER_PATH`, and `FULL_PRODUCT_NAME`.
  On trusted builds (`allow_run_scripts == true` and `scheme_use.is_some()`), `BuildAction`
  `<PreActions>` and `<PostActions>` `ShellScriptAction` hooks run once with Xcode's
  `<EnvironmentBuildable>` environment variables (also running `<PreActions>` before `xcodebuild
  -resolvePackageDependencies` without re-running them inside `build_macos_direct`), bypass and
  invalidate top-level build receipts, and re-sign mutated nested code items while preserving
  entitlements; untrusted builds and non-shell scheme actions fail closed. Tree code-signing
  verification confines nested bundle relative symlinks (such as
  `PlugIns/Ext.appex/Shared.bundle -> ../../Shared.bundle`) to the enclosing `.app` root while
  standalone bundle verification remains confined to the bundle itself. When `--configuration` is
  omitted, local builds and `--dry-run` infer custom scheme or project configurations (such as
  `Debug-QA`) from `<LaunchAction>`/`<ArchiveAction>` or
  `XCConfigurationList.defaultConfigurationName` without letting `pbxproj` defaults override
  standard `Debug` builds on library schemes.
- **SwiftPM manifest resolution, dynamic libraries, resources, and module visibility
  (`spm_graph/dump_package.rs`, `spm_graph/sources.rs`, `spm_graph/plugins.rs`,
  `spm_graph/resolve/`, `spm_build/dynamic_fw.rs`, `spm_target/mod.rs`,
  `direct_macos/spm_build/plan.rs`)**: versioned `Package@swift-<ver>.swift` manifest selection
  follows SwiftPM precedence (exact `<M>.<m>.<p>`, `<M>.<m>`, or `<M>` first, then the highest
  versioned manifest with filename tag `<= current` whose declared `swift-tools-version` exceeds
  `Package.swift`'s, otherwise `Package.swift`).
  Default target source discovery checks all four SwiftPM predefined roots (`Sources`, `Source`,
  `src`, `srcs`) before falling back to `Sources/<Target>`, and `publicHeadersPath: ""` resolves
  to the target directory itself. Implicit `.metal` shaders compile into
  `<Package>_<Target>.bundle/default.metallib`, `.docc` documentation catalogs are skipped from
  runtime resource copies while retaining declared `.bundle` shells, and `.xcassets` compilation
  without an explicit `--app-icon` leaves loose `AppIcon*.png` files unemitted. Explicit
  `.library(name: ..., type: .dynamic, targets: [...])` products link through the shared dylib
  linker into CAS-cached `PackageFrameworks/<ProductName>.framework` bundles (honoring
  `DEAD_CODE_STRIPPING`, `hot_ready` `-Xlinker -interposable`, and dSYM generation), resolve on
  each consumer edge so static library twins stay statically linked on the same graph without
  re-linking encapsulated static archives or static `.xcframework`s, embed all transitive dynamic
  frameworks into host iOS and watchOS container apps (lipoed across slices on multi-arch watchOS
  device builds), embed only `Embed Frameworks`-listed products into `.appex` extensions (adding
  `@executable_path/../../Frameworks` when `LD_RUNPATH_SEARCH_PATHS` is unset), and fail closed
  with `DirectUnsupportedError` on macOS pending `Versions/A/` versioned framework layout. Preflight checks reachable
  explicit and promoted products before compilation. Legacy
  SwiftPM `nameForTargetDependencyResolutionOnly` package aliases map to their URL checkout
  identities during both preflight and graph loading. Binary targets reached only from a SwiftPM
  build-tool plugin resolve host macOS executables from confined, non-symlink
  `.artifactbundle/info.json` manifests instead of triggering the linked `.xcframework` guard;
  binary targets linked by compiled code still require a compatible `.xcframework`. Synthesized
  `-Swift.h` modulemaps emit `export *` matching Xcode 27.2, framework `.xcframework` slices
  expose their modules via `-F` instead of standalone `-fmodule-map-file` copies, and Xcode
  targets importing a module built by a sibling target's SwiftPM dependency inherit compile-time
  visibility matching Xcode's shared `BUILT_PRODUCTS_DIR`.
- **Bundle layout parity (`app_bundle/nested_embed.rs`, `direct_macos/watch.rs`,
  `direct_macos/bundle/staging.rs`, `xcframework.rs`, `xcloom-car/src/compile/appicon.rs`)**:
  binaries referencing `@rpath/libswift*.dylib` (or targets with
  `ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES = YES`) pass non-stdlib Mach-O binaries via
  `--scan-executable` to `swift-stdlib-tool --print` (avoiding bundle mutation during scan so
  removed consumers prune obsolete dylibs cleanly), filter out OS-provided runtime and back-deploy
  dylibs using `SdkManifest` cutoffs parsed from `SDKSettings.json`
  (`SwiftOSRuntimeMinimumDeploymentTarget` and `SwiftCompatibilityLibraryNotNeededStartingIn`), and
  stage dereferenced required dylibs (such as `libswiftCompatibilitySpan.dylib`) into
  `Frameworks/`; XCLoom does not generate an Archive `SwiftSupport/` directory. Dynamic
  `.xcframework` staging preserves original vendor executable mode bits; static-framework
  `.xcframework` slices embed into `Frameworks/<Name>.framework` only when they carry an `Info.plist` and come from a SwiftPM
  `.binaryTarget` or an `Embed Frameworks` phase (never link-only "Do Not Embed" frameworks),
  stripping headers/modules/`.tbd` and injecting a reproducible (`-Xlinker -reproducible`)
  CAS-cached `clang -dynamiclib` codeless stub binary (lipoed across slices on multi-arch watchOS
  device builds). Copied `.png` resources clear execute bits on iOS/watchOS/tvOS/visionOS to match
  `CopyPNGFile` while preserving macOS file permissions. Embedded watchOS companion apps and their
  extensions build against `WatchSimulator.sdk` on `ios-simulator` builds (in addition to
  `WatchOS.sdk` on device builds), embed under `Watch/<WatchApp>.app`, and compile watchOS app
  icons into `Assets.car` without emitting loose iOS `AppIcon*.png` files.
- Direct checks declared files and folders in Copy Bundle Resources before reusing a staged
  product. Removing an input fails the build even when the old output still exists. Restore
  the input or remove its build phase entry. A setup script that creates a required file
  must run before the resource phase. The main app's incremental state records the destinations
  of copied resources. When a file leaves the target, the next build removes its previous
  copy before linking and running resource scripts. It keeps destinations still in use and
  does not recursively remove folders. Older build state has no list of copied files, so
  use a fresh build directory if a resource was removed before the first build that records it.
- **CocoaPods workspaces (`direct_macos/cocoapods.rs`, `xcloom-core/src/pbxproj_cocoapods.rs`)**:
  parses `Pods/Pods.xcodeproj` and hashes `Pods/Manifest.lock` plus `Pods/**/*.xcconfig` into a
  worktree-independent state digest, executes standard `[CP]` boilerplate script phases natively,
  and compiles CocoaPods uncompiled resources (`.xib`, `.storyboard`, `.xcassets`, `.xcdatamodeld`,
  `.xcmappingmodel`) through native Apple compilers instead of raw file copies. An explicitly
  selected `.xcodeproj` (or one excluded by a sibling `Podfile`'s `project '...'` directive) with
  zero active CocoaPods references (`Pods*.xcconfig` `baseConfigurationReference`, `[CP]` script
  phases, `PBXBuildFile` links to `libPods-*`/`Pods_*`, or `PODS_*` settings) is not blocked by a
  sibling `Podfile`, while CocoaPods-integrated `.xcodeproj` bundles still fail closed when `Pods/`
  is absent. Missing `baseConfigurationReference` `.xcconfig` files fail closed during `.pbxproj`
  configuration resolution (`pbxproj_build/settings.rs`, `pbxproj_build/plan/resolve.rs`): a
  missing project-level `.xcconfig` fails parsing immediately, while a missing target-level
  `.xcconfig` attaches a target-scoped `missing-xcconfig` (`app_repo_docs`, non-allowable)
  `UnsupportedInput` so unrelated sibling targets continue to
  build and building the affected target fails closed instead of leaving unexpanded `$(VAR)`
  references.
- **Custom build rules and legacy targets (`extra_compilers.rs`, `pbxproj_build/rules.rs`)**: runs
  custom `PBXBuildRule` scripts matching source file patterns and `PBXLegacyTarget` external build
  dependencies on trusted builds (`allow_run_scripts == true`), with outputs cached by input digest.
- **Dependency product types (`direct_macos/non_app/`, `direct_macos/bundle/`)**: supports
  frameworks, static/dynamic libraries, classic and ExtensionKit `.appex` extensions,
  `messages-sticker-pack`, `com.apple.product-type.application.watchapp2`,
  `com.apple.product-type.watchkit2-extension`, App Clips
  (`com.apple.product-type.application.on-demand-install-capable`), Messages apps
  (`com.apple.product-type.application.messages`), XPC services
  (`com.apple.product-type.xpc-service`), resource bundles (`com.apple.product-type.bundle`), and
  UI test bundles (`com.apple.product-type.bundle.ui-testing`).
- **Recursive sub-`.xcodeproj` merging, `.xcworkspace` confinement, and `objectVersion = 77`
  `PBXCopyFilesBuildPhase` (`pbxproj_build/workspace.rs`, `pbxproj_build/plan/build_phases.rs`,
  `xcworkspace.rs`)**: expands nested `wrapper.pb-project` and `projectReferences` entries
  recursively (confined strictly to the workspace root) into one topological `PbxProject` graph
  with resolved cross-project edges. Stale developer-machine unconfined IDE-navigator `<FileRef>`
  entries for unambiguous document or config files (such as `.xctestplan`, `.md`, `.xcconfig`,
  `.json`, and `.plist`) are skipped without probing the host filesystem, while build containers
  (`.xcodeproj`, `.xcworkspace`, `Package.swift`, SwiftPM package directories including dotted
  names such as `GRDB.swift` and `R.swift`), unknown schemes, NUL bytes, backslashes, and
  escaping in-root symlinks fail closed. For Xcode 16+ `objectVersion = 77` projects,
  `PBXCopyFilesBuildPhase.dstSubfolder` named wrapper parts (such as `PlugIns`, `Frameworks`, and
  `Product`) map canonically to their `dstSubfolderSpec` codes across both single-project and
  cross-project phases, failing closed on unknown names or conflicting `dstSubfolder` +
  `dstSubfolderSpec` pairs (including `.xcframework`-only copy phases).
- **Audited CAS-cached Swift `.macro` host plugins (`spm_macros/mod.rs`)**: compiles SwiftPM
  `.macro(...)` host executables once into CAS while stripping cross-compilation and compiler-driver
  environment variables (`HOST_MACRO_STRIPPED_ENV_VARS`), passing
  `-load-plugin-executable <path>#<Module>` to dependent targets. Disabled under `--untrusted-pr`.
  The plugin's cache key hashes only the `Package.resolved` pins (package-local and workspace) of
  the checked-out packages in the macro target's transitive dependency closure, taken from the
  SwiftPM graph, so bumping an unrelated app dependency keeps the plugin. Local path packages have
  no pin; their manifests and sources are hashed directly. The whole file is hashed when it does
  not parse, when it has no pin for one of the closure's packages, or when the graph cannot vouch
  for the closure: a target in it uses a build tool plugin, or has an edge whose `.when(...)`
  condition evaluates differently for the app build and a macOS Debug host build (either dropped
  from the app graph or kept only in the app graph), or a product or name the graph does not
  resolve.
- **Ambiguous cross-project dependencies (`pbxproj_build/workspace.rs`)**: a cross-project edge is
  matched by remote id, then remote name, then product file name, and links only when exactly one
  target fits the first tier that matches. When several fit, only those that can build for the
  requesting target's platform stay: their `SDKROOT`, or `SUPPORTED_PLATFORMS`, or a `-iOS`-style
  name suffix includes it, or they declare no platform. `Core iOS` and `Core macOS` that both
  produce `Core.framework` link the one for the app's platform. Two members that both produce
  `Core.framework` for the same platform make a `[cross-project-reference] ambiguous dependency`
  input naming every candidate instead of linking the first project listed.

### Layer 2: Per-Target Hybrid Delegation (`direct_macos/hybrid_delegate.rs`)

When a non-app dependency target still contains a rare unsupported build rule after Layer 1
filtering, Direct Engine avoids whole-project fallback on trusted builds (`allow_run_scripts == true`).
Instead, `find_delegatable_dep_targets` isolates only that dependency target:

1. Direct Engine synthesizes a clean staging `Delegate.xcworkspace` and collision-free synthetic
   `.xcscheme` under a temporary stage directory (preserving workspace `spm_packages`, checking
   workspace projects and local SwiftPM `.swiftpm/xcode` containers for scheme-name collisions,
   staging confined `Package.resolved` and SwiftPM `configuration/{mirrors.json,registries.json}`
   from the single active container (`ws/xcshareddata/swiftpm` in workspace mode, or the root
   `.xcodeproj`'s `project.xcworkspace/xcshareddata/swiftpm` in standalone mode, without falling
   back across modes or to nested subprojects), and never reusing user shared schemes or running
   their pre- or post-actions)
   and invokes `xcodebuild -workspace <stage>/Delegate.xcworkspace -scheme <synthetic>
   -derivedDataPath <isolated>` for that single dependency target.
2. The produced `.framework`, `.appex`, `.bundle`, `.a`, `.dylib`, `.swiftmodule`, and public
   headers are committed into Direct CAS (`hybrid-delegate-v4/<sha256>/`) keyed by Xcode/SDK
   versions, platform, configuration, target settings, sources, resources, and `project.pbxproj`
   digest.
3. The host app and every other target continue compiling, linking, and signing natively on Direct
   Engine, consuming the cached delegated artifact.
4. Every delegated target name is reported explicitly in `MacosDirectBuildResult.delegated_targets`,
   and each delegated target has a `fallbacks` entry naming the unsupported input that sent it to
   `xcodebuild` (see below).

Layer 2 delegation is disabled under `--untrusted-pr` (`allow_run_scripts == false`) and never
delegates project-level issues, main-target issues, or unresolved remote SwiftPM packages.

Whole-project fallback under `--engine auto` occurs only when an unresolved remote SwiftPM package
has no pre-seeded checkout, when `--untrusted-pr` blocks script phases, legacy targets, custom build
rules, or macros, on `testflight` (or `archive` when `--xcode-archive`, `--xcode-export`,
`--allow-asc-writes`, `.xcloom.json` `archive_strategy`/`export.signing_style`, simulator archive, or
Keychain-only signing applies) unless `--engine direct` is requested, or on a physical `ios` build
without signing credentials or `--adhoc-inspect`. The exact cause is recorded in
`engine_fallback_reason` (JSON) and on `stderr`. When a local `build --platform ios` runs on the
`xcodebuild` path with explicit `--p12`/`--cert`+`--key`/`--profile` inputs, or with cached
credentials covering all inferred target bundle IDs in the resolved provisioning store
(`XCLOOM_PROVISIONING_CACHE_DIR`, populated `<cache_base>/provisioning`, or
`~/.cache/xcloom/provisioning/<team>/`), `xcodebuild` builds unsigned (`CODE_SIGNING_ALLOWED=NO`)
and `xcloom-sign` signs the `.app` and nested bundles with profile-intersected entitlements without
touching macOS Keychain; when the cache does not cover the target bundle IDs, `xcodebuild` retains
Keychain signing. When `--engine direct` is requested explicitly,
unsupported inputs fail closed with an error and never fall back to whole-project `xcodebuild`.

### Inputs the Engine Refuses Instead of Ignoring

Each of these is an unsupported input: `--engine auto` builds (or tests) with `xcodebuild` and
records every remaining blocking input (sorted deterministically by category and item with target
attribution, rather than stopping at the first) in `engine_fallback_reason`, a dependency target
that carries it is delegated, and an explicit `--engine direct` fails naming it.

- **Unmodeled build settings (`[unmodeled-setting]`, `direct_macos/eligibility.rs`,
  `product_spec/condition.rs`, `direct_macos/actool_settings.rs`)**: any command-line-affecting
  setting from the tracked Xcode tool and domain-extension `.xcspec` files set to a non-default
  value that the engine does not reproduce. Options gated by `.xcspec` `Condition` expressions
  (such as sanitizer sub-options like `CLANG_ADDRESS_SANITIZER_CONTAINER_OVERFLOW`,
  `CLANG_UNDEFINED_BEHAVIOR_SANITIZER_INTEGER`, and
  `CLANG_UNDEFINED_BEHAVIOR_SANITIZER_NULLABILITY`) are evaluated under pure Kleene three-valued
  logic (`True`, `False`, `Unknown`) and skipped only when every command-line-affecting definition
  has a `Condition` that provably evaluates to `False` and no other option in the guarded specs
  references the setting outside a `Condition`. When a condition variable is unset on a target,
  only an explicit allowlist of opt-in toggles never overridden by XcodeGen `SettingPresets` or
  Direct engine defaults (sanitizers, libFuzzer, bounds safety, coverage mapping,
  `BUILD_ACTIVE_RESOURCES_ONLY`, and `SEPARATE_SYMBOL_EDIT`) resolves to a default; every other
  unset variable, unconditional definition, cross-referenced option, unresolved macro, or
  unsupported syntax fails closed and stays active. Domain-extension options are platform-scoped
  (`ASSETCATALOG_COMPILER_COMPLICATION_NAME` modeled on watchOS via `actool --complication`,
  `ASSETCATALOG_COMPILER_FLATTENED_APP_ICON_PATH` on tvOS and visionOS,
  `ASSETCATALOG_COMPILER_LEADERBOARD_*` on tvOS,
  `LD_ENTITLEMENTS_SECTION(_DER)` on embedded simulators, and `LIBTOOL_NO_WARNING_FOR_NO_SYMBOLS`
  as no-product-effect). Layer A pure-flag options from `Clang.xcspec`, `Swift.xcspec`,
  `AssetCatalogCompiler.xcspec`, and `watchOSShared.xcspec` are evaluated through the single spec-driven evaluator in
  `product_spec/rule_eval.rs` against the hash-certified rules loaded from the active Xcode
  (failing closed when certified rules are unavailable rather than running a hand-coded offline
  mirror; T0 unit tests load a recorded, hash-verified Xcode `27B52` rule snapshot in
  `product_spec/layer_a_test_snapshot.json` so macOS and Linux exercise the same evaluator). Admitted Clang flags (`direct_macos/clang_settings.rs`, called once from
  `objc_fw.rs`) cover `GCC_STRICT_ALIASING` (`-fstrict-aliasing` by default, `-fno-strict-aliasing`
  when `NO`), `CLANG_CXX_STANDARD_LIBRARY_HARDENING` (`-D_LIBCPP_HARDENING_MODE=...` for C++ and
  Objective-C++ sources, resolving Xcode's optimization-level and Enhanced Security default
  tables), `CLANG_TRIVIAL_AUTO_VAR_INIT` (`-ftrivial-auto-var-init=...`, resolving
  `CLANG_ENABLE_STACK_ZERO_INIT` and `ENABLE_ENHANCED_SECURITY`),
  `CLANG_ENABLE_C_TYPED_ALLOCATOR_SUPPORT` (`-ftyped-memory-operations` /
  `-fno-typed-memory-operations`, resolving `$(_CLANG_ENABLE_TYPED_ALLOCATOR_SUPPORT_DEFAULT)` to
  `YES` under `ENABLE_ENHANCED_SECURITY = YES` and `compiler-default` when unset or `NO`),
  `CLANG_ENABLE_CPLUSPLUS_TYPED_ALLOCATOR_SUPPORT` (admitted under the refined
  `AdditionalLinkerArgs` rule only when the selected effective value yields empty linker args:
  `NO` emits `-fno-typed-cxx-new-delete -fno-typed-cxx-delete` and `compiler-default` emits
  nothing, while `YES`, explicit or inherited from `ENABLE_ENHANCED_SECURITY = YES`, has non-empty
  linker args and fails closed), `ENABLE_ENHANCED_SECURITY` and `CLANG_ENABLE_STACK_ZERO_INIT`
  (requiring strict `YES` or `NO` because Xcode interpolates the raw setting string directly into
  helper macro names rather than coercing lowercase, numeric, or empty tokens),
  `ENABLE_POINTER_AUTHENTICATION` (guarded fail-closed when effective `YES` on non-simulator
  platforms where Xcode adds `arm64e`, while iOS Simulator stays admitted with zero flag changes),
  `ENABLE_CPLUSPLUS_BOUNDS_SAFE_BUFFERS` (guarded fail-closed whenever explicitly set to anything
  other than strict `NO`, because Xcode emits `-Werror=unsafe-buffer-usage`),
  `CLANG_MODULES_AUTOLINK`, `CLANG_OMIT_FRAME_POINTERS`, `GCC_CHAR_IS_UNSIGNED_CHAR`,
  `GCC_ENABLE_ASM_KEYWORD`, `GCC_ENABLE_BUILTIN_FUNCTIONS`, `GCC_SHORT_ENUMS`,
  `CLANG_ENABLE_CPP_STATIC_DESTRUCTORS`, `GCC_REUSE_STRINGS`, `GCC_ENABLE_EXCEPTIONS` (emitted
  after `GCC_ENABLE_CPP_EXCEPTIONS` so `-fno-exceptions` precedes `-fexceptions` matching
  `Clang.xcspec`), `GCC_ENABLE_OBJC_EXCEPTIONS`, `CLANG_ENABLE_OBJC_ARC_EXCEPTIONS`,
  `GCC_UNROLL_LOOPS`, `GCC_FAST_MATH`, `GCC_SYMBOLS_PRIVATE_EXTERN`,
  `GCC_INLINES_ARE_PRIVATE_EXTERN`, and `GCC_THREADSAFE_STATICS`, ordered by spec declaration and
  hash-certified `AppearsAfter` edges and hashed into both `xcloom-direct-clang-v4` and
  `xcloom-perfile-c-base-v4` CAS keys. Admitted Swift Layer A flags
  (`direct_macos/swift_settings.rs`, wired into `direct_macos/action_plan/swift.rs` via
  `build_xcode_swift_base_flags_pure`, called by `swift_compile/prepare.rs` before
  `OTHER_SWIFT_FLAGS`) cover `SWIFT_CLANG_CXX_STANDARD_LIBRARY_HARDENING` (defaulting to
  `$(CLANG_CXX_STANDARD_LIBRARY_HARDENING)` with no `Condition`, emitting
  `-Xcc -D_LIBCPP_HARDENING_MODE=...` for both pure Swift and `objcxx` targets, preserved by
  `lower_swiftc_args_to_frontend_args`, and hashed into Swift whole-target and per-file CAS keys
  via `base_flags`) and `SWIFT_PACKAGE_NAME` (emitting `-package-name <name>` whenever non-empty
  and not overridden by `OTHER_SWIFT_FLAGS`, rejecting response-file `@` prefixes, path separators,
  and unresolved identifiers, and failing closed when combined with
  `BUILD_LIBRARY_FOR_DISTRIBUTION = YES` or `SWIFT_EMIT_MODULE_INTERFACE = YES` because
  `.package.swiftinterface` emission is not modeled yet).
  `GENERATE_PROFILING_CODE` is guarded under `Link` (`direct_macos/link_settings.rs`): `NO` and
  unset are accepted with zero linker flags, while `YES` or invalid values fail closed. Explicit
  empty `""` on default-`YES` booleans or non-empty-default enumerations
  and strings fails closed so evaluated `$(inherited)` cannot silently diverge from Xcode's
  empty-value semantics. Admitted AssetCatalog
  options (`direct_macos/actool_settings.rs`) cover
  `ASSETCATALOG_COMPILER_STANDALONE_ICON_BEHAVIOR` (`default`, `all`, `none`, inheriting
  `DarwinProductTypes.xcspec` defaults such as `none` for App Clips and `all` for app extensions,
  failing closed when an evaluated empty `""` / `$(inherited)` value conflicts with a non-default
  product-type default, emitting `--standalone-icon-behavior`, and delegating catalogs containing
  app icon sets to Apple `actool`), `ASSETCATALOG_OTHER_FLAGS` (split via shell-word expansion,
  requiring `--[a-z0-9][a-z0-9-]*` flag syntax, rejecting bare `-` / `--`, dangling value flags,
  positional arguments after non-value flags, response files, unresolved macros, case-insensitive
  external paths/extensions, and a strict engine-owned/printing/daemon-IPC flag denylist covering
  runner-controlled flags such as `--compile`, `--car-filename`, `--output-partial-info-plist`,
  `--output-format`, `--errors`, `--warnings`, `--notices`, `--app-icon`, `--accent-color`,
  `--widget-background-color`, `--platform`, `--minimum-deployment-target`, `--target-device`,
  `--include-language`, `--enable-on-demand-resources`, `--asset-pack-output-specifications`,
  `--output-info-plist`, `--generate-swift-asset-symbols`, `--generate-objc-asset-symbols`,
  `--dump-assets`, `--print-asset-tag-combinations`, `--print-diagnostic-categories`, `--quit`,
  and shared-memory/IPC options), `ASSETCATALOG_LIGHTWEIGHT_ASSET_RUNTIME_MODE`,
  `ASSETCATALOG_COMPILER_SKIP_APP_STORE_DEPLOYMENT`, and
  `ASSETCATALOG_COMPILER_INCLUDE_INFOPLIST_LOCALIZATIONS`. Any non-empty extra `actool` flag
  delegates catalog compilation to Apple `actool` (skipping `xcloom-car`) and enters the
  `xcloom-direct-actool-v8` CAS key (`keys.rs`) and `xcloom-direct-res-bundle-v5` resource stage
  fingerprint (`bundle/staging.rs`). Metal compiler pure-flag options
  (`direct_macos/metal_settings.rs`) remain hash-certified in `tool_options.rs`, parity-checked
  against live `MetalCompiler.xcspec` in `rule_eval` tests, and hashed into
  `xcloom-direct-metal-v4`.

- **On-Demand Resources and synchronized-folder exceptions (`[on-demand-resources]`,
  `[synchronized-group-exception]`, `direct_macos/actool_settings.rs`,
  `pbxproj_build/plan/build_phases.rs`, `pbxproj_build/plan/sync_folder.rs`,
  `xcodegen/sources.rs`)**: on-demand resource build settings
  (`ASSETCATALOG_COMPILER_ENABLE_ON_DEMAND_RESOURCES`, `ENABLE_ON_DEMAND_RESOURCES` including the
  iOS application product-type default `$(__IS_NOT_MACOS)`,
  `ON_DEMAND_RESOURCES_INITIAL_INSTALL_TAGS`, and `ON_DEMAND_RESOURCES_PREFETCH_ORDER`), bounded
  non-symlink scans of `.xcassets` and `.spriteatlas` `Contents.json` files (matched
  case-insensitively) for `on-demand-resource-tags`, non-empty `ASSET_TAGS` on target
  `PBXBuildFile` entries (or XcodeGen `resourceTags`), and Xcode 16+ synchronized-folder
  `assetTagsByRelativePath` entries inside `PBXFileSystemSynchronizedBuildFileExceptionSet`
  (including Xcode `"/Localized: "` and `"/Localized/"` reference IDs, unmatched non-excluded
  keys, and non-dictionary values, while respecting `membershipExceptions` and target association)
  fail closed with `[on-demand-resources]` whenever ODR is enabled for the target and platform.
  Unmodeled synchronized-folder exception fields (`platformFiltersByRelativePath`,
  `attributesByRelativePath`, and unrecognized reference-ID `membershipExceptions`) fail closed
  with `[synchronized-group-exception]` for the active target, while `/Localized/` and
  `/Localized: ` `membershipExceptions` resolve matching `<lang>.lproj/<leaf>` entries for both
  owned exclusions and inverse inclusions.

- **SwiftPM Interface Builder compilation (`direct_macos/resources/`,
  `direct_macos/spm_target/resources.rs`, `direct_macos/spm_tests_build.rs`,
  `spm_graph/sources.rs`)**: processed `.xib` and `.storyboard` files inside SwiftPM library,
  executable, and standalone `.testTarget` targets (both unlocalized and `.lproj` localized,
  including implicit sibling resources under explicit `sources:` for packages declaring Swift
  tools-version `>= 5.3` per SE-0271, while pre-5.3 packages skip implicit resource discovery
  matching SwiftPM) are compiled via the canonical
  CAS-cached `ibtool` pipeline into `<Package>_<Target>.bundle` using `--module <Package>_<Target>`
  (matching Xcode's generated resource-bundle target name without C99 hyphen conversion), while
  `.copy(...)` entries stay verbatim and `exclude:` paths are omitted. The `ibtool` CAS key
  includes the relative path, `.lproj` locale, module name, platform, deployment target, Xcode
  product build, target device families, and input content hash. When `ibtool` is unavailable in
  the active toolchain on macOS, SwiftPM IB compilation returns an `[interface-builder]` error
  during `xcloom build` and falls back to `xcodebuild` during `xcloom test` (Linux cross-compile
  targets likewise report `[interface-builder]`); non-zero `ibtool` exits, duplicate flattened
  bundle destinations, and escaping symlinks return build errors.

- **Unmodeled XcodeGen spec features (`[xcodegen-spec]`, `xcodegen.rs`,
  `xcodegen/spec_guard.rs`)**: `project.yml` files using unexpanded `include:`, `schemeTemplates:`,
  `targetTemplates:`, target `templates:`, `options.preGenCommand`/`postGenCommand`,
  `options.fileTypes`, unknown or unmodeled `options:` (while admitting boolean/null
  `options.useTabs` and positive numeric or non-empty string `options.xcodeVersion` and
  `options.minimumXcodeGenVersion`), target properties, or target `dependencies:` keys (captured
  via `#[serde(flatten)]`, with target and dependency keys scoped to active targets), or
  active-scheme
  actions, sanitizers, coverage, test plans, or selection flags scoped to the requested scheme and
  `SchemeUse` fail closed to `xcodebuild`. Zero-trust PR auditing also rejects deprecated
  `prebuildScripts`/`postbuildScripts` aliases, `legacy` targets, and
  `aggregateTargets.<name>.buildScripts`.

- **Simulator signing** (`[simulator-signature-entitlement]`). Xcode places
  `com.apple.security.hardened-process` and
  `com.apple.security.hardened-process.checked-allocations` in the simulator
  code signature even when their value is false. A Mach-O entitlement section
  alone cannot preserve that signature. If an iOS app or extension declares
  either key, `auto` uses xcodebuild for the whole build. Forced Direct fails.
  The same rule applies when the declared file is missing or fails to parse.
  XcodeGen can supply the properties inline before generating the file.
  The simulator uses the resolved `DEVELOPMENT_TEAM` build setting for
  `$(TeamIdentifierPrefix)`. If the setting is empty, this prefix stays
  empty even when the project records a team in `TargetAttributes`.
  The application identifier still uses the simulator signing team.

- **Xcode specification drift (`[xcode-spec-drift]`, `product_spec/live.rs`)**: which compiler,
  linker, asset-catalog and Metal settings a target may set comes from a table generated from one
  Xcode build (`tool_options.rs`, `TOOL_OPTIONS_XCODE_BUILD`). The build, the test build and both
  preflights read, for the developer directory the build uses, every copy of the 15 guarded
  `.xcspec` files: 7 core tool specs (`Swift.xcspec`, `Clang.xcspec`, `Ld.xcspec`,
  `Libtool.xcspec`, `AssetCatalogCompiler.xcspec`, `MetalCompiler.xcspec`, `MetalLinker.xcspec`),
  5 domain-extension specs (`watchOSShared.xcspec`, `tvOSShared.xcspec`, `xrOSShared.xcspec`,
  `Embedded-Simulator.xcspec`, `DarwinLibtool.xcspec`), and 3 external default-provider specs
  (`CoreBuildSystem.xcspec`, `NativeBuildSystem.xcspec`, `CopyPNGFile.xcspec`) in the active
  Xcode's `SwiftBuild.framework` (including its split Universal, Apple platform, and `SWBCore`
  sets, failing closed if a split set is incomplete) and `XCBuild.framework`. Every option that
  sets command-line flags or tool environment variables (`CommandLineArgs`, `CommandLineFlag`,
  `CommandLinePrefixFlag`, `AdditionalLinkerArgs`, `SetValueInEnvironmentVariable`, directly or
  inside `Values`) is compared by name, tool, default value and a canonical SHA-256 hash of its
  semantic rule closure (flag names, arguments, conditions, value mappings, architectures, file
  types, `AppearsAfter` ordering constraints, `Type`, environment bindings, enclosing spec-block
  `Identifier` and `_Domain`, and the transitive closure of referenced helper options and external
  defaults declared across all 15 guarded specifications, including `$(PREFIX_$(VAR))` derived
  families, with cosmetic Build Settings UI metadata such as `DisplayName`, `Description` and
  `Category` excluded; absolute `spec_order` is intentionally excluded from `rule_hash` so
  inserting an unrelated option in a future Xcode release does not drift downstream options, while
  relative order across certified Layer A option groups is verified explicitly on reload and during
  evaluation). The compiled static table (`tool_options.rs`) stores only certified 16-hex rule
  hashes (no embedded Apple prose), while parsed semantic rule bodies (including
  `CommandLineArgs`, `CommandLineFlag`, `CommandLinePrefixFlag`, `CommandLineCondition`,
  `AdditionalLinkerArgs`, `AppearsAfter`, `spec_order`, and `Type`) and spec-block headers for
  every distinct scanned specification set are cached locally with the comparison in
  `<cache_dir>/xcspec-guard-v6/`, keyed by the xcloom version, a hash of the table, the developer
  directory, the Xcode build and the modification time of its `version.plist`. On every reload
  from disk (read through `read_bounded_regular_bytes`, capped at `32 MiB`), the loader recomputes
  every cached option's SHA-256 rule hash and every spec-block header hash across all stored
  specification sets, checks exact equality against `TOOL_OPTIONS`, `TOOL_SPEC_BLOCKS`,
  `comparison.drift`, and `comparison.spec_block_drift`, and verifies canonical relative
  `spec_order` across certified Layer A option groups (rejecting swapped or colliding orders); any
  mismatch or tampering discards the cache entry and re-parses from the active Xcode
  specifications, and `CertifiedRuleSet` admits only zero-drift options whose recomputed hash
  matches the compiled-in static hash (scoped per normalized `developer_dir` and `version.plist`
  modification time and threaded from `--developer-dir` / `tc.developer_dir` so switching Xcode or
  hitting `Unreadable` never serves stale rules). Every compiler, linker
  and tool specification block header (`TOOL_SPEC_BLOCKS`: `CommandLine`, `ExecPath`,
  `SourceFileOption`, `OverridingProperties`, `EnvironmentVariables` and referenced header helpers
  across the 15 guarded specifications, with UI display text excluded) is also hashed and compared.
  Defaults defined outside these 15 files (such as platform `Info.plist` `DefaultBuildProperties`
  outside `product_spec/snapshot.rs`) are outside this comparison.
  A target that sets an option is reached when the active Xcode added it (whatever the value, that
  Xcode's literal default included), dropped it, moved it to another tool, changed its rule-closure
  hash, or, for an option the engine does not model, when the value is the table's default but not
  the active Xcode's, or the active Xcode's default is an expression. A target that leaves an
  option unset gets the active Xcode's default, so a changed default, a moved option, a changed
  rule-closure hash, a changed spec-block template header, or an added or dropped option with a
  non-empty default is one project-level input: on an Xcode build whose specifications differ that
  way, the whole build uses `xcodebuild`. Settings registered as having no product effect
  (warnings, analyzer, diagnostic output) are skipped. An Xcode whose specifications or
  `version.plist` cannot be read (a malformed or missing `version.plist` in an `.app`'s
  `Contents/`, a directory under `SwiftBuild.framework` or `XCBuild.framework` that cannot be
  listed, or an incomplete split plugin set) fails every build closed and is read again on the next
  one.
- **Scheme actions (`[scheme-action]`, `xcscheme/guard.rs`, `bundle/scheme_actions.rs`)**:
  `BuildAction` `ShellScriptAction` `<PreActions>` and `<PostActions>` run natively on trusted
  builds (`allow_run_scripts == true`) and fail closed on untrusted builds (`--untrusted-pr` or
  `allow_run_scripts == false`). Non-`ShellScriptAction` execution actions (including
  `SendEmailAction`, which fails closed in both trusted and untrusted Build/Archive modes),
  `ArchiveAction` actions (archive), and `TestAction`
  actions (test) fail closed; Launch action actions are not run by `xcodebuild`. A scheme file the
  guard cannot use is reported the same way, since the part
  it could not read can hold actions: malformed XML, malformed or duplicate XML attributes on an
  element, an element left open at the end, a root other than `<Scheme>`, a second `<BuildAction>`
  or `<TestAction>`, a symbolic link or other non-regular file, a file over 2 MiB, or one that
  resolves outside the project's confinement root. A scheme name that is `.` or `..`, or contains
  `/`, `\` or a NUL character, names no shared scheme file.
  Every `.xcscheme` reader across the repository (`xcloom-direct`, `xcloom-worker` scheme discovery
  and zero-trust scanning, `xcloom-cli` project detection, `xcloom-frameworks` detection, and
  `xcloom-sim` runner hashing) goes through the same bounded non-symlink regular-file reader
  (`xcloom_core::fs_safe::read_bounded_regular_bytes`, exported for schemes as
  `xcloom_direct::xcscheme::read_scheme_file`). Inside an `.xcworkspace`, a scheme entry that
  reader refuses still resolves, so the guard reports it instead of the lookup moving on to a
  member project's scheme of the same name. The `contents.xcworkspacedata` (4 MiB), `.xcconfig`
  (4 MiB), `project.yml` (2 MiB), and `project.pbxproj` (64 MiB) readers in `xcloom-direct`
  (`xcworkspace`, `xcconfig`, `xcodegen`, `xcscheme`, `bsp`, `pbxproj_build`) and `xcloom-worker`
  (`zero_trust`, `scheme_discovery`) enforce the same `read_bounded_regular_bytes` contract (no
  leaf symlinks; non-regular files and FIFOs fail closed).
- **Incompatible `.xcframework` slices (`xcframework.rs`, `direct_macos/preflight/`, `spm_graph/resolve/`)**:
  every `.xcframework` linked directly by a reachable target or by a reachable SwiftPM binary
  target has its `Info.plist` read through `read_bounded_regular_bytes` (2 MiB cap, confined to
  the `.xcframework` root; symlinks, FIFOs, and non-regular files fail closed) and checked for a
  slice matching `(platform, arch)` during both build and test preflight. Platform-filtered
  `PBXBuildFile` entries (`platformFilters = (macos,)`) and SwiftPM `.when(platforms:)` conditions
  that exclude the active platform are skipped; in the structural fallback manifest parser where
  `Package.traits` defaults are unavailable, `.when(traits:)` conditions fail closed and keep the
  dependency active. When no compatible slice exists, `--engine auto` falls back to `xcodebuild`
  (recorded under telemetry code `xcframework_slice_unavailable`), and `--engine direct` fails
  closed with `DirectUnsupportedError`.
- **Scheme build settings (`[scheme-build-setting]`, `xcscheme/guard.rs`)**: a `<BuildAction>`
  setting `buildImplicitDependencies="NO"` (or any explicit value other than `YES`) on build,
  archive, and test runs, since the Direct engine always resolves target dependencies from the
  project graph, and `<LaunchAction>` sanitizer attributes (`enableAddressSanitizer`,
  `enableASanStackUseAfterReturn`, `enableMemoryTaggingAddressSanitizer`, `enableThreadSanitizer`,
  `enableUBSanitizer`) set to anything other than `NO` on `xcloom build` (since `xcodebuild build`
  links the sanitizer runtime from `<LaunchAction>`).
- **Test plans, test selection, test environment, and test options (`[test-plan]`, `[test-selection]`,
  `[test-environment]`, `[test-option]`)**, on `xcloom test`: single-configuration confined
  `.xctestplan` files, `<SkippedTests>` and `useTestSelectionWhitelist="YES"` `<SelectedTests>`
  (both `.xcscheme` inline lists and `.xctestplan` array or `{"suites": [...]}` forms), and
  `TestAction`/`LaunchAction` environment variables and launch arguments (with safe build-setting
  macro expansion from `targetForVariableExpansion` or `<MacroExpansion>`, never reading ambient
  host environment variables) are executed natively by the Direct engine. When a shared scheme
  enables no tests or names a test target that Direct cannot resolve, `--engine auto` lets Xcode
  interpret the scheme. A product name alone cannot identify a test target after the original
  target was deleted. Xcode resolves those aliases. A shared scheme with all tests disabled
  also suppresses UI host preinstallation. Projects without a shared scheme retain implicit
  target discovery. An explicit empty XcodeGen test target list cannot authorize a Direct run.
  Features outside that
  modeled subset fail closed: multi-configuration `.xctestplan` fan-out, missing/malformed/escaping
  or oversized (`MAX_XCTESTPLAN_BYTES`) `.xctestplan` files, non-`.xcodeproj` SwiftPM targets referenced inside an
  `.xctestplan`, unresolved `$(VAR)`/`${VAR}` macros, unbalanced quoting or NUL bytes in launch
  arguments/env values, harness-reserved env variables (`DYLD_*`, `XCLOOM_*`, `SIMCTL_CHILD_*`,
  `SWIFT_TESTING_ENABLED`, `XCTestConfigurationFilePath`, `XCTestBundlePath`,
  `XCTestSessionIdentifier`, `XCInjectBundleInto`), schemes that omit
  `shouldUseLaunchSchemeArgsEnv` while defining env/args, and any `<TestAction>` or non-skipped
  `<TestableReference>` attribute or child element outside the explicit allowlist. The `<TestAction>`
  allowlist admits IDE metadata (`buildConfiguration`, `selectedDebuggerIdentifier`,
  `selectedLauncherIdentifier`, `shouldUseLaunchSchemeArgsEnv`, `shouldAutocreateTestPlan`),
  runtime-diagnostic logging toggles that accept `YES` or `NO` without changing test pass/fail
  (`disableMainThreadChecker`, `disablePerformanceAntipatternChecker`,
  `enableThreadPerformanceChecker`), explicit off-flags (`codeCoverageEnabled="NO"`,
  `onlyGenerateCoverageForSpecifiedTargets="NO"`, sanitizer `"NO"` flags,
  `useCustomWorkingDirectory="NO"`, empty `language` / `region`), and modeled containers
  (`Testables`, `MacroExpansion`, `StoreKitConfigurationFileReference`, `TestPlans`, `PreActions`,
  `PostActions`, `CommandLineArguments`, `EnvironmentVariables`, and empty or explicitly disabled
  `<AdditionalOptions>`). `StoreKitConfigurationFileReference` is applied only for `ios-simulator`
  tests when it resolves to a confined regular `.storekit` file; macOS test runs and unresolvable
  StoreKit references fail closed as `[test-option]`. Sanitizers (`enableAddressSanitizer`,
  `enableASanStackUseAfterReturn`, `enableMemoryTaggingAddressSanitizer`, `enableThreadSanitizer`,
  `enableUBSanitizer`), code coverage (`codeCoverageEnabled="YES"`,
  `onlyGenerateCoverageForSpecifiedTargets="YES"`, `<CodeCoverageTargets>`, `.xctestplan`
  `codeCoverage`), locale or region overrides (`language`, `region`), test timeouts/repetitions,
  random test ordering, GPU validation, attachment lifetimes (`systemAttachmentLifetime`,
  `userAttachmentLifetime`), enabled `<AdditionalOption>` entries, `<LocationScenarioReference>`,
  non-allowlisted or non-`YES`/`NO` `<TestableReference>` attributes (`testExecutionOrdering`,
  `skipped="1"`, `useTestSelectionWhitelist="1"`), and any unrecognized attribute or element fail
  closed as `[test-plan]` or `[test-option]`. XcodeGen `project.yml` schemes are checked by the
  XcodeGen spec guard.

A direct build receipt (the record that lets an unchanged rebuild skip all work) lists the scheme
file the guard read, or the shared scheme path that did not exist, so editing or adding the scheme
runs the guard again. Its key includes whether the run was a build or an archive.

Direct checks local file identity, size, modification time, Unix change time and mode before
reusing a receipt or a stored digest. An in-place edit that restores the old modification time
can still change the change time. Recent files retain the two-second content check across
builds. The local digest index is rebuilt when its format changes. Worktree-specific metadata
stays out of portable content keys. When a linked executable loses its execute bits, Direct
restores it from the link cache or links it again.

### Phase Timings, Always-Run Scripts, and Build Receipt Skip Reasons

Local Direct Engine JSON reports (`build --local --json`, `archive --local --engine direct`)
break wall-clock build time (`total_seconds`) into non-overlapping additive millisecond fields in
`phase_timings_ms`:

- `plan_ms`: toolchain probe, project and SwiftPM graph load, preflight checks, signing plan, and
  per-target compile input setup.
- `spm_ms`, `scripts_ms`, `assets_ms`, and `compile_ms`: SwiftPM targets, shell script phases and
  custom build rules, asset catalog and resource compilation, and Xcode Swift/C compilation
  (including embedded watchOS companion builds). Work that overlaps inside the unified Phase-2 DAG
  is split across active buckets with an exact integer sweep-line allocator so parallel phases are
  not double-counted.
- `link_ms`, `bundle_sign_ms`, and `dsym_ms`: linking, bundle assembly and code signing, and
  non-overlapped `dsymutil` wait time.
- `finalize_ms`, `receipt_ms`, `pipeline_ms`, and `unattributed_ms`: post-build finalization (hot
  index write, background CAS join, stat-cache save), top-level receipt validation and persistence,
  worker pipeline overhead outside `build_macos_direct`, and any remaining wall-clock gap. Remote
  cache transfers and archive export (`remote_cas_pull_ms`, `remote_cas_push_ms` plus non-overlapped
  `remote_cas_push_wait_ms` when a push ran, `stage_hydrate_ms`, `host_outbox_ms`, and
  `export_seconds`) stay in their top-level report fields rather than `phase_timings_ms`; only the
  non-overlapped portions executed within the build wall clock are subtracted when computing
  `pipeline_ms` and `unattributed_ms`.

Direct build and archive reports set `receipt_hit` to `true` when validation reuses the
existing product. The report keeps its compiler diagnostics. No action cache lookup occurs, so
`cas_hits`, `cas_misses`, cached target counts and saved compile time are zero, and
`cache_hit_rate` is `null`. Count receipt hits separately when aggregating builds. A missing
`receipt_hit` in an older report means the result is unknown.

When one or more uncacheable or `alwaysOutOfDate` `PBXShellScriptBuildPhase` entries run during a
build, the report includes `always_run_scripts` (`count`, `total_ms`, `names`, and per-phase
records with `target`, `name`, `stage`, `duration_ms`, and `memo_hit`). When an Xcode project or
workspace build finishes without writing a top-level build receipt, the report includes
`receipt_skip_reason` (a canonical `snake_case` code owned by `receipt.rs`, such as
`scripts_not_memoizable`, `receipt_disabled`, or `input_mtime_after_build_start`) and, when a
specific input or output file caused the skip, a scrubbed relative `receipt_skip_path`. Standalone
`Package.swift` builds do not persist top-level Xcode build receipts, so `receipt_skip_reason` is
omitted there, as it is whenever a receipt is saved or served from cache.

### Fallbacks Inside a Direct Build (`fallbacks`)

A build that stays on the Direct Engine can still build some targets a slower way. The JSON of a
local build that ran on the Direct Engine (`build --local --json`, `archive --local --engine
direct`) lists each one in `fallbacks`, which is always present there and empty when nothing fell
back; a build that went to `xcodebuild` reports `engine_fallback_reason` instead:

```json
"fallbacks": [
  {"target": "AppMacros", "category": "host_macro",
   "reason": "built with `swift build`: the macro uses a build tool plugin"},
  {"target": "LegacyKit", "category": "delegated_target",
   "reason": "built with xcodebuild: [build-rule] Sources/Grammar.y"}
]
```

| `category` | Meaning |
| --- | --- |
| `explicit_modules` | A Swift target compiled with the implicit module cache after explicit-module planning failed (only with `XCLOOM_DIRECT_EXPLICIT_MODULES=1`). |
| `host_macro` | A SwiftPM macro built with `swift build` instead of the direct host compiler: a build tool plugin, resources or Core Data models in its closure, a dependency edge the macOS host build resolves differently from the app platform's graph (a `.when(platforms: [.macOS])` or `.when(configuration: .debug)` edge in an iOS or Release build, a `.when(platforms: [.iOS])` or `.when(configuration: .release)` edge the host build leaves out, or a product the graph does not resolve), a failed host toolchain probe, a failed direct compile, or `XCLOOM_DIRECT_HOST_MACROS=0`. |
| `delegated_target` | A dependency target built by `xcodebuild` (Layer 2 above). |

The human summary prints one `fallback (<category>) <target>: <reason>` line per entry. The list
describes what this run did, so a build served whole from its receipt reports none. The same
events add one code per category (`explicit_modules_fallback`, `host_macro_fallback`,
`delegated_target_fallback`) to `perf_audit.fallbacks`; target names and reasons stay out of
`perf_audit`, which leaves the machine for the control plane and observability storage. On a
remote build the cluster merges the worker's record and keeps these codes, and the control plane
receives them in `silly_fallbacks` with the other slow-path codes. They count there on purpose:
a delegated target or a macro built with `swift build` is a slower path the Direct Engine should
cover, so `scripts/bench/cloud-ebba-canary.py --require-zero-silly-fallbacks` fails on such a
build.

### Script Phases, App Intents, Release Archives, Tests, and Physical Device Signing

Trusted local builds execute `PBXShellScriptBuildPhase` entries (and XcodeGen `preBuildScripts`,
`postCompileScripts`, and `postBuildScripts`) across the main app, `.appex` extensions, frameworks,
static/dynamic libraries, and watchOS companion targets in their `pbxproj` phase order relative to
`Sources` and `Frameworks`. Script phases receive `SCRIPT_INPUT_FILE_0..N`,
`SCRIPT_OUTPUT_FILE_0..N`, `DERIVED_FILE_DIR`, `EXECUTABLE_PATH`, `WORKSPACE_PATH`, `WORKSPACE_DIR`,
and platform-accurate `UNLOCALIZED_RESOURCES_FOLDER_PATH` (`Contents/Resources` on macOS bundles),
split `shellPath` values carrying leading flags (such as `/bin/sh -e`) when the path is not an
existing file relative to `SRCROOT`, and run the phase body from a temporary script file under
`TARGET_TEMP_DIR` so both POSIX shells and non-POSIX interpreters (`/usr/bin/ruby`, `/usr/bin/perl`,
`/usr/bin/env python3`) execute without inline `-c` restrictions. Script execution is cached only
when `outputPaths` (or `outputFileListPaths`) are non-empty and dependency analysis is enabled
(`alwaysOutOfDate != 1`); scripts with empty outputs re-run on every build.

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
- Compiles embedded watchOS companion applications (`Watch/*.app`), watchOS static libraries
  (linked into the companion executable/framework), watchOS dynamic libraries
  (`Watch/*.app/Frameworks/lib*.dylib`), watchOS dynamic frameworks
  (`Watch/*.app/Frameworks/*.framework`), and Watch app extensions
  (`Watch/*.app/PlugIns/*.appex`) against `WatchOS.sdk` for both `arm64` and `arm64_32` (or
  `WatchSimulator.sdk` on simulator builds), combines slices with CAS-cached `lipo -create`,
  overlaps Watch compilation concurrently with iOS SwiftPM compilation, embeds Watch provisioning
  profiles and entitlements, and seals the Watch bundle tree.
- Generates `.dSYM` bundles in parallel via `dsymutil` (cached in CAS by unstripped Mach-O SHA-256)
  for the main `.app` executable, every embedded `.appex`, dynamic `.framework`, and universal
  watchOS companion binary (disambiguating colliding watchOS companion bundle names with a
  `-watchos` suffix, e.g. `Shared-watchos.framework.dSYM`, while preserving the DWARF executable
  name and UUIDs), then honors `STRIP_INSTALLED_PRODUCT` by running `strip -S -x` on copied bundle
  executables before code signing.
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
- For iOS Simulator tests, `auto` delegates to `xcodebuild` when a dynamic SwiftPM
  framework or a target folded into it imports `XCTest` or `Testing`. The framework
  link needs developer libraries that Direct supplies only to the test bundle.
  This includes imports guarded by `canImport`. Static libraries linked into the test
  bundle do not require this fallback.
- For test dependencies, `-enable-testing` also applies to checked-out Swift packages so
  `@testable import` works across package boundaries. The default is on in Debug and off
  in Release. Explicit `SWIFT_ENABLE_TESTABILITY` takes precedence over `ENABLE_TESTABILITY`.
  A test host applies the same setting to its embedded frameworks as the test bundle.
  Ordinary app builds keep this flag local to the project's own packages.
- Resolves `TEST_HOST` host apps in multiplatform projects with shared `PRODUCT_NAME` values
  (such as macOS and iOS apps that both emit `<App>.app`) in four steps: `TargetAttributes`
  `TestTargetID` (namespaced across `.xcworkspace` and subproject merges, dropping stale IDs),
  explicit `PBXTargetDependency`, declared target platform families (`SUPPORTED_PLATFORMS` /
  `SDKROOT`), and `TEST_HOST` bundle layout (`.app/Contents/MacOS/` vs flat `.app/<exec>`,
  ignoring unexpanded `$(...)` segments). Test preflight rejects a host app that does not support
  the active platform so `--engine auto` falls back cleanly.
- Inherits `header_search_dirs` from a `TEST_HOST` app that declares a bridging header or
  modulemap (remapping safe `/usr/include/...` entries into the active SDK root) so Swift 6
  Release `@testable import` finds headers imported by the host app's bridging header.
- Classifies pre-build direct-test failures strictly by typed `DirectUnsupportedError` downcast
  rather than diagnostic text matching: trusted `xcloom test --engine auto` runs fall back to
  `xcodebuild` (or `swift test` for macOS standalone `Package.swift`) with `engine_fallback_reason`
  when `DirectUnsupportedError` is returned before simulator lease or execution; `--engine direct`,
  `--untrusted-pr`, and ordinary Swift/Clang compiler failures never fall back.
- Runs macOS `.xctest` bundles directly through Xcode's `Agents/xctest` (or host-app injection
  via `libXCTestBundleInject.dylib`), and on iOS Simulator boots an available simulator when no
  booted simulator is provided (through `XCLOOM_SIM_BOOT_CMD` or a `sim-boot` queue on `PATH` when
  one is set up, otherwise `xcrun simctl boot`), executes unhosted bundles via
  `xcrun simctl spawn <udid> .../Agents/xctest` and hosted (`TEST_HOST`) bundles via
  `xcrun simctl launch --console --terminate-running-process <udid> <host_bundle_id>` with
  `DYLD_INSERT_LIBRARIES` and structured status-file capture (`host_launch: "launch"`), returns
  structured JSON (`passed`, `failed`, `executed`, `duration_seconds`, `engine: "direct"`,
  `host_launch`, `failures`), and shuts down any simulator it booted before exiting.
  Hosted XCTest starts on the main run loop after the launch callback returns.
  This leaves the main dispatch queue free to deliver callbacks while XCTest waits.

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

### 2. Explicit Module Builds and Scan-Graph Cache (`explicit_modules/`, `explicit_scan_cache.rs`)

Explicit modules are experimental and off by default: builds use the shared implicit module cache
with async SDK `.pcm` prewarming, because per-target `-scan-dependencies` and per-module
`-emit-pcm` subprocesses cost more than they save on large multi-target projects, and Xcode 26/27
SDKs hit an `os_object` explicit-PCM regression. `XCLOOM_DIRECT_EXPLICIT_MODULES=1` turns them on;
a target whose explicit-module planning fails compiles with the implicit cache and gets an
`explicit_modules` entry in `fallbacks`. When on, the engine replaces implicit module discovery
with explicit content-addressed module graphs:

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

### 3. Per-File `.o` CAS, Swift ABI Boundary Pruning, and Mergeable Linking (`perfile_cas/`, `swift_abi.rs`, `link.rs`)

- **C / ObjC / C++ per-file `.o` CAS (`perfile_cas/`, `depcache.rs`)**: consumes `clang -MD -MF`
  dependency files normalized with worktree-independent tokens (`@src/`, `@repo/`, `@direct-build/`,
  `@cas/`, `@spm-checkouts/`, `@spm-artifacts/`), including Swift-generated `<Module>-Swift.h`
  headers and normalized search-dir order. Editing an unrelated header leaves unaffected translation
  units cached across worktrees, while editing an included header or referenced Swift API forces a
  recompile.
- **Two-tier Swift per-file `.o` CAS (`perfile_cas/`, `spm_target/swift_two_pass.rs`)**: enabled
  by default (opt out via `XCLOOM_DIRECT_PERFILE_CAS=off`) and keyed on normalized flags, source
  digest, `.d` external header/modulemap deps, and intra-module declarations. Local SwiftPM
  per-file `.o` keys (`xcloom-spm-pf-env-v5`) also hash `enable_spm_hot_ready`,
  `uses_testing_frameworks`, `is_executable_with_main_swift`, normalized header search dirs, and
  domain-separated `swift_flags`/`swift_xcc_flags`, and include materialized VFS shadow paths in
  `own_swift_files` so hot-ready, testing, executable, and `-vfsoverlay` variants never collide in
  per-file CAS:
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
   Swift inputs. A cached Swift object can still carry the source directory of the
   worktree that compiled it. In a Debug executable, `xcrun nm -ap` shows these
   directories in the `SO` records. When checking a source location in LLDB, verify
   that it belongs to the revision under test. Match a dSYM to the executable by UUID.
2. **Full-action CAS with APFS `clonefile(2)`**:
   - Resource compilers (`actool`, `ibtool`, `metal`, `momc`, `mapc`, `intentbuilderc`, `coremlc`,
     `scntool`, `xcstringstool`), `lipo -create`, and parallel `dsymutil` are cached per input
     digest and platform/SDK/Xcode build.
   - Full transitive SwiftPM graph (`spm_graph/`): resolves local and pre-seeded remote checkouts
     (`--cloned-source-packages-dir` / `XCLOOM_SPM_SOURCE_PACKAGES_DIR`), enumerates target
     sources and resources through one shared collector (`spm_graph/sources.rs`, excluding
     package-root `Package.swift` and `Package@*.swift` manifests when a target sets `path: "."`
     while keeping nested files of those names and enforcing package-root symlink confinement and
     cycle detection), compiles `.xcassets` in SwiftPM Swift targets with
     `actool --generate-swift-asset-symbols` and `--generate-swift-asset-symbol-extensions NO`,
     evaluates platform/configuration/trait conditions (SE-0450 `-D<Trait>` and `-package-name`),
     supports C/C++/ObjC/Assembly/system-library/binary `.xcframework` targets and cached SwiftPM
     `BuildToolPlugin` execution, infers cycle-free compile-only implicit sibling SwiftPM edges in
     Xcode project builds (`augment_implicit_sibling_spm_import_deps` in
     `direct_macos/spm_build/plan.rs`, stored separately in `FullSpmGraph.implicit_compile_deps` so
     they affect compile scheduling, deployment-target clamping, `-I` / modulemap / header search
     paths, explicit-module scanning, and CAS keys without ever altering link closures,
     `-force_load` ownership, XCFramework/linker-flag propagation, or resource-bundle embedding),
     and schedules targets on an event-driven 2-stage pipelined DAG with a 4-tier hybrid
     `CoreBudget` (`EmitModule` at Tier 0 on performance cores, Xcode `actool` and `.o` compiles
     overlapped with SwiftPM Stage-2 codegen, LPT `swift-frontend -c` batches, and batched
     C/C++/Assembly compiles on spare efficiency cores).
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
     and a two-second `mtime` re-hash guard in `StatHashCache`. Direct uses
     `-file-compilation-dir` for Swift to keep the Clang importer's module cache reusable.
     Imported `.swiftmodule` files and C modulemaps are materialized into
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
   - Persists `direct-build/hot-index.json` (schema v4, accepting v1..=v4 on load) recording per-file
     SHA-256 digests, explicit target kinds, linked Mach-O host image attribution for static
     libraries, static frameworks, and local SwiftPM modules, accepted multi-patch ABI overlays,
     `enable_testability`, `default_platform`, baseline bundle/executable paths, and
     content-addressed `inc-deps`/`inc-mm` search paths. `xcloom hot --local` (`--file` optional)
     compiles all dirty `.swift` files of a target into a content-hashed `patch-<sha12>.dylib`
     with `@rpath/patch-<sha12>.dylib` `install_name`, or returns `requires_full_rebuild: true`
     when indexed files are deleted, the baseline code image is missing, misattributed (`Mn`/`Mp`/`QOMQ`
     module presence check), or
     unverifiable, or the compiler-backed Mach-O ABI verifier (`hot_layout_binary.rs` +
     `hot_layout_opaque.rs` + `hot_layout_overlay.rs`) detects a stored-layout, type-kind swap
     (`struct`/`class`/`enum`/`protocol`), enum-case,
     `@objc enum`, `Tq` vtable/witness, `Mp` protocol descriptor (`AssociatedTypeNames` and
     inheritance requirements), generic-signature, conformance, or opaque-result change (including
     mutations to types or opaque declarations introduced by earlier accepted patches). When a Direct
     hot index covers an edited file in `xcloom dev` (matched against the running host's `LC_UUID`)
     or `xcloom canvas`, `build_direct_hot_dylib`
     runs first so the compiler + Mach-O verifier is authoritative; pre-compile CST routing in
     `xcloom-canvas` (fallback only) and `xcloom-branches` shares one fail-closed
     `tree-sitter-swift` CST helper in `xcloom-core::swift_syntax` rather than hand-rolled lexical
     layout extractors. A patch is compiled with
     `-enable-implicit-dynamic` only when the indexed baseline target's `base_flags` contain it,
     so `@objc` `Tq` vtable slots match the baseline. Baseline binary resolution for both ABI
     verification (`direct_macos/hot.rs`, failing closed when neither `app_bundle_path` nor
     `executable_path` resolves) and `.dev` code identity (`xcloom_core::macho::resolve_app_code_uuid`)
     uses one canonical `ObservedAppLayout` observer (`SingleBinary`, Xcode `<Exec>.debug.dylib`
     companion, and `XcloomTwoLayer` declared via `XCLoomCodeDylibRelPath`), failing closed when a
     linked companion or declared code dylib is missing, symlinked, or outside the bundle. Opt-in
     physical-device two-layer `.dev` (`direct_macos/two_layer.rs`, `DevLayout::SingleBinary` /
     `TwoLayerDevPolicy::Disabled` by default until physical-iPhone T3 verification completes;
     single engine switch via `MacosDirectBuildOptions::dev_layout = DevLayout::TwoLayer`, with
     `preview` wiring `resolve_dev_layout_from_env` for `XCLOOM_TWO_LAYER_DEV=1` and forwarding
     `--no-runtime`) splits eligible Debug `iphoneos` apps into a thin C launcher stub
     (`crates/xcloom-core/runtime/xcloom_two_layer_stub.c`, linking only `libobjc` and
     `CoreFoundation` with zero Gen-0 `LC_LOAD_DYLIB`) and `<App>.xcloom.dylib` at the `.app/`
     bundle root beside the thin stub (matching `<Exec>.debug.dylib` placement so
     `-rpath @loader_path/Frameworks` resolves embedded frameworks cleanly), linked with
     `-dynamiclib`, `-Wl,-install_name,@executable_path/<App>.xcloom.dylib`, and
     `-Wl,-alias,<entry_sym>,_xcloom_app_main`, preserving `.o` CAS sharing, preserving pure-Swift
     SPM `-force_load` archives, preserving `_xcloom_app_main` under `EXPORTED_SYMBOLS_FILE` /
     `-dead_strip` (stripping `-no_exported_symbols`), and partitioning executable-only flags
     (`-stack_size`, `-pagezero_size`, `-dyld_env`, `-pie`/`-no_pie`,
     `-sectcreate __TEXT __info_plist`) onto the stub. Static preconditions fail closed on
     non-device, Release, Archive, SanitizerCoverage `order-profile`, `--no-runtime`,
     `ENABLE_DEBUG_DYLIB=NO`, and linker response files (`@file`); code-dylib linking plus cached
     post-link Mach-O verification (requiring exported `_xcloom_app_main` and zero undefined
     `__mh_execute_header`/`__NSGetMachExecuteHeader`) provide the canonical compatibility verdict,
     falling back cleanly to a single executable and pruning any stale `<App>.xcloom.dylib` on
     failure. At launch, the thin stub queries the A2 unified Application Support generation store
     (`hot_agent_kernel_state.swift`), installs pre- and post-`dlopen` `objc_setHook_getImageName`
     hooks so `Bundle(for:)` resolves to `Bundle.main` for app Swift and Objective-C classes across
     Gen-0 and staged Gen-N while leaving system and third-party frameworks unchanged, falls back
     in-process to Gen-0 when `dlopen(staged)` fails before registering ObjC/Swift metadata, and
     persists rollback to Gen-0 before exiting via `_exit` if a loaded staged dylib lacks
     `_xcloom_app_main`. The binary ABI check also compares opaque
     result types: for every declaration the baseline can have replaced (its opaque type
     descriptor accessor is dynamically replaceable, `<decl>QOMk`, or its code or one of its
     accessors has a dynamic-replacement slot, `<decl>TX` or `<stem>vgTX`), the patch's opaque
     type descriptor (`<decl>QOMQ`) must list the same underlying type and witness tables. Callers
     in unchanged files read the opaque type's metadata through the baseline descriptor, which a
     patch does not rebind, so a changed underlying type (`some Equatable` going from an 8-byte to
     a 64-byte struct) would overflow the caller; such a patch returns `requires_full_rebuild`
     with `XCLOOM-HOT-ABI-CHANGED` naming the declaration. The slot rule covers `fileprivate` and
     `private` declarations: the Direct Engine's baseline gives them a non-external `TX` slot,
     which the rebinder rebinds, but no `QOMk`, and a closure the baseline created before the
     patch still sizes their result with the baseline descriptor. A descriptor that does not
     decode (an unknown kind, version or generic context flag, no substitutions) fails closed for
     a patch that touches its declaration. Under `-enable-implicit-dynamic` (and under Xcode's
     `SWIFT_ENABLE_OPAQUE_TYPE_ERASURE=YES` -> `-enable-experimental-feature OpaqueTypeErasure`),
     SwiftUI erases `some View` automatically across both deployment-target regimes: targets
     `< 26.0` erase to `AnyView`, and targets `>= 26.0` erase to `DebugReplaceableView`, while
     non-`@_typeEraser` opaque protocols (`some Equatable`) retain `QOMk`/`TX`/`QOMQ` metadata
     caught by `hot_layout_opaque.rs` (Swift 6.4.2 dual-deployment-target T1 drift guard:
     `crates/xcloom-direct/tests/direct_hot_opaque_oracle.rs`). Newly
     added `.swift` files in live sessions
     are registered in `hot-index.json` only after device confirmation (`defer_index_additions` +
     `commit_hot_index_additions`) so canceled or failed pushes never leave a file unpatched, while
     newly introduced ABI overlays persist monotonically at compile time so a follow-up patch built
     before confirmation cannot mutate a newly introduced type unchecked.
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

### 5. Affected Test Graph (`crates/xcloom-direct/src/affected.rs`)

When a changed project or a workspace member uses `project.xcproj`, the affected graph cannot enumerate the test targets. With changes in scope, `affected_tests.mode` is `all_tests` and `fallback_reason` identifies the format. Xcode uses the scheme and any explicit test filters. Without changes in scope, selection remains empty. Other graph errors still fail the request.

Use `xcloom test --affected-worktree` after editing. Git status supplies staged, unstaged and non-ignored untracked paths, including both ends of a rename. Entries marked assume-unchanged or skip-worktree are conservatively included. Adding a Git range takes the union before graph selection. An empty selection or disjoint filter produces no planned commands and fails an execution request. Use `--dry-run` to inspect a plan without running tests.

`xcloom test --affected <git-range>` maps repo-relative changed files through `.xcodeproj`,
`.xcworkspace`, `project.yml`, and local SwiftPM package dependency graphs (`compute_affected_test_targets`)
to select the minimal set of unit-test, UI-test (`com.apple.product-type.bundle.ui-testing`), and
SwiftPM `.testTarget` targets (`AffectedTestsMode::Selected`).

An explicit workspace or project scheme takes precedence. If neither defines the requested
scheme, selection checks the shared schemes of Swift packages listed in the workspace. A unique
match uses its default test plan or inline testables. Package plan paths are relative to the
package root. With duplicate package scheme names or no overlap with the graph, selection keeps
the graph candidates. In `all_tests` mode Xcode applies the scheme and any explicit filters.
The graph's candidate list does not establish which tests ran. For a workspace member's
shared Swift package scheme, automatic test execution goes to `xcodebuild`. Forced Direct
reports the unsupported input. A missing scheme still produces an input error.

Safety is fail-closed: modifying any global build definition (`project.pbxproj`, `Package.swift`,
`Package@swift-*.swift`, `Package.resolved`, `Podfile`, `Podfile.lock`, `Manifest.lock`,
`*.xcconfig`, `project.yml`, `contents.xcworkspacedata`, `*.xcscheme`) or any source, header, or
build-input file that cannot be attributed to a known target sets `AffectedTestsMode::AllTests`
with an explicit `fallback_reason` so CI never skips tests erroneously.

### 6. No-Op Build Receipt Persistence (`crates/xcloom-direct/src/direct_macos/receipt.rs`)

After a successful Direct Engine build, `maybe_save_direct_build_receipt` validates that every
tracked input, watched directory, and output bundle is stable before persisting the no-op receipt
(`XCLOOM_DIRECT_RECEIPT=0` disables receipt persistence). Any failed check deletes stale receipts
and, under `XCLOOM_DIRECT_PROFILE=1`, logs `[direct-profile] build_receipt save_skip reason=<reason>`
(with scrubbed relative `path=<rel>` for input-stamping skips and `output_file_missing`). All skip reasons are explicit:

| Skip reason | Meaning |
| --- | --- |
| `receipt_disabled` | `XCLOOM_DIRECT_RECEIPT=0`, `XCLOOM_DIRECT_NO_CACHE=1`, or `XCLOOM_NO_CACHE=1` disabled receipt saving. |
| `has_delegated` | One or more targets were delegated to `xcodebuild` via Layer 2 hybrid delegation. |
| `has_watch_companions` | Build included companion watchOS targets outside receipt tracking. |
| `mid_build_toctou` | `StatHashCache` observed a file mutation during the build. |
| `scripts_not_memoizable` | A target contains a non-memoizable Run Script phase. |
| `git_head_unavailable` | Memoizable script requires git state, but `HEAD`/branch could not be read. |
| `git_dirty_fp_unavailable` | Memoizable script requires git state, but worktree dirty fingerprint failed. |
| `cache_epoch_unavailable` | Cache epoch marker file under `cache_dir` could not be created or statted. |
| `scheme_file_unavailable` | The active `.xcscheme` file checked by the scheme guard disappeared, is no longer a regular file, or exceeds 2 MiB before receipt stamping, or a shared `.xcscheme` in `xcshareddata/xcschemes/` is non-regular or exceeds 2 MiB. |
| `guarded_path_non_file` | A guarded absent path (such as `Package.resolved`) is a directory or broken symlink. |
| `input_missing` | A tracked input file disappeared before receipt stamping (`path=<rel>`). |
| `input_mtime_after_build_start` | A tracked input file has `mtime >= build_start_time` (`path=<rel>`). |
| `input_changed_since_first_touch` | A touched input file's size, mtime, or inode changed since first hash (`path=<rel>`). |
| `input_hash_changed` | A recently modified touched input file's SHA-256 changed since first hash (`path=<rel>`). |
| `input_read_error` | Reading a tracked input file failed during receipt stamping (`path=<rel>`). |
| `watched_dir_missing` | A watched input directory disappeared before receipt stamping. |
| `app_swiftmodule_missing` | `emit_app_swiftmodule` was requested, but the `.swiftmodule` directory is absent. |
| `output_file_missing` | An expected output artifact could not be statted or hashed (`path=<rel>`). |
| `write_failed` | Serializing, writing, or atomically renaming the receipt JSON failed. |

### 7. Pure Action Builders, `SwiftSourceReader`, and Direct `cache-why` Attribution

The Clang compile, Swift compile (Xcode, SwiftPM, and single-file hot-patch), and Link action
families share pure zero-I/O flag, argv, cache-key, and breakdown builders under
`crates/xcloom-direct/src/direct_macos/action_plan.rs` and `action_plan/{swift,clang,link}.rs`:

- **Live pure builders and canonical `swiftc -> swift-frontend` lowering**: production builds call
  `build_clang_flags_pure` / `compute_clang_cache_key_pure` / `build_clang_single_file_argv_pure`,
  `build_xcode_swift_base_flags_pure` / `build_spm_swift_common_args_pure` /
  `build_swift_frontend_emit_module_args_pure` / `build_swift_driver_invocation_pure` /
  `build_hot_frontend_common_args_pure`, and `build_link_flags_and_key_flags_pure` /
  `build_link_clang_args_pure` / `compute_link_cache_key_pure` directly from pre-gathered host
  facts (`ToolchainFacts`, `FileExistenceFact`, `NormalizationRoots`). When
  `XCLOOM_DIRECT_EXPLICIT_MODULES=1` is enabled, `plan_dynamic_swift_argv_for_prepared` rewrites
  Swift frontend and driver invocations directly from `PreparedExplicitModules` after
  `-scan-dependencies`. A
  single canonical lowering (`lower_swiftc_args_to_frontend_args` /
  `lower_swiftc_to_frontend_common`) converts driver flags to `swift-frontend` flags across Xcode
  targets, SwiftPM targets, and hot-patch builds.
- **Strictly lexical path normalization and Clang relocation**: `NormalizationRoots` resolves
  canonical root aliases once at the I/O boundary (`from_roots`) and performs path-boundary-aware
  lexical replacement inside builders without calling `fs::canonicalize` per argument. Clang
  invocations emit `-fdebug-compilation-dir=/^src` alongside `-fdebug-prefix-map` so symlinked
  worktree roots (including `/var` -> `/private/var`) do not leak into `DW_AT_comp_dir`.
- **Canonical Swift source reading (`SwiftSourceReader`)**: production `.swift` reads inside
  `direct_macos` go through `SwiftSourceInput` / `SwiftSourceReader` (`read_bytes`, `read_utf8`,
  `read_bytes_and_sha256_hex`), which delegate to `xcloom_core::fs_safe::read_bounded_regular_bytes`
  (64 MiB cap; FIFOs, directories, and oversized files fail closed without blocking while resolving
  symlinks to regular files; `read_bytes_confined(path, root)` adds root confinement when a caller
  supplies a root). Two shrinking CI ratchets guard Direct Engine source boundaries
  (`bare-swift-source-reads` at ceiling `0`, and `direct-prod-loc` capping non-test production
  lines across `crates/xcloom-direct/src/` after excluding brace-balanced inline
  `#[cfg(...test...)]` modules), while `manual_modeled_settings_count_ratchet` in
  `direct_macos/setting_registry_tests.rs` enforces the type-checked count of manual `Modeled(...)`
  entries outside the Layer A `.xcspec` certified set so new pure Xcode flags route through Layer A
  rules.
- **First-class 3D `BuildVariantId` and `-vfsoverlay` zero-mirror transforms (`variant.rs`,
  `source_transform.rs`)**: `BuildVariant` keys variant-scoped state along three independent axes
  (`source_tags`, `hot_ready`, `dev_layout: SingleBinary | TwoLayer`), plus
  `TRANSFORM_PIPELINE_VERSION` only when at least one source transform is active, into a 64-hex
  SHA-256 `BuildVariantId`. Plain builds and untagged static previews (`SingleBinary`,
  `hot_ready: false`, `source_tags: false`) share `<derived-data>/<repo_id>/direct-build`, while
  non-plain variants isolate their work directory
  (`<derived-data>/<repo_id>/direct-build/variants/<short16>`), no-op build receipt (`receipt.rs`),
  local product-reuse digest (`pipeline.rs`), incremental driver state
  (`swift_compile/cache_state.rs`), and Layer 2 hybrid-delegation cache keys (`hybrid_delegate.rs`),
  replacing mtime-based index selection (`prefer_mirror_index` and whole-repo disk-mirror staging
  are deleted). When `--source-tags` is enabled, `TransformPipeline` fast-skips files that do not
  mention `SwiftUI`, rewrites `var body: some View` files in memory without shifting user line
  numbers `1..=N` (wrapping inline in
  `SwiftUI.Group { ... }.background(_xcloomSourceTagOverlay(...))` and appending a
  `fileprivate func _xcloomSourceTagOverlay` Circle & Pin anchor helper after EOF so the
  module-wide ABI-erased CST source supplement stays unchanged across variants, passing unparseable
  or half-typed edits through unmodified), materializes only transformed files
  atomically into `<cache>/transformed-src/<sha256>/<leaf>.swift` as `SwiftSourceView::Virtual`,
  and writes a stable per-`(scope, variant_id)` Clang/Swift VFS overlay YAML (`version: 0`,
  `case-sensitive: false`, `use-external-names: false`) under
  `<cache>/vfs-overlays/<scope16>-<variant16>.yaml` so incremental `xcodebuild` / `swift-driver`
  compiles do not re-trigger untouched targets on every source edit. Cache key and stat-hash
  lookups (`keys.rs`, `spm_target/mod.rs`, `spm_target/cache_key.rs`, `perfile_cas/`,
  `swift_abi.rs`, `explicit_scan_cache.rs`) resolve the virtual shadow path before calling
  `StatHashCache::hash_file` and normalize or strip only XCLoom-managed `-vfsoverlay` flags
  (preserving user-supplied `-vfsoverlay` flags in cache keys), while
  `ResolvedTargetSwiftSources::resolve` also records every real on-disk `.swift` path into
  `StatHashCache` directly from its single bounded `SwiftSourceReader` open descriptor before
  transforming so `DirectBuildReceipt` (`receipt.rs`) tracks both transformed and unmodified local
  SwiftPM and Xcode `.swift` inputs against stale hits and mid-build TOCTOU edits. Unmodified sibling files share
  per-file `.o` CAS entries across variants and `-vfsoverlay` hits the same Clang implicit `.pcm`
  buckets as plain builds. XCLoom-managed `-vfsoverlay` never enters `base_flags` or
  `hot-index.json` (`bsp/options.rs` strips XCLoom-managed `-vfsoverlay` and `-Xcc -ivfsoverlay`
  defensively while keeping user-supplied overlays intact), keeping `sourcekit-lsp` pointed at real
  repository files (T1 oracle: `crates/xcloom-direct/tests/direct_vfsoverlay_oracle.rs`).
- **Field-level Direct Engine `cache-why` / `--explain-cache` attribution**: Swift, SwiftPM Swift,
  Clang, and Link actions emit bounded `ActionKeyBreakdown` records via
  `build_{swift,clang,link}_action_breakdown` (up to 2,048 per build; misses evict recorded hits so
  `action_breakdowns_truncated` counts only dropped miss breakdowns).
  `crates/xcloom-worker/src/cache_explain/direct.rs` persists breakdowns per repository family in a
  locked, atomically synced ledger enforcing both `4,096` actions and a `16 MiB` byte budget
  symmetrically on write and read (evicting stale prior keys first, then non-miss entries). Reads
  distinguish an absent ledger (`first_seen`) from an isolated (untrusted/read-only), unreadable,
  oversized, symlinked, or corrupt ledger (`ledger_unavailable`), and attribute valid diffs to
  `tool_ver_changed`, `normalized_argv_changed`, `env_changed`, `upstream_abi_changed`,
  `source_inputs_changed`, `pcm_hash_changed`, or `action_breakdowns_truncated`. No-op build
  receipts (`receipt.rs`) omit and clear `action_key_breakdowns` so receipt hits never replay
  prior-build misses. Untrusted PR and read-only cache builds (`--untrusted-pr` /
  `read_only_cache`) neither read nor mutate the shared trusted `<cache_base>/cache-explain/`
  ledgers (attributing Direct misses to `ledger_unavailable` with detail `"isolated"` instead of
  `first_seen` and preventing trusted flags from leaking into untrusted reports) and skip shared
  auto-GC for both Direct Engine and `xcodebuild` builds.

### 8. Fallback PR Attribution, Two-Tier Parity Verification, and Release Archive Matrix

- **Single code-table `fallbacks[]` PR attribution (`crates/xcloom-direct/src/unsupported.rs`)**:
  All `51` canonical Direct Engine fallback and unsupported codes (`34` parser/eligibility
  categories in `UNSUPPORTED_CATEGORIES` plus `17` preflight/runtime fallback codes in
  `EXTRA_FALLBACK_RULES`, including `project-parse-error` and `unclassified-fallback`) live in one
  table. Every rule maps deterministically to a 3-category `FallbackAttribution` (`xcloom_pr`,
  `app_xcloom_json_pr`, or `app_repo_docs`), a stable `category` label, and a short `owner_action`.
  Structured `fallbacks[]` records are emitted in `xcloom verify parity --json` and (when
  `selected_engine != "direct"`) in `xcloom build --dry-run --json`. Unrecognized reasons route to
  `unclassified-fallback` rather than silently misattributing to `delegated_target`. The full
  `51`-row table is mirrored in
  [`skills/xcloom/references/build-and-cluster.md`](../skills/xcloom/references/build-and-cluster.md)
  and locked against drift by `verify_skill_spec_and_zero_cli_mcp_drift` plus the negative-fixture
  test `fallback_attribution_skill_parity` in `crates/xcloom-cli/src/skill_cli/mcp_schema_check.rs`.
- **Two-tier `xcloom verify parity` (`crates/xcloom-pack/src/verify_parity/` with CLI adapter in `crates/xcloom-cli/src/verify_parity/mod.rs`)**:
  - `--fast` (default; `parity_level: "fast_preview"`, `claims_full_equivalence: false`): runs
    `xcodebuild -showBuildSettings -json` using `-derivedDataPath` in an isolated cache directory
    (under `xcloom_core::cache_root::cache_root()`) with `-disableAutomaticPackageResolution` so the
    repository's `git status --porcelain` stays clean, never calls `xcodebuild -dry-run`, shares
    `.xcloom.json` and signing-credential resolution with `dry_run.rs`, fails closed when no
    project is found or `xcodebuild -showBuildSettings` fails, classifies every target build
    setting into `Modeled`, `Indirect`, `NoProductEffect`, `Guarded`, or `Unmodeled` via
    `crates/xcloom-direct/src/direct_macos/parity_inspect.rs`, attaches structured `fallbacks[]`,
    and opportunistically parses the newest matching local `.xcactivitylog` through the SLF0 parser
    in `crates/xcloom-core/src/trace/` while reporting explicit target coverage
    (`"N of M targets had driver lines"`) and any `parse_error`.
  - `--full` (`parity_level: "full_4d"`): builds the same commit under both Direct Engine and two
    consecutive native `xcodebuild` runs (using separate DerivedData directories to derive an exact
    `ArchiveSelfDiffBaseline` keyed by `(path, category)` and `(path, category, plist_key)` so
    timestamps and random UUIDs do not trigger false failures; non-archive `xcodebuild build`
    reference runs pass `ENABLE_DEBUG_DYLIB=NO` and record this normalization in `notes` so
    reference builds emit a single executable matching Direct Engine layout instead of
    `<Exec>.debug.dylib` and `__preview.dylib`) and emits a 4-dimensional report
    covering compiler/setting plan ownership, recursive artifact parity via
    `crates/xcloom-pack/src/diff_oracle/`, post-strip symbolication parity (`dwarfdump --uuid`,
    `strip -x`, `atos -i` `file:line` plus inline frame stacks, and `.dSYM` path-leak checks via
    `crates/xcloom-pack/src/archive_parity.rs`), and structured `fallbacks[]`.
    `claims_full_equivalence` is set to `true` only when all four dimensions executed with non-zero
    coverage (for example, Debug `dwarf` builds with no `.dSYM` bundles record
    `symbolication_parity.status = "unavailable"`, `ok = false`, and
    `claims_full_equivalence = false`).
  - `--redact-report <file>`: atomically writes a privacy-safe JSON copy (via `NamedTempFile`,
    `sync_to_disk`, and symlink refusal). Setting values are redacted by `.xcspec` `Type` and
    `Values` so only literal booleans and declared non-empty enum values stay verbatim (empty
    enum definitions fail closed and hash); every other value becomes `len=<N>,sha256=<8hex>`,
    targets become `target_01..N`, schemes become `scheme_01`, non-standard configurations outside
    `Debug`/`Release` become `config_<hash>`, driver line titles/sensitive flags and symbolication
    mismatches are hashed, and host paths (including spaces), team IDs, `<TEAMID>.<bundle>`,
    `group.*`, ccTLD reverse-DNS identifiers, profile/product names, and secret tokens (all
    `Bearer` tokens and case-insensitive PEM headers) are scrubbed.
- **Corpus recursive `.app` file-list parity (`scripts/bench/corpus_direct_classify.py`,
  `scripts/bench/corpus-direct-baseline.sh`)**: `direct_pass` requires verified recursive `.app`
  file-list parity against native `xcodebuild` (`file_tree`, `file_type`, `file_mode`, and
  `symlink_target` mismatches or empty/invalid `xcloom verify diff-ipa --json` summaries downgrade
  `direct_pass` to `verify_failed` while preserving the mismatch detail).
- **6.4-A 7-check Release archive parity matrix (`crates/xcloom-pack/src/archive_parity.rs`,
  `crates/xcloom-cli/tests/direct_release_archive_oracle.rs`)**: T1 macOS oracle (`--features
  oracle-tests`) comparing two consecutive native `xcodebuild archive` runs (ad-hoc signed
  deepest-first with Apple `/usr/bin/codesign --force --sign -`) against Direct `xcloom archive`
  on a 3-target Release fixture (`ReleaseParityApp.app` + `ParityCore.framework` +
  `ReleaseParityWidget.appex` with Swift, ObjC, `Assets.xcassets`, Core Data `.xcdatamodeld`,
  Metal `.metal`, and `en.lproj`/`fr.lproj` `.strings` under `-O`, WMO, and `-dead_strip`), plus a
  hermetic `.p12` + `.mobileprovision` App Store `.ipa` export comparison across recursive file
  list/permissions/symlinks, `LC_BUILD_VERSION`, `Info.plist` (modulo named known gaps) and final
  App Store signed entitlements, `Assets.car` renditions (`assetutil --info`, pure-Rust LZFSE
  `MLEC` pixel decoding with fail-closed reporting for unverified opaque codecs like `deepmap2`,
  plus Apple `CoreUI` RGBA8 pixel verification), semantic compiled resource parity (parsed
  `.strings` maps, `VersionInfo.plist` dict, non-empty `.mom`, `MTLB` `.metallib`), post-strip
  `dwarfdump`/`atos -i` symbolication with Swift demangling, inline stacks, and `.dSYM` path-leak
  checks, `codesign --verify --deep --strict` plus `xcloom preflight --method app-store` and
  Guideline 2.5.2 residue checks, and `-dead_strip` verification.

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

## Incremental Resource Hot-Routing (`C-1` Host & Device Runtime)

C-1 incremental resource hot-routing spans the shared wire schema/packager, host Direct build and
live hot-reload loops, and the device-side `XCLoomResourceRouter` compiled into
`libXCLoomHotKernel.dylib`:

- **Shared wire schema, allowlist, and incremental packager (`crates/xcloom-pack/src/resource_patch/`)**:
  - `manifest.json` (`schema_version = 1`, canonical `baseline_code_uuid` matching the baseline
    Mach-O `LC_UUID`, `generation >= 1`, `1 MiB` manifest cap, `128 MiB` per-file cap,
    path-traversal confinement, APFS case-folded path collision checks, exact per-bundle `.car`
    artifact binding, `bundle_info_plist_rel_paths`, strict 1:1 referenced `file_sha256` /
    `file_sizes` parity, updated/deleted key disjointness) keyed by
    `(source_bundle_id, compiled_name)` and `ResourceEntryKind` (`ImageAsset`, `ColorAsset`,
    `LocalizedStrings { locale, table, format, scope }`). Localized keys use
    `validate_localized_key` (any non-empty UTF-8 up to 4096 bytes with no NUL byte), kept separate
    from `validate_compiled_asset_name`. Producer-generated positive and negative vectors (each
    negative vector pinned to an exact `expected_error: ResourcePatchErrorKind`) are checked
    byte-for-byte against `crates/xcloom-pack/tests/fixtures/resource_patch_golden.json`
    (`XCL-REL-046`).
  - Pure non-hot-reloadable classifier (`classify_resource_change`, `classify_resource_changes`,
    `xcstrings_edit_touches_source_language`) failing closed to `RequiresFullRebuild` for
    `AccentColor` / `GlobalAccentColorName`, `AppIcon` / `xcloom_car::APP_ICON_SET_DIR_EXTS` /
    `.icon`, `WidgetBackground` / `WidgetBackgroundColorName`, `LaunchScreen` / `.launchimage` /
    `UILaunchScreen` `UIImageName` & `UIColorName`, `.xib` and `.storyboard`, companion `.strings`
    tables (`LaunchScreen.strings`, `Main.strings`, `AppShortcuts.*`), `.appex` targets or bundle
    paths, `NSDataAsset` (`.dataset`), specialized asset containers along ancestor directories
    (`xcloom_car::is_asset_set_dir_ext` plus `.icon` and `.gcimageset`), `InfoPlist.strings` /
    `InfoPlist.xcstrings`, `Settings.bundle`, `.xcstrings` edits or deletions touching source
    language, key sets, missing `"strings"` maps, or symbol metadata when
    `STRING_CATALOG_GENERATE_SYMBOLS=YES`, and any `.lproj` or `.xcstrings` change that introduces
    a locale absent from `baseline_locales: Option<Vec<String>>` or omits `baseline_locales` /
    `xcstrings_locales` (`NonHotReloadableReason::NewLocaleNotInBaseline`, fail-closed because
    `Bundle.preferredLocalizations` and `CFBundleLocalizations` are fixed at baseline; callers
    extract catalog locales with `xcstrings_extract_locales`).
  - Incremental subset packager (`stage_minimal_xcassets_subset`, `build_resource_patch_dir`)
    stages into a sibling temporary directory and commits atomically via `replace_dir_with_staged`,
    preserving ancestor `provides-namespace: true` `Contents.json` files, stamping target
    `development_region` into generation `Info.plist` descriptors, and keeping `.strings` and
    `.stringsdict` entries distinct across multi-bundle (`bundles/<slug>/`) outputs.
- **Host routing symbols and module-level shim (`crates/xcloom-direct/src/direct_macos/resource_hot/`,
  `crates/xcloom-core/src/swift_syntax_resource.rs`)**:
  - `materialize_routed_generated_asset_symbols` runs as a content-addressed post-process under
    `<cache_dir>/resource-hot-symbols/` outside `actool`'s CAS key so baseline `actool` cache
    entries stay unchanged. Using `tree-sitter-swift` CST spans, it rewrites `static let` bindings
    to `static nonisolated var` getters preserving exact `callee_type` (both
    `DeveloperToolsSupport.*Resource` and unqualified back-deploy forms, nested `enum` namespaces,
    backtick-escaped identifiers, optional `thinnableName:` variants, and `Bundle.module` only when
    `is_swift_package == true`). Non-nil `dlsym` pointers for
    `xcloom_resource_router_resolve_bundle` are cached under `OSAllocatedUnfairLock` (without
    caching `nil`, preserving late `dlopen`) with `@unsafe`/`unsafe` annotations for
    `-strict-memory-safety -warnings-as-errors` compatibility. Extensions containing only empty
    bodies or Xcode's `private init?(thinnableName:bundle:)` boilerplate (`AppIcon`/`AccentColor`-only
    catalogs) pass through untouched without rewriting; files containing any other unrecognized
    member inside a resource extension fail closed (`XCL-REL-052`).
  - `prepare_module_resource_routing_shim` gates on platform and deployment target (`!watchOS`,
    `iOS/tvOS >= 17`, `macOS >= 14`, `visionOS >= 1`), scans target Swift sources through
    `xcloom-core`'s `tree-sitter-swift` CST (`detect_swiftui_resource_init_conflicts`, failing
    closed on any CST error inside a target `Image`/`Color`/`String` extension, any `ERROR` node
    spanning a target extension or mentioning `init` in a file referencing a target extension, and
    traversing non-target extensions with CST errors so an unclosed error cannot swallow a
    following target extension),
    skips with `ResourceShimSkippedReason::UserRedeclarationConflict` on conflicting same-module
    user initializers, and otherwise emits one content-addressed module-level `@usableFromInline`
    `internal` `XCLoomResourceRoutingShim.swift` (schema v4, omitting `public import SwiftUI` when
    `include_swiftui_extensions == false`). Emitting `public import Foundation` (and
    `public import SwiftUI` when SwiftUI is imported) with `@usableFromInline nonisolated internal
    init(...)` allows `@inlinable`, `@_transparent`, `@_alwaysEmitIntoClient`, `@backDeployed`,
    `@frozen`, and public default-argument expressions in the same module to call the shim directly
    under `-enable-library-evolution`, `.swiftinterface` verification, and
    `-enable-upcoming-feature InternalImportsByDefault` without leaking the overloads into external
    modules. Minimal `@unsafe`/`unsafe` annotations on the `dlsym` / `unsafeBitCast` /
    `Unmanaged.fromOpaque` bridge keep the generated file warning-free under
    `-strict-memory-safety -warnings-as-errors` as well as Swift 5 and Swift 6 (requiring Swift
    `>= 6.2` / Xcode 26+, enforced by `resource_hot_routing_gate`). The shim never
    references `Bundle.module`, preserves Apple's `bundle == nil` -> `Bundle.main` and
    unidentified-bundle (`bundleIdentifier == nil`) passthrough rules, normalizes empty
    `table: ""` to `"Localizable"`, checks the cached `dlsym` router symbol before reflecting
    `String.LocalizationValue` via `Swift.Mirror` (zero `Mirror` overhead when the kernel is not
    loaded, while preventing String Catalog keys named `key` from shadowing
    `LocalizedStringResource.key`), routes localized lookups via
    `xcloom_resource_router_resolve_localized_bundle(sourceBundleID, table, locale, key)` with a
    per-locale `.lproj` existence check, and delegates through
    `String(localized:options:table:bundle:locale:comment:)` so explicit `locale:` arguments format
    interpolations without overriding lookup language.
  - `build_incremental_resource_patch_for_direct_target` reuses `direct_macos/resources/`'s existing
    `compile_xcassets_actool_cached` and `compile_xcstrings_cached` helpers using the staged subset
    parent as `source_root` so `actool` CAS keys stay deterministic across runs.
- **4-group real iOS Simulator referee (`crates/xcloom-direct/tests/resource_hot_referee_oracle.rs`)**:
  - T1 oracle (`--features oracle-tests`) pairing the production host pipeline
    (`materialize_routed_generated_asset_symbols`, `prepare_module_resource_routing_shim`,
    `build_incremental_resource_patch_for_direct_target`, `plan_and_build_direct_resource_patch`,
    `read_and_verify_resource_patch_dir`) with an in-test `XCLoomRefereeRouter` C-ABI harness for
    swizzle-OFF isolation (paired alongside a second end-to-end test in the same file that links
    the production `libXCLoomHotKernel.dylib`) plus an unshimmed third module
    (`UnshimmedControlKit`, compiled without `XCLoomResourceRoutingShim.swift`) verifying Gen 0
    baseline parity directly against stock Apple SwiftUI and Foundation and staying at baseline in
    Gen 1A while shimmed modules switch. Includes a 9-mode `swiftc -typecheck -warnings-as-errors`
    matrix (Swift 5 default, Swift 5 `-strict-concurrency=complete`, Swift 6 default,
    `-default-isolation MainActor`, `-enable-library-evolution` with
    `-verify-emitted-module-interface`, `-enable-upcoming-feature MemberImportVisibility`,
    `-enable-upcoming-feature InternalImportsByDefault`, `-strict-memory-safety -warnings-as-errors`,
    and all strict modes combined, plus `InternalImportsCaller`, `LocalizedStringResource.key`
    shadowing, and cross-module `-O` linking), and a 4-phase
    booted iOS 27.3 Simulator run across `en` and `zh-Hans`: Gen 0 baseline, Gen 1A with ObjC
    swizzling disabled (non-vacuous proof that `GeneratedAssetSymbols`,
    `XCLoomResourceRoutingShim.swift`, and cross-module `PublicFragileCard` `public init` default
    arguments + `@inlinable` calls shift purely via the C-ABI while `UIImage(named:)`,
    `UIColor(named:)`, `NSLocalizedString`, and `UnshimmedControlKit` remain at baseline), Gen 1B
    with swizzling enabled, and Gen 2 covering SPM `Bundle.module` shifts, SPM `bundle: nil` ->
    `Bundle.main` and `NoId.bundle` (`bundleIdentifier == nil`) isolation, multi-table
    (`Other.strings` vs `Localizable.strings`) isolation, empty `table: ""` normalization,
    single-locale (`zh-Hans` only) isolation, `locale: Locale(identifier: "fr_FR")` language
    preservation, `deleted` tombstone revert, and a pinned assertion confirming direct
    pre-constructed `String(localized: LocalizedStringResource("welcome_title", bundle: .main))`
    stays at baseline on iOS 27.3.
- **Device-side `XCLoomResourceRouter` and A2 store persistence (`crates/xcloom-sim/runtime/hot_agent_resource_manifest.swift`,
  `crates/xcloom-sim/runtime/hot_agent_resource_router.swift`,
  `crates/xcloom-sim/runtime/hot_agent_kernel_state.swift`,
  `crates/xcloom-sim/runtime/hot_agent_core.swift`)**:
  - Compiled directly into `libXCLoomHotKernel.dylib` with zero `libXCLoomDevOverlay.dylib`
    dependency (and shared via a zero-copy slice into the simulator `libXCLoomHotAgent.dylib`).
  - Validates v1 `manifest.json` payloads and `XCLRP1`/`XCLRL1` bundles against the shared
    Rust/Swift error taxonomy (`ResourcePatchErrorKind` / `XCLoomResourcePatchErrorKind`,
    including `resource_stack_full`), verifying `schema_version == 1`, `baseline_code_uuid`
    against the host binary's `LC_UUID`, exact integer-only `UInt64` decoding (rejecting floats
    such as `1.0` or `1e19` and negative generations), per-file SHA-256 and byte sizes, safe
    relative paths, and APFS case-folded path collisions.
  - Stages each new layer under `store/stage/` (outside `res_layers/`), validates and builds the
    next immutable snapshot before persisting, then inside `commitResourceOverlay` under
    `store.lock` atomically promotes staged layers into `store/res_layers/<layer_sha>/` (under
    A2's backup-excluded Application Support store, never `Library/Caches`), verifies every layer
    SHA referenced by the `XCLRL1` object has a valid `.xcloom_layer_complete` directory, and
    publishes `HEAD.json` before swapping the live snapshot. Counts `store/res_layers/` bytes
    inside A2's GC quota while pinning all layers referenced by `HEAD` and `lastHealthyGen`.
    Standalone Canvas sessions without an A2 store isolate unpacked layers under
    `store/standalone_res_layers/` and sweep evicted or reset layer directories under
    `mutationLock` (`resetToBaseline(triggerRedraw:sweepStandaloneLayers: true)`). Resource
    commits do not eagerly call `markHealthy`; healthiness stays governed by the cold-launch
    healthy timer so A2's 3-strike rollback ladder remains intact.
  - Before checking the 64-layer and 128 MiB stack budgets, compacts older layers whose asset and
    localized entries are completely superseded by newer layers; if the compacted stack still
    exceeds either limit, fails closed with typed `resource_stack_full` (HTTP 422) rather than
    silently dropping an active layer.
  - Rejects online `baseline_code_uuid` mismatches with HTTP 422 (`invalid_baseline_code_uuid`)
    while leaving the currently active overlay intact. On cold launch, replays active `XCLRL1`
    overlays directly from `store/res_layers/` without duplicating directories, and clears stale
    overlays on mismatched `baseline_code_uuid` or missing/corrupt layer state while preserving
    crash-loop boot accounting when a code patch chain is active.
  - Exports `@_cdecl("xcloom_resource_router_resolve_bundle")` and
    `@_cdecl("xcloom_resource_router_resolve_localized_bundle")` backed by an immutable
    `os_unfair_lock`-protected snapshot (never holding `mutationLock` on the read path, and
    releasing old snapshots outside `snapshotLock`). Installs nil-safe, re-entrant `UIImage`,
    `UIColor`, and `NSBundle` (`localizedStringForKey:value:table:` and
    `localizedStringForKey:value:table:localizations:`) IMP hooks via
    `method_getImplementation` / `imp_implementationWithBlock` / `method_setImplementation`
    before flipping the snapshot active (zero `method_exchangeImplementations`, zero hooks
    installed at Gen 0, per-thread `pthread_key_t` re-entrancy guard, exact regional `.lproj`
    matching without prefix misrouting, format-aware Table-vs-Key precedence, and miss-sentinel
    fallback). On kernel reset (`{"reset": true}`), `hot_agent_core.swift` clears persisted A2
    overlay state before resetting the in-memory snapshot; if persisted removal fails, it preserves
    the active snapshot and returns HTTP 500 (`ok: false`, `persisted_clear: false`,
    `error_kind: "storage_error"`). Standalone Canvas loopback reset sweeps standalone layer dirs
    and returns HTTP 200 with `persisted_clear: true`. Already-installed IMP hooks remain installed
    and pass through to the original IMP whenever `isActive == false`.
    Direct pre-constructed `String(localized: LocalizedStringResource(...))` and
    `String(localized:bundle:)` calls that bypass ObjC `NSBundle` in `swift-foundation` stay at
    baseline when not routed through `XCLoomResourceRoutingShim.swift`.
  - Accepts `XCLRP1` binary payloads up to 128 MiB and `{"reset": true}` JSON reset requests over
    loopback/USB `POST /reload_resources` (matching exact `/reload_resources` or
    `/reload_resources?...`, returning HTTP `413 Payload Too Large` on oversized bodies without
    truncation) and E2EE tunnel frames (`TunnelPayloadKind::ResourcePatch`, ack
    `kind == "resources_reloaded"`), performs a single UI invalidation pass, and posts
    `XCLoomDidHotReloadResources`.
- **Host Direct build gating and live loop integration (`crates/xcloom-direct/src/direct_macos/resource_hot/`,
  `crates/xcloom-worker/src/local_pipeline/direct/`,
  `crates/xcloom-cli/src/hot_resource_reload.rs`, `crates/xcloom-cli/src/devux/`,
  `crates/xcloom-cli/src/hot_reload_cli/`, `crates/xcloom-cli/src/preview_live.rs`)**:
  - One canonical pure gate (`resource_hot_routing_gate`) controls all four build call sites
    (app, non-app, SwiftPM PBX overlap, and SwiftPM target):
    `is_debug && explicit_hot_ready && !generate_dsyms && !is_appex && !is_test_bundle && !is_external_pkg && !disabled_by_env && swift_at_least_6_2 && is_supported_ios_or_macos_platform`.
    `swift_at_least_6_2` parses `tc.swift_version` (`swift_version_at_least(&tc.swift_version, 6, 2)`,
    failing closed on toolchains older than Swift 6.2 / Xcode 26 or malformed banners so `@unsafe`/
    `unsafe` syntax is never emitted to older compilers). Setting `XCLOOM_NO_RESOURCE_HOT=1`
    (accepting `1`, `true`, `yes`, or `on` case-insensitively) acts as an explicit opt-out escape
    hatch that disables generated resource-hot shims and `GeneratedAssetSymbols.swift` rewriting
    while keeping Swift code hot-reload (`xcloom build --local --hot-ready` /
    `-enable-implicit-dynamic`) active. Watch, tvOS, and visionOS targets, Swift `< 6.2` toolchains,
    SwiftPM test targets, `--dsym` builds, Release builds, standard non-hot Debug builds, and B-5
    Xcode parity builds emit zero routing shim, zero modified `GeneratedAssetSymbols.swift`, and
    unchanged `actool` CAS keys; user `OTHER_SWIFT_FLAGS` containing `-enable-implicit-dynamic`
    never enables resource-hot routing in either Direct or local worker builds. Real-app
    `xcloom build --local --engine direct --platform ios-simulator --hot-ready` verification across
    14 pinned `iOS >= 17.0` corpus apps is recorded by `scripts/bench/collect-hot-ready-corpus.py`
    under `tests/corpus/bench/v0.11.2-baselines/hot-ready-corpus/`.
  - `hot-index.json` records per-target `DirectHotResourceTargetMeta` (source bundle identifier,
    baseline locales extracted via `extract_bundle_baseline_locales`, asset/localization settings).
  - `xcloom dev`, `xcloom hot --reload` / `--hook`, and `xcloom preview --live` watch `.xcassets`
    (with set-level deletion semantics and ancestor namespace resolution), `.lproj/*.strings`,
    `.lproj/*.stringsdict`, and `.xcstrings` (failing closed to full rebuild on `.xcstrings`
    deletion or source-language edits), push `XCLRP1` patches live without mutating or evicting
    the Swift code patch chain on resource failures, retain unapplied mixed-batch resource files
    across compile/timeout/link failures with bounded automatic retry (`retry_mixed_resources`),
    recover from `resource_stack_full` through one shared build-first -> verified-reset
    (`ok && persisted_clear`) -> cumulative-push helper (treating any attempted reset including
    timeouts as requiring a full cumulative repush persisted via `LockedFile`-guarded
    `hot-session.json` / watch state `needs_cumulative_repush`, skipping reset when
    `--skip-initial-build` leaves session history untracked, and escalating directly to full
    rebuild when cumulative build or post-reset push fails), and clear persisted A2 overlays under
    one bounded shared deadline around `dev` and `hot` fallback rebuilds, surfacing an explicit
    failure and preserving cumulative-repush state if overlay clearing fails.
- **Production kernel verification (`crates/xcloom-sim/tests/resource_router_oracle.rs`,
  `crates/xcloom-direct/tests/resource_hot_referee_oracle.rs`)**:
  - Compiles the Swift 6 `XCLoomResourceRouter` validator against
    `crates/xcloom-pack/tests/fixtures/resource_patch_golden.json` (3 positive vectors pass, all
    21 negative vectors fail with exact `expected_error` match, and bidirectional `CaseIterable`
    parity plus stack constants `64` / `128 MiB` match); verifies A2 store persistence,
    zero-duplication cold-launch replay, concurrent GC vs layer commit race safety, 3-strike crash
    rollback ladder, exact GC pinning and sweep of `res_layers/`, 65-layer `resource_stack_full`,
    superseded-layer compaction, Table-vs-Key precedence, regional `es-419` vs `es` routing, `nil`
    hook safety, and float/negative-generation rejection;
    and links the `iphonesimulator` `libXCLoomHotKernel.dylib` into a 4-group Simulator app
    verifying live in-process Gen 0 -> Gen 1 -> Gen 2 tombstones -> Gen 3 Table-scope `.xcstrings`
    and `.strings` deletion built via `plan_and_build_direct_resource_patch` with unchanged PID,
    Gen 4 HTTP 422 `invalid_baseline_code_uuid` rejection, and cold-relaunch auto-replay across
    `en`, `zh-Hans`, and `es-419`.

## Info.plist, Multiplatform Watch Companions, and Xcode 26 Spec Comparison

- **Generated `Info.plist` parity (`crates/xcloom-direct/src/pbxproj_build/settings.rs`)**:
  - `INFOPLIST_KEY_*` build settings are merged only when `GENERATE_INFOPLIST_FILE = YES`,
    matching `swift-build` so targets with hand-written `INFOPLIST_FILE` ignore leftover template
    keys.
  - `INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad` and `_iPhone` map to Apple's
    device-modifier keys `UISupportedInterfaceOrientations~ipad` and
    `UISupportedInterfaceOrientations~iphone`.
  - Multiplatform `TARGETED_DEVICE_FAMILY` values are filtered per active platform (`[1, 2, 6]`
    on iOS, `[4]` on watchOS, `[3]` on tvOS, `[7]` on visionOS).
  - Generated single-target watchOS apps (`com.apple.product-type.application`) emit
    target-derived `WKApplication = true` (unless `__SKIP_INJECT_INFOPLIST_KEY_WKApplication = YES`)
    and `MinimumOSVersion~ipad = "9.0"` (required for iPadOS installation of iOS apps embedding a
    single-target watch companion); legacy `com.apple.product-type.application.watchapp2` targets
    emit `WKWatchKitApp = true`. `LSRequiresIPhoneOS` is limited to iOS/tvOS application products
    and omitted from unit-test bundles.
- **Multiplatform watchOS SDK conditional settings (`crates/xcloom-direct/src/direct_macos/watch.rs`,
  `crates/xcloom-direct/src/xcconfig.rs`)**:
  - `XcconfigContext::for_platform` preserves canonical simulator SDK names (`watchsimulator*`,
    `appletvsimulator*`, `xrsimulator*`), and embedded Watch companion builds re-evaluate
    `[sdk=watchsimulator*]` / `[sdk=watchos*]` conditional settings so multiplatform extension
    targets (such as shared WidgetKit extensions) resolve their watchOS bundle identifiers cleanly.
- **Pre-Xcode-27 `.xcspec` comparison (`crates/xcloom-direct/src/product_spec/live.rs`)**:
  - `DarwinLibtool.xcspec` (introduced in Xcode 27) is treated as optional only when `version.plist`
    reports a pre-Xcode-27 build major (`< 27`) and the file is absent across the whole framework.
    Xcode 26.x installations compare cleanly and fail closed via `BlockDrift::Removed` on the
    `darwin` Libtool block rather than failing as `Unreadable`, while a broken Xcode 27+
    installation missing `DarwinLibtool.xcspec` still fails closed as `Unreadable`.

## Bundle Invariants, Duplicate Static SwiftPM Guard, and Platform Compatibility

- **Single-sided bundle invariant gate (`crates/xcloom-pack/src/bundle_invariants.rs`,
  `crates/xcloom-worker/src/local_pipeline/direct/`, `xcloom verify bundle-invariants`)**:
  - Runs ten structural checks (`INV-001` through `INV-010`) on every Direct `.app` bundle without
    requiring an `xcodebuild` reference: `CFBundleExecutable` Mach-O architecture/platform validity
    (allowing macOS `Contents/MacOS/` shebang launchers while rejecting flat iOS scripts), required
    `Info.plist` keys, nested `.appex` and Watch companion bundle ID prefixes, embedded
    `.framework` Mach-O/plist layout, and `@rpath`/`@executable_path`/`@loader_path` resolution
    using `(rpath, declaring_loader_dir)` pairs inherited from enclosing frameworks and the host
    executable.
  - Any violation fails Direct builds with `XCLOOM-BUNDLE-INVARIANT` (`bundle-invariant-failed`).
    Under `--engine auto`, the worker removes stale `--out` / `.ipa` outputs and falls back to
    `xcodebuild`; under `--engine direct`, it fails closed.
- **Same-process duplicate static SwiftPM guard (`crates/xcloom-direct/src/spm_graph/resolve/`,
  `crates/xcloom-direct/src/direct_macos/spm_build/mod.rs`)**:
  - Builds a `SpmProductStaticImageMap` per dynamic consumer, treating both Xcode dynamic targets
    (app, `.framework`, `.dylib`) and reached explicit `type: .dynamic` SwiftPM products
    (`<Product>.framework`) as separate dynamic Mach-O images within each OS process while keeping
    separate-process `.appex` and Watch companions in their own process scopes.
  - Whenever two dynamic images in the same process absorb the same static SwiftPM target across
    direct, transitive, or cross-package edges, Direct fails closed with
    `spm-duplicate-static-product` so `--engine auto` falls back to `xcodebuild` (which lifts
    shared static targets into dynamic products). Shared `.dynamic` products deduplicate to one
    image and remain on Direct. SwiftPM module cache keys (`spm-mod-v23`) include
    `package_identity`.
- **Platform compatibility & `xcloom-car` colorset parity (`crates/xcloom-direct/src/direct_macos/eligibility.rs`,
  `crates/xcloom-car/src/compile/colorset.rs`)**:
  - Scheme targets whose `SUPPORTED_PLATFORMS` / `SDKROOT` exclude the requested build platform
    emit `unsupported-platform-product` so `--engine auto` falls back cleanly instead of invoking
    the wrong SDK.
  - `xcloom-car` filters colorset entries by `entry.idiom` rather than `color.platform`, matching
    `xcrun actool`: `"idiom": "universal"` entries with `"color": {"platform": "osx", ...}` resolve
    shared system colors on iOS and fail closed via `XCLOOM-CAR-UNSUPPORTED` on macOS-only colors
    such as `windowBackgroundColor`.
