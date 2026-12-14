# Changelog

All notable changes to XCLoom are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.13.2] - 2026-12-15

### Fixed

- **Linux `test-runs` rotation clock and sequence ordering**: Stamped newly created `TestRunDir` directories with `SystemTime::now()` to match `ActiveRun::drop` (avoiding Linux coarse VFS creation timestamps sorting active runs older than earlier dropped runs) and zero-padded sequence suffixes (`{seq:08}`) for monotonic tie-breaking across decimal boundaries.

## [0.13.1] - 2026-12-15

### Fixed

- **`xcloom pack-ipa` method-aware default signing identity**: Removed the hardcoded `"Apple Distribution"` CLI default on `--signing-identity` so omitting the flag defers to `plan_ipa_signing`'s method- and platform-aware default (`Apple Development` for `--method development`, `3rd Party Mac Developer Application` / `Developer ID Application` for macOS, `Apple Distribution` for iOS distribution) while keeping `--rust-sign` fail-closed for distribution exports and explicit real identities without certificates.
- **Linux `--all-targets` test and clippy compilation**: Fixed `Path`/`PathBuf` imports in `xcloom-direct` `bundle/tests.rs` on non-macOS targets and gated macOS-only imports in `xcloom-sign`, `xcloom-sym`, `xcloom-xray`, `xcloom-sim`, and `xcloom-direct` tests cleanly with `#[cfg(target_os = "macos")]` / `#[cfg(any(target_os = "macos", test))]`.
- **Agent skill first-screen UI workflow**: Added `xcloom matrix`, `xcloom sim screenshot`/`snapshot`, and `xcloom hot --local --reload` to the top-level `Start with the task` table in `skills/xcloom/SKILL.md`.

## [0.13.0] - 2026-12-15

### Breaking Changes

- **`xcloom test --affected` empty selections now fail closed by default**: When `--affected` or `--affected-worktree` selects zero runnable test targets, `xcloom test` now exits non-zero with `no_affected_tests` instead of silently exiting `0` (preventing false green results in agent and CI loops). Pass `--allow-empty` (or MCP `allow_empty: true`) in CI pipelines that want docs-only or non-code commits to exit `0` while keeping misconfigured schemes (`not_in_scheme`), missing test targets, and `--filter` mismatches fail-closed. `--only-failed` and `--affected` / `--affected-worktree` are now mutually exclusive flags.

### Added

- **Worktree-aware affected testing (`--affected-worktree` & `--allow-empty`)**: Added `--affected-worktree` to select tests for staged, unstaged, and untracked local edits (combinable with `--affected <RANGE>` for their union), alongside `--allow-empty` and `xcloom explain no_affected_tests`.
- **Xcode 27 JSON `project.xcproj` discovery and scan guards**: Recognized JSON `project.xcproj` containers during project discovery, enforced zero-trust project scan limits before parsing, and routed JSON projects cleanly to `xcodebuild` under `--engine auto`.
- **Structured JSON reports for MCP `xcloom_sim` `install` and `wait_for`**: Aligned MCP `install` and `wait_for` actions with CLI structured JSON reports (`ok`, `udid`, `app_path`, `ref_id`, `role`, `x`, `y`, `elapsed_ms`) and bounded compact stdio MCP error payloads cleanly on UTF-8 character boundaries.

### Fixed

- **Xcode 27.2 Direct Engine bundle and SwiftPM parity**:
  - Staged `inc-deps` and synthesized `inc-mm/static-*` modulemaps under one canonical `global-direct-cas` root when global CAS is active, eliminating `redefinition of module` errors between overlapped framework dependencies and main app targets (while preserving strict local isolation under `--untrusted-pr`).
  - Separated SwiftPM `c_flags` and `cxx_flags` in Clang compilation and CAS keys, and combined both into `OTHER_CPLUSPLUSFLAGS` for SwiftPM C++ test targets so `cSettings` defines are preserved alongside `cxxSettings`.
  - Handled sibling target built products and build-output `sourceTree` entries in `PBXResourcesBuildPhase` (embedding sibling resource bundles on non-watchOS apps and falling back cleanly via `auto` otherwise instead of failing with missing-file errors).
  - Reconciled obsolete copied bundle resources across main app, `.appex`, `.framework`, and resource bundle targets, safely unlinking stale symlink leaves without traversing symlinks outside the bundle root.
  - Preserved `transformed_swift_files`, `source_tagged_sites`, and `delegated_targets` on whole-product receipt hits without copying producer CAS hit/miss counts into the reusing invocation.
  - Unified simulator embedded-entitlement preflight checks with Watch companion builds, fixed hosted XCTest main-queue run-loop draining, respected disabled/empty shared scheme `<Testables>` to match `xcodebuild test`, and guarded project-generator stamp refreshes after `pod install` so stale `project.yml` changes are never masked.
  - Restricted root-ahead-of-`ios/` native container selection to root `.xcworkspace` containers so a stray root `.xcodeproj` no longer shadows `ios/*.xcworkspace`.
- **Flake retry & test history correctness**: Scoped pending test-plan configuration checks to each pass's requested filters, preserved unrun historical failures on `--only-failed` crashes or narrowed filters, and retained pass-1 failures when a retry attempt errors.
- **Cross-platform `--all-features` compilation**: Fixed `xcloom-car` `actool_parity_regressions` compilation for `png` `output_buffer_size() -> Option<usize>` and workspace clippy warnings across all targets and features.

## [0.12.2] - 2026-12-10

### Added

- **Single-Sided Bundle Invariant Verifier (`xcloom verify bundle-invariants`)**: Added a reference-free `.app` bundle checker (`INV-001` through `INV-010`) covering `CFBundleExecutable` Mach-O architecture and platform validity, `CFBundleIdentifier` / `CFBundleVersion` / `CFBundleShortVersionString` presence, nested `.appex` and Watch companion bundle ID prefixing, embedded `.framework` Mach-O and `Info.plist` layout, and `@rpath` / `@executable_path` / `@loader_path` resolution against declaring-image rpaths (with `LC_RPATH` inheritance across enclosing frameworks and host executables). Wired as a default post-build gate in Direct Engine (`XCLOOM-BUNDLE-INVARIANT` / `bundle-invariant-failed`), falling back cleanly to `xcodebuild` under `--engine auto` (removing any stale `--out` artifact before fallback) and failing closed under `--engine direct`.

### Fixed

- **Same-Process Duplicate Static SwiftPM Guard (`spm-duplicate-static-product`)**: Modeled Xcode dynamic targets and explicit `type: .dynamic` SwiftPM `.framework` products together as first-class dynamic Mach-O images within each OS process (excluding separate-process `.appex` and Watch companions), walking transitive static target closures across packages and failing closed to `xcodebuild` whenever two dynamic images in the same process absorb the same static SwiftPM target. Also bumped the SwiftPM module cache key to `spm-mod-v23` and included `package_identity` in the digest.
- **Direct Platform Product Compatibility Guard (`unsupported-platform-product`)**: Checked scheme target `SUPPORTED_PLATFORMS` and `SDKROOT` against the requested build platform before Direct planning so macOS-only or platform-mismatched targets fail closed to `xcodebuild` instead of producing wrong-SDK builds, and gated non-app-bundle `PBXCopyFilesBuildPhase` and `PBXBuildFile` platform filters cleanly.
- **`xcloom-car` Colorset Platform Parity**: Matched `xcrun actool` colorset filtering by filtering on `entry.idiom` rather than `color.platform` so `"idiom": "universal"` entries referencing `"platform": "osx"` shared system colors (such as `systemBlueColor`) compile with target-platform components on iOS while macOS-only references (such as `windowBackgroundColor`) fail closed via `XCLOOM-CAR-UNSUPPORTED` instead of silently dropping entries.
- **Semantic Diff Oracle (`xcloom-pack::diff_oracle`)**: Extended bundle comparison beyond raw path sets with `Info.plist` key semantics, Mach-O load-command / rpath / arch / platform comparison, `Assets.car` entry comparison, and `bundle_invariants` reporting.

## [0.12.1] - 2026-12-10

### Fixed

- **Generated `Info.plist` & WatchOS Companion Parity**: Restricted `INFOPLIST_KEY_*` merging to `GENERATE_INFOPLIST_FILE = YES`, mapped `INFOPLIST_KEY_UISupportedInterfaceOrientations_iPad` and `_iPhone` to `UISupportedInterfaceOrientations~ipad` and `UISupportedInterfaceOrientations~iphone`, filtered multiplatform `TARGETED_DEVICE_FAMILY` values per active platform (`[1, 2]` on iOS, `[4]` on watchOS, `[3]` on tvOS, `[7]` on visionOS), omitted `LSRequiresIPhoneOS` from `xctest` bundles, injected target-derived `WKApplication = true` (honoring `__SKIP_INJECT_INFOPLIST_KEY_WKApplication`) plus `MinimumOSVersion~ipad = "9.0"` for generated single-target watchOS apps (`WKWatchKitApp = true` for `watchapp2`), and re-evaluated `[sdk=watchsimulator*]` / `[sdk=watchos*]` conditional settings during Watch companion builds (fixing `AppexBundleIDNotPrefixed` on multiplatform WidgetKit extensions such as Apple's Backyard Birds sample).
- **Live Resource Hot-Reload Host UUID Resolution**: Unified Swift host Mach-O `LC_UUID` resolution into one shared `xcloomResolveHostMachOUUID()` implementation in `hot_agent_resource_manifest.swift` (handling two-layer `.dev` code dylibs, `xcloom_branch_host_uuid`, `LC_LOAD_DYLIB`-verified `<Exec>.debug.dylib`, and `MH_EXECUTE` scanning under `DYLD_INSERT_LIBRARIES` where image index `0` is the injected hot-agent dylib rather than the host executable), fixing `invalid_baseline_code_uuid` on live `.strings` / `.xcstrings` simulator reloads. Also updated `xcloom-xray`'s Apple order-file probe to resolve image base via `dladdr(ret_pc)` instead of `_dyld_get_image_header(0)`.
- **Interrupt & Child-Group Cleanup**: Threaded an explicit `CancelToken` (`TerminationSignalGuard::cancel_token()`) through local direct and `xcodebuild` fallback builds with `SA_RESTART | SA_RESETHAND` (so a second `Ctrl-C` terminates immediately via the OS default), restore-before-reraise teardown, and `Stdio::null()` on Direct compiler invocations, while preserving native terminal `SIGINT` handling for `xcloom xcodebuild` passthrough and leaving unrelated cleanup commands unaffected.
- **Cross-Platform CI, Release Scanning & Xcode 26 Spec Comparison**: Fixed 5 Linux-only clippy warnings in `xcloom-pack`, fixed 4 Ubuntu `x86_64` unit tests in `xcloom-direct`, replaced adjacent path-scrubber `&str` literals with NUL-delimited `.rodata` strings and path-component matching so release builds pass `check-binary-host-paths.py` deterministically across macOS and Linux targets, and allowed pre-Xcode-27 installations (build major `< 27`) without `DarwinLibtool.xcspec` to compare cleanly against the Xcode 27 table instead of failing as `Unreadable`.

### Documentation

- Refreshed the default pre-boot simulator slimming benchmark (`iPhone 18 Pro`, `iOS 27.3`, 2-round alternating median, `ri_phys_footprint`): default `xcloom sim boot` (`150` default-disabled daemons including `widgets`, keeping `store`, `photos`, and `24` core daemons on) cuts physical memory from `2.72 GiB` to `1.01 GiB` (`-63.0%`) and running daemons from `218` to `91` (`-58.3%`), while `--for` automatically re-enables `widgets` when an app uses WidgetKit or ActivityKit and trims unused `store`/`photos`.

## [0.12.0] - 2026-12-10

### Privacy & CLI

- Made CLI telemetry opt-in (`enabled: false` by default on interactive machines and in CI). Fresh installs send zero events, print no `stderr` notice, and write no `~/.config/xcloom/telemetry.json` until opted in (`xcloom telemetry on` or `XCLOOM_TELEMETRY=1`); disable controls (`xcloom telemetry off`, `DO_NOT_TRACK=1`, `XCLOOM_NO_TELEMETRY=1`, and CI env vars) always take precedence.
- Added `xcloom provision --dev-for <repo>` to discover app, extension, and Watch bundle IDs and prepare `.dev` development provisioning automatically.
- Reduced the stripped macOS `arm64` Fair Source binary from `81.81 MiB` to `66.51 MiB`, cut `Cargo.lock` duplicate dependency groups from `60` to `19`, and enforced single-symbol (`_main`) macOS export hygiene in CI.

### Direct Engine & Parity

- Closed Xcode 27.2 direct-engine bundle parity gaps across Swift stdlib embedding, watch simulator companions, dynamic SwiftPM products and XCFrameworks, SPM resource bundles, `.xctestplan` / `<SkippedTests>` / `TestAction` env and arg parity, hosted iOS `simctl launch` XCTest parity, CocoaPods 1.17.0 project layouts, and `.xcspec` compiler drift detection.
- Expanded the pinned native iOS verification corpus to 41 repositories (34 attempted native iOS apps on Xcode 27.2): `28/34` (`82.4%`) compile valid signed direct `.app` bundles, `19/34` (`55.9%`) match `xcodebuild`'s recursive `.app` file list with zero diffs (up from `5/18` to `13/18` on the initial 18-app set), and `30/34` (`88.2%`) pass under `--engine auto`.
- Added two-tier `xcloom verify parity` (`--fast` and `--full` with `--redact-report <file>`), per-target fallback attribution tables, and release `.xcarchive` verification.

### Hot Reload, Resource Routing & Live `.dev` Preview

- Split the injected iOS runtime into `libXCLoomHotKernel.dylib` and `libXCLoomDevOverlay.dylib` (with `--no-overlay` support and prebuilt release runtime loading), backed by a unified `Application Support` generation store, 3-rung rollback ladder, and binary Swift ABI layout verification that retires lexical layout parsing and blocks unsafe opaque return-type changes.
- Added live resource hot-routing (`XCLoomResourceRouter`) for `.xcstrings`/`.strings`, SwiftUI `LocalizedStringKey` / `Text` / `Image` / `Color`, and generated asset symbols on `--hot-ready` builds (`14/14` `iOS >= 17.0` corpus apps verified; `XCLOOM_NO_RESOURCE_HOT=1` escape hatch).
- Added in-app crash and flight-log capture (`64 KiB` lock-free seqlock ring with signal chaining and host-kill tracking), Apple `CgBI` PNG decoding for `.dev` app-icon badging, `.dev` entitlement and compatibility auditing (`preview_compat_audit`, `overlay_files`, plan-time Mach-O headerpad preflight), cross-restart relay room reuse, and R4 `.dev` overlay layout, contrast, and VoiceOver fixes.
- Fixed `xcloom preview --repo ... --entitlements strip` failing prematurely on inner device signing before entitlement stripping and masking inner `build_failed` diagnostics.

### Preflight & Simulators

- Added `ITMS-90473` nested `.appex`/Watch version parity checks and cryptographic `ITMS-91061` / `ITMS-91065` third-party SDK signature and privacy manifest verification to `xcloom preflight` and `xcloom explain`.
- Hardened app-aware simulator slimming with `XCLOOM_SIM_NO_SLIM` handling, foreign boot ownership guards, post-boot daemon verification, and automatic stock rerun when slimming is suspected.

## [0.11.2] - 2026-12-06

### Fixed

- Hardened the injected iOS hot-reload and dev-overlay Swift runtime against real-app crashes on iOS 26 and iOS 27: guarded non-finite `CGRect` and floating-point values before `Int` casts and `JSONSerialization` (which throws uncatchable Objective-C exceptions in Swift), replaced `Mirror.displayStyle` checks on `SwiftUI.ViewGraph` with runtime superclass walking, guarded `XCLoomSceneURLHook` against `NSProxy` delegates via `object_getClass`, bounded accessibility child traversal in `resolveHitContext`, moved branch routing config out of live multi-threaded `setenv`/`unsetenv` calls into locked in-memory state in both Swift and `branch_runtime.c`, synchronized `URLProtocol` `stopLoading()` against in-flight delegate callbacks, anchored `Data.subdata(in:)` to `startIndex`, failed closed past depth 32 in the flight-recorder JSON scrubber, and guarded `CGRect.null`, `UIGraphicsImageRenderer`, `AVAudioRecorder.currentTime`, `NSRange`, and `NSLog` format strings.
- Deprioritized generic untagged chrome containers (`Toolbar`, `Navigation Bar`, `Tab Bar`) in Circle & Pin hit ranking so circled cards are selected cleanly while preserving `staticText` and `header` elements.
- Added chunked R2 multipart OTA uploads (`64 MiB` parts with single-authorization session tokens and deterministic per-bundle active locks) in the Cloudflare relay worker and unified CLI uploader (`xcloom preview` and `xcloom ota`) so `100 MiB` to `512 MiB` `.ipa` bundles upload cleanly without hitting Cloudflare Free/Pro's `100 MB` request-body cap, with clean single-PUT fallback for relays without multipart endpoints.
- Replaced leftover local simulator UDIDs in Rust unit tests with deterministic synthetic UUIDs.

## [0.11.1] - 2026-12-06

### Fixed

- Fixed Linux test compilation in `xcloom-sign` (`BTreeMap` import guard) and dead-code clippy warning on Linux in `xcloom-worker` (`archive_check::signed_app`).

## [0.11.0] - 2026-12-06

### Direct Engine

- Consolidated build-setting handling into a single declarative registry (`setting_registry.rs`) and unified file classification (`classify_build_file`) across `Sources`, `Resources`, Xcode 16 synchronized folders, SwiftPM targets, and XcodeGen sources.
- Modeled `LIBRARY_SEARCH_PATHS`, `EXPORTED_SYMBOLS_FILE`, `UNEXPORTED_SYMBOLS_FILE`, `REEXPORTED_FRAMEWORK_NAMES`, `REEXPORTED_LIBRARY_NAMES`, `LD_DYLIB_INSTALL_NAME`, `SWIFT_WHOLE_MODULE_OPTIMIZATION`, `SWIFT_ENABLE_TESTABILITY`, `SWIFT_ENFORCE_EXCLUSIVE_ACCESS`, `BUILD_LIBRARY_FOR_DISTRIBUTION` / `SWIFT_EMIT_MODULE_INTERFACE` (`.swiftinterface` emission), `GCC_SYMBOLS_PRIVATE_EXTERN`, `GCC_FAST_MATH`, `COREML_CODEGEN_LANGUAGE=Objective-C`, `INTENTS_CODEGEN_LANGUAGE`, Metal `MTL_*` compiler flags and header CAS inputs, `INFOPLIST_PREPROCESS`, `EXCLUDED_ARCHS` glob matching, `EXCLUDED_SOURCE_FILE_NAMES`, macOS `ENABLE_HARDENED_RUNTIME` / `ENABLE_APP_SANDBOX`, and generic `PBXCopyFilesBuildPhase` (`CodeSignOnCopy` and `RemoveHeadersOnCopy` stripping `Headers` and `Modules`).
- Wired Layer 2 dependency delegation into `xcloom test` and enabled `--engine auto` for signed local `archive` builds (with offline `.xcarchive` verification under `XCLOOM-DIRECT-ARCHIVE`; `--xcode-archive`, `--xcode-export`, `--allow-asc-writes`, simulator archives, and Keychain-only signing continue to fall back explicitly).

### Hot reload and `xcloom dev`

- Unified Swift stored-property layout checking across `xcloom hot`, `xcloom dev`, and Canvas (`DirectHotIndex`), replacing the duplicate Canvas parser.
- `xcloom hot` now builds with `AnyView` body erasure so SwiftUI view-structure changes stay hot-patchable, falls back automatically to an incremental rebuild and relaunch when structural layout changes require it, and installs simulator rebuilds using APFS `clonefile(2)` delta copies.

### Live preview on a phone (`xcloom preview --live`)

- Zero-flag defaults: `--tunnel auto` publishes through the hosted relay when signed in (`xcloom login`; waitlisted beta accounts can run up to 10 previews per month up to `150 MiB` per upload) and falls back automatically to a local `cloudflared` quick tunnel when signed out or refused with HTTP 401/402/403/413/429/503.
- Automatic discovery of cached/Keychain signing identities and local `.appex` extension profiles, `--entitlements auto` narrowing with per-bundle change reporting, SwiftUI `--source-tags` enabled by default on source live builds, full-OTA republishing in relay mode when a live edit requires a full rebuild, `--on-feedback <CMD>` sequential hook execution, and automatic delivery of unread Circle & Pin feedback into MCP replies and Claude Code hooks.

### Simulators, UI matrix, and assertions

- Unified simulator slimming into one resolver (`resolve_slim_plan`: `explicit > app_bundle > hot_session_app > project_dir > default`) across `sim boot`/`lease`, `run`, `dev`, `test`, `matrix`, `smoke`, `diff-ui`, and `ux` with `slim_source` reporting; `widgets` is now disabled by default unless the analyzed app uses WidgetKit or ActivityKit.
- `xcloom matrix` reuses existing Shutdown iPhone SE simulators and caller-owned warm simulators, and adds `--keep-sim`, `--lease-token`, `--engine`, and `--remote-cas` (with matching MCP `xcloom_matrix` properties).
- `xcloom sim assert --no-truncation` checks rendered text on screenshots via Apple Vision OCR instead of returning `not_checked` on every text screen, and adds `--strict-coverage` (and MCP `strict_coverage`).

## [0.10.8] - 2026-12-05

### Live preview on a phone

- The OTA install and status pages use the shared XCLoom palette: a light glass card, capsule buttons, no dividers or warning bar, and controls that stay visible in every contrast mode.
- While recording a Circle & Pin voice note, the control that drops the recording is a trash icon labelled Discard Recording, so it is no longer mistaken for the x that closes the comment. Send all and the pending pill use the same arrow as Send, and the recording labels use opaque greys that keep their contrast on the glass card.
- Compare names the branches only when the two sides differ; after a hot reload on one branch the chips read BEFORE and AFTER.

### CLI

- `xcloom xray` counts each byte of the string table once when it estimates what stripping the symbol table saves, so the estimate no longer exceeds the symbol table, and it skips empty symbol names.
- `xcloom preview --tunnel relay` without `--relay-url` is a usage error (`XCLOOM-PREVIEW-RELAY-URL-REQUIRED`) that names `--relay-url https://relay.xcloom.dev`. A preview against `relay.xcloom.dev` without credentials points to `xcloom login`; another relay without a token points to `--relay-token` (`XCLOOM-PREVIEW-RELAY-TOKEN-REQUIRED`). Credentials in a relay URL are replaced with `<redacted>` in these errors and their next command.
- `xcloom preview` in a folder without a project stops with `project_not_found` and suggests `--repo`, before any build starts. An app in an `ios/` subfolder is announced once.
- A mistyped command is never answered with a hidden internal command as the suggestion.
- `xcloom sim status` labels the simulator boot queue as `boot-queue`.

### Release

- Release binaries are built with source paths remapped, and each binary is checked for build-host paths before it is signed and packaged.

### Documentation

- `docs/agent-setup.md` covers `xcloom init --no-generate`, where the bundle ID comes from, how `sim assert --no-truncation` reports text it cannot check, and the events of `xcloom preview --live --json`. The READMEs list the private beta's build cache and build time limits, the Linux commands, and a second-worktree build in the quickstart.

## [0.10.7] - 2026-12-05

### Dev tools in the app

- The Circle & Pin composer is a two-row card: the note across the full width, then clear and queue on the left and the microphone and Send on the right. The red box on the canvas shows what was circled, so the card has no header. Recording a voice note turns the left part of the row into stop, clock and discard; a finished memo is a chip between the rows. What a pin sends is unchanged.
- The toolbar controls are small borderless icons with touch targets of at least 44 pt, kept apart so a tap reaches the nearest control. Send is the one solid control, and reads Send all (N) when comments are queued; at the largest text sizes it moves to its own row.
- With comments queued, the box being written on shows the number it will have in the batch.
- Drawing a new circle over the open composer queues the written comment, or replaces an empty one, and opens the next. A stroke counts only when it ends as a circle of at least 20 x 20 pt; a tap or a straight swipe leaves the comment as it was, and a full queue refuses the stroke.
- A circle drawn quickly after clearing the previous one no longer leaves the canvas without a composer.

### CLI

- `xcloom explain` no longer names a server setting in the `beta_capacity_reached` entry, and its `beta_waitlist` example is the private beta waitlist message. Older batch-queue messages are still recognized.

## [0.10.6] - 2026-12-05

### XCLoom Cloud private beta

- `xcloom whoami`, `xcloom login --status` and `xcloom login` show an admitted private beta account as `Hosted Beta : active (private beta)` and a waiting one as on the private beta waitlist; batch wording stays only when the server hands out seats in batches.
- The server words every beta message for the program it runs: welcome emails, waitlist notices, the remote MCP hint and the GitHub Check Run no longer mention batches in the private beta, and the waitlist notice there gives no queue position. When every seat is taken, an invite code is refused with the seat count and keeps working once a seat opens; `GET /v1/beta/invites` adds `seat_cap` and `seats_full`.
- `xcloom explain` recognizes the private beta waitlist message and the new seat-full message.
- Console pages carry a content security policy, `X-Frame-Options: DENY`, a referrer policy, `nosniff` and `Cache-Control: no-cache`.

### CLI

- `xcloom tunnel wait --json` prints nothing on stderr while it waits, and checks `--relay-url`, `XCLOOM_TUNNEL_URL` and the relay URLs saved with the room before the wait starts (`invalid_arguments`). `xcloom --help` says that a failed `--json` command also prints one `xcloom: error [<code>]` line on stderr.

### Documentation

- `docs/agent-setup.md`, both READMEs and the skill describe the private beta as the server enforces it, live preview on a physical iPhone through the relay with `xcloom tunnel wait`, and the compile cache shared by worktrees.
- The claims ledger backs the `altool` totals, the 5G hot reload record and the beta limits with their records; the 0.10.4 changelog entry no longer gives before-values that had no record.

## [0.10.5] - 2026-12-05

### Live preview on a phone

- Pair with Mac in the `.dev` app: the hub has a Pair with Mac button that takes the 6-digit code `xcloom preview --tunnel relay --relay-url https://relay.xcloom.dev --live` prints, scans the terminal's QR code with the camera, or takes a pasted `xcloom://edge-pair` link. A link whose host key matches the `XCLoomHostPubkey` built into the app connects without a confirmation step. `.dev` builds get `XCLoomRelayUrl`, `XCLoomPairClaimId` and, when the app has none, `NSCameraUsageDescription`; the code, room token and pair secret are never written into the app.
- Pair codes and OTA install links last 24 hours. Each Mac also has a reusable host slot (`pclh_`, derived from its persistent host key and signed with it), so an app installed by an earlier `preview --live` run can pair again by entering the new code, without a new install or a QR scan. The 5-try lock and single use are unchanged.
- The OTA install pages no longer have a code field and their content security policy allows no requests from the page; they tell the user to open the app and choose Pair with Mac.
- When a new device pairs during `preview --live` in a terminal, the CLI asks to approve its fingerprint (`y` + Enter) and still prints the `xcloom tunnel approve` command for scripts.
- The local relay (`xcloom-edge-relay`) serves the same `/v1/edge/pair-codes` endpoints as the Cloudflare relay.

### Relay connection on the device

- After a failed poll, and when the app returns to the foreground, the next poll asks the relay to answer at once instead of long-polling, so the status turns paired as soon as the relay answers and queued patches arrive with it.
- In the background the device sends no requests and counts no failures; a return to the foreground restarts a tunnel that failed because the relay was unreachable, and leaves one the relay refused (`401`, `404 edge_room_gone`, `409`) failed.
- Requests to an HTTPS relay ask for HTTP/3. The device opens fresh connections after a return to the foreground, a network change (`NWPathMonitor`), a timeout, or a dropped reused connection, which is retried once. The timeout of the quick check follows the measured round trip (RFC 6298) instead of a fixed value.

### Dev tools in the app

- Compare, Circle & Pin, Capture 15s Trace, the version rows and Return to Baseline answered a tap only with a press animation; they now act on a finger tap and on a VoiceOver double tap, and a drag that starts on a tile scrolls the sheet.
- Compare shows a Before / After curtain: drag the divider or jump to Before, Split or After. Each page keeps its own Before snapshot (up to 8 pages). On an unfolded iPhone Duo the divider stays off the crease.
- Circle & Pin queues up to 12 comments across pages and sends them together (Send all). Each pin names the circled SwiftUI or UIKit elements and comes with a screenshot marked with numbered red circles. Text inputs never give their text, and they are covered in screenshots.
- The overlay uses Liquid Glass on iOS 26 and later, and falls back to the earlier look on older versions and with Reduce Transparency.

### Hot reload

- A change to one Swift file now takes effect when an earlier reload had patched the same file together with a file that calls it. The runtime updates the replacement slots inside earlier patches too; before, the earlier patch kept calling its own old copy while the reload reported success. Device acknowledgements report `slot_writes` and `patch_slot_writes`.

### CLI

- New `xcloom tunnel wait --for paired|ack|pin|trace|feedback|any`: blocks until the device pairs, acknowledges a patch, or sends a pin or trace, then prints one event (`--json`). Feedback is read from `events.jsonl`, which `preview --live` appends after saving each item; `--since-seq` resumes a loop without missing an event. A relay that does not answer, or answers 5xx, 408 or 429, does not end the wait. `preview --live` prints the room id and this command. The MCP tool `xcloom_tunnel` has a matching `wait` action.
- `xcloom preview` with `--p12`, or `--cert` and `--key`, builds the app unsigned and signs the `.dev` bundle with that material, instead of failing with `XCLOOM-SIGN-KEYCHAIN-UNIMPORTED`.
- Signing keeps the `com.apple.token` keychain group as it is when the profile grants it, instead of renaming it under the team prefix, and drops macOS-only sandbox entitlements from iOS bundles, so a multiplatform target passes the device-install check.
- A password in a URL that a usage error repeats (`xcloom build 'https://user:pass@host'`) is shown as `<redacted>`, also when it contains `]`, `"`, `<` or `>`.
- `run --device macos` reports `launch_failed` with the reason when the app cannot open; `run` and `dev` report a failed build as `build` does. An XcodeGen project without a deployment target builds with the SDK default and says so (`XCLOOM-DEPLOYMENT-TARGET-DEFAULT`).
- `matrix --states` and `--devices` are checked before any build. `xcloom clean` prints binary units and `~` paths. `init` reports a broken `.xcloom.json` as `build` does. `install.sh` and `xcloom version` print no telemetry notice when it is turned off.

## [0.10.4] - 2026-12-04

### Changed behaviour

- `--method` (`preflight`, `pack-ipa`, `ci`) and `.xcloom.json` `export.method` reject unknown values with a usage or `invalid_config` error (exit code `2`) and suggest the closest method; before, an unknown value was checked as `app-store`.
- `xcloom clean --cas` removes every local compilation cache under the cache root (`cas-l1`, `direct-cas`, `untrusted/direct-cas`, `global-direct-cas`, including the shared module cache); before, it removed only `cas-l1`.

### Build

- The Clang module cache is shared by every worktree that builds with the same cache root (trusted and untrusted builds keep separate caches). A new worktree no longer rebuilds the SDK modules on its first compile. In one `xcloom bench` run on the bundled sample app with this release (3 rounds, `tests/corpus/bench/bench-showcase-v0.10.4/`), the first one-line edit in a new worktree took 0.66 s against 2.45 s for `xcodebuild` (3.71x), and the first build in a new worktree 0.12 s against 7.25 s. No run from before the change was recorded, so there is no before value to compare.
- `xcloom run --device macos` runs a SwiftPM executable product directly, passing stdin, stdout, stderr and the exit code through, as `swift run` does; the build summary labels such a product `bin`.
- An unreachable read-only `--remote-cas` no longer fails the build: it builds locally and prints one line saying so. `--remote-cas-required` keeps the failure (`remote_cache_unreachable`).
- The build summary counts `N of M compile steps from cache` and shows `saved ≥X` when some reused entries carry no recorded compile time. The live progress line names the target being compiled, and output that is not a terminal gets one line per finished target.
- `xcloom bench` prints a line as each scenario finishes and ends with a one-line summary.

### CLI

- `matrix --states` and `--engine` are checked before any build work, with exit code `2` and the closest valid value.
- Passwords and tokens in URLs (`https://user:password@host`) are replaced with `<redacted>` in echoed command lines, error messages and `--json` errors.
- `xcloom explain` accepts a bare error code such as `build_failed` and covers every code the CLI emits; it exits with `1` when nothing matches. Compile failures in `--json` name the first error location and suggest `xcloom build`.
- `xcloom --help` lists 18 core commands, wraps to the terminal width and ends with three "Start here" examples; `xcloom help --all` lists every command. `xcloom version` prints the version.
- `xcloom cache stats` measures every folder under the cache root and names the command that cleans each.
- `xcloom init` sets up only the coding agent it runs in (other editors are listed as optional steps), and reports `restart_required` only when an MCP configuration changed. On a repository with only `project.yml`, `init --dry-run` and `build --dry-run` recognize XcodeGen.
- The local MCP server rejects an unknown `action` or tool name before running it and suggests the closest one. `xcloom tokens create` against XCLoom Cloud points to the Console before sending any request.
- A used or expired install link from a local `xcloom preview` shows an expired page in a browser instead of a JSON body.

### Documentation

- The remote MCP setup lists the sign-in (OAuth) command first and the bearer-token form second, with a note on Codex tool timeouts.

## [0.10.3] - 2026-12-03

### Build

- Fix a Direct Engine bug where a build that reused a previous build directory could pass a stale or missing module map for a SwiftPM C target to the compiler: on a reused build VM every build after the first failed with `module map file ... not found`, and a local build whose checkouts had moved could compile against old headers without an error. A staged module map directory is now reused only when it still points at the current files.
- `build --json` reports only what the current build did: a no-change rebuild no longer carries timings and cache outcomes from the previous build. The list of fallbacks the engine took is now `perf_audit.fallbacks`.

### CLI

- `xcloom init` in a repository that already has `.xcloom.json` keeps the file unchanged and sets up everything else (MCP config, agent skills, the Claude Code hook, merge drivers, `.gitignore` entries); `--force` regenerates it. The output is a short aligned list with shortened paths.
- Every `next_command` in a `--json` or MCP error is a command that runs as written; explanations that used to follow some commands in parentheses moved into `likely_cause`.
- An invalid value in `.xcloom.json` (such as an unknown `platform`) is reported as `invalid_config` with the file, field, valid values and a suggestion, and exits with code `2`; `doctor` names the field to change. Text after the JSON object is reported as a syntax error.
- `--repo` pointing at a directory that does not exist is reported as `repo_not_found` with the command to rerun.
- A missing required MCP argument returns a `usage_error` result that includes the call with the argument filled in.
- `--help` lists the default `matrix` states correctly (Light, Dark, Compact SE, Dark + AX-XXXL; RTL with `--states`), documents all `--json` error fields, and uses plain one-line descriptions. Commands not shown by default are listed under "Low-level commands" in `xcloom help --all`; `tunnel` is now on the main help page and `verify` moved to the low-level list.
- `xcloom sim status` shows host memory in GiB, and the Linux tool lists name the `cache` command.
- The Claude Code hook says that its suggested next command rebuilds and relaunches the app.

### Documentation

- README, agent setup, remote cache, worktree cache and skill documents were corrected and shortened: `cache serve` and `cache why` replace older command names, the `init` and MCP setup descriptions match the CLI, and S3/R2 remote cache configuration is documented.
- GitHub releases now include the matching section of this changelog as release notes.

## [0.10.2] - 2026-12-03

### Build and Hot Reload

- Fix a Direct Engine cache bug: after a failed Swift compile, a later incremental build could compile the stale sources left from the failed attempt, either failing with errors from code that no longer exists or producing an app with old code that was then stored in the shared cache. Swift whole-target and per-file cache keys are versioned so entries written by earlier releases are not reused; the first build after upgrading recompiles Swift targets once.
- Show a live one-line progress status during `xcloom build` on a terminal, and a short summary (`Built <Scheme> (<Config>) in <time> · <engine> · cache <hits>/<total>`, plus time saved when cache hits recorded it, the app path, and the next command).
- Parse `xcodebuild` progress lines by task kind and target, so the fallback engine no longer prints truncated lines.
- `xcloom bench` runs on XcodeGen projects (including ones with a gitignored `.xcodeproj`) and reports errors against the user's repository.
- `xcloom run` on an interactive terminal keeps its simulator booted for `xcloom hot --reload` under an idle TTL lease; `--json`, CI, and `--no-keep-sim` release it on exit. `hot --reload` reuses the simulator `run` recorded and reports a missing app once, with the command to start it.
- `xcloom dev` and `xcloom lsp` exit with an error in a directory without a project instead of waiting or writing configuration.

### CLI

- `--platform` and `.xcloom.json` `platform` reject unknown values (exit code `2`) and list the valid ones, instead of building for an iOS device.
- xcodebuild-style flags (`-scheme`, `-workspace`, `-project`, `-destination`, `-configuration`, `-sdk`) get the equivalent `xcloom` command line.
- `--json` errors carry `summary`, `likely_cause`, and `next_command` next to `code`, `message`, and `exit_code`; scheme errors add `available_schemes`. Values of secret-bearing flags are never repeated in suggested commands.
- `xcloom preflight` runs the simulator precheck on simulator builds and collapses repeated findings into one line; App Store checks on device builds are unchanged.
- `xcloom doctor` groups problems by root cause with one fix each, recognizes SwiftPM packages, and keeps raw probe details under `--verbose`.
- `--help` uses color, groups the `build` and `sim` options, and lists `hot`; shell completions and `xcloom --json` no longer expose internal commands. `xcloom sim status` fits the terminal width, and `xcloom disk` and `xcloom cache stats` use the same binary units.
- Logged-out cloud commands share one error code (`XCLOOM-CLOUD-LOGIN-REQUIRED`) and point to `xcloom login`; `xcloom tokens create` with a CLI login token explains that tokens are created in the Console.

### Agents and MCP

- `xcloom mcp --profile core|full` (or `XCLOOM_MCP_PROFILE`): the default `core` profile lists 11 tools in under 14 KiB; every tool and argument stays callable in both profiles. MCP results are compact JSON without empty fields (`full_output: true` returns everything), and the server sends short `instructions` on `initialize`.
- MCP error results carry the same error fields as `--json`, and a call missing a required argument gets the call to make. Read-only and destructive tool annotations are corrected.
- `xcloom init` installs agent skills in the user's home directory (`--repo-skills` keeps the old layout), keeps merge drivers in `.git`, adds a Claude Code hot-reload hook to `.claude/settings.local.json` (`--skip-claude-hook` turns it off), and backs up edited local settings under `.xcloom/backups/`, which git ignores.
- The Claude Code hook stays silent when there is nothing to reload, and tells the agent in one or two lines when a patch applied, needs a rebuild, or did not compile.

## [0.10.1] - 2026-12-02

### Direct Build Engine

- Support iOS 18+ `ExtensionKit` app extension embedding (`PBXCopyFilesBuildPhase` `dstSubfolderSpec=1` with `dstPath="Extensions"`), rejecting conflicting `PlugIns` and `Extensions` destinations and macOS `spec=1`.
- Support `COREML_CODEGEN_LANGUAGE = None` so `.mlmodel` assets compile and bundle into `.mlmodelc` via `coremlc compile` without generating unwanted Swift/ObjC wrappers, isolated by CAS key.
- Fix Release Whole-Module Optimization (`WMO`) `swift-driver` `-index-store-path` index filename mismatches for multi-file targets by emitting `-num-threads >= 1` with `-output-file-map`.

### Verification, Cache, and Security Hardening

- Add single-command PR verification loop (`xcloom verify pr`) combining build, affected tests, binary size, and preflight checks.
- Add `xcloom build --products-dir <DIR>` for deterministic `Build/Products`-compatible product placement across Direct Engine, `xcodebuild` fallback, and product reuse, plus `xcloom ci lint` (and MCP `xcloom_ci action=lint`) to catch common GitHub Actions workflow pitfalls.
- Improve Cloud CLI ergonomics: allow dirty working trees by default on `xcloom build --remote` (keeping `archive` and `testflight` clean-tree strict, with `--require-clean` and `.xcloom.json` `remote_dirty: false` opt-in), revoke the presented token on `xcloom logout`, show Hosted Beta waitlist guidance in `xcloom login`/`whoami` and remote errors, and format billing and quota limits in USD.
- Add live streaming remote build progress, a shared bare-`git` SwiftPM cache (`spm-v2`) that runs `git fsck --full --strict` and checks `Package.resolved` pins before reusing a cached repository, and PR cards.
- Enforce strict one-way `XCLOOM_UNTRUSTED_PR` escalation across both `xcloom build` and `xcloom xcodebuild`, threading `XCLOOM_REMOTE_CAS_READ_ONLY` and isolated untrusted cache paths, with an explicit stderr hint when `xcloom xcodebuild` sees an HTTP(S) `XCLOOM_REMOTE_CAS_URL`.
- Upgrade opt-out anonymous CLI telemetry to the documented 32-field allowlist routed to `https://telemetry.xcloom.dev/v1/telemetry`.

## [0.10.0] - 2026-11-27

Initial public Fair Source release (`FSL-1.1-ALv2`, converting to `Apache-2.0` two years after release) alongside `Apache-2.0` agent skills and plugin manifests.

### Build, Cache, and Project Tooling

- Direct Apple build engine (`xcloom build --engine direct`) supporting `.xcodeproj`, `.xcworkspace`, SwiftPM, Metal shaders, XcodeGen, Tuist, and CocoaPods (and locating Apple projects inside `ios/`, `iosApp/`, `apple/`, or `macos/` subdirectories by directory name for React Native, Expo, Flutter, and KMP repositories).
- Worktree-independent local content-addressed compilation cache (`xcloom-cas`) with optional remote backends (`s3://`, `r2://`, `file://`) and `.xcloom-gen-stamp` project-generator skip.
- Affected-test discovery (`xcloom test --affected`), Xcode build log and diagnostic explanation (`xcloom explain`), `.pbxproj` / `.xcstrings` / migration 3-way semantic merge (`xcloom merge`), and APFS clonefile dependency snapshots.

### Simulator, Device, and Visual QA

- Slim iOS Simulator daemon boot and PID/TTL lease manager (`xcloom sim`), resident simulator daemon, and focus-free macOS/Simulator accessibility automation (`tree`, `tap`, `type`, `assert`, `screenshot`, `sim snapshot`).
- 4-state UI matrix sweep (`xcloom matrix`), PR visual regression diffs (`xcloom diff-ui`), animated state-tree exploration with APFS copy-on-write state restore (`xcloom ux explore`, offline HTML report, `.uxpack.tar.gz` verification), 120Hz runtime hitch/feel probes (`xcloom feel`), flight recorder capsules (`xcloom repro`), and network/peripheral sandboxing (`xcloom sandbox`).
- Single-file Swift hot-reload dylib patching (`xcloom hot`), multi-branch `.dev` switcher (`xcloom branch`), headless Canvas preview DAG API (`xcloom canvas`), and end-to-end encrypted off-LAN OTA preview and tunnel transport (`xcloom preview`, `xcloom tunnel`, `xcloom ota`).

### Signing, Packaging, Analysis, and Distribution

- Keychain-less Mach-O and bundle code signing with CMS signatures and DER entitlements (`xcloom sign`), `.xcassets` to `Assets.car` BOMStore and VectorGlyph compilation (`xcloom car`), `.xcarchive` and `.ipa` packaging (`xcloom pack-ipa`), and differential archive equivalence checks (`xcloom verify diff-ipa`).
- Offline App Store `ITMS-*` and Guideline 2.5.2 binary verification (`xcloom preflight`), binary size treemap and dead-code analysis (`xcloom xray`), and offline DWARF 5 crash symbolication (`xcloom symbolicate`, `xcloom crash`).
- App Store Connect certificate/profile provisioning, device registration, and TestFlight upload (`xcloom provision`, `xcloom testflight`).

### Agent, CI, and Packaging Integrations

- 65 public Fair Source CLI subcommands and 37 `xcloom_*` JSON-RPC 2.0 stdio MCP tools (`xcloom mcp`), with zero-drift skill parity checks (`xcloom skill check`).
- `Apache-2.0` companion skills and manifests for Claude Code, Codex, Cursor, and Gemini CLI, plus MCP registry (`server.json`) metadata.
- Composite GitHub Action (`deploy/github-actions/xcloom/action.yml`), release binaries for macOS (`arm64`, `x86_64`, deployment target macOS 14.0) and Linux (`x86_64`, `aarch64`, glibc 2.28), Homebrew formula (`xcloom/tap/xcloom`), and transparent opt-out CLI telemetry (20-field allowlist, disabled on first run and in CI, read-only `status`, disable with `xcloom telemetry off` or `DO_NOT_TRACK=1`).
- XCLoom Cloud, Linux cross-builds, and the Canvas Studio web UI are commercial extensions distributed separately; see [docs/licensing.md](docs/licensing.md).
