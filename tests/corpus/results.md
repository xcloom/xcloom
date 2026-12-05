# Open-Source Corpus Validation Ledger

Recorded on 2026-11-19 against `tests/corpus/corpus.json` (16 pinned open-source iOS repositories) using `xcloom 0.10.0` and Xcode `27.1` (`27A9275`) on Apple Silicon macOS.

## Test Protocol and Isolation

Every third-party checkout and build ran under untrusted isolation:

- Build directory: ephemeral `/tmp/xcloom-corpus-*` (one repository at a time; clone and DerivedData deleted after each measurement).
- Environment: `env -i` with minimal `PATH`, isolated `TMPDIR`, empty ephemeral `HOME`, `XCLOOM_LOCAL_CACHE_DIR`, and `XCLOOM_LOCAL_DERIVED_DATA_DIR`. Real `$HOME` credentials were never exposed.
- Flags held off: `XCLOOM_CACHE_REUSE_PRODUCTS` and `XCLOOM_CAS_NORMALIZE_MACRO_PLUGINS` remained disabled. `xcloom frameworks prepare` was never run on third-party repositories.
- Build command per tested app (`platform=ios-simulator`, `ARCHS=arm64`, `CODE_SIGNING_ALLOWED=NO`):

```sh
xcloom build --local --json --explain-cache \
  --repo <ephemeral-repo> \
  --fallback-config <ephemeral-config>.xcloom.json \
  --platform ios-simulator
```

- Audit-before-run setup policy: every setup script was read line-by-line before any execution.
  - Repositories whose setup only copies/generates files or installs repo-local dependencies inside the repository directory (no `brew bundle`, no `brew install`, no `sudo`, no global `gem install`, no edits outside the repository, no unpinned `curl | bash`, and all required tools installed locally) were set up under isolated `HOME` and built (`icecubes`, `kickstarter-ios`, and `wikipedia-ios` using only its audited repo-local config helper `scripts/setup_bundle_id ci`, skipping `scripts/setup:4` `scripts/brew_install`). `home-assistant-ios` was built without `bundle install` (Fastlane-only tooling).
  - Repositories whose setup mutates the host, pipes unpinned remote scripts into `bash`, edits files outside the repository, or requires a host toolchain not installed on this machine (`yarn`, `pod`, `flutter`) were not built and remain recorded as `not_run` with the exact script path, line number(s), and command.
  - All 66 `.xcassets` catalogs across all 16 repositories were compiled with `xcloom car compile --json --platform ios` and checked with `/usr/bin/assetutil --info`, because reading `.xcassets` executes no third-party code.
- Attribution:
  - `corpus-e2e-runner`: `apple-backyard-birds`, `apple-food-truck` (cold build, sign, preflight, xray, car), `netnewswire` (xcloom build, sign, preflight, xray, car), and `swiftfin`.
  - `corpus-batch-2`: `apple-food-truck` L1 simulator launch, `netnewswire` native `xcodebuild` control, `icecubes`, `signal-ios`, and initial `home-assistant-ios` ENOSPC probe.
  - `corpus-batch-3`: `home-assistant-ios` clean retry (342 GiB free on `/System/Volumes/Data`), line-by-line setup audit of all 9 previously `not_run` repositories, full build and verification of `kickstarter-ios` and `wikipedia-ios`, and `.xcassets` verification across the remaining 9 repositories (42 new catalogs, 66 total).

## Complete 16-App Ledger

| App ID | Pinned Commit SHA | Build Status | Wall Time | `xcloom sign --adhoc` + `codesign --verify --deep --strict` | `xcloom preflight --json` (`app-store`) | `xcloom xray --json` | `xcloom car compile` (`assetutil`-accepted, not `actool` parity) | L1 Simulator Launch |
|---|---|---|---|---|---|---|---|---|
| `apple-backyard-birds` | `1843d5655bf884b501e2889ad9862ec58978fdbe` | FAIL (`rc=1`, upstream Xcode 27.1 target cycle; confirmed on native `xcodebuild`) | 31.46s | N/A (build failed; partial `.app` triggered Bug #2 in the initial run) | N/A | N/A | 0/2 compiled; 2/2 fail-closed (`XCLOOM-CAR-UNSUPPORTED`, PDF clipping paths `W / W*`) | N/A |
| `apple-food-truck` | `3954a769e99f3cc53297d94f2b960ceb2665b3d6` | PASS (`rc=0`, 303 cacheable / 430 total tasks) | 23.84s (25.44s L1 rebuild) | PASS (0.65s, 8 items incl. `Widgets.appex`; `codesign` `rc=0` in 0.03s) | EXPECTED FAIL (0.25s, 16 passed, 4 sim/ad-hoc errors: `ITMS-90208` x2, `ITMS-90045`, `ITMS-90047`; 1 warn `ITMS-91053`; 0 false positives) | PASS (0.17s, 63.06 MB / 55.75 MB gz, 6 binaries, 4 `Assets.car`) | 2/2 PASS (`App`: 15 renditions / 705 KB; `FoodTruckKit`: 516 renditions / 33.25 MB; `assetutil` `rc=0`) | PASS (`iPhone 18 Pro` iOS 27.3, PID 55556 alive at 3s, 1206x2622 UI frame verified) |
| `artsy-eigen` | `2090597b0f2a0be0b2d4d8ad18a12fcf3d8f83fc` | `not_run` (audited: `package.json:8` requires `yarn` 4.18.1 and `package.json:61` runs `bundle exec npx pod-install`, neither `yarn` nor `pod` installed; `scripts/setup/post-pod-install.rb:5-14` edits/deletes `~/.netrc` outside repo) | - | - | - | - | 4/4 PASS (52 renditions total; all `assetutil` `rc=0`) | - |
| `element-ios` | `7ba8beb088978786a6fc0aa3c9324a33ee77c38a` | `not_run` (audited: `setup_project.sh:26` runs `bundle exec fastlane point_dependencies_to_same_feature` and `setup_project.sh:30` runs `pod install`; CocoaPods `pod` not installed; `Podfile:14-15` references `matrix-ios-sdk` submodule) | - | - | - | - | 2/3 PASS (29 renditions), 1/3 fail-closed (Bug #6a: PDF `/Pattern` `runtime_error`) | - |
| `firefox-ios` | `d0d614aa78d554224f5e2ae30c1b44dda9d89372` | `not_run` (audited: `bootstrap.sh:29` pipes unpinned remote `https://raw.githubusercontent.com/mozilla/application-services/main/components/nimbus/ios/scripts/bootstrap.sh` into `bash`; `bootstrap.sh:38` runs unpinned `npm install`) | - | - | - | - | 12/19 PASS (310 renditions), 6/19 fail-closed (1 `XCLOOM-CAR-UNSUPPORTED` PDF clipping, 5 Bug #6a PDF `/Pattern`), 1/19 Bug #8 (PDF `FlateDecode` incomplete deflate stream) | - |
| `home-assistant-ios` | `ac2896d2f14a0e80d18e612eef7633d06b5be501` | PASS (`rc=0`, 2,613 cacheable / 8,277 total tasks; probed without `bundle install` after internal disk cleared to 342 GiB free) | 258.03s | PASS (4.30s, 124 items incl. 7 `.appex`, `HomeAssistant-WatchApp.app`, 8 frameworks; `codesign` `rc=0` in 0.23s) | EXPECTED FAIL (3.81s, 50 passed, 23 errors: `ITMS-90208` x19 [16 sim slices, 1 `WebRTC` x86_64/arm64 conflict, 2 `Widgets.appex` minos 17.0 > host 16.4], `ITMS-90205` x1 `HAKit.framework/Modules`, `ITMS-90087` x1 `WebRTC`, `ITMS-90045`, `ITMS-90047`; 1 warn `ITMS-91053`) | PASS (2.52s, 423.66 MB / 205.97 MB gz, 45 binaries, 6 `Assets.car`) | 2/7 PASS (31 renditions), 1/7 fail-closed (PDF clipping), 4/7 XCLoom bugs (2 Bug #3 SF Symbols, 1 Bug #4 invalid BOM, 1 Bug #6b `16-mac.png`) | Not run |
| `icecubes` | `98098b9c4b5928f89f338203193c2bf40ab7f38c` | PASS (`rc=0`, 1,398 cacheable / 3,219 total tasks; setup: `cp IceCubesApp.xcconfig.template IceCubesApp.xcconfig`) | 146.81s | PASS (2.45s, 27 items incl. 4 `.appex`; `codesign` `rc=0` in 0.08s) | EXPECTED FAIL (1.82s, 25 passed, 7 sim/ad-hoc errors: `ITMS-90208` x5, `ITMS-90045`, `ITMS-90047`; 1 warn `ITMS-91053`; 0 false positives) | PASS (2.59s, 305.58 MB / 174.69 MB gz, 15 binaries, 7 `Assets.car`) | 2/5 PASS (7 renditions), 3/5 XCLoom bugs (1 Bug #3 SF Symbols `Template v.4.0`, 1 Bug #4 empty-catalog invalid BOM, 1 Bugs #4/#5 silent system-color drop + invalid BOM) | Not run |
| `immich-mobile` | `ac9362f1010b590825d6090804c7d784d54d610c` | `not_run` (audited: `mobile/mise.toml:155` runs `flutter pub get` and `mobile/mise.toml:213` runs `cd ios && pod install`; `mobile/ios/Podfile:14-16` requires Flutter `Generated.xcconfig`; neither `flutter` nor `pod` installed) | - | - | - | - | 1/2 PASS (12 renditions), 1/2 Bug #4 (empty-catalog invalid BOM on `WidgetExtension/Assets.xcassets`) | - |
| `kickstarter-ios` | `2c710dec9ec2e96f3739a42078c77c7306d1f066` | PASS (`rc=0`, 2,480 cacheable / 7,050 total tasks; audited `Makefile:68,72-76,161-172` repo-local `make dependencies`) | 225.07s | PASS (2.03s, 52 items incl. `RichPushNotifications.appex`, 10 frameworks; `codesign` `rc=0` in 0.15s) | EXPECTED FAIL (1.12s, 37 passed, 22 errors: `ITMS-90208` x20 [12 sim slices, 8 Firebase/Google frameworks minos 100.0 > host 18.0], `ITMS-90045`, `ITMS-90047`; 0 warnings) | PASS (3.53s, 208.09 MB / 118.05 MB gz, 16 binaries, 9 `Assets.car`) | 0/3 compiled; 3/3 fail-closed (`XCLOOM-CAR-UNSUPPORTED`: 105, 105, and 127 entries with PDF clipping paths / explicit-scale SVG) | Not run |
| `kiwix-apple` | `f3ae90cbe80eb076a6a3d0f5b37ce6c1dcd922f6` | `not_run` (audited: `README.md:55` runs `brew bundle` against `Brewfile:1-14`, installing `pre-commit`/`xcodegen`/`curl` and running `pre-commit install` + `curl ... libkiwix_xcframework-14.2.1-2.tar.gz \| tar -x` for `project.yml:73`) | - | - | - | - | 0/2 compiled; 1/2 fail-closed (`XCLOOM-CAR-UNSUPPORTED` SVG `url(#_Linear1)`), 1/2 Bug #7 (WebP `AppIcon.appiconset/1024.png` rejected with `Invalid PNG signature`; `actool` `rc=0`) | - |
| `localsend` | `541689d1a4e8fd552772109b82ae75ecd7722afd` | `not_run` (audited: `CONTRIBUTING.md:21-22` runs `flutter pub get` and `dart run build_runner build -d`; `app/ios/Podfile:14-16,34-40` requires Flutter `Generated.xcconfig` and `pod install`; neither `flutter` nor `pod` installed) | - | - | - | - | 2/2 PASS (20 renditions total; all `assetutil` `rc=0`) | - |
| `mattermost-mobile` | `342739ee2d02b8be4411b7bef4c29ac258759ba6` | `not_run` (audited: `scripts/preinstall.sh:5,11,15` runs host-global `gem install bundler --version 2.5.11` and `npm run ios-gems` for CocoaPods; `scripts/postinstall.sh:10` runs `npm run pod-install`; `pod` not installed) | - | - | - | - | 2/2 PASS (67 renditions total; all `assetutil` `rc=0`) | - |
| `netnewswire` | `cf07204cce7f1c5371140eb314a01bec6b840965` | FAIL cold (`rc=1`; identical failure on native `xcodebuild`) / PASS 2nd run once `SecretKey.swift` exists | 69.09s cold / 19.34s 2nd run | PASS (0.30s on 2nd-run `.app`, 26 items incl. Share + Widget `.appex`; `codesign` `rc=0` in 0.03s) | EXPECTED FAIL (0.26s, 50 passed, 20 sim/ad-hoc errors: `ITMS-90208` x18, `ITMS-90045`, `ITMS-90047`; 0 false positives) | PASS (0.29s, 43.71 MB / 27.34 MB gz, 24 binaries, 3 `Assets.car`) | 1/2 PASS (`Widget`: 9 renditions / 2.31 MB), 1/2 fail-closed (`iOS`: `XCLOOM-CAR-UNSUPPORTED`, PDF text + clipping paths) | Not run |
| `signal-ios` | `a690a26d2cfe1bc15f99d73d2ef2054d41ba5e45` | PASS (`rc=0`, 1,263 cacheable / 5,467 total tasks) | 160.93s | PASS (3.10s, 45 items incl. `SignalNSE.appex`, `SignalShareExtension.appex`, `LibSignalClient`, `SignalRingRTC`, `SQLCipher`; `codesign` `rc=0` in 0.10s) | EXPECTED FAIL (4.48s, 56 passed, 25 sim/ad-hoc errors: `ITMS-90208` x22, `ITMS-90045`, `ITMS-90047`, `ITMS-90087` x1 on `WebRTC.framework` sim slice; 0 warnings; 0 false positives) | PASS (3.27s, 469.05 MB / 250.31 MB gz, 27 binaries, 3 `Assets.car`) | 2/4 PASS (`AppIcon`: 12 renditions / 188.7 KB; `NSE-Images`: 8 renditions / 48.6 KB), 1/4 fail-closed (Bug #6a: PDF `/Pattern` `runtime_error`), 1/4 Bug #3 (`Symbols`: SF Symbols `Template v.5.0`) | Not run |
| `swiftfin` | `5d48ca973c9e4891a416096c72b06a01dc6f3078` | PASS (`rc=0`, 2,100 cacheable / 6,172 total tasks) | 163.72s | PASS (2.21s, 13 items incl. `GoogleCast.framework`, `Libmpv.framework`; `codesign` `rc=0` in 0.12s) | EXPECTED FAIL (1.88s, 18 passed, 9 sim/ad-hoc errors: `ITMS-90208` x5, `ITMS-90087` x2, `ITMS-90045`, `ITMS-90047`; 0 false positives) | PASS (3.51s, 297.46 MB / 152.59 MB gz, 6 binaries, 1 `Assets.car`) | 0/2 compiled; 1/2 Bug #3 (`Shared`: SF Symbols `Template v.4.0`), 1/2 fail-closed (`Swiftfin`: `XCLOOM-CAR-UNSUPPORTED`, 6 SVGs with `url(#linearGradient-1)`) | Not run |
| `wikipedia-ios` | `11a763dea0c88c140ff8888772aa87ce6fa00c40` | PASS (`rc=0`, 1,104 cacheable / 3,564 total tasks; `scripts/setup:4` `scripts/brew_install:4,11` skipped; ran only audited repo-local `scripts/setup_bundle_id ci` lines 7-24) | 138.27s | PASS (2.74s, 40 items incl. 4 `.appex`, `RiveRuntime.framework`, `WMF.framework`; `codesign` `rc=0` in 0.30s) | EXPECTED FAIL (2.66s, 30 passed, 11 sim/ad-hoc errors: `ITMS-90208` x8, `ITMS-90087` x1 `RiveRuntime.framework`, `ITMS-90045`, `ITMS-90047`; 0 warnings) | PASS (1.61s, 323.67 MB / 177.74 MB gz, 15 binaries, 8 `Assets.car`) | 0/5 compiled; 5/5 fail-closed (3 `XCLOOM-CAR-UNSUPPORTED` [PDF clipping paths, `.stickerpack`/`.stickersiconset`], 2 Bug #6a PDF `/Pattern`) | Not run |

### Summary Counts (16 Apps)

- Built to complete `.app` and verified through `sign --adhoc` + `codesign`, `preflight`, and `xray`: **8 apps** (`apple-food-truck`, `home-assistant-ios`, `icecubes`, `kickstarter-ios`, `netnewswire` on 2nd run, `signal-ios`, `swiftfin`, `wikipedia-ios`).
- Failed cold build due to upstream/Xcode 27.1 incompatibility confirmed on plain native `/usr/bin/xcodebuild`: **1 app** (`apple-backyard-birds`; `netnewswire` also fails on cold 1st run for the same upstream reason and passes on 2nd run).
- Not run after line-by-line setup audit (host-mutating scripts, unpinned `curl | bash`, edits outside repo, or missing `yarn`/`pod`/`flutter` host toolchains): **7 apps** (`artsy-eigen`, `element-ios`, `firefox-ios`, `immich-mobile`, `kiwix-apple`, `localsend`, `mattermost-mobile`).
- End-to-end L1 simulator install and launch verified: **1 app** (`apple-food-truck`).
- Signing parity: **8/8** complete built apps passed `xcloom sign --adhoc` and Apple `/usr/bin/codesign --verify --deep --strict` (**335 total signed items** across 8 bundles, including 22 app extensions, 1 embedded watchOS app, and third-party frameworks).
- Preflight parity: all 8 complete built apps completed `xcloom preflight --json --method app-store`; reported errors were simulator/ad-hoc build artifacts (`ITMS-90208` simulator slices and `MinimumOSVersion` mismatches, `ITMS-90087` simulator architectures in embedded frameworks, `ITMS-90205` Debug `Modules/` directory in `HAKit.framework`, `ITMS-90045` missing DER entitlements, `ITMS-90047` missing `beta-reports-active`).

## Setup Script Audit Details (9 Previously `not_run` Apps)

| App ID | Setup Script(s) Inspected | Decision | Exact Finding |
|---|---|---|---|
| `artsy-eigen` | `package.json:8,61-63,70`, `scripts/setup/setup-env-for-oss:1-22`, `scripts/setup/post-pod-install.rb:1-17`, `scripts/setup/update-echo:1-6` | `not_run` | `package.json:8` requires `yarn` `4.18.1` (`yarn` not installed); `package.json:61` runs `cd ios; bundle exec npx pod-install; cd ..; ./scripts/setup/post-pod-install.rb` (`pod` not installed); `scripts/setup/post-pod-install.rb:5-14` edits or deletes `~/.netrc` outside the repository. |
| `element-ios` | `setup_project.sh:1-30`, `Podfile:1-40` | `not_run` | `setup_project.sh:26` runs `bundle exec fastlane point_dependencies_to_same_feature` and `setup_project.sh:30` runs `pod install` (`pod` not installed); `Podfile:14-15` also requires the `matrix-ios-sdk` submodule. |
| `firefox-ios` | `bootstrap.sh:1-67`, `scripts/install-swiftlint.sh:1-93` | `not_run` | `bootstrap.sh:29` runs `curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/mozilla/application-services/main/components/nimbus/ios/scripts/bootstrap.sh \| bash -s -- --directory ./firefox-ios/bin $NIMBUS_FML_FILE` (unpinned remote script piped to `bash`), and `bootstrap.sh:38` runs unpinned `npm install`. |
| `immich-mobile` | `mobile/mise.toml:149-215`, `mobile/ios/Podfile:1-35` | `not_run` | `mobile/mise.toml:155` runs `flutter pub get` and `mobile/mise.toml:213` runs `cd ios && pod install` (`mobile/ios/Podfile:14-16` requires Flutter's `Generated.xcconfig`); neither `flutter` nor `pod` is installed on this host. |
| `kickstarter-ios` | `Makefile:68-83,161-172` | **Audited safe; built** | `Makefile:68` (`dependencies: configs secrets`) only copies `Kickstarter-iOS/Configs/*.example` (`Makefile:72-76`) and falls back under empty `HOME` to copying `Configs/Secrets.swift.example` into `Frameworks/native-secrets/ios/Secrets.swift` and `KsApi/Sources/KsApi/Secrets.swift` (`Makefile:161-172`). No host mutations; built cleanly to `KickDebug.app`. |
| `kiwix-apple` | `README.md:51-58`, `Brewfile:1-14`, `project.yml:70-76` | `not_run` | `README.md:55` runs `brew bundle` against `Brewfile:1-14`, installing Homebrew packages `pre-commit`, `xcodegen`, `curl` (`Brewfile:1-3`) and executing `pre-commit install` (`Brewfile:6`) plus `curl -L -o - https://download.kiwix.org/release/libkiwix/libkiwix_xcframework-14.2.1-2.tar.gz \| tar -x --strip-components 2` (`Brewfile:7`) required for `CoreKiwix.xcframework` (`project.yml:73`). |
| `localsend` | `CONTRIBUTING.md:15-24`, `app/ios/Podfile:1-45` | `not_run` | `CONTRIBUTING.md:21-22` requires `flutter pub get` and `dart run build_runner build -d`; `app/ios/Podfile:14-16,34-40` requires Flutter's `Generated.xcconfig` and CocoaPods `pod install`; neither `flutter` nor `pod` is installed on this host. |
| `mattermost-mobile` | `scripts/preinstall.sh:1-17`, `scripts/postinstall.sh:1-50` | `not_run` | `scripts/preinstall.sh:11` runs host-global `gem install bundler --version 2.5.11`, `scripts/preinstall.sh:5,15` runs `npm run ios-gems` to install CocoaPods, and `scripts/postinstall.sh:10` runs `npm run pod-install` (`pod` not installed on host). |
| `wikipedia-ios` | `scripts/setup:1-10`, `scripts/brew_install:1-14`, `scripts/setup_git_hooks:1-7`, `scripts/setup_bundle_id:1-125` | **Host step skipped; built via repo-local config** | `scripts/setup:4` invokes `scripts/brew_install` (`scripts/brew_install:4,11`: `scripts/setup_homebrew` and `brew install clang-format swiftlint periphery`), which was NOT executed. Only `scripts/setup_bundle_id ci` (`scripts/setup_bundle_id:7-24`), which writes `Configurations/OpenSourceDebug.xcconfig` inside the repository and exits `0`, was run; `Wikipedia.xcodeproj` then built cleanly to `Wikipedia.app`. |

## L1 Simulator Install and Launch (`apple-food-truck`)

- Target bundle: `Food Truck.app` (`com.example.apple-samplecode.Food-Truck`), built with `xcloom build --local` (`25.44s`), ad-hoc signed with `xcloom sign --adhoc`, and verified with `/usr/bin/codesign --verify --deep --strict` (`valid on disk`, `satisfies its Designated Requirement`).
- Simulator: `iPhone 18 Pro` (iOS `27.3`), booted slim via `sim-boot`.
- Install and launch: `xcrun simctl install` succeeded; `xcrun simctl launch` returned PID `55556`.
- Runtime verification: process `55556` remained alive after 3s (`ps -p 55556`), and `xcrun simctl io screenshot` captured a 1.5 MB `1206x2622` PNG displaying the rendered Food Truck dashboard (truck header artwork, New Orders donut cards, and Forecast chart).
- Teardown: app terminated (`simctl terminate`), uninstalled (`simctl uninstall`), simulator shut down immediately (`simctl shutdown`), and `xcrun simctl list devices booted` confirmed 0 booted simulators.

## Native `xcodebuild` Control Checks

### `netnewswire` Cold-Build Failure Control

To verify whether `netnewswire` cold-build failure (`cannot find 'SecretKey' in scope`) was an XCLoom defect or upstream behavior, a fresh checkout at `cf07204cce7f1c5371140eb314a01bec6b840965` was built directly with plain `/usr/bin/xcodebuild` under identical isolation (`env -i`, empty ephemeral `HOME`, `-project NetNewsWire.xcodeproj -scheme NetNewsWire-iOS -destination 'generic/platform=iOS Simulator' ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build`):

- Result: plain `/usr/bin/xcodebuild` failed on the first cold run with `rc=65` in `32.75s`.
- Error: `Modules/Account/Sources/Account/Feedly/OAuthAuthorizationClient+Feedly.swift:18:39: error: cannot find 'SecretKey' in scope`.
- Mechanism: `Modules/Secrets/Sources/Secrets/` contained `SecretKey.swift.gyb` (no `SecretKey.swift`) before build start. During the build, `NetNewsWire-iOS.xcscheme`'s `<PreActions>` `ShellScriptAction` (`buildscripts/updateSecrets.sh`) ran and generated `SecretKey.swift`, but Xcode/SwiftPM had already scanned the local `Secrets` package directory before the pre-action executed. Once `SecretKey.swift` exists on disk, the second build succeeds (`19.34s` under `xcloom build --local`).
- Classification: upstream `NetNewsWire` / `corpus.json` `setup: []` inaccuracy, not an XCLoom bug.

### `apple-backyard-birds` Cold-Build Failure Control

- Plain `/usr/bin/xcodebuild` on `1843d5655bf884b501e2889ad9862ec58978fdbe` fails with the identical Xcode `27.1` error: `Cycle in dependencies between targets 'Backyard Birds' and 'Backyard Birds (Watch)'` through `GeneratedAssetSymbols.swift` / `Backyard_Birds-Swift.h`.
- Classification: upstream Apple sample incompatibility with Xcode `27.1`, not an XCLoom bug.

### `home-assistant-ios` Retry Resolution

- In batch-2, `home-assistant-ios` stopped at `340.57s` (`rc=1`) with `ENOSPC` while writing WatchSimulator `Matter.framework` PCM into `/tmp` when `/System/Volumes/Data` had 18 GiB free.
- In batch-3 (with 342 GiB free on `/System/Volumes/Data`), `home-assistant-ios` built cleanly without `bundle install` (`rc=0`, `258.03s`, 2,613 cacheable / 8,277 total tasks) to `Home Assistant Δ.app`, and passed `xcloom sign --adhoc` (124 items) + `/usr/bin/codesign --verify --deep --strict` (`rc=0`), `xcloom preflight`, and `xcloom xray`.

## Real-App `xcloom car compile` Coverage (All 16 Repositories)

Across all 16 pinned open-source repositories, 66 `.xcassets` catalogs were compiled with `xcloom car compile --json --platform ios`, checked for readability with `/usr/bin/assetutil --info`, and compared asset-by-asset against Apple `xcrun actool` + `CoreUI` (`tests/differential/checks/car.py`, `PIXEL_TOLERANCE = 2`).

Two checkpoints are recorded below:

- Initial post-rework pass: 19 / 66 non-empty exact `actool`/`car.py` parity, 34 / 66 `assetutil`-readable (`rc=0`), 3 / 66 empty both-skip (`rc=0`, no `Assets.car`), 25 / 66 structured `XCLOOM-CAR-UNSUPPORTED`, and 4 / 66 unstructured `runtime_error` (`icecubes` `avatar.heic` and 3 Home Assistant SF Symbol catalogs with `<path id="Baseline-S">`). One newly compiled catalog (`wikipedia-ios/Widgets/Extension/Assets.xcassets`) emitted approximate `W`/`W*` pixels (Δ3).
- Current follow-up pass: PDF `W`/`W*` clipping gated back to structured `XCLOOM-CAR-UNSUPPORTED`, `.heic`/`.heif` and missing-`Baseline-S` SF Symbol guides classified as structured `XCLOOM-CAR-UNSUPPORTED`, extension-driven encoding matched to `actool`, and `car.py` updated to pass empty both-skip catalogs. Results across all 66 catalogs:

| Outcome Category (Current Follow-Up Pass) | Catalogs | Share | Details |
|---|---|---|---|
| Exact non-empty `actool`/`car.py` parity (`rc=0`, `assetutil` `rc=0`, `car.py` PASS with 0 diffs) | 19 / 66 | 28.8% | `apple-food-truck` x1, `artsy-eigen` x2, `firefox-ios` x8, `home-assistant-ios` x2, `icecubes` x2, `mattermost-mobile` x1, `signal-ios` x2 (`apple-food-truck/App` + `home-assistant-ios/Widgets` + `icecubes/DesignSystem/Colors` moved to exact parity after system-color and idiom-filtering fixes) |
| Empty both-skip parity (`rc=0`, no `Assets.car` written by either compiler, `car.py` PASS) | 3 / 66 | 4.5% | `home-assistant-ios/WatchApp/Assets.xcassets`, `icecubes/IceCubesApp/Resources/Preview Assets.xcassets`, `immich-mobile/mobile/ios/WidgetExtension/Assets.xcassets` |
| `assetutil`-readable (`rc=0`, `assetutil` `rc=0`) with `car.py` differences or oracle error | 14 / 66 | 21.2% | 13 catalogs with pre-existing `car.py` diffs (`apple-food-truck/FoodTruckKit`, `artsy-eigen` x2, `element-ios` x2, `firefox-ios` x3, `icecubes/IceCubesActionExtension`, `immich-mobile/Runner`, `localsend/ios`, `mattermost-mobile/Mattermost`, `netnewswire/Widget`) plus 1 macOS-only catalog (`localsend/app/macos/Runner/Assets.xcassets`) that `actool` itself rejects under `--platform ios` |
| Fail-closed on unsupported features (`rc=1`, structured `XCLOOM-CAR-UNSUPPORTED`) | 30 / 66 | 45.5% | PDF clipping `W`/`W*`, PDF `/Pattern` and `/Do` XObjects, PDF text, SVG `url(#...)` paint servers and `<!ENTITY>`, explicit-scale vectors, WebP and HEIC/HEIF images, SF Symbols missing `<line>` `Baseline-S` guides, `.stickerpack`/`.stickersiconset` |
| Unstructured `runtime_error` (`rc=1` without `XCLOOM-CAR-UNSUPPORTED`) | 0 / 66 | 0.0% | Down from 4 / 66 in the initial post-rework pass |
| Total (`assetutil`-readable non-empty = 33 / 66; total `car.py` PASS = 22 / 66) | 66 / 66 | 100.0% | |

### Per-Catalog Breakdown (66 Catalogs Across 16 Apps)

| App ID | Catalog Path | `xcloom car compile` / `assetutil` (Current) | `actool` / `car.py` Parity (Current) | Output / Diagnostic |
|---|---|---|---|---|
| `apple-backyard-birds` | `BackyardBirdsData/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `apple-backyard-birds` | `Multiplatform/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `apple-food-truck` | `App/Assets.xcassets` | PASS (`assetutil` `rc=0`, 13 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` after system-color and idiom fixes |
| `apple-food-truck` | `FoodTruckKit/Sources/Assets.xcassets` | PASS (`assetutil` `rc=0`, 516 renditions) | `car.py` fail (18 diffs) | Pre-existing rendition/pixel diffs vs `actool` |
| `artsy-eigen` | `ios/Artsy/Colors.xcassets` | PASS (`assetutil` `rc=0`, 1 rendition) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `artsy-eigen` | `ios/Artsy/Images.xcassets` | PASS (`assetutil` `rc=0`, 10 renditions) | `car.py` fail (34 diffs) | Pre-existing diffs vs `actool` |
| `artsy-eigen` | `ios/Artsy/View_Controllers/Live_Auctions/Resources/LiveAuctionsAssets.xcassets` | PASS (`assetutil` `rc=0`, 22 renditions) | `car.py` fail (1 diff) | Pre-existing diff vs `actool` |
| `artsy-eigen` | `ios/ArtsyWidget/Assets.xcassets` | PASS (`assetutil` `rc=0`, 19 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `element-ios` | `Riot/Assets/Images.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and unsupported vector operators |
| `element-ios` | `Riot/Assets/SharedImages.xcassets` | PASS (`assetutil` `rc=0`, 22 renditions) | `car.py` fail (37 diffs) | Pre-existing diffs vs `actool` |
| `element-ios` | `Variants/Alpha/Riot/Assets/SharedImages.xcassets` | PASS (`assetutil` `rc=0`, 7 renditions) | `car.py` fail (31 diffs) | Pre-existing diffs vs `actool` |
| `firefox-ios` | `BrowserKit/Sources/OnboardingKit/Media.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `firefox-ios` | `BrowserKit/Sources/SiteImageView/BundledTopSitesFavicons.xcassets` | PASS (`assetutil` `rc=0`, 9 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `SampleBrowser/SampleBrowser/Assets.xcassets` | PASS (`assetutil` `rc=0`, 58 renditions) | `car.py` fail (168 diffs) | Pre-existing diffs vs `actool` |
| `firefox-ios` | `SampleComponentLibraryApp/SampleComponentLibraryApp/Assets.xcassets` | PASS (`assetutil` `rc=0`, 41 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `firefox-ios/Client/Assets/AppIcons.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF 1.6 `FlateDecode` recovered; remaining PDF operators fail closed |
| `firefox-ios` | `firefox-ios/Client/Assets/Images.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `firefox-ios` | `firefox-ios/CredentialProvider/Assets.xcassets` | PASS (`assetutil` `rc=0`, 15 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `firefox-ios/CredentialProvider/CredentialAssets.xcassets` | PASS (`assetutil` `rc=0`, 20 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `firefox-ios/Extensions/ActionExtension/Media.xcassets` | PASS (`assetutil` `rc=0`, 4 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `firefox-ios/Extensions/ShareTo/Images.xcassets` | PASS (`assetutil` `rc=0`, 47 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `firefox-ios/WidgetKit/Assets.xcassets` | PASS (`assetutil` `rc=0`, 39 renditions) | `car.py` fail (1 diff) | Pre-existing diff vs `actool` |
| `firefox-ios` | `firefox-ios/firefox-ios-tests/Tests/ClientTests/Frontend/Browser/SearchEngines/SearchEngineTestAssets.xcassets` | PASS (`assetutil` `rc=0`, 2 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `focus-ios/Blockzilla/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `firefox-ios` | `focus-ios/BlockzillaPackage/Sources/DesignSystem/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `firefox-ios` | `focus-ios/BlockzillaPackage/Sources/DesignSystem/Colors.xcassets` | PASS (`assetutil` `rc=0`, 55 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `focus-ios/BlockzillaPackage/Sources/Onboarding/DesignSystem/Colors.xcassets` | PASS (`assetutil` `rc=0`, 13 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `firefox-ios` | `focus-ios/BlockzillaPackage/Sources/Onboarding/DesignSystem/Images.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `firefox-ios` | `focus-ios/OpenInFocus/Assets.xcassets` | PASS (`assetutil` `rc=0`, 7 renditions) | `car.py` fail (42 diffs) | Pre-existing diffs vs `actool` |
| `firefox-ios` | `focus-ios/Widgets/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `home-assistant-ios` | `Sources/Shared/Assets/Colors.xcassets` | PASS (`assetutil` `rc=0`, 10 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `home-assistant-ios` | `WatchApp/Assets.xcassets` | Empty both-skip (`rc=0`, no `Assets.car`) | Empty PASS (0 diffs) | Watch-only idioms filtered under `--platform ios` like `actool` |
| `home-assistant-ios` | `Sources/Shared/Assets/SharedAssets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `home-assistant-ios` | `Sources/Extensions/Widgets/Resources/Assets.xcassets` | PASS (`assetutil` `rc=0`, 2 renditions) | Exact PASS (0 diffs) | System colors compile to exact `actool` parity |
| `home-assistant-ios` | `Sources/WatchApp/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | SF Symbol `<path id="Baseline-S">` missing `<line>` guide |
| `home-assistant-ios` | `Sources/WatchWidgets/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | SF Symbol `<path id="Baseline-S">` missing `<line>` guide |
| `home-assistant-ios` | `Sources/App/Resources/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | SF Symbol `<path id="Baseline-S">` missing `<line>` guide (macOS icons filtered) |
| `icecubes` | `IceCubesActionExtension/Assets.xcassets` | PASS (`assetutil` `rc=0`, 4 renditions) | `car.py` fail (2 diffs) | Pre-existing diffs vs `actool` |
| `icecubes` | `IceCubesAppWidgetsExtension/Assets.xcassets` | PASS (`assetutil` `rc=0`, 3 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `icecubes` | `IceCubesApp/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | `avatar.heic` HEIC/HEIF payload classified as unsupported |
| `icecubes` | `IceCubesApp/Resources/Preview Assets.xcassets` | Empty both-skip (`rc=0`, no `Assets.car`) | Empty PASS (0 diffs) | Empty catalog skips `Assets.car` like `actool` |
| `icecubes` | `Packages/DesignSystem/Sources/DesignSystem/Resources/Colors.xcassets` | PASS (`assetutil` `rc=0`, 2 renditions) | Exact PASS (0 diffs) | System color `labelColor` compiles to exact `actool` parity |
| `immich-mobile` | `mobile/ios/Runner/Assets.xcassets` | PASS (`assetutil` `rc=0`, 12 renditions) | `car.py` fail (38 diffs) | Pre-existing diffs vs `actool` |
| `immich-mobile` | `mobile/ios/WidgetExtension/Assets.xcassets` | Empty both-skip (`rc=0`, no `Assets.car`) | Empty PASS (0 diffs) | Empty catalog skips `Assets.car` like `actool` |
| `kickstarter-ios` | `Kickstarter-Framework/Sources/Kickstarter-Framework/Resources/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `kickstarter-ios` | `Kickstarter-iOS/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `kickstarter-ios` | `Library/Sources/Library/Resources/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` and explicit-scale SVG |
| `kiwix-apple` | `Support/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | WebP `AppIcon` (`1024.png`) and SVG `<!ENTITY>` |
| `kiwix-apple` | `Widgets/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | SVG `url(#_Linear1)` paint server |
| `localsend` | `app/ios/Runner/Assets.xcassets` | PASS (`assetutil` `rc=0`, 10 renditions) | `car.py` fail (37 diffs) | Pre-existing diffs vs `actool` |
| `localsend` | `app/macos/Runner/Assets.xcassets` | PASS (`assetutil` `rc=0`, 3 renditions) | Oracle error (`actool` rejects on `--platform ios`) | macOS-only catalog compiled under `--platform ios` |
| `mattermost-mobile` | `ios/Mattermost/Images.xcassets` | PASS (`assetutil` `rc=0`, 21 renditions) | `car.py` fail (30 diffs) | Pre-existing diffs vs `actool` |
| `mattermost-mobile` | `ios/MattermostShare/Assets.xcassets` | PASS (`assetutil` `rc=0`, 46 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `netnewswire` | `Widget/Assets.xcassets` | PASS (`assetutil` `rc=0`, 9 renditions) | `car.py` fail (32 diffs) | Pre-existing diffs vs `actool` |
| `netnewswire` | `iOS/Resources/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF text and clipping paths `W` / `W*` |
| `signal-ios` | `Signal/AppIcon.xcassets` | PASS (`assetutil` `rc=0`, 12 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `signal-ios` | `Signal/NSE-Images.xcassets` | PASS (`assetutil` `rc=0`, 8 renditions) | Exact PASS (0 diffs) | Matches `actool` + `CoreUI` |
| `signal-ios` | `Signal/Images.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `signal-ios` | `Signal/Symbols.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | Unsupported symbol features |
| `swiftfin` | `Shared/Resources/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | Unsupported symbol/asset features |
| `swiftfin` | `Swiftfin/Resources/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | 6 SVGs with `url(#linearGradient-1)` |
| `wikipedia-ios` | `WMF Framework/WMF Framework.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` |
| `wikipedia-ios` | `WMFComponents/Sources/WMFComponents/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |
| `wikipedia-ios` | `Widgets/Extension/Assets.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF clipping paths `W` / `W*` gated closed (previously emitted Δ3 approximate pixels in the initial post-rework pass) |
| `wikipedia-ios` | `Wikipedia Stickers/Stickers.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | `.stickerpack` and `.stickersiconset` unsupported |
| `wikipedia-ios` | `Wikipedia/Images.xcassets` | Fail-closed (`XCLOOM-CAR-UNSUPPORTED`) | Refused (`XCLOOM-CAR-UNSUPPORTED`) | PDF `/Pattern` and clipping paths |

## XCLoom Bugs and Security Gaps Found

1. **CLI security gap (`xcloom build --untrusted-pr` missing in initial pass)**: In the initial `xcloom 0.10.0` corpus run, `xcloom build --untrusted-pr` exited `2` (`unexpected argument '--untrusted-pr'`). Untrusted-PR enforcement existed in `xcloom ci github` and `xcloom linux-build --untrusted`, not `xcloom build --local`, so scheme pre-actions and build-phase run scripts executed during local builds. Fixed in subsequent `0.10.0` builds.
2. **`xcloom sign --adhoc` reported `valid: true` on broken partial `.app` bundles (initial pass)**: On the failed `apple-backyard-birds` build output (`Backyard Birds.app` containing only empty `Frameworks/` and `PlugIns/` directories, with no `Info.plist` and no main Mach-O executable), `xcloom sign --adhoc` exited `0` (`signed_items: 1`, `code_slots_verified: 0`, `verified.valid: true`) and wrote `_CodeSignature/CodeResources`, while `/usr/bin/codesign --verify --deep --strict` exited `1`. Fixed in subsequent `0.10.0` builds.
3. **`xcloom car compile` rejects Apple SF Symbols Variable Templates (`Template v.4.0` and `v.5.0`)**: Valid SF Symbols variable templates containing the standard 3 Small-scale anchor layers (`<g id="Ultralight-S">`, `<g id="Regular-S">`, `<g id="Black-S">`) compile cleanly with Apple `actool`, but `xcloom car compile` fails with `Symbol image file must have a glyph for Regular weight Medium size (no <g id="Regular-M"> layer in the SF Symbols template)`. Reproduced 5 times across 4 apps (`swiftfin`, `icecubes`, `signal-ios`, `home-assistant-ios`).
4. **`xcloom car compile` emits an invalid BOM on 0-rendition `Assets.car`**: When a catalog yields `rendition_count: 0`, `xcloom car compile` exits `0` and writes a 6,544-byte `Assets.car` that Apple `/usr/bin/assetutil --info` rejects with `rc=1` (`assetutil: file error error exiting: 'BOMStorageCopyFromBlock: !bid' invalid file`). Reproduced 4 times across 3 apps (`icecubes` `Preview Assets.xcassets` and `Colors.xcassets`; `home-assistant-ios` `Sources/Extensions/Widgets/Resources/Assets.xcassets`; `immich-mobile` `mobile/ios/WidgetExtension/Assets.xcassets`).
5. **`xcloom car compile` silently drops system-color `reference` entries**: In `icecubes` (`Packages/DesignSystem/Sources/DesignSystem/Resources/Colors.xcassets/label.colorset/Contents.json`), both light and dark color entries specify `"color": { "platform": "universal", "reference": "labelColor" }`. Apple `actool` emits 2 color renditions (`System Color Name: "labelColor"`). `xcloom car compile` silently skipped both entries (`rc=0`, `rendition_count: 0`, `facet_names: []`, `unsupported_assets: []`) instead of compiling them or failing closed with `XCLOOM-CAR-UNSUPPORTED`, and then emitted the invalid 6,544-byte BOM from Bug #4.
6. **`xcloom car compile` secondary diagnostic and idiom-filtering gaps**:
   - (a) PDF `/Pattern` color spaces fail closed (`rc=1`), but emit a generic `runtime_error` (`PDF: unknown color space /Pattern`) instead of a structured `XCLOOM-CAR-UNSUPPORTED` diagnostic. Reproduced 9 times across 4 apps (`signal-ios` x1, `element-ios` x1, `firefox-ios` x5, `wikipedia-ios` x2).
   - (b) `home-assistant-ios` `Sources/App/Resources/Assets.xcassets` fails with `Invalid PNG signature` on `AppIcon.appiconset/16-mac.png` even when `--platform ios` is specified (cross-idiom macOS icon file decoded during an iOS catalog compile).
7. **`xcloom car compile` assumes AppIcon files are PNG regardless of actual image format**: In `kiwix-apple` (`Support/Assets.xcassets/AppIcon.appiconset/1024.png`, `"idiom": "universal"`), the file is a valid 1024x1024 WebP image (`RIFF ... Web/P image, VP8 encoding`) with a `.png` filename. Apple `xcrun actool` decodes it via ImageIO and succeeds (`rc=0`), while `xcloom car compile` fails with `decoding app icon PNG ...: decoding PNG header: Invalid PNG signature.`.
8. **`xcloom car compile` PDF `FlateDecode` rejects valid PDF 1.6 stream**: In `firefox-ios` (`firefox-ios/Client/Assets/AppIcons.xcassets/appIconAlternate_color_orange.imageset/orange-light.pdf`), a valid 1-page PDF 1.6 document compiles cleanly under Apple `xcrun actool` (`rc=0`), while `xcloom car compile` fails with `PDF: FlateDecode failed: incomplete deflate stream`.
