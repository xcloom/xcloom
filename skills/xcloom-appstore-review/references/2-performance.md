# Section 2: Performance (App Review Guidelines 2.1–2.5)

Load this reference for every submission. Most App Store rejections occur in Section 2 (incomplete flows, broken demo accounts, missing privacy manifests, or unrequested background modes).

## Guideline 2.1: App Completeness and Demo Credentials

- Every visible control, tab, link, and onboarding step must function against live endpoints reachable by Apple reviewers without crashes, empty error views, or dead taps.
- Use Phase 1 `xcloom feel` evidence (hitches, flicker, dead-tap reports) and simulator walkthroughs to confirm primary user journeys complete cleanly.
- **Demo credentials**: if any part of the app sits behind login, paywall, region gating, invite codes, or external hardware:
  - Provide a working, non-expiring demo account in App Review Notes that does not require SMS OTP or an unreachable email inbox.
  - If the app requires physical hardware (BLE accessory, IoT device, companion Mac daemon), include a link to a demo video showing the full hardware flow in App Review Notes.

### Source Checks
- Search Release code paths for unguarded `fatalError(`, `preconditionFailure(`, `todo`, `FIXME`, empty `Button(...) {}` closures, or stubbed views.
- Check API base URLs across build configurations (`*.xcconfig`, `Info.plist`, Swift config structs) to ensure Release never points at `localhost`, `127.0.0.1`, `.local`, or private staging hosts.
- Verify network errors render a retryable user-facing message rather than an endless progress indicator.

## Guideline 2.2: Beta Testing and Placeholder Content

- Remove all beta, test, trial-build, or placeholder copy from Release UI, `Info.plist`, and marketing assets.
- Prohibited visible markers include `"Beta"`, `"Test"`, `"Demo"`, `"Coming Soon"`, `"Under Construction"`, `"Lorem ipsum"`, `"Placeholder"`, and stock wireframe graphics.

### Source Checks
- Inspect `CFBundleDisplayName` and `CFBundleName` in `Info.plist`.
- Scan `Localizable.xcstrings`, `.strings` files, and SwiftUI `Text(` literals for placeholder words outside `#if DEBUG` blocks and test targets.

## Guideline 2.3: Accurate Metadata and Screenshots

- App Store title, subtitle, description, screenshots, preview videos, and What's New notes must match the actual functionality present in the submitted binary.
- Screenshots must show the app running (not solely marketing graphics without UI) and match each advertised device family (iPhone, iPad, Mac, Watch).
- Never mention unreleased features, competitor brand names, or prices inside screenshots that conflict with localized StoreKit pricing.
- Verify `CFBundleShortVersionString` and `CFBundleVersion` match the planned release across the host app, every `.appex`, any `Watch/*.app`, and any `AppClips/*.app` (`xcloom preflight` checks format via `ITMS-90059` and nested version consistency via `ITMS-90473`).

## Guideline 2.4: Hardware Compatibility, iPad, and iPhone Duo Multitasking

- **iPad support (2.4.1)**: if `UIDeviceFamily` includes `2` (iPad), test native iPad layouts, portrait and landscape orientations, and Split View / Slide Over resizing. Layouts that clip, overlap, or lock an iPad app into a phone-sized column fail review.
- **iPhone Duo multitasking (iOS 27.1+)**:
  - `xcloom preflight` reports `XCLOOM-DUO-001` when an iPhone app sets `UIRequiresFullScreen = true` in `Info.plist`, which forces black-bar letterboxing on the unfolded `951x669pt` display.
  - `xcloom canvas audit` checks `DUO_HINGE_CREASE_OCCLUSION` and `DUO_LETTERBOX_FIXED_WIDTH`. Adopt `UIApplicationSceneManifest`, `NavigationSplitView`, `.tabViewStyle(.sidebarAdaptable)`, and `GeometryProxy.reservedRegions(kind: .division)` instead of hardcoded `375pt`/`393pt` widths or `UIScreen.main.bounds`.
- **IPv6 NAT64 compatibility**: verify networking uses hostnames and `URLSession` / `Network.framework` rather than hardcoded IPv4 literals or IPv4-only BSD socket assumptions.
- **Battery and thermal behavior (2.4.2)**: avoid tight polling loops, unthrottled location/Bluetooth scans, or continuous rendering when idle.

## Guideline 2.5.1: Public APIs and `PrivacyInfo.xcprivacy`

- **Private APIs**: never link private Apple frameworks (`/System/Library/PrivateFrameworks/...`) or call private selectors via `NSSelectorFromString` / `perform(_:)` / ObjC runtime tricks.
- **Privacy manifest (`PrivacyInfo.xcprivacy`)**:
  - `xcloom preflight --method app-store` emits an `ITMS-91053` warning when the root `PrivacyInfo.xcprivacy` is missing, and an `ITMS-91053` error when a binary uses a required-reason API that no manifest declares (for the app binary: neither the root manifest nor an SDK resource-bundle manifest in the app). When only SDK manifests declare a category the app binary uses, it emits an `XCLOOM-PRIVACY-SDK-ONLY` warning: "`<cat>` is declared only by SDK manifests (`<list>`). That covers calls made by those statically linked SDKs; if the app's own code calls these APIs, declare `<cat>` in the app's root PrivacyInfo.xcprivacy."
  - Whenever the app or statically linked SwiftPM/CocoaPods dependencies call Apple's required-reason APIs, `NSPrivacyAccessedAPITypes` must list the exact category and valid approved reason code(s):
    - `NSPrivacyAccessedAPICategoryFileTimestamp` (`stat`, `fstat`, `getattrlist`, `URLResourceKey.contentModificationDateKey`, `creationDate`)
    - `NSPrivacyAccessedAPICategorySystemBootTime` (`ProcessInfo.processInfo.systemUptime`, `mach_absolute_time`, `clock_gettime_nsec_np`)
    - `NSPrivacyAccessedAPICategoryDiskSpace` (`volumeAvailableCapacityKey`, `volumeAvailableCapacityForImportantUsageKey`, `statfs`, `attributesOfFileSystem`)
    - `NSPrivacyAccessedAPICategoryActiveKeyboards` (`UITextInputMode.activeInputModes`)
    - `NSPrivacyAccessedAPICategoryUserDefaults` (`UserDefaults`, `NSUserDefaults`)
  - Verify `NSPrivacyTracking` (boolean), `NSPrivacyTrackingDomains` (list of domains contacted for tracking), and `NSPrivacyCollectedDataTypes` match actual SDK calls and App Store Connect App Privacy declarations.
  - Verify third-party SDKs on Apple's commonly used SDK list (`https://developer.apple.com/support/third-party-SDK-requirements/`, synced `2026-12-07`) ship a non-empty `PrivacyInfo.xcprivacy` (`ITMS-91061` on `.app`/`.ipa`/`.xcarchive`/`.xcframework`) and a valid vendor signature on the upstream `.xcframework` wrapper (`ITMS-91065` checked via `.xcarchive/Signatures/*.signature` or cryptographically via `xcloom preflight <SDK>.xcframework`; valid self-signed vendor signatures warn while unsigned, ad-hoc, or tampered signatures fail on iOS-family `app-store`; `.app`/`.ipa` inputs report `ITMS-91065` in `unchecked_boundaries`, and statically linked SDKs still require dependency-manifest verification).

## Guideline 2.5.2: Self-Contained Apps and Dynamic Code

Apps must not download, install, or execute code that introduces or alters app features or functionality.

### Exact Scope of XCLoom Automated Checks (`XCLOOM-252-*`)
`xcloom preflight --method app-store` automatically fails closed on:
- `XCLOOM-252-DYLIB` / `XCLOOM-252-SYM` / `XCLOOM-252-PLIST`: XCLoom hot-reload or tunnel agent libraries, symbols, strings, plist keys, Swift `@_dynamicReplacement` (`__swift5_replace`), and `-enable-implicit-dynamic` chain entries (`_$s...TX`).
- `XCLOOM-252-ENT`: `get-task-allow = true` or malformed entitlements.
- `XCLOOM-252-COV`: SanitizerCoverage (`___sanitizer_cov*`, `__sancov_*`) or LLVM profile/coverage (`___llvm_prf_*`, `__llvm_cov*`) instrumentation in any Mach-O or `.dSYM` slice.
- `XCLOOM-252-MACHO` / `XCLOOM-252-SYMLINK` / `XCLOOM-252-LIMIT`: unreadable Mach-O, symlinked `Info.plist`, or bundle walk bounds.

`xcloom preflight` does **not** detect general Guideline 2.5.2 risks. Audit these in source:
- Dynamic loading via `dlopen`, `dlsym`, `Bundle(path:)`, or downloaded `.dylib` / `.framework` payloads.
- Unapproved JIT engines, `mmap` with `PROT_EXEC`, or embedded script interpreters (Lua, Python, Ruby, WASM) executing remotely fetched code.
- `JSContext` (`JavaScriptCore`) or `WKWebView` evaluating remotely downloaded scripts that change native app capabilities outside Apple's WebKit/HTML5 rules.
- React Native / Expo OTA update packages (`expo-updates`, CodePush): confirm OTA updates do not change the primary purpose of the app or ship unreviewed payment or feature pivots.

## Guideline 2.5.4: Background Modes (`UIBackgroundModes`)

- Inspect every entry in `Info.plist` under `UIBackgroundModes` (`audio`, `location`, `voip`, `fetch`, `remote-notification`, `processing`, `bluetooth-central`, `bluetooth-peripheral`, `external-accessory`, `nearby-interaction`).
- Remove any unused mode left over from templates or removed features.
- For `audio`, confirm the app provides audible background playback or recording (not silent audio hacks to keep sockets alive).
- For `location`, confirm background location serves a clear user-facing purpose, sets `allowsBackgroundLocationUpdates` only when needed, and explains the benefit in `NSLocationAlwaysAndWhenInUseUsageDescription`.
- For `voip`, confirm PushKit (`PKPushRegistry`) reports every incoming VoIP push immediately to CallKit (`CXProvider.reportNewIncomingCall`).

## Guideline 2.5.19 (and 2.3.1): Hidden Features and Review-Environment Evasion

- Do not include undocumented features triggered by secret gestures, hidden URL schemes, or server switches designed to hide functionality from App Review.
- Inspect code that branches on `Bundle.main.appStoreReceiptURL`, `Transaction.environment == .sandbox`, locale/region, timezone, or post-review timestamps.
- Legitimate uses (such as routing sandbox receipts to Apple's sandbox verifier or diagnostic logging) are fine; swapping out core app screens, enabling external payment flows, or unlocking hidden content after review is a `BLOCKER`.
