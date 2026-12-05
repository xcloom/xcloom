# Toolchains, `Assets.car`, and Linux Notes

Covers Fair Source Xcode Release/Beta version selection (`toolchain`), SPM packaging (`bundle-spm`), `.xcassets` / `.symbolset` to `Assets.car` compilation (`car`), and reference notes for the commercial Linux cross-build extensions (`sdk`, `linux-build`, not included in this Fair Source repository).

---

## 1. Toolchain Selection and Linux Setup (`xcloom toolchain`)

### Release-over-Beta Xcode Selection (macOS)
XCLoom scans `/Applications/Xcode*.app` (`Info.plist` + `version.plist`), honors `.xcode-version` and `.xcloom.json` (`xcode_version`), and supports two selection policies:
- `development`: uses the pinned version or selects the newest installed full Xcode (skipping CommandLineTools-only `xcode_major == 0` installs).
- `release-app-store` (default on `archive` and `testflight`): prefers a stable Release GM Xcode over a newer Beta or Seed Xcode so archives are not rejected by App Store Connect with `ITMS-90111`.

```sh
# Inspect installed Xcodes, .xcode-version pin, Swift-to-SDK compatibility, or Linux cross-toolchain paths
xcloom toolchain status [--repo .] [--sdk /opt/apple/iPhoneOS.sdk] [--xcode 26.4] [--policy development|release-app-store] [--json]

# Write idempotent user-space Linux setup script (swift.org + darwin-tools-linux-llvm ld64.lld for x86_64 and aarch64)
xcloom toolchain setup-script [--arch auto|x86_64|aarch64] [--swift-version 6.4.2] \
  [--prefix "$HOME/.local/share/xcloom/linux-toolchain"] [--out ./setup-linux.sh] [--json]

# Write multi-stage Dockerfile.linux-ios
xcloom toolchain dockerfile [--swift-version 6.4.2] [--out ./Dockerfile.linux-ios] [--json]
```

The setup script verifies every download before unpacking it: `XCLOOM_SWIFT_SHA256` / `XCLOOM_LLVM_SHA256` when set, otherwise the swift.org GPG signature (needs `gpg`); with neither it deletes the file and stops. `XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1` opts out. The Dockerfile takes `--build-arg XCLOOM_LLVM_SHA256=...` (or `XCLOOM_ALLOW_UNVERIFIED_DOWNLOADS=1`) and installs `bubblewrap` for `--untrusted` builds.

---

## 2. Commercial Linux Cross-Build Extensions (Not in This Fair Source Repository)

> **Commercial Extension Notice**: `xcloom sdk` (`extract-xip`) and `xcloom linux-build` (and MCP `xcloom_linux_build`) live in the proprietary `xcloom-linux` crate and are **not** compiled from this Fair Source (`--no-default-features`) repository. In this repository, native Linux `x86_64`/`aarch64` binaries provide `car`, `sign`, `preflight`, `xray`, `symbolicate`, `verify`, `upload-asc`, `bundle-spm`, `cache serve`, `cache serve-plugin`, and `toolchain`. The notes below document the commercial `xcloom sdk` and `xcloom linux-build` surface for licensed commercial/hosted builds.

### Streaming `Xcode.xip` Extraction and Swift SDKs (`xcloom sdk`, commercial)

Extracts `iPhoneOS.sdk`, `iPhoneSimulator.sdk`, and `MacOSX.sdk` from an Apple `Xcode.xip` archive (XAR table of contents + bounded `pbzx` LZMA2 chunks + path-confined `cpio`) in `O(chunk)` memory (16 MiB chunks; the working set is bounded by the chunk size, not the archive size) without mounting disk images, then writes `.xcloom-sdk-manifest.json` (`DTXcode`, `DTXcodeBuild`, `DTSDKBuild`, `DTPlatformBuild`) and SE-0387 `.artifactbundle` Swift SDKs.

Extraction rejects `../` members, removes symlinks whose real path (following chains) leaves their SDK, restores `cpio` hard-link groups from the member that carries the data, and stops past `32 GiB` extracted or `4,000,000` entries.

---

## 3. Linux-to-iOS `.ipa` Builds (`linux-build`, commercial) and `bundle-spm` (Fair Source)

### `xcloom linux-build` (commercial extension, not in this Fair Source repository)
Compiles SwiftPM (`Package.swift`), `.xcodeproj` (`project.pbxproj`), or XcodeGen (`project.yml`) iOS projects on Linux (`x86_64` or `aarch64`), signs the bundle without Keychain, and packages an `.ipa` in commercial builds with `linux-cross` enabled.

- `--untrusted`: on Linux headless cross-builds (`xcloom linux-build`), never evaluates `Package.swift` or runs macro/plugin executables on the host, rejects path-bearing compiler/linker flags that write anywhere or read outside the repo, SDK, toolchain, and build dirs (`XCLOOM-LINUX-FLAG-PATH`), and runs every compiler/linker/archiver step inside the OS sandbox. Worker jobs with an untrusted role map to this mode.
- `--sandbox`: `auto` (default) sandboxes untrusted builds and fails with `XCLOOM-LINUX-SANDBOX-UNAVAILABLE` when no backend exists; `required` also sandboxes trusted builds; `off` is refused for untrusted builds (`XCLOOM-LINUX-SANDBOX-OFF-UNTRUSTED`). Backends: `bwrap` (bubblewrap, Linux; `XCLOOM_BWRAP` overrides the path) and `sandbox-exec` (macOS). The sandbox allows reads of the system runtime, SDK, toolchain, and repo, writes only to the build dirs, a private `TMPDIR`/`HOME`, and no network.
- Trusted builds still confine write-flags such as `-MF`, `-o`, `-save-temps`, `-emit-*-path`, `-Wl,-map` to the build dirs.
- Repo code (compilers, linkers, `swift build` for macros) receives an environment allowlist (`PATH`, `HOME`, locale, `SDKROOT`, `DEVELOPER_DIR`, `SWIFTPM_*`, ...). Variables with `TOKEN`, `SECRET`, `PASSWORD`, `KEY`, `P12`, `CREDENTIAL` in their name and `ASC_*`, `GH_*`, `GITHUB_*`, `AWS_*`, `XCLOOM_*`, `SSH_*`, `CLOUDFLARE_*` are never passed, in any mode.
- Object files are cached by the compiler's own dependency files (`-MD -MF` for clang, `-emit-dependencies-path` for Swift), so edits to headers that are not listed in the project still invalidate the cache.
- `--bundle-id`: required for SwiftPM packages, which have no bundle identifier of their own. For `.xcodeproj` / XcodeGen projects it overrides the app target's `PRODUCT_BUNDLE_IDENTIFIER`; an app, framework, or extension target without one (XcodeGen: and without `options.bundleIdPrefix`) fails with an error naming the target instead of getting an invented identifier.
- `--json` adds `warnings`, `sandbox`, `dsym_paths`, and `notices` (the Apple SDK license notice) to the result. Text mode prints the notice on stderr; `sdk extract-xip` prints it too.

### Linux Support Matrix

Every input that the Linux builder cannot build correctly is reported at plan time, before compiling, with `XCLOOM-LINUX-UNSUPPORTED`, its category, target, and file, all at once. `--allow-unsupported <category,...>` leaves those inputs out and keeps a warning per item; the rest of the build is unchanged.

| Input | Linux | Category (when not supported) | Alternative |
| --- | --- | --- | --- |
| Swift, C, Objective-C, C++, Objective-C++ sources | Built | - | - |
| `<Module>-Swift.h` for Objective-C callers | Generated (`SWIFT_OBJC_INTERFACE_HEADER_NAME` honored) | - | - |
| `-g` / dSYM (`DEBUG_INFORMATION_FORMAT`) | Built when `dsymutil`/`llvm-dsymutil` is found, else a warning | - | install `llvm-dsymutil` |
| `libswiftCompatibility*.a` for older deployment targets | Linked from the toolchain | - | - |
| Plain resources, `.lproj`, `.xcstrings`, `.strings` | Copied / compiled | - | - |
| Framework targets and their resources | Built, resources copied into the `.framework` | - | - |
| App extensions with an extension point | Built into `PlugIns/` | error when no `NSExtension` / `EXAppExtensionAttributes` / `INFOPLIST_KEY_NSExtensionPointIdentifier` | declare the extension point |
| `UIDeviceFamily` | From `TARGETED_DEVICE_FAMILY` (default `1`); no `UILaunchScreen` is injected | - | - |
| Local Swift packages, `.xcframework`s | Built / linked | - | - |
| Remote Swift packages | Used from `SourcePackages/checkouts`; trusted builds fetch the pinned `Package.resolved` revision with `git` | `remote-swift-package` (not allowable) | resolve packages first |
| `.xcassets` | Compiled to `Assets.car` (see §4) | `asset-catalog` | convert to supported forms |
| Run Script phases | Not run | `run-script` | generate outputs before building |
| Custom build rules | Not run | `build-rule` | pre-generate outputs |
| Aggregate / legacy target dependencies | Not run | `aggregate-target` | run their work first |
| `.storyboard`, `.xib` | No `ibtool` | `interface-builder` | SwiftUI / code + `UILaunchScreen` |
| `.xcdatamodeld`, `.xcdatamodel`, `.xcmappingmodel` | No `momc`/`mapc` | `core-data-model` | model in code or ship `.momd` |
| `.metal` | No Metal compiler | `metal` | ship `default.metallib` |
| `.intentdefinition` | No `intentbuilderc` | `intents` | App Intents |
| `.mlmodel`, `.mlpackage` | No `coremlc` | `ml-model` | ship `.mlmodelc` |
| `.scnassets`, `.rcproject`, `.icon`, loose `.spriteatlas` | No compiler | `compiled-resource` | ship compiled form |
| Assembly, lex/yacc, MIG, other sources | No rule | `unsupported-source` | convert or build on macOS |
| Watch app, App Clip, test bundle, resource bundle dependencies | Not built | `product-type` | build on macOS |
| CocoaPods (`Podfile`, `Pods.xcodeproj`, `[CP]` phases) | Not run | `cocoapods` | migrate to SwiftPM |
| Targets in other `.xcodeproj` files | Not built | `cross-project-reference` | local Swift package |
| Selected target that is not an application | - | `main-target` (not allowable) | `--scheme <AppTarget>` |

The SDKs come from `Xcode.xip` under the Xcode and Apple SDKs Agreement, which limits their use to Apple-branded hardware; using them on other hardware is the operator's decision.

### Supported Project Features on Linux (`xcloom-linux`)
1. **SwiftPM Host `@attached` and `@freestanding` Macros (`spm_macros`)**:
   - Detects `.macro(...)` targets from `Package.swift` / `Package.resolved`, builds macro executables for the Linux host via `swift build --build-system native` (stripping cross-target `SDKROOT`/`CC`/`LD` variables via `HOST_MACRO_STRIPPED_ENV_VARS`), and passes `-load-plugin-executable <plugin_bin>#<ModuleName>` to the `arm64-apple-ios` `swiftc` invocation.
   - Enforces untrusted-PR defense-in-depth preflight: scans `Package.swift` and `Package@swift-*.swift` case-insensitively (`<= 2 MiB`, depth `<= 24`, no symlinks), blocks `.plugin`/`.macro`/`.unsafeFlags(...)`, non-allowlisted `*FLAGS*` settings, and `@response` files, and refuses `PBXShellScriptBuildPhase` execution. Linux headless cross-builds (`xcloom linux-build --untrusted`) refuse host `Package.swift` evaluation outright; on macOS Xcode builds, local `Package.swift` manifests are evaluated inside SwiftPM's own manifest sandbox during `xcodebuild -showBuildSettings` and build planning (until OS-level sandboxing wraps the full build). Preflight is defense in depth rather than a complete OS security boundary; do not build untrusted PRs on machines holding signing or account credentials.
2. **Automatic Clang `module.modulemap` and Swift 6 `Bundle.module`**:
   - Generates `module.modulemap` (`umbrella header` / `umbrella "."`) for C/ObjC SPM targets that have no explicit module map (`ensure_or_synthesize_c_modulemap`) and generates Swift 6 `Sendable` `Bundle.module` resource accessors.
3. **`.xcframework` Dynamic and Static Slice Resolution (`xcframework`)**:
   - Reads `Info.plist` inside `.xcframework` bundles, picks the `ios-arm64` device slice (never `ios-arm64_x86_64-simulator`), thins universal FAT Mach-O binaries to `arm64`, links static `.a`/`.o` archives directly into `ld64.lld`, or embeds dynamic `.framework` slices into `App.app/Frameworks/` (stripping `Headers`/`Modules`/`BCSymbolMaps`, copying companion `.bundle` resources, and signing nested-first).
4. **XcodeGen `project.yml`, 4-Layer `.xcconfig`, `.appex`, and `.xcstrings`**:
   - Evaluates build settings the way Xcode does: built-ins (`TARGET_NAME`, `PROJECT_NAME`, `CONFIGURATION`, `SDK_NAME`, `PLATFORM_NAME`, `LOCAL_LIBRARY_DIR`, `SRCROOT`, ...) → project `.xcconfig` (recursive `#include` / `#include?`) → project `buildSettings` → target `.xcconfig` → target `buildSettings`, kept unevaluated and expanded once per target, so a project-level `$(PRODUCT_NAME)` sees the target's value. Supports `$(inherited)` and self-references, `[sdk=][config=][arch=]` conditions, nested `$(A_$(B))`, and the modifiers `rfc1034identifier`, `c99extidentifier`, `identifier`, `lower`, `upper`, `default=`, `dir`, `file`, `base`, `suffix`, `standardizepath`, `quote` (chained with `:`; an unknown modifier leaves the value unchanged and is reported in `settings_diagnostics`). Unset settings get no invented values (`MARKETING_VERSION` and `PRODUCT_BUNDLE_IDENTIFIER` stay empty); references to settings XCLoom does not model (`$(BUILT_PRODUCTS_DIR)`) are left as written. XcodeGen `groups` / `base` / `configs` merge into one dictionary, as XcodeGen writes it. Checked against `xcodebuild -showBuildSettings -json`. It also compiles `.xcstrings` String Catalogs into binary `.lproj/Localizable.strings` and `.stringsdict`, builds nested `PlugIns/*.appex` extensions, and writes `DTXcode` / `DTSDKBuild` metadata from `.xcloom-sdk-manifest.json`.

### `xcloom bundle-spm`
Packages a pre-built `arm64-apple-ios` Mach-O executable and resource catalogs into a signed `.app` and optional `.ipa`. Without `--bundle-id` the identifier is taken from an explicit (non-wildcard) App ID in `--profile`; with neither, the command fails.
```sh
xcloom bundle-spm --binary ./.build/arm64-apple-ios/release/App --out-app ./build/App.app --out-ipa ./build/App.ipa \
  --bundle-id com.example.app --short-version 1.0 --build-number 42 --min-os 18.0 \
  [--resource ./Assets.xcassets] [--entitlements ./App.entitlements] [--profile ./AppStore.mobileprovision] \
  --team-id TEAM123456 --p12 ./dist.p12 [--json]
```

---

## 4. Asset Catalog Compiler and Inspector (`xcloom car`)

Compiles `.xcassets` and `.symbolset` catalogs on Linux and macOS without `xcrun actool` or `assetutil`, checked against Apple's `actool` and `assetutil --info` (`differential_actool`).

```sh
# Compile one or more .xcassets directories into Assets.car (BOMStore + CoreUI B+Tree + LZFSE) and loose AppIcon PNGs
xcloom car compile ./App/Assets.xcassets [./DesignSystem/Media.xcassets] \
  --out ./build/resources \
  --platform ios \
  [--app-icon AppIcon] \
  --min-deployment-target 17.0 \
  [--allow-unsupported] \
  [--json]

# Inspect any Assets.car for renditions, named colors, VectorGlyph symbols, and SHA-256 duplicate payloads
xcloom car inspect ./build/resources/Assets.car [--json]
```

`--app-icon NAME` (`app_icon` in `xcloom_car`) names the app icon set to compile; when no input catalog contains an app icon set with that name the compile fails, as `actool --app-icon` does. Without it the first `AppIcon` set (or the only app icon set) is used. `assetutil --info` shows `xcloom-car <version>` as `AssetStorageVersion` and `@(#)PROGRAM:xcloom-car  PROJECT:xcloom-car-<version>` as `MainVersion` and `Authoring Tool`; CoreUI reads the format from the numeric `CoreUIVersion`, `StorageVersion` and `SchemaVersion` fields, not from these strings.

### Supported Asset Types
Verified for iOS targets against `actool` (Xcode 27) through CoreUI pixels and `assetutil --info` (`tests/differential`, `actool_parity_regressions`); other platforms are not verified.
- **`ImageSet`**: `@1x`/`@2x`/`@3x` PNG and JPEG renditions across Universal, iPhone, iPad, Mac, Watch, TV, and Vision idioms; any / dark / light / high-contrast appearances, locales (`LOCALIZATIONKEYS`), size classes, and Display-P3 gamut slots. All-gray images are stored as gray + alpha (`GA8`, Gray Gamma 2.2) like `actool`. 3-part / 9-part `resizing` (stretch or tile; the center is cropped to its declared size) and alignment insets.
- **Vector images (iOS)**: PDF and SVG image sets are pre-rendered at 1x/2x/3x with a rasterizer calibrated to CoreGraphics (Bézier subdivision and coverage rounding), plus the vector rendition (`preserves-vector-representation` keeps it loadable as `CUINamedVectorPDFImage` / `...SVGImage`). PDF: filled paths, transforms, DeviceRGB / DeviceGray / sRGB-ICC colors, `ExtGState` fill alpha. SVG: `path` / `rect` / `circle` / `ellipse` / `polygon` / `polyline`, groups and transforms, solid colors, fill opacity, `evenodd`.
- **`ColorSet`**: sRGB, Display-P3, and Extended-sRGB named colors with Any, Dark, Light, and High-Contrast appearance keys (component strings without a decimal point are 8-bit values, as in `actool`).
- **`DataSet`**: Raw data blobs.
- **Custom SF Symbols (`.symbolset`)**: SF Symbols template SVGs (a standard `<!DOCTYPE>` is accepted; entities are never expanded and `<!ENTITY>` declarations are rejected) compile to one `Vector Glyph` per weight/size layer with `actool`'s metrics, plus the 15/17/20 pt glyph caches for Regular-Medium. A template without a Regular-Medium layer fails like `actool`.
- **`AppIcon`**: single-size (1024 pt) iOS icons with any / dark / tinted appearances, per-size legacy sets, loose `AppIcon60x60@2x.png` / `AppIcon76x76@2x~ipad.png`, and `CFBundleIcons` metadata.

### Unsupported Assets (`XCLOOM-CAR-UNSUPPORTED`)
Entries the compiler cannot reproduce the way `actool` does are listed together and the compile fails before writing `Assets.car` (exit non-zero; inside `linux-build` they belong to the `asset-catalog` category). `--allow-unsupported` (CLI) or `"allow_unsupported": true` (`xcloom_car`) builds anyway and leaves them out, returning them in `unsupported_assets`. Listed today:
- Vector features outside the subset above (strokes, gradients / patterns / shadings, clipping and masks, text, embedded images, group opacity over several shapes, rounded `rect`, non-sRGB ICC or CMYK colors, non-px SVG units), vector images assigned to an explicit scale or sliced, and vector images for non-iOS platforms.
- Image variants with language direction, memory, graphics feature set, screen width, or subtype; dark / tinted variants of per-size (pre-Xcode 15) app icons.
- Unknown idioms, on-demand resource tags, and set types without an encoder (`launchimage`, `brandassets`, `imagestack`, `spriteatlas`, `textureset`, `cubetextureset`, `mipmapset`, `arresourcegroup`, sticker types, `complicationset`, `iconset`, Game Center sets, ...).

Known differences that are not reported: 16-bit gray PNGs are stored at 8 bits (`actool` adds a 16-bit extended-gray Display-P3 rendition), `actool`'s packed atlases (`ZZZZPackedAsset-*`) are not reproduced (images stay standalone renditions), and JPEG `.jpg` passthrough validates container and header structure only without decoding entropy scan data (so `.jpg` files with corrupt scan data are packed verbatim and may differ from `actool`). The differential suite (`differential_actool`, `actool_parity_regressions`, macOS) loads both catalogs with CoreUI (`CUICatalog`) and compares decoded pixels per scale, in addition to `assetutil --info`.
