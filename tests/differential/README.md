# Differential suite: Apple's tools as the oracle

XCLoom re-implements closed Apple formats: code signatures, `Assets.car`, `.ipa` packaging, DWARF
symbolication, project and `.xcconfig` evaluation, and App Store preflight. This suite feeds the
same input to Apple's tool and to XCLoom. Any difference counts as a failure unless it is listed
in [`approved-differences.json`](approved-differences.json) with a concrete reason. Unrelated
differences, such as timestamps or path spellings, are removed by named normalization rules that
every report lists.

This suite belongs to the pre-commit / nightly tier. It is **not** part of `cargo test --workspace`.

```text
tests/differential/
  run-all.sh                 entry point (fixtures + every check + summary)
  checks/sign.py             codesign (ad-hoc)        vs xcloom sign
  checks/pack.py             ditto zip of the archive vs xcloom pack-ipa   (+ xcloom verify diff-ipa vs ground truth)
  checks/car.py              actool + CoreUI          vs xcloom car compile + CoreUI
  checks/sym.py              atos -i                  vs xcloom symbolicate (--addrs and --crash)
  checks/settings.py         xcodebuild -showBuildSettings vs XCLoom's xcconfig/pbxproj evaluator
  checks/preflight.py        "Xcode built it, codesign accepts it" vs xcloom preflight (zero false positives)
  pipeline/swap.py           stage-swap pipeline: one stage XCLoom, the rest Apple, same judges
  pipeline/sim-smoke.sh      judge J4: install + launch on an already booted simulator (never boots one)
  tools/coreui_dump.m        test-only loader for the private CoreUI framework (CUICatalog)
  lib/dtk.py, lib/macho_cs.py, lib/summarize.py   report plumbing, code-signature parser, digest
  fixtures/                  self-test fixtures generated from source (XcodeGen projects, assets, inline programs)
  approved-differences.json  harmless differences, each with its reason
  known-defects.json         labels for already-reported defects (labels only; they never make a check pass)
```

## Running

```sh
tests/differential/run-all.sh                       # build xcloom, generate fixtures, run everything
tests/differential/run-all.sh --only sign,car       # a subset
tests/differential/run-all.sh --fixtures DIR        # reuse fixtures from fixtures/gen-fixtures.sh DIR
XCLOOM_BIN=path/to/xcloom tests/differential/run-all.sh
```

The terminal shows one `ERROR <check>[<tag>] <input>: <reason> ... log=<file>` line for each
failing check, `SKIP` lines with their reason, and a final count:
`differential: N passed, M failed, K skipped; summary=... differences=...`. Details go to
`<out>/logs/` (default `$TMPDIR/xcloom-differential/logs`):

- `<check>-<tag>.log` has every comparison, normalization and difference in order.
- `<check>-<tag>.json` is the same as data: `differences`, `approved_differences`,
  `normalizations`, `errors`.
- `differences.md` groups each report's differences by kind, with counts, one example, and
  known-defect labels.

Exit status: 0 when every check passes (SKIPs allowed), 1 otherwise. On macOS a missing oracle
tool (codesign, actool, assetutil, atos, dwarfdump, xcodebuild, ...) fails the run; it never
counts as a pass. Outside macOS the whole suite reports one SKIP, because no oracle exists there.

### On a real app

Each check takes a path, so you can point it at any build:

```sh
tests/differential/run-all.sh --no-fixtures \
  --app      path/To/MyApp.app \
  --archive  path/To/MyApp.xcarchive \
  --xcassets path/To/Assets.xcassets \
  --dsym     path/To/MyApp.app.dSYM \
  --project  path/To/MyApp.xcodeproj \
  --artifact path/To/MyApp.ipa
```

You can also run a single check directly, for example
`python3 tests/differential/checks/sign.py MyApp.app --work /tmp/w --log-dir /tmp/l`, or with
`--entitlements PlugIns/X.appex=X.entitlements` for an unsigned input.
The stage-swap pipeline takes an Xcode archive and the catalog's source:
`python3 tests/differential/pipeline/swap.py --archive A.xcarchive --xcassets Assets.xcassets --work W --log-dir L`.

Safety: no check ever uses a Keychain identity, provisioning profile, App Store Connect call or
network. `pack-ipa` is always run with `--signing-identity - --rust-sign --method ad-hoc
--no-fallback` and an empty `--profile-dir`, because any other identity makes it try ASC
auto-provisioning. `stamp-archive` always runs with `--skip-resign`. Simulators are never booted,
shut down or erased.

## Fixtures (`fixtures/gen-fixtures.sh <dir>`)

| fixture | what it covers |
|---|---|
| `assets/Assets.xcassets` | PNG @1x/2x/3x (a different pattern per scale), JPEG, sRGB named color with dark variant, Display P3 color, PDF vector, SVG vector, localized image (base/en/zh-Hans), 9-part slicing, AppIcon with dark + tinted variants, data set, custom SF Symbol (exported template incl. its `<!DOCTYPE>`) |
| `ios/DiffApp.xcarchive` | Release iphoneos archive: app + embedded dynamic framework + share extension, app-group entitlements; built unsigned (device signing with entitlements would need a profile), entitlements passed to the sign check from the source files |
| `mac/DiffMac.xcarchive` | Release universal macOS archive, ad-hoc, hardened runtime: sandboxed app, versioned framework (symlinks), extension-less helpers in `Contents/MacOS` and `Contents/Helpers` |
| `mac/DiffMac-arm64.xcarchive` | the same app built arm64-only, to separate universal-binary effects from helper-executable effects |
| `sym/{c-default,c-dwarf5,c-dwarf4,swift}` | universal programs with 3-level always-inline chains: clang defaults (macOS 15 target, DWARF 5), clang `-gdwarf-5`, clang `-gdwarf-4`, `swiftc -O -g`; dSYMs via dsymutil |
| `settings/DiffSettings.xcodeproj` | project and target `.xcconfig` layers, `#include` / `#include?`, `[sdk=]` / `[config=]` / `[arch=]` conditions, `$(inherited)` across 4 layers, nested `$(A_$(B))`, `:rfc1034identifier` / `:c99extidentifier` / `:lower` |

The fixtures need Xcode, XcodeGen (`XCODEGEN=` to override), clang, swiftc, dsymutil and sips.

## Checks: oracle, what is compared, normalizations

### sign: `codesign` vs `xcloom sign`
The input `.app` is copied twice. The Apple copy is signed inside-out with
`codesign --force --sign - --generate-entitlement-der --preserve-metadata=identifier`, with the
hardened runtime when the input had it. Each nested item gets the entitlements it carried, or
the ones passed with `--entitlements`. The XCLoom copy is signed with one
`xcloom sign --adhoc [--entitlements] [--hardened-runtime]` call.

Per code item and slice, the check compares: the blob types; the CodeDirectory set (hash types);
version, flags, hash size, platform, page size, identifier, TeamIdentifier, execSeg base, limit
and flags, runtime version, code limit; special slots 1/2/4/6; the requirements blob; the XML
entitlements as a parsed dictionary; the DER entitlements as bytes; the CMS wrapper; and the
`codesign -dvvv` fields. For each bundle it compares the `_CodeSignature/CodeResources` rules,
rules2, the files and files2 key sets, and the hashes. Each side's page hashes and special slots
are also checked against that side's own bytes. The XCLoom copy must pass
`codesign --verify --deep --strict`, and `xcloom sign --verify-only` must accept the codesign
copy.

Normalizations:

- `sign-page0-lc-size`: page 0 holds the LC_CODE_SIGNATURE size.
- `sign-code-hashes-by-page-size`: page hashes are not compared across different page sizes.
- `sign-entitlements-xml-format`: XML formatting differences are ignored.
- `sign-coderesources-nested-cdhash`: a nested item's cdhash is compared by shape, and XCLoom's
  value must equal the nested item it wrote.
- `sign-coderesources-nested-files`: files that carry a nested signature must match their own
  file.
- `sign-dvvv-volatile`: the CDHash and Executable lines are not compared.

### pack: `ditto` baseline vs `xcloom pack-ipa`
`xcodebuild -exportArchive` needs a signing identity, so the structural baseline is
`ditto -c -k --norsrc --noextattr --noacl --keepParent` of `Payload/<App>.app` (for macOS, of the
app itself). The check compares the file tree, including empty directories, the entry type, the
permission bits, the symlink target, and the content SHA-256. Entry order does not matter.

It also checks XCLoom's own oracle. `xcloom verify diff-ipa` must report a package and its copy
as equivalent, and a copy with one flipped byte (same size) as not equivalent.

Normalizations:

- `pack-entry-order`: entry order is ignored.
- `pack-zip-metadata`: compression, timestamps, extra fields and explicit directory entries are
  ignored.
- `pack-signing-stage`: `_CodeSignature/*` and embedded profiles are not compared, and Mach-O
  files are compared after `codesign --remove-signature` with `__LINKEDIT` vmsize zeroed.

### car: `actool` vs `xcloom car compile`, judged by CoreUI
Both catalogs are compiled for the same platform and deployment target. `tools/coreui_dump.m`
loads each `Assets.car` through `CUICatalog`, the same code the OS uses. For every name either
side knows, it resolves images (scale 1/2/3 × any/dark × default/en/zh-Hans), vector images,
symbol glyphs, icons (60pt@2x/@3x, 1024; any/dark/tinted), colors (sRGB/P3) and data. It
renders each image to RGBA and compares the pixels, the slicing (image type, edge insets), the
colors and the data hashes. A lookup that one side resolves and the other does not, a render
error, or different pixels are all differences.

It also compares `xcrun assetutil --info` rendition keys (name, type, idiom, scale, appearance,
localization, size, glyph size/weight) with their encoding, color space, insets, template mode,
glyph metrics and data digest, plus the header (platform, key format, appearances,
localizations) and the loose files (AppIcon PNGs).

If XCLoom rejects the whole catalog, every top-level asset is compiled alone to find the
culprits. Each culprit is a difference, and the comparison continues on the remaining assets.

Normalizations:

- `car-assetutil-storage`: storage-only fields (codec, sizes, ids, digests of image payloads) are
  not compared.
- `car-packed-atlas`: actool's packed atlases are ignored, because their images are still
  compared.
- `car-pixel-tolerance`: pixels may differ by at most 2/255 per channel.
- `car-color-rounding`: colors are compared in extended sRGB, rounded to 1e-3.
- `car-loose-files`: the partial Info.plist is not compared.

### sym: `atos -i` vs `xcloom symbolicate`
Addresses are picked per architecture slice: function starts and mid-points (`nm`), inline
sites (start and start+4 of every `DW_TAG_inlined_subroutine` from `dwarfdump`), and addresses
outside the image. The primary slice goes through `--addrs`, and every slice also goes through a
synthesized `.ips` (`--crash`), because `--addrs` cannot select a slice.

Frame by frame, innermost first, the check compares: resolved or not, inline depth, function
identity, innermost file:line, and the call-site lines atos reports for the outer frames.

Normalizations:

- `sym-file-basename`: only the file's base name is compared.
- `sym-line-zero`: line 0 and a missing line mean the same thing.
- `sym-swift-names`: atos prints simplified Swift names and XCLoom fully demangled ones. Names
  match when `specialization <...> of` is read as `specialized`, closure signatures, generic
  arguments, parameter lists, `: Type` annotations and `in conformance ...` are dropped, and
  module qualifiers are cut. Reabstraction thunks match each other.

### settings: `xcodebuild -showBuildSettings -json` vs XCLoom's evaluator
`crates/xcloom-linux/examples/build_settings_probe.rs` prints the settings that
`PbxProject::parse_xcodeproj_with_sdk` resolves for each target. For each target and
configuration (SDK iphoneos, `-arch arm64`), the check compares every key XCLoom reports and
every key the project assigns for that target and configuration (pbxproj plus its `.xcconfig`
chain). It also compares the fields XCLoom resolves for building: bundle id, product name,
versions and deployment target.

Normalizations:

- `settings-whitespace`: runs of whitespace are collapsed.
- `settings-location-vars`: build-location variables XCLoom cannot know take Xcode's value.
- `settings-canonical-paths`: SDKROOT is compared by name, and paths after resolving symlinks.
- `settings-empty`: empty and absent values are the same.
- `settings-scope`: Xcode's built-in defaults for keys the project never sets are out of scope.
- `settings-arch`: `xcodebuild` is run with `-arch arm64`.
- `settings-sdk`: only iphoneos is compared, because XCLoom's evaluator models nothing else.

### preflight: zero false positives on Xcode-built Release artifacts
`xcloom preflight --method app-store --json` runs on archives, apps and ipas that Xcode built
normally. Each error is classified against Apple's view of the artifact (`codesign -dv`,
`codesign --verify`, and whether a profile is embedded):

- `missing-signature`: the code really is unsigned or ad-hoc, and the message says so.
- `missing-profile`: the entitlement comes only from a distribution profile, and none is
  embedded.
- `other`: anything else, which is a false positive.

Only the first two categories are approved. The reported bundle id and versions must equal
`Info.plist`.

### engine: `xcodebuild` vs `xcloom build --engine direct`

Builds each project under `fixtures/engine/<name>/` (an XcodeGen `project.yml`, generated with `xcodegen`) twice: `xcodebuild -sdk iphonesimulator ENABLE_DEBUG_DYLIB=NO` and `xcloom build --engine direct` with private caches. For every bundle in the product tree it compares the file list, Info.plist as data, the code-signature entitlements, `Assets.car` rendition names, `Metadata.appintents/extract.actionsdata`, and for each executable's arm64 slice: file type, the `LC_MAIN` entry resolved to the symbol it lands on (or to the imported entry point, such as `_NSExtensionMain`, when it lands in `__stubs`), rpaths, loaded dylibs and `LC_BUILD_VERSION`.

- Not compared: Info.plist build-machine stamps (`DT*`, `BuildMachineOSBuild`), `_CodeSignature/`, `*.debug.dylib` and `__preview.dylib`, and the contents of targets the Direct engine delegated to xcodebuild (listed as notes).
- `--engine-run` (or `engine.py --run`): installs the Direct build on a simulator the check creates and boots through `sim-boot --stock`, launches the app, requires every WidgetKit extension process to have started, and fails on any new crash report that names a product of the fixture. The simulator is shut down and deleted afterwards.
- `engine-check.json` in a fixture selects another SDK (`{"sdk": "macosx", "platform": "macos"}`) or declares that the Direct engine must not build it (`{"expect_fallback": "<category>"}`, optionally `"or_delegated": "<target>"` when delegating that target is acceptable, in which case the bundles are compared).
- `fixtures/engine/extkit`: an ExtensionKit App Intents extension (`Extensions/`, `_NSExtensionMain`). `macos`: a macOS app with a dynamic framework (the framework is delegated, the rest compared). `copyfiles` and `mergeable`: must fall back (`copy-files`, `mergeable-library`).
- `fixtures/engine/kitchen`: an app with an `@main` WidgetKit bundle plus Live Activity, a share extension without `@main`, an App Clip, a sticker pack (stub executable), a dynamic framework, a hosted Swift Testing bundle, App Intents with App Shortcuts, Core Data codegen, String Catalog and asset symbols, `GENERATE_INFOPLIST_FILE`, and `SWIFT_DEFAULT_ACTOR_ISOLATION = MainActor`.

## Stage-swap pipeline (`pipeline/swap.py`)

The stages run in Xcode's order: build (`car`, then `sign`), `arch`, `pack`, plus `sym`. For
each combination (all-Apple baseline; one stage swapped to XCLoom; all-XCLoom), the final
package goes to the same judges:

- **J1** `codesign --verify --deep --strict`.
- **J2** package structure: zip integrity, a single `Payload/<App>.app`, `Info.plist`, executable
  bits, no AppleDouble entries, and an Info.plist in every nested bundle.
- **J3** CoreUI loads the packaged `Assets.car` and still resolves every asset name of the
  baseline.
- **J4** simulator install and launch, through the `pipeline/sim-smoke.sh` entry point. It is
  not run here; build the app for the simulator and pass the UDID of a simulator you booted.
- **J5** (`sym=xcloom` only) `checks/sym.py` on the archived dSYM.

If the baseline fails, the judges or the fixture are broken. Otherwise, the combinations that
fail name the stage to blame.

One limitation: `xcloom pack-ipa` always re-signs (ad-hoc here), so in `pack=xcloom` the sign
stage's output is replaced. The report says so.

## Approved differences

See [`approved-differences.json`](approved-differences.json). Every entry names the check and
the exact field it covers, and gives its reason:

| id | why it is harmless |
|---|---|
| `AD-CAR-ICON-RESAMPLE` | loose home-screen icons downscaled from the same 1024 px master with a different filter; only the anti-aliased edges differ, and it only applies while PSNR ≥ 25 dB |
| `AD-PACK-SYMLINK-MODE` | Darwin never uses a symlink's own permission bits; the target and the type are still compared |
| `AD-SETTINGS-ARCH-CONDITION` | `showBuildSettings` never evaluates `[arch=]` conditions, while an actual `xcodebuild build -arch arm64` passes those flags (checked on the fixture). It only applies when removing exactly the `[arch=arm64]` tokens gives Xcode's value |
| `AD-PREFLIGHT-MISSING-SIGNATURE` | the artifacts are deliberately unsigned or ad-hoc, and codesign confirms it |
| `AD-PREFLIGHT-MISSING-PROFILE` | profile-only entitlements on a bundle with no embedded profile |

Do not add a real defect here to make a check pass. Use `known-defects.json` to label it instead.

## Writing new checks

Use `lib/dtk.py`:

- `Report.compare` / `Report.diff` record differences, and `Report.normalize` records the
  normalization rules applied.
- `require_tools` makes a missing oracle tool a failure on macOS.
- `platform_gate` skips (exit 3) only off macOS.

Rust tests that shell out to Apple tools must follow the same rule: compile them out with
`#[cfg(target_os = "macos")]` elsewhere, and on macOS `panic!` when the tool is missing instead
of returning early.
