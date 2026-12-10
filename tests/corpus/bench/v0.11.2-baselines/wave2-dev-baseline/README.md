# Wave 2 12-App `.dev` Empirical Baseline (`0.11.2`)

Empirical entry-point (C-3), resource-routing (C-1), and side-by-side `.dev` packaging baseline recorded across `12` distinct cleanly built open-source iOS apps from the Wave 2 corpus audit (`9` built with Direct Engine and `3` built with `xcodebuild` `ENABLE_DEBUG_DYLIB=NO` controls), plus a paired `ENABLE_DEBUG_DYLIB=YES` vs `NO` control on `amperfy` and `3` `iphoneos` Direct Engine `.appex`-embedding builds.

- Recorded on: `Mac15,14` (Apple M3 Ultra), `macOS 26.6.2 (25G83)`, `Xcode 27.2 (27B52)`, `xcloom 0.11.2 (1a0c0155d73a)` (`2026-12-08`, with strict CgBI decoding from `ae6f42a9` and `amperfy` Mach-O `sizeofcmds` / true `free_headerpad_bytes` directly re-measured on `2026-12-09`)
- Collector script: `scripts/bench/collect-wave2-dev-baseline.py`
- Artifacts in this directory:
  - `wave2-dev-baseline.json`: structured per-app Mach-O, resource, `.dev` packaging, `ENABLE_DEBUG_DYLIB` control, auxiliary fixture pins, and `iphoneos` verification records
  - `wave2-dev-baseline.tsv`: flat 12-row table matching `wave2-dev-baseline.json`

## Corpus Scope and Reproduction

- **10 corpus-pinned apps** from `tests/corpus/corpus.json`: `amperfy`, `anishelf`, `audiokit-cookbook`, `icysky`, `pathtracker`, `pocketdex`, `runestone`, `unwrap`, `whisperkit`, `yattee`.
- **2 auxiliary `.dev`-runtime probe fixtures** (outside the 26-app Direct Engine corpus in `tests/corpus/corpus.json`, pinned here so C-3/C-1 coverage includes ObjC `main.m` / `SceneDelegate` and SpriteKit `.sks` bundles):
  - `flex`: `https://github.com/Flipboard/FLEX` @ `dac6130e0c7aca0bbf7ff8c0b57ba284776bfdff` (scheme `FLEXample`, `xcodebuild` `IPHONEOS_DEPLOYMENT_TARGET=15.0 ENABLE_DEBUG_DYLIB=NO`)
  - `flappy-fly-bird`: `https://github.com/eleev/flappy-fly-bird` @ `488f4ec23d9137c87a81e8d223e57454a70c1183` (scheme `FlappyFlyBird`, `xcodebuild` `IPHONEOS_DEPLOYMENT_TARGET=15.0 ENABLE_DEBUG_DYLIB=NO`)
- **Re-run command** (given a JSON manifest pointing to built `.app` bundles, writing into a scratch output directory so committed artifacts are not overwritten):
  ```sh
  python3 -I -B scripts/bench/collect-wave2-dev-baseline.py \
    --manifest <built-apps-manifest.json> \
    --xcloom <xcloom-bin> \
    --export-dir <out-dir> \
    --run-preview \
    --relay-url https://<host> \
    --p12 <dev.p12> \
    --profile <dev.mobileprovision>
  ```
  - **What `collect-wave2-dev-baseline.py` regenerates**: per-app C-3 Mach-O entry-point and symbol matrices (`nm`/`otool`), true thin/FAT Mach-O headerpad headroom via `--xcloom` (`xcloom xray <binary> --json` `binaries[].headerpad`, requiring a build with `headerpad` support), C-1 resource inventories, and (with `--run-preview`) `xcloom preview --prepare-only <stage-dir> --entitlements strip`, `plutil -lint`, `codesign --verify --deep --strict`, and `xcloom sign --verify-only` checks. Omit `--run-preview` to collect C-3/C-1/headerpad metrics only (unmeasured packaging fields are recorded as `null` in JSON and blank cells in TSV).
  - **Recorded supplementary sections in `wave2-dev-baseline.json`** (captured separately and not synthesized by a single collector run): the paired `amperfy` `ENABLE_DEBUG_DYLIB=YES` vs `NO` control (paired `xcodebuild` `arm64` Debug builds inspected via `otool -hv` and `inspect_macho_headerpad`), the `pngcrush -iphone` CgBI icon-badging probe (`ae6f42a9`), and the `3/3` `iphoneos` Direct `.appex`-embedding `--entitlements auto` vs `strip` checks.

## Summary Counts (`12` Distinct Clean Apps)

### C-3 Entry-Point and Mach-O Symbol Matrix

| Check | Result | Apps / Notes |
| --- | --- | --- |
| Defines `_main` (`nm -gU`) | `12/12` | All `12` single-executable builds (`8` `swiftui_@main`, `2` `uikit_swift_@main_appdelegate`, `1` `uikit_scenedelegate`, `1` `uikit_appdelegate`) |
| `LC_MAIN` present | `12/12` | `0/12` `LC_UNIXTHREAD` |
| Non-empty `LC_RPATH` | `12/12` | All `12` contain `@executable_path/Frameworks` or build-product rpaths |
| `__RESTRICT` segment | `0/12` | None |
| Undefined `__mh_execute_header` | `0/12` | None |
| Undefined `__NSGetMachExecuteHeader` | `0/12` | None |
| Undefined `__dyld_get_image_header` | `2/12` | `flex` (`Flipboard/FLEX`), `yattee` (`yattee/yattee`) |

### C-1 Resource-Routing Matrix

| Resource class | Apps | Breakdown |
| --- | --- | --- |
| `Assets.car` | `11/12` | All except `flex` (`0 B`) |
| SPM `Bundle.module` `.bundle`s | `5/12` (`16` bundles) | `runestone` (`7`), `audiokit-cookbook` (`6`), `amperfy` (`1`), `icysky` (`1`), `pocketdex` (`1`) |
| `.lproj` localization directories | `7/12` | `pathtracker` (`4`), `anishelf` (`3`), `amperfy` (`1`), `audiokit-cookbook` (`1`), `flappy-fly-bird` (`1`), `flex` (`1`), `yattee` (`1`) |
| `.storyboardc` / `.nib` | `4/12` | `amperfy` (`2` `.storyboardc`, `21` `.nib`), `flappy-fly-bird` (`2` `.storyboardc`), `audiokit-cookbook` (`1` `.storyboardc`), `flex` (`1` `.storyboardc`) |
| Core Data `.momd` | `1/12` | `amperfy` (`2` `.momd`) |
| SpriteKit `.sks` | `1/12` | `flappy-fly-bird` (`19` `.sks`) |
| Nested `.appex` extensions | `3/12` | `anishelf` (`2`: `AniShelfWidgets.appex`, `AiringNotificationContent.appex`), `pathtracker` (`1`: `WaytraceLiveActivity.appex`), `yattee` (`1`: `YatteeShareExtension.appex`) |

### `.dev` Packaging, Icon Badging, and `iphoneos` `.appex`-Embedding Verification

- Side-by-side `.dev` `--entitlements strip` packaging (`xcloom preview --prepare-only`): `12/12` passed on `iphonesimulator` (`macho_platform = 7`) builds recorded at `1a0c0155d73a`, prior to `80ab1ec7` rejecting simulator slices (`plutil -lint`, Apple `codesign --verify --deep --strict`, `xcloom sign --verify-only`, `LC_LOAD_DYLIB` injection of `libXCLoomHotKernel.dylib` and `libXCLoomDevOverlay.dylib`, and valid `.ipa`).
- Minimum iOS version floor bump to `17.0`: verified on `4/4` apps below iOS `17.0` (`audiokit-cookbook` `16.6 -> 17.0`, `flappy-fly-bird` `15.0 -> 17.0`, `flex` `15.0 -> 17.0`, `runestone` `15.2 -> 17.0`).
- CgBI `"DEV"` icon badging: `10/10` apps with loose icons passed `pngcrush -iphone` CgBI probe (`20/20` crushed CgBI icons decoded and badged into valid standard PNGs, `0` decode errors); native `iphoneos` `actool` CgBI icons passed on `anishelf` (`2/2` native CgBI PNGs) and `yattee` (`2/2` native CgBI, `10/10` badged PNGs).
- `iphoneos` (`macho_platform = 2`) Direct Engine `.appex`-embedding builds (`anishelf` with `2` `.appex`, `pathtracker` with `1` `.appex` and Watch companion `.app`, `yattee` with `1` `.appex`): `3/3` failed closed under `--entitlements auto` (`XCLOOM-PREVIEW-ENTITLEMENT-LOSS`) and `3/3` passed under `--entitlements strip` with Apple `codesign --verify --deep --strict` and `xcloom sign --verify-only`.

## Xcode `ENABLE_DEBUG_DYLIB=YES` Observation (`amperfy`)

Paired `xcodebuild` `arm64` Debug builds of `BLeeEZ/amperfy` (`dd74c681e812`), with `macho_header_bytes` (`32 B`), `ncmds`, `sizeofcmds`, `first_sect_offset`, and true `free_headerpad_bytes = first_sect_offset - (32 + sizeofcmds)` directly measured via `otool -hv` and Mach-O header parsing (`2026-12-09`):

| Build setting | `_main` in root Mach-O | Non-system `LC_LOAD_DYLIB` | `ncmds` / `sizeofcmds` (`B`) | `first_sect_offset` / true `free_headerpad_bytes` (`B`) | `.dev` `LC_LOAD_DYLIB` injection (`1a0c0155d73a`) |
| --- | --- | --- | --- | --- | --- |
| `ENABLE_DEBUG_DYLIB=YES` (Xcode `27.2` default) | `false` (`Amperfy` is a preview stub) | `@rpath/Amperfy.debug.dylib` | `23` / `2,280` | `2,344` / `32` | Failed (`insufficient Mach-O header padding`) |
| `ENABLE_DEBUG_DYLIB=NO` (control) | `true` (`uikit_swift_@main_appdelegate`) | `6` framework dylibs | `75` / `9,176` | `9,464` / `256` | Passed (Apple `codesign` + `xcloom sign --verify-only` + `.ipa`) |

This finding motivated commit `80ab1ec7` (`fix(preview,direct)`), which detects linked `@rpath/<Exec>.debug.dylib` companions during `.dev` preview packaging and fails closed when simulator Mach-O slices (`PLATFORM_IOSSIMULATOR`) are passed to device installability checks.
