# X-Ray Size Attribution, Dead-Code Candidates, and Asset Triage

Load this reference when interpreting `xcloom xray --json` output for install/compressed/thinned sizes, Mach-O sections, symbol stripping, dead-function candidates, Swift types, ObjC selectors, and unused or duplicate assets.

## 1. Reading Size, Thinning, and Attribution Fields Accurately

- **Install vs compressed size**:
  - `report.uncompressed_bytes` (aliased as `report.total_bytes`) is exact across `.ipa`, `.xcarchive`, `.app`, and bare Mach-O targets.
  - `report.compressed_bytes` is read from ZIP entries only for `.ipa` inputs (`compressed_is_estimate: false`). For `.app`, `.xcarchive`, or bare Mach-O targets, `compressed_is_estimate: true` and `xray` estimates compressed bytes using fixed per-file-type ratios (`0.96` for `.png`, `.jpg`, `.jpeg`, `.car`, `.mp4`, `.heic`; `0.43` for everything else). Re-run `xcloom xray` on the exported `.ipa` before citing download size savings in a PR.
- **App Thinning estimate (`thinned_compressed_bytes`, `thinning`)**:
  - Models one iPhone (`iPhone, arm64, @3x`) by subtracting `other_idiom_asset_bytes` (`pad`, `tv`, `watch`, `mac`, `vision`; `car` stays), `other_scale_asset_bytes`, `other_arch_slice_bytes`, and `dsym_bytes`. Appearance, gamut, memory, and size-class variants stay.
  - For macOS apps, bare Mach-O files, or unparseable `Assets.car` files, `thinned_compressed_bytes` is `null` and `thinned_unavailable_reason` states why. Never fabricate a thinned estimate when it is `null`.
  - Apple's cellular download prompt threshold (`200,000,000` bytes) applies to `thinned_compressed_bytes`, not uncompressed install size; App Store Connect enforces a `4 GB` uncompressed build limit on iOS/iPadOS/tvOS/visionOS.
- **Module and symbol attribution (`symbol_attribution`)**:
  - With `--linkmap`, `source` is `"xcode-linkmap"` (exact object-file module attribution).
  - Without a LinkMap, `xray` sizes functions from `LC_FUNCTION_STARTS` (`source` is `"function-starts+dsym"` when matching UUID dSYMs are loaded via `--dsym` or discovered next to the target, or `"function-starts"` without dSYMs).
  - Inspect `dsym_paths`, `unattributed_bytes`, and `data_unsized_reason`. If `unattributed_bytes` is large on a stripped Release build, pass `--dsym <App.dSYM>` or `--linkmap <LinkMap.txt>` before attributing code size to modules.

## 2. Mach-O Hygiene Wins (`binaries[]` and `insights[]`)

Check these concrete binary fields before diving into dead-code candidates:
- **Simulator or x86 slices (`has_simulator_or_x86_slice`, `build_versions`, `fat_slices`)**: fat binaries carrying `x86_64`/`i386` or embedded simulator slices trigger `HIGH` insights (and fail App Store preflight with `ITMS-90087` / `ITMS-90208`). Ship only the device slice from `.xcframework` or strip non-device slices during packaging. Thin simulator-only binaries (`INFO`) simply mean you audited a simulator build instead of a device archive.
- **Symbol table stripping (`binaries[].symtab`)**:
  - `local_bytes` (`local_symbols`): `N_STAB` debug entries and local symbols removed by `STRIP_INSTALLED_PRODUCT=YES`, `DEPLOYMENT_POSTPROCESSING=YES`, and `STRIP_STYLE=non-global` (keep dSYMs for crash symbolication).
  - `global_bytes` (`global_symbols`): defined external symbols in `MH_EXECUTE` app/extension executables (`filetype == 2`). `STRIP_STYLE=all` removes them, but keep `STRIP_STYLE=non-global` on any target loaded by a unit-test bundle through `BUNDLE_LOADER`.
  - `undefined_bytes` (`undefined_symbols`) and `dynamic_referenced_symbols`: required by dyld or `strip`; not reclaimable.
- **Swift reflection metadata (`swift_reflection_str_bytes`)**: bytes in `__swift5_reflstr` and `__swift5_fieldmd`. Setting `SWIFT_REFLECTION_METADATA_LEVEL=none` strips reflection strings only if the app and its SDKs do not rely on Swift `Mirror` or reflection-based DI/serialization/logging. Verify `Mirror(` and third-party dependency requirements in source before recommending it.
- **Mach-O header padding (`binaries[].headerpad`, `headerpad_unavailable_reason`)**: reports `macho_header_bytes`, `ncmds`, `sizeofcmds`, `load_commands_end_offset`, `first_sect_offset`, `first_data_offset`, and `free_headerpad_bytes` from `xcloom_core::macho::inspect_macho_headerpad` (reporting the minimum-headroom slice for Universal FAT binaries) so load-command injection headroom is measured before rewriting a binary. When a binary cannot be measured (for example, a universal `!<arch>` static archive), `headerpad` is omitted and `headerpad_unavailable_reason` states why.

## 3. Verifying Dead-Code Candidates (`dead_strip.dead_functions`, `dead_swift_types`)

`report.dead_strip.analysis` is always `"static-unreferenced-candidates"`. `xray` builds an ARM64 call graph (`LC_FUNCTION_STARTS`, direct branches, `ADRP+ADD`, GOT/chained fixups) and walks Swift 5 metadata (`__swift5_proto`, type descriptors, witness tables, relative pointers, symbolic references), Objective-C referenced selectors, `LC_MAIN`, initializers, and the dyld export trie (for executables). Anything unreachable from those static roots is a **candidate**, never proof of dead code.

### Confidence Levels
- **`medium` (`medium_confidence_candidate_count`, `medium_confidence_candidate_bytes`)**: the highest confidence `xray` ever emits. The symbol is named (from `LC_SYMTAB` or a matching UUID dSYM) and has no static reference from modeled roots, yet dynamic dispatch, reflection, `dlsym`, or Storyboard/XIB loading can still invoke it.
- **`low`**: functions with an obvious unmodeled indirect entry path:
  - `exported symbol` (`is_external_export`, reachable via `dlsym` or peer images)
  - `unnamed code (no symbol)` (`sub_<addr>` without a dSYM; could be a jump-table or thunk target)
  - Objective-C methods (`-[...]`, `+[...]`, `@objc`) dispatched by selector
  - Swift runtime entry points (`witness`, `metadata`, `conformance`)
  - Closures, thunks, `partial apply`, or `merged ` helpers
  - Async continuations (`async function pointer`, `resume partial function`)
- **Objective-C selectors (`unreferenced_objc_selector_count`, `sample_unreferenced_selectors`)**: only real method-list definitions are counted (property getters/setters and Apple lifecycle selectors like `viewDidLoad` or `initWithCoder:` are already excluded). Modern binaries using relative method lists typically report zero unreferenced selectors because method names live in `__objc_selrefs`.

### Mandatory Dynamic Escape-Hatch Checklist Before Recommending Deletion
For every `medium` candidate (and any large `low` candidate) you consider recommending, inspect source and bundle manifests for all six escape hatches:
1. **Dynamic class and selector lookup**: grep for `NSClassFromString`, `NSSelectorFromString`, `performSelector`, `Selector(`, `objc_getClass`, `class_copyMethodList`, and `responds(to:)`.
2. **Storyboards and XIBs**: search `*.storyboard` and `*.xib` for `customClass`, `customModule`, `selector=` (`@IBAction`), `@IBOutlet`, `@IBInspectable`, and segue identifiers.
3. **`Info.plist` and extension entry points**: check `NSPrincipalClass`, `NSExtensionPrincipalClass`, `UISceneDelegateClassName`, `UIApplicationDelegate`, `WKExtensionDelegateClassName`, `BGTaskSchedulerPermittedIdentifiers`, WidgetKit `@main`, and App Intents declarations.
4. **Reflection, `Codable`, KVC/KVO, and SwiftUI**: check `Mirror`, `@objc dynamic`, `#keyPath`, `value(forKey:)`, `Codable` / `Decodable` dynamic decoding registries, and `#Preview` macros (ensure previews are excluded or stripped in Release).
5. **C / dyld dynamic lookup**: check `dlsym`, `@_cdecl`, `@_silgen_name`, C function-pointer tables, and symbols consumed by embedded `.appex` extensions or frameworks.
6. **Linker-first rule**: if a function has zero verified references in source and manifests, check whether `DEAD_CODE_STRIPPING=YES` (`-dead_strip`) is enabled in Release build settings first. When dynamic reachability remains plausible (for example, a remote feature flag or plugin registry), classify as `NEEDS DYNAMIC VERIFICATION` rather than `SAFE TO REMOVE`.

## 4. Triaging Unused Assets and Duplicates

`xray` checks `Assets.car` facets (`unused_car_facets`), `.symbolset` custom SF Symbols (`unused_vector_glyphs`), and loose bundle files (`.png`, `.jpg`, `.jpeg`, `.heic`, `.pdf`, `.json` in `unused_resources`) against string tokens from `__cstring`, `__ustring`, decoded ARM64/data Swift small-string literals (up to 15 UTF-8 bytes), `.plist`/`.xcprivacy`/`.json` catalogs, and Xcode 15+ Swift `ImageResource` / `ColorResource` symbols. `AppIcon*`, `LaunchImage*`, and `AccentColor` are automatically treated as referenced.

### Separating High-Confidence Asset Wins From False Positives
- **Zero-risk structural savings (`SAFE TO REMOVE` after quick confirmation)**:
  - **Duplicate loose files (`report.duplicates`)**: byte-identical files >= 4096 bytes matched by SHA-256 (`wasted_bytes`). Consolidate into one shared bundle/framework resource.
  - **Duplicate `Assets.car` renditions (`asset_catalogs.<path>.duplicate_renditions`)**: identical compressed renditions under multiple imageset names (`duplicate_rendition_wasted_bytes`). Deduplicate imagesets and alias in code.
  - **Uncompressed bitmaps (`asset_catalogs.<path>.uncompressed_bitmap_bytes`)**: raw BGRA/ARGB bitmaps inside `Assets.car`. Switch large non-pixel-art rasters to lossy/ASTC compression or vector PDF/SVG representations in `.xcassets`.
- **`low_confidence_unused_car_facets` and `low_confidence_unused_resources`**:
  - Swift stores string literals of at most 15 UTF-8 bytes inline in register immediates rather than `__cstring`, and `xray` decodes common AArch64 encodings only. Because a short name (`"logo"`, `"star"`, `"tab_home"`) may be missed in Swift machine code, `xray` keeps it out of `unused_*` and places it in `low_confidence_unused_*`.
  - Never classify `low_confidence_unused_*` as `SAFE TO REMOVE` from `xray` output alone; grep Swift/ObjC/Storyboard/JSON sources for the exact asset name and camelCase `ImageResource` / `ColorResource` property name first.
- **Dynamic naming escape hatches (check even for `medium` unused assets)**:
  - String interpolation or prefixes: `"icon_\(category)"`, `"tier-\(level)"`, `"flag_\(isoCode)"`.
  - Remote or API-driven names: backend JSON returning an image asset name or SF Symbol name that never appears in local bundle files.
  - Storyboard/XIB image references, `UIImage(named:in:compatibleWith:)`, `NSDataAsset(name:)`, `Bundle.main.url(forResource:withExtension:)`, and localized `.strings`/`.xcstrings` values that store resource keys.
  - Only move an asset to `SAFE TO REMOVE` after source + `.xcassets` + Storyboard/XIB grep confirms zero static or dynamic construction paths.
