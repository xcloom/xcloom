# Cold-Start Audits, Startup Order Files, `verify diff-ipa`, and Size Gates

Load this reference when investigating `report.cold_start`, LinkMap per-package launch attribution, startup `.order` file generation and ABBA verification (`xcloom order-profile`), archive/IPA equivalence (`xcloom verify diff-ipa` / `diff-archive`), or PR byte-budget enforcement.

## 1. Pre-`main()` Cold-Start Overhead (`report.cold_start`)

`xcloom xray` inspects every non-dSYM Mach-O binary in the bundle and aggregates four pre-`main()` launch metrics in `report.cold_start`:

- **`total_static_initializers`** (`__mod_init_func` and Xcode 15+ `__init_offsets`; `xray` emits a `MEDIUM` insight above 25): C++ static constructors (`__cxx_global_var_init`, `_GLOBAL__sub_I_*`) and `__attribute__((constructor))` functions run synchronously before `main()`. Inspect per-binary `static_initializer_count` to locate the offending binary or SDK, find initializer symbols in the LinkMap or `nm`, and replace eager global constructors with lazy function-local statics or `dispatch_once` / Swift `static let`.
- **`total_objc_nonlazy_load_classes`** (`__objc_nlclslist`; `xray` emits a `MEDIUM` insight whenever count > 0): every Objective-C `+load` method executes synchronously during dyld image initialization and faults in class metadata pages early. Replace `+load` with `+initialize` (lazy on first message) or explicit post-launch registration in `application(_:didFinishLaunchingWithOptions:)`.
- **`embedded_dynamic_libraries`** (`Frameworks/` and `.dylib`; `xray` emits a `MEDIUM` insight above 6): Apple recommends at most 6 non-system dynamic frameworks to limit dyld rebase/bind and page-fault cost. Convert internal Swift packages and private pods to static linkage, or adopt Xcode Mergeable Libraries (`MERGED_BINARY_TYPE=automatic`) when dynamic loading is only needed in Debug or shared across extensions.
- **`total_objc_classes`** (`__objc_classlist`): tracks ObjC class realization volume across the bundle. Reducing unnecessary `@objc` exposure on Swift types lowers ObjC metadata bytes and dyld realization work.

## 2. LinkMap Attribution and Launch Leaderboards

### Module and Symbol Size Deltas (`xcloom xray --baseline --linkmap`)
Enable `LD_GENERATE_MAP_FILE=YES` (`Write Link Map File`) in Release CI builds to capture `LinkMap.txt`. Passing `--linkmap` and `--baseline-linkmap` alongside `--baseline` populates exact `diff.module_deltas`, `diff.symbol_deltas`, and `diff.top_file_deltas` in `xcloom xray --json`.

### Per-Package Cold-Launch Contribution (`xcloom order-profile --linkmap`)
Run static LinkMap launch attribution without needing an ordered rebuild:

```sh
xcloom order-profile --linkmap ./LinkMap.txt [--order-file ./startup.order] \
  --out-md ./launch-leaderboard.md --json
```

Inspect `package_leaderboard` (`PackageLaunchContribution`) and `linkmap_analysis` (`LinkMapOrderAnalysis`) to see which owners pull the most `16 KB` ARM64 (or `4 KB` x86_64) pages during startup:
- `package_leaderboard[].kind`: serialized as `snake_case` in `--json` (`app_target`, `cocoa_pod`, `swift_package`, `static_library`, `framework`, `module`, `linker_synthesized`) and rendered in Markdown as `app`, `cocoapod`, `swiftpm`, `static-lib`, `framework`, `module`, or `linker`.
- `package_leaderboard[]`: `hot_startup_bytes`, `hot_pages_touched`, `share_of_startup_pct`, `hot_symbol_count`, and `top_hot_symbols` identify third-party SDKs or feature modules that execute unexpectedly during launch and can be deferred behind first-frame render.
- `linkmap_analysis.hot_pages_before`, `linkmap_analysis.hot_pages_after`, and `linkmap_analysis.estimated_page_reduction`: static estimate of page consolidation if hot symbols are packed contiguously.

## 3. Generating and Verifying Linker Startup `.order` Files

An Apple linker `-order_file` packs cold-launch functions into contiguous leading `16 KB` ARM64 pages in `__TEXT,__text` to reduce cold-start page-ins (`ri_pageins` / `ru_majflt`). Understand the three generation modes and never confuse heuristics or samples with a complete startup trace:

| Mode | Command | Fidelity and Caveats |
| --- | --- | --- |
| Complete SanitizerCoverage trace (recommended) | `order-profile --emit-probe ./xcloom_order_probe.c --print-flags`, build & launch once with `XCLOOM_ORDER_OUT=/tmp/xcloom.trace`, then `order-profile --binary ./App.app --trace-offsets /tmp/xcloom.trace --out ./startup.order --json` (or `xray --trace-order`) | Records exact chronological first-hit function offsets from process start; emits `hot_functions_before_pages`, `hot_functions_after_pages`, and `saved_pages_estimate`. |
| Live `/usr/bin/sample` capture | `order-profile --binary ./App.app --sample <PID\|executable> --duration-secs 2.0 --out ./sampled.order --json` (or `--sample-file <txt>`) | Zero-recompile stack sampling. Attaching to an already-running PID captures what runs during sampling, not startup; misses short functions, carries no page estimate, and fails with `sample_too_small` if fewer than 16 app functions (`MIN_SAMPLED_ORDER_SYMBOLS`) are sampled. |
| Static heuristic | `xcloom xray ./App.app --emit-order-file ./startup.order` (without `--trace-order`) | Guesses from load/initializer sections and symbol names (`setup`, `configure`, `launch`). Header states `# Mode: static-heuristic` (`order_file_mode`). Do not cite it as measured startup profiling. |

**Release safety check**: SanitizerCoverage compiler flags (`-sanitize=fuzzer-no-link -sanitize-coverage=func` for Swift; `-fsanitize-coverage=func,trace-pc-guard` for Clang) and `xcloom_order_probe.c` MUST only be compiled into a dedicated profiling build configuration, never into the shipped Archive. `xcloom preflight --method app-store` blocks coverage symbols/sections with `XCLOOM-252-COV`.

### Alternating ABBA Verification (`xcloom order-profile --verify`)
After relinking a clean Release binary with `-Xlinker -order_file -Xlinker startup.order` (with SanitizerCoverage removed), verify both Mach-O packing and cold-launch page-ins:

```sh
xcloom order-profile --verify \
  --app ./Baseline.app --ordered-app ./Ordered.app \
  --order-file ./startup.order [--linkmap ./LinkMap.txt] \
  --rounds 4 [--udid <BOOTED_SIMULATOR_UUID>] --out-md ./order-verify.md --json
```

- `--ordered-app` is mandatory (`order-profile --verify` refuses to default it to `--app`).
- **Mach-O layout proof (`layout_check`)**: inspects `LC_SYMTAB` and `LC_FUNCTION_STARTS` in both binaries. Check:
  - `matched_ordered_symbols` vs `unmatched_order_symbols` (high unmatched counts usually mean symbol mangling/arch mismatch or stale `.order` files).
  - `hot_pages_before` -> `hot_pages_after` and `page_reduction`.
  - `leading_text_offset_bytes` (< one page size) and `order_concordance_pct` (>= `95%`), combined in `contiguous_leading_verified: true`.
- **Alternating ABBA runtime launch metrics (`rounds`, `median_*`)**: alternates `baseline-then-ordered` and `ordered-then-baseline` across rounds to cancel file-cache warmup bias, reporting `median_pageins_before`/`after`, `median_majflt_before`/`after`, `median_minflt_before`/`after`, `median_phys_footprint_before`/`after`, and `median_launch_ms_before`/`after`.
- **Honest `status` handling**:
  - `verified`: packing and measured launch metrics confirmed improvement.
  - `no_improvement`: report honestly and do not claim launch speedup; inspect `unmatched_order_symbols`, small binary size, or warm-cache noise.
  - `unavailable`: returned on an iOS Simulator `.app` when `--udid` is omitted (static `layout_check` and `linkmap_analysis` still complete, while live timing is explicitly unverified). Never boot an unmanaged simulator implicitly; pass an explicit already-booted simulator UUID when live timing is required.

## 4. Structural and Content Equivalence (`xcloom verify diff-ipa` / `diff-archive`)

After stripping debug symbols, pruning unused assets, refactoring linker flags, or changing signing/packaging pipelines, run `xcloom verify diff-ipa` (accepts two `.ipa` files or two `.app` directories) or `xcloom verify diff-archive` (two `.xcarchive` bundles) to confirm only intended files changed:

```sh
xcloom verify diff-ipa ./Baseline.ipa ./Candidate.ipa \
  [--ignore-plist-key CFBundleVersion] [--verify-codesign | --no-codesign] --json
```

- **Two equivalence levels**:
  - `structurally_equivalent`: compares file tree, entry kinds, `+x` executable bits, symlink targets, parsed `Info.plist` dictionaries, Mach-O architectures and `LC_BUILD_VERSION`, decoded provisioning-profile payloads, dSYM pairing, and entitlements.
  - `content_equivalent` (same as `equivalent`): adds SHA-256 byte equality on regular files and normalized per-slice Mach-O hashes.
- **Explicit normalization (`normalized[]`)**: `diff-ipa` documents every difference it normalized away under `NORMALIZATION_RULES`: `macho_code_signature`, `macho_lc_uuid`, `macho_layout`, `code_signature_resources`, `plist_serialization` (XML vs binary plist encoding and key order), `ignored_plist_key`, `archive_creation_date`, `provisioning_profile_envelope`, `finder_metadata` (`.DS_Store`, AppleDouble `._*`), and `timestamps`. Inspect `normalized[]` and `mismatches[]` (`category`, `path`, `detail`) together so unexpected changes are never hidden.
- **Archive size bounds**: `diff-ipa` unpacks up to `4 GiB` per single member (`DIFF_MAX_IPA_SINGLE_ENTRY_BYTES`) with path confinement and symlink checks; code signing verification (`--verify-codesign`) is enabled by default unless `--no-codesign` is passed.

## 5. Enforcing PR Byte-Budget Gates

Once size reductions land, lock them in with deterministic CI gates rather than ad-hoc reviews:
- **Combined PR report and size-delta gate**: `xcloom ci report ./Candidate.ipa --baseline ./Baseline.ipa --linkmap ./Candidate.LinkMap.txt --baseline-linkmap ./Baseline.LinkMap.txt --max-size-delta-bytes <N> --fail-on-error --json` (exits non-zero when preflight fails or install-size delta exceeds `<N>` bytes).
- **Pinpoint commit that crossed an absolute size ceiling**: `xcloom bisect --good <ref> --bad HEAD --max-app-bytes <N> --max-ipa-bytes <N> --json` binary-searches the git history in an isolated detached worktree to find the exact commit whose `.app` or `.ipa` crossed the byte cap.
- **UI + size PR card**: set `max_binary_delta_bytes` inside `.xcloom-ui-baseline.json` so `xcloom diff-ui` fails the PR verdict alongside visual and layout regressions.
