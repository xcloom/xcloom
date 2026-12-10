# C-3 Read-Only Measurement Probe (`0.11.2`)

Reproducible probe of the two-layer `.dev` split (thin stub executable plus `libAppCode.dylib`) ahead of Milestone C-4.

- Script: `scripts/bench/c3-dev-two-layer-probe.sh` (with helpers `scripts/bench/c3_entry_alias_probe.py` and `scripts/bench/c3_zstd_matrix.py`)
- Measured on: `Mac15,14` (Apple M3 Ultra), `macOS 26.6.2 (25G83)`, `Xcode 27.2 (27B52)`, `xcloom 0.11.2 (02a32040dc16)`, `zstd 1.5.7`
- Raw artifacts in this directory:
  - `machine.txt`
  - `part-a-entry-alias.tsv`, `part-a-entry-alias.json`
  - `part-b-zstd-patch-from.tsv`, `part-b-zstd-patch-from.json`
  - `part-c-swiftfin-link-gonogo.tsv`, `part-c-swiftfin-link-gonogo.json`

## Part A: Static Entry-Alias Conditions (6/6 PASS)

Tested with real `xcrun` `clang`, `swiftc`, `ld`, `nm`, `otool`, `dyld_info`, and `codesign` against `arm64-apple-ios17.0-simulator` and `arm64-apple-ios17.0`, plus runtime `dlopen` -> `dlsym("xcloom_app_main")` execution on host `arm64-apple-macos` and a slim iOS Simulator (`dyld_sim`, verified `Shutdown` beforehand, booted via `sim-boot`, executed via `xcrun simctl spawn`, and shut down immediately via `xcrun simctl shutdown`).

| Condition | Result | Targets | Observed behavior |
| --- | --- | --- | --- |
| 1. `EXPORTED_SYMBOLS_FILE` + `-dead_strip` | PASS | `ios_sim`, `ios_dev` | Without appending `_xcloom_app_main`, `ld -dylib` exits `0` with empty stderr while silently dropping `_xcloom_app_main` from exports. Appending `_xcloom_app_main` exports `_xcloom_app_main` and `_keep_helper` in `nm -gU` and `dyld_info -exports` while dead-stripping `_dead_helper`. |
| 2. Executable-only linker flags | PASS | `ios_sim`, `ios_dev` | On `ld -dylib`, `-stack_size 0x1000000` and `-pagezero_size 0x100000000` exit `1` (`only be used when linking a main executable`), `-pie` warns and is ignored (`rc=0`), and `-sectcreate __TEXT __info_plist` embeds silently (`rc=0`). Against a no-flag baseline thin stub (`LC_MAIN stacksize 0`, no `__info_plist`; `MH_PIE` and `__PAGEZERO 0x100000000` are arm64 defaults), keeping all four flags on the thin stub changes `LC_MAIN stacksize` to `16777216` and adds `__TEXT,__info_plist`, while stripping them from `libAppCode.dylib` (`MH_DYLIB`) keeps `__info_plist` absent and exports `_xcloom_app_main`. |
| 3. Custom entry point (`LD_ENTRY_POINT` / `-e _custom_main`) | PASS | `ios_sim`, `ios_dev`, `macos`, `sim_dyld` | `-Wl,-alias,_custom_main,_xcloom_app_main` with `-dead_strip` exports both symbols at the same offset (`0x468` sim, `0x4000` ios, `0x458` macos). Raw `-e _custom_main` on a dylib warns (`ignoring -e, not used for output type`) and must be consumed into the alias rather than forwarded. Runtime stub invocation prints `XCLOOM_C3_CUSTOM_MAIN argc=1` on macOS and `dyld_sim`. |
| 4. Fail-closed `__mh_execute_header` / `__NSGetMachExecuteHeader` / missing `_main` | PASS | `ios_sim`, `ios_dev` | `nm -u` detects `__mh_execute_header` and `__NSGetMachExecuteHeader`; `nm -gU` detects missing `_main`. `ld -dylib` rejects `__mh_execute_header` (`rc=1`) and missing `_main` (`rc=1`, referenced from `command-line-aliases-file`), but links `__NSGetMachExecuteHeader` silently (`rc=0`), confirming static pre-link symbol scanning is mandatory. On real `Swiftfin`, `nm -u` across `836` first-party `.o` objects and `74` force-loaded static SPM `.a` archives found `0` hits in `.o` and `0` hits in `.a`. |
| 5. Three shell forms without forced `-parse-as-library` | PASS | `ios_sim`, `ios_dev`, `macos`, `sim_dyld` | Multi-file Swift `@main`, multi-file Swift top-level `main.swift`, and ObjC `main.m` compile without forced `-parse-as-library`, link `ThinStub` with `0` `LC_LOAD_DYLIB` references to `libAppCode.dylib` (only `/usr/lib/libSystem.B.dylib`), pass `codesign --verify --strict`, and run via `dlopen` + `dlsym("xcloom_app_main")` on macOS and `dyld_sim`. Single-file `@main` without `-parse-as-library` fails in `swiftc` (`rc=1`), so target-native Swift compile flags must be preserved rather than globally injected or stripped. |
| 6. `CodeIdentity` (`LC_UUID`) and multi-gen swap | PASS | `ios_sim`, `ios_dev`, `macos`, `sim_dyld` | Under `-Wl,-reproducible`, `otool -l` shows three pairwise distinct `LC_UUID` values for `ThinStub`, `libAppCode_gen1.dylib`, and `libAppCode_gen2.dylib`. Running the same byte-identical `ThinStub` (SHA-256 unchanged) executes `XCLOOM_C3_GEN=1` then `XCLOOM_C3_GEN=2` on macOS and `dyld_sim`. |

## Part B: `zstd --patch-from` Matrix (`levels 3, 9, 15, 19` x CLI `--long 27, 28` + `--mmap-dict`)

Measured on two real ad-hoc signed (`xcloom sign --adhoc`, verified with `/usr/bin/codesign --verify --strict`) Mach-O pairs:

- `Swiftfin` (`5d48ca973c9e`): 2-layer `libSwiftfinCode.dylib` (`136,272,784 B` -> `136,273,664 B`, `129.96 MiB` > `128 MiB`), size-shifting 1-line Swift function-body edit inside `SwiftfinApp.init()`.
- `Signal-iOS` (`a690a26d2cfe`): `Signal.debug.dylib` (`85,256,992 B` -> `85,257,360 B`, `81.31 MiB` < `128 MiB`), appended 1-line Swift function in `Signal/Calls/CallStrings.swift`.

Every one of the `16` matrix cells passed byte-exact `shasum -a 256` verification for both default decompression and `--mmap-dict` decompression. Memory metrics come from macOS `/usr/bin/time -l` (`maximum resident set size` and `peak memory footprint`) compared on exact bytes against the `<= 200 MiB` (`209,715,200 B`) C-4 physical iPhone decompression design budget from the engineering hardening plan. Wall-clock timings in Parts B and C of this recorded run were measured under concurrent shared-host build load; timing spread reflects host load, while patch sizes, memory footprints, SHA-256 verification, and the `< 0.8 s` NO-GO conclusion are unaffected.

### `Swiftfin` (`129.96 MiB`, `> 128 MiB`)

| Level | `--long` | Patch (`B`) | Patch (`MiB`) | Patch (`%`) | Comp (`ms`) | Comp RSS / Footprint (`MiB`) | Exact `--long` dec | Default Dec (`ms`) | Default Dec RSS / Footprint (`MiB`) | `--mmap-dict` Dec (`ms`) | `--mmap-dict` RSS / Footprint (`MiB`) | `--mmap-dict` `<= 200 MiB` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3 | 27 | `15,450,926` | `14.74` | `11.34%` | `286.09` | `420.53` / `290.05` | FAIL (`err 36` -> `w28`) | `168.66` | `265.88` / `265.33` | `189.03` | `251.09` / `135.27` | Yes |
| 3 | 28 | `15,450,926` | `14.74` | `11.34%` | `290.11` | `420.59` / `420.11` | OK | `136.23` | `265.88` / `265.34` | `131.37` | `251.09` / `135.27` | Yes |
| 9 | 27 | `12,268,681` | `11.70` | `9.00%` | `478.58` | `487.92` / `357.44` | FAIL (`err 36` -> `w28`) | `117.11` | `265.91` / `265.36` | `117.75` | `252.50` / `135.33` | Yes |
| 9 | 28 | `12,268,681` | `11.70` | `9.00%` | `468.44` | `486.95` / `486.45` | OK | `118.12` | `265.91` / `265.36` | `425.67` | `252.50` / `135.33` | Yes |
| 15 | 27 | `9,954,845` | `9.49` | `7.31%` | `39,180.77` | `792.50` / `662.22` | FAIL (`err 36` -> `w28`) | `115.42` | `265.92` / `265.38` | `102.42` | `253.12` / `135.33` | Yes |
| 15 | 28 | `9,954,845` | `9.49` | `7.31%` | `21,698.33` | `792.53` / `792.22` | OK | `255.52` | `265.95` / `265.42` | `158.19` | `253.12` / `135.33` | Yes |
| 19 | 27 | `6,713,890` | `6.40` | `4.93%` | `38,485.29` | `728.52` / `598.27` | FAIL (`err 36` -> `w28`) | `122.53` | `265.92` / `265.39` | `109.49` | `256.62` / `135.31` | Yes |
| 19 | 28 | `6,713,890` | `6.40` | `4.93%` | `45,330.62` | `728.56` / `728.28` | OK | `124.27` | `265.89` / `265.34` | `117.24` | `256.64` / `135.33` | Yes |

Whole-file `zstd` baselines on `Swiftfin` (`129.96 MiB`): `30.02 MiB` (`23.10%`) at `-3`, `26.22 MiB` (`20.17%`) at `-9`, `25.64 MiB` (`19.73%`) at `-15`, `22.48 MiB` (`17.30%`) at `-19`.

### `Signal-iOS` (`81.31 MiB`, `< 128 MiB`)

| Level | `--long` | Patch (`B`) | Patch (`MiB`) | Patch (`%`) | Comp (`ms`) | Comp RSS / Footprint (`MiB`) | Exact `--long` dec | Default Dec (`ms`) | Default Dec RSS / Footprint (`MiB`) | `--mmap-dict` Dec (`ms`) | `--mmap-dict` RSS / Footprint (`MiB`) | `--mmap-dict` `<= 200 MiB` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 3 | 27 | `9,475,853` | `9.04` | `11.11%` | `141.33` | `265.09` / `264.52` | OK | `61.80` | `168.59` / `168.00` | `61.06` | `155.70` / `86.38` | Yes |
| 3 | 28 | `9,475,853` | `9.04` | `11.11%` | `139.51` | `265.34` / `264.78` | OK | `70.28` | `168.59` / `168.00` | `77.52` | `155.95` / `86.63` | Yes |
| 9 | 27 | `7,207,043` | `6.87` | `8.45%` | `322.86` | `323.38` / `322.80` | OK | `61.67` | `168.61` / `168.02` | `64.30` | `156.83` / `86.61` | Yes |
| 9 | 28 | `7,207,043` | `6.87` | `8.45%` | `322.38` | `323.34` / `322.77` | OK | `67.77` | `168.61` / `168.02` | `57.98` | `156.83` / `86.63` | Yes |
| 15 | 27 | `4,625,801` | `4.41` | `5.43%` | `28,511.62` | `544.30` / `543.81` | OK | `65.05` | `168.59` / `168.00` | `65.23` | `159.81` / `86.63` | Yes |
| 15 | 28 | `4,625,801` | `4.41` | `5.43%` | `30,700.59` | `544.33` / `543.86` | OK | `57.58` | `168.59` / `168.00` | `54.09` | `159.83` / `86.64` | Yes |
| 19 | 27 | `2,977,922` | `2.84` | `3.49%` | `31,822.36` | `478.97` / `478.55` | OK | `151.41` | `168.58` / `167.98` | `121.83` | `167.31` / `86.63` | Yes |
| 19 | 28 | `2,977,922` | `2.84` | `3.49%` | `40,332.65` | `478.98` / `478.56` | OK | `110.89` | `168.62` / `168.03` | `73.88` | `167.30` / `86.61` | Yes |

Whole-file `zstd` baselines on `Signal-iOS` (`81.31 MiB`): `18.37 MiB` (`22.59%`) at `-3`, `16.31 MiB` (`20.05%`) at `-9`, `16.01 MiB` (`19.69%`) at `-15`, `14.12 MiB` (`17.36%`) at `-19`.

### CLI `--patch-from` Mechanism, Direct `--mmap-dict` Measurement, and C-4 Defaults

1. `zstd 1.5.7` CLI mechanism: in `--patch-from` mode, the CLI derives the compression frame `windowLog` from input size (`frame_window_mib = new_mib`: `81.31 MiB` on `Signal-iOS`, `129.96 MiB` on `Swiftfin`) and ignores `--long=N` as a compression-window clamp. That is why CLI `--long=27` and `--long=28` produced byte-identical patches (`0 B` diff, identical SHA-256) on all `8/8` `(app, level)` pairs. On CLI runs, `--long=N` controls the decoder window limit and the automatic mmap-vs-malloc dictionary threshold; by contrast, C-4's in-app `libzstd` code sets `ZSTD_c_windowLog` and `ZSTD_d_windowLogMax` directly.
2. Positive-growth failure under CLI `--long=27`: on `Swiftfin` (`129.96 MiB > 128 MiB`), because `new` grew by `+880 B` over `base` (`136,273,664 > 136,272,784`), exact CLI `zstd -d --long=27` rejected every frame with `Decoding error (36): Window size larger than maximum : 136273664 > 136272784`. Decompressing with `--long=28` succeeded with byte-exact SHA-256, but default CLI `malloc()+read()` pushed `peak memory footprint` to `265.33–265.42 MiB` (`> 200 MiB` C-4 design budget).
3. Direct `--mmap-dict` measurement: passing `--mmap-dict` to `zstd -d` maps the base binary read-only so clean file-backed pages stay out of `peak memory footprint` (`phys_footprint`). Across all `16/16` cells (all SHA-256 verified), `--mmap-dict` lowered `peak memory footprint` from `265.33–265.42 MiB` to `135.27–135.33 MiB` on `Swiftfin` (`-130.0 MiB`) and from `167.98–168.03 MiB` to `86.38–86.64 MiB` on `Signal-iOS` (`-81.4 MiB`), putting `16/16` cells within the `<= 200 MiB` C-4 design budget on macOS (pending T3 real-iPhone Jetsam verification).
4. Recommended C-4 defaults:
   - Host compressor: `level = 9`, `ZSTD_c_windowLog = 27` for binaries `<= 128 MiB` and `28` (`clamp(ceil(log2(max(base, new))), 27, 28)`) for `128–256 MiB`. Level `9` runs in `322–479 ms` and cuts patch size `20.6%` (`Swiftfin`) and `23.9%` (`Signal-iOS`) relative to level `3`. Levels `15` and `19` cross into binary-tree matchfinders (`21.7–45.3 s` on M3 Ultra): the extra `21.2–44.9 s` of compression for `2.21–5.30 MiB` saved breaks even only below `0.48–1.17 Mbit/s` (`0.48–0.87 Mbit/s` for `-15`, `0.85–1.17 Mbit/s` for `-19`), so level `9` finishes faster end to end on any link above `1.17 Mbit/s`.
   - On-device iOS decoder (`libzstd`): set `ZSTD_d_windowLogMax = 28` so binaries `128–256 MiB` never fail on positive byte growth, and pass the base `.dylib` via read-only `mmap(PROT_READ)` into `ZSTD_DCtx_refPrefix` (streaming output to disk).

## Part C: `Swiftfin` 1-Line Edit Single-Dylib Link Go/No-Go (`< 0.8 s` Criterion)

Measured on `jellyfin/Swiftfin` (`5d48ca973c9e`) with `xcloom 0.11.2 (02a32040dc16)` (`--engine direct`, `Xcode 27.2` `27B52`, `836` Swift `.o` objects and `74` force-loaded static SPM `.a` archives, `0` `__mh_execute_header` or `__NSGetMachExecuteHeader` references in either `.o` or `.a`, `129.95 MiB` executable / `129.96 MiB` 2-layer `libSwiftfinCode.dylib` exporting `_xcloom_app_main`) under concurrent shared-host build load (interleaved rounds mitigate drift; timing variance reflects shared-host load while the `< 0.8 s` NO-GO conclusion is unaffected):

| Metric | Median (`ms`) | Min (`ms`) | Max (`ms`) | Notes |
| --- | --- | --- | --- | --- |
| Direct cold build (`cold_base`) | `116,112.6` | - | - | `compile 56,655 ms`, `link 1,864 ms`, `bundle_sign 2,992 ms` (shared host load) |
| Direct 1-line body edit wall (`3` rounds) | `5,476.7` | `4,336.73` | `7,971.49` | `compile 1,817 ms`, `link 993 ms`, `bundle_sign 912 ms` (`scripts 769 ms`, `codesign 141 ms`) |
| Isolated full `MH_EXECUTE` link (`5` interleaved rounds) | `761.28` | `491.82` | `1,003.71` | `136,216,608 B` (`129.91 MiB`) signed |
| Isolated 2-layer `libSwiftfinCode.dylib` link (`5` interleaved rounds) | `672.16` | `516.45` | `834.67` | `136,273,696 B` (`129.96 MiB`) signed, `-Wl,-alias,_main,_xcloom_app_main` |
| Isolated link savings, paired per-round (`full_exe - code_dylib`) | `+90.50` | `-24.63` | `+169.04` | Same paired distribution for median and range; diff of medians `+89.12 ms` |
| Isolated `xcloom sign --adhoc` (`full_exe` vs `code_dylib`) | `517.62` vs `519.62` | `432.55` vs `474.19` | `1,226.96` vs `927.37` | Paired link + sign savings median `+78.55 ms` (`-66.27` to `+468.63 ms`) |

### Go/No-Go Verdict

- Simulator link-speedup criterion (`>= 0.8 s` / `800 ms` saved): NO-GO. `Swiftfin`'s isolated full executable link median is `761.28 ms` vs `672.16 ms` for a single 2-layer `libSwiftfinCode.dylib` (paired median savings `+90.50 ms`, range `-24.63` to `+169.04 ms`; diff of medians `+89.12 ms`; paired link + sign median `+78.55 ms`). Because both link the same `836` objects and `74` force-loaded static SPM archives, single-dylib 2-layer linking does not save `>= 0.8 s` on simulator rebuilds.
- Milestone C-4 direction: design decision to proceed with two-layer `.dev` for physical-device no-IPA-reinstall (untouched thin stub) plus `zstd -9 --patch-from` binary deltas (`11.70 MiB` / `9.00%` on `Swiftfin`, `6.87 MiB` / `8.45%` on `Signal-iOS` in `322–479 ms`, with `--mmap-dict` decompress footprint measured at `135.27–135.33 MiB` and `86.38–86.64 MiB` on macOS against the `<= 200 MiB` C-4 design budget), pending T3 real-device verification.
