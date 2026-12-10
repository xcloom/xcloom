# Real-App `--hot-ready` Direct Engine Compile Sweep (iOS >= 17)

Recorded `2026-12-09T21:55:53Z` on `Mac15,14` (`macOS 26.6.2`, `Xcode 27.2 (27B52)`, `xcloom 0.11.2 (d4a3f57e15b7)`, HEAD `d4a3f57e15b7`, `0` booted simulators).

Each app was compiled cold (`XCLOOM_NO_GLOBAL_CAS=1`, isolated per-app cache and DerivedData) via:

```sh
xcloom build --local --engine direct --platform ios-simulator --hot-ready --json
```

Summary across `14` real `iOS >= 17.0` corpus apps from `tests/corpus/corpus.json`:
- Passed (`ok=true`, `engine=direct`, `plutil -lint` exit `0`, `codesign --verify --deep --strict` exit `0`): `14/14`
- `XCLoomResourceRoutingShim.swift` generated and compiled: `12/14`
- `GeneratedAssetSymbols.swift` post-processed outside `actool` CAS: `12/14`
- Compiled app or framework Mach-O embedding `dlsym` C-ABI router symbol names: `14/14`
- `XCLOOM_NO_RESOURCE_HOT=1` escape-hatch control (`apple-backyard-birds`): `ok=true`, `verified=true`, `shim_files=0`, `routed_symbol_files=0`, `binary_router_ref=false`, `hot_ready_targets=5/5`

## Per-App Results (`results.tsv`)

| App | Commit | minOS | Pass | Shim files | Routed symbols | Binary router ref | Hot targets | Wall |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `anishelf` | `4de48e8bb524` | `26.0` | `pass` | `1` | `1` | `true` | `5/5` | `28.55 s` |
| `apple-backyard-birds` | `1843d5655bf8` | `17.2` | `pass` | `1` | `4` | `true` | `5/5` | `20.07 s` |
| `fsnotes` | `e91d3190e6f3` | `18.0` | `pass` | `0` | `1` | `true` | `3/3` | `22.27 s` |
| `icecubes` | `98098b9c4b59` | `18.5` | `pass` | `1` | `2` | `true` | `18/18` | `30.44 s` |
| `icysky` | `03560c6a3027` | `26.0` | `pass` | `1` | `1` | `true` | `15/15` | `24.39 s` |
| `mastodon-ios` | `93d2cddc3af7` | `18.6` | `pass` | `1` | `2` | `true` | `14/14` | `44.13 s` |
| `netnewswire` | `cf07204cce7f` | `18.0` | `pass` | `1` | `1` | `true` | `20/20` | `18.43 s` |
| `owntracks-ios` | `5413984e8fe7` | `18.6` | `pass` | `0` | `1` | `true` | `1/1` | `15.12 s` |
| `pathtracker` | `2c6cffd3c0a3` | `26.0` | `pass` | `1` | `0` | `true` | `2/2` | `26.07 s` |
| `pocketdex` | `c2e77c41ca9f` | `26.0` | `pass` | `1` | `1` | `true` | `1/1` | `7.31 s` |
| `swiftfin` | `5d48ca973c9e` | `18.6` | `pass` | `1` | `1` | `true` | `2/2` | `55.06 s` |
| `unwrap` | `f5fdfcd31bd9` | `27.0` | `pass` | `1` | `1` | `true` | `1/1` | `9.10 s` |
| `whisperkit` | `9f99b5cb6a90` | `17.0` | `pass` | `1` | `0` | `true` | `4/4` | `12.95 s` |
| `yattee` | `10ea2798eee4` | `18.0` | `pass` | `1` | `1` | `true` | `2/2` | `46.21 s` |

Notes:
- `Shim files` counts distinct content-addressed `XCLoomResourceRoutingShim.swift` cache entries (SwiftUI targets sharing `include_swiftui_extensions=true` reuse one cached shim; pure UIKit non-`.appex` targets without `import SwiftUI` emit `0` shims while still rewriting `GeneratedAssetSymbols.swift`).
- `Routed symbols` counts rewritten `GeneratedAssetSymbols.swift` files under `resource-hot-symbols/` (`0` when an app's asset catalogs define only `AppIcon`/`AccentColor` empty extensions).

Re-run with `python3 -I -B scripts/bench/collect-hot-ready-corpus.py --repos-dir <REPOS_DIR> --sp-root <SP_ROOT> --xcloom <XCLOOM_BIN> --escape-hatch-app apple-backyard-birds --export-dir tests/corpus/bench/v0.11.2-baselines/hot-ready-corpus --cleanup`.
