# 34-App `.dev` Side-by-Side Packaging and Compat-Audit Baseline (`0.11.2`)

Empirical `iphoneos` (`arm64`, `macho_platform = 2`) Mach-O headerpad, C-3/C-1 bundle inventory, side-by-side `.dev` packaging, nested-bundle zero-injection, and `preview_compat_audit` baseline recorded across all `34` cleanly built native iOS apps in `tests/corpus/corpus.json` (`28` built with Direct Engine `--adhoc-inspect` and `6` built with `xcodebuild ENABLE_DEBUG_DYLIB=NO CODE_SIGNING_ALLOWED=NO` fallbacks).

- Recorded on: `Mac15,14` (Apple M3 Ultra), `Xcode 27.2 (27B52)`, `xcloom 0.11.2 (eaf98a9bee43)` (`2026-12-09`; precedes later `C1`/`B2`/`A4` commits on `main`)
- Collector script: `scripts/bench/collect-corpus-dev-audit.py` (unit tests: `scripts/bench/test_collect_corpus_dev_audit.py`)
- End-to-end reproduction (builds the 34 `iphoneos` `.app` bundles from `tests/corpus/corpus.json`, generates an ephemeral `TEAM000000` RSA-2048 identity, and exports JSON/TSV):
  ```sh
  python3 -I -B scripts/bench/collect-corpus-dev-audit.py \
    --build-corpus --synthetic-identity \
    --xcloom <xcloom-bin> --work-dir <scratch-dir> --export-dir <out-dir>
  ```
- Artifacts in this directory:
  - `corpus-dev-audit.json`: per-app Mach-O headerpad (`xcloom xray --json`), C-3 entry-point/symbol matrix, C-1 resource inventory, `input_signed` probe, `--entitlements auto` vs `strip` packaging results, `.ipa` ZIP checks, nested-bundle `otool -L` checks, and `preview_compat_audit` findings
  - `corpus-dev-audit.tsv`: flat 34-row table rendered directly from `corpus-dev-audit.json`

## Scope and Measurement Notes

- **Synthetic signing identity:** `--synthetic-identity` signs outputs with an ephemeral self-signed RSA-2048 `TEAM000000` certificate and wildcard development `.mobileprovision`. This verifies Mach-O, `Info.plist`, `CodeResources`, `xcloom sign --verify-only`, and Apple `/usr/bin/codesign --verify --deep --strict` structural consistency; it does not verify physical-device installation.
- **Mixed-linker headerpad corpus:** `free_headerpad_bytes` spans `28` Direct-linked and `6` `xcodebuild`-linked binaries (`0/34` below `256 B` reflects this mixed corpus, not strictly `xcodebuild`-linked binaries alone).
- **Signed vs unsigned `--entitlements auto` split:** The `6` `xcodebuild CODE_SIGNING_ALLOWED=NO` fallback inputs (`bookplayer`, `feather`, `home-assistant-ios`, `keepassium`, `owncloud-ios`, `swift-paperless`) carry no embedded code signature or entitlements, so `--entitlements auto` is marked `unsigned_input_na` (`6/6`) and excluded from the auto-gate pass rate. Only the `28` signed Direct inputs are evaluated under `--entitlements auto`.

## Summary Counts (`34` Built `iphoneos` Native iOS Apps)

| Check | Result | Breakdown / Notes |
| --- | --- | --- |
| Built single-executable `iphoneos` `.app` (`macho_platform = 2`) | `34/34` (`100.0%`) | `28` Direct Engine (`--adhoc-inspect`, signed), `6` `xcodebuild` (`ENABLE_DEBUG_DYLIB=NO CODE_SIGNING_ALLOWED=NO`, unsigned: `bookplayer`, `feather`, `home-assistant-ios`, `keepassium`, `owncloud-ios`, `swift-paperless`) |
| Main executable `free_headerpad_bytes` (`xcloom xray --json`) | min `936 B`, median `7,312 B`, max `10,440 B` | `0/34` below `128 B` or `256 B` across the mixed `28` Direct + `6` `xcodebuild` corpus; smallest headroom is `wordpress-ios` (`936 B`) |
| `xcloom preview --prepare-only --entitlements auto` (signed inputs only) | `10/28` (`35.7%`) pass, `18/28` (`64.3%`) blocked; `6/6` unsigned `unsigned_input_na` | All `18` signed blocks exit with `XCLOOM-PREVIEW-ENTITLEMENT-LOSS` (shared containers / high-risk entitlements not granted by wildcard `.dev` profile; max `40` stripped entries on `signal-ios`) |
| `xcloom preview --prepare-only --entitlements strip` | `34/34` (`100.0%`) | `34/34` `installability.installable=true`, `34/34` `plutil -lint` `rc=0`, `34/34` verified `.ipa` ZIP archives (`Payload/*.app/Info.plist` decompressed and parsed) |
| Apple `codesign --verify --deep --strict` + `xcloom sign --verify-only` | `34/34` (`100.0%`) | Signed with ephemeral self-signed RSA-2048 `TEAM000000` cert and synthetic wildcard development profile (structural verification only, not device installability) |
| Both runtime dylibs injected into main executable (`otool -L`) | `34/34` (`100.0%`) | `libXCLoomHotKernel.dylib` and `libXCLoomDevOverlay.dylib` present in every main binary (`otool -L` indented load-command lines only) |
| Nested bundle zero-injection (`otool -L`, all containers) | `23/23` apps, `62/62` nested bundles (`100.0%`) | `0` leaked `libXCLoom*` dylibs across all `62` embedded bundles (`53` top-level `PlugIns/*.appex`, `5` `Watch/*.app`, `4` `Watch/*.app/PlugIns/*.appex`); `11/34` apps have `0` nested bundles |
| Minimum iOS version floor bump to `17.0` | `10/10` sub-iOS-17 apps | `aidoku` (`15.0`), `apple-food-truck` (`16.4`), `audiokit-cookbook` (`16.6`), `damus` (`16.0`), `feather` (`16.0`), `home-assistant-ios` (`16.4`), `owncloud-ios` (`15.4`), `pulse-demo` (`15.6`), `runestone` (`15.2`), `signal-ios` (`15.0`) |
| `preview_compat_audit`: third-party crash reporters | `5/34` apps (`3` SDKs) | `Sentry` (`3`: `bookplayer`, `damus`, `wordpress-ios`), `FirebaseCrashlytics` (`1`: `kickstarter-ios`), `PLCrashReporter` (`1`: `owncloud-ios`) |
| `preview_compat_audit`: RASP / anti-tamper indicators | `0/34` apps | None detected across the 34 open-source apps |
| `preview_compat_audit`: third-party login callbacks | `3/34` apps | `keepassium` (`Google Sign-In`), `kickstarter-ios` (`Facebook Login`), `thunderbird-ios` (`Microsoft MSAL`) |
| `preview_compat_audit`: `runtime_compat_scan_incomplete` | `5/34` apps (`14.7%`) | `4` apps exceed the `50,000`-symbol `LC_SYMTAB` scan cap (`wordpress-ios` `205,944`, `kickstarter-ios` `118,379`, `swiftfin` `101,605`, `yattee` `52,878`); `1` app exceeds the `256`-byte bounded symbol-name read cap (`home-assistant-ios`) |

## Gaps Surfaced by the 34-App `.dev` Audit

1. **`LC_SYMTAB` `50,000`-symbol scan cap in `preview_compat_audit` (`4/34` apps)**: large Swift apps (`wordpress-ios`, `kickstarter-ios`, `swiftfin`, `yattee`) contain `52,878` to `205,944` undefined/external symbols, triggering `runtime_compat_scan_incomplete` on the main executable scan (`kickstarter-ios` and `wordpress-ios` still matched `FirebaseCrashlytics` and `Sentry` via embedded frameworks and Objective-C classnames).
2. **`LC_SYMTAB` `256`-byte symbol-name seek cap (`1/34` apps)**: `home-assistant-ios` contains mangled Swift symbol names exceeding `256` bytes, truncating the main-binary symbol scan with `runtime_compat_scan_incomplete`.
