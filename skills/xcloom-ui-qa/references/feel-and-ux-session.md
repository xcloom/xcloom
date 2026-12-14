# Interactive UX Sessions, Feel Probes, Dead-Tap Calibration, and Crash Attribution

Load this reference when running interactive journeys (`xcloom ux session`, `xcloom ux explore`, `xcloom sim`), triaging `DEAD_TAP`, `APP_CRASH`, or `OSLOG_ERROR`, or auditing runtime hitches, flicker, and SwiftUI `body` evaluation churn with `xcloom feel`.

## 1. Agent-Driven Exploration (`ux session`) vs Unattended Crawl (`ux explore`)

- **Use `xcloom ux session` as the primary QA loop**: the agent chooses realistic user journeys (sign-in, form entry, deep links, tab switching, error recovery, state persistence), while XCLoom executes deterministic native HID actions, isolates app state via APFS `clonefile(2)` + `cfprefsd` checkpoints, and records per-step diffs and audits into `ux-graph.json`.
- **Use `xcloom ux explore` as an unattended CI smoke-crawl floor**: bounded BFS/DFS traversal (`--max-depth`, `--max-nodes`, `--max-edges`, `--max-seconds`) with normalized accessibility fingerprints (collapsing ticking clocks/counters) and built-in destructive/billing/TCC guards (`--deny-pattern` / `--allow-pattern`). Do not rely on blind BFS alone to verify multi-step authenticated or form-validation flows.

### Stateful `ux session` Loop
1. **Start**: `xcloom ux session start --session-dir ./ux-session --bundle-id <id> [--app ./App.app] [--udid <UUID>] [--dsym ./App.dSYM] [--owner-pid <PID>] --json`.
   - Captures the baseline `root` APFS CoW snapshot and returns `current_node_id`, `screenshot_path`, `tree_summary` (compact `elements` with `ref_id`, `role`, `identifier`, `label`, `value`, `enabled`, `bounds`), `findings`, and `cow_stats`.
   - When auto-leasing a simulator on a shared Mac from a short-lived shell, pass `--owner-pid <long_lived_pid>` so the lease is not reaped immediately when the command shell exits.
   - Check `shared_not_isolated` in `ux-graph.json`: App Group containers (`com.apple.security.application-groups`) live outside the per-app Data container and are **not** isolated by CoW snapshots.
2. **Checkpoint before branching**: `xcloom ux session checkpoint --session-dir ./ux-session before_checkout --json`. Names must match `^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`.
3. **Act step by step**: `xcloom ux session step --session-dir ./ux-session <action> --json`.
   - Supported actions: `tap "<selector|@eN|x,y>"`, `swipe up|down|left|right [--distance 280]`, `type "<text>" [--target "<selector>"]`, `back`, `relaunch`.
   - Prefer stable `id:<identifier>` or `label:<label>` selectors over `@eN` across screens because `@eN` indices renumber whenever the tree changes.
   - Each step returns `edge_id`, `status` (`ok`, `crashed`, `app_escaped`, `action_failed`, `capture_failed`; `ux explore` edges additionally emit `restore_failed`, `replay_diverged`, and `tap_failed`), `from_node_id`, `to_node_id`, `is_loop_edge`, `dead_tap`, `crashed`, `visual_mismatch_pct` (omitted from JSON when unavailable), `tree_diff`, `oslog_errors`, `crashes`, `new_findings`, `screenshot_path`, and `tree_summary`.
4. **Backtrack cleanly**: `xcloom ux session backtrack --session-dir ./ux-session before_checkout --json` (defaults to `root`). Restores the container and `cfprefsd` snapshot and relaunches. If `diverged: true`, the command exits non-zero (`ux_backtrack_diverged`): verify whether non-isolated App Group state, server state, or dynamic startup banners shifted the screen.
5. **Stop and report**: always finish with `xcloom ux session stop --session-dir ./ux-session [--restore-root] --json` to release and shut down any session-owned simulator lease. Then render the offline trace viewer and replay YAML files:
   - `xcloom ux report ./ux-session/ux-graph.json --out ./ux-report --repro-pack ./ux-report/run.uxpack.tar.gz --json`
   - `xcloom ux verify-pack ./ux-report/run.uxpack.tar.gz --json`

### UX Finding Code Reference
- **Execution and stability**: `APP_CRASH`, `OSLOG_ERROR`, `DEAD_TAP`, `APP_ESCAPED` (`ux session` when the app leaves foreground for another app/SpringBoard), `APP_LEFT_FOREGROUND` (`ux explore`), `ACTION_FAILED`, `CAPTURE_FAILED`, `COW_SNAPSHOT_FAILED`, `VARIANT_CHECK_FAILED`, `BASELINE_UI_RESTORE_FAILED`.
- **Per-node layout**: `VIEWPORT_OVERFLOW` (`error`), `TEXT_TRUNCATION`, `HIG_TAP_TARGET_TOO_SMALL`, `DUO_HINGE_CREASE_OCCLUSION`, `SIBLING_OVERLAP`, `CONTROL_OVERLAPS_TEXT` (all `warning`).

## 2. Dead-Tap False-Positive Calibration

In `xcloom ux`, an edge is flagged `DEAD_TAP` when the accessibility tree has zero diff and the before/after PNG `visual_mismatch_pct` stays strictly below `UX_DEAD_TAP_MAX_MISMATCH_PCT` (`0.08`). Never escalate a `DEAD_TAP` to `BLOCKER` without checking these five false-positive causes first:

1. **Async network or I/O slower than `--settle-ms`** (default `1500 ms`): tapping a submit, sync, or refresh button that awaits a remote response without an immediate loading indicator can settle before the UI updates. Verify with `xcloom sim tap "<sel>" --wait-change=3000 --json` (`screen_changed_ms`) and inspect the handler in source (missing immediate optimistic/loading feedback is itself a `WARNING` UX gap, not a dead button).
2. **Disabled or already-active controls**: `ux explore` skips disabled controls and already-selected `Tab` items, but an explicit `ux session step tap` can target a disabled button, a no-op active filter pill, or a button guarded by incomplete form validation. Check `enabled` in `tree_summary.elements` (and `selected` in `xcloom sim tree --json`) alongside source `.disabled(...)` / `isEnabled` logic.
3. **Informational elements mis-exposed as buttons**: custom rows, headers, or badge views with `.accessibilityAddTraits(.isButton)` but no tap handler trigger `DEAD_TAP`. Confirm in source whether the bug is a dead action or an incorrect accessibility trait.
4. **Non-visual side effects**: buttons that only copy to pasteboard, trigger haptics, emit analytics, or save silently without a toast/badge produce zero pixel/tree change. Confirm in source and OSLog; recommend visible feedback if the user cannot tell the tap worked.
5. **Occlusion or hit-test failure (true `BLOCKER`)**: a real dead tap happens when a presentation overlay (sheet, alert, keyboard), same-layer `ZStack` sibling, missing `.contentShape(Rectangle())`, or broken `Button` action prevents taps from landing. Inspect `sim tree --json` `occlusion` (`covered_by`, which detects later presentation layers such as sheets, alerts, and keyboards, not same-layer `ZStack` siblings), the edge's tap crosshair in `ux report`'s `index.html`, and the control's SwiftUI/UIKit handler. Note `sim tap` holds for `80 ms` because zero-dwell taps are dropped by Liquid Glass buttons on iOS 26/27.

### Simulator Input and Assertion Pitfalls
- **`sim type` and `ux session step type`**: reads text fields before and after hardware key injection and fails if the text was not accepted or if a composing IME (such as Pinyin, Japanese Kana, or Korean) is active. Switch the simulator to a Latin keyboard layout before typing Latin strings.
- **`sim assert --exists` / `--text-contains`**: fails if the matched element is scrolled off screen or covered by a sheet, alert, menu, or keyboard (`occlusion.covered`). Swipe it into view or dismiss the overlay first.
- **`sim assert --no-truncation`**: checks rendered glyphs via Apple Vision OCR on a screenshot in addition to the accessibility tree. It passes when drawn text matches cleanly, fails on visible truncation/overflow, and reports `not_checked: true` (`not_checked_count > 0`, exit `1`) only when OCR is unavailable, the accessibility tree is empty on a screen with text, or `--strict-coverage` is passed with unmatched text elements.

## 3. Runtime Feel Telemetry (`xcloom feel`)

`xcloom feel` separates measured, partial, and unavailable signals via `MetricState` (`measured`, `partial` with `dropped` count and `reason`, `unavailable` with `reason`). Never collapse `unavailable` or `partial` into a pass.

### Probe Workflow and Scope Limits
1. Build the simulator probe: `xcloom feel build-probe --out ./libXCLoomFeelProbe.dylib --platform ios-simulator --json` (uses `iphonesimulator` `LC_BUILD_VERSION` `platform 7`; `--platform ios` or `ios-device` fails with `XCLOOM-FEEL-PLATFORM-UNSUPPORTED`). Never ship the probe dylib in Release builds (`xcloom preflight` blocks it under Guideline `2.5.2`).
2. Launch the app instrumented on an explicit booted simulator UUID (`"booted"` is rejected): `xcloom sim launch-instrumented --udid <UUID> --bundle-id <id> --dylib ./libXCLoomFeelProbe.dylib --env XCLOOM_FEEL_LOG=/tmp/feel.jsonl --terminate-existing --json`.
3. Exercise scrolling, navigation, and input, then flush (sending `SIGUSR2` flushes on demand) and evaluate: `xcloom feel inspect-report /tmp/feel.jsonl [--sixty-hz] --json`.
   - Default strict budget is 120 Hz (`8.33ms` hitch limit, max 4 body evals per action, zero scroll jumps, zero flicker, zero dead interactions, idle quiescence required, `1.0pt` keyboard detach gap). Pass `--sixty-hz` for the `16.67ms` 60 Hz hitch threshold.
   - **Platform and metric availability**: `scroll_jumps` is enabled on `--platform ios-simulator` via the read-only `CADisplayLink` `UIScrollView` sensor (`SCROLL_ANCHOR_JUMP`) and reports `unavailable` on `--platform macos` (where the scroll sensor is not compiled in). `body_evaluations` reports `unavailable` unless the app calls `xcloom_feel_record_body_eval` (or uses SanitizerCoverage + dSYM resolution), and reports `partial` if the 1024-slot lock-free ring overflows under burst load.
4. For PNG frame sequences, run `xcloom feel audit-frames <frames_dir> --fps 120 --json`. It orders frames numerically (`frame-2.png` before `frame-10.png`), requires at least 2 valid decodable PNGs, and reports `flicker_stable`, `jitter_state: "unavailable"`, `stable_scope: "flicker_only"`, and `stable: null` (when flicker-free) or `false` (when a flash occurs).

### Diagnosing `feel` Violation Codes in Source
| Violation Code | Trigger | Likely Source Root Cause and Fix |
| --- | --- | --- |
| `MAIN_THREAD_HITCH` | Main-thread RunLoop burst exceeded `8.33ms` (or `16.67ms` with `--sixty-hz`) | Inspect demangled `frames` / `sampled_stacks` (`File.swift:line`). Move synchronous SQLite/CoreData fetches, JSON decoding, image decompression, or file I/O off `@MainActor`. |
| `EXCESSIVE_BODY_EVALS` | View evaluated `body` more than budget per action | Inspect `per_view` and `per_view_locations`. Narrow `@Observable` property reads, split fast-changing timers/scroll offsets into leaf subviews, or remove unstable identity (`UUID()` in `ForEach` / view init). |
| `SCROLL_ANCHOR_JUMP` | `UIScrollView` content offset jumped unexpectedly during scroll (`--platform ios-simulator`) | Inspect dynamic row-height estimation, prepended items without anchor preservation, or `ForEach` identity resets during pagination. |
| `VISUAL_FLICKER` | Transient 1–2 frame luminance spike reverting to baseline | Check async placeholder-to-content swaps, uncached `AsyncImage` reloads, repeated `task` cancellations, or dark/light trait flashes during sheet presentation. |
| `SIBLING_JITTER` | Element bounding box oscillated across consecutive frames | Check feedback loops between `GeometryReader` / `PreferenceKey` updates and layout passes during scroll. |
| `IDLE_CPU_SPIN` | Main RunLoop remained busy after settle window | Check uncancelled `Timer`, `CADisplayLink`, `TimelineView`, or `Task` polling loops while idle. |
| `DEAD_INTERACTION_TARGET` | Probe interaction hook saw zero body/scroll/side-effect signals | Check `occluding_view` in report and verify control wiring/gesture priority in source. |
| `KEYBOARD_DETACH_GAP` | Input accessory detached from or overlapped keyboard top by `> 1.0pt` | Replace manual keyboard height observers with `.safeAreaInset(edge: .bottom)` or `keyboardLayoutGuide`. |
| `UNVERIFIED_PROBE_EVIDENCE` / `HITCH_BUDGET_MISMATCH` / `TELEMETRY_UNAVAILABLE` | Missing `probe_init`/`probe_summary`, inactive RunLoop observer, looser collection budget than evaluation budget, or zero measured domains | Instrumentation problem, not an app pass. Re-capture with matching hitch budget and verified probe launch; mark the domain `UNVERIFIED` until fixed. |

## 4. Crash, OSLog Attribution, and Reproducible Handoff

- **Denoised simulator logs**: `xcloom logs --udid <UUID> --bundle-id <id> --since 5m --json` folds noisy `com.apple.*` lines below `error` (counted in `suppressed_noise_count`), respects a `16 MiB` tail read cap (`read_cap_dropped_lines`), and auto-attaches the latest matching `crash_summary` unless `--no-crash-attach` is passed. Pass `--level info` or `--raw` only when investigating missing app logs.
- **Crash symbolication**: `xcloom crash latest --bundle-id <id> --dsym <App.dSYM> --json` (or `xcloom symbolicate --dsym <App.dSYM> --crash <file.ips> --json`) matches binary UUIDs automatically, prints inlined frames in `atos -i` order, and skips `<compiler-generated>` thunks so `First App Frame` points directly at app source. Check `dsym_discovery.truncated` if frames stay unresolved and pass `--dsym` or `--search-root` explicitly.
- **Deterministic replay verification**: `xcloom ux report` emits `repro-flows/*.yaml` for failing edges and error nodes whose ancestry is tap-only (nodes with `has_non_tap_ancestry: true` from `swipe`/`type`/`back`/`relaunch` are intentionally skipped rather than emitting broken tap-only flows; author an `xcloom e2e` YAML explicitly for those). Replay every emitted flow with `xcloom e2e run ./ux-report/repro-flows/<flow>.yaml --udid <UUID> --json` and verify shareable archives with `xcloom ux verify-pack ./ux-report/run.uxpack.tar.gz --json`.
