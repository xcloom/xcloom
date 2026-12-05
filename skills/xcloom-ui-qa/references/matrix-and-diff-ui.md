# Matrix Sweeps, Layout Audits, and `diff-ui` Regression Triage

Load this reference when inspecting `xcloom matrix`, `xcloom canvas audit` / `matrix-act`, or `xcloom diff-ui` outputs for layout defects, Dark Mode, Dynamic Type `AX-XXXL`, RTL, `iPhone Duo`, or PR visual regressions.

## 1. Running `xcloom matrix` With Complete Trait Coverage

`xcloom matrix` boots an isolated slim simulator (or up to 4 devices via `--devices`), injects `libxcloom_matrix_probe.dylib` with a per-launch CSPRNG token, optionally runs `--open-url`, `--wait-for`, and repeatable `--tap` steps, writes `composite.png`, per-cell PNGs, and `manifest.json`, and shuts down leased simulators on exit.

- **Default states (`light,dark,compact,dark-ax-xxxl`)**: `light`, `dark`, and `dark-ax-xxxl` capture at the simulator's native viewport (`402x874pt` on iPhone 18 Pro); `compact` captures at `375x667pt`. Default states do not include RTL.
- **Adding RTL and `iPhone Duo`**: a single `matrix` sweep accepts up to 4 states. Run a second pass for RTL (`--states light,rtl,compact,dark-ax-xxxl` or `dark-rtl`) and a Duo pass (`--states duo --device-type iphone-duo` for Cover light, Unfolded light, Unfolded dark, and Unfolded dark + `AX-XXXL`, or individual cells `duo-cover-light`, `duo-cover-dark`, `duo-unfolded-light`, `duo-unfolded-dark`, `duo-unfolded-dark-ax-xxxl`, `duo-unfolded-rtl`).
- **Multi-device comparison**: pass `--devices iphone-se,iphone-pro,ipad` (2 to 4 device families) to compare layout adaptation across screen classes in one 2x2 composite.
- **Seeded authenticated state**: capture a logged-in simulator snapshot once with `xcloom sim snapshot save logged-in --bundle-id <id> --udid <UUID>` and pass `--seed logged-in` to `xcloom matrix` so sweeps audit real authenticated screens instead of onboarding.
- **Capture mode (`--capture auto|screen|offscreen`)**:
  - `auto` (default) applies each trait that fits the display to the live window, waits for settle, and captures the composited display via `simctl io screenshot` (accurate for Liquid Glass materials and `WKWebView`). Cells larger than the current simulator display (such as unfolded `951x669pt` Duo cells on a folded cover) fall back to `offscreen` rendering, which cannot draw `WKWebView` or Liquid Glass backdrops.
  - Check each cell's `capture` (`screen` vs `offscreen`) and `settled` fields in `manifest.json`. Use `--capture screen` when you want fallback to fail closed instead of downgrading to offscreen rendering.
- **Settle timing**: `--settle-ms` defaults to `3000 ms`. Before the first cell, the screen must remain quiet for a third of `--settle-ms`, then each screen cell waits up to `--settle-ms` after applying traits. If `settled: false` appears on an animated screen, inspect whether a spinner or live ticker prevented quiescence before trusting pixel diffs.
- **Parallel sharding**: `--parallel <1..=8>` is automatically throttled by 1-minute host load (`>= 60.0`) and simulator slot waterline (`4.0`, slim `1/3`, stock `1.0`). Check `parallel_plan` and `throttle_reason` in JSON when diagnosing slow sweeps.

## 2. Triaging Layout Finding Codes (`matrix` and `canvas audit`)

`xcloom matrix` exits `1` (`matrix_layout_errors`, `ok: false`) only on `error` findings; `warning` findings still indicate real HIG or readability defects that must be triaged.

| Code | Severity | Source | What It Measures and How to Verify |
| --- | --- | --- | --- |
| `VIEWPORT_OVERFLOW` | `error` | `matrix`, `canvas audit`, `ux` | View or control extends past the cell viewport edge. Scrollable axes of `UITableView`, `UICollectionView` / SwiftUI `List`, and overflowing `UIScrollView` are excluded, while the scroll container itself is checked. Inspect source for hardcoded `.frame(width:)` or missing horizontal wrapping. |
| `CHILD_BOUNDS_OVERFLOW` | `warning` | `matrix` | Child view extends outside its parent bounds. Verify whether clipping (`clipsToBounds` / `.clipped()`) hides intentional decorative bleed or actually cuts off content. |
| `TEXT_TRUNCATION` | `warning` | `matrix`, `canvas audit`, `ux` | In `matrix`, the in-process probe measures UIKit `UILabel`s (including `UIButton` titles) directly, and `screen` cells add Vision OCR checks for SwiftUI `Text`/`Control` (`offscreen` cells or unread text stay counted in `truncation_unchecked_text_count`). In `ux`, flags `StaticText`/`Heading` strings of at least 12 characters ending in `...` or ellipsis (excluding `Loading...`, `Searching...`, `More...`, and similar suffixes). Check `truncation_unchecked_text_count` in every `matrix` cell before assuming SwiftUI `Text` is untruncated. |
| `HIG_TAP_TARGET_TOO_SMALL` | `warning` | `matrix`, `canvas audit`, `ux` | Interactive control hit region smaller than `44x44pt`. Standard system controls (`Switch`, `Toggle`, `Slider`, `Stepper`, `SegmentedControl`, `PageControl`, `CheckBox`, `UISearchTextField`) are exempt because UIKit/SwiftUI expands their touch region. On macOS `canvas audit` (`macos_nsview_hierarchy`), this finding is `info`. Fix custom buttons with `.frame(minWidth: 44, minHeight: 44)` and `.contentShape(Rectangle())`. |
| `CONTROL_OVERLAPS_TEXT` | `warning` | `matrix`, `ux` | Button, link, tab, or `UIControl` overlapping distinct visible text by at least `4pt` on both axes. `matrix` excludes the control's own label and scrollable text that can scroll clear of pinned bars (`.safeAreaInset`). Requires `axe` for SwiftUI accessibility elements; check `elements_count` and `text_elements_count` in JSON. |
| `SIBLING_OVERLAP` | `error` (`canvas audit`) / `warning` (`ux`) | `canvas audit`, `ux` | Two distinct visible sibling controls overlap (`canvas audit` triggers when overlap width `> 1pt`, height `> 1pt`, and area `> 4` sq pt; `ux` triggers for `overlap_ratio` between `0.20` and `0.85`). Verify Z-order and stack spacing; dismiss intentional floating action buttons only if they do not obscure underlying controls at `AX-XXXL`. |
| `DUO_HINGE_CREASE_OCCLUSION` | `warning` | `canvas audit`, `ux` | Interactive control spanning `< 75%` of the unfolded axis intersects the central `24pt` fold crease assumption (`463.5..487.5pt` on `951x669pt` landscape or `669x951pt` portrait). Fix with `GeometryProxy.reservedRegions(kind: .division)`, `NavigationSplitView`, or `ArrangementView`. |
| `DUO_LETTERBOX_FIXED_WIDTH` | `warning` | `canvas audit` | Content horizontal span `<= 440pt` (`< 55%` of viewport width) on an unfolded `>= 620pt` `iPhone Duo` display, typically caused by hardcoded `375pt`/`393pt` widths, `UIScreen.main.bounds`, or `UIRequiresFullScreen = true` (`XCLOOM-DUO-001`). Fix with adaptive split views, `horizontalSizeClass`, or `.tabViewStyle(.sidebarAdaptable)`. |
| `FRAME_HITCH` | `error` | `canvas audit` | Measured hitch telemetry `>= 16.7ms` or `os_log` faults on a live Canvas host. Confirm host kind (`macos_nshostingview` vs simulator) before attributing simulator performance. |

### Private Views and Canvas Caveats
- `matrix` filters private UIKit/WebKit/SwiftUI chrome (`_UITouchPassthroughView`, bar backgrounds, `_TtC7SwiftUI...`, `UIDimmingView`, `UITransitionView`, `UIDropShadowView`) and views inside `WKWebView` by default. Only pass `--include-private-views` when debugging navigation-bar or sheet-chrome collisions.
- `xcloom canvas audit` runs against a macOS `NSHostingView` preview host (`host_kind: "macos_nshostingview"`), not an iOS Simulator. Check `evidence` (`live_tree`, `snapshot`, `none`), `source`, and `limitations` in its JSON; if `evidence == "none"`, boot a host or run `xcloom matrix` on iOS Simulator instead.

## 3. Manual Visual Inspection Checklist (What Geometry Rules Miss)

Inspect `composite.png` and per-cell PNGs directly for defects that accessibility and view-frame audits cannot prove:
- **SwiftUI `Text` clipping at `AX-XXXL`**: whenever `truncation_unchecked_text_count > 0`, visually scan headers, price tags, tab items, and button labels for clipped words, ellipses, or vertical cutoff inside fixed-height cards. Fix by removing hardcoded heights, using `ViewThatFits`, or relaxing `.lineLimit(1)` on primary CTAs.
- **Dark Mode contrast and elevation**: look for black text on dark surfaces, white text on light cards, invisible borders, or raw `.black`/`.white` literals instead of semantic tokens (`Color.primary`, `Color(.systemBackground)`, `Color(.secondarySystemGroupedBackground)`).
- **RTL mirroring**: verify leading/trailing alignment, back chevrons, progress bars, and horizontal scroll order flip properly; check for hardcoded `.left`/`.right` alignment or directional SF Symbols missing `.flipsForRightToLeftLayoutDirection(true)`.
- **`iPhone Duo` continuity**: verify cover (`466x678pt`) to unfolded (`951x669pt` / `669x951pt`) transitions preserve user state, clear the `24pt` fold crease, and expand into two-column or grid layouts instead of centered phone strips.

## 4. Visual Regression Gates With `xcloom diff-ui`

`xcloom diff-ui` compares two artifact directories (`--base-dir` / `--head-dir`, containing PNGs plus optional `manifest.json`, `layout.json`, `feel.json`, `xray.json`) or builds both refs in detached worktrees (`main..HEAD`, `main...HEAD`, or `main`).

### Baseline Config (`.xcloom-ui-baseline.json`)
Generate a starter file with `xcloom diff-ui --init-baseline --repo .`. `diff-ui` auto-discovers `<repo>/.xcloom-ui-baseline.json` unless `--no-baseline-config` is passed.

```json
{
  "schema_version": 1,
  "presets": ["ios-status-bar", "ios-home-indicator"],
  "default_pixel_threshold": 6,
  "default_max_changed_percent": 0.5,
  "max_binary_delta_bytes": 524288,
  "fail_on_new_layout_issues": true,
  "fail_on_feel_regression": true,
  "ignore_regions": [
    {
      "x": 0.70,
      "y": 0.08,
      "width": 0.25,
      "height": 0.05,
      "normalized": true,
      "reason": "live relative timestamp badge"
    }
  ],
  "states": {
    "dark-ax-xxxl": {
      "max_changed_percent": 1.0
    }
  }
}
```

- **Built-in presets**: `ios-status-bar` masks the top status bar strip and `ios-home-indicator` masks the bottom home indicator strip. Prefer normalized (`0.0..=1.0`) ignore regions so masks scale across `compact`, standard, and Retina frames.
- **Pixel budget precedence**: explicit CLI `--max-changed-pct` overrides baseline config; per-state `states.<id>.max_changed_percent` overrides `default_max_changed_percent`; when neither is set, `diff-ui` enforces `DEFAULT_DIFF_UI_MAX_CHANGED_PCT` (`0.5%`) unless `--no-pixel-budget` is passed. Verify `budget_source` in `diff-ui-report.json`.
- **Fail-closed states**: any state present in base but absent in head lands in `missing_in_head` and forces `verdict: "fail"`. Never ignore `missing_in_head` as a benign diff; investigate whether a capture crashed or `--states` drifted.
- **Triaging `diff-matrix.png` and `diff-ui-report.json`**:
  1. Check `verdict` (`pass`, `warn`, `fail`), `fail_reasons`, and `warn_reasons`.
  2. Inspect `states[].visual` (`changed_percent`, `size_mismatch`, `active_ignore_regions`) alongside the 3-panel `Base | Diff | Head` image.
  3. Distinguish benign dynamic churn (network avatars, clocks, or ad slots; candidates for a tightly scoped normalized `ignore_regions` entry with a documented `reason`) from genuine regressions (shifted margins, missing badges, font weight drops, broken Dark Mode backgrounds, or new critical layout findings in `total_new_critical_issues`).
  4. Review `feel_delta` and `binary_size_delta` when `feel.json` or `xray.json` artifacts are present; regressions fail the verdict unless disabled in baseline config.
  5. Preview PR comments safely with `--dry-run-comment` before posting via `--comment-pr <N>` (uses idempotent marker `<!-- xcloom-diff-ui-card:v1 -->`).
