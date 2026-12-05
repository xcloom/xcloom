# Deterministic CLI vs. Agent Skill Boundary

XCLoom splits verification, diagnostics, and audit work into two layers: a deterministic Rust CLI (`xcloom`) that inspects binaries, OS state, and runtime telemetry, and companion Agent Skills (`skills/`) that consume `--json` evidence and perform semantic, source-level, or policy review.

This document records where that line sits across the repository so static rule engines do not grow brittle heuristics for open-ended judgment tasks, and so agents never guess binary or timing facts that the CLI can measure directly.

## 1. The Rule

Put a check in the **Rust CLI** when it needs at least one of:

- Direct access to binary formats, OS internals, or hardware state (Mach-O symbol tables, `LC_DYLD_CHAINED_FIXUPS`, `Assets.car` BOM trees, CMS signatures, Simulator HID, CoreSimulator daemons, APFS `clonefile(2)`, LLVM/Swift CAS).
- Exact, repeatable measurements (wall time, compressed/uncompressed bytes, accessibility geometry in points, pixel diff ratios, frame hitch durations, cache hit/miss counts).
- Zero-token, fail-closed CI gating with a stable exit code and structured JSON output.

Keep a check in an **Agent Skill** when it depends on:

- Business logic, user-journey intent, copy quality, or visual design judgment.
- Human policy interpretation (Apple App Review Guidelines beyond static binary/ITMS facts).
- Open-ended root-cause reasoning across arbitrary Swift/Objective-C code, dynamic dispatch, Storyboards/XIBs, or custom build scripts.

Whenever a Rust check covers only a partial surface, the command must report its exact scope and preserve `deferred`, `unavailable`, or `partial` states rather than printing a green summary that implies complete coverage.

## 2. Subsystem Map

| Subsystem | Deterministic Rust CLI (`xcloom`) | Companion Skill / Agent Judgment | Boundary Rule |
| --- | --- | --- | --- |
| App Store submission | `xcloom preflight`: offline `ITMS-*`, signing/provisioning, Mach-O Required-Reason APIs (`ITMS-91053`/`91056`), purpose-string presence (`ITMS-90683`), and XCLoom `2.5.2` dev-residue gate | [`skills/xcloom-appstore-review`](../skills/xcloom-appstore-review/SKILL.md): Guidelines 1–5 source/metadata audit, third-party dynamic code, StoreKit/account deletion, purpose-string quality, Resolution Center replies | `PreflightReport.scope` and human output state exact offline binary scope; never present `preflight` as full App Review clearance. |
| UI & UX verification | `xcloom matrix`, `xcloom diff-ui`, `xcloom feel`, `xcloom ux session`, `xcloom ux report`, `xcloom sim snapshot/tap/type/assert`; `xcloom ux explore` as unattended CI smoke crawl | [`skills/xcloom-ui-qa`](../skills/xcloom-ui-qa/SKILL.md): intent-driven multi-step flows via `ux session`, visual hierarchy and copy review, distinguishing intentional animations/redesigns from regressions, calibrating `DEAD_TAP` on async or disabled controls | Do not expand `ux explore` with brittle crawler heuristics or oversized keyword blacklists; invest in `ux session` checkpoints, diffs, crash/OSLog capture, and Agent-driven verification. |
| Binary size & cold start | `xcloom xray`, `xcloom order-profile`, `xcloom verify diff-ipa`: Mach-O ARM64 reachability (`dead_functions`, `medium_confidence_candidate_count`), `Assets.car` unused/duplicate facets, LinkMap per-module sizes, static initializers, ABBA launch page-in proof | [`skills/xcloom-binary-audit`](../skills/xcloom-binary-audit/SKILL.md): source, Storyboard/XIB, `Info.plist`, `@objc` selector, `Codable`, SwiftUI, and `dlsym` verification before removing any candidate | Rust ranks candidates and byte deltas with confidence tags; it never auto-deletes symbols or assets. |
| Error explanation | `xcloom explain`: offline catalog for opaque Apple numeric/hex codes (`ITMS-*`, `0xe800*`, AMFI/codesign/provisioning), `XCLOOM-*` codes, and 5 root-confined `SafeAutoFix` actions | Coding agent reading first compiler `error:` with `file:line`, `xcloom trace`, and `xcloom cache-why` | **Catalog freeze policy**: add entries only for opaque Apple/ITMS/signing/simulator/XCLoom codes or deterministic safe fixes; do not add ordinary Swift/Objective-C compile errors (`crates/xcloom-core/src/explain/catalog.rs`). |
| Selective testing | `xcloom test --affected`: target dependency graph across `.xcodeproj`/`.xcworkspace`/`project.yml`/SwiftPM with fail-closed fallback (`AllTests`) on global config or unmapped files | Agent/CI deciding when to run full release regression suites for indirect runtime coupling | Keep fail-closed fallback strict; never guess around unmapped inputs. |
| Simulator slimming | `xcloom sim boot --for <App.app>`: static scan of linked frameworks, entitlements, and `Info.plist` against categorized daemon registry with protected-daemon invariants | Developer/Agent opting in to `--keep-category` or `--stock` when runtime XPC dependencies are dynamic | Keep default slim conservative and protected daemons invariant. |
| Schema migration guard | `xcloom merge check-migrations`: numeric SQL/GRDB prefix collisions and duplicate SwiftData `Schema.Version` tuples | Code review / Agent checking destructive column drops, missing defaults, or lightweight migration compatibility | Stay focused on merge-time identifier collisions. |

## 3. Maintenance Checklist for New Features

Before adding a new static rule or heuristic to a Rust crate, answer three questions:

1. Does this check require binary parsing, OS instrumentation, or exact measurement that an agent cannot read reliably from source?
2. Can it fail closed (or emit an explicit confidence / `unavailable` state) with low false positives in CI?
3. If the answer to either is no, add a narrow fact-gathering flag to an existing `--json` command and put the interpretation checklist in a companion skill under `skills/` instead.
