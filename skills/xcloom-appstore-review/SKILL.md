---
name: xcloom-appstore-review
description: "Audits iOS, iPadOS, macOS, visionOS, tvOS, and watchOS apps for App Store and TestFlight submission readiness by combining XCLoom binary preflight, X-Ray, standalone 4-state matrix sweeps, diff-ui PR regression cards, runtime feel probes, and offline error explanation with targeted Apple App Review Guideline source and metadata checks. Use before uploading to App Store Connect or TestFlight, when triaging an App Store rejection, or when drafting an App Review Resolution Center reply."
---

# App Store Submission Review (`xcloom-appstore-review`)

Run a submission review in three ordered phases: collect machine-verified binary and runtime evidence first, load only the guideline references that match the project's actual capabilities, and report calibrated findings backed by file lines or tool output.

## Phase 1: Machine-Verified Binary and Runtime Evidence

Gather deterministic evidence before reading source files. Pass `--json` so every finding cites a machine code rather than prose.

```sh
# 1. Offline App Store binary, Info.plist, entitlement, signature, and 2.5.2 residue check
xcloom preflight <artifact.ipa|App.xcarchive|App.app> --method app-store --json
# Before an archive exists: a Debug simulator .app, with device-signing findings reported as `deferred`
xcloom preflight <Debug-iphonesimulator/App.app> --json   # simulator precheck, chosen automatically

# 2. Bundle size, Mach-O slices, embedded frameworks, and unused Assets.car facet audit
xcloom xray <artifact.ipa|App.xcarchive|App.app> --json

# 3. UI sweep and HIG/Duo audit. `matrix` defaults to light,dark,compact,dark-ax-xxxl (compact is
#    375x667, the others the simulator's native size); add RTL with --states light,rtl,compact,dark-ax-xxxl.
#    `canvas matrix-act` captures Light 393x852, Compact 375x667, Dark + AX-XXXL and RTL.
xcloom matrix --app <App.app> --out ./matrix-out --json
xcloom canvas matrix-act --node <node_id> [--op tap --target "@e2"] [--probe-port <port>] --out-png ./matrix.png --json
xcloom canvas audit --node <node_id> --json

# 4. Visual, layout, feel, and binary-size regression diff vs the last shipped release
xcloom diff-ui <last_release_tag>..HEAD [--baseline-config ./.xcloom-ui-baseline.json] --out-md ./release-ui-diff.md --json

# 5. Runtime hitch, luminance flicker, and dead-tap feel evidence
xcloom feel build-probe --out ./libXCLoomFeelProbe.dylib --platform ios-simulator --json
xcloom feel audit-frames <frames_dir> --fps 120 --json
xcloom feel inspect-report <feel-report.jsonl> --json

# 6. Triage signing, provisioning, or ITMS upload errors offline with safe fix previews
xcloom explain <build-or-upload.log> --repo . --fix --json
```

Record what each command verified and its exact scope:
- `xcloom preflight --method app-store`: reports `ITMS-*` errors (including an ad-hoc signature, a missing `embedded.mobileprovision` `ITMS-90174`, or a missing `application-identifier`, which also fail the device methods, and a development or ad hoc profile `ITMS-90161`; `--skip-preflight` on uploads never skips these signing facts), `XCLOOM-DUO-001` (`UIRequiresFullScreen = true` on iPhone), `XCLOOM-252-COV` (SanitizerCoverage `___sanitizer_cov*` / LLVM profile `___llvm_prf_*` instrumentation), and `XCLOOM-252-{DYLIB,SYM,PLIST,ENT,MACHO,SYMLINK,LIMIT}` (XCLoom hot-reload residue, Swift dynamic replacement, `get-task-allow`). It does not scan arbitrary `dlopen` of downloaded code, custom JITs, or script interpreters; inspect those manually in Phase 2.
- `xcloom xray`: surfaces oversized assets, duplicate `Assets.car` facets, and unexpected embedded frameworks or bundles before upload.
- `xcloom matrix`, `xcloom canvas matrix-act`, and `audit`: checks truncation, viewport overflow, `44x44pt` hit targets, and `iPhone Duo` crease occlusion (`DUO_HINGE_CREASE_OCCLUSION`) or fixed-width letterboxing (`DUO_LETTERBOX_FIXED_WIDTH`).
- `xcloom diff-ui`: compares screenshots (respecting `.xcloom-ui-baseline.json` masks), layout audits, feel budgets, and bundle size deltas against the previous release ref or baseline directory.
- `xcloom feel`: verifies main-thread hitches, luminance flicker, and interaction response. Preserve `"unavailable"` or `"partial"` fields as unverified rather than treating them as passes.
- `xcloom explain`: maps signing, provisioning, device install, simulator, dependency, linker and build-system errors and App Store Connect `ITMS-*` codes (every code `xcloom preflight` reports) to a root cause and a fix command, with confined safe auto-fix previews (`--fix`). Ordinary Swift compile errors are not in its catalog. Full list: `skills/xcloom/references/build-and-cluster.md`.

If no built artifact or running simulator host is available, record each skipped Phase 1 check as `UNVERIFIED` in the report. Never mark an unrun check as passed.

For App Store Connect metadata, App Review submission, and screenshot CRUD operations outside XCLoom's binary preflight and upload scope, use `asc` (`rorkai/App-Store-Connect-CLI`, MIT).
XCLoom owns offline binary verification (`preflight`, `xray`, `matrix`, `diff-ui`, `feel`) and archive upload (`testflight`, `upload-asc`); pair it with `asc` when mutating store listings or review notes.

## Phase 2: Targeted Source and Metadata Guideline Audit

Inspect the project's surface area first so you only load the references that apply:
- Read `Info.plist`, `*.entitlements`, `PrivacyInfo.xcprivacy`, `Package.resolved` / `Podfile.lock`, StoreKit files, auth flows, network endpoints, and UI entry points.
- Open only the matching reference files below (keep context scoped to the app's real features):

| Reference File | Load When Project Includes | Key Guidelines Covered |
| --- | --- | --- |
| [references/1-safety.md](references/1-safety.md) | User-generated content, chat/social feeds, AI-generated output, Kids Category, HealthKit/medical features, or sensitive data flows | 1.2 (UGC & AI safety), 1.3 (Kids), 1.4 (HealthKit & medical), 1.5, 1.6 |
| [references/2-performance.md](references/2-performance.md) | Always load (every submission) | 2.1 (completeness & demo login), 2.2 (beta/placeholders), 2.3 (metadata/screenshots), 2.4 (iPad & iPhone Duo), 2.5.1 (`PrivacyInfo.xcprivacy`), 2.5.2 (dynamic code), 2.5.4 (background modes), 2.5.19 (hidden/evasion logic) |
| [references/3-business.md](references/3-business.md) | StoreKit, subscriptions, paywalls, digital unlocks, external checkout links, reader/multiplatform access, or free trials | 3.1.1 (IAP / StoreKit 2), 3.1.1(a) (external purchase links), 3.1.2 (subscriptions & Restore Purchases), 3.1.3 (reader/multiplatform), 3.1.5 |
| [references/4-design.md](references/4-design.md) | Always load for apps with UI, webviews, extensions, widgets, or third-party login | 4.2 (minimum functionality / web wrapper), 4.3 (spam/clones), 4.4 (extensions/widgets), 4.8 (Sign in with Apple), iPhone Duo adaptive layout, HIG touch targets & Dynamic Type |
| [references/5-legal.md](references/5-legal.md) | Always load (every submission) | 5.1.1 (privacy policy & purpose strings), 5.1.1(v) (in-app account deletion), 5.1.2 (ATT & tracking), 5.1.2(i) (third-party AI/LLM data consent), 5.2 (IP/trademarks), 5.6 (regional compliance) |

## Phase 3: Calibrated Findings and Resolution Center Reply

Apply these anti-false-positive rules before emitting any finding:
1. Cite exact evidence for every issue: either `path/to/File.swift:42` (symbol or plist key) or an exact `xcloom` JSON code (`ITMS-90046`, `XCLOOM-252-COV`, `DUO_HINGE_CREASE_OCCLUSION`). Drop any item that lacks direct evidence.
2. Verify whether a mitigation already exists before flagging (for example, a server-side moderation endpoint, an exemption to Guideline 4.8, a StoreKit entitlement check, or an `#if DEBUG` guard excluding code from Release).
3. Separate findings into three severities:
   - `BLOCKER`: concrete preflight error or clear guideline violation expected to fail App Review.
   - `WARNING`: ambiguous compliance gap, missing App Review Note, or conditional risk requiring confirmation.
   - `INFO`: hygiene note or an unverified surface (such as App Store Connect metadata or skipped simulator runs).
4. Never invent or guess Apple guideline numbers. Cite only guideline identifiers present in the loaded reference files.
5. Never flag standard Apple system frameworks (`UIKit`, `SwiftUI`, `StoreKit`, `Foundation`, `AuthenticationServices`, `WebKit` used for OAuth or help pages) as defects by themselves.

### Report Structure

Output the audit in four compact sections:
1. **Evidence Summary**: commands run (`preflight`, `xray`, `canvas`, `feel`), artifact path/build version, and any `UNVERIFIED` gaps.
2. **BLOCKER Findings**: `Guideline | Evidence (file:line or code) | Failure Mechanism | Concrete Fix`.
3. **WARNING Findings**: same four columns.
4. **INFO & Metadata Checklist**: items that must be checked in App Store Connect (demo credentials, privacy nutrition labels, screenshots, regional filings).

### Resolution Center Reply Template

Use factual, concise prose when replying to an App Review rejection:

```text
Hello App Review Team,

Thank you for reviewing <App Name> (Version <short_version>, Build <build_number>).

Issue cited: Guideline <number> (<short summary of reviewer note>)

Root cause and change made:
- <Exact change in the new build, or clarification of existing behavior with navigation path: Tab -> Screen -> Control>
- <If applicable: updated Info.plist / PrivacyInfo.xcprivacy / StoreKit paywall / account deletion flow>

How to verify in Build <new_build_number>:
1. Sign in with demo account: <email> / <password> (no MFA required; also listed in App Review Notes).
2. Navigate to <exact path> to observe <expected behavior>.

Please let us know if any additional information or a short walkthrough video is needed.

Best regards,
<Developer / Team Name>
```
