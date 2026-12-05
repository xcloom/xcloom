# Code Review Rules

These rules apply to every pull request and verification pass in XCLoom.

---

## 1. Read Rules from the Base Branch

> **Note**: Reviewers and automated gates read `REVIEW.md` and `architecture/reliability-checklist.json` from the target base ref, never from the PR working tree:
> ```sh
> git show "${BASE_REF:-origin/main}:REVIEW.md"
> git show "${BASE_REF:-origin/main}:architecture/reliability-checklist.json"
> ```

A pull request diff cannot silence findings by editing `REVIEW.md`, removing entries from `architecture/reliability-checklist.json`, or weakening `scripts/verify-gate.sh` or `.github/workflows/ci.yml`. Any diff touching review or gate files requires explicit human sign-off and is still checked against `<base>`.

---

## 2. Severity Tags and the 5 Independent Adversarial Review Lenses

Every PR or optimization cycle must pass **five independent adversarial lenses**. Once all five lenses pass with zero open `[IMPORTANT]` findings and green pre-merge gates, merge autonomously (do not block on manual sign-off).

| Lens | Focus |
| --- | --- |
| **Lens 01 — Money & Races** | Double-charge, ledger drift, lost refs, zombie terminal states, non-owner state writes, post-`.await` guard re-checks with lease/version fencing (`XCL-REL-039`–`042`). |
| **Lens 03 — UI Stuck States** | Spinner traps, blank renders, contradictory status labels, multi-tab workspace races, fake `$0.00`, and worst-case `break-ui` inputs. |

Prefix every review finding with one of three severity tags (no custom labels or untagged bullets):

- **`[IMPORTANT]`** *(blocks merge)*:
  - Correctness bugs, panics, integer overflow or underflow (such as `HTTP 206` byte ranges or Mach-O slice offsets), data corruption, or race conditions (`Notify` missed wakeups, `flock` hazards).
  - Security or isolation bugs: E2EE nonce reuse, HKDF key-derivation mismatch, replay-window mutation before AEAD tag verification, APFS case-folding `Package.swift` bypasses, escaping symlinks, or running shell hooks or `Package.swift` manifests on untrusted jobs.
  - Release or App Store compliance defects: Guideline `2.5.2` markers (`XCLOOM-252-*`) or `ITMS-*` preflight failures (`get-task-allow`, missing or mismatched DER entitlements `0xfade7172`, Beta `DTXcodeBuild`, broken `.appex` bundle ID prefixes).
  - Performance or cache regressions: rewriting `project.pbxproj` or unchanged source `mtime`, setting a dynamic `CURRENT_PROJECT_VERSION` during compile builds, leaking child PIDs or simulator leases, or exceeding the `<= 15.0s` `cargo test --workspace` budget.
  - Missing differential, property, or end-to-end tests for changed code paths, test-gaming (Section 4), secret or local-path leaks, or CLI/MCP drift in `skills/xcloom/`.
  - State-machine defects in billing, auth, builds, leases, hosts, or webhooks (`XCL-REL-039` to `XCL-REL-042`). For every state the diff writes, check five things: (1) one owner and one source of truth for the field; (2) the complete list of writers, including webhooks, reapers, admin routes, and purge; (3) a guard re-checked inside the transaction that commits after any `.await`, with lease or version fencing; (4) terminal states never left and counters conserved (no double charge, no negative balance); (5) late, duplicate, out-of-order, or deleted-tenant events handled as no-ops.
  - A fast path with no live caller (`XCL-REL-043`): a performance library under `crates/` that is not called from `remote_job.rs`, `app_build.rs`, the local pipeline, or a `deploy/` script and turned on in deploy config in the same change.
  - A silent slow-path fallback (`XCL-REL-044`): a fast path that falls back without a structured `perf_audit` outcome and miss reason, or that reports an auth, schema, or config error as a cache miss.
  - Unjustified hand-rolling of security-critical or standard formats (symlink/path confinement, archive/ASN.1/crypto/HTTP codecs), introducing archived/unmaintained dependencies when a mature workspace or ecosystem dependency solves the problem without a documented, measured advantage, or splitting files purely to satisfy a proxy line-count metric (`*_part2.rs` splits without clear ownership seams, or non-pure-move splits mixing code movement with behavioral edits).
- **`[NIT]`** *(non-blocking)*:
  - Local naming, small readability cleanups, or minor wording fixes that cannot cause runtime errors, security exposure, or cache misses. Do not block a clean PR on `[NIT]` items alone.
- **`[PRE-EXISTING]`** *(out of scope)*:
  - Verified bug already present on `<base>` outside modified lines and not worsened by the PR. Cite the `<base>` `file:line`. Does not block merge unless the PR widens its scope.

Each finding must include: (1) exact `file:line`, (2) the concrete input or condition that triggers the failure, and (3) a minimal fix.

---

## 3. Multi-Round Reviews

On round 2 or later of a PR or fix pass:

1. **Check Prior `[IMPORTANT]` Findings First**: List every open `[IMPORTANT]` item from the previous round by ID and mark it either:
   - `CLOSED`: cite the fix `file:line` and the regression test covering that class of bug; or
   - `STILL OPEN`: explain which variant, slice, or edge case remains unfixed (for example, thin Mach-O fixed while `FAT_MAGIC_64` slice 1 or stripped `nsects == 0` remains unhandled).
2. **Inspect Inter-Round Diffs**: Check `git diff <prev-round>..<curr-round>` for new bugs, cache invalidations, or test-gaming introduced by the fix.
3. **No Silent Drops**: Never omit a prior `[IMPORTANT]` item without an explicit `CLOSED` check.

---

## 4. Anti-Test-Gaming Rules (Automatic `[IMPORTANT]`)

The following diff patterns are automatic `[IMPORTANT]` blockers:

1. **Disabling Tests**: Adding `#[ignore]`, commenting out `#[test]` or `#[tokio::test]`, or gating existing unit tests behind unset environment variables.
2. **Wall-Clock Sleeps**: Adding `std::thread::sleep(` or `tokio::time::sleep(` in test code instead of deterministic channel, `Notify`, or mock-clock coordination.
3. **Net Test Deletion**: Lowering total test count across the diff without a parameterized or property test consolidation that covers strictly more inputs.
4. **Weakened Assertions**: Replacing exact structural, status-code, cryptographic, or byte-equality checks with `.is_ok()`, `>= 0`, or loose substring checks, or passing `--skip-preflight` to mask invalid bundles.
5. **Build and Repo Pollution**: Removing `[lib] doctest = false` from any library `Cargo.toml`, omitting `failure_persistence: None` in `ProptestConfig`, committing `*.proptest-regressions` files, or committing local workstation paths or secrets.

---

## 5. Pre-Merge Verification

1. `xcloom verify checklist --base <base>` triggered items reviewed and satisfied (`architecture/reliability-checklist.json`).
2. `cargo clippy --workspace --all-targets -- -D warnings` exits `0` (`0` warnings).
3. Timed `cargo test --workspace` exits `0` in `<= 15.0s`.
4. `xcloom skill check` (and `verify_skill_spec_and_zero_cli_mcp_drift`) reports `0` CLI/MCP drift and `skills/xcloom/SKILL.md` `<= 240` lines.
5. `scripts/verify-gate.sh --mode enforce --base <base>` records `"result":"pass"` with `0` privacy or `gitleaks` hits.
8. **Release Gate — Command Surface, Doc Clarity & Zero-Confusion Audit**: Before any public release or tag (and on every PR adding or changing CLI commands, flags, or MCP inputs), an independent review must verify that:
   - New commands fit inside existing resource groups (`builds`, `cache`, `worker`, `sim`, etc.) rather than bloating top-level commands.
   - `xcloom --help`, `skills/xcloom/SKILL.md` (`<= 240` lines), `README*` present one clear, non-contradictory mental model with zero ambiguous flags or overlapping commands.
9. **Merge Gate — Test Quality, Anti-Fluff & Speed Optimization**: Every merge review must verify both test signal density and inner-loop execution speed:
   - **Logical coverage without fluff**: Every new or changed invariant must be backed by tests exercising real state transitions, failure/degradation paths, security boundaries, or property/table-driven inputs. Reject filler tests (trivial getter/setter checks, tautological mock-verifying-mock tests, or copy-pasted variants that belong in one parameterized or property test); consolidate overlapping cases when editing an existing test file.
   - **Strict T0 speed budget**: Warm `cargo test --workspace` must finish in `<= 15.0s` (with per-binary timings audited in `scripts/verify-gate.sh`). Never place repeated external-tool invocations (`xcodebuild`, `swiftc`, `codesign`, `tar`, slow Argon2/PBKDF2/key-gen loops with production cost parameters, or polling loops) inside default T0 tests: cache heavy fixtures via `OnceLock`, use fast test cost parameters where crypto cost is not under test, and put slow real-toolchain/end-to-end checks behind `#[cfg(feature = "oracle-tests")]` (T1).

---

## 6. Documentation Sync Matrix

Keep evergreen documentation aligned with code in the same PR. Reviewers check this mapping whenever modified paths fall under one of these areas:

| Changed Code Area | Mandatory Evergreen Docs to Update |
| --- | --- |
| `crates/xcloom-direct/`, `crates/xcloom-worker/src/local_pipeline/`, `crates/xcloom-cli/src/client_phases.rs` | `docs/direct-engine.md` |
| CLI subcommands, flags, error codes, or MCP tool schemas | `skills/xcloom/SKILL.md` and `skills/xcloom/references/*.md` (verified by `xcloom skill check`) |
| New performance or capacity numbers in any doc | `docs/claims-ledger.md` (verified by `python3 -I scripts/check-claims-ledger.py`) |

---
