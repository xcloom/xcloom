# XCLoom Licensing

XCLoom separates licensing by component boundary. Agent skills and plugin manifests are open-source under `Apache-2.0`, the local core engine is Fair Source (`FSL-1.1-ALv2`, source-available; converts to `Apache-2.0` after 2 years), and the multi-tenant cluster server, Linux cross-build driver, and Studio web UI remain proprietary commercial extensions outside this repository.

## Summary of Tiers

| Tier | Scope | License | Publication |
| --- | --- | --- | --- |
| Tier 1 | `skills/` (`skills/xcloom/`, `skills/xcloom-appstore-review/`, `skills/xcloom-ui-qa/`, `skills/xcloom-binary-audit/`) and agent plugin manifests (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`) | `Apache-2.0` ([skills/LICENSE-APACHE](../skills/LICENSE-APACHE), [LICENSE-APACHE](../LICENSE-APACHE)) | Public open-source |
| Tier 2 | Core local engine (`20` Fair Source crates plus dev-only `xcloom-test-support`; `21` workspace members total) | Fair Source (`FSL-1.1-ALv2`, source-available; [LICENSE](../LICENSE), [LICENSE-FSL-1.1-ALv2](../LICENSE-FSL-1.1-ALv2)); converts to `Apache-2.0` two years after each release | Public source-available |
| Tier 3 | `xcloom-server`, `xcloom-linux`, `xcloom-license`, Studio web UI (`crates/xcloom-canvas/ui`, `web/`), and `deploy/cloudflare-relay` | `LicenseRef-XCLoom-Proprietary` (`UNLICENSED` in npm package metadata) | Closed-source commercial (`publish = false`, not included in this repository) |

Root `LICENSE-APACHE` sits alongside root `LICENSE` because `skills/` is licensed under `Apache-2.0` immediately and each `FSL-1.1-ALv2` release converts automatically to `Apache-2.0` two years after release.

## Tier 1: Agent Skills and Plugin Manifests (`Apache-2.0`)

Everything under `skills/` (including `skills/xcloom/`, `skills/xcloom-appstore-review/`, `skills/xcloom-ui-qa/`, and `skills/xcloom-binary-audit/`) and the agent plugin manifests (`.claude-plugin/`, `.codex-plugin/`, `.cursor-plugin/`) is open-source under the Apache License, Version 2.0 ([skills/LICENSE-APACHE](../skills/LICENSE-APACHE) and [LICENSE-APACHE](../LICENSE-APACHE)).

Agent frameworks, editors, and engineering teams can copy, modify, embed, and redistribute these skills and plugin manifests under standard `Apache-2.0` terms without non-compete restrictions.

## Tier 2: Core Local Engine (Fair Source `FSL-1.1-ALv2`)

The core local engine in this repository is licensed under the Functional Source License, Version 1.1, ALv2 Future License (`FSL-1.1-ALv2`, Fair Source, source-available), provided verbatim in [LICENSE](../LICENSE) and [LICENSE-FSL-1.1-ALv2](../LICENSE-FSL-1.1-ALv2).

### Covered Crates

All `20` public Fair Source crates (plus the dev-only test helper crate `xcloom-test-support`) reference the root `LICENSE` via `license-file = "LICENSE"` in workspace Cargo metadata:

- `xcloom-core`
- `xcloom-cas`
- `xcloom-asc`
- `xcloom-sign`
- `xcloom-pack`
- `xcloom-car`
- `xcloom-direct`
- `xcloom-edge-relay`
- `xcloom-xray`
- `xcloom-sym`
- `xcloom-sim`
- `xcloom-canvas` (headless DAG, preview host pool, and HTTP/SSE API; excludes the commercial `studio-ui` web bundle)
- `xcloom-worker` (local build pipeline; the hosted cluster worker is a separate closed-source crate)
- `xcloom-merge`
- `xcloom-feel`
- `xcloom-repro`
- `xcloom-branches`
- `xcloom-sandbox`
- `xcloom-frameworks`
- `xcloom-cli`
- `xcloom-test-support` (`[dev-dependencies]` only, `publish = false`)

### What Is Permitted

Under `FSL-1.1-ALv2`, you may use, copy, modify, and redistribute the Tier 2 crates without charge for:

- Personal projects and individual development.
- Open-source projects.
- Internal commercial use: companies building, testing, signing, inspecting, and shipping their own apps on developer Macs, internal coding-agent fleets, or internal CI runners.
- Non-commercial education and research.
- Professional services provided to a licensed user who runs XCLoom in compliance with the license.

### What Requires a Commercial License

During the two-year window after a version is released, `FSL-1.1-ALv2` prohibits a Competing Use: making XCLoom or a derivative work available to third parties as a commercial product or hosted service that substitutes for XCLoom or offers substantially similar functionality. Examples include:

- A hosted iOS or macOS build cloud.
- A hosted remote compilation cache service built on XCLoom.
- A hosted simulator QA, UI exploration, or mobile testing SaaS built on XCLoom.

### Automatic Conversion to Apache-2.0

Each released version of Tier 2 code automatically becomes available under the Apache License, Version 2.0 ([LICENSE-APACHE](../LICENSE-APACHE)) on the second anniversary of its release date. Once converted, that version has no Competing Use restriction.

## Tier 3: Commercial & Hosted Extensions (Outside This Repository)

The following components are proprietary (`LicenseRef-XCLoom-Proprietary`), set `publish = false`, and are excluded from this Fair Source repository and public releases:

- `xcloom-server`: multi-tenant cluster control plane (dedicated `xcloom-server` binary; also available in `xcloom` CLI via the opt-in commercial `embedded-server` feature for `xcloom server` / `xcloom slots`), build queue, worker token registry, and hosted relay hub.
- `xcloom-linux`: streaming `Xcode.xip` SDK extraction (`xcloom sdk`) and Linux cross-compilation driver (`xcloom linux-build`, `xcloom_linux_build`).
- `xcloom-license`: offline Ed25519 commercial license key minting, verification, and local trial state engine.
- `cluster-worker` (`xcloom worker`), `studio-ui` (`crates/xcloom-canvas/ui`), static cluster dashboard (`web/`), and Cloudflare Edge Relay Worker (`deploy/cloudflare-relay`).

When building public Fair Source releases with `--no-default-features` (as `.github/workflows/release.yml` does for both macOS and Linux binaries), Cargo does not compile or link any Tier 3 crate or feature.

## Automated Boundary Enforcement

CI and `scripts/verify-gate.sh` run `python3 -I scripts/check-opencore-boundaries.py` (and `--oss-tree` for public Fair Source repository exports) to verify dependency isolation, release build flags, and license metadata:

- Root `LICENSE` (`FSL-1.1-ALv2`), `LICENSE-FSL-1.1-ALv2`, `LICENSE-APACHE`, and `skills/LICENSE-APACHE` match their verbatim official texts, and `LICENSE-MIT` is absent.
- Every Tier 2 crate inherits `license-file` pointing to root `LICENSE` and carries no permissive `MIT` or `Apache-2.0` override.
- Every Tier 3 crate sets `publish = false`, uses proprietary license metadata, and is unreachable from Tier 2 crates under `--no-default-features`.
- Closed-source features (`cloud-server`, `cluster-worker`, `linux-cross`, `studio-ui`) remain disabled under `--no-default-features`, and `.github/workflows/release.yml` builds public release binaries with `--no-default-features`.

## Third-Party Software

Third-party crates and notices bundled with XCLoom retain their original licenses and attribution notices. See [NOTICE](../NOTICE).

## Commercial Licensing

For commercial hosting rights, Tier 3 server or Linux cross-build licenses, or enterprise support, contact `maintainers@xcloom.dev`.
