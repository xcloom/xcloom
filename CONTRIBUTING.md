# Contributing to XCLoom

Guidelines for building, testing, and submitting changes to this Fair Source (`FSL-1.1-ALv2`) repository.

## Prerequisites

- **Rust 1.98**: pinned in `rust-toolchain.toml` (`rustup` installs it automatically on first `cargo` use in the repo); the workspace `rust-version` in `Cargo.toml` must match. Bump both together.
- **macOS 15+ / Xcode 26+**: required for macOS integration and oracle tests (`xcloom-direct`, `xcloom-pack`, `xcloom-canvas`, `xcloom-sim`, `xcloom-worker`). Linux builds and non-SDK checks (`scripts/verify-linux-nonsdk.sh`) run without Xcode.

## Running Tests

```sh
# Fair Source workspace test suite
cargo test --workspace --no-default-features --locked
```

## Before Opening a Pull Request

Run the repository gates and the end-to-end CLI suite:

```sh
bash scripts/verify-gate.sh   # clippy, workspace tests, skill/README parity, privacy and gitleaks scans
bash tests/test_xcloom.sh     # end-to-end CLI integration suite
```

If the skill parity check fails, a new subcommand, flag, or MCP tool is missing from `skills/xcloom/`. Document it there, then run `xcloom skill check --repo .` and `xcloom verify checklist --base HEAD`.

## Guidelines

1. **No external codegen dependencies**: Keep protobuf wire structs in `crates/xcloom-cas/src/proto.rs` self-contained so contributors do not need external `protoc` installations.
2. **Cross-platform compilation**: `xcloom` must compile cleanly on `aarch64-apple-darwin`, `x86_64-apple-darwin`, `x86_64-unknown-linux-gnu`, and `aarch64-unknown-linux-gnu`. Gate Darwin-specific syscalls (`clonefile`) with `#[cfg(target_os = "macos")]` and provide portable fallbacks.
3. **Signing key safety**: Never transmit, log, or persist `.p8` private keys or signing certificates in cache or control-plane state.
4. **Licensing**: Engine crates in this repository are licensed under Fair Source (`FSL-1.1-ALv2`, converting to `Apache-2.0` two years after each release); files under `skills/` and agent plugin manifests are open-source under `Apache-2.0`. See [docs/licensing.md](docs/licensing.md).
