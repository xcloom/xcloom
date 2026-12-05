## Summary

Describe the change, the root cause or bottleneck it addresses, and any user-facing CLI/MCP flag or output changes.

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings`
- [ ] `cargo test --workspace --locked`
- [ ] `python3 -I scripts/check-opencore-boundaries.py`
- [ ] `xcloom skill check --repo .` (if CLI subcommands or MCP tools changed)
- [ ] `bash scripts/verify-gate.sh --mode enforce`

## Hygiene

- [ ] No real signing keys, tokens, Team IDs, UDIDs, or local workstation paths included
- [ ] No new performance claims added without a runnable script in `scripts/bench/` and entry in `docs/claims-ledger.md`
- [ ] Licensing boundaries preserved (`Apache-2.0` for `skills/` and manifests; `FSL-1.1-ALv2` for local core crates)
