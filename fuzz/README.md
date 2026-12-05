# XCLoom fuzz targets

`cargo-fuzz` (libFuzzer) targets for every XCLoom parser that consumes untrusted bytes. This
directory is its own Cargo workspace (empty `[workspace]` table in `fuzz/Cargo.toml`), so
`cargo test --workspace` / `cargo clippy --workspace` at the repository root never build it.

## Toolchain

```sh
rustup toolchain install nightly
cargo install cargo-fuzz --locked
```

Targets need nightly only for the sanitizer flags `cargo fuzz` passes; they also `cargo check` on stable.
Use an isolated target dir if other builds run in parallel:

```sh
export CARGO_TARGET_DIR=/tmp/xcloom-targets/fuzz
```

## Targets

| Target | Untrusted input | Entry points |
| --- | --- | --- |
| `macho_core` | Mach-O / fat binary | `xcloom_core::macho::{parse_macho_bytes, parse_macho_build_versions, scan_macho_appstore_252_markers}` + path APIs (`macho_file_archs`, `parse_macho_uuids`, `extract_macho_superblob_metadata`, ...) |
| `macho_xray` | Mach-O / fat / `!<arch>` | `xcloom_xray::{inspect_macho_deep, code_size::attribute_macho_code, extract_macho_reachability_graph, analyze_macho_reachability}`, `xcloom_direct::xcframework::{classify_binary_linkage_bytes, extract_thin_macho_slice_bytes}` |
| `sign_macho` | Mach-O handed to the signer | `xcloom_sign::sign_macho_bytes_with_settings` (ad-hoc) |
| `verify_signature` | signed Mach-O | `xcloom_sign::verify_signature_pure` (path API) |
| `der_cms` | DER / CMS / X.509 / PKCS#10 / keys | `xcloom_sign::der_cms::{verify_apple_cms_signature, extract_x509_meta, extract_x509_issuer_and_serial, verify_pkcs10_csr_der, parse_certificates_pem_or_der, CodeSignPrivateKey::from_pem_or_der}`, `xcloom_core::macho::decode_der_entitlements_to_plist` |
| `zip_read` | `.ipa` / ZIP / ZIP64 | `xcloom_core::zip_read::ZipArchiveReader::{open, read_member_bytes_bounded}` (path API) |
| `dsym` | dSYM DWARF Mach-O | `xcloom_sym::{LoadedDsymSlice::load_from_macho_file, DsymIndex::load}` + symbolication (path API) |
| `ips` | `.ips` crash report | `xcloom_sym::DsymIndex::symbolicate_ips_crash`, `clean_symbol_name`, `parse_hex_or_dec_u64` |
| `plist` | plist / `.mobileprovision` / xcframework `Info.plist` | `xcloom_core::plist_ext::{read_plist_preserving_format, extract_cms_plist}`, `xcloom_sign::ProvisioningProfileMeta::from_file`, `xcloom_direct::xcframework::parse_xcframework_info_plist_bytes` |
| `pbxproj` | `project.pbxproj`, `Package.swift`, `.xcstrings` | `xcloom_direct::{PbxProject::parse_str, parse_spm_executable_from_manifest_str, compile_xcstrings_json}` |
| `xcconfig` | `.xcconfig` | `xcloom_direct::{eval_xcconfig_str, parse_setting_key, expand_xcconfig_value, substitute_build_variables, wildcard_match}` |
| `car` | `Assets.car` (BOMStore) | `xcloom_car::{BomReader, inspect::inspect_car_bytes_with_budget}`, `xcloom_xray::car::parse_assets_car` |
| `batch_codec` | `VXB1` Zstd batch | `xcloom_core::batch_codec::decode_blob_batch_with_limits` |
| `edge_tunnel` | tunnel payload / peer key / cloudflared stderr | `xcloom_core::edge_tunnel::{decompress_tunnel_payload, TunnelKeyPair::parse_peer_public_key_x963, extract_trycloudflare_url}` |
| `cas_codec` | `X8` CAS record / `X8KV` action cache | `xcloom_cas::codec::{decode_x8_cas_record, decode_x8_action_cache}` |

Targets whose parser is only reachable through a `&Path` API write each input to a per-process
scratch file under the system temp dir (`fuzz/src/lib.rs`).

## Running

Put a scratch corpus directory **first** so libFuzzer writes new inputs there and `corpus/<target>`
keeps only the checked-in seeds:

```sh
cd fuzz
t=macho_core
mkdir -p /tmp/xcloom-fuzz/corpus/$t /tmp/xcloom-fuzz/artifacts/$t
cargo +nightly fuzz run -O --debug-assertions $t /tmp/xcloom-fuzz/corpus/$t corpus/$t -- \
  -max_total_time=60 -rss_limit_mb=2048 -timeout=10 -max_len=65536 \
  -artifact_prefix=/tmp/xcloom-fuzz/artifacts/$t/
```

Suggested `-max_len`: 65536 for Mach-O / dSYM / `Assets.car`, 16384 for ZIP / pbxproj / `.ips`,
8192 for DER / plist, 4096 for the rest. `--debug-assertions` turns integer overflow
into a panic, so it reports wrapping arithmetic that a plain release build hides.

To keep fuzzing past crashes and timeouts once one is found, use fork mode:

```sh
cargo +nightly fuzz run -O --debug-assertions $t /tmp/xcloom-fuzz/corpus/$t corpus/$t -- \
  -fork=4 -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 -timeout=3 \
  -max_total_time=120 -artifact_prefix=/tmp/xcloom-fuzz/artifacts/$t/
```

## Replaying regressions

`regressions/<target>/` contains minimized inputs for known bugs. Replay one input or a whole
directory (libFuzzer runs each file once):

```sh
RUST_BACKTRACE=1 cargo +nightly fuzz run -O --debug-assertions sign_macho \
  regressions/sign_macho/oob-linkedit-after-truncated-codesig-dataoff
```

For a fixed bug the command exits 0. If a timeout replay stalls while printing its stack trace,
set `ASAN_OPTIONS=symbolize=0`.

## Minimizing a new crash

```sh
cargo +nightly fuzz tmin -O --debug-assertions -r 2000 $t /tmp/xcloom-fuzz/artifacts/$t/crash-<sha1> -- \
  -exact_artifact_path=/tmp/xcloom-fuzz/min-$t
```

`tmin` keeps any failure, so a crash can turn into a different one, often a timeout, while it
shrinks. Replay the result and check that the panic location is still the same before copying it
to `regressions/<target>/<short-descriptive-name>`. Delete `fuzz/artifacts/` afterwards (`tmin`
writes there).

## Known findings (inputs in `regressions/`)

All inputs below are fixed. Each one is replayed by an ordinary unit test (named in the last
column), so `cargo test --workspace` covers them without `cargo-fuzz`.

| Input | Original result | Fix / regression test |
| --- | --- | --- |
| `sign_macho/oob-linkedit-after-truncated-codesig-dataoff` | index out of bounds: `LC_CODE_SIGNATURE.dataoff` is smaller than the load commands, so `buf.truncate(dataoff)` cut off the `__LINKEDIT` command that was then patched (`xcloom-sign`, `sign_single_macho_64_le`) | `dataoff` validated against the load commands and `__LINKEDIT`; `xcloom-sign` `fuzz_regressions_sign_macho_fail_cleanly` |
| `sign_macho/oob-codesig-insert-past-sizeofcmds` | index out of bounds: the new `LC_CODE_SIGNATURE` was written at `header + sizeofcmds` without checking the buffer length | `sizeofcmds` bounded by the slice; same test |
| `sign_macho/timeout-segment-nsects-huge` | CPU DoS: `for _ in 0..nsects` with untrusted `nsects` (up to 2^32) | `nsects` and `ncmds` checked against `cmdsize` / `sizeofcmds`; same test and `segment_nsects_beyond_cmdsize_is_rejected_not_clamped` |
| `macho_xray/timeout-symtab-segment-nsects-u32max` | same `nsects` loop in the `xcloom_xray` symbol-size walker (now `code_size::attribute_macho_code`) | `xcloom_core::macho::checked_segment_nsects` in every section walker; `xcloom-xray` `fuzz_regressions_macho_xray_fail_cleanly`, `oversized_nsects_is_rejected_by_every_section_walker` |
| `macho_xray/timeout-reachability-segment-nsects-huge` | same `nsects` loop in `xcloom_xray::reachability::extract_macho_reachability_graph` | same |
| `dsym/timeout-dwarf-segment-nsects-u32max` | same `nsects` loop (with one allocation per section) in `xcloom_sym::LoadedDsymSlice::load_from_macho_file` | same check; `xcloom-sym` `fuzz_regression_dsym_nsects_u32max_fails_cleanly` |
| `macho_xray/overflow-const-rodata-bytes-sum` | u64 add overflow when summing untrusted section sizes (`xcloom-xray/src/macho_deep.rs`) | checked sums, error on overflow; `fuzz_regressions_macho_xray_fail_cleanly` |
| `macho_xray/overflow-sections-map-sum` | u64 add overflow in the per-section size map (`macho_deep.rs`) | same |

## Seeds

All seeds are small, synthetic and generated locally: tiny `clang` objects, executables and
dylibs (thin and fat, ad-hoc signed with and without entitlements), a `dsymutil` DWARF file,
`zip` / `zip -fz` archives, `plutil` plists, a throwaway self-signed CMS / X.509 / CSR set from
`openssl`, an `actool` `Assets.car` with one color set, and VXB1 / X8 / tunnel
payloads produced by XCLoom's own encoders.
