# Distributed Remote L2 CAS (`xcloom cache serve`)

The Direct Build Engine stores relocatable build outputs under `<cache_dir>/direct-cas/<bucket>/<key>`. When a team or CI fleet runs clean machines, the HTTP L2 CAS server (`xcloom cache serve`) or an S3, R2, or shared-volume store shares those compiled artifacts across worktrees, machines, and repositories that pin identical external SwiftPM packages.

## Server Setup and Tenant Isolation

Start the HTTP CAS server with Bearer authentication and a bounded disk quota:

```bash
# Single read/write token, bounded 20 GiB S3-FIFO quota, Prometheus + JSON /metrics
xcloom cache serve \
  --listen 127.0.0.1:1925 \
  --storage-dir /var/lib/xcloom-cas \
  --token "$XCLOOM_REMOTE_CAS_TOKEN" \
  --max-gb 20 \
  --default-namespace default
```

For multi-team deployments, pass `--tokens-json tokens.json` to pin each Bearer token to a namespace and read-only policy:

```json
[
  { "token": "rw-ios-team-secret", "namespace": "team-ios", "read_only": false },
  { "token": "ro-pr-ci-secret", "namespace": "team-ios", "read_only": true },
  { "token": "rw-mac-team-secret", "namespace": "team-mac", "read_only": false }
]
```

Security and storage invariants:

- Startup refuses to bind without tokens unless `--allow-unauthenticated-loopback` is explicitly set on a loopback address.
- Tokens are verified in constant time. Read-only tokens receive HTTP 403 on `PUT` endpoints; namespace-pinned tokens receive HTTP 403 if a request sends a different `X-XCLoom-Namespace` header.
- Each namespace stores blobs and manifests in separate directories (`<storage_dir>/namespaces/<ns>/{blobs,manifests}`). The server verifies every uploaded blob (content hash, bucket and key binding, archive checksums, and path confinement) before moving it into place.
- Bounded disk quotas (`--max-gb` / `--max-bytes`, optional `--max-age-days`) run scan-resistant S3-FIFO eviction (small probation FIFO, main protected FIFO, and ghost re-admission ring) on writes, incrementing frequency counters in O(1) on `GET` hits without mutating sorted trees.
- `GET /metrics` exposes Prometheus exposition text (`text/plain; version=0.0.4`) by default, or structured JSON via `GET /metrics?format=json` / `Accept: application/json`, reporting blob and manifest hit rates, bytes served and ingested, stored counts, eviction totals, and per-operation latency histograms.

## Client Configuration and Non-Blocking Uploads

Point any local Direct Engine build at the remote CAS via CLI flags, environment variables, or `.xcloom.json`:

```bash
XCLOOM_REMOTE_CAS_NAMESPACE=team-ios \
xcloom build --local --engine direct \
  --remote-cas http://127.0.0.1:1925 \
  --remote-cas-token "$XCLOOM_REMOTE_CAS_TOKEN" \
  --repo . --scheme MyApp --platform ios-simulator --json
```

Environment variables and `.xcloom.json` fields:

- `--remote-cas` / `XCLOOM_REMOTE_CAS_URL` / `.xcloom.json` `remote_cas`: `http://`, `https://`, `s3://`, `r2://`, or `file://`.
- `--remote-cas-token` / `XCLOOM_REMOTE_CAS_TOKEN` / `XCLOOM_TOKEN`: Bearer token.
- `XCLOOM_REMOTE_CAS_NAMESPACE` / `.xcloom.json` `remote_cas_namespace`: logical tenant namespace sent via `X-XCLoom-Namespace` (and isolated by prefix on S3/R2 and `file://` backends).
- `--remote-cas-read-only` / `XCLOOM_REMOTE_CAS_READ_ONLY` / `.xcloom.json` `remote_cas_read_only`: pull-only mode. Always forced on under `--untrusted-pr`, which also ignores untrusted repository `.xcloom.json` CAS fields.
- `XCLOOM_REMOTE_CAS_PUSH_FLUSH_MS`: optional deadline in milliseconds for the uploads that start after the Direct Engine compile. Uploads overlap with SwiftPM publishing, archive assembly, and IPA packaging; if the deadline expires, the remaining uploads stop and blobs already uploaded stay committed.

Compiled SwiftPM modules, Swift and Clang objects, asset and resource compiler outputs, and link and packaging outputs are uploaded. Local incremental state is never uploaded. The full bucket list is under [Internals](#internals).

### S3, R2, and Shared Volumes

`s3://bucket[/prefix]` and `r2://bucket[/prefix]` talk to the object store directly; no `xcloom cache serve` is involved. Credentials and endpoint come from the environment:

- `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (or `XCLOOM_S3_ACCESS_KEY` and `XCLOOM_S3_SECRET_KEY`).
- `XCLOOM_S3_ENDPOINT`, `AWS_ENDPOINT_URL_S3`, or `AWS_ENDPOINT_URL`. Required for `r2://`; for `s3://` the default is the AWS endpoint of the region.
- `XCLOOM_S3_REGION`, `AWS_REGION`, or `AWS_DEFAULT_REGION` (default `us-east-1` for `s3://`, `auto` for `r2://`).

```bash
# Amazon S3
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... AWS_REGION=eu-west-1 \
  xcloom build --remote-cas s3://my-bucket/xcloom-cas --json

# Cloudflare R2 (R2 API token credentials)
AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
XCLOOM_S3_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com \
  xcloom build --remote-cas r2://my-bucket/xcloom-cas --json

# Shared volume
xcloom build --remote-cas file:///mnt/shared-cache/xcloom-cas --json
```

`XCLOOM_REMOTE_CAS_NAMESPACE` isolates tenants by key prefix on these backends.

## Cross-Repo Shared External SwiftPM Cache

Hashing the whole `Package.resolved` misses across repositories whenever two projects have different `.xcodeproj` names or different dependency lists. XCLoom keys external SwiftPM outputs per pin instead:

1. Each pin in `Package.resolved` (v1, v2, and v3) is read with URL credentials removed, and SSH and HTTPS git locations are normalized (`git@github.com:org/repo.git` and `https://github.com/org/repo.git` map to the same pin).
2. Each pin's scope key covers its identity, location, and revision, plus the Xcode build, Swift version, SDK build, platform, configuration, and SwiftPM-relevant build flags. Changing any of these gives a new key.
3. Before a build, the project manifest and all per-pin manifests are fetched concurrently, then missing blobs are pulled in parallel.
4. After a build, only verified external SwiftPM outputs are published to per-pin manifests. Local packages in the repository, packages with `fileSystem` dependencies, app targets, and Clang objects stay in the repository's private project manifest.

## Measured End-to-End Results

Measured via `scripts/bench/remote-cas-e2e.sh` against a live local `xcloom cache serve` instance (ephemeral loopback port, Bearer auth enabled, `XCLOOM_NO_GLOBAL_CAS=1`, wiped local cache between Machine A and fresh Worktree B at a different filesystem path, `codesign --verify --deep --strict` and `plutil -lint` verified on every output `.app`):

```bash
bash scripts/bench/remote-cas-e2e.sh \
  --xcloom "${CARGO_TARGET_DIR:-target}/release/xcloom" \
  --cleanup
```

### Cold-to-Remote-L2-Hit Matrix

| App | Cold Machine A | Remote L2 Hit Machine B | Speedup | Cold Pushed | Remote Pulled | Machine B Misses | Pull Time | Verification |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `apple/sample-food-truck` | `10.62 s` | `5.67 s` | `1.87x` | 442 | 442 | 2 | `294 ms` | `codesign` + `plutil` OK |
| `Dimillian/IceCubesApp` | `38.11 s` | `10.50 s` | `3.63x` | 1,946 | 1,946 | 4 | `896 ms` | `codesign` + `plutil` OK |

On both apps, Machine B built with `compiled_spm_targets = 0` (34/34 cached on `IceCubesApp`, 1/1 on `Food Truck`) and `compiled_actool_catalogs = 0` (7/7 cached on `IceCubesApp`, 4/4 on `Food Truck`). The remaining 2 and 4 misses are the local-only `swift-inc-local` Stage-1 interface checks while per-file `.o` objects, `appintents`, `link`, and `signed-appex` hit remote CAS.

### Cross-Repo External SPM Proof

In the same `scripts/bench/remote-cas-e2e.sh` run, `Dimillian/IceCubesApp` built cold under namespace `cross-repo-spm`, its local cache was deleted, and `jellyfin/Swiftfin` (43 external checkouts, distinct `.xcodeproj` and `Package.resolved`) built cold against the same remote CAS server:

- Shared pin: `keychain-swift@5e1b02b6a9da` (24.0.0).
- `Swiftfin` pulled 2 entries (`spm-mod` and `spm-dump` for `KeychainSwift`) in `4 ms` and reused `KeychainSwift` (`cached_spm_targets = 1`) without recompiling it.
- Leaked `IceCubesApp` local SwiftPM modules in `Swiftfin` cache: 0. Leaked `clang` objects: 0.

### Server `/metrics` Snapshot from the Run

- Stored blobs: 8,372 (`564.85 MiB`), stored manifests: 83, manifest merges: 99, evictions: 0.
- Blob `GET` hits: 2,390 / 2,390 (`100.0%`), bytes served: `238.80 MiB` (`2,337` of `2,390` blob reads served in `<= 1 ms`, all `2,390` in `<= 10 ms`).

## Internals

- Code: `crates/xcloom-cas` (`http_server.rs`, `spm_scope.rs`, `direct_remote.rs`, `s3.rs`).
- Blob verification: `verify_direct_cas_blob_envelope` checks the Zstd/VXB1 SHA-256, the XDC1 bucket/key binding, tar checksums, and path and symlink confinement before an atomic rename.
- Per-pin SwiftPM scopes: `parse_package_resolved_pins` reads the pins, `compute_spm_pin_scope_key_with_flags` hashes `(identity, location, revision)` with `(xcode_build_version, swift_version, sdk_build_version, platform, configuration, spm_flags_fingerprint)` under domain `spm-pin-v1`, prefetching uses `buffer_unordered`, and `SpmEntryAttributor` publishes `spm-mod`, `spm-dump`, `host-macros`, and `spm-plugin-tools` entries with an additive server merge (`PUT /v1/direct-cas/manifest/:scope?merge=1`). It fails closed: local `Package.swift` manifests under `repo_root` form an exclusion list, and any `spm-dump/*.json` with `fileSystem` dependencies is rejected.
- Uploaded buckets: SwiftPM (`spm-mod`, `spm-dump`, `host-macros`, `spm-plugin-tools`, `spm-plugin-out`, `plugin-shim`), Swift WMO and per-file caches (`swift-wmo`, `perfile-swift-*`, `perfile-c-*`), Clang objects (`clang`), resource and metadata compilers (`actool`, `appintents`, `ibtool`, `ibtool-link`, `metal`, `momc`, `momc-gen`, `mapc`, `coremlc`, `intentbuilderc`, `scntool`, `xcstrings`), and link and packaging outputs (`link`, `lipo`, `dsym`, `signed-appex`).
- Never uploaded: `swift-inc-local`, `module-cache`, `toolchain-meta`, `stat-hash-v1.bin`.
- Background uploads start after `build_macos_direct` returns.
