# Security Policy

## Supported Versions

Security fixes are maintained for the current `0.10.x` Fair Source release series.

## Signing Key and Credential Isolation

XCLoom keeps App Store Connect API private keys (`AuthKey_<ID>.p8`), `.p12` / PEM signing keys, Keychain identities, and provisioning profiles local to authorized signing hosts:

- In the Fair Source CLI (`xcloom-sign`, `xcloom-asc`, `xcloom-pack`, `xcloom-edge-relay`), signing material stays on the host or CI runner that invokes `xcloom sign`, `xcloom preview`, or `xcloom testflight`. Edge relay rooms (`/v1/edge/rooms/...`) forward only `AES-256-GCM` ciphertexts authenticated with per-room tokens and `HMAC-SHA256` pairing tags; ECDH private keys and derived session keys never leave the host and device endpoints. `pair_secret` stays there too, except when the host pairs through a 6-digit code on the Cloudflare relay (`POST /v1/edge/pair-codes`): the relay then holds the whole pairing link, room token and `pair_secret` included, until the code is used, locked after 5 wrong tries, or expires (at most 24 h, so a code shown at build time still works when the phone is picked up later). The lifetime does not change the guessing odds: each code allows 5 tries per claim out of 1,000,000 and works once per claim. `xcloom preview --tunnel relay --live` puts the same code in two claims (the run's `pcl_` claim and the Mac's `pclh_` host slot), so a run allows at most 10 tries. Only the Mac's host key can fill its host slot: the relay requires an ECDSA P-256 signature by the key the slot is derived from and answers `403` otherwise. A 6-digit code cannot hide the link from the relay itself, so in that mode the relay is trusted for as long as it holds the link; the app accepts the link only when its host key equals the one built into the `.dev` app, and the device still needs approval on the host.
- In hosted and commercial server deployments (`crates/xcloom-server`, `crates/xcloom-linux`, `crates/xcloom-license`, which are proprietary Tier-3 components not included in the public Fair Source repository), the control plane never accepts `.p8` keys or `.p12` certificates over HTTP and stores only SHA-256 hashes of slot, admin, and worker bearer tokens in SQLite (`0600` file permissions).
- Hosted `archive` and `testflight` jobs are dispatched only to workers reporting signing capability (`has_asc_signing = true`) and matching `--trusted-slots` allowlists, while `--role compile-only` and `--untrusted-pr` runs strip dangerous environment variables, compiler plugins, and repository shell hooks.

## Reporting a Vulnerability

Report security vulnerabilities privately through [GitHub Security Advisories](https://github.com/xcloom/xcloom/security/advisories/new) rather than opening a public issue. If private advisories are unavailable, email `maintainers@xcloom.dev`.
