use super::*;
use serde_json::json;

fn sample_pin(identity: &str, location: &str, revision: &str) -> Value {
    json!({
        "identity": identity,
        "kind": "remoteSourceControl",
        "location": location,
        "state": {
            "revision": revision,
            "version": "1.2.3"
        }
    })
}

fn resolved_v2(pins: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "pins": pins,
        "version": 2
    }))
    .unwrap()
}

fn resolved_v3(pins: Vec<Value>) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "originHash": "abc123",
        "pins": pins,
        "version": 3
    }))
    .unwrap()
}

const SHA_A: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA_B: &str = "fedcba9876543210fedcba9876543210fedcba98";

#[test]
fn parses_v2_and_v3_and_produces_identical_toolchain_independent_digest() {
    let policy = PinValidationPolicy::strict();
    let v2 = resolved_v2(vec![
        sample_pin("swift-log", "https://github.com/apple/swift-log.git", SHA_A),
        sample_pin(
            "alamofire",
            "https://github.com/Alamofire/Alamofire.git",
            SHA_B,
        ),
    ]);
    // v3 has reversed order, uppercase host/path, omitted `.git`, explicit `:443`, and extra `originHash`.
    let v3 = resolved_v3(vec![
        sample_pin(
            "Alamofire",
            "https://GITHUB.COM:443/alamofire/Alamofire/",
            SHA_B,
        ),
        sample_pin("swift-log", "https://github.com/APPLE/swift-log", SHA_A),
    ]);

    let SpmPinsEligibility::Eligible(p2) = validate_package_resolved(&v2, &policy) else {
        panic!("expected v2 to be eligible");
    };
    let SpmPinsEligibility::Eligible(p3) = validate_package_resolved(&v3, &policy) else {
        panic!("expected v3 to be eligible");
    };

    assert_eq!(p2.version, 2);
    assert_eq!(p3.version, 3);
    assert_ne!(p2.raw_sha256, p3.raw_sha256);
    assert_eq!(p2.normalized_pins_digest, p3.normalized_pins_digest);
    assert!(is_valid_pins_digest(&p2.normalized_pins_digest));

    // Must match `compute_package_resolved_pins_digest` byte-for-byte.
    assert_eq!(
        compute_package_resolved_pins_digest(&v2)
            .unwrap()
            .as_deref(),
        Some(p2.normalized_pins_digest.as_str())
    );
    assert_eq!(
        compute_package_resolved_pins_digest(&v3)
            .unwrap()
            .as_deref(),
        Some(p3.normalized_pins_digest.as_str())
    );

    // Verify Apple SwiftPM `RepositoryManager::fileSystemIdentifier` parity:
    // sha256("github.com/apple/swift-log_https")[:8]
    let expected_suffix = &hex::encode(Sha256::digest(b"github.com/apple/swift-log_https"))[..8];
    let log_pin = p2.pins.iter().find(|p| p.identity == "swift-log").unwrap();
    assert_eq!(log_pin.repo_dir, format!("swift-log-{expected_suffix}"));
    assert_eq!(log_pin.canonical_location, "github.com/apple/swift-log");

    // Verify expected_bare_repo_revisions parity.
    let expected_map = expected_bare_repo_revisions(&v2).unwrap();
    assert_eq!(
        expected_map.get(&log_pin.repo_dir).map(String::as_str),
        Some(SHA_A)
    );
}

#[test]
fn rejects_v1_empty_malformed_and_oversized() {
    let policy = PinValidationPolicy::strict();
    assert!(matches!(
        validate_package_resolved(b"", &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::Empty,
            ..
        }
    ));
    assert!(matches!(
        validate_package_resolved(b"{not json", &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::InvalidJson,
            ..
        }
    ));
    let v1 = serde_json::to_vec(&json!({
        "object": { "pins": [] },
        "version": 1
    }))
    .unwrap();
    assert!(matches!(
        validate_package_resolved(&v1, &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::UnsupportedSchemaVersion { version: Some(1) },
            ..
        }
    ));
    let oversized = vec![b' '; MAX_PACKAGE_RESOLVED_BYTES + 1];
    assert!(matches!(
        validate_package_resolved(&oversized, &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::Oversized { .. },
            ..
        }
    ));
}

#[test]
fn rejects_non_https_ip_literals_userinfo_ssrf_and_unallowlisted_hosts() {
    let policy = PinValidationPolicy::strict();
    let bad_urls = [
        "http://github.com/apple/swift-log.git",
        "ssh://git@github.com/apple/swift-log.git",
        "git://github.com/apple/swift-log.git",
        "file:///etc/passwd",
        "https://user:pass@github.com/apple/swift-log.git",
        "https://token@github.com/apple/swift-log.git",
        "https://github.com:8443/apple/swift-log.git",
        "https://github.com/apple/swift-log.git?token=secret",
        "https://github.com/apple/swift-log.git#frag",
        "https://127.0.0.1/apple/swift-log.git",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.1/internal/repo.git",
        "https://192.168.1.5/internal/repo.git",
        "https://[::1]/apple/swift-log.git",
        "https://[::ffff:127.0.0.1]/apple/swift-log.git",
        "https://[fc00::1]/internal/repo.git",
        "https://2130706433/apple/swift-log.git",
        "https://0x7f.0.0.1/apple/swift-log.git",
        "https://localhost/apple/swift-log.git",
        "https://foo.localhost/apple/swift-log.git",
        "https://metadata.google.internal/computeMetadata/v1",
        "https://service.local/org/repo.git",
        "https://intranet/org/repo.git",
        "https://github.com/apple/../secret.git",
        "https://github.com/apple/%2e%2e/secret.git",
        "https://github.com/-u=evil/repo.git",
    ];
    for url in bad_urls {
        let raw = resolved_v2(vec![sample_pin("pkg", url, SHA_A)]);
        let res = validate_package_resolved(&raw, &policy);
        assert!(
            matches!(
                res,
                SpmPinsEligibility::Skipped {
                    reason: SpmPinsSkipReason::InvalidLocation { .. },
                    ..
                }
            ),
            "expected InvalidLocation for {url:?}, got {res:?}"
        );
    }

    // Valid HTTPS public host outside default allowlist -> HostNotAllowlisted.
    let unallowlisted = resolved_v2(vec![sample_pin(
        "pkg",
        "https://evil.example.com/org/repo.git",
        SHA_A,
    )]);
    assert!(matches!(
        validate_package_resolved(&unallowlisted, &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::HostNotAllowlisted { .. },
            ..
        }
    ));

    // Wildcard subdomain `*.swift.org` matches `git.swift.org`, not `evilswift.org`.
    let swift_sub = resolved_v2(vec![sample_pin(
        "pkg",
        "https://git.swift.org/apple/swift-log.git",
        SHA_A,
    )]);
    assert!(matches!(
        validate_package_resolved(&swift_sub, &policy),
        SpmPinsEligibility::Eligible(_)
    ));
    let lookalike = resolved_v2(vec![sample_pin(
        "pkg",
        "https://evilswift.org/apple/swift-log.git",
        SHA_A,
    )]);
    assert!(matches!(
        validate_package_resolved(&lookalike, &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::HostNotAllowlisted { .. },
            ..
        }
    ));
}

#[test]
fn rejects_bad_kind_bad_identity_bad_revision_and_conflicting_pins() {
    let policy = PinValidationPolicy::strict();

    // Non-remoteSourceControl kind (localSourceControl / registry)
    for kind in ["localSourceControl", "registry", ""] {
        let raw = resolved_v2(vec![json!({
            "identity": "pkg",
            "kind": kind,
            "location": "https://github.com/apple/swift-log.git",
            "state": { "revision": SHA_A }
        })]);
        assert!(matches!(
            validate_package_resolved(&raw, &policy),
            SpmPinsEligibility::Skipped {
                reason: SpmPinsSkipReason::UnsupportedPinKind { .. },
                ..
            }
        ));
    }

    // Path traversal / git-flag identities
    for bad_id in ["../evil", "a/b", "-flag", ".hidden", "", "a..b", "a\\b"] {
        let raw = resolved_v2(vec![sample_pin(
            bad_id,
            "https://github.com/apple/swift-log.git",
            SHA_A,
        )]);
        assert!(matches!(
            validate_package_resolved(&raw, &policy),
            SpmPinsEligibility::Skipped {
                reason: SpmPinsSkipReason::InvalidIdentity { .. },
                ..
            }
        ));
    }

    // Non-40-char or uppercase hex revisions
    for bad_rev in [
        "0123456",
        "0123456789ABCDEF0123456789ABCDEF01234567",
        "0123456789abcdef0123456789abcdef0123456g",
        "0123456789abcdef0123456789abcdef012345670",
        "",
    ] {
        let raw = resolved_v2(vec![sample_pin(
            "swift-log",
            "https://github.com/apple/swift-log.git",
            bad_rev,
        )]);
        assert!(matches!(
            validate_package_resolved(&raw, &policy),
            SpmPinsEligibility::Skipped {
                reason: SpmPinsSkipReason::InvalidRevision { .. },
                ..
            }
        ));
    }

    // Conflicting duplicate identity
    let conflict = resolved_v2(vec![
        sample_pin("swift-log", "https://github.com/apple/swift-log.git", SHA_A),
        sample_pin("swift-log", "https://github.com/apple/swift-log.git", SHA_B),
    ]);
    assert!(matches!(
        validate_package_resolved(&conflict, &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::ConflictingPin { .. },
            ..
        }
    ));

    // Unsafe git ref in branch/version
    let bad_branch = resolved_v2(vec![json!({
        "identity": "swift-log",
        "kind": "remoteSourceControl",
        "location": "https://github.com/apple/swift-log.git",
        "state": { "revision": SHA_A, "branch": "--upload-pack=evil" }
    })]);
    assert!(matches!(
        validate_package_resolved(&bad_branch, &policy),
        SpmPinsEligibility::Skipped {
            reason: SpmPinsSkipReason::InvalidRef { .. },
            ..
        }
    ));
}

#[test]
fn select_package_resolved_manifest_path_matches_container_precedence() {
    let paths = [
        "Sources/App.swift",
        "App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved",
        "App.xcworkspace/xcshareddata/swiftpm/Package.resolved",
        "Package.resolved",
    ];
    assert_eq!(
        select_package_resolved_manifest_path(paths, Some("App.xcworkspace"), None),
        Some("App.xcworkspace/xcshareddata/swiftpm/Package.resolved")
    );
    assert_eq!(
        select_package_resolved_manifest_path(paths, None, Some("App.xcodeproj")),
        Some("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved")
    );
    assert_eq!(
        select_package_resolved_manifest_path(paths, None, None),
        Some("Package.resolved")
    );
    assert_eq!(
        select_package_resolved_manifest_path(
            ["App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved"],
            None,
            None
        ),
        Some("App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved")
    );
}

#[test]
fn golden_apple_swiftpm_fsid_repo_dirs_and_repo_dir_included_in_pins_digest() {
    let policy = PinValidationPolicy::strict();
    let cases = [
        (
            "grdb.swift",
            "https://github.com/groue/GRDB.swift.git",
            "GRDB.swift-dd0599db",
        ),
        (
            "grdb.swift",
            "https://github.com/groue/GRDB.swift",
            "GRDB.swift-dd0599db",
        ),
        (
            "sparkle",
            "https://github.com/sparkle-project/Sparkle",
            "Sparkle-09d89c53",
        ),
        (
            "keyboardshortcuts",
            "https://github.com/sindresorhus/KeyboardShortcuts.git",
            "KeyboardShortcuts-238420bc",
        ),
    ];
    for (id, url, want_dir) in cases {
        let raw = resolved_v2(vec![sample_pin(id, url, SHA_A)]);
        let SpmPinsEligibility::Eligible(v) = validate_package_resolved(&raw, &policy) else {
            panic!("expected Eligible for {url}");
        };
        assert_eq!(v.pins[0].repo_dir, want_dir, "fsid mismatch for {url}");
        let pins = expected_bare_repo_pins(&raw).unwrap();
        assert!(pins.contains_key(want_dir));
        assert_eq!(
            compute_package_resolved_pins_digest(&raw)
                .unwrap()
                .as_deref(),
            Some(v.normalized_pins_digest.as_str())
        );
    }

    // Distinct repo_dir casing (`DemoPkg` vs `demopkg`) MUST produce distinct pins_digest values
    // so case-sensitive bare-repo layouts never collide in spm-v2.
    let upper = resolved_v2(vec![sample_pin(
        "demopkg",
        "https://github.com/example/DemoPkg.git",
        SHA_A,
    )]);
    let lower = resolved_v2(vec![sample_pin(
        "demopkg",
        "https://github.com/example/demopkg.git",
        SHA_A,
    )]);
    let d_upper = compute_package_resolved_pins_digest(&upper)
        .unwrap()
        .unwrap();
    let d_lower = compute_package_resolved_pins_digest(&lower)
        .unwrap()
        .unwrap();
    assert_ne!(
        d_upper, d_lower,
        "repo_dir case differences must produce distinct spm-v2 pins_digest"
    );

    // SSH/SCP, v1, empty, or non-40-hex Package.resolved MUST return None for spm-v2 pins_digest
    // and Err for expected_bare_repo_pins (fail closed!).
    let ssh = resolved_v2(vec![sample_pin(
        "demopkg",
        "git@github.com:example/DemoPkg.git",
        SHA_A,
    )]);
    assert_eq!(compute_package_resolved_pins_digest(&ssh).unwrap(), None);
    assert!(expected_bare_repo_pins(&ssh).is_err());

    let empty = resolved_v2(vec![]);
    assert_eq!(compute_package_resolved_pins_digest(&empty).unwrap(), None);
    assert!(expected_bare_repo_pins(&empty).is_err());

    let v1 = br#"{"object":{"pins":[{"package":"Demo","repositoryURL":"https://github.com/example/DemoPkg.git","state":{"revision":"0123456789abcdef0123456789abcdef01234567"}}]},"version":1}"#;
    assert_eq!(compute_package_resolved_pins_digest(v1).unwrap(), None);
    assert!(expected_bare_repo_pins(v1).is_err());
}

#[test]
fn canonical_preresolve_git_allowlist_parser_fails_closed_on_any_bad_entry() {
    let ok = parse_preresolve_git_allowlist("github.com, *.swift.org, GITLAB.COM").unwrap();
    assert_eq!(ok, vec!["github.com", "*.swift.org", "gitlab.com"]);
    assert!(PinValidationPolicy::from_allowlist_csv("github.com,gitlab.com").is_ok());

    for bad in [
        "",
        "   ",
        "github.com,",
        "github.com,*.xcloom.dev",
        "github.com,xcloom.dev",
        "github.com,cloud.xcloom.dev",
        "github.com,r2.cloudflarestorage.com",
        "github.com,*.r2.cloudflarestorage.com",
        "github.com,127.0.0.1",
        "github.com,localhost",
        "github.com,internal.corp",
        "https://github.com",
        "github.com:443",
        "*",
    ] {
        assert!(
            parse_preresolve_git_allowlist(bad).is_err(),
            "allowlist CSV {bad:?} MUST fail closed"
        );
        assert!(
            PinValidationPolicy::from_allowlist_csv(bad).is_err(),
            "policy CSV {bad:?} MUST fail closed"
        );
    }
}
