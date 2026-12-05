use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type RawEntry<'a> = (&'a str, tar::EntryType, Vec<u8>, Option<&'a str>);
type PackMutation = fn(&Path);

const REV: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_REV: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn write_resolved(dir: &Path, rev: &str) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    let p = dir.join("Package.resolved");
    fs::write(
        &p,
        format!(
            r#"{{"pins":[{{"identity":"grdb.swift","kind":"remoteSourceControl","location":"https://github.com/groue/GRDB.swift","state":{{"revision":"{rev}","version":"7.4.1"}}}}],"version":2}}"#
        ),
    )
    .unwrap();
    p
}

fn workspace_state(rev: &str) -> String {
    format!(
        r#"{{"object":{{"artifacts":[],"dependencies":[
{{"basedOn":null,"packageRef":{{"identity":"grdb.swift","kind":"remoteSourceControl","location":"https://user:s3cret@github.com/groue/GRDB.swift","name":"GRDB"}},"state":{{"checkoutState":{{"revision":"{rev}","version":"7.4.1"}},"name":"sourceControlCheckout"}},"subpath":"GRDB.swift","extra":"dropped"}},
{{"basedOn":null,"packageRef":{{"identity":"localkit","kind":"fileSystem","location":"/tmp/LocalKit","name":"LocalKit"}},"state":{{"name":"fileSystem","path":"/tmp/LocalKit"}},"subpath":"localkit"}}
]}},"version":6}}"#
    )
}

/// A `SourcePackages/` the way `xcodebuild` leaves it for GRDB.swift: a `.git` directory with a
/// hook, `.gitmodules`, a submodule `.git` file, an in-package directory symlink
/// (`Tests/CustomSQLite/GRDB -> ../../GRDB`), a file symlink, and an executable script.
fn make_source_packages(root: &Path, state_rev: &str) -> PathBuf {
    let sp = root.join("SourcePackages");
    let pkg = sp.join("checkouts/GRDB.swift");
    fs::create_dir_all(pkg.join(".git/hooks")).unwrap();
    fs::write(pkg.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        pkg.join(".git/hooks/post-checkout"),
        "#!/bin/sh\necho pwned\n",
    )
    .unwrap();
    fs::write(pkg.join(".gitmodules"), "[submodule \"src\"]\n").unwrap();
    fs::write(
        pkg.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"GRDB\")\n",
    )
    .unwrap();
    fs::create_dir_all(pkg.join("GRDB/Core")).unwrap();
    fs::write(
        pkg.join("GRDB/Core/Database.swift"),
        "public struct Database {}\n",
    )
    .unwrap();
    fs::create_dir_all(pkg.join("SQLiteCustom/src")).unwrap();
    fs::write(
        pkg.join("SQLiteCustom/src/.git"),
        "gitdir: ../../.git/modules/src\n",
    )
    .unwrap();
    fs::write(pkg.join("SQLiteCustom/src/sqlite3.c"), "int x;\n").unwrap();
    fs::create_dir_all(pkg.join("Tests/CustomSQLite")).unwrap();
    symlink("../../GRDB", pkg.join("Tests/CustomSQLite/GRDB")).unwrap();
    // Real GRDB.swift links `Tests/CustomSQLite/GRDB -> ../..`, a cycle back to the package root.
    fs::create_dir_all(pkg.join("Tests/Cycle")).unwrap();
    symlink("../..", pkg.join("Tests/Cycle/GRDB")).unwrap();
    fs::write(pkg.join("README.md"), "readme\n").unwrap();
    symlink("README.md", pkg.join("README.link")).unwrap();
    fs::create_dir_all(pkg.join("Scripts")).unwrap();
    fs::write(pkg.join("Scripts/run.sh"), "#!/bin/sh\n").unwrap();
    fs::set_permissions(
        pkg.join("Scripts/run.sh"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::create_dir_all(sp.join("repositories/GRDB.swift-1234")).unwrap();
    fs::write(sp.join(STATE_FILE), workspace_state(state_rev)).unwrap();
    sp
}

fn packed(sp: &Path, resolved: &Path, out: &Path) -> PackedBareRepos {
    match pack_checkouts_snapshot_zstd(sp, resolved, out, &BareSpmArchiveLimits::default()).unwrap()
    {
        CheckoutsPack::Packed(p) => p,
        CheckoutsPack::Unsupported(r) => panic!("expected Packed, got Unsupported({r})"),
    }
}

fn unsupported(sp: &Path, resolved: &Path, out: &Path) -> String {
    match pack_checkouts_snapshot_zstd(sp, resolved, out, &BareSpmArchiveLimits::default()).unwrap()
    {
        CheckoutsPack::Unsupported(r) => r,
        CheckoutsPack::Packed(_) => panic!("expected Unsupported"),
    }
}

fn extract(archive: &Path, dest: &Path, resolved: &Path) -> Result<CheckoutsRestoreStats> {
    extract_checkouts_snapshot_archive(
        archive,
        dest,
        resolved,
        None,
        "marker",
        &BareSpmArchiveLimits::default(),
    )
}

fn manifest_json(resolved: &Path, rev: &str) -> Vec<u8> {
    let sha = hex::encode(Sha256::digest(fs::read(resolved).unwrap()));
    serde_json::to_vec(&json!({
        "format": CHECKOUTS_SNAPSHOT_FORMAT,
        "package_resolved_sha256": sha,
        "pins": [{ "identity": "grdb.swift", "revision": rev, "subpath": "GRDB.swift" }],
    }))
    .unwrap()
}

/// Build a `.tar.zst` with raw member names (so `../` and `/abs` survive) and arbitrary types.
fn raw_archive(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)], out: &Path) {
    let enc = zstd::stream::write::Encoder::new(File::create(out).unwrap(), 1).unwrap();
    let mut tb = tar::Builder::new(enc);
    for (name, etype, data, link) in entries {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(*etype);
        hdr.set_mode(0o644);
        hdr.set_size(if *etype == tar::EntryType::Regular {
            data.len() as u64
        } else {
            0
        });
        hdr.set_mtime(0);
        let raw = hdr.as_mut_bytes();
        let nb = name.as_bytes();
        raw[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        if let Some(lt) = link {
            let lb = lt.as_bytes();
            raw[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        }
        hdr.set_cksum();
        if *etype == tar::EntryType::Regular {
            tb.append(&hdr, *data).unwrap();
        } else {
            tb.append(&hdr, io::empty()).unwrap();
        }
    }
    tb.into_inner().unwrap().finish().unwrap();
}

#[test]
fn pack_and_extract_roundtrip_strips_git_materializes_confined_links_and_sanitizes_state() {
    let td = TempDir::new().unwrap();
    let resolved = write_resolved(&td.path().join("repo"), REV);
    let sp = make_source_packages(&td.path().join("src"), REV);
    let archive = td.path().join("snap.tar.zst");
    let p = packed(&sp, &resolved, &archive);
    assert_eq!(p.repo_count, 1);

    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    fs::create_dir_all(dest.join("checkouts/Stale")).unwrap();
    let stats = extract(&archive, &dest, &resolved).unwrap();
    assert_eq!(stats.package_count, 1);

    let pkg = dest.join("checkouts/GRDB.swift");
    assert!(pkg.join("Package.swift").is_file());
    assert!(pkg.join("GRDB/Core/Database.swift").is_file());
    assert!(pkg.join("SQLiteCustom/src/sqlite3.c").is_file());
    for gone in [".git", ".gitmodules", "SQLiteCustom/src/.git"] {
        assert!(
            fs::symlink_metadata(pkg.join(gone)).is_err(),
            "{gone} must be stripped"
        );
    }
    assert!(
        !dest.join("checkouts/Stale").exists(),
        "old snapshot replaced"
    );
    assert!(
        !dest.join("repositories").exists(),
        "bare repositories are not part of snapshots"
    );
    let linked_dir = fs::symlink_metadata(pkg.join("Tests/CustomSQLite/GRDB")).unwrap();
    assert!(linked_dir.is_dir() && !linked_dir.file_type().is_symlink());
    assert!(pkg
        .join("Tests/CustomSQLite/GRDB/Core/Database.swift")
        .is_file());
    assert!(
        fs::symlink_metadata(pkg.join("Tests/Cycle/GRDB")).is_err(),
        "cycle links are left out"
    );
    assert!(pkg.join("Tests/Cycle").is_dir());
    let linked_file = fs::symlink_metadata(pkg.join("README.link")).unwrap();
    assert!(linked_file.is_file() && !linked_file.file_type().is_symlink());
    let mode = fs::metadata(pkg.join("Scripts/run.sh"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o755);
    assert_eq!(
        fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
        0o700
    );

    let state: Value = serde_json::from_slice(&fs::read(dest.join(STATE_FILE)).unwrap()).unwrap();
    let deps = state["object"]["dependencies"].as_array().unwrap();
    assert_eq!(deps.len(), 1, "local packages are dropped: {state}");
    assert_eq!(
        deps[0]["packageRef"]["location"],
        "https://github.com/groue/GRDB.swift"
    );
    assert!(deps[0].get("extra").is_none());
    assert!(!state.to_string().contains("s3cret"));
    assert!(local_checkouts_snapshot_matches(&dest, "marker"));
    assert!(!local_checkouts_snapshot_matches(&dest, "other-marker"));
}

#[test]
fn pack_refuses_escaping_absolute_dangling_links_artifacts_and_revision_mismatch() {
    let td = TempDir::new().unwrap();
    let resolved = write_resolved(&td.path().join("repo"), REV);
    let out = td.path().join("out.tar.zst");
    let cases: [(&str, PackMutation); 6] = [
        ("outside its package", |pkg| {
            symlink("../../repositories", pkg.join("escape")).unwrap()
        }),
        ("absolute", |pkg| {
            symlink("/etc/hosts", pkg.join("abs")).unwrap()
        }),
        ("dangling", |pkg| {
            symlink("nope/missing", pkg.join("dangle")).unwrap()
        }),
        ("hardlink", |pkg| {
            fs::hard_link(pkg.join("README.md"), pkg.join("README.hard")).unwrap()
        }),
        ("git metadata", |pkg| {
            fs::write(pkg.join(".git/config"), "[http]\n\textraheader = token\n").unwrap();
            symlink("../.git/config", pkg.join("GRDB/cfg")).unwrap()
        }),
        ("git metadata", |pkg| {
            symlink("../.git", pkg.join("GRDB/gitdir")).unwrap()
        }),
    ];
    for (i, (want, mutate)) in cases.iter().enumerate() {
        let sp = make_source_packages(&td.path().join(format!("case{i}")), REV);
        mutate(&sp.join("checkouts/GRDB.swift"));
        let reason = unsupported(&sp, &resolved, &out);
        assert!(reason.contains(want), "case {want}: {reason}");
        assert!(
            !out.exists(),
            "no archive may be written for unsupported checkouts"
        );
    }

    let sp = make_source_packages(&td.path().join("rev"), OTHER_REV);
    let reason = unsupported(&sp, &resolved, &out);
    assert!(reason.contains("Package.resolved pins"), "{reason}");

    let sp = make_source_packages(&td.path().join("art"), REV);
    fs::create_dir_all(sp.join("artifacts/grdb.swift/Bin.xcframework")).unwrap();
    assert!(unsupported(&sp, &resolved, &out).contains("artifacts"));

    let sp = make_source_packages(&td.path().join("missing"), REV);
    fs::remove_dir_all(sp.join("checkouts/GRDB.swift")).unwrap();
    assert!(unsupported(&sp, &resolved, &out).contains("missing"));
}

#[test]
fn extract_rejects_git_links_traversal_special_files_and_pin_mismatch_without_touching_dest() {
    let td = TempDir::new().unwrap();
    let resolved = write_resolved(&td.path().join("repo"), REV);
    let manifest = manifest_json(&resolved, REV);
    let state = workspace_state(REV).into_bytes();
    let pkg_swift: &[u8] = b"// swift-tools-version: 5.9\n";
    let reg = tar::EntryType::Regular;
    let base = |extra: Vec<(
        &'static str,
        tar::EntryType,
        &'static [u8],
        Option<&'static str>,
    )>| {
        let mut v: Vec<RawEntry> = vec![
            (MANIFEST_FILE, reg, manifest.clone(), None),
            (STATE_FILE, reg, state.clone(), None),
            (
                "checkouts/GRDB.swift/Package.swift",
                reg,
                pkg_swift.to_vec(),
                None,
            ),
        ];
        v.extend(extra.into_iter().map(|(n, t, d, l)| (n, t, d.to_vec(), l)));
        v
    };
    let cases: Vec<(&str, Vec<RawEntry>)> = vec![
        (
            "git dir",
            base(vec![(
                "checkouts/GRDB.swift/.git/hooks/post-checkout",
                reg,
                b"x",
                None,
            )]),
        ),
        (
            "gitmodules",
            base(vec![("checkouts/GRDB.swift/.gitmodules", reg, b"x", None)]),
        ),
        (
            "symlink",
            base(vec![(
                "checkouts/GRDB.swift/l",
                tar::EntryType::Symlink,
                b"",
                Some("/etc"),
            )]),
        ),
        (
            "hardlink",
            base(vec![(
                "checkouts/GRDB.swift/h",
                tar::EntryType::Link,
                b"",
                Some("checkouts/GRDB.swift/Package.swift"),
            )]),
        ),
        (
            "fifo",
            base(vec![(
                "checkouts/GRDB.swift/f",
                tar::EntryType::Fifo,
                b"",
                None,
            )]),
        ),
        (
            "traversal",
            base(vec![("checkouts/../../evil", reg, b"x", None)]),
        ),
        ("absolute", base(vec![("/tmp/evil", reg, b"x", None)])),
        (
            "upper-case git dir",
            base(vec![("checkouts/GRDB.swift/.GIT/config", reg, b"x", None)]),
        ),
        (
            "upper-case git hook",
            base(vec![(
                "checkouts/GRDB.swift/.GIT/hooks/post-checkout",
                reg,
                b"x",
                None,
            )]),
        ),
        (
            "upper-case gitmodules",
            base(vec![("checkouts/GRDB.swift/.GITMODULES", reg, b"x", None)]),
        ),
        (
            "outside checkouts",
            base(vec![("repositories/GRDB/HEAD", reg, b"x", None)]),
        ),
        (
            "unpinned package",
            base(vec![("checkouts/Evil/Package.swift", reg, b"x", None)]),
        ),
        (
            "duplicate file",
            base(vec![(
                "checkouts/GRDB.swift/Package.swift",
                reg,
                b"y",
                None,
            )]),
        ),
        (
            "missing pinned package",
            vec![
                (MANIFEST_FILE, reg, manifest.clone(), None),
                (STATE_FILE, reg, state.clone(), None),
            ],
        ),
        (
            "revision mismatch",
            vec![
                (
                    MANIFEST_FILE,
                    reg,
                    manifest_json(&resolved, OTHER_REV),
                    None,
                ),
                (
                    STATE_FILE,
                    reg,
                    workspace_state(OTHER_REV).into_bytes(),
                    None,
                ),
                (
                    "checkouts/GRDB.swift/Package.swift",
                    reg,
                    pkg_swift.to_vec(),
                    None,
                ),
            ],
        ),
    ];
    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    fs::create_dir_all(dest.join("checkouts/Keep")).unwrap();
    for (name, entries) in &cases {
        let archive = td
            .path()
            .join(format!("{}.tar.zst", name.replace(' ', "-")));
        let refs: Vec<(&str, tar::EntryType, &[u8], Option<&str>)> = entries
            .iter()
            .map(|(n, t, d, l)| (*n, *t, d.as_slice(), *l))
            .collect();
        raw_archive(&refs, &archive);
        assert!(
            extract(&archive, &dest, &resolved).is_err(),
            "case '{name}' must be rejected"
        );
        assert!(
            dest.join("checkouts/Keep").is_dir(),
            "case '{name}' touched dest"
        );
        assert!(!td.path().join("evil").exists() && !Path::new("/tmp/evil").exists());
    }
    let leftovers: Vec<_> = fs::read_dir(td.path().join("dd"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".spm-co-"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "staging directories must be cleaned up"
    );

    // Control: the same hand-built archive without a bad entry extracts, so each case above
    // failed on its own entry.
    let control = td.path().join("control.tar.zst");
    let entries = base(vec![(
        "checkouts/GRDB.swift/Sources/A.swift",
        reg,
        b"let a = 1",
        None,
    )]);
    let refs: Vec<(&str, tar::EntryType, &[u8], Option<&str>)> = entries
        .iter()
        .map(|(n, t, d, l)| (*n, *t, d.as_slice(), *l))
        .collect();
    raw_archive(&refs, &control);
    let control_dest = td.path().join("dd-control").join(CHECKOUTS_SNAPSHOT_DIR);
    extract(&control, &control_dest, &resolved).unwrap();
    assert!(control_dest
        .join("checkouts/GRDB.swift/Sources/A.swift")
        .is_file());

    // A snapshot built for another `Package.resolved` is rejected even if its pins look right.
    let other_resolved = write_resolved(&td.path().join("other"), OTHER_REV);
    let good = td.path().join("good.tar.zst");
    let sp = make_source_packages(&td.path().join("src"), REV);
    packed(&sp, &resolved, &good);
    assert!(extract(&good, &dest, &other_resolved).is_err());
    assert!(dest.join("checkouts/Keep").is_dir());

    // Decompression bombs stop at the byte limit.
    let tiny = BareSpmArchiveLimits {
        max_extracted_bytes: 8,
        ..BareSpmArchiveLimits::default()
    };
    let err =
        extract_checkouts_snapshot_archive(&good, &dest, &resolved, None, "m", &tiny).unwrap_err();
    assert!(format!("{err:#}").contains("exceed"), "{err:#}");
    assert!(dest.join("checkouts/Keep").is_dir());
}

#[test]
fn snapshot_key_never_collides_with_bare_key_and_fits_server_segment_limit() {
    let base = BareSpmCacheKey::new(&"a".repeat(64), "17A100", "6.2.1").unwrap();
    let ck = checkouts_snapshot_key(&base);
    assert_eq!(ck.swift_version, "6.2.1.checkouts-v1");
    assert_eq!(ck.package_resolved_sha256, base.package_resolved_sha256);
    let long = BareSpmCacheKey::new(&"a".repeat(64), "17A100", &"9".repeat(40)).unwrap();
    let lk = checkouts_snapshot_key(&long);
    assert!(lk.swift_version.len() <= 32, "{}", lk.swift_version);
    assert!(lk.swift_version.ends_with(".checkouts-v1"));
}

struct MockStore {
    blob: Mutex<Option<Vec<u8>>>,
    puts: AtomicUsize,
    requests: AtomicUsize,
    presign_bodies: Mutex<Vec<Value>>,
}

async fn spawn_mock() -> (Arc<MockStore>, String) {
    let st = Arc::new(MockStore {
        blob: Mutex::new(None),
        puts: AtomicUsize::new(0),
        requests: AtomicUsize::new(0),
        presign_bodies: Mutex::new(Vec::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let st_srv = Arc::clone(&st);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let st = Arc::clone(&st_srv);
            tokio::spawn(async move {
                let (mut raw, mut buf) = (Vec::new(), [0u8; 8192]);
                let header_end = loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut first = hdr.lines().next().unwrap_or("").split_whitespace();
                let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
                let len: usize = hdr
                    .lines()
                    .filter_map(|l| l.split_once(':'))
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .and_then(|(_, v)| v.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = raw[header_end..].to_vec();
                while body.len() < len {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => body.extend_from_slice(&buf[..n]),
                    }
                }
                st.requests.fetch_add(1, AtomicOrdering::SeqCst);
                let (status, payload): (&str, Vec<u8>) = match (method, path) {
                    ("POST", "/v1/cas/spm-cache/presign") => {
                        st.presign_bodies
                            .lock()
                            .unwrap()
                            .push(serde_json::from_slice(&body).unwrap_or(Value::Null));
                        let doc = json!({
                            "read_urls": [format!("http://{addr}/obj")],
                            "write_url": format!("http://{addr}/obj"),
                            "namespace": "default",
                        });
                        ("200 OK", serde_json::to_vec(&doc).unwrap())
                    }
                    ("GET", "/obj") => match st.blob.lock().unwrap().clone() {
                        Some(d) => ("200 OK", d),
                        None => ("404 Not Found", Vec::new()),
                    },
                    ("PUT", "/obj") => {
                        st.puts.fetch_add(1, AtomicOrdering::SeqCst);
                        *st.blob.lock().unwrap() = Some(body);
                        ("200 OK", Vec::new())
                    }
                    _ => ("404 Not Found", Vec::new()),
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = sock.write_all(head.as_bytes()).await;
                let _ = sock.write_all(&payload).await;
            });
        }
    });
    (st, format!("http://{addr}"))
}

#[tokio::test]
async fn remote_snapshot_roundtrip_is_trust_isolated_and_uses_checkouts_key() {
    let td = TempDir::new().unwrap();
    let (mock, url) = spawn_mock().await;
    let cfg = RemoteSpmCacheConfig::new(url);
    let resolved = write_resolved(&td.path().join("repo"), REV);
    let key = BareSpmCacheKey::from_package_resolved(&resolved, "17A100", "6.2").unwrap();
    let sp = make_source_packages(&td.path().join("src"), REV);
    let limits = BareSpmArchiveLimits::default();

    // UntrustedPr never writes and never contacts the server.
    let untrusted = save_remote_checkouts_snapshot(
        &cfg,
        &key,
        &SpmCacheTrustLevel::UntrustedPr,
        &sp,
        &resolved,
        &limits,
    )
    .await
    .unwrap();
    assert_eq!(untrusted, BareSpmSaveOutcome::SkippedUntrusted);
    assert_eq!(mock.requests.load(AtomicOrdering::SeqCst), 0);

    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    let miss = restore_remote_checkouts_snapshot(
        &cfg,
        &key,
        &SpmCacheTrustLevel::UntrustedPr,
        &dest,
        &resolved,
        &limits,
    )
    .await
    .unwrap();
    assert!(
        matches!(miss, BareSpmRestoreOutcome::Miss { .. }),
        "{miss:?}"
    );
    assert!(!dest.exists());

    let saved = save_remote_checkouts_snapshot(
        &cfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &sp,
        &resolved,
        &limits,
    )
    .await
    .unwrap();
    assert!(
        matches!(saved, BareSpmSaveOutcome::Saved { repo_count: 1, .. }),
        "{saved:?}"
    );
    assert_eq!(mock.puts.load(AtomicOrdering::SeqCst), 1);

    let hit = restore_remote_checkouts_snapshot(
        &cfg,
        &key,
        &SpmCacheTrustLevel::UntrustedPr,
        &dest,
        &resolved,
        &limits,
    )
    .await
    .unwrap();
    assert!(
        matches!(hit, BareSpmRestoreOutcome::Hit { repo_count: 1, .. }),
        "{hit:?}"
    );
    assert!(dest.join("checkouts/GRDB.swift/Package.swift").is_file());
    assert_eq!(
        mock.puts.load(AtomicOrdering::SeqCst),
        1,
        "restores never write"
    );

    {
        let bodies = mock.presign_bodies.lock().unwrap();
        for body in bodies.iter() {
            assert_eq!(body["swift_version"], "6.2.checkouts-v1", "{body}");
        }
        assert!(bodies.iter().any(|b| b["trust_namespace"] == "untrusted"));
        assert!(bodies.iter().any(|b| b["trust_namespace"] == "default"));
    }

    // A poisoned object under the key (pinned at another revision) is rejected on restore.
    let other_sp = make_source_packages(&td.path().join("poison"), OTHER_REV);
    let other_resolved = write_resolved(&td.path().join("poison-repo"), OTHER_REV);
    let poison = td.path().join("poison.tar.zst");
    packed(&other_sp, &other_resolved, &poison);
    *mock.blob.lock().unwrap() = Some(fs::read(&poison).unwrap());
    let fresh = td.path().join("dd2").join(CHECKOUTS_SNAPSHOT_DIR);
    let rejected = restore_remote_checkouts_snapshot(
        &cfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &fresh,
        &resolved,
        &limits,
    )
    .await
    .unwrap();
    match rejected {
        BareSpmRestoreOutcome::Miss { reason, .. } => {
            assert!(reason.contains("different Package.resolved"), "{reason}")
        }
        other => panic!("poisoned snapshot must be rejected, got {other:?}"),
    }
    assert!(!fresh.exists());
}

#[test]
fn spm_attribution_reports_mode_and_hit_from_what_ran() {
    use super::super::spm_attribution;
    assert_eq!(
        spm_attribution(false, true, false, true),
        ("snapshot_hit", Some(true))
    );
    assert_eq!(
        spm_attribution(true, false, true, true),
        ("bare_plus_xcodebuild", Some(false))
    );
    assert_eq!(
        spm_attribution(true, false, false, true),
        ("cold_resolve", Some(false))
    );
    assert_eq!(
        spm_attribution(true, true, false, true),
        ("cold_resolve", Some(false))
    );
    assert_eq!(
        spm_attribution(false, false, true, true),
        ("none", Some(true))
    );
    assert_eq!(spm_attribution(false, false, false, false), ("none", None));
}

#[test]
fn pack_drops_git_metadata_in_any_letter_case() {
    let td = TempDir::new().unwrap();
    let resolved = write_resolved(&td.path().join("repo"), REV);
    let sp = make_source_packages(&td.path().join("src"), REV);
    let pkg = sp.join("checkouts/GRDB.swift");
    fs::rename(pkg.join(".git"), pkg.join(".GIT")).unwrap();
    fs::remove_file(pkg.join(".gitmodules")).unwrap();
    fs::write(pkg.join(".GitModules"), "[submodule]\n").unwrap();
    let archive = td.path().join("snap.tar.zst");
    packed(&sp, &resolved, &archive);
    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    extract(&archive, &dest, &resolved).unwrap();
    let names: Vec<String> = fs::read_dir(dest.join("checkouts/GRDB.swift"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(".git") || n.eq_ignore_ascii_case(".gitmodules")),
        "git metadata survived: {names:?}"
    );
    assert!(names.contains(&"Package.swift".to_string()));
}

fn two_pins(a: &str, b: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (a.to_string(), REV.to_string()),
        (b.to_string(), REV.to_string()),
    ])
}

fn state_with(deps: &[(&str, &str)]) -> Vec<u8> {
    let deps: Vec<Value> = deps
        .iter()
        .map(|(identity, subpath)| {
            json!({
                "packageRef": { "identity": identity, "kind": "remoteSourceControl",
                    "location": format!("https://github.com/example/{subpath}"), "name": subpath },
                "state": { "checkoutState": { "revision": REV }, "name": "sourceControlCheckout" },
                "subpath": subpath,
            })
        })
        .collect();
    serde_json::to_vec(
        &json!({ "object": { "artifacts": [], "dependencies": deps }, "version": 7 }),
    )
    .unwrap()
}

#[test]
fn sanitize_rejects_duplicate_identities_and_case_colliding_checkout_dirs() {
    let pins = BTreeMap::from([("grdb.swift".to_string(), REV.to_string())]);
    let dup = state_with(&[("grdb.swift", "GRDB.swift"), ("grdb.swift", "Smuggled")]);
    let err = sanitize_workspace_state(&dup, &pins).unwrap_err();
    assert!(err.contains("twice"), "{err}");

    let pins = two_pins("alpha", "beta");
    let collide = state_with(&[("alpha", "Kit"), ("beta", "kit")]);
    let err = sanitize_workspace_state(&collide, &pins).unwrap_err();
    assert!(err.contains("invalid checkout directory"), "{err}");

    let ok = state_with(&[("alpha", "Alpha"), ("beta", "Beta")]);
    assert_eq!(sanitize_workspace_state(&ok, &pins).unwrap().1.len(), 2);
}

#[test]
fn extract_requires_exact_case_checkout_directories() {
    let td = TempDir::new().unwrap();
    let dir = td.path().join("repo");
    fs::create_dir_all(&dir).unwrap();
    let resolved = dir.join("Package.resolved");
    fs::write(
        &resolved,
        format!(r#"{{"pins":[{{"identity":"alpha","kind":"remoteSourceControl","location":"https://github.com/example/Alpha","state":{{"revision":"{REV}"}}}}],"version":2}}"#),
    )
    .unwrap();
    let sha = hex::encode(Sha256::digest(fs::read(&resolved).unwrap()));
    let manifest = serde_json::to_vec(&json!({
        "format": CHECKOUTS_SNAPSHOT_FORMAT, "package_resolved_sha256": sha,
        "pins": [{ "identity": "alpha", "revision": REV, "subpath": "Alpha" }],
    }))
    .unwrap();
    let state = state_with(&[("alpha", "Alpha")]);
    let reg = tar::EntryType::Regular;
    let archive = td.path().join("case.tar.zst");
    // The pinned directory is `Alpha`; the archive ships `alpha`, which aliases it on APFS.
    raw_archive(
        &[
            (MANIFEST_FILE, reg, &manifest, None),
            (STATE_FILE, reg, &state, None),
            (
                "checkouts/alpha/Package.swift",
                reg,
                b"// swift-tools-version: 5.9\n",
                None,
            ),
        ],
        &archive,
    );
    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    assert!(extract(&archive, &dest, &resolved).is_err());
    assert!(!dest.exists());
}

#[test]
fn extract_rejects_a_snapshot_when_package_resolved_has_no_pins() {
    let td = TempDir::new().unwrap();
    let dir = td.path().join("repo");
    fs::create_dir_all(&dir).unwrap();
    let resolved = dir.join("Package.resolved");
    fs::write(&resolved, r#"{"pins":[],"version":2}"#).unwrap();
    let sha = hex::encode(Sha256::digest(fs::read(&resolved).unwrap()));
    let manifest = serde_json::to_vec(&json!({
        "format": CHECKOUTS_SNAPSHOT_FORMAT, "package_resolved_sha256": sha, "pins": [],
    }))
    .unwrap();
    let state = state_with(&[]);
    let reg = tar::EntryType::Regular;
    let archive = td.path().join("empty.tar.zst");
    raw_archive(
        &[
            (MANIFEST_FILE, reg, &manifest, None),
            (STATE_FILE, reg, &state, None),
        ],
        &archive,
    );
    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    let err = extract(&archive, &dest, &resolved).unwrap_err();
    assert!(format!("{err:#}").contains("no remote pins"), "{err:#}");
    assert!(!dest.exists());
}

#[test]
fn sanitize_location_accepts_only_plain_urls_and_strict_scp_form() {
    let ok = [
        (
            "git@github.com:groue/GRDB.swift.git",
            "git@github.com:groue/GRDB.swift.git",
        ),
        (
            "github.com:groue/GRDB.swift.git",
            "github.com:groue/GRDB.swift.git",
        ),
        (
            "https://user:tok@github.com/groue/GRDB.swift",
            "https://github.com/groue/GRDB.swift",
        ),
    ];
    for (raw, want) in ok {
        assert_eq!(sanitize_location(raw).as_deref(), Some(want), "{raw}");
    }
    for bad in [
        "user:s3cret@github.com:org/repo.git",
        "file:/etc/passwd",
        "file:///etc/passwd",
        "ext::sh:-c:id",
        "-oProxyCommand=evil:repo",
        "git@github.com:/abs/repo",
        "git@github.com:org/../repo",
        "git@localhost:org/repo",
        "-git@github.com:org/repo",
        "git@-github.com:org/repo",
        "git@github.com.:org/repo",
        "a@b@github.com:org/repo",
        "",
    ] {
        assert_eq!(sanitize_location(bad), None, "{bad:?} must be rejected");
    }
}

#[test]
fn omitted_cycle_links_count_against_the_entry_limit() {
    let td = TempDir::new().unwrap();
    let resolved = write_resolved(&td.path().join("repo"), REV);
    let sp = make_source_packages(&td.path().join("src"), REV);
    let pkg = sp.join("checkouts/GRDB.swift");
    fs::create_dir_all(pkg.join("Loops")).unwrap();
    for i in 0..64 {
        symlink("..", pkg.join(format!("Loops/l{i}"))).unwrap();
    }
    let archive = td.path().join("snap.tar.zst");
    let ok =
        pack_checkouts_snapshot_zstd(&sp, &resolved, &archive, &BareSpmArchiveLimits::default())
            .unwrap();
    assert!(matches!(ok, CheckoutsPack::Packed(_)), "{ok:?}");
    // The regular files fit in 40 entries; the 64 omitted links do not.
    let tight = BareSpmArchiveLimits {
        max_entries: 40,
        ..BareSpmArchiveLimits::default()
    };
    match pack_checkouts_snapshot_zstd(&sp, &resolved, &archive, &tight).unwrap() {
        CheckoutsPack::Unsupported(r) => assert!(r.contains("entry"), "{r}"),
        other => panic!("expected Unsupported, got {other:?}"),
    }
}

#[test]
fn spm_v2_checkouts_marker_is_toolchain_independent_and_reused_vm_rejects_tampered_local_snapshot()
{
    let td = TempDir::new().unwrap();
    let resolved_x26 = write_resolved(&td.path().join("repo-x26"), REV);
    let resolved_x27 = td.path().join("repo-x27/Package.resolved");
    fs::create_dir_all(resolved_x27.parent().unwrap()).unwrap();
    fs::write(
        &resolved_x27,
        format!(
            "{{\n  \"version\": 3,\n  \"pins\": [\n    {{\n      \"identity\": \"grdb.swift\",\n      \"kind\": \"remoteSourceControl\",\n      \"location\": \"https://github.com/groue/GRDB.swift.git\",\n      \"state\": {{ \"revision\": \"{REV}\" }}\n    }}\n  ]\n}}\n"
        ),
    )
    .unwrap();

    let key_x26 = BareSpmCacheKey::from_package_resolved(&resolved_x26, "17A5241e", "6.2").unwrap();
    let key_x27 = BareSpmCacheKey::from_package_resolved(&resolved_x27, "18A100", "6.3").unwrap();
    assert_eq!(
        checkouts_snapshot_marker(&key_x26, &SpmCacheTrustLevel::TrustedDefault),
        checkouts_snapshot_marker(&key_x27, &SpmCacheTrustLevel::TrustedDefault),
        "spm-v2 local checkouts marker must be independent of Xcode/Swift version"
    );
    let marker = checkouts_snapshot_marker(&key_x27, &SpmCacheTrustLevel::TrustedDefault);
    assert!(marker.starts_with("spm-v2|default|"), "{marker}");

    let sp = make_source_packages(&td.path().join("src"), REV);
    let archive = td.path().join("snap-v2.tar.zst");
    let _ = packed(&sp, &resolved_x26, &archive);

    // Extract with Xcode 27's reformatted Package.resolved (different raw sha, identical pins_digest).
    let dest = td.path().join("dd").join(CHECKOUTS_SNAPSHOT_DIR);
    extract_checkouts_snapshot_archive(
        &archive,
        &dest,
        &resolved_x27,
        None,
        &marker,
        &BareSpmArchiveLimits::default(),
    )
    .expect("spm-v2 snapshot packed on Xcode 26 must extract cleanly on Xcode 27");

    assert!(local_checkouts_snapshot_verified(
        &dest,
        &marker,
        &resolved_x27
    ));

    // Reused-VM tamper case 1: planted symlink inside checkout while marker stays intact.
    symlink("/etc/passwd", dest.join("checkouts/GRDB.swift/leak")).unwrap();
    assert!(
        !local_checkouts_snapshot_verified(&dest, &marker, &resolved_x27),
        "planted symlink inside reused-VM checkout must invalidate local snapshot"
    );
    fs::remove_file(dest.join("checkouts/GRDB.swift/leak")).unwrap();
    assert!(local_checkouts_snapshot_verified(
        &dest,
        &marker,
        &resolved_x27
    ));

    // Reused-VM tamper case 2: planted .git directory inside checkout.
    fs::create_dir_all(dest.join("checkouts/GRDB.swift/.git")).unwrap();
    assert!(
        !local_checkouts_snapshot_verified(&dest, &marker, &resolved_x27),
        "planted .git inside reused-VM checkout must invalidate local snapshot"
    );
    fs::remove_dir_all(dest.join("checkouts/GRDB.swift/.git")).unwrap();
    assert!(local_checkouts_snapshot_verified(
        &dest,
        &marker,
        &resolved_x27
    ));

    // Reused-VM tamper case 3: workspace-state.json modified to a different revision.
    let saved_state = fs::read(dest.join(STATE_FILE)).unwrap();
    fs::write(dest.join(STATE_FILE), workspace_state(OTHER_REV)).unwrap();
    assert!(
        !local_checkouts_snapshot_verified(&dest, &marker, &resolved_x27),
        "revision mismatch in reused-VM workspace-state.json must invalidate local snapshot"
    );
    fs::write(dest.join(STATE_FILE), saved_state).unwrap();
    assert!(local_checkouts_snapshot_verified(
        &dest,
        &marker,
        &resolved_x27
    ));

    // Reused-VM tamper case 4: marker replaced with a symlink (blocked by O_NOFOLLOW).
    let outside_marker = td.path().join("outside-marker");
    fs::write(&outside_marker, &marker).unwrap();
    fs::remove_file(dest.join(KEY_MARKER)).unwrap();
    symlink(&outside_marker, dest.join(KEY_MARKER)).unwrap();
    assert!(
        !local_checkouts_snapshot_verified(&dest, &marker, &resolved_x27),
        "symlinked .xcloom-checkouts-key marker must be rejected via O_NOFOLLOW"
    );
}
