use super::transport::{save_remote_bare_spm_with_limits, validate_presigned_transfer_url};
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn make_sample_bare_source_packages(root: &Path, with_poison: bool) -> PathBuf {
    let sp = root.join("SourcePackages");
    let repo = sp.join("repositories").join("GRDB.swift-deadbeef");
    fs::create_dir_all(repo.join("objects/ab")).unwrap();
    fs::create_dir_all(repo.join("refs/heads")).unwrap();
    fs::write(repo.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(
        repo.join("packed-refs"),
        "0123456789abcdef0123456789abcdef01234567 refs/tags/v7.0.0\n",
    )
    .unwrap();
    fs::write(
        repo.join("objects/ab/cdef0123456789abcdef0123456789abcdef01"),
        b"mock-git-object-data",
    )
    .unwrap();
    fs::write(
        repo.join("refs/heads/main"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();

    if with_poison {
        // Malicious git config + hooks + checkouts that MUST NEVER be packed!
        fs::write(
            repo.join("config"),
            "[core]\n\tfsmonitor = /tmp/evil.sh\n\tsshCommand = id\n",
        )
        .unwrap();
        fs::create_dir_all(repo.join("hooks")).unwrap();
        fs::write(repo.join("hooks/post-checkout"), "#!/bin/sh\necho pwned\n").unwrap();
        fs::create_dir_all(sp.join("checkouts/GRDB.swift")).unwrap();
        fs::write(sp.join("checkouts/GRDB.swift/Package.swift"), "// checkout").unwrap();
        #[cfg(unix)]
        {
            let _ = std::os::unix::fs::symlink("/etc/passwd", repo.join("objects/evil-link"));
        }
    }
    sp
}

fn build_custom_zstd_tar(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)], out: &Path) {
    let f = File::create(out).unwrap();
    let enc = zstd::stream::write::Encoder::new(f, 1).unwrap();
    let mut tb = tar::Builder::new(enc);
    for (name, etype, data, link_target) in entries {
        let mut hdr = tar::Header::new_gnu();
        hdr.set_entry_type(*etype);
        hdr.set_mode(0o644);
        hdr.set_size(if *etype == tar::EntryType::Regular {
            data.len() as u64
        } else {
            0
        });
        hdr.set_mtime(0);
        // Write raw path bytes into the header directly so we can test `../` and `/abs` paths!
        let nb = name.as_bytes();
        let raw_hdr = hdr.as_mut_bytes();
        let copy_len = nb.len().min(100);
        raw_hdr[..copy_len].copy_from_slice(&nb[..copy_len]);
        if let Some(lt) = link_target {
            let lb = lt.as_bytes();
            let lcopy = lb.len().min(100);
            raw_hdr[157..157 + lcopy].copy_from_slice(&lb[..lcopy]);
        }
        hdr.set_cksum();
        if *etype == tar::EntryType::Regular {
            tb.append(&hdr, *data).unwrap();
        } else {
            tb.append(&hdr, io::empty()).unwrap();
        }
    }
    let enc = tb.into_inner().unwrap();
    enc.finish().unwrap();
}

#[test]
fn trust_namespace_separation_prevents_untrusted_pr_from_writing_trusted_cache() {
    let td = TempDir::new().unwrap();
    let cache_base = td.path().join("cache");
    let store = LocalBareSpmStore::in_cache_base(&cache_base);

    let resolved = td.path().join("Package.resolved");
    fs::write(&resolved, r#"{"pins":[],"version":2}"#).unwrap();
    let key = BareSpmCacheKey::from_package_resolved(&resolved, "16E140", "6.1").unwrap();

    // 1. Trusted default build packs & saves sanitized bare repos (stripping malicious config/hooks/symlinks).
    let src_trusted = make_sample_bare_source_packages(&td.path().join("trusted-src"), true);
    let save_default = store
        .save(&key, &SpmCacheTrustLevel::TrustedDefault, &src_trusted)
        .unwrap();
    match save_default {
        BareSpmSaveOutcome::Saved {
            ref namespace,
            repo_count,
            file_count,
            ..
        } => {
            assert_eq!(namespace, "default");
            assert_eq!(repo_count, 1);
            assert_eq!(file_count, 4, "only HEAD, packed-refs, object, ref packed");
        }
        other => panic!("expected Saved for TrustedDefault, got {other:?}"),
    }

    // 2. Untrusted PR can READ from trusted `default` snapshot (read-only), getting clean synthesized config.
    let dst_untrusted = td.path().join("untrusted-dd/SourcePackages");
    let restore_untrusted = store
        .restore(
            &key,
            &SpmCacheTrustLevel::UntrustedPr,
            &dst_untrusted,
            &BareSpmArchiveLimits::default(),
        )
        .unwrap();
    match restore_untrusted {
        BareSpmRestoreOutcome::Hit {
            namespace,
            repo_count,
            ..
        } => {
            assert_eq!(namespace, "default");
            assert_eq!(repo_count, 1);
        }
        other => panic!("expected read-only fallback Hit for UntrustedPr, got {other:?}"),
    }
    let restored_repo = dst_untrusted.join("repositories/GRDB.swift-deadbeef");
    let cfg = fs::read_to_string(restored_repo.join("config")).unwrap();
    assert_eq!(cfg, CLEAN_BARE_GIT_CONFIG);
    assert!(!cfg.contains("fsmonitor"));
    assert!(!restored_repo.join("hooks").exists());
    assert!(!dst_untrusted.join("checkouts").exists());
    assert!(!restored_repo.join("objects/evil-link").exists());

    // 3. Untrusted PR attempts to overwrite/poison cache with a different repo: MUST be refused & leave trusted untouched!
    let poison_sp = td.path().join("untrusted-poison/SourcePackages");
    let poison_repo = poison_sp.join("repositories/EvilRepo-1111");
    fs::create_dir_all(poison_repo.join("objects")).unwrap();
    fs::write(poison_repo.join("HEAD"), "ref: refs/heads/evil\n").unwrap();

    let trusted_archive_before = fs::read(store.archive_path_for("default", &key)).unwrap();
    let save_untrusted = store
        .save(&key, &SpmCacheTrustLevel::UntrustedPr, &poison_sp)
        .unwrap();
    assert_eq!(save_untrusted, BareSpmSaveOutcome::SkippedUntrusted);
    let trusted_archive_after = fs::read(store.archive_path_for("default", &key)).unwrap();
    assert_eq!(
        trusted_archive_before, trusted_archive_after,
        "untrusted_pr must never modify trusted default SPM cache"
    );
    assert!(
        !store.archive_path_for("untrusted", &key).exists()
            && !store.archive_path_for("untrusted-ro", &key).exists(),
        "untrusted_pr must not write to any local cache namespace"
    );

    // 4. TrustedBranch reads `default` fallback on miss, writes ONLY to `pr-<hash>` without modifying `default`.
    let branch_trust = SpmCacheTrustLevel::from_job(false, false, Some("refs/heads/feature/x"));
    let save_branch = store.save(&key, &branch_trust, &poison_sp).unwrap();
    match save_branch {
        BareSpmSaveOutcome::Saved { namespace, .. } => {
            assert!(namespace.starts_with("pr-"), "got {namespace}");
        }
        other => panic!("expected Saved for TrustedBranch, got {other:?}"),
    }
    assert_eq!(
        trusted_archive_before,
        fs::read(store.archive_path_for("default", &key)).unwrap(),
        "TrustedBranch writes must not mutate `default`"
    );
}

#[test]
fn corrupt_traversal_symlink_config_and_bomb_archives_rejected_without_polluting_dest() {
    let td = TempDir::new().unwrap();
    let dest_sp = td.path().join("dd/SourcePackages");
    let existing_repo = dest_sp.join("repositories/Existing-good");
    fs::create_dir_all(&existing_repo).unwrap();
    fs::write(existing_repo.join("HEAD"), "ref: refs/heads/stable\n").unwrap();

    let limits = BareSpmArchiveLimits {
        max_wire_bytes: 1024 * 1024,
        max_extracted_bytes: 16 * 1024,
        max_entries: 100,
        max_ratio: 50,
        ratio_floor_bytes: 4096,
    };

    // (a) Path traversal `../`
    let trav = td.path().join("trav.tar.zst");
    build_custom_zstd_tar(
        &[
            (
                "repositories/Good/HEAD",
                tar::EntryType::Regular,
                b"ref\n",
                None,
            ),
            ("../escape.txt", tar::EntryType::Regular, b"pwn", None),
        ],
        &trav,
    );
    assert!(extract_bare_repositories_archive(&trav, &dest_sp, None, &limits).is_err());
    assert!(!td.path().join("dd/escape.txt").exists());
    assert!(
        !dest_sp.join("repositories/Good").exists(),
        "partial valid entries before rejection must never commit to dest"
    );

    // (b) Symlink escape entry
    let sym = td.path().join("sym.tar.zst");
    build_custom_zstd_tar(
        &[
            (
                "repositories/Good2/HEAD",
                tar::EntryType::Regular,
                b"ref\n",
                None,
            ),
            (
                "repositories/Good2/objects/link",
                tar::EntryType::Symlink,
                b"",
                Some("/etc/passwd"),
            ),
        ],
        &sym,
    );
    assert!(extract_bare_repositories_archive(&sym, &dest_sp, None, &limits).is_err());
    assert!(!dest_sp.join("repositories/Good2").exists());

    // (c) Disallowed `.git/config` / `config` / `hooks/` / `objects/info/alternates` inside bare repo
    for bad_path in [
        "repositories/BadCfg/config",
        "repositories/BadHook/hooks/pre-receive",
        "repositories/BadCheck/checkouts/foo",
        "repositories/BadAlt/objects/info/alternates",
        "repositories/BadAlt2/objects/info/http-alternates",
        "repositories/BadObj/objects/evil",
        "repositories/BadObjDir/objects/ab",
        "repositories/BadPack/objects/pack/evil.pack",
    ] {
        let p = td.path().join("bad_member.tar.zst");
        build_custom_zstd_tar(&[(bad_path, tar::EntryType::Regular, b"x", None)], &p);
        assert!(
            extract_bare_repositories_archive(&p, &dest_sp, None, &limits).is_err(),
            "must reject disallowed member {bad_path}"
        );
    }

    // (d) Oversized extraction bomb
    let bomb = td.path().join("bomb.tar.zst");
    let big = vec![b'A'; 32 * 1024];
    build_custom_zstd_tar(
        &[(
            "repositories/Bomb/objects/00/11111111111111111111111111111111111111",
            tar::EntryType::Regular,
            &big,
            None,
        )],
        &bomb,
    );
    assert!(extract_bare_repositories_archive(&bomb, &dest_sp, None, &limits).is_err());
    assert!(!dest_sp.join("repositories/Bomb").exists());

    // (e) Corrupt Zstd bytes & SHA-256 mismatch
    let corrupt = td.path().join("corrupt.tar.zst");
    fs::write(&corrupt, b"\x28\xb5\x2f\xfdnot-valid-zstd-frame").unwrap();
    assert!(extract_bare_repositories_archive(&corrupt, &dest_sp, None, &limits).is_err());

    let valid = td.path().join("valid.tar.zst");
    build_custom_zstd_tar(
        &[(
            "repositories/OkRepo/HEAD",
            tar::EntryType::Regular,
            b"ref\n",
            None,
        )],
        &valid,
    );
    let wrong_sha = "0".repeat(64);
    assert!(
        extract_bare_repositories_archive(&valid, &dest_sp, Some(&wrong_sha), &limits).is_err()
    );
    assert!(!dest_sp.join("repositories/OkRepo").exists());

    // Existing valid repository remains untouched and zero `.spm-bare-stage-*` leftovers remain!
    assert_eq!(
        fs::read_to_string(existing_repo.join("HEAD")).unwrap(),
        "ref: refs/heads/stable\n"
    );
    let leftover_stages: Vec<_> = fs::read_dir(&dest_sp)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with(".spm-bare-stage-")
        })
        .collect();
    assert!(
        leftover_stages.is_empty(),
        "no staging dir may leak after failed extracts: {leftover_stages:?}"
    );
}

#[tokio::test]
async fn overlap_runs_spm_and_cas_concurrently_and_cache_miss_falls_back_cleanly() {
    // 1. Prove true concurrent execution using a 2-party Barrier: sequential execution would
    //    deadlock and fail the timeout!
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let b1 = Arc::clone(&barrier);
    let b2 = Arc::clone(&barrier);

    let (spm_res, cas_res, timings) = tokio::time::timeout(
        Duration::from_secs(3),
        overlap_spm_and_cas_stages(
            async move {
                b1.wait().await;
                tokio::time::sleep(Duration::from_millis(15)).await;
                "spm-done"
            },
            async move {
                b2.wait().await;
                tokio::time::sleep(Duration::from_millis(15)).await;
                42usize
            },
        ),
    )
    .await
    .expect("SPM and CAS stages must overlap concurrently without deadlocking");

    assert_eq!(spm_res, "spm-done");
    assert_eq!(cas_res, 42);
    assert!(timings.spm_stage_ms >= 10);
    assert!(timings.cas_prefetch_stage_ms >= 10);
    assert!(timings.overlap_wall_ms >= 10);

    // 2. Remote presign HTTP mock: verify (a) cache miss (HTTP 404 on presigned GET) is non-fatal
    //    and returns `Miss`, (b) untrusted_pr NEVER sends PUT even if server offered `write_url`,
    //    and (c) trusted upload + restore roundtrips cleanly!
    let td = TempDir::new().unwrap();
    let stored_blob: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let put_count = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let blob_srv = Arc::clone(&stored_blob);
    let puts_srv = Arc::clone(&put_count);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let b_st = Arc::clone(&blob_srv);
            let p_st = Arc::clone(&puts_srv);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let first = hdr.lines().next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut content_len = 0usize;
                for line in hdr.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = raw[header_end..].to_vec();
                while body.len() < content_len {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&buf[..n]);
                }
                body.truncate(content_len);

                match (method, path) {
                    ("POST", "/v1/cas/spm-cache/presign") => {
                        let sha = b_st
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|b| hex::encode(Sha256::digest(b)));
                        let doc = serde_json::json!({
                            "read_urls": [format!("http://{addr}/r2/spm-obj")],
                            "write_url": format!("http://{addr}/r2/spm-obj"),
                            "expected_sha256": sha,
                            "namespace": "default"
                        });
                        let payload = serde_json::to_vec(&doc).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("GET", "/r2/spm-obj") => {
                        let data = b_st.lock().unwrap().clone();
                        if let Some(d) = data {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                d.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&d).await;
                        } else {
                            let _ = sock
                                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                                .await;
                        }
                    }
                    ("PUT", "/r2/spm-obj") => {
                        p_st.fetch_add(1, AtomicOrdering::SeqCst);
                        *b_st.lock().unwrap() = Some(body);
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                    _ => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    });

    let rcfg = RemoteSpmCacheConfig::new(format!("http://{addr}"));
    let resolved = td.path().join("Package.resolved");
    fs::write(&resolved, r#"{"pins":[],"version":2}"#).unwrap();
    let key = BareSpmCacheKey::from_package_resolved(&resolved, "16E140", "6.1").unwrap();

    // Miss on empty remote store is non-fatal.
    let miss = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &td.path().join("dd-miss/SourcePackages"),
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(miss, BareSpmRestoreOutcome::Miss { .. }),
        "{miss:?}"
    );

    // UntrustedPr NEVER issues a PUT even though mock server returns write_url.
    let src_sp = make_sample_bare_source_packages(&td.path().join("src"), true);
    let untrusted_save =
        save_remote_bare_spm(&rcfg, &key, &SpmCacheTrustLevel::UntrustedPr, &src_sp)
            .await
            .unwrap();
    assert_eq!(untrusted_save, BareSpmSaveOutcome::SkippedUntrusted);
    assert_eq!(put_count.load(AtomicOrdering::SeqCst), 0);

    // TrustedDefault uploads cleanly, then restores cleanly with SHA-256 verified.
    let saved = save_remote_bare_spm(&rcfg, &key, &SpmCacheTrustLevel::TrustedDefault, &src_sp)
        .await
        .unwrap();
    assert!(
        matches!(saved, BareSpmSaveOutcome::Saved { repo_count: 1, .. }),
        "{saved:?}"
    );
    assert_eq!(put_count.load(AtomicOrdering::SeqCst), 1);

    let dest_hit = td.path().join("dd-hit/SourcePackages");
    let hit = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::UntrustedPr,
        &dest_hit,
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(hit, BareSpmRestoreOutcome::Hit { repo_count: 1, .. }),
        "{hit:?}"
    );
    assert!(dest_hit
        .join("repositories/GRDB.swift-deadbeef/HEAD")
        .is_file());
    assert!(!dest_hit
        .join("repositories/GRDB.swift-deadbeef/hooks")
        .exists());

    // Oversized archives are skipped cleanly without issuing a PUT.
    let tiny_limits = BareSpmArchiveLimits {
        max_wire_bytes: 8,
        ..BareSpmArchiveLimits::default()
    };
    let oversized = save_remote_bare_spm_with_limits(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &src_sp,
        &tiny_limits,
    )
    .await
    .unwrap();
    assert!(
        matches!(
            oversized,
            BareSpmSaveOutcome::SkippedOversized {
                max_wire_bytes: 8,
                ..
            }
        ),
        "{oversized:?}"
    );
    assert_eq!(put_count.load(AtomicOrdering::SeqCst), 1);

    srv.abort();
}

#[test]
fn validate_presigned_transfer_url_rejects_ssrf_and_non_https_urls() {
    assert!(validate_presigned_transfer_url("https://r2.example.com/spm/obj?sig=1", false).is_ok());
    assert!(validate_presigned_transfer_url("http://r2.example.com/spm/obj", false).is_err());
    assert!(
        validate_presigned_transfer_url("https://user:pass@r2.example.com/obj", false).is_err()
    );
    assert!(validate_presigned_transfer_url("https://127.0.0.1:9000/obj", false).is_err());
    assert!(validate_presigned_transfer_url("https://localhost/obj", false).is_err());
    assert!(validate_presigned_transfer_url("https://[::1]/obj", false).is_err());
    assert!(validate_presigned_transfer_url("https://[::ffff:127.0.0.1]/obj", false).is_err());
    assert!(validate_presigned_transfer_url("http://127.0.0.1:9000/obj", true).is_ok());
    assert!(
        validate_presigned_transfer_url("https://169.254.169.254/latest/meta-data", false).is_err()
    );
    assert!(
        validate_presigned_transfer_url("http://169.254.169.254/latest/meta-data", true).is_err()
    );
    assert!(
        validate_presigned_transfer_url("https://[::ffff:169.254.169.254]/meta", false).is_err()
    );
    assert!(validate_presigned_transfer_url("http://[::ffff:169.254.169.254]/meta", true).is_err());
    assert!(validate_presigned_transfer_url("https://[fe80::1]/obj", false).is_err());
    assert!(validate_presigned_transfer_url("https://0.0.0.0/obj", false).is_err());
    assert!(validate_presigned_transfer_url("http://0.0.0.0/obj", true).is_err());
    assert!(validate_presigned_transfer_url("https://[::]/obj", false).is_err());
    assert!(validate_presigned_transfer_url("https://[::ffff:0.0.0.0]/obj", false).is_err());
}

#[tokio::test]
async fn remote_spm_presigned_client_refuses_302_redirects() {
    let td = TempDir::new().unwrap();
    let secret_hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sh_srv = Arc::clone(&secret_hits);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let sh = Arc::clone(&sh_srv);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut parts = hdr.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                if path == "/secret" {
                    sh.fetch_add(1, AtomicOrdering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nleak")
                        .await;
                    return;
                }
                if method == "POST" && path == "/v1/cas/spm-cache/presign" {
                    let doc = serde_json::json!({
                        "read_urls": [format!("http://{addr}/redir")],
                        "write_url": format!("http://{addr}/redir"),
                        "namespace": "default"
                    });
                    let payload = serde_json::to_vec(&doc).unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&payload).await;
                } else {
                    let resp = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{addr}/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });
        }
    });

    let rcfg = RemoteSpmCacheConfig::new(format!("http://{addr}"));
    let resolved = td.path().join("Package.resolved");
    fs::write(&resolved, r#"{"pins":[],"version":2}"#).unwrap();
    let key = BareSpmCacheKey::from_package_resolved(&resolved, "16E140", "6.1").unwrap();
    let src_sp = make_sample_bare_source_packages(&td.path().join("src"), false);

    // Presigned GET returning 302 fails closed (returns Miss, never hits /secret).
    let miss = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &td.path().join("dst/SourcePackages"),
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(miss, BareSpmRestoreOutcome::Miss { .. }),
        "{miss:?}"
    );

    // Presigned PUT returning 302 returns Err and never hits /secret.
    assert!(
        save_remote_bare_spm(&rcfg, &key, &SpmCacheTrustLevel::TrustedDefault, &src_sp)
            .await
            .is_err(),
        "302 redirect on presigned SPM PUT must fail closed"
    );
    assert_eq!(
        secret_hits.load(AtomicOrdering::SeqCst),
        0,
        "SPM presigned HTTP client must never follow 3xx redirects"
    );

    srv.abort();
}

#[tokio::test]
async fn worker_presign_sends_worker_auth_and_build_id_supports_get_put_urls_and_surfaces_401_403()
{
    type CapturedRequest = Option<(String, Vec<u8>)>;
    let td = TempDir::new().unwrap();
    let captured_req: Arc<Mutex<CapturedRequest>> = Arc::new(Mutex::new(None));
    let stored_blob: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let presign_status: Arc<Mutex<u16>> = Arc::new(Mutex::new(200));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cap_srv = Arc::clone(&captured_req);
    let blob_srv = Arc::clone(&stored_blob);
    let status_srv = Arc::clone(&presign_status);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap_srv);
            let b_st = Arc::clone(&blob_srv);
            let st_code = Arc::clone(&status_srv);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut parts = hdr.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut content_len = 0usize;
                for line in hdr.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("content-length")
                    {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = raw[header_end..].to_vec();
                while body.len() < content_len {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&buf[..n]);
                }
                body.truncate(content_len);

                match (method, path) {
                    ("POST", "/v1/cas/spm-cache/presign") => {
                        *cap.lock().unwrap() = Some((hdr, body));
                        let code = *st_code.lock().unwrap();
                        if code == 200 {
                            let doc = serde_json::json!({
                                "get_url": format!("http://{addr}/r2/worker-spm"),
                                "put_url": format!("http://{addr}/r2/worker-spm"),
                                "max_wire_bytes": 1048576,
                                "expires_in_secs": 300,
                                "namespace": "default"
                            });
                            let payload = serde_json::to_vec(&doc).unwrap();
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                payload.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&payload).await;
                        } else {
                            let msg = format!(r#"{{"code":"auth_failed","status":{code}}}"#);
                            let resp = format!(
                                "HTTP/1.1 {code} Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                msg.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(msg.as_bytes()).await;
                        }
                    }
                    ("PUT", "/r2/worker-spm") => {
                        *b_st.lock().unwrap() = Some(body);
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    ("GET", "/r2/worker-spm") => {
                        let data = b_st.lock().unwrap().clone();
                        if let Some(data) = data {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&data).await;
                        } else {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                    _ => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                }
            });
        }
    });

    let test_tok = ["worker", "test", "fixture"].join("-");
    let mut rcfg = RemoteSpmCacheConfig::new(format!("http://{addr}"));
    rcfg.bearer_token = Some(test_tok.clone());
    rcfg.build_id = Some("bld_worker_987".to_string());
    rcfg.lease_token = Some("lease_abc".to_string());
    rcfg.worker_id = Some("wrk_mac_01".to_string());

    let resolved = td.path().join("Package.resolved");
    fs::write(&resolved, r#"{"pins":[],"version":2}"#).unwrap();
    let key = BareSpmCacheKey::from_package_resolved(&resolved, "16E140", "6.1").unwrap();
    let src_sp = make_sample_bare_source_packages(&td.path().join("src"), false);

    // 1. Worker-mode save & restore works with get_url/put_url contract and sends required headers + build_id.
    let saved = save_remote_bare_spm(&rcfg, &key, &SpmCacheTrustLevel::TrustedDefault, &src_sp)
        .await
        .unwrap();
    assert!(
        matches!(saved, BareSpmSaveOutcome::Saved { repo_count: 1, .. }),
        "{saved:?}"
    );
    {
        let (hdr, body) = captured_req
            .lock()
            .unwrap()
            .clone()
            .expect("captured presign");
        let hdr_low = hdr.to_ascii_lowercase();
        let want_bearer = format!("authorization: bearer {test_tok}");
        let want_worker_hdr = format!("x-worker-token: {test_tok}");
        assert!(hdr_low.contains(&want_bearer), "{hdr}");
        assert!(hdr_low.contains(&want_worker_hdr), "{hdr}");
        assert!(
            hdr_low.contains("x-xcloom-build-id: bld_worker_987"),
            "{hdr}"
        );
        assert!(hdr_low.contains("x-xcloom-lease: lease_abc"), "{hdr}");
        assert!(hdr_low.contains("x-xcloom-worker-id: wrk_mac_01"), "{hdr}");
        let doc: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(doc["package_resolved_sha256"], key.package_resolved_sha256);
        assert_eq!(doc["xcode_build"], "16E140");
        assert_eq!(doc["swift_version"], "6.1");
        assert_eq!(doc["trust_namespace"], "default");
        assert_eq!(doc["build_id"], "bld_worker_987");
    }

    let hit = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &td.path().join("dst/SourcePackages"),
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(hit, BareSpmRestoreOutcome::Hit { repo_count: 1, .. }),
        "{hit:?}"
    );

    // 2. HTTP 401 and 403 MUST NOT be silently swallowed into Ok(Miss)/Ok(SkippedReadOnly).
    let before_auth_errs = remote_spm_auth_error_count();
    *presign_status.lock().unwrap() = 401;
    let err_401 = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &td.path().join("dst-401/SourcePackages"),
        &BareSpmArchiveLimits::default(),
    )
    .await
    .expect_err("HTTP 401 presign must return Err instead of silent Miss");
    assert!(format!("{err_401:#}").contains("401"), "{err_401:#}");

    *presign_status.lock().unwrap() = 403;
    let err_403 = save_remote_bare_spm(&rcfg, &key, &SpmCacheTrustLevel::TrustedDefault, &src_sp)
        .await
        .expect_err("HTTP 403 presign must return Err instead of silent SkippedReadOnly");
    assert!(format!("{err_403:#}").contains("403"), "{err_403:#}");
    assert!(
        remote_spm_auth_error_count() >= before_auth_errs + 2,
        "auth error counter must increment on 401 and 403"
    );

    // 3. HTTP 404 presign remains a graceful Miss without incrementing auth error count.
    let count_after_auth = remote_spm_auth_error_count();
    *presign_status.lock().unwrap() = 404;
    let miss_404 = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &td.path().join("dst-404/SourcePackages"),
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(miss_404, BareSpmRestoreOutcome::Miss { .. }),
        "{miss_404:?}"
    );
    assert_eq!(remote_spm_auth_error_count(), count_after_auth);

    srv.abort();
}

#[tokio::test]
async fn local_dev_spm_cache_uses_cli_endpoint_bearer_only_and_local_dev_namespace() {
    use serde_json::Value;
    use std::sync::atomic::AtomicBool;

    let trust = SpmCacheTrustLevel::LocalDev;
    assert_eq!(trust.read_namespaces(), &["local-dev", "default"]);
    assert_eq!(trust.write_namespace().as_deref(), Some("local-dev"));
    assert_eq!(trust.label(), "local-dev");

    // Verify CLI transport hits `/v1/spm-cache/presign`, sends `Authorization: Bearer`,
    // and NEVER sends `x-worker-token`.
    let saw_worker_token_hdr = Arc::new(AtomicBool::new(false));
    let saw_bearer = Arc::new(AtomicBool::new(false));
    let saw_path = Arc::new(Mutex::new(String::new()));
    let saw_body = Arc::new(Mutex::new(Value::Null));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wt_flag = Arc::clone(&saw_worker_token_hdr);
    let bearer_flag = Arc::clone(&saw_bearer);
    let path_st = Arc::clone(&saw_path);
    let body_st = Arc::clone(&saw_body);

    let srv = tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            let header_end;
            loop {
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos + 4;
                    break;
                }
            }
            let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
            let first = hdr.lines().next().unwrap_or("");
            let path = first.split_whitespace().nth(1).unwrap_or("");
            *path_st.lock().unwrap() = path.to_string();
            let mut content_len = 0usize;
            for line in hdr.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("x-worker-token") {
                        wt_flag.store(true, Ordering::SeqCst);
                    }
                    if k.eq_ignore_ascii_case("authorization") && v.trim() == "Bearer xcl_cli_tok" {
                        bearer_flag.store(true, Ordering::SeqCst);
                    }
                    if k.eq_ignore_ascii_case("content-length") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = raw[header_end..].to_vec();
            while body.len() < content_len {
                let n = match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                body.extend_from_slice(&buf[..n]);
            }
            body.truncate(content_len);
            if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                *body_st.lock().unwrap() = v;
            }
            let resp_body = r#"{"ok":true,"read_urls":[]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let td = TempDir::new().unwrap();
    let rcfg = RemoteSpmCacheConfig {
        server_url: format!("http://{addr}"),
        bearer_token: Some("xcl_cli_tok".into()),
        build_id: None,
        lease_token: None,
        worker_id: None,
        repo: Some("acme/ios-app".into()),
        use_cli_endpoint: true,
        timeout: Duration::from_secs(10),
    };
    let key = BareSpmCacheKey {
        package_resolved_sha256: "b".repeat(64),
        xcode_build: "17C52".into(),
        swift_version: "6.2".into(),
        pins_digest: None,
    };
    let out = restore_remote_bare_spm(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::LocalDev,
        &td.path().join("SourcePackages"),
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(matches!(out, BareSpmRestoreOutcome::Miss { .. }));
    assert_eq!(saw_path.lock().unwrap().as_str(), "/v1/spm-cache/presign");
    assert!(
        saw_bearer.load(Ordering::SeqCst),
        "must send Authorization: Bearer"
    );
    assert!(
        !saw_worker_token_hdr.load(Ordering::SeqCst),
        "CLI SPM cache must NEVER send x-worker-token header"
    );
    let sent = saw_body.lock().unwrap().clone();
    assert_eq!(sent["repo"], "acme/ios-app");
    assert_eq!(sent["action"], "get");
    srv.abort();
}

#[tokio::test]
async fn cli_local_dev_wiring_resolves_git_remote_roundtrips_presign_and_falls_back_offline() {
    use crate::local_pipeline::options::{
        detect_git_origin_repo_slug, resolve_local_cli_spm_cache_config_with,
    };

    let td = TempDir::new().unwrap();
    let repo_dir = td.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(&repo_dir)
        .args(["remote", "add", "origin", "git@github.com:acme/ios-app.git"])
        .status()
        .unwrap()
        .success());
    let detected_slug = detect_git_origin_repo_slug(&repo_dir);
    assert_eq!(detected_slug.as_deref(), Some("acme/ios-app"));

    // 1. CI / worker / untrusted PR environments MUST disable local-dev CLI SPM cache.
    for blocked_var in [
        "CI",
        "GITHUB_ACTIONS",
        "XCLOOM_WORKER_ID",
        "XCLOOM_EPHEMERAL_VM",
    ] {
        let cfg = resolve_local_cli_spm_cache_config_with(
            None,
            None,
            false,
            |k| (k == blocked_var).then(|| "1".to_string()),
            |_, _| Some(("http://127.0.0.1:9999".into(), "tok_personal".into())),
            detected_slug.clone(),
        );
        assert!(
            cfg.is_none(),
            "env {blocked_var}=1 must suppress CLI local-dev SPM cache"
        );
    }
    assert!(
        resolve_local_cli_spm_cache_config_with(
            None,
            None,
            true,
            |_| None,
            |_, _| Some(("http://127.0.0.1:9999".into(), "tok_personal".into())),
            detected_slug.clone(),
        )
        .is_none(),
        "untrusted_pr must suppress CLI local-dev SPM cache"
    );

    // 2. No saved cloud credentials -> returns None gracefully (offline/unconnected).
    assert!(resolve_local_cli_spm_cache_config_with(
        None,
        None,
        false,
        |_| None,
        |_, _| None,
        detected_slug.clone(),
    )
    .is_none());

    // 3. Real loopback server implementing POST /v1/spm-cache/presign + PUT/GET object storage.
    let stored_blob: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let presign_actions: Arc<Mutex<Vec<(String, String, bool)>>> = Arc::new(Mutex::new(Vec::new()));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let blob_srv = Arc::clone(&stored_blob);
    let actions_srv = Arc::clone(&presign_actions);

    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let b_st = Arc::clone(&blob_srv);
            let a_st = Arc::clone(&actions_srv);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                let header_end;
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    raw.extend_from_slice(&buf[..n]);
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = pos + 4;
                        break;
                    }
                }
                let hdr = String::from_utf8_lossy(&raw[..header_end]).into_owned();
                let mut parts = hdr.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let mut content_len = 0usize;
                let mut has_worker_hdr = false;
                let mut has_bearer = false;
                for line in hdr.lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        if k.eq_ignore_ascii_case("x-worker-token") {
                            has_worker_hdr = true;
                        }
                        if k.eq_ignore_ascii_case("authorization")
                            && v.trim() == "Bearer tok_personal"
                        {
                            has_bearer = true;
                        }
                    }
                }
                let mut body = raw[header_end..].to_vec();
                while body.len() < content_len {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&buf[..n]);
                }
                body.truncate(content_len);

                match (method, path) {
                    ("POST", "/v1/spm-cache/presign") => {
                        assert!(has_bearer, "CLI endpoint must send Authorization: Bearer");
                        assert!(
                            !has_worker_hdr,
                            "CLI endpoint must never send x-worker-token"
                        );
                        let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        let action = req_json["action"].as_str().unwrap_or("").to_string();
                        let repo = req_json["repo"].as_str().unwrap_or("").to_string();
                        a_st.lock()
                            .unwrap()
                            .push((action.clone(), repo, has_worker_hdr));
                        let doc = if action == "put" {
                            serde_json::json!({
                                "ok": true,
                                "namespace": "local-dev",
                                "write_url": format!("http://{addr}/obj/local-dev-spm"),
                                "max_wire_bytes": 10_485_760
                            })
                        } else {
                            serde_json::json!({
                                "ok": true,
                                "namespace": "local-dev",
                                "read_urls": [format!("http://{addr}/obj/local-dev-spm")]
                            })
                        };
                        let payload = serde_json::to_vec(&doc).unwrap();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&payload).await;
                    }
                    ("PUT", "/obj/local-dev-spm") => {
                        *b_st.lock().unwrap() = Some(body);
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    ("GET", "/obj/local-dev-spm") => {
                        let data = b_st.lock().unwrap().clone();
                        if let Some(data) = data {
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.write_all(&data).await;
                        } else {
                            let _ = sock
                                .write_all(
                                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                )
                                .await;
                        }
                    }
                    _ => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                }
            });
        }
    });

    // Resolve production CLI config from git remote + cloud credentials.
    let cli_cfg = resolve_local_cli_spm_cache_config_with(
        None,
        None,
        false,
        |_| None,
        |_, _| Some((format!("http://{addr}"), "tok_personal".into())),
        detected_slug,
    )
    .expect("CLI local-dev SPM cache config must resolve from git remote + creds");
    assert!(cli_cfg.use_cli_endpoint);
    assert_eq!(cli_cfg.repo.as_deref(), Some("acme/ios-app"));
    assert_eq!(cli_cfg.bearer_token.as_deref(), Some("tok_personal"));

    // Exercise real `save_bare_spm_cache_best_effort` -> `restore_bare_spm_cache_best_effort` using `SpmCacheTrustLevel::LocalDev`.
    let resolved = td.path().join("Package.resolved");
    fs::write(&resolved, r#"{"pins":[],"version":2}"#).unwrap();
    let cache_base = td.path().join("cache");
    let src_dd = td.path().join("dd-src");
    let _src_sp = make_sample_bare_source_packages(&src_dd, false);

    let saved = save_bare_spm_cache_best_effort(
        &cache_base,
        &src_dd,
        Some(&resolved),
        "17C52",
        "6.2",
        &SpmCacheTrustLevel::LocalDev,
        Some(&cli_cfg),
        false,
    )
    .await;
    assert!(
        matches!(saved, BareSpmSaveOutcome::Saved { ref namespace, .. } if namespace == "local-dev"),
        "save_bare_spm_cache_best_effort should publish to local-dev, got {saved:?}"
    );

    // Clear local L1 bare cache so restore MUST pull from remote `/v1/spm-cache/presign`.
    let _ = fs::remove_dir_all(&cache_base);
    let dst_dd = td.path().join("dd-dst");
    let restored = restore_bare_spm_cache_best_effort(
        &cache_base,
        &dst_dd,
        Some(&resolved),
        "17C52",
        "6.2",
        &SpmCacheTrustLevel::LocalDev,
        Some(&cli_cfg),
    )
    .await;
    assert!(
        matches!(restored, BareSpmRestoreOutcome::Hit { ref namespace, .. } if namespace == "local-dev"),
        "expected Remote hit via CLI /v1/spm-cache/presign, got {restored:?}"
    );
    assert!(dst_dd
        .join("SourcePackages/repositories/GRDB.swift-deadbeef/HEAD")
        .is_file());

    let acts = presign_actions.lock().unwrap().clone();
    assert!(acts
        .iter()
        .any(|(a, r, wt)| a == "put" && r == "acme/ios-app" && !wt));
    assert!(acts
        .iter()
        .any(|(a, r, wt)| a == "get" && r == "acme/ios-app" && !wt));

    // Graceful fallback when server goes offline (no error/panic; returns Miss).
    srv.abort();
    let _ = fs::remove_dir_all(&cache_base);
    let offline_dd = td.path().join("dd-offline");
    let offline = restore_bare_spm_cache_best_effort(
        &cache_base,
        &offline_dd,
        Some(&resolved),
        "17C52",
        "6.2",
        &SpmCacheTrustLevel::LocalDev,
        Some(&cli_cfg),
    )
    .await;
    assert!(
        matches!(offline, BareSpmRestoreOutcome::Miss { .. }),
        "offline server must fall back gracefully to Miss, got {offline:?}"
    );
}

#[cfg(feature = "oracle-tests")]
fn create_real_bare_git_repo_with_commit(bare_dir: &Path) -> String {
    let td = TempDir::new().unwrap();
    let work = td.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let git = |dir: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .current_dir(dir)
            .args(["-c", "core.fsync=none", "-c", "commit.gpgsign=false"])
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&work, &["init", "-b", "main"]);
    fs::write(
        work.join("Package.swift"),
        "// swift-tools-version: 5.9\nimport PackageDescription\nlet package = Package(name: \"Demo\")\n",
    )
    .unwrap();
    git(&work, &["add", "Package.swift"]);
    git(&work, &["commit", "-m", "initial"]);
    let rev = git(&work, &["rev-parse", "HEAD"]);
    fs::create_dir_all(bare_dir.parent().unwrap()).unwrap();
    git(
        td.path(),
        &[
            "clone",
            "--bare",
            work.to_str().unwrap(),
            bare_dir.to_str().unwrap(),
        ],
    );
    rev
}

#[cfg(feature = "oracle-tests")]
#[test]
fn spm_v2_key_is_toolchain_independent_and_verifies_pinned_bare_commits() {
    let td = TempDir::new().unwrap();
    let store = LocalBareSpmStore::in_cache_base(&td.path().join("cache"));

    // Build a real bare git repository under the exact SwiftPM fileSystemIdentifier dir name.
    let placeholder_resolved = br#"{"pins":[{"identity":"demopkg","kind":"remoteSourceControl","location":"https://github.com/example/DemoPkg.git","state":{"revision":"0123456789abcdef0123456789abcdef01234567"}}],"version":2}"#;
    let repo_dir_name = xcloom_cas::expected_bare_repo_revisions(placeholder_resolved)
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();

    let src_sp = td.path().join("src/SourcePackages");
    let rev =
        create_real_bare_git_repo_with_commit(&src_sp.join("repositories").join(&repo_dir_name));

    let resolved_x26 = td.path().join("x26/Package.resolved");
    fs::create_dir_all(resolved_x26.parent().unwrap()).unwrap();
    fs::write(
        &resolved_x26,
        format!(
            r#"{{"pins":[{{"identity":"demopkg","kind":"remoteSourceControl","location":"https://github.com/example/DemoPkg.git","state":{{"revision":"{rev}","version":"1.0.0"}}}}],"version":2}}"#
        ),
    )
    .unwrap();

    // Reformatted Package.resolved (different whitespace/field order, `.git` omitted) under Xcode 27.
    let resolved_x27 = td.path().join("x27/Package.resolved");
    fs::create_dir_all(resolved_x27.parent().unwrap()).unwrap();
    fs::write(
        &resolved_x27,
        format!(
            "{{\n  \"version\": 3,\n  \"pins\": [\n    {{\n      \"state\": {{ \"revision\": \"{rev}\" }},\n      \"location\": \"https://github.com/example/DemoPkg\",\n      \"kind\": \"remoteSourceControl\",\n      \"identity\": \"DemoPkg\"\n    }}\n  ]\n}}\n"
        ),
    )
    .unwrap();

    let key_x26 = BareSpmCacheKey::from_package_resolved(&resolved_x26, "17A5241e", "6.2").unwrap();
    let key_x27 = BareSpmCacheKey::from_package_resolved(&resolved_x27, "18A100", "6.3").unwrap();
    assert_ne!(
        key_x26.package_resolved_sha256,
        key_x27.package_resolved_sha256
    );
    assert!(key_x26.pins_digest.is_some());
    assert_eq!(
        key_x26.pins_digest, key_x27.pins_digest,
        "spm-v2 pins_digest must be independent of Xcode/Swift version and JSON formatting"
    );

    // Save under Xcode 26, restore under Xcode 27 with pin verification enabled -> HIT!
    let saved = store
        .save(&key_x26, &SpmCacheTrustLevel::TrustedDefault, &src_sp)
        .unwrap();
    assert!(matches!(
        saved,
        BareSpmSaveOutcome::Saved { repo_count: 1, .. }
    ));
    let v2_path = store.archive_path_v2("default", key_x26.pins_digest.as_deref().unwrap());
    assert!(v2_path.is_file());

    let dst_sp = td.path().join("dst-x27/SourcePackages");
    let hit = store
        .restore_with_resolved(
            &key_x27,
            &SpmCacheTrustLevel::TrustedDefault,
            &dst_sp,
            Some(&resolved_x27),
            &BareSpmArchiveLimits::default(),
        )
        .unwrap();
    assert!(
        matches!(hit, BareSpmRestoreOutcome::Hit { repo_count: 1, .. }),
        "cross-Xcode spm-v2 restore must hit: {hit:?}"
    );
    // Verify sanitized `[remote "origin"]` bare config was synthesized for offline SwiftPM/Xcode consumption.
    let hydrated_cfg = fs::read_to_string(
        dst_sp
            .join("repositories")
            .join(&repo_dir_name)
            .join("config"),
    )
    .unwrap();
    assert!(
        hydrated_cfg.contains("[remote \"origin\"]"),
        "{hydrated_cfg}"
    );
    assert!(
        hydrated_cfg.contains("url = https://github.com/example/DemoPkg"),
        "{hydrated_cfg}"
    );
    assert!(hydrated_cfg.contains("mirror = true"), "{hydrated_cfg}");
    assert!(hydrated_cfg.contains("symlinks = false"), "{hydrated_cfg}");
    assert!(!hydrated_cfg.contains("fsmonitor"), "{hydrated_cfg}");

    // Bit-flipped/corrupt loose git object MUST be caught by `git fsck --full --strict`!
    let corrupt_src = td.path().join("corrupt-src/SourcePackages");
    let corrupt_repo = corrupt_src.join("repositories").join(&repo_dir_name);
    let _ = create_real_bare_git_repo_with_commit(&corrupt_repo);
    // Flip a byte in an actual loose object inside the freshly cloned bare repo, then pack it.
    let mut flipped = false;
    for ent in fs::read_dir(corrupt_repo.join("objects"))
        .unwrap()
        .flatten()
    {
        let name = ent.file_name().to_string_lossy().to_string();
        if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
            for obj in fs::read_dir(ent.path()).unwrap().flatten() {
                let p = obj.path();
                if p.is_file() {
                    let mut bytes = fs::read(&p).unwrap();
                    if let Some(last) = bytes.last_mut() {
                        *last ^= 0xff;
                    }
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
                    }
                    fs::write(&p, &bytes).unwrap();
                    flipped = true;
                    break;
                }
            }
        }
        if flipped {
            break;
        }
    }
    assert!(flipped, "expected at least one loose git object to corrupt");
    let corrupt_archive = td.path().join("corrupt-obj.tar.zst");
    pack_bare_repositories_zstd(&corrupt_src, &corrupt_archive).unwrap();
    let corrupt_dst = td.path().join("corrupt-dst/SourcePackages");
    let fsck_err = extract_and_verify_bare_repositories_archive(
        &corrupt_archive,
        &corrupt_dst,
        &resolved_x27,
        None,
        &BareSpmArchiveLimits::default(),
    )
    .expect_err("bit-flipped object must be rejected by git fsck --full --strict");
    assert!(
        format!("{fsck_err:#}").contains("fsck"),
        "expected git fsck failure: {fsck_err:#}"
    );
    assert!(!corrupt_dst.join("repositories").exists());

    // Local L1 corrupt v2 archive is quarantined (unlinked) and falls through cleanly to healthy v1!
    let v1_path = store.archive_path_for("default", &key_x27);
    fs::create_dir_all(v1_path.parent().unwrap()).unwrap();
    fs::copy(&v2_path, &v1_path).unwrap();
    fs::write(&v2_path, b"not-a-valid-zstd-archive").unwrap();
    let quarantine_dst = td.path().join("quarantine-dst/SourcePackages");
    let fallback_hit = store
        .restore_with_resolved(
            &key_x27,
            &SpmCacheTrustLevel::TrustedDefault,
            &quarantine_dst,
            Some(&resolved_x27),
            &BareSpmArchiveLimits::default(),
        )
        .unwrap();
    assert!(
        matches!(
            fallback_hit,
            BareSpmRestoreOutcome::Hit { repo_count: 1, .. }
        ),
        "corrupt L1 v2 archive must quarantine and fall through to healthy v1: {fallback_hit:?}"
    );
    assert!(
        !v2_path.exists(),
        "corrupt L1 v2 archive must be unlinked so subsequent builds do not re-extract it"
    );
    // Restore valid v2 archive for remaining checks below.
    fs::copy(&v1_path, &v2_path).unwrap();

    // Pin mismatch fails closed without touching destination repositories/.
    let wrong_rev = if rev.starts_with('a') {
        "b".repeat(40)
    } else {
        "a".repeat(40)
    };
    let resolved_wrong = td.path().join("wrong/Package.resolved");
    fs::create_dir_all(resolved_wrong.parent().unwrap()).unwrap();
    fs::write(
        &resolved_wrong,
        format!(
            r#"{{"pins":[{{"identity":"demopkg","kind":"remoteSourceControl","location":"https://github.com/example/DemoPkg.git","state":{{"revision":"{wrong_rev}"}}}}],"version":2}}"#
        ),
    )
    .unwrap();
    let untouched_sp = td.path().join("untouched/SourcePackages");
    let err = extract_and_verify_bare_repositories_archive(
        &v2_path,
        &untouched_sp,
        &resolved_wrong,
        None,
        &BareSpmArchiveLimits::default(),
    )
    .expect_err("bare archive missing pinned commit must fail closed");
    assert!(
        format!("{err:#}").contains(&wrong_rev),
        "error should name missing commit: {err:#}"
    );
    assert!(
        !untouched_sp.join("repositories").exists(),
        "failed verification must never commit repositories/"
    );

    // Symlinked destination repositories/ on a reused VM must be refused.
    #[cfg(unix)]
    {
        let sym_sp = td.path().join("sym-vm/SourcePackages");
        fs::create_dir_all(&sym_sp).unwrap();
        let outside = td.path().join("outside-target");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, sym_sp.join("repositories")).unwrap();
        let sym_err = extract_and_verify_bare_repositories_archive(
            &v2_path,
            &sym_sp,
            &resolved_x27,
            None,
            &BareSpmArchiveLimits::default(),
        )
        .expect_err("symlinked repositories/ dir must be refused");
        assert!(format!("{sym_err:#}").contains("symlink"), "{sym_err:#}");
        assert!(fs::read_dir(&outside).unwrap().next().is_none());
    }

    // Extra unpinned repository inside an otherwise valid archive must fail closed without
    // publishing any repository into SourcePackages/repositories/.
    let smuggled_src = td.path().join("smuggled-src/SourcePackages");
    let valid_dest = smuggled_src.join("repositories").join(&repo_dir_name);
    let _ = create_real_bare_git_repo_with_commit(&valid_dest);
    // Point HEAD/refs at the exact expected rev by copying the already-verified repo dir.
    fs::remove_dir_all(&valid_dest).unwrap();
    let stage_extract = td.path().join("smuggled-copy/SourcePackages");
    extract_and_verify_bare_repositories_archive(
        &v2_path,
        &stage_extract,
        &resolved_x27,
        None,
        &BareSpmArchiveLimits::default(),
    )
    .unwrap();
    fs::rename(
        stage_extract.join("repositories").join(&repo_dir_name),
        &valid_dest,
    )
    .unwrap();
    let _ = create_real_bare_git_repo_with_commit(
        &smuggled_src
            .join("repositories")
            .join("SmuggledPkg-12345678"),
    );
    let smuggled_archive = td.path().join("smuggled.tar.zst");
    pack_bare_repositories_zstd(&smuggled_src, &smuggled_archive).unwrap();
    let smuggled_dst = td.path().join("smuggled-dst/SourcePackages");
    let smuggled_err = extract_and_verify_bare_repositories_archive(
        &smuggled_archive,
        &smuggled_dst,
        &resolved_x27,
        None,
        &BareSpmArchiveLimits::default(),
    )
    .expect_err("archive containing an extra unpinned repository must fail closed");
    assert!(
        format!("{smuggled_err:#}").contains("unexpected bare repository"),
        "expected unexpected bare repository error, got: {smuggled_err:#}"
    );
    assert!(
        !smuggled_dst.join("repositories").exists(),
        "rejected archive with extra repository must not publish repositories/"
    );

    // Local L1 restore without Package.resolved must bail fail-closed when pins_digest / spm-v2
    // verification is required (without unlinking the valid L1 archive).
    let no_resolved_dst = td.path().join("no-resolved-dst/SourcePackages");
    let no_resolved_err = store
        .restore_with_resolved(
            &key_x27,
            &SpmCacheTrustLevel::TrustedDefault,
            &no_resolved_dst,
            None,
            &BareSpmArchiveLimits::default(),
        )
        .expect_err("spm-v2 restore without Package.resolved must bail fail-closed");
    assert!(
        format!("{no_resolved_err:#}").contains("without Package.resolved"),
        "unexpected error: {no_resolved_err:#}"
    );
    assert!(
        v2_path.exists(),
        "caller error must not unlink valid L1 archive"
    );
    assert!(!no_resolved_dst.join("repositories").exists());
}

#[cfg(feature = "oracle-tests")]
#[tokio::test]
async fn remote_bare_spm_v2_presign_falls_back_to_spm_v1_on_404() {
    let td = TempDir::new().unwrap();
    let placeholder_resolved = br#"{"pins":[{"identity":"demopkg","kind":"remoteSourceControl","location":"https://github.com/example/DemoPkg.git","state":{"revision":"0123456789abcdef0123456789abcdef01234567"}}],"version":2}"#;
    let repo_dir_name = xcloom_cas::expected_bare_repo_revisions(placeholder_resolved)
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    let src_sp = td.path().join("src/SourcePackages");
    let rev =
        create_real_bare_git_repo_with_commit(&src_sp.join("repositories").join(&repo_dir_name));
    let resolved = td.path().join("Package.resolved");
    fs::write(
        &resolved,
        format!(
            r#"{{"pins":[{{"identity":"demopkg","kind":"remoteSourceControl","location":"https://github.com/example/DemoPkg.git","state":{{"revision":"{rev}"}}}}],"version":2}}"#
        ),
    )
    .unwrap();
    let key = BareSpmCacheKey::from_package_resolved(&resolved, "18A100", "6.3").unwrap();
    let packed_path = td.path().join("v1.tar.zst");
    pack_bare_repositories_zstd(&src_sp, &packed_path).unwrap();
    let archive_bytes = Arc::new(fs::read(&packed_path).unwrap());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_presign: Arc<Mutex<Option<serde_json::Value>>> = Arc::new(Mutex::new(None));
    let v2_hits = Arc::new(AtomicUsize::new(0));
    let v1_hits = Arc::new(AtomicUsize::new(0));

    let cap_bg = Arc::clone(&captured_presign);
    let v2_bg = Arc::clone(&v2_hits);
    let v1_bg = Arc::clone(&v1_hits);
    let bytes_bg = Arc::clone(&archive_bytes);
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap = Arc::clone(&cap_bg);
            let v2_c = Arc::clone(&v2_bg);
            let v1_c = Arc::clone(&v1_bg);
            let data = Arc::clone(&bytes_bg);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let n = match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&tmp[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(he) = header_end
                        && buf.len() >= he + content_len
                    {
                        break;
                    }
                }
                let Some(he) = header_end else { return };
                let req_line = String::from_utf8_lossy(&buf[..he])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let parts: Vec<&str> = req_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let path = parts.get(1).copied().unwrap_or("");
                let body = &buf[he..he + content_len];
                match (method, path) {
                    ("POST", "/v1/cas/spm-cache/presign") => {
                        *cap.lock().unwrap() = serde_json::from_slice(body).ok();
                        let json_body = serde_json::json!({
                            "read_urls": [
                                format!("http://{addr}/r2/spm-v2"),
                                format!("http://{addr}/r2/spm-v1")
                            ],
                            "put_url": format!("http://{addr}/r2/spm-v2")
                        })
                        .to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            json_body.len(),
                            json_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    }
                    ("GET", "/r2/spm-v2") => {
                        v2_c.fetch_add(1, AtomicOrdering::SeqCst);
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                    ("GET", "/r2/spm-v1") => {
                        v1_c.fetch_add(1, AtomicOrdering::SeqCst);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&data).await;
                    }
                    _ => {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                }
            });
        }
    });

    let mut rcfg = RemoteSpmCacheConfig::new(format!("http://{addr}"));
    rcfg.bearer_token = Some(["worker", "v2", "fixture"].join("-"));
    rcfg.build_id = Some("bld_v2_001".to_string());
    rcfg.lease_token = Some("lease_v2".to_string());
    rcfg.worker_id = Some("wrk_mac_v2".to_string());

    let dst_sp = td.path().join("dst/SourcePackages");
    let hit = restore_remote_bare_spm_verified(
        &rcfg,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &dst_sp,
        &resolved,
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(
        matches!(hit, BareSpmRestoreOutcome::Hit { repo_count: 1, .. }),
        "expected fallback Hit from spm-v1 after spm-v2 404, got {hit:?}"
    );
    assert_eq!(
        v2_hits.load(AtomicOrdering::SeqCst),
        1,
        "must try spm-v2 first"
    );
    assert_eq!(
        v1_hits.load(AtomicOrdering::SeqCst),
        1,
        "must fall back to spm-v1"
    );

    let req = captured_presign
        .lock()
        .unwrap()
        .clone()
        .expect("presign body");
    assert_eq!(req["cache_format"], "spm-v2");
    assert_eq!(req["artifact_kind"], "bare");
    assert_eq!(req["pins_digest"], key.pins_digest.as_deref().unwrap());

    srv.abort();

    // Verify HTTP 403 on presigned GET increments REMOTE_SPM_AUTH_ERRORS (unlike 404).
    let l403 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a403 = l403.local_addr().unwrap();
    let s403 = tokio::spawn(async move {
        while let Ok((mut sock, _)) = l403.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let first = head.lines().next().unwrap_or("");
                if first.starts_with("POST /v1/cas/spm-cache/presign") {
                    let body = serde_json::json!({
                        "read_urls": [format!("http://{a403}/r2/forbidden")],
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            });
        }
    });
    let mut cfg403 = RemoteSpmCacheConfig::new(format!("http://{a403}"));
    cfg403.bearer_token = Some(["worker", "v2", "fixture"].join("-"));
    cfg403.build_id = Some("bld_403".into());
    cfg403.lease_token = Some("lease_403".into());
    cfg403.worker_id = Some("wrk_403".into());
    let before = remote_spm_auth_error_count();
    let miss403 = restore_remote_bare_spm_verified(
        &cfg403,
        &key,
        &SpmCacheTrustLevel::TrustedDefault,
        &td.path().join("dst-403/SourcePackages"),
        &resolved,
        &BareSpmArchiveLimits::default(),
    )
    .await
    .unwrap();
    assert!(matches!(miss403, BareSpmRestoreOutcome::Miss { .. }));
    assert!(
        remote_spm_auth_error_count() > before,
        "HTTP 403 on presigned GET must increment remote_spm_auth_error_count"
    );
    s403.abort();
}
