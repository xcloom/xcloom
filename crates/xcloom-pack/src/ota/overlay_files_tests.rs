//! Confinement and integrity of `preview.overlay_files` on small bundles built in each test.
//! The end-to-end overlay on a signed fixture app lives in `preview_compat_tests.rs`.

use super::*;
use std::collections::btree_map::Entry;
use std::os::unix::fs::symlink;
use xcloom_core::plist_ext::{read_plist_preserving_format, write_plist_with_format, PlistFormat};

const MACHO_HEAD: [u8; 8] = [0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0x00, 0x00, 0x01];
const OLD_CLIENT: &str = "com.googleusercontent.apps.111-old";
const NEW_CLIENT: &str = "com.googleusercontent.apps.222-new";

fn plist_bytes(pairs: &[(&str, Value)]) -> Vec<u8> {
    let mut d = Dictionary::new();
    for (k, v) in pairs {
        d.insert((*k).into(), v.clone());
    }
    let mut out = Vec::new();
    Value::Dictionary(d).to_writer_xml(&mut out).unwrap();
    out
}

fn google_plist(client: &str) -> Vec<u8> {
    plist_bytes(&[("REVERSED_CLIENT_ID", Value::String(client.into()))])
}

/// `Sample.app` with an executable, `Info.plist` (one Google Sign-In scheme), a profile, a code
/// signature, a `Config/a.plist`, a `GoogleService-Info.plist` and a Share extension.
fn sample_app(dir: &Path) -> PathBuf {
    let app = dir.join("Sample.app");
    for sub in ["_CodeSignature", "Config", "PlugIns/share.appex"] {
        fs::create_dir_all(app.join(sub)).unwrap();
    }
    let mut url_type = Dictionary::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        Value::Array(vec![Value::String(OLD_CLIENT.into())]),
    );
    let info = plist_bytes(&[
        (
            "CFBundleIdentifier",
            Value::String("com.acme.sample".into()),
        ),
        (
            "CFBundleURLTypes",
            Value::Array(vec![Value::Dictionary(url_type)]),
        ),
    ]);
    for (rel, bytes) in [
        ("Sample", MACHO_HEAD.to_vec()),
        ("Info.plist", info.clone()),
        ("embedded.mobileprovision", b"profile".to_vec()),
        ("_CodeSignature/CodeResources", b"<plist/>".to_vec()),
        ("Config/a.plist", b"<plist>old</plist>".to_vec()),
        ("GoogleService-Info.plist", google_plist(OLD_CLIENT)),
        ("PlugIns/share.appex/Info.plist", info.clone()),
    ] {
        fs::write(app.join(rel), bytes).unwrap();
    }
    app
}

fn overlay(dest: &str, source: &Path) -> Vec<OverlayFile> {
    vec![OverlayFile {
        dest: dest.into(),
        source: source.to_path_buf(),
    }]
}

/// Drive the canonical 2-stage overlay pipeline (`prepare_overlay_plan_entries` +
/// `apply_planned_overlay_files` + `sync_google_url_scheme`) against `app`.
fn apply_via_plan(app: &Path, files: &[OverlayFile]) -> Result<OverlayReport> {
    let app_canon =
        fs::canonicalize(app).with_context(|| format!("resolving bundle {}", app.display()))?;
    let entries = prepare_overlay_plan_entries(&app_canon, files)?;
    let mut planned_infos: BTreeMap<PathBuf, (Dictionary, PlistFormat, bool)> = BTreeMap::new();
    let mut url_scheme_syncs = Vec::new();
    let mut copies = Vec::with_capacity(entries.len());
    let mut replaced = Vec::with_capacity(entries.len());

    for entry in entries {
        if let Some(sync) = entry.google_client_id_sync {
            let info_path = app_canon
                .join(&entry.containing_bundle_rel)
                .join("Info.plist");
            let (info, _, dirty) = match planned_infos.entry(info_path.clone()) {
                Entry::Occupied(e) => e.into_mut(),
                Entry::Vacant(e) => {
                    if !fs::symlink_metadata(&info_path).is_ok_and(|m| m.is_file()) {
                        bail!(
                            "{} is not a regular file; the Google Sign-In URL scheme cannot be synced",
                            info_path.display()
                        );
                    }
                    let (dict, fmt) = read_plist_preserving_format(&info_path)?;
                    e.insert((dict, fmt, false))
                }
            };
            let changed =
                sync_google_url_scheme(info, sync.old_client_id.as_deref(), &sync.new_client_id);
            if !changed.is_empty() {
                *dirty = true;
                let label = entry.containing_bundle_rel.join("Info.plist");
                for old in changed {
                    url_scheme_syncs.push(format!(
                        "{}: {old} -> {}",
                        label.display(),
                        sync.new_client_id
                    ));
                }
            }
        }
        replaced.push(entry.dest_label.clone());
        copies.push(crate::ota::plan::PlannedOverlayCopy {
            source_path: entry.source_path,
            dest_rel: entry.on_disk_rel,
            dest_label: entry.dest_label,
            preloaded_bytes: entry.preloaded_bytes,
        });
    }

    apply_planned_overlay_files(&app_canon, &copies)?;
    for (info_path, (info, fmt, dirty)) in planned_infos {
        if dirty {
            write_plist_with_format(&info_path, &info, fmt)?;
        }
    }
    Ok(OverlayReport {
        replaced,
        url_scheme_syncs,
    })
}

fn apply_err(app: &Path, files: &[OverlayFile]) -> String {
    format!("{:#}", apply_via_plan(app, files).unwrap_err())
}

/// Every file a refused overlay could have reached, read back to prove nothing was written.
fn snapshot(paths: &[PathBuf]) -> Vec<Vec<u8>> {
    paths.iter().map(|p| fs::read(p).unwrap()).collect()
}

#[test]
fn case_variants_of_protected_names_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("x.plist"), b"<plist>new</plist>").unwrap();
    let protected = [
        app.join("Info.plist"),
        app.join("embedded.mobileprovision"),
        app.join("_CodeSignature/CodeResources"),
        app.join("PlugIns/share.appex/Info.plist"),
    ];
    let before = snapshot(&protected);

    for (dest, what) in [
        ("info.plist", "an Info.plist"),
        ("Info.PLIST", "an Info.plist"),
        ("PlugIns/share.APPEX/INFO.plist", "an Info.plist"),
        ("_codesignature/CodeResources", "a code signature"),
        ("_CODESIGNATURE/CodeResources", "a code signature"),
        ("EMBEDDED.mobileprovision", "a provisioning profile"),
        (
            "Contents/embedded.provisionprofile",
            "a provisioning profile",
        ),
        (
            "Contents/Embedded.ProvisionProfile",
            "a provisioning profile",
        ),
    ] {
        let err = format!(
            "{:#}",
            resolve_overlay_files(
                &BTreeMap::from([(dest.to_string(), "x.plist".to_string())]),
                &repo,
            )
            .unwrap_err()
        );
        assert!(err.contains(what), "resolve {dest}: {err}");
        let err = apply_err(&app, &overlay(dest, &repo.join("x.plist")));
        assert!(err.contains(what), "apply {dest}: {err}");
    }
    // A name APFS folds onto `Info.plist` beyond ASCII case (U+017F LATIN SMALL LETTER LONG S
    // folds to `s`): refused by its name on disk where the volume aliases it, and missing where
    // it does not.
    let info_long_s_aliased = fs::symlink_metadata(app.join("Info.pli\u{17f}t")).is_ok();
    let err = apply_err(&app, &overlay("Info.pli\u{17f}t", &repo.join("x.plist")));
    if info_long_s_aliased {
        assert!(err.contains("would replace an Info.plist"), "{err}");
    } else {
        assert!(err.contains("does not exist"), "{err}");
    }
    assert_eq!(snapshot(&protected), before);

    // The control: an ordinary destination in the same bundle is replaced.
    let rep = apply_via_plan(&app, &overlay("Config/a.plist", &repo.join("x.plist"))).unwrap();
    assert_eq!(rep.replaced, ["Config/a.plist"]);
    assert_eq!(
        fs::read(app.join("Config/a.plist")).unwrap(),
        b"<plist>new</plist>"
    );
}

/// Redundant separators name the same file, and the overlay is recorded under one spelling, so
/// the audit finds an overlaid extension `GoogleService-Info.plist` however `.xcloom.json` wrote
/// its path.
#[test]
fn destinations_are_recorded_without_redundant_separators() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("x.plist"), b"<plist>new</plist>").unwrap();
    for dest in ["Config//a.plist", "Config/a.plist/", " Config///a.plist "] {
        let resolved = resolve_overlay_files(
            &BTreeMap::from([(dest.to_string(), "x.plist".to_string())]),
            &repo,
        )
        .unwrap();
        assert_eq!(resolved[0].dest, "Config/a.plist", "{dest:?}");
        let rep = apply_via_plan(&app, &overlay(dest, &repo.join("x.plist"))).unwrap();
        assert_eq!(rep.replaced, ["Config/a.plist"], "{dest:?}");
    }
    let err = apply_err(
        &app,
        &overlay("PlugIns//share.appex//Info.plist", &repo.join("x.plist")),
    );
    assert!(err.contains("an Info.plist"), "{err}");
}

#[test]
fn symlinks_under_the_bundle_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let src = tmp.path().join("new.plist");
    fs::write(&src, b"<plist>new</plist>").unwrap();
    let outside = tmp.path().join("outside-dir");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("a.plist"), b"outside").unwrap();
    let watched = [
        outside.join("a.plist"),
        app.join("_CodeSignature/CodeResources"),
        app.join("Info.plist"),
    ];
    let before = snapshot(&watched);

    // `Config` is a symlink to a directory outside the bundle.
    fs::rename(app.join("Config"), tmp.path().join("old-config")).unwrap();
    symlink(&outside, app.join("Config")).unwrap();
    // `Link` points at the bundle's own code signature, `Alias.plist` at its Info.plist.
    symlink("_CodeSignature", app.join("Link")).unwrap();
    symlink("Info.plist", app.join("Alias.plist")).unwrap();
    for (dest, via) in [
        ("Config/a.plist", "(Config)"),
        ("Link/CodeResources", "(Link)"),
        ("Alias.plist", "(Alias.plist)"),
    ] {
        let err = apply_err(&app, &overlay(dest, &src));
        assert!(
            err.contains("goes through a symlink") && err.contains(via),
            "{dest}: {err}"
        );
    }
    assert_eq!(snapshot(&watched), before);
}

#[test]
fn sources_must_be_small_regular_files_that_are_not_mach_o() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("tool.plist"), MACHO_HEAD).unwrap();
    // A sparse file one byte over the cap: its size is in the metadata, nothing is written.
    File::create(repo.join("big.plist"))
        .unwrap()
        .set_len(MAX_OVERLAY_SOURCE_BYTES + 1)
        .unwrap();
    fs::write(repo.join("ok.plist"), b"<plist>ok</plist>").unwrap();
    symlink(repo.join("ok.plist"), repo.join("link.plist")).unwrap();
    let before = fs::read(app.join("Config/a.plist")).unwrap();

    for (source, why) in [
        ("tool.plist", "Mach-O"),
        ("big.plist", "at most 16 MiB"),
        ("link.plist", "regular file"),
    ] {
        let err = format!(
            "{:#}",
            resolve_overlay_files(
                &BTreeMap::from([("Config/a.plist".to_string(), source.to_string())]),
                &repo,
            )
            .unwrap_err()
        );
        assert!(err.contains(why), "resolve {source}: {err}");
        // `prepare_overlay_plan_entries` checks the source again; it may be called with a list that
        // never went through `resolve_overlay_files`.
        let err = apply_err(&app, &overlay("Config/a.plist", &repo.join(source)));
        assert!(err.contains(why), "apply {source}: {err}");
    }
    assert_eq!(fs::read(app.join("Config/a.plist")).unwrap(), before);
}

#[test]
fn more_than_the_entry_cap_is_refused_before_anything_is_written() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("ok.plist"), b"<plist>ok</plist>").unwrap();

    let map = |n: usize| -> BTreeMap<String, String> {
        (0..n)
            .map(|i| (format!("Config/f{i}.plist"), "ok.plist".to_string()))
            .collect()
    };
    let err = format!(
        "{:#}",
        resolve_overlay_files(&map(MAX_OVERLAY_FILES + 1), &repo).unwrap_err()
    );
    assert!(err.contains("at most 64"), "{err}");
    // At the cap the count passes and the entries are checked one by one.
    let ok = resolve_overlay_files(&map(MAX_OVERLAY_FILES), &repo).unwrap();
    assert_eq!(ok.len(), MAX_OVERLAY_FILES);

    let before = fs::read(app.join("Config/a.plist")).unwrap();
    let files: Vec<OverlayFile> = (0..=MAX_OVERLAY_FILES)
        .map(|_| OverlayFile {
            dest: "Config/a.plist".into(),
            source: repo.join("ok.plist"),
        })
        .collect();
    assert!(apply_err(&app, &files).contains("at most 64"));
    assert_eq!(fs::read(app.join("Config/a.plist")).unwrap(), before);
}

/// A `GoogleService-Info.plist` inside an extension whose directory ends in `.APPEX` moves that
/// extension's Google Sign-In scheme and leaves the app's own alone.
#[test]
fn google_plist_in_an_upper_case_appex_syncs_that_bundles_scheme() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    fs::rename(
        app.join("PlugIns/share.appex"),
        app.join("PlugIns/Share.APPEX"),
    )
    .unwrap();
    fs::write(
        app.join("PlugIns/Share.APPEX/GoogleService-Info.plist"),
        google_plist(OLD_CLIENT),
    )
    .unwrap();
    let src = tmp.path().join("dev.plist");
    fs::write(&src, google_plist(NEW_CLIENT)).unwrap();

    let rep = apply_via_plan(
        &app,
        &overlay("PlugIns/Share.APPEX/GoogleService-Info.plist", &src),
    )
    .unwrap();
    assert_eq!(
        rep.url_scheme_syncs,
        [format!(
            "PlugIns/Share.APPEX/Info.plist: {OLD_CLIENT} -> {NEW_CLIENT}"
        )]
    );
    // The root bundle's scheme belongs to the root plist and is left alone.
    let (root, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    assert!(format!("{root:?}").contains(OLD_CLIENT));
}

#[test]
fn containing_bundle_matches_bundle_extensions_in_any_case() {
    for (rel, bundle) in [
        ("GoogleService-Info.plist", ""),
        ("PlugIns/Share.appex/G.plist", "PlugIns/Share.appex"),
        ("PlugIns/Share.APPEX/G.plist", "PlugIns/Share.APPEX"),
        (
            "Watch/W.App/PlugIns/E.AppEx/G.plist",
            "Watch/W.App/PlugIns/E.AppEx",
        ),
        ("Watch/W.App/Config/G.plist", "Watch/W.App"),
    ] {
        assert_eq!(
            containing_bundle(Path::new(rel)),
            Path::new(bundle),
            "{rel}"
        );
    }
}

fn google_plist_with_bundle_id(bundle_id: &str, client: &str) -> Vec<u8> {
    plist_bytes(&[
        ("BUNDLE_ID", Value::String(bundle_id.into())),
        ("REVERSED_CLIENT_ID", Value::String(client.into())),
    ])
}

#[test]
fn case_variant_duplicate_destinations_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("dev.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("prod.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    let repo_str = repo.display().to_string();
    let before = fs::read(app.join("GoogleService-Info.plist")).unwrap();

    // ASCII case-folded duplicate in `.xcloom.json`.
    let err = format!(
        "{:#}",
        resolve_overlay_files(
            &BTreeMap::from([
                (
                    "GoogleService-Info.plist".to_string(),
                    "dev.plist".to_string()
                ),
                (
                    "googleservice-info.plist".to_string(),
                    "prod.plist".to_string()
                ),
            ]),
            &repo,
        )
        .unwrap_err()
    );
    assert!(
        err.contains("duplicates")
            && err.contains("GoogleService-Info.plist")
            && err.contains("googleservice-info.plist"),
        "{err}"
    );
    assert!(!err.contains(&repo_str), "must not leak host path: {err}");

    // Unicode case-folded duplicate.
    let err = format!(
        "{:#}",
        resolve_overlay_files(
            &BTreeMap::from([
                ("Config/Café.plist".to_string(), "dev.plist".to_string()),
                ("Config/CAFÉ.plist".to_string(), "prod.plist".to_string()),
            ]),
            &repo,
        )
        .unwrap_err()
    );
    assert!(
        err.contains("duplicates")
            && err.contains("Config/Café.plist")
            && err.contains("Config/CAFÉ.plist"),
        "{err}"
    );

    // Direct `prepare_overlay_plan_entries` call (bypassing `resolve_overlay_files`) refuses both exact
    // and case-variant duplicates before writing any file.
    for dup in [
        vec![
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("dev.plist"),
            },
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("prod.plist"),
            },
        ],
        vec![
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("dev.plist"),
            },
            OverlayFile {
                dest: "googleservice-info.plist".into(),
                source: repo.join("prod.plist"),
            },
        ],
    ] {
        let err = apply_err(&app, &dup);
        assert!(err.contains("duplicates"), "{err}");
    }

    // Beyond-ASCII APFS folding (U+017F long s -> `s`): rejected as the same on-disk file where
    // the volume aliases it, or missing where it does not; nothing is written either way.
    let long_s_aliased = fs::symlink_metadata(app.join("GoogleService-Info.pli\u{17f}t")).is_ok();
    let err = apply_err(
        &app,
        &[
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("dev.plist"),
            },
            OverlayFile {
                dest: "GoogleService-Info.pli\u{17f}t".into(),
                source: repo.join("prod.plist"),
            },
        ],
    );
    if long_s_aliased {
        assert!(err.contains("same file on disk"), "{err}");
    } else {
        assert!(err.contains("does not exist"), "{err}");
    }
    assert_eq!(
        fs::read(app.join("GoogleService-Info.plist")).unwrap(),
        before
    );

    // Unicode NFC/NFD equivalence (`Caf\u{00e9}.plist` vs `Cafe\u{0301}.plist`): rejected as the
    // same on-disk file where the volume normalizes them to one entry, or missing where it does
    // not; nothing is written either way.
    let cafe_nfc = app.join("Config/Caf\u{00e9}.plist");
    fs::write(&cafe_nfc, b"<plist>cafe-old</plist>").unwrap();
    let cafe_before = fs::read(&cafe_nfc).unwrap();
    let nfd_aliased = fs::symlink_metadata(app.join("Config/Cafe\u{0301}.plist")).is_ok();
    let err = apply_err(
        &app,
        &[
            OverlayFile {
                dest: "Config/Caf\u{00e9}.plist".into(),
                source: repo.join("dev.plist"),
            },
            OverlayFile {
                dest: "Config/Cafe\u{0301}.plist".into(),
                source: repo.join("prod.plist"),
            },
        ],
    );
    if nfd_aliased {
        assert!(err.contains("same file on disk"), "{err}");
    } else {
        assert!(err.contains("does not exist"), "{err}");
    }
    assert_eq!(fs::read(&cafe_nfc).unwrap(), cafe_before);

    // Control: distinct destinations succeed.
    let ok = resolve_overlay_files(
        &BTreeMap::from([
            (
                "GoogleService-Info.plist".to_string(),
                "dev.plist".to_string(),
            ),
            ("Config/a.plist".to_string(), "prod.plist".to_string()),
        ]),
        &repo,
    )
    .unwrap();
    assert_eq!(ok.len(), 2);
}

#[test]
fn redundant_separator_duplicate_destinations_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let ext_plist = app.join("PlugIns/share.appex/GoogleService-Info.plist");
    fs::write(&ext_plist, google_plist(OLD_CLIENT)).unwrap();
    let before = fs::read(&ext_plist).unwrap();

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("ext_dev.plist"), google_plist(NEW_CLIENT)).unwrap();
    fs::write(repo.join("ext_prod.plist"), google_plist(OLD_CLIENT)).unwrap();
    let repo_str = repo.display().to_string();

    for (a, b) in [
        (
            "PlugIns//Share.appex/GoogleService-Info.plist",
            "PlugIns/Share.appex/GoogleService-Info.plist",
        ),
        (
            "PlugIns/Share.appex/GoogleService-Info.plist/",
            "PlugIns/Share.appex/GoogleService-Info.plist",
        ),
        (
            " PlugIns/Share.appex/GoogleService-Info.plist ",
            "PlugIns/Share.appex/GoogleService-Info.plist",
        ),
        (
            "PlugIns//share.APPEX/googleservice-info.plist/",
            "PlugIns/Share.appex/GoogleService-Info.plist",
        ),
    ] {
        let err = format!(
            "{:#}",
            resolve_overlay_files(
                &BTreeMap::from([
                    (a.to_string(), "ext_dev.plist".to_string()),
                    (b.to_string(), "ext_prod.plist".to_string()),
                ]),
                &repo,
            )
            .unwrap_err()
        );
        assert!(
            err.contains("duplicates") && err.contains(a) && err.contains(b),
            "{a:?} vs {b:?}: {err}"
        );
        assert!(!err.contains(&repo_str), "must not leak host path: {err}");
    }

    let err = apply_err(
        &app,
        &[
            OverlayFile {
                dest: "PlugIns//share.appex/GoogleService-Info.plist".into(),
                source: repo.join("ext_dev.plist"),
            },
            OverlayFile {
                dest: "PlugIns/share.appex/GoogleService-Info.plist".into(),
                source: repo.join("ext_prod.plist"),
            },
        ],
    );
    assert!(err.contains("duplicates"), "{err}");
    assert_eq!(fs::read(&ext_plist).unwrap(), before);
}

/// End-to-end check for audit/apply divergence: a `.xcloom.json` mapping both
/// `"GoogleService-Info.plist"` (dev) and `"googleservice-info.plist"` (prod) is rejected at
/// `resolve_overlay_files`, and a caller bypassing it is still rejected by `preview_compat_audit`
/// and the planned overlay pipeline. Single case- and separator-variant overlays match in the audit.
#[test]
fn duplicate_google_service_overlays_are_rejected_before_audit_and_apply_can_diverge() {
    use crate::ota::compat_audit::{preview_compat_audit, CompatAuditInput, CompatFinding};
    use crate::ota::EntitlementsPolicy;

    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    fs::write(
        app.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        app.join("PlugIns/share.appex/Info.plist"),
        plist_bytes(&[(
            "CFBundleIdentifier",
            Value::String("com.acme.sample.share".into()),
        )]),
    )
    .unwrap();
    fs::write(
        app.join("PlugIns/share.appex/GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample.share", OLD_CLIENT),
    )
    .unwrap();
    let before_root = fs::read(app.join("GoogleService-Info.plist")).unwrap();

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("dev.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("prod.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("ext_dev.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev.share", NEW_CLIENT),
    )
    .unwrap();

    // Baseline without overlays: both bundles report a GoogleService-Info.plist mismatch.
    let baseline = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    let google_mismatches = |audit: &crate::ota::compat_audit::CompatAudit| -> usize {
        audit
            .findings()
            .filter(|(_, f)| matches!(f, CompatFinding::GoogleServiceBundleIdMismatch { .. }))
            .count()
    };
    assert_eq!(google_mismatches(&baseline), 2, "{baseline:?}");

    // 1. `resolve_overlay_files` rejects conflicting dev + prod entries before audit or apply.
    let resolve_err = format!(
        "{:#}",
        resolve_overlay_files(
            &BTreeMap::from([
                (
                    "GoogleService-Info.plist".to_string(),
                    "dev.plist".to_string()
                ),
                (
                    "googleservice-info.plist".to_string(),
                    "prod.plist".to_string()
                ),
            ]),
            &repo,
        )
        .unwrap_err()
    );
    assert!(resolve_err.contains("duplicates"), "{resolve_err}");

    // 2. Even if `resolve_overlay_files` is bypassed, `preview_compat_audit` and
    // the planned overlay pipeline both reject the conflicting list without writing to the bundle.
    let colliding = vec![
        OverlayFile {
            dest: "GoogleService-Info.plist".into(),
            source: repo.join("dev.plist"),
        },
        OverlayFile {
            dest: "googleservice-info.plist".into(),
            source: repo.join("prod.plist"),
        },
    ];
    let audit_err = format!(
        "{:#}",
        preview_compat_audit(
            &app,
            &CompatAuditInput {
                bundle_id_suffix: ".dev",
                team_id: "TEAM112233",
                profiles: &[],
                policy: EntitlementsPolicy::Auto,
                overlay_files: &colliding,
            },
        )
        .unwrap_err()
    );
    assert!(audit_err.contains("duplicates"), "{audit_err}");
    assert!(apply_err(&app, &colliding).contains("duplicates"));
    assert_eq!(
        fs::read(app.join("GoogleService-Info.plist")).unwrap(),
        before_root
    );

    // 3. Valid single overlays: redundant-separator extension dest works on every filesystem;
    // lowercase root dest resolves on case-insensitive volumes and is rejected as missing on
    // case-sensitive volumes (matching the planned overlay pipeline).
    let ext_only = resolve_overlay_files(
        &BTreeMap::from([(
            "PlugIns//share.appex/GoogleService-Info.plist".to_string(),
            "ext_dev.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let ext_audited = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &ext_only,
        },
    )
    .unwrap();
    assert_eq!(google_mismatches(&ext_audited), 1, "{ext_audited:?}");

    let ascii_case_aliased = fs::symlink_metadata(app.join("googleservice-info.plist")).is_ok();
    let valid = resolve_overlay_files(
        &BTreeMap::from([
            (
                "googleservice-info.plist".to_string(),
                "dev.plist".to_string(),
            ),
            (
                "PlugIns//share.appex/GoogleService-Info.plist".to_string(),
                "ext_dev.plist".to_string(),
            ),
        ]),
        &repo,
    )
    .unwrap();
    assert_eq!(valid.len(), 2);
    let audited = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &valid,
        },
    );
    if ascii_case_aliased {
        let audited = audited.unwrap();
        assert_eq!(google_mismatches(&audited), 0, "{audited:?}");
    } else {
        let err = format!("{:#}", audited.unwrap_err());
        assert!(err.contains("does not exist"), "{err}");
    }
}

/// Single-entry filesystem aliases (APFS U+017F long-s folding and NFC/NFD normalization in nested
/// extension directories) are resolved strictly on disk by `preview_compat_audit` so an aliased
/// `prod.plist` cannot bypass the `BUNDLE_ID` check, an aliased `dev.plist` does not trigger a
/// false block, symlink destinations fail closed, and malformed plist sources propagate errors.
#[test]
fn single_entry_apfs_alias_and_nfd_overlays_are_caught_by_compat_audit() {
    use crate::ota::compat_audit::{preview_compat_audit, CompatAuditInput, CompatFinding};
    use crate::ota::EntitlementsPolicy;

    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    // Root starts with a `.dev` plist; NFC extension `PlugIns/Caf\u{00e9}.appex` also starts with
    // a `.dev` plist, so baseline audit has zero GoogleService mismatches.
    fs::write(
        app.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT),
    )
    .unwrap();
    let nfc_ext = app.join("PlugIns/Caf\u{00e9}.appex");
    fs::create_dir_all(&nfc_ext).unwrap();
    fs::write(
        nfc_ext.join("Info.plist"),
        plist_bytes(&[(
            "CFBundleIdentifier",
            Value::String("com.acme.sample.cafe".into()),
        )]),
    )
    .unwrap();
    fs::write(
        nfc_ext.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev.cafe", NEW_CLIENT),
    )
    .unwrap();

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("prod.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("dev.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("ext_prod.plist"),
        google_plist_with_bundle_id("com.acme.sample.cafe", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("ext_dev.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev.cafe", NEW_CLIENT),
    )
    .unwrap();
    fs::write(repo.join("corrupt.plist"), b"not a valid plist").unwrap();

    let run_audit = |overlays: &[OverlayFile]| {
        preview_compat_audit(
            &app,
            &CompatAuditInput {
                bundle_id_suffix: ".dev",
                team_id: "TEAM112233",
                profiles: &[],
                policy: EntitlementsPolicy::Auto,
                overlay_files: overlays,
            },
        )
    };
    let google_mismatches =
        |audit: &crate::ota::compat_audit::CompatAudit| -> Vec<(String, String, String)> {
            audit
                .findings()
                .filter_map(|(b, f)| match f {
                    CompatFinding::GoogleServiceBundleIdMismatch {
                        plist_bundle_id,
                        signed_bundle_id,
                    } => Some((
                        b.path.clone(),
                        plist_bundle_id.clone(),
                        signed_bundle_id.clone(),
                    )),
                    _ => None,
                })
                .collect()
        };

    // Baseline: both root and NFC extension already hold `.dev` plists.
    assert!(google_mismatches(&run_audit(&[]).unwrap()).is_empty());

    // 1. Single overlay `"GoogleService-Info.pli\u{17f}t": "prod.plist"` against dev plist on disk.
    let long_s_aliased = fs::symlink_metadata(app.join("GoogleService-Info.pli\u{17f}t")).is_ok();
    let long_s_prod = resolve_overlay_files(
        &BTreeMap::from([(
            "GoogleService-Info.pli\u{17f}t".to_string(),
            "prod.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let res = run_audit(&long_s_prod);
    if long_s_aliased {
        let audit = res.unwrap();
        assert_eq!(
            google_mismatches(&audit),
            vec![(
                String::new(),
                "com.acme.sample".to_string(),
                "com.acme.sample.dev".to_string(),
            )],
            "APFS U+017F alias must catch overlaid prod BUNDLE_ID instead of bypassing"
        );
    } else {
        let err = format!("{:#}", res.unwrap_err());
        assert!(
            err.contains("does not exist"),
            "case-sensitive volume must refuse missing U+017F destination: {err}"
        );
    }

    // 2. Single NFD overlay `"PlugIns/Cafe\u{0301}.appex/GoogleService-Info.plist": "ext_prod.plist"`
    // against NFC extension directory `PlugIns/Caf\u{00e9}.appex` containing dev plist on disk.
    let nfd_aliased =
        fs::symlink_metadata(app.join("PlugIns/Cafe\u{0301}.appex/GoogleService-Info.plist"))
            .is_ok();
    let nfd_prod = resolve_overlay_files(
        &BTreeMap::from([(
            "PlugIns/Cafe\u{0301}.appex/GoogleService-Info.plist".to_string(),
            "ext_prod.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let res = run_audit(&nfd_prod);
    if nfd_aliased {
        let audit = res.unwrap();
        assert_eq!(
            google_mismatches(&audit),
            vec![(
                "PlugIns/Caf\u{00e9}.appex".to_string(),
                "com.acme.sample.cafe".to_string(),
                "com.acme.sample.dev.cafe".to_string(),
            )],
            "normalization-insensitive volume must catch NFD-aliased extension prod BUNDLE_ID"
        );
    } else {
        let err = format!("{:#}", res.unwrap_err());
        assert!(
            err.contains("does not exist"),
            "normalization-sensitive volume must refuse missing NFD destination: {err}"
        );
    }

    // 3. Reverse direction: prod plists on disk, dev plists supplied via single alias overlays.
    fs::write(
        app.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        nfc_ext.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample.cafe", OLD_CLIENT),
    )
    .unwrap();
    let long_s_dev = resolve_overlay_files(
        &BTreeMap::from([(
            "GoogleService-Info.pli\u{17f}t".to_string(),
            "dev.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let res = run_audit(&long_s_dev);
    if long_s_aliased {
        let mismatches = google_mismatches(&res.unwrap());
        assert!(
            !mismatches.iter().any(|(p, _, _)| p.is_empty()),
            "U+017F dev overlay should clear root mismatch: {mismatches:?}"
        );
    } else {
        let err = format!("{:#}", res.unwrap_err());
        assert!(err.contains("does not exist"), "{err}");
    }

    let nfd_dev = resolve_overlay_files(
        &BTreeMap::from([(
            "PlugIns/Cafe\u{0301}.appex/GoogleService-Info.plist".to_string(),
            "ext_dev.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let res = run_audit(&nfd_dev);
    if nfd_aliased {
        let mismatches = google_mismatches(&res.unwrap());
        assert!(
            !mismatches
                .iter()
                .any(|(p, _, _)| p == "PlugIns/Caf\u{00e9}.appex"),
            "NFD dev overlay should clear extension mismatch: {mismatches:?}"
        );
    } else {
        let err = format!("{:#}", res.unwrap_err());
        assert!(err.contains("does not exist"), "{err}");
    }

    // 4. Duplicate on-disk alias pairs are also refused by `preview_compat_audit` on aliasing
    // volumes, matching the planned overlay pipeline.
    if long_s_aliased {
        let err = format!(
            "{:#}",
            run_audit(&[
                OverlayFile {
                    dest: "GoogleService-Info.plist".into(),
                    source: repo.join("dev.plist"),
                },
                OverlayFile {
                    dest: "GoogleService-Info.pli\u{17f}t".into(),
                    source: repo.join("prod.plist"),
                },
            ])
            .unwrap_err()
        );
        assert!(err.contains("same file on disk"), "{err}");
    }
    if nfd_aliased {
        let err = format!(
            "{:#}",
            run_audit(&[
                OverlayFile {
                    dest: "PlugIns/Caf\u{00e9}.appex/GoogleService-Info.plist".into(),
                    source: repo.join("ext_dev.plist"),
                },
                OverlayFile {
                    dest: "PlugIns/Cafe\u{0301}.appex/GoogleService-Info.plist".into(),
                    source: repo.join("ext_prod.plist"),
                },
            ])
            .unwrap_err()
        );
        assert!(err.contains("same file on disk"), "{err}");
    }

    // 5. Symlink confinement: a symlink destination inside the bundle fails closed in
    // `preview_compat_audit`, matching the planned overlay pipeline.
    symlink("GoogleService-Info.plist", app.join("Alias.plist")).unwrap();
    let symlink_overlay = resolve_overlay_files(
        &BTreeMap::from([("Alias.plist".to_string(), "dev.plist".to_string())]),
        &repo,
    )
    .unwrap();
    let err = format!("{:#}", run_audit(&symlink_overlay).unwrap_err());
    assert!(
        err.contains("goes through a symlink") && err.contains("(Alias.plist)"),
        "symlink destination must fail closed in preview_compat_audit: {err}"
    );

    // 6. Malformed GoogleService-Info.plist overlay source propagates an error instead of
    // silently returning None and clearing the prod BUNDLE_ID finding.
    let bad_google = resolve_overlay_files(
        &BTreeMap::from([(
            "GoogleService-Info.plist".to_string(),
            "corrupt.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let err = format!("{:#}", run_audit(&bad_google).unwrap_err());
    assert!(
        err.contains("property list"),
        "malformed GoogleService overlay must fail preview_compat_audit: {err}"
    );
}

fn leftover_overlay_temps(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(".xcloom-overlay-"))
        })
        .collect()
}

/// Non-duplicate validation failures on a later entry (malformed `GoogleService-Info.plist`,
/// invalid/missing/symlink/Mach-O source, or unreadable/non-regular `Info.plist` for URL scheme
/// sync) must fail before writing a single byte to the bundle and leave no staged temp files.
#[test]
fn non_duplicate_validation_errors_leave_zero_partial_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(repo.join("ok.plist"), b"<plist>new-a</plist>").unwrap();
    fs::write(repo.join("bad_google.plist"), b"not a valid plist").unwrap();
    fs::write(repo.join("macho.plist"), MACHO_HEAD).unwrap();
    symlink(repo.join("ok.plist"), repo.join("link.plist")).unwrap();
    fs::write(repo.join("good_google.plist"), google_plist(NEW_CLIENT)).unwrap();

    let watched = [
        app.join("Config/a.plist"),
        app.join("GoogleService-Info.plist"),
        app.join("Info.plist"),
    ];
    let before = snapshot(&watched);

    // 1. Entry #1 (`Config/a.plist`) is valid; entry #2 (`GoogleService-Info.plist`) passes
    // `resolve_overlay_files` (non-Mach-O regular file) but fails plist parsing in
    // `prepare_overlay_plan_entries`: zero bytes written to entry #1 and staged temp file cleaned up.
    let resolved = resolve_overlay_files(
        &BTreeMap::from([
            ("Config/a.plist".to_string(), "ok.plist".to_string()),
            (
                "GoogleService-Info.plist".to_string(),
                "bad_google.plist".to_string(),
            ),
        ]),
        &repo,
    )
    .unwrap();
    let err = apply_err(&app, &resolved);
    assert!(err.contains("property list"), "{err}");
    assert_eq!(
        snapshot(&watched),
        before,
        "entry #1 must not be written when entry #2 fails plist validation"
    );
    assert!(leftover_overlay_temps(&app).is_empty());
    assert!(leftover_overlay_temps(&app.join("Config")).is_empty());

    // 2. Entry #1 is valid; entry #2 fails source validation (missing, symlink, or Mach-O):
    // zero bytes written to entry #1 and staged temp file cleaned up.
    for (bad_source, why) in [
        (repo.join("absent.plist"), "is missing"),
        (repo.join("link.plist"), "regular file"),
        (repo.join("macho.plist"), "Mach-O"),
    ] {
        let err = apply_err(
            &app,
            &[
                OverlayFile {
                    dest: "Config/a.plist".into(),
                    source: repo.join("ok.plist"),
                },
                OverlayFile {
                    dest: "GoogleService-Info.plist".into(),
                    source: bad_source,
                },
            ],
        );
        assert!(err.contains(why), "{err}");
        assert_eq!(
            snapshot(&watched),
            before,
            "entry #1 must not be written when entry #2 source fails ({why})"
        );
        assert!(leftover_overlay_temps(&app).is_empty());
        assert!(leftover_overlay_temps(&app.join("Config")).is_empty());
    }

    // 3. Entry #1 (`Config/a.plist`) and entry #2 (`GoogleService-Info.plist`) are valid, but the
    // bundle's `Info.plist` is corrupt or a symlink so URL scheme sync fails: neither entry #1
    // nor `GoogleService-Info.plist` is written.
    let corrupt_dir = tmp.path().join("corrupt-info");
    let corrupt_app = sample_app(&corrupt_dir);
    fs::write(corrupt_app.join("Info.plist"), b"not a valid plist").unwrap();
    let corrupt_watched = [
        corrupt_app.join("Config/a.plist"),
        corrupt_app.join("GoogleService-Info.plist"),
        corrupt_app.join("Info.plist"),
    ];
    let corrupt_before = snapshot(&corrupt_watched);
    let err = apply_err(
        &corrupt_app,
        &[
            OverlayFile {
                dest: "Config/a.plist".into(),
                source: repo.join("ok.plist"),
            },
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("good_google.plist"),
            },
        ],
    );
    assert!(
        err.contains("parsing plist") && err.contains("Info.plist"),
        "{err}"
    );
    assert_eq!(
        snapshot(&corrupt_watched),
        corrupt_before,
        "neither file may be written when Info.plist cannot be parsed for scheme sync"
    );
    assert!(leftover_overlay_temps(&corrupt_app).is_empty());
    assert!(leftover_overlay_temps(&corrupt_app.join("Config")).is_empty());

    let symlink_dir = tmp.path().join("symlink-info");
    let symlink_app = sample_app(&symlink_dir);
    let real_info = symlink_dir.join("real-Info.plist");
    fs::rename(symlink_app.join("Info.plist"), &real_info).unwrap();
    symlink(&real_info, symlink_app.join("Info.plist")).unwrap();
    let symlink_watched = [
        symlink_app.join("Config/a.plist"),
        symlink_app.join("GoogleService-Info.plist"),
        real_info.clone(),
    ];
    let symlink_before = snapshot(&symlink_watched);
    let err = apply_err(
        &symlink_app,
        &[
            OverlayFile {
                dest: "Config/a.plist".into(),
                source: repo.join("ok.plist"),
            },
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("good_google.plist"),
            },
        ],
    );
    assert!(err.contains("URL scheme cannot be synced"), "{err}");
    assert_eq!(
        snapshot(&symlink_watched),
        symlink_before,
        "neither bundle files nor external Info.plist target may be modified when Info.plist is a symlink"
    );
    assert!(leftover_overlay_temps(&symlink_app).is_empty());
    assert!(leftover_overlay_temps(&symlink_app.join("Config")).is_empty());

    // Control: when both entries and Info.plist are valid, both files and the scheme are updated.
    let rep = apply_via_plan(
        &app,
        &[
            OverlayFile {
                dest: "Config/a.plist".into(),
                source: repo.join("ok.plist"),
            },
            OverlayFile {
                dest: "GoogleService-Info.plist".into(),
                source: repo.join("good_google.plist"),
            },
        ],
    )
    .unwrap();
    assert_eq!(rep.replaced, ["Config/a.plist", "GoogleService-Info.plist"]);
    assert_eq!(
        rep.url_scheme_syncs,
        [format!("Info.plist: {OLD_CLIENT} -> {NEW_CLIENT}")]
    );
    assert_eq!(
        fs::read(app.join("Config/a.plist")).unwrap(),
        b"<plist>new-a</plist>"
    );
    assert_eq!(
        fs::read(app.join("GoogleService-Info.plist")).unwrap(),
        google_plist(NEW_CLIENT)
    );
    assert!(leftover_overlay_temps(&app).is_empty());
    assert!(leftover_overlay_temps(&app.join("Config")).is_empty());
}

/// Replacing a bundle file that is hardlinked to a file outside the bundle must atomically rename
/// a staged sibling file over the bundle entry so the external hardlink target is never mutated,
/// while preserving the original file permissions.
#[test]
fn hardlinked_bundle_file_is_replaced_without_mutating_external_target() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let outside = tmp.path().join("external-shared.plist");
    fs::write(&outside, b"<plist>external-original</plist>").unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o640)).unwrap();

    let bundle_target = app.join("Config/a.plist");
    fs::remove_file(&bundle_target).unwrap();
    fs::hard_link(&outside, &bundle_target).unwrap();

    let src = tmp.path().join("overlay.plist");
    fs::write(&src, b"<plist>overlay-new</plist>").unwrap();

    let rep = apply_via_plan(&app, &overlay("Config/a.plist", &src)).unwrap();
    assert_eq!(rep.replaced, ["Config/a.plist"]);
    assert_eq!(
        fs::read(&bundle_target).unwrap(),
        b"<plist>overlay-new</plist>"
    );
    assert_eq!(
        fs::read(&outside).unwrap(),
        b"<plist>external-original</plist>",
        "external hardlink target must not be mutated when replacing bundle file"
    );
    assert_eq!(
        fs::symlink_metadata(&bundle_target)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640,
        "original file mode bits must be preserved across atomic replacement"
    );
    assert!(leftover_overlay_temps(&app.join("Config")).is_empty());
}

/// Two `GoogleService-Info.plist` overlays belonging to the same bundle (`GoogleService-Info.plist`
/// and `Config/GoogleService-Info.plist`) merge their `Info.plist` URL-scheme syncs without
/// clobbering one another, and `preview_compat_audit` inspects both in parity with
/// the planned overlay pipeline.
#[test]
fn two_google_overlays_in_one_bundle_merge_info_plist_syncs_and_audit_parity() {
    use crate::ota::compat_audit::{preview_compat_audit, CompatAuditInput, CompatFinding};
    use crate::ota::EntitlementsPolicy;

    const OLD_CLIENT_2: &str = "com.googleusercontent.apps.333-old-two";
    const NEW_CLIENT_2: &str = "com.googleusercontent.apps.444-new-two";

    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let mut url_type = Dictionary::new();
    url_type.insert(
        "CFBundleURLSchemes".into(),
        Value::Array(vec![
            Value::String(OLD_CLIENT.into()),
            Value::String(OLD_CLIENT_2.into()),
        ]),
    );
    fs::write(
        app.join("Info.plist"),
        plist_bytes(&[
            (
                "CFBundleIdentifier",
                Value::String("com.acme.sample".into()),
            ),
            (
                "CFBundleURLTypes",
                Value::Array(vec![Value::Dictionary(url_type)]),
            ),
        ]),
    )
    .unwrap();
    fs::write(
        app.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        app.join("Config/GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT_2),
    )
    .unwrap();

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("dev1.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT),
    )
    .unwrap();
    fs::write(
        repo.join("dev2.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT_2),
    )
    .unwrap();
    fs::write(
        repo.join("prod2.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT_2),
    )
    .unwrap();

    // Audit parity: a prod overlay on nested `Config/GoogleService-Info.plist` is caught even when
    // root `GoogleService-Info.plist` is replaced with a `.dev` plist.
    let mixed = resolve_overlay_files(
        &BTreeMap::from([
            (
                "GoogleService-Info.plist".to_string(),
                "dev1.plist".to_string(),
            ),
            (
                "Config/GoogleService-Info.plist".to_string(),
                "prod2.plist".to_string(),
            ),
        ]),
        &repo,
    )
    .unwrap();
    let mixed_audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &mixed,
        },
    )
    .unwrap();
    assert!(
        mixed_audit.bundles[0].findings.iter().any(|f| matches!(
            f,
            CompatFinding::GoogleServiceBundleIdMismatch {
                plist_bundle_id,
                signed_bundle_id,
            } if plist_bundle_id == "com.acme.sample" && signed_bundle_id == "com.acme.sample.dev"
        )),
        "nested Config/GoogleService-Info.plist prod overlay must be flagged: {:?}",
        mixed_audit.bundles[0].findings
    );

    // When both overlays carry `.dev` plists, audit clears both mismatches and both callbacks.
    let both_dev = resolve_overlay_files(
        &BTreeMap::from([
            (
                "GoogleService-Info.plist".to_string(),
                "dev1.plist".to_string(),
            ),
            (
                "Config/GoogleService-Info.plist".to_string(),
                "dev2.plist".to_string(),
            ),
        ]),
        &repo,
    )
    .unwrap();
    let clean_audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &both_dev,
        },
    )
    .unwrap();
    assert!(
        !clean_audit.bundles[0].findings.iter().any(|f| matches!(
            f,
            CompatFinding::GoogleServiceBundleIdMismatch { .. }
                | CompatFinding::ThirdPartyLoginCallback { .. }
        )),
        "both dev overlays must clear GoogleService and callback findings: {:?}",
        clean_audit.bundles[0].findings
    );

    // Planned overlay sync merges both scheme syncs into `Info.plist` without clobbering entry #1.
    let rep = apply_via_plan(&app, &both_dev).unwrap();
    assert_eq!(
        rep.replaced,
        [
            "Config/GoogleService-Info.plist",
            "GoogleService-Info.plist"
        ]
    );
    assert_eq!(
        rep.url_scheme_syncs,
        [
            format!("Info.plist: {OLD_CLIENT_2} -> {NEW_CLIENT_2}"),
            format!("Info.plist: {OLD_CLIENT} -> {NEW_CLIENT}"),
        ]
    );
    let (info, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    let schemes: Vec<&str> = info["CFBundleURLTypes"].as_array().unwrap()[0]
        .as_dictionary()
        .unwrap()["CFBundleURLSchemes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_string)
        .collect();
    assert_eq!(schemes, [NEW_CLIENT, NEW_CLIENT_2]);
}

/// An un-overlaid root `GoogleService-Info.plist` reached through an internal bundle symlink
/// (e.g. `GoogleService-Info.plist -> Firebase/Prod.plist`) must still be read and audited for
/// `GoogleServiceBundleIdMismatch`.
#[test]
fn symlinked_root_google_service_plist_is_still_audited_for_bundle_id() {
    use crate::ota::compat_audit::{preview_compat_audit, CompatAuditInput, CompatFinding};
    use crate::ota::EntitlementsPolicy;

    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    fs::create_dir_all(app.join("Firebase")).unwrap();
    fs::write(
        app.join("Firebase/Prod.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    fs::remove_file(app.join("GoogleService-Info.plist")).unwrap();
    symlink("Firebase/Prod.plist", app.join("GoogleService-Info.plist")).unwrap();

    let audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    assert!(
        audit.bundles[0].findings.iter().any(|f| matches!(
            f,
            CompatFinding::GoogleServiceBundleIdMismatch {
                plist_bundle_id,
                signed_bundle_id,
            } if plist_bundle_id == "com.acme.sample" && signed_bundle_id == "com.acme.sample.dev"
        )),
        "symlinked root GoogleService-Info.plist must still report BUNDLE_ID mismatch: {:?}",
        audit.bundles[0].findings
    );
}

/// Un-overlaid root `GoogleService-Info.plist` entries must NEVER call `sync_google_url_scheme`
/// during `preview_compat_audit`:
/// 1. With an overlaid nested `Config/GoogleService-Info.plist` alongside an un-overlaid root
///    `GoogleService-Info.plist`, the un-overlaid root must not clobber the synced scheme back to
///    the root's client ID (matching the planned overlay pipeline).
/// 2. With zero overlays and an `Info.plist` Google scheme differing from the un-overlaid root
///    plist's `REVERSED_CLIENT_ID`, `preview_compat_audit` must still report the shared
///    `ThirdPartyLoginCallback` instead of silently rewriting `dev_info`.
#[test]
fn unoverlaid_root_google_plist_does_not_rewrite_url_schemes_in_compat_audit() {
    use crate::ota::compat_audit::{preview_compat_audit, CompatAuditInput, CompatFinding};
    use crate::ota::EntitlementsPolicy;

    const OTHER_CLIENT: &str = "com.googleusercontent.apps.999-other";

    // Case (a): nested `Config/GoogleService-Info.plist` overlaid while root plist is un-overlaid.
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    fs::write(
        app.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", OLD_CLIENT),
    )
    .unwrap();
    fs::write(
        app.join("Config/GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample", OLD_CLIENT),
    )
    .unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::write(
        repo.join("nested_dev.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", NEW_CLIENT),
    )
    .unwrap();

    let nested_only = resolve_overlay_files(
        &BTreeMap::from([(
            "Config/GoogleService-Info.plist".to_string(),
            "nested_dev.plist".to_string(),
        )]),
        &repo,
    )
    .unwrap();
    let audit = preview_compat_audit(
        &app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &nested_only,
        },
    )
    .unwrap();
    assert!(
        !audit.bundles[0].findings.iter().any(|f| matches!(
            f,
            CompatFinding::GoogleServiceBundleIdMismatch { .. }
                | CompatFinding::ThirdPartyLoginCallback { .. }
        )),
        "un-overlaid root plist must not clobber nested overlay scheme sync: {:?}",
        audit.bundles[0].findings
    );

    // Parity check with planned overlay pipeline: Info.plist scheme moves to `NEW_CLIENT`.
    let rep = apply_via_plan(&app, &nested_only).unwrap();
    assert_eq!(
        rep.url_scheme_syncs,
        [format!("Info.plist: {OLD_CLIENT} -> {NEW_CLIENT}")]
    );
    let (info, _) = read_plist_preserving_format(&app.join("Info.plist")).unwrap();
    let schemes: Vec<&str> = info["CFBundleURLTypes"].as_array().unwrap()[0]
        .as_dictionary()
        .unwrap()["CFBundleURLSchemes"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_string)
        .collect();
    assert_eq!(schemes, [NEW_CLIENT]);

    // Case (b): zero overlays, Info.plist has `OLD_CLIENT` while un-overlaid root plist has a
    // different `REVERSED_CLIENT_ID` (`OTHER_CLIENT`). `Info.plist` is not rewritten, so the
    // shared `OLD_CLIENT` callback MUST still be reported.
    let zero_dir = tmp.path().join("zero-overlays");
    let zero_app = sample_app(&zero_dir);
    fs::write(
        zero_app.join("GoogleService-Info.plist"),
        google_plist_with_bundle_id("com.acme.sample.dev", OTHER_CLIENT),
    )
    .unwrap();
    let zero_audit = preview_compat_audit(
        &zero_app,
        &CompatAuditInput {
            bundle_id_suffix: ".dev",
            team_id: "TEAM112233",
            profiles: &[],
            policy: EntitlementsPolicy::Auto,
            overlay_files: &[],
        },
    )
    .unwrap();
    assert!(
        zero_audit.bundles[0].findings.iter().any(|f| matches!(
            f,
            CompatFinding::ThirdPartyLoginCallback { scheme, .. } if scheme == OLD_CLIENT
        )),
        "zero overlays must still report shared ThirdPartyLoginCallback for {OLD_CLIENT}: {:?}",
        zero_audit.bundles[0].findings
    );
}

#[test]
fn apply_planned_overlay_files_directly_rejects_macho_and_oversized_preloaded_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let app = sample_app(tmp.path());
    let app_canon = fs::canonicalize(&app).unwrap();
    let before = fs::read(app.join("Config/a.plist")).unwrap();

    // Direct Mach-O payload in `preloaded_bytes` must fail closed before writing.
    let macho_err = apply_planned_overlay_files(
        &app_canon,
        &[crate::ota::plan::PlannedOverlayCopy {
            source_path: tmp.path().join("inline.plist"),
            dest_rel: PathBuf::from("Config/a.plist"),
            dest_label: "Config/a.plist".into(),
            preloaded_bytes: Some(MACHO_HEAD.to_vec()),
        }],
    )
    .expect_err("Mach-O preloaded_bytes must fail closed");
    assert!(format!("{macho_err:#}").contains("Mach-O"), "{macho_err:#}");

    // Direct oversized (> 16 MiB) payload in `preloaded_bytes` must fail closed before writing.
    let oversized_err = apply_planned_overlay_files(
        &app_canon,
        &[crate::ota::plan::PlannedOverlayCopy {
            source_path: tmp.path().join("huge.plist"),
            dest_rel: PathBuf::from("Config/a.plist"),
            dest_label: "Config/a.plist".into(),
            preloaded_bytes: Some(vec![b'x'; MAX_OVERLAY_SOURCE_BYTES as usize + 1]),
        }],
    )
    .expect_err("oversized preloaded_bytes must fail closed");
    assert!(
        format!("{oversized_err:#}").contains("at most 16 MiB"),
        "{oversized_err:#}"
    );

    assert_eq!(fs::read(app.join("Config/a.plist")).unwrap(), before);
}
