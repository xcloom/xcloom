use super::*;

fn write(root: &Path, rel: &str, bytes: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}

/// A small iOS-shaped bundle: executable, Info.plist, a resource, a framework with a symlink.
fn sample_app(root: &Path) {
    write(
        root,
        "Info.plist",
        b"<plist>CFBundleExecutable Demo</plist>",
    );
    write(root, "Demo", b"exe-v1");
    write(root, "Assets.car", b"car-v1");
    write(root, "Frameworks/Kit.framework/Kit", b"kit-v1");
    write(
        root,
        "Frameworks/Kit.framework/Info.plist",
        b"<plist>kit</plist>",
    );
    write(
        root,
        "Base.lproj/Main.storyboardc/Info.plist",
        b"<plist>sb</plist>",
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink("Kit", root.join("Frameworks/Kit.framework/Current")).unwrap();
}

fn copy_tree(from: &Path, to: &Path) {
    for (rel, entry) in scan_bundle(from).unwrap() {
        let dst = to.join(&rel);
        match entry {
            Entry::Dir => fs::create_dir_all(&dst).unwrap(),
            Entry::File { .. } => {
                fs::create_dir_all(dst.parent().unwrap()).unwrap();
                fs::copy(from.join(&rel), &dst).unwrap();
            }
            Entry::Symlink(target) => {
                fs::create_dir_all(dst.parent().unwrap()).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, &dst).unwrap();
            }
        }
    }
}

fn plan(installed: &Path, built: &Path, ents_equal: bool) -> DeltaDecision {
    plan_delta(
        &scan_bundle(installed).unwrap(),
        &scan_bundle(built).unwrap(),
        Some(Path::new("Demo")),
        |_| ents_equal,
    )
}

#[test]
fn changed_and_removed_files_go_by_delta_and_the_result_matches_the_build() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("installed.app"), td.path().join("built.app"));
    sample_app(&installed);
    sample_app(&built);
    assert_eq!(
        plan(&installed, &built, true),
        DeltaDecision::Delta(DeltaPlan::default())
    );

    write(&built, "Demo", b"exe-v2-longer");
    write(&built, "Frameworks/Kit.framework/Kit", b"kit-v2");
    write(&built, "NewImage.png", b"png");
    write(&built, "Fonts/Brand.ttf", b"ttf");
    fs::remove_file(built.join("Assets.car")).unwrap();
    fs::remove_dir_all(built.join("Base.lproj/Main.storyboardc")).unwrap();
    write(&installed, "Stale/Old.nib", b"nib");

    let DeltaDecision::Delta(p) = plan(&installed, &built, true) else {
        panic!("expected a delta");
    };
    let rels = |v: &[PathBuf]| {
        v.iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        rels(&p.replace),
        vec![
            "Demo",
            "Fonts/Brand.ttf",
            "Frameworks/Kit.framework/Kit",
            "NewImage.png"
        ]
    );
    assert_eq!(rels(&p.create_dirs), vec!["Fonts"]);
    // Files first, then directories children before parents.
    assert_eq!(
        rels(&p.remove),
        vec![
            "Assets.car",
            "Base.lproj/Main.storyboardc/Info.plist",
            "Stale/Old.nib",
            "Base.lproj/Main.storyboardc",
            "Stale"
        ]
    );
    let bytes = apply_delta(&installed, &built, &p).unwrap();
    assert_eq!(bytes, (b"exe-v2-longer".len() + 6 + 3 + 3) as u64);
    assert_eq!(
        scan_bundle(&installed).unwrap(),
        scan_bundle(&built).unwrap()
    );
    // No temporaries are left behind.
    assert!(scan_bundle(&installed)
        .unwrap()
        .keys()
        .all(|k| !k.to_string_lossy().contains(".xcd-")));
}

#[test]
fn registration_changes_need_a_full_install() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("i.app"), td.path().join("b.app"));
    sample_app(&installed);
    sample_app(&built);

    write(
        &built,
        "Info.plist",
        b"<plist>CFBundleExecutable Demo; URL types</plist>",
    );
    assert_eq!(
        plan(&installed, &built, true),
        DeltaDecision::Full("Info.plist changed".into())
    );
    write(
        &built,
        "Info.plist",
        b"<plist>CFBundleExecutable Demo</plist>",
    );

    // A framework's Info.plist is not registered with the system: a delta is enough.
    write(
        &built,
        "Frameworks/Kit.framework/Info.plist",
        b"<plist>kit 2</plist>",
    );
    assert!(matches!(
        plan(&installed, &built, true),
        DeltaDecision::Delta(_)
    ));
    write(
        &built,
        "Frameworks/Kit.framework/Info.plist",
        b"<plist>kit</plist>",
    );
    // An extension's Info.plist is.
    write(
        &installed,
        "PlugIns/Share.appex/Info.plist",
        b"<plist>share</plist>",
    );
    write(
        &built,
        "PlugIns/Share.appex/Info.plist",
        b"<plist>share 2</plist>",
    );
    assert_eq!(
        plan(&installed, &built, true),
        DeltaDecision::Full("PlugIns/Share.appex/Info.plist changed".into())
    );
    fs::remove_dir_all(installed.join("PlugIns")).unwrap();
    fs::remove_dir_all(built.join("PlugIns")).unwrap();

    write(&built, "PlugIns/Widget.appex/Widget", b"w");
    assert_eq!(
        plan(&installed, &built, true),
        DeltaDecision::Full("extension PlugIns/Widget.appex added".into())
    );
    // Installed has an extension the build dropped.
    fs::remove_dir_all(built.join("PlugIns")).unwrap();
    write(&installed, "PlugIns/Old.appex/Old", b"o");
    assert_eq!(
        plan(&installed, &built, true),
        DeltaDecision::Full("extension PlugIns/Old.appex removed".into())
    );
    fs::remove_dir_all(installed.join("PlugIns")).unwrap();

    write(
        &built,
        "archived-expanded-entitlements.xcent",
        b"<plist>groups</plist>",
    );
    assert!(
        matches!(plan(&installed, &built, true), DeltaDecision::Full(r) if r.contains(".xcent"))
    );
}

#[test]
fn entitlements_are_checked_only_when_the_executable_changed() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("i.app"), td.path().join("b.app"));
    sample_app(&installed);
    sample_app(&built);
    write(&built, "Assets.car", b"car-v2");
    // Executable unchanged: the entitlements closure is not consulted.
    assert!(matches!(
        plan_delta(
            &scan_bundle(&installed).unwrap(),
            &scan_bundle(&built).unwrap(),
            Some(Path::new("Demo")),
            |_| panic!("must not read entitlements"),
        ),
        DeltaDecision::Delta(_)
    ));
    write(&built, "Demo", b"exe-v2");
    assert_eq!(
        plan(&installed, &built, false),
        DeltaDecision::Full("entitlements changed".into())
    );
    assert!(matches!(
        plan(&installed, &built, true),
        DeltaDecision::Delta(_)
    ));
}

#[test]
fn a_directory_that_became_a_file_needs_a_full_install() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("i.app"), td.path().join("b.app"));
    sample_app(&installed);
    sample_app(&built);
    write(&installed, "Data/a.json", b"{}");
    write(&built, "Data", b"flat");
    assert_eq!(
        plan(&installed, &built, true),
        DeltaDecision::Full("Data became a file".into())
    );
}

#[cfg(unix)]
#[test]
fn symlink_targets_are_compared_and_replaced() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("i.app"), td.path().join("b.app"));
    sample_app(&built);
    copy_tree(&built, &installed);
    fs::remove_file(built.join("Frameworks/Kit.framework/Current")).unwrap();
    std::os::unix::fs::symlink("Info.plist", built.join("Frameworks/Kit.framework/Current"))
        .unwrap();
    let DeltaDecision::Delta(p) = plan(&installed, &built, true) else {
        panic!("expected a delta");
    };
    assert_eq!(
        p.replace,
        vec![PathBuf::from("Frameworks/Kit.framework/Current")]
    );
    apply_delta(&installed, &built, &p).unwrap();
    assert_eq!(
        fs::read_link(installed.join("Frameworks/Kit.framework/Current")).unwrap(),
        PathBuf::from("Info.plist")
    );
}

#[test]
fn install_mode_serializes_as_delta_or_full() {
    assert_eq!(serde_json::to_value(InstallMode::Delta).unwrap(), "delta");
    assert_eq!(serde_json::to_value(InstallMode::Full).unwrap(), "full");
    assert_eq!(InstallMode::Full.as_str(), "full");
}

#[test]
fn an_unreadable_main_executable_name_means_a_full_install() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("i.app"), td.path().join("b.app"));
    sample_app(&installed);
    sample_app(&built);
    write(&built, "Assets.car", b"car-v2");
    assert_eq!(
        plan_delta(
            &scan_bundle(&installed).unwrap(),
            &scan_bundle(&built).unwrap(),
            None,
            |_| true,
        ),
        DeltaDecision::Full("CFBundleExecutable could not be read".into())
    );
}

#[test]
fn a_changed_extension_executable_has_its_entitlements_compared() {
    let td = tempfile::tempdir().unwrap();
    let (installed, built) = (td.path().join("i.app"), td.path().join("b.app"));
    sample_app(&installed);
    sample_app(&built);
    for root in [&installed, &built] {
        write(root, "PlugIns/Widget.appex/Info.plist", b"<plist>w</plist>");
        write(root, "PlugIns/Widget.appex/Widget", b"widget-v1");
    }
    write(&built, "PlugIns/Widget.appex/Widget", b"widget-v2");
    let mut asked = Vec::new();
    let decision = plan_delta(
        &scan_bundle(&installed).unwrap(),
        &scan_bundle(&built).unwrap(),
        Some(Path::new("Demo")),
        |b| {
            asked.push(b.to_path_buf());
            b != Path::new("PlugIns/Widget.appex")
        },
    );
    assert_eq!(asked, vec![PathBuf::from("PlugIns/Widget.appex")]);
    assert_eq!(
        decision,
        DeltaDecision::Full("entitlements of PlugIns/Widget.appex changed".into())
    );
    assert!(matches!(
        plan_delta(
            &scan_bundle(&installed).unwrap(),
            &scan_bundle(&built).unwrap(),
            Some(Path::new("Demo")),
            |_| true,
        ),
        DeltaDecision::Delta(p) if p.replace == vec![PathBuf::from("PlugIns/Widget.appex/Widget")]
    ));
}
