use super::*;
use std::fs;

fn explicit_plan() -> AppSlimPlan {
    AppSlimPlan {
        mode: "default_policy".into(),
        requested: true,
        ..Default::default()
    }
}

/// Every tier, and each tier against every lower one.
#[test]
fn slim_plan_source_precedence_table() {
    let app = Path::new("/d/Demo.app");
    let xctest = Path::new("/d/DemoTests.xctest");
    let hot = Path::new("/repo/build/Hot.app");
    let dir = Path::new("/repo");
    struct Row {
        explicit: bool,
        bundles: Vec<&'static Path>,
        hot: Option<&'static Path>,
        hot_exists: bool,
        project: Option<&'static Path>,
        want: SlimPlanSource,
    }
    let bundle = |paths: &[&Path]| SlimPlanSource::AppBundle {
        paths: paths.iter().map(|p| p.to_path_buf()).collect(),
    };
    let hot_src = SlimPlanSource::HotSessionApp {
        app: hot.to_path_buf(),
    };
    let project = SlimPlanSource::ProjectDir {
        dir: dir.to_path_buf(),
    };
    let row = |explicit, bundles: Vec<&'static Path>, h, he, p, want| Row {
        explicit,
        bundles,
        hot: h,
        hot_exists: he,
        project: p,
        want,
    };
    let rows = vec![
        // Flags beat every other source.
        row(
            true,
            vec![app],
            Some(hot),
            true,
            Some(dir),
            SlimPlanSource::Flags,
        ),
        row(true, vec![], None, false, None, SlimPlanSource::Flags),
        // Built bundles beat the hot session and the project.
        row(
            false,
            vec![app, xctest],
            Some(hot),
            true,
            Some(dir),
            bundle(&[app, xctest]),
        ),
        row(false, vec![app], Some(hot), true, None, bundle(&[app])),
        row(
            false,
            vec![xctest],
            None,
            false,
            Some(dir),
            bundle(&[xctest]),
        ),
        // The hot session beats the project; a recorded app that is gone does not count.
        row(false, vec![], Some(hot), true, Some(dir), hot_src.clone()),
        row(false, vec![], Some(hot), true, None, hot_src),
        row(false, vec![], Some(hot), false, Some(dir), project.clone()),
        row(
            false,
            vec![],
            Some(hot),
            false,
            None,
            SlimPlanSource::Default,
        ),
        row(false, vec![], None, false, Some(dir), project),
        row(false, vec![], None, false, None, SlimPlanSource::Default),
    ];
    for r in rows {
        let inputs = SlimPlanInputs {
            explicit: r.explicit.then(|| Some(explicit_plan())),
            app_bundles: r.bundles,
            hot_session_app: r.hot,
            hot_session_app_exists: r.hot_exists,
            project_dir: r.project,
        };
        assert_eq!(slim_plan_source(&inputs), r.want, "{inputs:?}");
    }
}

fn minimal_app(dir: &Path, name: &str, extra_plist: &str) -> PathBuf {
    let app = dir.join(format!("{name}.app"));
    fs::create_dir_all(&app).unwrap();
    fs::write(
        app.join("Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.{name}</string>{extra_plist}
</dict></plist>"#
        ),
    )
    .unwrap();
    app
}

#[test]
fn resolve_slim_plan_analyzes_the_chosen_source_only() {
    let td = tempfile::tempdir().unwrap();
    // A project that uses CloudKit, and a built app of it that uses Live Activities only.
    let repo = td.path().join("Notes");
    fs::create_dir_all(repo.join("Sources")).unwrap();
    fs::write(
        repo.join("Package.swift"),
        "// swift-tools-version: 6.0\nlet package = Package(name: \"Notes\")\n",
    )
    .unwrap();
    fs::write(repo.join("Sources/Sync.swift"), "import CloudKit\n").unwrap();
    let app = minimal_app(
        td.path(),
        "Notes",
        "\n  <key>NSSupportsLiveActivities</key><true/>",
    );

    let bundle = resolve_slim_plan(SlimPlanInputs {
        app_bundles: vec![&app],
        project_dir: Some(&repo),
        ..Default::default()
    });
    assert!(bundle.warnings.is_empty(), "{:?}", bundle.warnings);
    let plan = bundle.plan.expect("the bundle is analyzed");
    assert_eq!(plan.mode, "app_bundle");
    assert!(!plan.requested, "a plan read from bundles is derived");
    let kept: Vec<&str> = plan.kept_categories.iter().map(|k| k.id.as_str()).collect();
    assert_eq!(kept, ["widgets"], "only the bundle's evidence counts");

    let project = resolve_slim_plan(SlimPlanInputs {
        project_dir: Some(&repo),
        ..Default::default()
    });
    let plan = project.plan.unwrap();
    assert_eq!(plan.mode, "project_dir");
    let kept: Vec<&str> = plan.kept_categories.iter().map(|k| k.id.as_str()).collect();
    for want in ["icloud", "store", "photos"] {
        assert!(kept.contains(&want), "{want} missing from {kept:?}");
    }
    assert!(plan.disabled_categories.iter().any(|c| c == "widgets"));

    // Flags hand back the plan they decided, unanalyzed; `--stock` has none.
    let flags = resolve_slim_plan(SlimPlanInputs {
        explicit: Some(Some(explicit_plan())),
        app_bundles: vec![&app],
        ..Default::default()
    });
    assert_eq!(
        (flags.source, flags.plan),
        (SlimPlanSource::Flags, Some(explicit_plan()))
    );
    let stock = resolve_slim_plan(SlimPlanInputs {
        explicit: Some(None),
        app_bundles: vec![&app],
        ..Default::default()
    });
    assert_eq!((stock.source, stock.plan), (SlimPlanSource::Flags, None));

    // Nothing to read is the default profile; an unreadable bundle is a warning, not a failure.
    let none = resolve_slim_plan(SlimPlanInputs::default());
    assert_eq!((none.source, none.plan), (SlimPlanSource::Default, None));
    let gone = td.path().join("Gone.app");
    let missing = resolve_slim_plan(SlimPlanInputs {
        app_bundles: vec![&gone],
        ..Default::default()
    });
    assert!(missing.plan.is_none());
    assert_eq!(missing.warnings.len(), 1, "{:?}", missing.warnings);

    // The source serializes as the `slim_source` commands report.
    let doc = serde_json::to_value(SlimPlanSource::AppBundle {
        paths: vec![PathBuf::from("/d/Demo.app")],
    })
    .unwrap();
    assert_eq!(doc["source"], "app_bundle");
    assert_eq!(doc["paths"][0], "/d/Demo.app");
}

#[test]
fn a_bundle_that_cannot_be_analyzed_falls_back_to_the_default_source() {
    let td = tempfile::tempdir().unwrap();
    let gone = td.path().join("Gone.app");
    let r = resolve_slim_plan(SlimPlanInputs {
        app_bundles: vec![&gone],
        ..Default::default()
    });
    // The plan in effect is the default profile, so the source says so; the warning names
    // what could not be read.
    assert_eq!((r.source, r.plan), (SlimPlanSource::Default, None));
    assert_eq!(r.warnings.len(), 1);
    assert!(r.warnings[0].contains("Gone.app"), "{:?}", r.warnings);
}
