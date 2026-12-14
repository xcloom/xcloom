use super::*;
use std::collections::BTreeMap;

fn issues_for(unsupported: &mut Vec<UnsupportedInput>) -> FileIssues<'_> {
    FileIssues {
        unsupported,
        target_name: "App",
        source_root: Path::new("/P"),
    }
}

#[test]
fn one_classification_for_every_phase() {
    let mut un = Vec::new();
    let mut f = TargetFiles::new(None);
    let mut add =
        |p: &str, phase| f.add_path(Path::new(p), None, phase, vec![], &mut issues_for(&mut un));
    for (p, phase) in [
        ("/P/A.swift", FilePhase::Sources),
        ("/P/S/Shader.metal", FilePhase::Folder),
        ("/P/S/Model.mlmodel", FilePhase::Folder),
        ("/P/S/Intents.intentdefinition", FilePhase::Folder),
        ("/P/S/Art.scnassets", FilePhase::Folder),
        ("/P/S/Sprites.spriteatlas", FilePhase::Folder),
        ("/P/S/AppIcon.icon", FilePhase::Folder),
        ("/P/S/Main.storyboard", FilePhase::Sources),
        ("/P/S/Hdr.h", FilePhase::Folder),
        ("/P/S/Notes.txt", FilePhase::Sources),
        ("/P/S/Data.json", FilePhase::Resources),
        ("/P/S/en.lproj/Help.html", FilePhase::Folder),
        ("/P/S/Template.swift", FilePhase::Resources),
        ("/P/S/Scene.rcproject", FilePhase::Folder),
        ("/P/S/Odd.xyz", FilePhase::Sources),
        ("/P/S/fast.s", FilePhase::Sources),
    ] {
        add(p, phase);
    }
    let paths = |v: &[PathBuf]| {
        v.iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        f.sources
            .iter()
            .map(|s| s.path.display().to_string())
            .collect::<Vec<_>>(),
        ["/P/A.swift", "/P/S/fast.s"]
    );
    assert_eq!(paths(&f.metal_sources), ["/P/S/Shader.metal"]);
    assert_eq!(paths(&f.ml_models), ["/P/S/Model.mlmodel"]);
    assert_eq!(
        paths(&f.intent_definitions),
        ["/P/S/Intents.intentdefinition"]
    );
    assert_eq!(paths(&f.scn_assets), ["/P/S/Art.scnassets"]);
    assert_eq!(paths(&f.sprite_atlases), ["/P/S/Sprites.spriteatlas"]);
    assert_eq!(paths(&f.icon_bundles), ["/P/S/AppIcon.icon"]);
    assert_eq!(paths(&f.interface_builder_files), ["/P/S/Main.storyboard"]);
    assert_eq!(
        f.header_dirs.iter().cloned().collect::<Vec<_>>(),
        [PathBuf::from("/P/S")]
    );
    assert_eq!(
        f.resources,
        [
            PbxResourceItem::BundleFile("/P/S/Data.json".into()),
            PbxResourceItem::LocalizedFile {
                lang: "en".into(),
                path: "/P/S/en.lproj/Help.html".into()
            },
            PbxResourceItem::BundleFile("/P/S/Template.swift".into()),
        ]
    );
    let cats: Vec<(&str, &str)> = un
        .iter()
        .map(|u| (u.category.as_str(), u.item.as_str()))
        .collect();
    assert!(cats.contains(&("compiled-resource", "S/Scene.rcproject")));
    assert!(cats.contains(&("unsupported-source", "S/Odd.xyz")));
    assert!(cats.contains(&("unsupported-source", "S/fast.s")));
    assert!(!cats.iter().any(|(_, i)| *i == "S/Notes.txt"));
    // explicitFileType wins over the extension.
    assert_eq!(
        classify_build_file(Path::new("/P/gen.inc"), Some("sourcecode.c.c")),
        BuildFileKind::Source(SourceLanguage::C)
    );
}

#[test]
fn excluded_files_record_nothing() {
    let settings: BTreeMap<String, String> = [(
        "EXCLUDED_SOURCE_FILE_NAMES".to_string(),
        "Legacy.rcproject *.metal".to_string(),
    )]
    .into_iter()
    .collect();
    let mut un = Vec::new();
    let mut f = TargetFiles::new(SourceFileFilter::from_settings(&settings).unwrap());
    for p in ["/P/Legacy.rcproject", "/P/Shader.metal", "/P/A.swift"] {
        f.add_path(
            Path::new(p),
            None,
            FilePhase::Folder,
            vec![],
            &mut issues_for(&mut un),
        );
    }
    assert!(un.is_empty(), "{un:?}");
    assert!(f.metal_sources.is_empty());
    assert_eq!(f.sources.len(), 1);
}
