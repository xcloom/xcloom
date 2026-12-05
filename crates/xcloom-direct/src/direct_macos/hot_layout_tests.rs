use super::*;
use sha2::{Digest, Sha256};

#[test]
fn scrub_handles_raw_multiline_and_nested_interpolation_quotes() {
    let src = r###"
struct Card {
    var rawOne = #"hello " } var fake: Int"#
    var rawTwo = ##"has "# inside and } var fake2: Int"##
    var multi = """
        line with "quotes" and } var fake3: Int
        """
    var interp = "val: \(dict["a"] ?? #"fallback }"#)"
    var realProp: Int = 1
}
"###;
    let props = extract_nominal_stored_properties(src);
    let fields = props.get("Card").expect("Card fields");
    assert!(
        fields.iter().any(|f| f.contains("var realProp: Int")),
        "realProp missing after raw/multiline/interp strings: {fields:?}"
    );
    assert!(
        !fields.iter().any(|f| f.contains("fake")),
        "string contents leaked into stored properties: {fields:?}"
    );
}

#[test]
fn retains_abi_relevant_attributes_and_storage_modifiers() {
    let base = "struct V { var count: Int = 0 }";
    let with_state = "struct V { @State var count: Int = 0 }";
    let with_binding = "struct V { @Binding var count: Int }";
    let with_published = "final class M { @Published var x: Int = 0 }";
    let without_published = "final class M { var x: Int = 0 }";
    let obs_class = "@Observable final class Store { var name: String = \"\" }";
    let plain_class = "final class Store { var name: String = \"\" }";
    let obs_ignored =
        "@Observable final class Store { @ObservationIgnored var name: String = \"\" }";
    let model_class = "@Model final class Item { var name: String = \"\" }";
    let strong_ref = "final class Owner { var child: Child? }";
    let weak_ref = "final class Owner { weak var child: Child? }";
    let unowned_ref = "final class Owner { unowned var child: Child }";
    let lazy_prop = "final class Owner { lazy var child: Child? = nil }";

    assert_ne!(
        extract_nominal_stored_properties(base),
        extract_nominal_stored_properties(with_state)
    );
    assert_ne!(
        extract_nominal_stored_properties(with_state),
        extract_nominal_stored_properties(with_binding)
    );
    assert_ne!(
        extract_nominal_stored_properties(with_published),
        extract_nominal_stored_properties(without_published)
    );
    assert_ne!(
        extract_nominal_stored_properties(obs_class),
        extract_nominal_stored_properties(plain_class)
    );
    assert_ne!(
        extract_nominal_stored_properties(obs_class),
        extract_nominal_stored_properties(obs_ignored)
    );
    assert_ne!(
        extract_nominal_stored_properties(model_class),
        extract_nominal_stored_properties(plain_class)
    );
    assert_ne!(
        extract_nominal_stored_properties(strong_ref),
        extract_nominal_stored_properties(weak_ref)
    );
    assert_ne!(
        extract_nominal_stored_properties(strong_ref),
        extract_nominal_stored_properties(unowned_ref)
    );
    assert_ne!(
        extract_nominal_stored_properties(strong_ref),
        extract_nominal_stored_properties(lazy_prop)
    );
}

#[test]
fn classifies_unannotated_initializer_types_without_literal_false_positives() {
    let v1 = r#"
struct Settings {
    var title = "Hello"
    var count = 1
    var ratio = 1.5
    var enabled = false
    var accent = Color(red: 0.1, green: 0.2, blue: 0.3)
    var tags = ["alpha"]
    var scores = ["a": 1]
}
"#;
    let v2_same_types = r#"
struct Settings {
    var title = "World"
    var count = 42
    var ratio = 9.25
    var enabled = true
    var accent = Color(red: 0.9, green: 0.8, blue: 0.7)
    var tags = ["beta", "gamma"]
    var scores = ["z": 99]
}
"#;
    let v3_type_changed = r#"
struct Settings {
    var title = "World"
    var count = "one"
    var ratio = 9.25
    var enabled = true
    var accent = Color(red: 0.9, green: 0.8, blue: 0.7)
    var tags = ["beta", "gamma"]
    var scores = ["z": 99]
}
"#;
    let v4_float_changed = r#"
struct Settings {
    var title = "World"
    var count = 1.5
    var ratio = 9.25
    var enabled = true
    var accent = Color(red: 0.9, green: 0.8, blue: 0.7)
    var tags = ["beta", "gamma"]
    var scores = ["z": 99]
}
"#;
    assert_eq!(
        extract_nominal_stored_properties(v1),
        extract_nominal_stored_properties(v2_same_types),
        "literal value edits with identical inferred types must not trigger layout break"
    );
    assert_ne!(
        extract_nominal_stored_properties(v1),
        extract_nominal_stored_properties(v3_type_changed),
        "changing var count = 1 -> \"one\" must trigger layout break"
    );
    assert_ne!(
        extract_nominal_stored_properties(v1),
        extract_nominal_stored_properties(v4_float_changed),
        "changing var count = 1 -> 1.5 must trigger layout break"
    );
}

#[test]
fn direct_hot_target_entry_hot_ready_defaults_false_for_legacy_json() {
    let legacy_json = r#"{
            "target_name": "App",
            "module_name": "App",
            "triple": "arm64-apple-ios18.0-simulator",
            "platform": "ios-simulator",
            "min_os": "18.0",
            "is_appex": false,
            "swift_files_rel": [],
            "extra_generated_swift": [],
            "base_flags": [],
            "header_dirs": [],
            "bridging_header": null,
            "dep_swiftmodule_dirs": [],
            "dep_modulemaps": [],
            "app_bundle_path": "/tmp/App.app",
            "executable_path": "/tmp/App.app/App"
        }"#;
    let parsed: DirectHotTargetEntry = serde_json::from_str(legacy_json).unwrap();
    assert!(!parsed.hot_ready);
}

fn props(src: &str) -> HotPropsMap {
    extract_nominal_stored_properties(src)
}

#[test]
fn new_type_in_an_existing_file_is_new_not_a_layout_change() {
    let before = "struct Card { let title: String }\n";
    let after =
        "struct Card { let title: String }\nstruct Badge { let text: String; var count: Int }\n";
    let check = check_layouts(Some(&props(before)), &BTreeMap::new(), &props(after));
    assert!(check.changed.is_empty(), "{check:?}");
    assert_eq!(check.new_types.keys().collect::<Vec<_>>(), vec!["Badge"]);
    assert!(DirectHotIndex::changed_layout_types(&props(before), &props(after)).is_empty());
}

#[test]
fn existing_type_changes_and_moves_are_checked_target_wide() {
    let base = props("struct Card { let title: String }\nenum Mode { case a, b }\n");
    let mut by_file = BTreeMap::new();
    by_file.insert("A.swift".to_string(), base.clone());
    let entry = DirectHotTargetEntry {
        stored_props_by_file: by_file,
        ..Default::default()
    };
    let target = target_layouts(&entry);
    // Same file, field added.
    let grown =
        props("struct Card { let title: String; var subtitle: String }\nenum Mode { case a, b }\n");
    assert_eq!(
        check_layouts(Some(&base), &target, &grown).changed,
        vec!["Card"]
    );
    // Moved to another file unchanged: fine. Moved and changed: caught.
    let moved = props("enum Mode { case a, b }\n");
    assert!(check_layouts(None, &target, &moved).changed.is_empty());
    let moved_changed = props("enum Mode { case a, b, c }\n");
    assert_eq!(
        check_layouts(None, &target, &moved_changed).changed,
        vec!["Mode"]
    );
    // A type removed from the file is not a change for the running app.
    let removed = props("struct Card { let title: String }\n");
    assert!(check_layouts(Some(&base), &target, &removed)
        .changed
        .is_empty());
}

#[test]
fn protocol_requirements_are_witness_table_slots() {
    let v1 = "protocol Feed { var items: [String] { get }\n func reload() }\n";
    let same_body = "protocol Feed { var items: [String] { get }\n func reload() }\nextension Feed { func reload() { print(1) } }\n";
    let added = "protocol Feed { var items: [String] { get }\n func reload()\n func clear() }\n";
    let setter = "protocol Feed { var items: [String] { get set }\n func reload() }\n";
    let mutating = "protocol Feed { var items: [String] { get }\n mutating func reload() }\n";
    let assoc =
        "protocol Feed { associatedtype Item\n var items: [String] { get }\n func reload() }\n";
    assert!(DirectHotIndex::changed_layout_types(&props(v1), &props(same_body)).is_empty());
    for (label, edited) in [
        ("added", added),
        ("setter", setter),
        ("mutating", mutating),
        ("associatedtype", assoc),
    ] {
        assert_eq!(
            DirectHotIndex::changed_layout_types(&props(v1), &props(edited)),
            vec!["Feed"],
            "{label}"
        );
    }
}

#[test]
fn local_types_are_skipped_and_extension_types_are_named_after_the_extended_type() {
    let src = "struct Screen {\n let title: String\n func f() -> Int {\n  struct Scratch { var n: Int }\n  return Scratch(n: 1).n\n }\n}\nfunc free() { struct Loose { let a: Int } }\nextension Screen {\n struct Row { let id: Int }\n var computed: Int { 1 }\n}\n";
    let map = props(src);
    assert_eq!(
        map.keys().collect::<Vec<_>>(),
        vec!["Screen", "Screen.Row"],
        "{map:?}"
    );
    assert_eq!(map["Screen"], vec!["let title: String".to_string()]);
}

#[test]
fn comma_lists_give_one_signature_per_binding() {
    let map = props("struct Grid {\n var a: Int = 1, b: Int = 2\n let width, height: Double\n var c = 1, d = \"x\"\n}\n");
    assert_eq!(
        map["Grid"],
        vec![
            "var a: Int",
            "var b: Int",
            "let width: Double",
            "let height: Double",
            "var c :inferred(Int)",
            "var d :inferred(String)",
        ]
        .into_iter()
        .map(String::from)
        .collect::<Vec<_>>()
    );
    let added = props("struct Grid {\n var a: Int = 1, b: Int = 2, e: Int = 3\n let width, height: Double\n var c = 1, d = \"x\"\n}\n");
    assert_eq!(
        DirectHotIndex::changed_layout_types(&map, &added),
        vec!["Grid"]
    );
}

#[test]
fn types_only_additions_extend_the_baseline_and_keep_the_hash() {
    let mut by_file = BTreeMap::new();
    by_file.insert("A.swift".to_string(), props("struct Card { let a: Int }\n"));
    let mut hashes = BTreeMap::new();
    hashes.insert("A.swift".to_string(), "h0".to_string());
    let mut index = DirectHotIndex {
        targets: vec![DirectHotTargetEntry {
            target_name: "App".into(),
            platform: "ios-simulator".into(),
            swift_files_rel: vec!["A.swift".into()],
            file_hashes: hashes,
            stored_props_by_file: by_file,
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut new_types = props("struct Badge { let text: String }\n");
    new_types.insert("Card".into(), vec!["let a: Double".into()]);
    let add = HotIndexAddition {
        target_name: "App".into(),
        platform: "ios-simulator".into(),
        rel: "A.swift".into(),
        hash: String::new(),
        stored_props: new_types,
        types_only: true,
    };
    assert!(apply_index_additions(
        &mut index,
        std::slice::from_ref(&add)
    ));
    let t = &index.targets[0];
    assert_eq!(t.file_hashes["A.swift"], "h0");
    assert_eq!(t.swift_files_rel, vec!["A.swift".to_string()]);
    // Badge joins the baseline; Card keeps the layout the app was built with.
    assert_eq!(
        t.stored_props_by_file["A.swift"]["Badge"],
        vec!["let text: String".to_string()]
    );
    assert_eq!(
        t.stored_props_by_file["A.swift"]["Card"],
        vec!["let a: Int".to_string()]
    );
    assert!(
        !apply_index_additions(&mut index, &[add]),
        "applying twice changes nothing"
    );
    // Old indexes without the field read as whole-file additions.
    let old: HotIndexAddition = serde_json::from_str(
            r#"{"target_name":"App","platform":"ios-simulator","rel":"B.swift","hash":"h","stored_props":{}}"#,
        )
        .unwrap();
    assert!(!old.types_only);
}

/// Writes a one-file hot index for `before`, then edits the file to `after`.
fn index_with_edit(
    before: &str,
    after: &str,
    testable: bool,
) -> (tempfile::TempDir, DirectHotPatchOptions) {
    let td = tempfile::tempdir().unwrap();
    let src_root = td.path().join("repo");
    let work_dir = td.path().join("work");
    fs::create_dir_all(src_root.join("Sources")).unwrap();
    fs::create_dir_all(&work_dir).unwrap();
    let rel = "Sources/File.swift".to_string();
    let abs = src_root.join(&rel);
    fs::write(&abs, before).unwrap();
    let mut file_hashes = BTreeMap::new();
    file_hashes.insert(rel.clone(), hex::encode(Sha256::digest(before.as_bytes())));
    let mut stored_props_by_file = BTreeMap::new();
    stored_props_by_file.insert(rel.clone(), props(before));
    let idx = DirectHotIndex {
        version: 1,
        source_root: src_root.clone(),
        developer_dir: td.path().join("Dev"),
        sdk_path: td.path().join("SDK"),
        sdk_version: "18.0".into(),
        default_platform: "ios-simulator".into(),
        shared_module_cache: work_dir.join("mc"),
        targets: vec![DirectHotTargetEntry {
            target_name: "Demo".into(),
            module_name: "Demo".into(),
            triple: "arm64-apple-ios18.0-simulator".into(),
            platform: "ios-simulator".into(),
            min_os: "18.0".into(),
            enable_testability: testable,
            swift_files_rel: vec![rel.clone()],
            file_hashes,
            stored_props_by_file,
            ..DirectHotTargetEntry::default()
        }],
    };
    fs::write(
        work_dir.join("hot-index.json"),
        serde_json::to_string_pretty(&idx).unwrap(),
    )
    .unwrap();
    fs::write(&abs, after).unwrap();
    let opts = DirectHotPatchOptions {
        run: Default::default(),
        work_dir,
        file_path: PathBuf::new(),
        scheme_or_target: None,
        platform: None,
        out_dylib: None,
        developer_dir: None,
        team_id: String::new(),
        signing_material: SigningMaterial::AdHoc,
    };
    (td, opts)
}

#[test]
fn build_direct_hot_dylib_lets_a_new_struct_through_and_stops_a_grown_one() {
    let before = "struct Card { let title: String }\n";
    // A new struct in the edited file passes the layout guard. The target is untestable, so
    // the next check stops it with a structured rebuild naming testability, not layout.
    let (_td, opts) = index_with_edit(
        before,
        "struct Card { let title: String }\nstruct Badge { let text: String }\n",
        false,
    );
    let res = build_direct_hot_dylib(&opts).expect("structured result, not an error");
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(reason.starts_with("XCLOOM-HOT-TESTABILITY"), "{reason}");

    let (_td, opts) = index_with_edit(
        before,
        "struct Card { let title: String; var n: Int }\n",
        true,
    );
    let res = build_direct_hot_dylib(&opts).unwrap();
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(
        reason.contains("layout changed") && reason.ends_with(": Card"),
        "{reason}"
    );
}

#[test]
fn backticked_property_names_are_recorded_and_their_changes_caught() {
    let before = props("struct Card {\n    let `default`: Int = 1\n    var `class`: String\n}\n");
    assert_eq!(
        before["Card"],
        vec![
            "let `default`: Int".to_string(),
            "var `class`: String".to_string()
        ]
    );
    let retyped =
        props("struct Card {\n    let `default`: String = \"\"\n    var `class`: String\n}\n");
    assert_eq!(
        DirectHotIndex::changed_layout_types(&before, &retyped),
        vec!["Card"]
    );
    let unchanged =
        props("struct Card {\n    let `default`: Int = 2\n    var `class`: String\n}\n");
    assert!(DirectHotIndex::changed_layout_types(&before, &unchanged).is_empty());
}

#[test]
fn types_in_an_extension_of_a_nested_type_take_its_full_name() {
    let map = props("extension Outer.Inner {\n    struct Row { let id: Int }\n}\n");
    assert_eq!(map.keys().collect::<Vec<_>>(), vec!["Outer.Inner.Row"]);
}

#[test]
fn operator_requirements_do_not_swallow_the_next_declaration() {
    let v1 = props("protocol Vec2 {\n    static func << (lhs: Self, rhs: Int) -> Self\n    func length() -> Double\n}\n");
    assert_eq!(v1["Vec2"].len(), 2, "{v1:?}");
    let v2 = props("protocol Vec2 {\n    static func << (lhs: Self, rhs: Int) -> Self\n    func length() -> Double\n    func normalized() -> Self\n}\n");
    assert_eq!(DirectHotIndex::changed_layout_types(&v1, &v2), vec!["Vec2"]);
    // A generic list still groups its commas.
    let g = props("struct Box {\n    var a: Dictionary<String, Int> = [:], b: Int = 1\n}\n");
    assert_eq!(
        g["Box"],
        vec![
            "var a: Dictionary<String, Int>".to_string(),
            "var b: Int".to_string()
        ]
    );
}

#[test]
fn an_index_from_an_older_layout_extractor_asks_for_one_rebuild() {
    let before = "struct Card { let title: String }\n";
    let (_td, opts) = index_with_edit(
        before,
        "struct Card { let title: String }\nstruct Badge { let n: Int }\n",
        true,
    );
    let index_path = opts.work_dir.join("hot-index.json");
    let mut raw: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&index_path).unwrap()).unwrap();
    raw["targets"][0]
        .as_object_mut()
        .unwrap()
        .remove("layout_version");
    fs::write(&index_path, serde_json::to_string(&raw).unwrap()).unwrap();
    let res = build_direct_hot_dylib(&opts).unwrap();
    assert!(res.requires_full_rebuild);
    let reason = res.rebuild_reason.unwrap_or_default();
    assert!(reason.contains("layout extractor v3"), "{reason}");
}

#[test]
fn a_build_stamps_an_unchanged_hot_index_with_the_current_time() {
    let td = tempfile::tempdir().unwrap();
    let path = td.path().join("hot-index.json");
    let idx = DirectHotIndex::default();
    save_hot_index_for_build(&path, &idx).unwrap();
    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(old)
        .unwrap();
    // A patch-time save of the same index leaves it alone; a build stamps it.
    save_hot_index_if_changed(&path, &idx).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), old);
    save_hot_index_for_build(&path, &idx).unwrap();
    assert!(fs::metadata(&path).unwrap().modified().unwrap() > old);
}
