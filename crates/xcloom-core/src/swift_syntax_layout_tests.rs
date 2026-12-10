use super::*;

fn type_skeletons(src: &str) -> BTreeMap<String, Vec<String>> {
    extract_swift_branch_safety_surface(src)
        .expect("valid Swift CST")
        .type_layout_skeletons
}

#[test]
fn cst_layout_handles_raw_multiline_interpolated_strings_and_bare_slash_regex() {
    let src = r###"
struct Card {
    var rawOne = #"hello " } var fake: Int"#
    var rawTwo = ##"has "# inside and } var fake2: Int"##
    var multi = """
        line with "quotes" and } var fake3: Int
        """
    var interp = "val: \(dict["a"] ?? #"fallback }"#)"
    var pattern = /\"([^\"]*)\" } var fake4: Int/
    var realProp: Int = 1
}
"###;
    let skel = type_skeletons(src);
    let fields: Vec<&String> = skel["Card"]
        .iter()
        .filter(|f| !f.starts_with("type-header "))
        .collect();
    assert_eq!(
        fields.len(),
        6,
        "expected exact 6 real stored properties (no fake properties parsed out of literals): {fields:?}"
    );
    assert!(
        fields.iter().any(|f| *f == "var realProp : Int"),
        "realProp missing after raw/multiline/interp/regex literals: {fields:?}"
    );
    assert!(
        !fields
            .iter()
            .any(|f| f.starts_with("var fake") || f.starts_with("let fake")),
        "string/regex contents parsed as separate stored properties: {fields:?}"
    );
}

#[test]
fn cst_layout_retains_abi_relevant_attributes_and_storage_modifiers() {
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

    for (label, a, b) in [
        ("state", base, with_state),
        ("binding", with_state, with_binding),
        ("published", with_published, without_published),
        ("observable", obs_class, plain_class),
        ("obs_ignored", obs_class, obs_ignored),
        ("model", model_class, plain_class),
        ("weak", strong_ref, weak_ref),
        ("unowned", strong_ref, unowned_ref),
        ("lazy", strong_ref, lazy_prop),
    ] {
        assert_ne!(
            type_skeletons(a),
            type_skeletons(b),
            "attribute/storage change `{label}` must change layout skeleton"
        );
    }
}

#[test]
fn cst_layout_skips_concrete_defaults_and_fails_closed_on_unannotated_initializers() {
    let concrete_a = "struct S { var title: String = \"A\"\n var count: Int = 1\n var dict: Dictionary<String, Int> = [:]\n }\n";
    let concrete_b = "struct S { var title: String = \"B\"\n var count: Int = 42\n var dict: Dictionary<String, Int> = [\"k\": 9]\n }\n";
    assert_eq!(type_skeletons(concrete_a), type_skeletons(concrete_b));

    // Unannotated plain scalar literals normalize by literal kind so value edits stay hot while
    // type changes (`1` -> `"one"`, `1` -> `1.5`, `1` -> `true`) still fail closed.
    let unann_int_1 = "struct S { var count = 1 }\n";
    let unann_int_5 = "struct S { var count = 5 }\n";
    let unann_str_a = "struct S { var title = \"Hello\" }\n";
    let unann_str_b = "struct S { var title = \"World\" }\n";
    let unann_str_count = "struct S { var count = \"one\" }\n";
    let unann_float = "struct S { var count = 1.5 }\n";
    let unann_bool = "struct S { var count = true }\n";
    assert_eq!(type_skeletons(unann_int_1), type_skeletons(unann_int_5));
    assert_eq!(type_skeletons(unann_str_a), type_skeletons(unann_str_b));
    assert_ne!(type_skeletons(unann_int_1), type_skeletons(unann_str_count));
    assert_ne!(type_skeletons(unann_int_1), type_skeletons(unann_float));
    assert_ne!(type_skeletons(unann_int_1), type_skeletons(unann_bool));
}

#[test]
fn cst_layout_handles_new_types_protocols_operators_and_comma_lists() {
    let before = type_skeletons("struct Card { let title: String }\n");
    let with_new = type_skeletons(
        "struct Card { let title: String }\nstruct Badge { let text: String; var count: Int }\n",
    );
    assert!(changed_swift_type_skeletons(&before, &with_new).is_empty());

    let p1 = type_skeletons("protocol Feed { var items: [String] { get }\n func reload() }\n");
    let p_same = type_skeletons(
        "protocol Feed { var items: [String] { get }\n func reload() }\nextension Feed { func reload() { print(1) } }\n",
    );
    assert!(changed_swift_type_skeletons(&p1, &p_same).is_empty());
    for (label, edited) in [
        (
            "added",
            "protocol Feed { var items: [String] { get }\n func reload()\n func clear() }\n",
        ),
        (
            "setter",
            "protocol Feed { var items: [String] { get set }\n func reload() }\n",
        ),
        (
            "mutating",
            "protocol Feed { var items: [String] { get }\n mutating func reload() }\n",
        ),
        (
            "associatedtype",
            "protocol Feed { associatedtype Item\n var items: [String] { get }\n func reload() }\n",
        ),
        (
            "inheritance",
            "protocol Feed: Equatable { var items: [String] { get }\n func reload() }\n",
        ),
    ] {
        assert_eq!(
            changed_swift_type_skeletons(&p1, &type_skeletons(edited)),
            vec!["Feed"],
            "{label}"
        );
    }

    let op1 = type_skeletons(
        "protocol Vec2 {\n    static func << (lhs: Self, rhs: Int) -> Self\n    func length() -> Double\n}\n",
    );
    let op2 = type_skeletons(
        "protocol Vec2 {\n    static func << (lhs: Self, rhs: Int) -> Self\n    func length() -> Double\n    func normalized() -> Self\n}\n",
    );
    assert_eq!(changed_swift_type_skeletons(&op1, &op2), vec!["Vec2"]);

    let grid_a = type_skeletons(
        "struct Grid {\n var a: Int = 1, b: Int = 2\n let width, height: Double\n}\n",
    );
    let grid_b = type_skeletons(
        "struct Grid {\n var a: Int = 9, b: Int = 8\n let width, height: Double\n}\n",
    );
    let grid_c = type_skeletons(
        "struct Grid {\n var a: Int = 1, b: Int = 2\n let width, height: CGFloat\n}\n",
    );
    assert_eq!(grid_a, grid_b);
    assert_eq!(changed_swift_type_skeletons(&grid_a, &grid_c), vec!["Grid"]);
}

#[test]
fn cst_layout_skips_local_types_names_extension_types_and_preserves_backticks() {
    let src = "struct Screen {\n let title: String\n func f() -> Int {\n  struct Scratch { var n: Int }\n  return Scratch(n: 1).n\n }\n}\nfunc free() { struct Loose { let a: Int } }\nextension Screen {\n struct Row { let id: Int }\n var computed: Int { 1 }\n}\nextension Outer.Inner {\n struct Leaf { let id: Int }\n}\n";
    let map = type_skeletons(src);
    assert_eq!(
        map.keys().collect::<Vec<_>>(),
        vec!["Outer.Inner.Leaf", "Screen", "Screen.Row"],
        "{map:?}"
    );
    assert_eq!(
        map["Screen"],
        vec![
            "type-header struct Screen".to_string(),
            "let title : String".to_string()
        ]
    );

    let bt1 =
        type_skeletons("struct Card {\n    let `default`: Int = 1\n    var `class`: String\n}\n");
    let bt2 = type_skeletons(
        "struct Card {\n    let `default`: String = \"\"\n    var `class`: String\n}\n",
    );
    assert_eq!(changed_swift_type_skeletons(&bt1, &bt2), vec!["Card"]);
}

#[test]
fn cst_layout_catches_enum_cases_indirect_and_non_final_class_vtables() {
    let enum_v1 = "enum Route { case home\n case detail(id: Int)\n var title: String { \"a\" } }\n";
    let enum_v2 = "enum Route { case home\n case detail(id: Int)\n var title: String { \"b\" } }\n";
    let enum_v3 = "enum Route { case detail(id: Int)\n case home\n var title: String { \"a\" } }\n";
    assert_eq!(type_skeletons(enum_v1), type_skeletons(enum_v2));
    assert_ne!(type_skeletons(enum_v1), type_skeletons(enum_v3));

    // `indirect enum` and `indirect case` changes must be detected.
    let plain_enum = "enum Expr { case leaf(Int) }\n";
    let ind_enum = "indirect enum Expr { case leaf(Int) }\n";
    let ind_case = "enum Expr { indirect case leaf(Int) }\n";
    assert_ne!(type_skeletons(plain_enum), type_skeletons(ind_enum));
    assert_ne!(type_skeletons(plain_enum), type_skeletons(ind_case));
    assert_ne!(
        extract_swift_branch_safety_surface(plain_enum)
            .unwrap()
            .declaration_skeleton,
        extract_swift_branch_safety_surface(ind_enum)
            .unwrap()
            .declaration_skeleton
    );

    // `@objc enum` raw-value changes must be detected.
    let objc1 = "@objc enum Status: Int { case idle = 1\n case active = 2 }\n";
    let objc2 = "@objc enum Status: Int { case idle = 1\n case active = 99 }\n";
    assert_ne!(type_skeletons(objc1), type_skeletons(objc2));

    let cls_v1 = "class VM { var s: Int = 0\n func a() -> Int { 1 }\n func b() { s = 0 } }\n";
    let cls_v2 = "class VM { var s: Int = 9\n func a() -> Int { 2 }\n func b() { s = 1 } }\n";
    let cls_v3 =
        "class VM { var s: Int = 0\n func a() -> Int { 1 }\n func b() { s = 0 }\n func c() {} }\n";
    let cls_v4 = "class VM { var s: Int = 0\n func b() { s = 0 }\n func a() -> Int { 1 } }\n";
    assert_eq!(type_skeletons(cls_v1), type_skeletons(cls_v2));
    assert_ne!(type_skeletons(cls_v1), type_skeletons(cls_v3));
    assert_ne!(type_skeletons(cls_v1), type_skeletons(cls_v4));

    let final_v1 = "final class Leaf { func a() {} }\n";
    let final_v2 = "final class Leaf {\n func a() {}\n func b() {}\n}\n";
    assert_eq!(type_skeletons(final_v1), type_skeletons(final_v2));
}

#[test]
fn cst_branch_safety_surface_handles_opaque_position_closures_macros_deinit_and_directives() {
    // 1. Fail closed on syntax errors and unbalanced `#if`/`#endif`.
    assert!(extract_swift_branch_safety_surface("struct Broken { var x: Int\n").is_err());
    assert!(extract_swift_branch_safety_surface("struct S { var s = \"unterminated\n}").is_err());
    assert!(extract_swift_branch_safety_surface("#if DEBUG\nstruct S {}\n").is_err());
    assert!(extract_swift_branch_safety_surface("struct S {}\n#endif\n").is_err());
    assert!(extract_swift_branch_safety_surface("#else\nstruct S {}\n#endif\n").is_err());

    // 2. Parameter-position `some` (`func row(_ c: some View)`) is NOT an opaque return body!
    let param_some_a = "func row(_ c: some View) -> Int { return 1 }\n";
    let param_some_b = "func row(_ c: some View) -> Int { return 2 }\n";
    let sa = extract_swift_branch_safety_surface(param_some_a).unwrap();
    let sb = extract_swift_branch_safety_surface(param_some_b).unwrap();
    assert_eq!(sa.declaration_skeleton, sb.declaration_skeleton);
    assert!(
        sa.body_sensitive_fragments.is_empty() && sb.body_sensitive_fragments.is_empty(),
        "parameter-position `some` must not be classified as opaque return body: {sa:?}"
    );

    // 3. Return-position `some` IS captured as an opaque body, and body-local types are captured.
    let base = "import SwiftUI\nstruct Home: View {\n let title: String\n let f: (Int) -> String = { n in \"\\(n)\" }\n var body: some View { Text(title) }\n func sub() -> String { \"v1\" }\n}\n";
    let body_only = "import SwiftUI\nstruct Home: View {\n let title: String\n let f: (Int) -> String = { n in \"c=\\(n)\" }\n var body: some View { Text(title) }\n func sub() -> String { \"v2\" }\n}\n";
    let opaque_edit = base.replace("Text(title)", "VStack { Text(title) }");
    let s_base = extract_swift_branch_safety_surface(base).unwrap();
    let s_body = extract_swift_branch_safety_surface(body_only).unwrap();
    let s_opaque = extract_swift_branch_safety_surface(&opaque_edit).unwrap();
    assert_eq!(s_base.declaration_skeleton, s_body.declaration_skeleton);
    assert_eq!(
        s_base.body_sensitive_fragments,
        s_body.body_sensitive_fragments
    );
    assert_ne!(
        s_base.body_sensitive_fragments,
        s_opaque.body_sensitive_fragments
    );

    // 4. Opaque `some` and unannotated property closure initializers keep closure body verbatim.
    let op_clo_a = "struct S { static let v: some Equatable = { 1 }() }\n";
    let op_clo_b = "struct S { static let v: some Equatable = { \"x\" }() }\n";
    assert_ne!(
        extract_swift_branch_safety_surface(op_clo_a).unwrap(),
        extract_swift_branch_safety_surface(op_clo_b).unwrap()
    );
    let unann_clo_a = "struct S { static var box = { 1 }() }\n";
    let unann_clo_b = "struct S { static var box = { \"x\" }() }\n";
    assert_ne!(
        extract_swift_branch_safety_surface(unann_clo_a)
            .unwrap()
            .declaration_skeleton,
        extract_swift_branch_safety_surface(unann_clo_b)
            .unwrap()
            .declaration_skeleton
    );

    // 5. `@inlinable`, `@_transparent`, `@_alwaysEmitIntoClient`, `@inline(__always)`, unknown
    //    attached macros, `isolated deinit`, and `#if` inside `computed_property` are preserved.
    for (label, a, b) in [
        (
            "@inlinable",
            "@inlinable public func f() -> Int { 1 }",
            "@inlinable public func f() -> Int { 2 }",
        ),
        (
            "@_transparent",
            "@_transparent func f() -> Int { 1 }",
            "@_transparent func f() -> Int { 2 }",
        ),
        (
            "@_alwaysEmitIntoClient",
            "@_alwaysEmitIntoClient func f() -> Int { 1 }",
            "@_alwaysEmitIntoClient func f() -> Int { 2 }",
        ),
        (
            "@inline(__always)",
            "@inline(__always) func f() -> Int { 1 }",
            "@inline(__always) func f() -> Int { 2 }",
        ),
        (
            "@MyCustomMacro",
            "@MyCustomMacro func f() -> Int { 1 }",
            "@MyCustomMacro func f() -> Int { 2 }",
        ),
        (
            "isolated deinit",
            "actor A { deinit {} }",
            "actor A { isolated deinit {} }",
        ),
        (
            "computed #if",
            "struct S { var x: Int {\n#if DEBUG\nget { 1 }\n#else\nget { 2 }\n#endif\n} }",
            "struct S { var x: Int {\n#if DEBUG\nget { 1 }\nset {}\n#else\nget { 2 }\n#endif\n} }",
        ),
    ] {
        assert_ne!(
            extract_swift_branch_safety_surface(a)
                .unwrap()
                .declaration_skeleton,
            extract_swift_branch_safety_surface(b)
                .unwrap()
                .declaration_skeleton,
            "skeleton must preserve `{label}`"
        );
    }

    // 6. `@inline(never)` is NOT an inlinable body attr, so body edits keep skeleton equal.
    assert_eq!(
        extract_swift_branch_safety_surface("@inline(never) func f() -> Int { 1 }")
            .unwrap()
            .declaration_skeleton,
        extract_swift_branch_safety_surface("@inline(never) func f() -> Int { 2 }")
            .unwrap()
            .declaration_skeleton
    );

    // 7. Body-local nominal types are captured.
    let local_a = "func load() -> Int { struct Row { var id: Int }; return Row(id: 1).id }\n";
    let local_b =
        "func load() -> Int { struct Row { var id: Int; var name: String = \"\" }; return Row(id: 1).id }\n";
    assert_ne!(
        extract_swift_branch_safety_surface(local_a)
            .unwrap()
            .body_sensitive_fragments,
        extract_swift_branch_safety_surface(local_b)
            .unwrap()
            .body_sensitive_fragments
    );
}

#[test]
fn cst_appex_entry_point_handles_regex_comments_strings_and_fails_closed() {
    assert!(!swift_source_has_appex_entry_point(
        "// WidgetBundle\nlet s = \"WidgetBundle ActivityConfiguration\"\nlet r = /foo bar/\n"
    )
    .unwrap());
    assert!(swift_source_has_appex_entry_point(
        "let r = /foo bar/\nstruct MyWidgets: WidgetBundle { var body: some Widget { EmptyWidget() } }\n"
    )
    .unwrap());
    assert!(swift_source_has_appex_entry_point(
        "@main struct LiveAct: Widget { var body: some WidgetConfiguration { ActivityConfiguration(for: A.self) { _ in EmptyView() } } }\n"
    )
    .unwrap());
    assert!(swift_source_has_appex_entry_point("struct Broken { var x: Int").is_err());
    // Bare-slash regex syntax that tree-sitter-swift cannot parse cleanly must fail closed (`Err`).
    assert!(swift_source_has_appex_entry_point("let r = /foo\\/bar/\n").is_err());
}

#[test]
fn cst_hardening_covers_vtable_headers_cond_stack_closures_swiftui_body_if_and_depth_cap() {
    // 1. Everyday SwiftUI edits: `#if` inside `var body: some View` is a computed getter (NOT stored).
    let view_a = "import SwiftUI\nstruct V: View {\n    @State private var count = 0\n    var title = \"Hello\"\n    var body: some View {\n#if os(iOS)\n        Text(\"a\")\n#else\n        Text(\"b\")\n#endif\n    }\n}\n";
    let view_b = "import SwiftUI\nstruct V: View {\n    @State private var count = 5\n    var title = \"World\"\n    var body: some View {\n#if os(iOS)\n        Text(\"c\")\n#else\n        Text(\"d\")\n#endif\n    }\n}\n";
    assert_eq!(
        type_skeletons(view_a),
        type_skeletons(view_b),
        "scalar literal defaults and `#if` inside `var body: some View` must not trigger stored layout diffs"
    );

    // 2. Non-final class vtable members: designated `init`, computed `var`, `class func`/`class var`,
    //    and `private`/`fileprivate` non-final methods are tracked; `convenience init` is excluded.
    let cls_base = "class Base {\n    var x: Int = 0\n    init(x: Int) { self.x = x }\n    convenience init() { self.init(x: 0) }\n    var title: String { \"a\" }\n    class func make() -> Int { 1 }\n    private func helper() -> Int { 2 }\n}\n";
    let cls_body_edit = cls_base
        .replace("self.x = x", "self.x = x + 1")
        .replace("\"a\"", "\"b\"")
        .replace("{ 1 }", "{ 9 }")
        .replace("{ 2 }", "{ 8 }");
    assert_eq!(type_skeletons(cls_base), type_skeletons(&cls_body_edit));
    let cls_add_conv = cls_base.replace(
        "convenience init() { self.init(x: 0) }",
        "convenience init() { self.init(x: 0) }\n    convenience init(y: Int) { self.init(x: y) }",
    );
    assert_eq!(type_skeletons(cls_base), type_skeletons(&cls_add_conv));
    for (label, mutated) in [
        (
            "designated_init",
            cls_base.replace(
                "init(x: Int) { self.x = x }",
                "init(x: Int) { self.x = x }\n    init(a: Int, b: Int) { self.x = a + b }",
            ),
        ),
        (
            "computed_var",
            cls_base.replace(
                "var title: String { \"a\" }",
                "var title: String { \"a\" }\n    var subtitle: String { \"b\" }",
            ),
        ),
        (
            "class_func",
            cls_base.replace(
                "class func make() -> Int { 1 }",
                "class func make() -> Int { 1 }\n    class func build() -> Int { 2 }",
            ),
        ),
        (
            "private_method",
            cls_base.replace(
                "private func helper() -> Int { 2 }",
                "private func helper() -> Int { 2 }\n    private func extra() -> Int { 3 }",
            ),
        ),
    ] {
        assert_ne!(
            type_skeletons(cls_base),
            type_skeletons(&mutated),
            "non-final class vtable change `{label}` must change type_layout_skeletons"
        );
    }

    // 3. Nominal type headers: kind swap, `final`, superclass, generics, `@objcMembers`.
    for (label, a, b) in [
        (
            "struct_to_class",
            "struct Box { var x: Int }",
            "final class Box { var x: Int }",
        ),
        (
            "final_removed",
            "final class Box { var x: Int }",
            "class Box { var x: Int }",
        ),
        (
            "superclass",
            "class Box: BaseA { var x: Int }",
            "class Box: BaseB { var x: Int }",
        ),
        (
            "generics",
            "struct Box<T> { var x: T }",
            "struct Box<T: Equatable> { var x: T }",
        ),
        (
            "objc_members",
            "class Box { var x: Int }",
            "@objcMembers class Box { var x: Int }",
        ),
    ] {
        assert_ne!(
            type_skeletons(a),
            type_skeletons(b),
            "type header change `{label}` must change type_layout_skeletons"
        );
    }

    // 4. Active `#if` condition stack around stored fields.
    let cond_debug = "struct Cfg {\n#if DEBUG\n    var x: Int = 1\n#endif\n}\n";
    let cond_release = "struct Cfg {\n#if RELEASE\n    var x: Int = 1\n#endif\n}\n";
    let cond_moved = "struct Cfg {\n#if DEBUG\n#endif\n    var x: Int = 1\n}\n";
    assert_ne!(type_skeletons(cond_debug), type_skeletons(cond_release));
    assert_ne!(type_skeletons(cond_debug), type_skeletons(cond_moved));

    // 5. Non-concrete and multi-binding closure initializers preserve closure tokens.
    for (label, a, b) in [
        (
            "bare_optional",
            "struct S { var o: Optional = { 1 }() }\n",
            "struct S { var o: Optional = { \"x\" }() }\n",
        ),
        (
            "placeholder_array",
            "struct S { var a: Array<_> = { [1] }() }\n",
            "struct S { var a: Array<_> = { [\"x\"] }() }\n",
        ),
        (
            "multi_binding",
            "struct S { var a: Int = 1, b = { 1 }() }\n",
            "struct S { var a: Int = 1, b = { \"x\" }() }\n",
        ),
    ] {
        assert_ne!(
            extract_swift_branch_safety_surface(a)
                .unwrap()
                .declaration_skeleton,
            extract_swift_branch_safety_surface(b)
                .unwrap()
                .declaration_skeleton,
            "closure initializer `{label}` must not collapse to {{ }}"
        );
    }

    // 6. Pathological nesting depth (5,000 nested parens) fails closed with `Err` instead of
    //    overflowing a bounded stack, while realistic deeply nested SwiftUI views (15 containers
    //    x 8 chained modifiers -> CST depth > 300) parse and extract cleanly!
    let deep = format!("let x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
    let deep_err = extract_swift_branch_safety_surface(&deep).unwrap_err();
    assert!(
        deep_err.to_string().contains("nesting depth exceeded"),
        "expected depth-limit error, got: {deep_err}"
    );
    assert!(swift_source_has_appex_entry_point(&deep).is_err());

    let mut nested_view =
        String::from("import SwiftUI\nstruct DeepView: View {\n    var body: some View {\n");
    for _ in 0..15 {
        nested_view.push_str("VStack {\n");
    }
    nested_view.push_str("Text(\"hi\")\n");
    for _ in 0..15 {
        nested_view.push_str("}\n.padding(4).frame(maxWidth: .infinity).background(Color.clear).cornerRadius(8).opacity(1).shadow(radius: 1).clipped().accessibilityHidden(false)\n");
    }
    nested_view.push_str("    }\n}\n");
    let nested_view_v2 = nested_view.replace("Text(\"hi\")", "Text(\"hello\")");
    let surf_v1 = extract_swift_branch_safety_surface(&nested_view)
        .expect("realistic 15x8 SwiftUI view must parse cleanly under MAX_CST_DEPTH");
    let surf_v2 = extract_swift_branch_safety_surface(&nested_view_v2)
        .expect("edited 15x8 SwiftUI view must parse cleanly under MAX_CST_DEPTH");
    assert_eq!(surf_v1.type_layout_skeletons, surf_v2.type_layout_skeletons);
    assert!(!surf_v1.has_appex_entry_point);

    // 7. Non-final class `subscript` adding `set` and `required convenience init` changes are caught.
    let sub_get = "class Grid {\n    subscript(i: Int) -> Int { get { i } }\n}\n";
    let sub_get_body = "class Grid {\n    subscript(i: Int) -> Int { get { i + 1 } }\n}\n";
    let sub_get_set =
        "class Grid {\n    subscript(i: Int) -> Int { get { i } set { _ = newValue } }\n}\n";
    assert_eq!(type_skeletons(sub_get), type_skeletons(sub_get_body));
    assert_ne!(
        type_skeletons(sub_get),
        type_skeletons(sub_get_set),
        "adding `set` to non-final class subscript must change vtable skeleton"
    );

    let req_conv_base =
        "class Node {\n    var x: Int = 0\n    required init(x: Int) { self.x = x }\n}\n";
    let req_conv_added = "class Node {\n    var x: Int = 0\n    required init(x: Int) { self.x = x }\n    required convenience init() { self.init(x: 0) }\n}\n";
    let req_conv_reordered = "class Node {\n    var x: Int = 0\n    required convenience init() { self.init(x: 0) }\n    required init(x: Int) { self.x = x }\n}\n";
    assert_ne!(
        type_skeletons(req_conv_base),
        type_skeletons(req_conv_added),
        "adding `required convenience init` must change non-final class vtable skeleton"
    );
    assert_ne!(
        type_skeletons(req_conv_added),
        type_skeletons(req_conv_reordered),
        "reordering `required convenience init` must change non-final class vtable skeleton"
    );

    // 8. Uninitialized property with `#if DEBUG didSet { ... } #endif` fails closed as stored.
    let obs_if_a =
        "struct S {\n    var x: Int {\n#if DEBUG\n        didSet { print(x) }\n#endif\n    }\n}\n";
    let obs_if_b = "struct S {\n    var x: String {\n#if DEBUG\n        didSet { print(x) }\n#endif\n    }\n}\n";
    assert_ne!(
        type_skeletons(obs_if_a),
        type_skeletons(obs_if_b),
        "uninitialized property with `#if DEBUG didSet` must be tracked in type_layout_skeletons"
    );

    // 9. Raw string interpolation `#\"\\#(x)\"#` is NOT normalized to `<string-literal>`, while
    //    `hex_literal` (`0xFF` -> `0x10`) normalizes as `<int-literal>`.
    let raw_interp_a = "struct S { var s = #\"val \\#(a)\"# }\n";
    let raw_interp_b = "struct S { var s = #\"val \\#(b)\"# }\n";
    assert_ne!(
        type_skeletons(raw_interp_a),
        type_skeletons(raw_interp_b),
        "raw string interpolation must keep RHS verbatim"
    );
    let hex_a = "struct S { var mask = 0xFF }\n";
    let hex_b = "struct S { var mask = 0x10 }\n";
    let hex_to_str = "struct S { var mask = \"0xFF\" }\n";
    assert_eq!(type_skeletons(hex_a), type_skeletons(hex_b));
    assert_ne!(type_skeletons(hex_a), type_skeletons(hex_to_str));

    // 10. Single-parse `has_appex_entry_point` matches standalone `swift_source_has_appex_entry_point`.
    assert!(
        extract_swift_branch_safety_surface(
            "struct W: WidgetBundle { var body: some Widget { EmptyWidget() } }\n"
        )
        .unwrap()
        .has_appex_entry_point
    );
    assert!(
        extract_swift_branch_safety_surface(
            "@main struct L: Widget { var body: some WidgetConfiguration { ActivityConfiguration(for: A.self) { _ in EmptyView() } } }\n"
        )
        .unwrap()
        .has_appex_entry_point
    );
}
