use super::*;

#[test]
fn abi_supplement_ignores_non_inlinable_body_edits_and_catches_inlinable_and_typealias() {
    let td = tempfile::tempdir().unwrap();
    let f1 = td.path().join("Core.swift");
    fs::write(
        &f1,
        r#"
public typealias Score = Int
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        return x + 1
    }
    @inlinable public func fast() -> Score {
        return x * 2
    }
}
"#,
    )
    .unwrap();
    let d_base = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();

    // Body-only edit to non-inlinable `compute()` + extra comments/local struct/closure.
    fs::write(
        &f1,
        r#"
// shifted comment
public typealias Score = Int
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        struct Local { var k = 99 }
        let c = { (v: Int) in v + Local().k }
        return c(x) + 42
    }
    @inlinable public func fast() -> Score {
        return x * 2
    }
}
"#,
    )
    .unwrap();
    let d_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();
    assert_eq!(
        d_base, d_body,
        "non-inlinable body edit must not change supplement"
    );

    // Operator edit inside `@inlinable` MUST change supplement!
    fs::write(
        &f1,
        r#"
public typealias Score = Int
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        return x + 1
    }
    @inlinable public func fast() -> Score {
        return x + 2
    }
}
"#,
    )
    .unwrap();
    let d_inl = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();
    assert_ne!(d_base, d_inl, "@inlinable body edit MUST change supplement");

    // `typealias` change MUST change supplement!
    fs::write(
        &f1,
        r#"
public typealias Score = Int64
public struct Widget {
    public var x: Score
    public func compute() -> Score {
        return x + 1
    }
    @inlinable public func fast() -> Score {
        return x * 2
    }
}
"#,
    )
    .unwrap();
    let d_ta = extract_abi_erased_source_supplement(std::slice::from_ref(&f1)).unwrap();
    assert_ne!(d_base, d_ta, "typealias edit MUST change supplement");
}

#[test]
fn parse_abi_descriptor_rejects_no_module_stub_and_normalizes_keys() {
    let stub = r#"{"ABIRoot":{"kind":"Root","name":"NO_MODULE","json_format_version":8},"ConstValues":[]}"#;
    assert!(parse_swift_abi_descriptor_str(stub, "CoreKit").is_none());

    let v1 = r#"{
            "ABIRoot": {
                "kind": "Root",
                "name": "CoreKit",
                "children": [
                    {"kind": "Function", "name": "ping", "usr": "s:7CoreKit4pingSiyF"}
                ]
            },
            "ConstValues": [{"filePath": "/wt1/Core.swift", "offset": 10, "value": "1"}]
        }"#;
    let v2 = r#"{
            "ConstValues": [{"filePath": "/wt2/Core.swift", "offset": 999, "value": "2"}],
            "ABIRoot": {
                "children": [
                    {"usr": "s:7CoreKit4pingSiyF", "name": "ping", "kind": "Function"}
                ],
                "name": "CoreKit",
                "kind": "Root"
            }
        }"#;
    let p1 = parse_swift_abi_descriptor_str(v1, "CoreKit").unwrap();
    let p2 = parse_swift_abi_descriptor_str(v2, "CoreKit").unwrap();
    assert_eq!(p1.canonical_abi_root_digest, p2.canonical_abi_root_digest);
    assert_eq!(p1.top_level_fps, p2.top_level_fps);
    assert!(p1.top_level_fps.contains_key("ping"));
}

#[test]
fn abi_supplement_tracks_non_final_class_and_actor_vtable_members_while_pruning_bodies() {
    let td = tempfile::tempdir().unwrap();
    let f = td.path().join("Vtable.swift");
    fs::write(
        &f,
        r#"
public class Base {
    public var x: Int = 1
    public init() {}
    public func m1() -> Int {
        return x + 111
    }
    public func m2() -> Int {
        return x + 222
    }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
    )
    .unwrap();
    let d_base = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();

    // Body-only edit inside class method, computed getter, actor method, and final class
    // adding a private method MUST keep supplement identical!
    fs::write(
        &f,
        r#"
public class Base {
    public var x: Int = 999
    public init() { let _ = 1 }
    public func m1() -> Int {
        let local = 555
        return x + local
    }
    public func m2() -> Int {
        return x + 888
    }
    public var computed: Int {
        get { return x + 42 }
    }
}
public actor Counter {
    private var count: Int = 7
    public func read() -> Int { count + 9 }
}
public final class Leaf {
    private func leafHelper() -> Int { 2 }
    public func run() -> Int { leafHelper() }
}
"#,
    )
    .unwrap();
    let d_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_eq!(
        d_base, d_body,
        "body-only edits inside non-final class/actor methods must still prune cleanly"
    );

    // Adding `fileprivate func fp1()` to non-final `Base` MUST change supplement!
    fs::write(
        &f,
        r#"
public class Base {
    public var x: Int = 1
    public init() {}
    fileprivate func fp1() -> Int { 888 }
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
    )
    .unwrap();
    let d_fp = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_base, d_fp,
        "adding fileprivate method to non-final class MUST invalidate supplement"
    );

    // Adding `internal func i1()` to non-final `Base` MUST change supplement unconditionally!
    fs::write(
        &f,
        r#"
public class Base {
    public var x: Int = 1
    public init() {}
    internal func i1() -> Int { 777 }
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
    )
    .unwrap();
    let d_int = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_base, d_int,
        "adding internal method to non-final class MUST invalidate supplement"
    );

    // Adding `set` accessor to computed property in non-final class MUST change supplement!
    fs::write(
        &f,
        r#"
public class Base {
    public var x: Int = 1
    public init() {}
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
        set { x = newValue }
    }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
    )
    .unwrap();
    let d_set = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_base, d_set,
        "adding setter to non-final class computed property MUST invalidate supplement"
    );

    // Adding `private func` to `actor` MUST change supplement!
    fs::write(
        &f,
        r#"
public class Base {
    public var x: Int = 1
    public init() {}
    public func m1() -> Int { return x + 111 }
    public func m2() -> Int { return x + 222 }
    public var computed: Int {
        get { return x + 1 }
    }
}
public actor Counter {
    private var count: Int = 0
    private func bump() { count += 1 }
    public func read() -> Int { count }
}
public final class Leaf {
    public func run() -> Int { 1 }
}
"#,
    )
    .unwrap();
    let d_actor = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_base, d_actor,
        "adding private method to actor MUST invalidate supplement"
    );
}

#[test]
fn abi_supplement_closes_all_four_p0_holes_and_bodyless_spi_attrs() {
    let td = tempfile::tempdir().unwrap();
    let f = td.path().join("Holes.swift");

    // Hole 1: nested string literal inside interpolation `"\(")")"` must not flip polarity!
    fs::write(
        &f,
        r##"
public func tricky() -> String {
    let a = "\(")")"
    let b = #"raw \#(")") end"#
    return a + b
}
@inlinable public func afterTricky() -> Int { return 10 }
"##,
    )
    .unwrap();
    let d_str1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    fs::write(
        &f,
        r##"
public func tricky() -> String {
    let a = "\(")")"
    let b = #"raw \#(")") end"#
    return a + b
}
@inlinable public func afterTricky() -> Int { return 99 }
"##,
    )
    .unwrap();
    let d_str2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_str1, d_str2,
        "nested string literal inside interpolation must not swallow subsequent @inlinable decl"
    );

    // Hole 2: `@objc` enum raw values!
    fs::write(
            &f,
            "@objc public enum ObjcRawE: Int {\n    case a = 1\n    public func label() -> Int { 1 }\n}\n",
        )
        .unwrap();
    let d_enum1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    fs::write(
            &f,
            "@objc public enum ObjcRawE: Int {\n    case a = 1\n    public func label() -> Int { 2 }\n}\n",
        )
        .unwrap();
    let d_enum_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_eq!(
        d_enum1, d_enum_body,
        "method body edit inside @objc enum should still prune"
    );
    fs::write(
            &f,
            "@objc public enum ObjcRawE: Int {\n    case a = 200\n    public func label() -> Int { 1 }\n}\n",
        )
        .unwrap();
    let d_enum2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_enum1, d_enum2,
        "@objc enum raw-value edit MUST invalidate supplement"
    );

    // Hole 3: `#isolation` and compound magic default args (`= "\(#file)"`, `= (#file, #line)`)!
    fs::write(
        &f,
        r#"
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
"#,
    )
    .unwrap();
    let d_mag0 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    fs::write(
        &f,
        r#"
public func logStr(_ s: String = "fixed") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
"#,
    )
    .unwrap();
    let d_mag1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_mag0, d_mag1,
        "compound = \"\\(#file)\" default edit MUST invalidate"
    );

    fs::write(
        &f,
        r#"
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#fileID, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
"#,
    )
    .unwrap();
    let d_mag2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_mag0, d_mag2,
        "compound = (#file, #line) default edit MUST invalidate"
    );

    fs::write(
        &f,
        r#"
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = nil) {}
"#,
    )
    .unwrap();
    let d_mag3 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(d_mag0, d_mag3, "= #isolation -> = nil MUST invalidate");

    // Hole 4: `precedencegroup` + multiline `typealias` / `operator` / `macro` + `angle_depth`!
    fs::write(
        &f,
        r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
    )
    .unwrap();
    let d_ml0 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();

    fs::write(
        &f,
        r#"
precedencegroup CustomPrec {
    associativity: right
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
    )
    .unwrap();
    let d_ml_prec = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(d_ml0, d_ml_prec, "precedencegroup edit MUST invalidate");

    fs::write(
        &f,
        r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    MultiplicationPrecedence
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
    )
    .unwrap();
    let d_ml_op = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_ml0, d_ml_op,
        "multiline operator RHS edit MUST invalidate"
    );

    fs::write(
        &f,
        r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        String,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T1")
"#,
    )
    .unwrap();
    let d_ml_ta = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_ml0, d_ml_ta,
        "multiline generic typealias edit MUST invalidate"
    );

    fs::write(
        &f,
        r#"
precedencegroup CustomPrec {
    associativity: left
    higherThan: AdditionPrecedence
}
infix operator +++ :
    CustomPrec
public typealias Box =
    Result<
        Int,
        Error
    >
public macro MyMacro() =
    #externalMacro(module: "M", type: "T2")
"#,
    )
    .unwrap();
    let d_ml_mac = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(d_ml0, d_ml_mac, "multiline macro RHS edit MUST invalidate");

    // P2 #1: bodyless `@_spi` / `@_silgen_name` inside a type body must NOT consume enclosing `}`!
    fs::write(
        &f,
        r#"
public struct Config {
    @_spi(Internal) public let version = 1
    @_silgen_name("c_helper")
    public static func helper(_ x: Int) -> Int
}
"#,
    )
    .unwrap();
    let d_spi1 = extract_abi_erased_source_supplement(std::slice::from_ref(&f))
        .expect("bodyless @_spi / @_silgen_name inside type body must parse cleanly");
    fs::write(
        &f,
        r#"
public struct Config {
    @_spi(Internal) public let version = 2
    @_silgen_name("c_helper")
    public static func helper(_ x: Int) -> Int
}
"#,
    )
    .unwrap();
    let d_spi2 = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_ne!(
        d_spi1, d_spi2,
        "@_spi decl edit inside type body must invalidate"
    );
}

#[test]
fn unparseable_sibling_falls_back_per_file_without_poisoning_module_abi_pruning() {
    let td = tempfile::tempdir().unwrap();
    let clean = td.path().join("Clean.swift");
    let odd = td.path().join("OddSyntax.swift");
    fs::write(&clean, "public func compute() -> Int { return 1 }\n").unwrap();
    // Deliberately unparseable by tree-sitter-swift (simulates newer Swift syntax).
    fs::write(&odd, "public func broken(@@@) -> Int { return 1 }\n").unwrap();
    let files = vec![clean.clone(), odd.clone()];

    let d0 = extract_abi_erased_source_supplement(&files)
        .expect("per-file raw fallback must keep module supplement valid");

    // Body-only edit in the cleanly-parsed sibling must leave the supplement unchanged!
    fs::write(&clean, "public func compute() -> Int { return 42 }\n").unwrap();
    let d_clean_body = extract_abi_erased_source_supplement(&files).unwrap();
    assert_eq!(
            d0, d_clean_body,
            "body-only edit in cleanly-parsed sibling must not be poisoned by an unrelated unparseable file"
        );

    // Any edit to the unparseable file MUST invalidate (fail-closed raw-byte hash).
    fs::write(&odd, "public func broken(@@@) -> Int { return 2 }\n").unwrap();
    let d_odd_edit = extract_abi_erased_source_supplement(&files).unwrap();
    assert_ne!(
        d0, d_odd_edit,
        "any edit to an unparseable file must fail closed and change the supplement digest"
    );
}

#[test]
fn streaming_abi_parser_merkle_indexes_nested_types_and_ignores_source_locations() {
    let json_a = r#"{
            "ABIRoot": {
                "kind": "Root",
                "name": "BigMod",
                "children": [
                    {
                        "kind": "TypeDecl",
                        "name": "Outer",
                        "usr": "s:6BigMod5OuterV",
                        "filePath": "/wt1/Outer.swift",
                        "offset": 12,
                        "length": 99,
                        "children": [
                            {
                                "kind": "TypeDecl",
                                "name": "Inner",
                                "usr": "s:6BigMod5OuterV5InnerV",
                                "children": [
                                    {"kind": "Function", "name": "run", "usr": "s:6BigMod5OuterV5InnerV3runyyF"}
                                ]
                            }
                        ]
                    }
                ]
            },
            "ConstValues": [{"filePath": "/wt1/a.swift", "offset": 1}]
        }"#;
    let json_b = r#"{
            "ConstValues": [{"filePath": "/wt2/a.swift", "offset": 999}],
            "ABIRoot": {
                "children": [
                    {
                        "length": 400,
                        "offset": 55,
                        "filePath": "/wt2/Outer.swift",
                        "children": [
                            {
                                "children": [
                                    {"usr": "s:6BigMod5OuterV5InnerV3runyyF", "name": "run", "kind": "Function"}
                                ],
                                "usr": "s:6BigMod5OuterV5InnerV",
                                "name": "Inner",
                                "kind": "TypeDecl"
                            }
                        ],
                        "usr": "s:6BigMod5OuterV",
                        "name": "Outer",
                        "kind": "TypeDecl"
                    }
                ],
                "name": "BigMod",
                "kind": "Root"
            }
        }"#;
    let a = parse_swift_abi_descriptor_str(json_a, "BigMod").unwrap();
    let b = parse_swift_abi_descriptor_str(json_b, "BigMod").unwrap();
    assert_eq!(a.canonical_abi_root_digest, b.canonical_abi_root_digest);
    assert_eq!(a.top_level_fps, b.top_level_fps);
    assert_eq!(a.nominal_fps, b.nominal_fps);
    assert_eq!(a.dynamic_member_fps, b.dynamic_member_fps);
    assert!(a.nominal_fps.contains_key("6BigMod5OuterV"));
    assert!(a.nominal_fps.contains_key("6BigMod5OuterV5InnerV"));
    assert!(a.dynamic_member_fps.contains_key("run"));
}

#[test]
fn cst_incremental_diff_accepts_body_and_isolated_additive_and_fails_closed_on_traps() {
    let base = r#"
import Foundation

public struct Counter {
    public let step: Int
    public var doubled: Int {
        return step * 2
    }
    public func compute(_ x: Int) -> Int {
        return x + step
    }
}
"#;
    let s_base = extract_swift_file_cst_summary(base).unwrap();

    // 1. Pure function + explicitly-typed computed property body edit -> BodyOnly.
    let body_edit = r#"
import Foundation

public struct Counter {
    public let step: Int
    public var doubled: Int {
        let tmp = step + step
        return tmp
    }
    public func compute(_ x: Int) -> Int {
        let y = x + step + 1
        return y - 1
    }
}
"#;
    assert_eq!(
        diff_swift_file_cst(&s_base, &extract_swift_file_cst_summary(body_edit).unwrap()),
        SwiftFileCstDiff::BodyOnly
    );

    // 2. Appending an isolated unreferenced top-level enum (Scenario D marker) -> IsolatedAdditive.
    let marker_edit = format!(
            "{base}\npublic enum xcloomBenchOneLineEditMarker {{ public static let tag: String = \"xcloomBenchOneLineEditMarker\" }}\n"
        );
    assert_eq!(
        diff_swift_file_cst(
            &s_base,
            &extract_swift_file_cst_summary(&marker_edit).unwrap()
        ),
        SwiftFileCstDiff::IsolatedAdditive {
            added_names: vec!["xcloomBenchOneLineEditMarker".to_string()]
        }
    );

    // 3. Opaque return type (`some Equatable`) body edit MUST fail closed!
    let opaque_a = "public func makeBox() -> some Equatable { return 1 }\n";
    let opaque_b = "public func makeBox() -> some Equatable { return \"one\" }\n";
    assert_eq!(
        diff_swift_file_cst(
            &extract_swift_file_cst_summary(opaque_a).unwrap(),
            &extract_swift_file_cst_summary(opaque_b).unwrap()
        ),
        SwiftFileCstDiff::UnsafeOrInterfaceChanged
    );

    // 4. `@inlinable` body edit MUST fail closed!
    let inl_a = "@inlinable public func fast(_ x: Int) -> Int { return x + 1 }\n";
    let inl_b = "@inlinable public func fast(_ x: Int) -> Int { return x + 2 }\n";
    assert_eq!(
        diff_swift_file_cst(
            &extract_swift_file_cst_summary(inl_a).unwrap(),
            &extract_swift_file_cst_summary(inl_b).unwrap()
        ),
        SwiftFileCstDiff::UnsafeOrInterfaceChanged
    );

    // 5. Inferred property type edit (`let v = 1` -> `let v = 1.0`) MUST fail closed!
    let inf_a = "public let v = 1\n";
    let inf_b = "public let v = 1.0\n";
    assert_eq!(
        diff_swift_file_cst(
            &extract_swift_file_cst_summary(inf_a).unwrap(),
            &extract_swift_file_cst_summary(inf_b).unwrap()
        ),
        SwiftFileCstDiff::UnsafeOrInterfaceChanged
    );

    // 6. Default argument value edit MUST fail closed!
    let def_a = "public func f(x: Int = 1) -> Int { return x }\n";
    let def_b = "public func f(x: Int = 2) -> Int { return x }\n";
    assert_eq!(
        diff_swift_file_cst(
            &extract_swift_file_cst_summary(def_a).unwrap(),
            &extract_swift_file_cst_summary(def_b).unwrap()
        ),
        SwiftFileCstDiff::UnsafeOrInterfaceChanged
    );

    // 7. Adding `@objc`, protocol conformance, `extension`, or stored property MUST fail closed!
    for bad_add in [
        format!("{base}\n@objc public class ObjCThing: NSObject {{}}\n"),
        format!("{base}\npublic struct NewConforming: Equatable {{}}\n"),
        format!("{base}\nextension Counter {{ public func extra() {{}} }}\n"),
        base.replace(
            "public let step: Int",
            "public let step: Int\n    public let extra: Int",
        ),
    ] {
        assert_eq!(
            diff_swift_file_cst(&s_base, &extract_swift_file_cst_summary(&bad_add).unwrap()),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged,
            "expected fail-closed for:\n{bad_add}"
        );
    }

    // 8. Syntax error MUST return None (fail closed).
    assert!(extract_swift_file_cst_summary("public func broken( {").is_none());

    // 9. Top-level `#if ... #else ... #endif` allows body edits inside branches and isolated
    //    additive decls after `#endif`, while failing closed on adding a decl inside `#if`.
    let cond_base = r#"
import Foundation
#if TEST
@main class MockApp { func run() -> Bool { true } }
#else
@main class RealApp { func run() -> Bool { true } }
#endif
"#;
    let cond_body = cond_base.replace(
        "RealApp { func run() -> Bool { true }",
        "RealApp { func run() -> Bool { let ok = true; return ok }",
    );
    let cond_after = format!(
        "{cond_base}\npublic enum PostEndifMarker {{ public static let tag: String = \"ok\" }}\n"
    );
    let cond_inside = cond_base.replace("#endif", "public enum InsideIfMarker {}\n#endif");
    let s_cond = extract_swift_file_cst_summary(cond_base).unwrap();
    assert_eq!(
        diff_swift_file_cst(
            &s_cond,
            &extract_swift_file_cst_summary(&cond_body).unwrap()
        ),
        SwiftFileCstDiff::BodyOnly
    );
    assert_eq!(
        diff_swift_file_cst(
            &s_cond,
            &extract_swift_file_cst_summary(&cond_after).unwrap()
        ),
        SwiftFileCstDiff::IsolatedAdditive {
            added_names: vec!["PostEndifMarker".to_string()]
        }
    );
    assert_eq!(
        diff_swift_file_cst(
            &s_cond,
            &extract_swift_file_cst_summary(&cond_inside).unwrap()
        ),
        SwiftFileCstDiff::UnsafeOrInterfaceChanged
    );
}

#[test]
fn abi_supplement_and_cst_diff_catch_private_stored_props_state_and_non_objc_enums() {
    let td = tempfile::tempdir().unwrap();
    let f = td.path().join("ScreenView.swift");
    let base = r#"
import SwiftUI

struct ScreenView: View {
    @State private var flag = false
    private var step: Int = 0 {
        didSet { let _ = oldValue }
    }
    var body: some View {
        Text(flag ? "on" : "off")
    }
    func helper(_ x: Int) -> Int {
        return x + step
    }
}

final class CacheBox {
    private var entries: Int = 0
    func reset() { entries = 0 }
}

enum Tab {
    case first
    case second(String)
}
"#;
    fs::write(&f, base).unwrap();
    let d_base = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    let cst_base = extract_swift_file_cst_summary(base).unwrap();

    // Body-only edit inside `var body: some View` and `func helper` preserves ABI supplement.
    let view_body_edit = base
        .replace("Text(flag ? \"on\" : \"off\")", "Text(\"updated\")")
        .replace("return x + step", "return x + step + 1");
    fs::write(&f, &view_body_edit).unwrap();
    let d_view_body = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
    assert_eq!(
        d_base, d_view_body,
        "body-only edit in View.body / func helper must preserve supplement digest"
    );

    // Adding `@State private var`, changing inferred literal type, adding `final class`
    // `private var`, or reordering `enum Tab` MUST invalidate BOTH supplement AND CST diff!
    for (label, mutated) in [
        (
            "add @State private var",
            base.replace(
                "@State private var flag = false",
                "@State private var flag = false\n    @State private var detail: String = \"\"",
            ),
        ),
        (
            "change inferred @State type",
            base.replace(
                "@State private var flag = false",
                "@State private var flag = 0.0",
            ),
        ),
        (
            "add final class private var",
            base.replace(
                "private var entries: Int = 0",
                "private var entries: Int = 0\n    private var tag: String = \"t\"",
            ),
        ),
        (
            "reorder non-@objc enum cases",
            base.replace(
                "case first\n    case second(String)",
                "case second(String)\n    case first",
            ),
        ),
        (
            "toggle didSet stored var to computed getter",
            base.replace(
                "private var step: Int = 0 {\n        didSet { let _ = oldValue }\n    }",
                "private var step: Int {\n        get { return 0 }\n    }",
            ),
        ),
    ] {
        fs::write(&f, &mutated).unwrap();
        let d_mut = extract_abi_erased_source_supplement(std::slice::from_ref(&f)).unwrap();
        assert_ne!(d_base, d_mut, "ABI supplement MUST invalidate for: {label}");
        let cst_mut = extract_swift_file_cst_summary(&mutated).unwrap();
        assert_eq!(
            diff_swift_file_cst(&cst_base, &cst_mut),
            SwiftFileCstDiff::UnsafeOrInterfaceChanged,
            "CST fast-path diff MUST fail closed for: {label}"
        );
    }

    // Top-level tuple destructuring (`let (a, b) = (1, 2)`) MUST NOT classify as
    // `IsolatedAdditive` (would drop the second identifier `b` from the disjointness check!).
    let tuple_add = format!("{base}\npublic let (tupleA, tupleB) = (1, 2)\n");
    let cst_tuple = extract_swift_file_cst_summary(&tuple_add).unwrap();
    assert_eq!(
        diff_swift_file_cst(&cst_base, &cst_tuple),
        SwiftFileCstDiff::UnsafeOrInterfaceChanged,
        "adding top-level tuple binding `let (a, b) = (1, 2)` MUST fail closed"
    );
}
