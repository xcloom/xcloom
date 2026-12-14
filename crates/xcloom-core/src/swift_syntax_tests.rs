use super::*;

#[test]
fn extract_swift_imports_handles_attrs_kinds_and_ignores_comments_and_strings() {
    let src = r##"
// import FakeCommentKit
/*
   /* nested comment */
   import FakeBlockKit
*/
let msg = "import FakeStringKit"
let raw = #"import FakeRawKit"#
import SwiftUI
@_exported import HealthKit
@preconcurrency import UserNotifications
public import Foundation
import struct StoreKit.Product
import func MapKit.MKMapPointForCoordinate
#if canImport(CloudKit)
import CloudKit
#endif
"##;
    let imports = extract_swift_imports(src);
    assert_eq!(
        imports,
        vec![
            "SwiftUI",
            "HealthKit",
            "UserNotifications",
            "Foundation",
            "StoreKit",
            "MapKit",
            "CloudKit",
        ]
    );
}

#[test]
fn extract_swift_imports_survives_truncated_file_prefix() {
    let src =
        "import PhotosUI\n@_exported import WidgetKit\nstruct BrokenPrefix {\n    func incomplete(";
    let imports = extract_swift_imports(src);
    assert_eq!(imports, vec!["PhotosUI", "WidgetKit"]);
}

#[test]
fn abi_surface_cst_fails_closed_on_syntax_errors() {
    let broken = "public struct Broken { func oops( -> Int { return }";
    assert!(
        extract_swift_abi_surface_cst(broken).is_none(),
        "syntax errors must fail closed to None"
    );
    assert!(
        extract_swift_abi_surface_cst_compiled(broken).is_none(),
        "real syntax errors must still fail closed"
    );
}

#[test]
fn abi_surface_cst_handles_all_swift6_constructs_and_nested_interpolations() {
    let src = r##"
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
public func tricky() -> String {
    let a = "\(")")"
    let b = #"raw \#(")") end"#
    return a + b
}
@inlinable public func afterTricky() -> Int { return 10 }
@objc public enum ObjcRawE: Int {
    case a = 1
    public func label() -> Int { 1 }
}
public func logStr(_ s: String = "\(#file)") {}
public func logTuple(_ loc: (String, Int) = (#file, #line)) {}
public func runIso(isolation: isolated (any Actor)? = #isolation) {}
public class Base {
    public var x: Int = 1
    public func m1() -> Int { return x + 1 }
}
public actor Counter {
    private var count: Int = 0
    public func read() -> Int { count }
}
"##;
    let surf = extract_swift_abi_surface_cst(src)
        .expect("valid Swift 6.4 source must parse without CST errors");
    assert!(surf.contains("CustomPrec"), "surf:\n{surf}");
    assert!(surf.contains("MyMacro"), "surf:\n{surf}");
    assert!(surf.contains("afterTricky"), "surf:\n{surf}");
    assert!(surf.contains("OBJC_ENUM"), "surf:\n{surf}");
    assert!(surf.contains("MAGICDEF"), "surf:\n{surf}");
    assert!(surf.contains("VTABLE_TYPE"), "surf:\n{surf}");
    assert!(surf.contains("VTABLE_MEMBER"), "surf:\n{surf}");
    assert!(surf.contains("VTABLE_VAR"), "surf:\n{surf}");

    // Bodyless @_silgen_name inside type body is captured via compiled-source CST entry point.
    let ffi_src = r#"
public struct Config {
    @_spi(Internal) public let version = 1
    @_silgen_name("c_helper")
    public static func helper(_ x: Int) -> Int
}
"#;
    let ffi_surf = extract_swift_abi_surface_cst_compiled(ffi_src)
        .expect("bodyless @_silgen_name inside type body must be captured cleanly");
    assert!(ffi_surf.contains("@ _spi"), "ffi_surf:\n{ffi_surf}");
    assert!(ffi_surf.contains("@ _silgen_name"), "ffi_surf:\n{ffi_surf}");
}

#[test]
fn conditional_imports_strict_tracks_branch_swaps_comments_and_fails_closed() {
    let a = "#if\tDEBUG // debug branch\nimport Foo\n#else // release branch\nimport Bar\n#endif /* end */\nfunc f() -> Int { 1 }\n";
    let a_body_edit = "#if DEBUG\nimport Foo\n#else\nimport Bar\n#endif\nfunc f() -> Int { 999 }\n";
    let swapped = "#if DEBUG\nimport Bar\n#else\nimport Foo\n#endif\nfunc f() -> Int { 1 }\n";

    let sig_a = extract_swift_conditional_imports_strict(a).expect("valid swift");
    let sig_a2 = extract_swift_conditional_imports_strict(a_body_edit).expect("valid swift");
    let sig_swapped = extract_swift_conditional_imports_strict(swapped).expect("valid swift");

    assert_eq!(
        sig_a, sig_a2,
        "whitespace/comment and body-only edits must preserve conditional import signature"
    );
    assert_ne!(
        sig_a, sig_swapped,
        "swapping imports between #if and #else MUST change conditional import signature"
    );

    // Syntax error -> fail closed None
    assert!(
        extract_swift_conditional_imports_strict("import Foo\nfunc broken( -> Int {").is_none()
    );
    // Oversized (> 8 MiB) -> fail closed None
    let huge = " ".repeat(MAX_SWIFT_CST_BYTES + 1);
    assert!(extract_swift_conditional_imports_strict(&huge).is_none());
}

#[test]
fn abi_surface_cst_tracks_all_non_resilient_layout_and_enum_changes_while_pruning_bodies() {
    let base = r#"
import SwiftUI

struct CardView: View {
    @State private var isExpanded = false
    private let id: Int
    var title: String = "v1"
    lazy var formatter: String = "fmt"
    var count: Int = 0 {
        didSet { print("old") }
    }
    var computed: Int {
        return id + count
    }
    var body: some View {
        Text(title)
    }
    func helper() -> Int {
        return count + 1
    }
}

final class Engine {
    private var state: Int = 0
    weak var delegate: AnyObject?
    func tick() { state += 1 }
}

actor Store {
    private var balance: Int = 0
    func read() -> Int { balance }
}

enum Route {
    case home
    case detail(id: Int)
    func label() -> String { "a" }
}
"#;
    let s_base = extract_swift_abi_surface_cst(base).expect("base parses cleanly");

    // 1. Body-only edits inside `func`, `var body: some View`, computed property, `didSet`,
    //    and explicitly-typed non-wrapped stored property default VALUES must keep the exact
    //    same ABI surface so body-only incremental edits still prune cleanly.
    let body_edit = r#"
import SwiftUI

struct CardView: View {
    @State private var isExpanded = false
    private let id: Int
    var title: String = "v2-changed-literal"
    lazy var formatter: String = "fmt-2"
    var count: Int = 42 {
        didSet { let x = oldValue + 1; print("new \(x)") }
    }
    var computed: Int {
        let sum = id + count + 10
        return sum
    }
    var body: some View {
        VStack {
            Text(title)
            Text("extra")
        }
    }
    func helper() -> Int {
        let tmp = count * 2
        return tmp
    }
}

final class Engine {
    private var state: Int = 99
    weak var delegate: AnyObject?
    func tick() { state += 10 }
}

actor Store {
    private var balance: Int = 77
    func read() -> Int { balance + 1 }
}

enum Route {
    case home
    case detail(id: Int)
    func label() -> String { "b" }
}
"#;
    let s_body = extract_swift_abi_surface_cst(body_edit).expect("body edit parses");
    assert_eq!(
        s_base, s_body,
        "body-only edits inside View.body / func / computed / didSet must preserve ABI surface"
    );

    // 2. Every intra-module layout / enum / synthesized-init / conformance / macro mutation
    //    MUST change the extracted ABI surface!
    let must_invalidate: &[(&str, String)] = &[
        (
            "add @State private var to struct",
            base.replace(
                "@State private var isExpanded = false",
                "@State private var isExpanded = false\n    @State private var showSheet = false",
            ),
        ),
        (
            "change inferred @State initializer type (= false -> = \"no\")",
            base.replace(
                "@State private var isExpanded = false",
                "@State private var isExpanded = \"no\"",
            ),
        ),
        (
            "reorder struct stored properties",
            base.replace(
                "private let id: Int\n    var title: String = \"v1\"",
                "var title: String = \"v1\"\n    private let id: Int",
            ),
        ),
        (
            "remove default value from struct stored property (memberwise init change)",
            base.replace("var title: String = \"v1\"", "var title: String"),
        ),
        (
            "change let -> var on struct stored property",
            base.replace("private let id: Int", "private var id: Int"),
        ),
        (
            "retype struct stored property",
            base.replace("private let id: Int", "private let id: Int64"),
        ),
        (
            "convert didSet stored property into computed getter",
            base.replace(
                "var count: Int = 0 {\n        didSet { print(\"old\") }\n    }",
                "var count: Int {\n        get { return 0 }\n    }",
            ),
        ),
        (
            "add private init to struct (suppresses synthesized memberwise init)",
            base.replace(
                "func helper() -> Int {",
                "private init(id: Int) { self.id = id }\n    func helper() -> Int {",
            ),
        ),
        (
            "add private var to final class",
            base.replace(
                "private var state: Int = 0",
                "private var state: Int = 0\n    private var extra: String = \"\"",
            ),
        ),
        (
            "add private var to actor",
            base.replace(
                "private var balance: Int = 0",
                "private var balance: Int = 0\n    private var memo: String = \"\"",
            ),
        ),
        (
            "add case to non-@objc enum",
            base.replace("case home", "case onboarding\n    case home"),
        ),
        (
            "reorder cases in non-@objc enum",
            base.replace(
                "case home\n    case detail(id: Int)",
                "case detail(id: Int)\n    case home",
            ),
        ),
        (
            "change enum associated value payload type",
            base.replace("case detail(id: Int)", "case detail(id: String)"),
        ),
        (
            "toggle indirect on enum",
            base.replace("enum Route {", "indirect enum Route {"),
        ),
        (
            "toggle indirect on enum case",
            base.replace("case detail(id: Int)", "indirect case detail(id: Int)"),
        ),
        (
            "add protocol conformance to struct",
            base.replace(
                "struct CardView: View {",
                "struct CardView: View, Equatable {",
            ),
        ),
        (
            "add @Observable to final class",
            base.replace("final class Engine {", "@Observable final class Engine {"),
        ),
        (
            "add extension conformance",
            format!("{base}\nextension Route: Hashable {{}}\n"),
        ),
    ];

    for (label, mutated) in must_invalidate {
        let s_mut = extract_swift_abi_surface_cst(mutated)
            .unwrap_or_else(|| panic!("mutated Swift failed to parse for '{label}'"));
        assert_ne!(s_base, s_mut, "ABI surface MUST change for: {label}");
    }

    // 3. Observer-only stored property WITHOUT `= init` (`var observed: Int { didSet { ... } }`):
    //    adding it MUST invalidate, editing its `didSet` body MUST prune, converting to `get` MUST invalidate.
    let obs_a = "struct S { var observed: Int { didSet { print(1) } } }\n";
    let obs_b = "struct S { var observed: Int { didSet { print(2) } } }\n";
    let obs_comp = "struct S { var observed: Int { get { return 1 } } }\n";
    let s_oa = extract_swift_abi_surface_cst(obs_a).unwrap();
    let s_ob = extract_swift_abi_surface_cst(obs_b).unwrap();
    let s_oc = extract_swift_abi_surface_cst(obs_comp).unwrap();
    assert_eq!(s_oa, s_ob, "didSet body-only edit must still prune");
    assert_ne!(
        s_oa, s_oc,
        "switching observer stored var <-> computed get MUST invalidate"
    );
    assert!(
        s_oa.contains("STORED_VAR"),
        "observer-only var must emit STORED_VAR:\n{s_oa}"
    );
    assert!(
        !s_oc.contains("STORED_VAR"),
        "computed get var must not emit STORED_VAR:\n{s_oc}"
    );

    // 4. Protocol requirements (`protocol_function_declaration`, `protocol_property_declaration`
    //    with `{ get }` vs `{ get set }`) MUST be captured verbatim!
    let proto_a = r#"
protocol Service {
    var value: Int { get }
    func run(_ x: Int) -> Bool
}
"#;
    let proto_b = r#"
protocol Service {
    var value: Int { get set }
    func run(_ x: Int) -> Bool
}
"#;
    let proto_c = r#"
protocol Service {
    var value: Int { get }
    func run(_ x: String) -> Bool
}
"#;
    let sp_a = extract_swift_abi_surface_cst(proto_a).unwrap();
    let sp_b = extract_swift_abi_surface_cst(proto_b).unwrap();
    let sp_c = extract_swift_abi_surface_cst(proto_c).unwrap();
    assert!(sp_a.contains("PROTO_VAR"), "sp_a:\n{sp_a}");
    assert!(sp_a.contains("PROTO_MEMBER"), "sp_a:\n{sp_a}");
    assert_ne!(
        sp_a, sp_b,
        "protocol property requirement {{ get }} -> {{ get set }} MUST invalidate"
    );
    assert_ne!(
        sp_a, sp_c,
        "protocol method requirement signature change MUST invalidate"
    );

    // 5. Unparameterized generic / placeholder type annotations (`Optional`, `Array`, `Box`,
    //    `Array<_>`) MUST hash RHS initializer tokens because changing `= 1` -> `= "x"`
    //    changes the inferred generic type argument and layout!
    for (label, a, b) in [
        (
            "bare Optional",
            "struct S { private var o: Optional = 1 }\n",
            "struct S { private var o: Optional = \"x\" }\n",
        ),
        (
            "bare Array",
            "struct S { private var a: Array = [1] }\n",
            "struct S { private var a: Array = [\"x\"] }\n",
        ),
        (
            "bare user generic Box",
            "struct S { private var b: Box = Box(1) }\n",
            "struct S { private var b: Box = Box(\"x\") }\n",
        ),
        (
            "placeholder Array<_>",
            "struct S { private var p: Array<_> = [1] }\n",
            "struct S { private var p: Array<_> = [\"x\"] }\n",
        ),
    ] {
        let sa = extract_swift_abi_surface_cst(a).unwrap();
        let sb = extract_swift_abi_surface_cst(b).unwrap();
        assert_ne!(
            sa, sb,
            "RHS initializer change on incomplete/unparameterized type ({label}) MUST invalidate"
        );
    }

    // 6. Unknown attached macro on stored property with `didSet` MUST fail closed (`DECL`
    //    verbatim) and NOT strip the `didSet` body!
    let mac_a = "struct S { @MyPropMacro var x: Int = 1 { didSet { log(1) } } }\n";
    let mac_b = "struct S { @MyPropMacro var x: Int = 1 { didSet { log(2) } } }\n";
    assert_ne!(
            extract_swift_abi_surface_cst(mac_a).unwrap(),
            extract_swift_abi_surface_cst(mac_b).unwrap(),
            "unknown attached macro on stored property MUST capture full declaration including didSet body"
        );

    // 7. `@inline(never)` explicitly prevents inlining (body-only edits still prune cleanly),
    //    whereas `@inline(__always)` still captures the body verbatim!
    let inl_never_a = "@inline(never) func helper() -> Int { return 1 }\n";
    let inl_never_b = "@inline(never) func helper() -> Int { return 2 }\n";
    assert_eq!(
        extract_swift_abi_surface_cst(inl_never_a).unwrap(),
        extract_swift_abi_surface_cst(inl_never_b).unwrap(),
        "@inline(never) body-only edit must keep ABI surface stable"
    );
    let inl_always_a = "@inline(__always) func helper() -> Int { return 1 }\n";
    let inl_always_b = "@inline(__always) func helper() -> Int { return 2 }\n";
    assert_ne!(
        extract_swift_abi_surface_cst(inl_always_a).unwrap(),
        extract_swift_abi_surface_cst(inl_always_b).unwrap(),
        "@inline(__always) body edit MUST invalidate ABI surface"
    );
}

#[test]
fn skip_swift_string_at_handles_raw_multiline_interpolations_and_unterminated() {
    // Non-string prefixes return None.
    assert_eq!(skip_swift_string_at(b"let x = 1", 0), None);
    assert_eq!(skip_swift_string_at(b"#available(iOS 17, *)", 0), None);
    assert_eq!(skip_swift_string_at(b"##not_a_string", 0), None);
    assert_eq!(skip_swift_string_at(b"", 0), None);

    // Basic, empty, and escaped strings.
    let basic = br#""hello \"world\" \\" + next"#;
    let (end, closed) = skip_swift_string_at(basic, 0).unwrap();
    assert!(closed);
    assert_eq!(&basic[..end], br#""hello \"world\" \\""#);

    let empty = br#""" + 1"#;
    assert_eq!(skip_swift_string_at(empty, 0), Some((2, true)));

    // Single-hash and multi-hash raw strings (`#"..."#`, `##"..."##`).
    let raw1 = br##"#"say "hi" \"not escaped\" "# + x"##;
    let (end, closed) = skip_swift_string_at(raw1, 0).unwrap();
    assert!(closed);
    assert_eq!(&raw1[..end], br##"#"say "hi" \"not escaped\" "#"##);

    let raw2 = br###"##"contains "# and " inside"## + y"###;
    let (end, closed) = skip_swift_string_at(raw2, 0).unwrap();
    assert!(closed);
    assert_eq!(&raw2[..end], br###"##"contains "# and " inside"##"###);

    // Multiline `"""..."""` and raw multiline `#"""..."""#`.
    let multi = b"\"\"\"\nline 1\n\"quoted\"\n\"\"\" + z";
    let (end, closed) = skip_swift_string_at(multi, 0).unwrap();
    assert!(closed);
    assert_eq!(&multi[..end], b"\"\"\"\nline 1\n\"quoted\"\n\"\"\"");

    let raw_multi = b"#\"\"\"\ninner \"\"\" stays literal\n\"\"\"# + w";
    let (end, closed) = skip_swift_string_at(raw_multi, 0).unwrap();
    assert!(closed);
    assert_eq!(
        &raw_multi[..end],
        b"#\"\"\"\ninner \"\"\" stays literal\n\"\"\"#"
    );

    // Standard `\(...)` and raw `\#(...)` / `\##(...)` interpolations with inner strings & comments.
    let interp = br#""a \(foo(")") /* ) */ + (1)) b" tail"#;
    let (end, closed) = skip_swift_string_at(interp, 0).unwrap();
    assert!(closed);
    assert_eq!(&interp[..end], br#""a \(foo(")") /* ) */ + (1)) b""#);

    let raw_interp = br##"#"raw \(not interp) \#(bar(")") /* /* ) */ */) end"# rest"##;
    let (end, closed) = skip_swift_string_at(raw_interp, 0).unwrap();
    assert!(closed);
    assert_eq!(
        &raw_interp[..end],
        br##"#"raw \(not interp) \#(bar(")") /* /* ) */ */) end"#"##
    );

    let raw2_interp = br###"##"raw \#(literal) \##(baz(#")"#)) end"## rest"###;
    let (end, closed) = skip_swift_string_at(raw2_interp, 0).unwrap();
    assert!(closed);
    assert_eq!(
        &raw2_interp[..end],
        br###"##"raw \#(literal) \##(baz(#")"#)) end"##"###
    );

    // Unterminated strings, escapes, and interpolations fail cleanly with `closed == false`.
    assert_eq!(
        skip_swift_string_at(b"\"unterminated", 0),
        Some((13, false))
    );
    assert_eq!(
        skip_swift_string_at(b"\"line1\nline2\"", 0),
        Some((6, false))
    );
    assert_eq!(
        skip_swift_string_at(b"\"line1\rline2\"", 0),
        Some((6, false))
    );
    assert_eq!(skip_swift_string_at(b"\"abc\\", 0), Some((5, false)));
    assert_eq!(
        skip_swift_string_at(b"\"\"\"\nunterminated", 0),
        Some((16, false))
    );
    assert_eq!(skip_swift_string_at(b"\"\\(unclosed", 0), Some((11, false)));
}

#[test]
fn find_swift_interpolation_close_handles_nested_parens_strings_comments_and_eof() {
    let simple = b"a + (b * c)) + tail";
    let (close, ok) = find_swift_interpolation_close(simple, 0);
    assert!(ok);
    assert_eq!(&simple[..close], b"a + (b * c))");

    // Inner strings (regular + raw), line comments, and nested block comments containing `)`.
    let complex = b"f(\")\", #\")\"#) // )\n + /* outer /* ) */ ) */ g(1)) after";
    let (close, ok) = find_swift_interpolation_close(complex, 0);
    assert!(ok);
    assert_eq!(
        &complex[..close],
        b"f(\")\", #\")\"#) // )\n + /* outer /* ) */ ) */ g(1))"
    );

    // Unterminated paren, inner string, or inner nested block comment returns `(len, false)`.
    let open_paren = b"a + (b * c)";
    assert_eq!(
        find_swift_interpolation_close(open_paren, 0),
        (open_paren.len(), false)
    );
    let open_str = b"f(\"unterminated)";
    assert_eq!(
        find_swift_interpolation_close(open_str, 0),
        (open_str.len(), false)
    );
    let open_comment = b"a /* outer /* inner */ )";
    assert_eq!(
        find_swift_interpolation_close(open_comment, 0),
        (open_comment.len(), false)
    );
}

#[test]
fn strip_swift_comments_and_strings_preserve_lines_and_handle_nested_comments_and_raw_strings() {
    let src = concat!(
        "let a = \"// keep /* inside */\" // strip line\n",
        "let b = #\"raw /* keep */ \\#(x /* inner */ + 1)\"# /* outer /* nested\n",
        "   still comment */ tail */ + 1\n",
        "let c = \"\"\"\n",
        "// multiline literal\n",
        "\"\"\"\n",
        "let café = #\"\"\"\n",
        "/* raw multiline */\n",
        "\"\"\"#\n",
    );

    let no_comments = strip_swift_comments(src);
    assert_eq!(
        no_comments.matches('\n').count(),
        src.matches('\n').count(),
        "strip_swift_comments must preserve exact newline count"
    );
    assert!(no_comments.contains("\"// keep /* inside */\""));
    assert!(no_comments.contains("#\"raw /* keep */ \\#(x /* inner */ + 1)\"#"));
    assert!(no_comments.contains("// multiline literal"));
    assert!(no_comments.contains("/* raw multiline */"));
    assert!(no_comments.contains("let café ="));
    assert!(!no_comments.contains("strip line"));
    assert!(!no_comments.contains("still comment"));
    assert!(!no_comments.contains("tail */"));

    let stripped = strip_swift_comments_and_strings(src);
    assert_eq!(
        stripped.matches('\n').count(),
        src.matches('\n').count(),
        "strip_swift_comments_and_strings must preserve exact newline count"
    );
    assert!(stripped.contains("let a ="));
    assert!(stripped.contains("let b ="));
    assert!(stripped.contains("+ 1"));
    assert!(stripped.contains("let café ="));
    assert!(!stripped.contains("keep"));
    assert!(!stripped.contains("multiline literal"));
    assert!(!stripped.contains("raw multiline"));
    assert!(!stripped.contains("strip line"));
    assert!(!stripped.contains("still comment"));

    // Unterminated block comment and unterminated string do not panic or loop.
    let unclosed_comment = "let x = 1 /* outer /* inner\nlet hidden = 2";
    assert_eq!(strip_swift_comments(unclosed_comment).trim(), "let x = 1");
    assert_eq!(
        strip_swift_comments_and_strings(unclosed_comment).trim(),
        "let x = 1"
    );

    let unclosed_string = "let s = \"unterminated\nlet after = 2";
    assert_eq!(strip_swift_comments(unclosed_string), unclosed_string);
    let stripped_unclosed = strip_swift_comments_and_strings(unclosed_string);
    assert!(stripped_unclosed.contains("let s ="));
    assert!(stripped_unclosed.contains("let after = 2"));
    assert!(!stripped_unclosed.contains("unterminated"));
}
