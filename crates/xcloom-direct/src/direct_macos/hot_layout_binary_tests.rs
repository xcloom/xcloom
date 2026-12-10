#[cfg(all(test, target_os = "macos", feature = "oracle-tests"))]
mod oracle_tests {
    use super::super::*;
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    fn macos_sdk_path() -> String {
        let out = Command::new("/usr/bin/xcrun")
            .args(["--show-sdk-path"])
            .output()
            .expect("xcrun --show-sdk-path");
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn compile_baseline_exe(td: &Path, sdk: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let exe = td.join("BaselineApp");
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args([
            "swiftc",
            "-parse-as-library",
            "-module-name",
            "Demo",
            "-Xfrontend",
            "-enable-implicit-dynamic",
            "-enable-testing",
            "-sdk",
            sdk,
        ]);
        for (name, src) in files {
            let p = td.join(name);
            fs::write(&p, src).unwrap();
            cmd.arg(p);
        }
        cmd.arg("-o").arg(&exe);
        let out = cmd.output().expect("swiftc baseline exe");
        assert!(
            out.status.success(),
            "baseline swiftc failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    }

    fn compile_patch_obj(
        td: &Path,
        sdk: &str,
        primary_name: &str,
        files: &[(&str, &str)],
        extra_frontend_flags: &[&str],
    ) -> std::path::PathBuf {
        let obj = td.join(format!("{primary_name}.o"));
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args([
            "swiftc",
            "-c",
            "-parse-as-library",
            "-module-name",
            "Demo",
            "-Xfrontend",
            "-enable-implicit-dynamic",
            "-enable-testing",
            "-sdk",
            sdk,
        ]);
        for flag in extra_frontend_flags {
            cmd.arg("-Xfrontend").arg(flag);
        }
        // Compile all files in the module as one object or primary-file via output-file-map.
        let mut file_map = serde_json::Map::new();
        for (name, src) in files {
            let p = td.join(name);
            fs::write(&p, src).unwrap();
            let obj_for_file = if *name == primary_name {
                obj.clone()
            } else {
                td.join(format!("{name}.other.o"))
            };
            file_map.insert(
                p.display().to_string(),
                serde_json::json!({ "object": obj_for_file.display().to_string() }),
            );
            cmd.arg(&p);
        }
        let ofm_path = td.join("ofm.json");
        fs::write(&ofm_path, serde_json::to_vec(&file_map).unwrap()).unwrap();
        cmd.arg("-output-file-map").arg(&ofm_path);
        let out = cmd.output().expect("swiftc -c patch obj");
        assert!(
            out.status.success(),
            "patch swiftc -c failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    }

    #[test]
    fn real_swiftc_binary_abi_diff_catches_all_layout_vtable_generic_and_reflection_cases() {
        let sdk = macos_sdk_path();
        let td = TempDir::new().unwrap();

        let helper_v1 = r#"
public protocol P1 {}
public protocol P2 {}
public struct VMA: P1, P2 {
    public struct ExistingNested { public var v: Int = 0 }
    public var x: Int = 1
}
public struct VMB: P1, P2 { public var x: Int = 1; public var y: String = "" }
public func makeVM() -> VMA { VMA() }
"#;
        let main_v1 = r#"
import Foundation
import Observation
import SwiftUI

public struct MyView: View {
    @State private var count: Int = 0
    public var vm = makeVM()
    public var body: some View { Text("v1: \(count)") }
}

@Observable
public final class Model {
    public var title: String = "v1"
    public func label() -> String { title }
}

public class ServiceBase {
    public var n: Int = 0
    public func firstMethod() -> Int { 1 }
    public func secondMethod() -> Int { 2 }
}

public enum LoadState {
    case idle
    case ready(Int)
}

public struct GenBox<T: P1> {
    public var item: T
}

@main struct AppMain {
    static func main() {
        _ = (MyView(), Model(), ServiceBase(), LoadState.idle, GenBox(item: VMA()))
    }
}
"#;

        let base_dir = td.path().join("base");
        fs::create_dir_all(&base_dir).unwrap();
        let baseline_exe = compile_baseline_exe(
            &base_dir,
            &sdk,
            &[("Helper.swift", helper_v1), ("Main.swift", main_v1)],
        );

        // Case 1: Method body + SwiftUI body edit + brand-new type added -> MUST PASS (0 changes).
        let case1_dir = td.path().join("case1");
        fs::create_dir_all(&case1_dir).unwrap();
        let main_body_edit = format!(
            "{}\npublic struct BrandNewHelper {{ public var tag: String = \"ok\" }}\n",
            main_v1
                .replace("Text(\"v1: \\(count)\")", "Text(\"v2: \\(count + 1)\")")
                .replace(
                    "public func firstMethod() -> Int { 1 }",
                    "public func firstMethod() -> Int { 42 }"
                )
        );
        let obj1 = compile_patch_obj(
            &case1_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", helper_v1), ("Main.swift", &main_body_edit)],
            &[],
        );
        let diff1 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj1]);
        assert!(
            diff1.is_empty(),
            "Case 1 (body edit + brand-new type) must pass hot-patch, got: {diff1:?}"
        );

        // Case 2: Cross-file inferred `var vm = makeVM()` when `makeVM()` return type changes VMA -> VMB!
        let case2_dir = td.path().join("case2");
        fs::create_dir_all(&case2_dir).unwrap();
        let helper_v2 = helper_v1.replace(
            "public func makeVM() -> VMA { VMA() }",
            "public func makeVM() -> VMB { VMB() }",
        );
        let obj2 = compile_patch_obj(
            &case2_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", &helper_v2), ("Main.swift", main_v1)],
            &[],
        );
        let diff2 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj2]);
        assert!(
            diff2.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::FieldsChanged { mangled_base, .. } if mangled_base.contains("MyView")
            )),
            "Case 2 (cross-file makeVM() return type VMA->VMB) must be caught on MyView, got: {diff2:?}"
        );

        // Case 3: @State stored property type change (Int -> String) on SwiftUI View.
        let case3_dir = td.path().join("case3");
        fs::create_dir_all(&case3_dir).unwrap();
        let main_state_edit = main_v1.replace(
            "@State private var count: Int = 0",
            "@State private var count: String = \"0\"",
        );
        let obj3 = compile_patch_obj(
            &case3_dir,
            &sdk,
            "Main.swift",
            &[
                ("Helper.swift", helper_v1),
                ("Main.swift", &main_state_edit),
            ],
            &[],
        );
        let diff3 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj3]);
        assert!(
            diff3.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::FieldsChanged { mangled_base, .. } if mangled_base.contains("MyView")
            )),
            "Case 3 (@State Int->String) must be caught on MyView, got: {diff3:?}"
        );

        // Case 4: @Observable stored property added on Model.
        let case4_dir = td.path().join("case4");
        fs::create_dir_all(&case4_dir).unwrap();
        let main_obs_edit = main_v1.replace(
            "public var title: String = \"v1\"",
            "public var title: String = \"v1\"\n    public var extraFlag: Bool = false",
        );
        let obj4 = compile_patch_obj(
            &case4_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", helper_v1), ("Main.swift", &main_obs_edit)],
            &[],
        );
        let diff4 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj4]);
        assert!(
            diff4.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::FieldsChanged { mangled_base, .. } if mangled_base.contains("Model")
            )),
            "Case 4 (@Observable added stored prop) must be caught on Model, got: {diff4:?}"
        );

        // Case 5: Non-final class vtable method declaration order swap (firstMethod <-> secondMethod)!
        let case5_dir = td.path().join("case5");
        fs::create_dir_all(&case5_dir).unwrap();
        let main_vtable_swap = main_v1.replace(
            "    public func firstMethod() -> Int { 1 }\n    public func secondMethod() -> Int { 2 }",
            "    public func secondMethod() -> Int { 2 }\n    public func firstMethod() -> Int { 1 }",
        );
        let obj5 = compile_patch_obj(
            &case5_dir,
            &sdk,
            "Main.swift",
            &[
                ("Helper.swift", helper_v1),
                ("Main.swift", &main_vtable_swap),
            ],
            &[],
        );
        let diff5 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj5]);
        assert!(
            diff5.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. } if mangled_base.contains("ServiceBase")
            )),
            "Case 5 (vtable method order swap) must be caught on ServiceBase, got: {diff5:?}"
        );

        // Case 6: Enum case addition.
        let case6_dir = td.path().join("case6");
        fs::create_dir_all(&case6_dir).unwrap();
        let main_enum_edit = main_v1.replace(
            "    case ready(Int)",
            "    case ready(Int)\n    case failed(String)",
        );
        let obj6 = compile_patch_obj(
            &case6_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", helper_v1), ("Main.swift", &main_enum_edit)],
            &[],
        );
        let diff6 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj6]);
        assert!(
            diff6.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::FieldsChanged { mangled_base, .. } if mangled_base.contains("LoadState")
            )),
            "Case 6 (enum case added) must be caught on LoadState, got: {diff6:?}"
        );

        // Case 7: Generic constraint change (`GenBox<T: P1>` -> `GenBox<T: P2>`).
        let case7_dir = td.path().join("case7");
        fs::create_dir_all(&case7_dir).unwrap();
        let main_gen_edit =
            main_v1.replace("public struct GenBox<T: P1>", "public struct GenBox<T: P2>");
        let obj7 = compile_patch_obj(
            &case7_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", helper_v1), ("Main.swift", &main_gen_edit)],
            &[],
        );
        let diff7 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj7]);
        assert!(
            diff7.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::GenericSignatureChanged { mangled_base, .. } if mangled_base.contains("GenBox")
            )),
            "Case 7 (generic constraint P1->P2) must be caught on GenBox, got: {diff7:?}"
        );

        // Case 8: `-disable-reflection-names` -> MUST FAIL CLOSED!
        let case8_dir = td.path().join("case8");
        fs::create_dir_all(&case8_dir).unwrap();
        let obj8 = compile_patch_obj(
            &case8_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", helper_v1), ("Main.swift", main_v1)],
            &["-disable-reflection-names"],
        );
        let diff8 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj8]);
        assert!(
            diff8
                .iter()
                .any(|c| matches!(c, BinaryLayoutChange::UnverifiableReflectionMetadata { .. })),
            "Case 8 (-disable-reflection-names) must fail closed, got: {diff8:?}"
        );

        // Case 9: `-disable-reflection-metadata` -> MUST FAIL CLOSED!
        let case9_dir = td.path().join("case9");
        fs::create_dir_all(&case9_dir).unwrap();
        let obj9 = compile_patch_obj(
            &case9_dir,
            &sdk,
            "Main.swift",
            &[("Helper.swift", helper_v1), ("Main.swift", main_v1)],
            &["-disable-reflection-metadata"],
        );
        let diff9 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj9]);
        assert!(
            diff9
                .iter()
                .any(|c| matches!(c, BinaryLayoutChange::UnverifiableReflectionMetadata { .. })),
            "Case 9 (-disable-reflection-metadata) must fail closed, got: {diff9:?}"
        );

        // Case 10: Same-file conformance added (`extension LoadState: P1 {}`) -> MUST CATCH!
        let case10_dir = td.path().join("case10");
        fs::create_dir_all(&case10_dir).unwrap();
        let main_same_file_conf = format!("{main_v1}\nextension LoadState: P1 {{}}\n");
        let obj10 = compile_patch_obj(
            &case10_dir,
            &sdk,
            "Main.swift",
            &[
                ("Helper.swift", helper_v1),
                ("Main.swift", &main_same_file_conf),
            ],
            &[],
        );
        let diff10 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj10]);
        assert!(
            diff10.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::ConformanceAdded { mangled_base, .. } if mangled_base.contains("LoadState")
            )),
            "Case 10 (same-file conformance added) must catch LoadState, got: {diff10:?}"
        );

        // Case 11: Separate-file extension conformance (`extension LoadState: P2 {}` in Helper.swift,
        // which emits `_$s...Mc` with NO `Mn`/`MF` for `LoadState`) -> MUST CATCH!
        let case11_dir = td.path().join("case11");
        fs::create_dir_all(&case11_dir).unwrap();
        let helper_sep_conf = format!("{helper_v1}\nextension LoadState: P2 {{}}\n");
        let obj11 = compile_patch_obj(
            &case11_dir,
            &sdk,
            "Helper.swift",
            &[("Helper.swift", &helper_sep_conf), ("Main.swift", main_v1)],
            &[],
        );
        let diff11 = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj11]);
        assert!(
            diff11.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::ConformanceAdded { mangled_base, .. } if mangled_base.contains("LoadState")
            )),
            "Case 11 (separate-file extension conformance) must catch LoadState, got: {diff11:?}"
        );

        // Case 12: Nested-type `Mc` ownership isolation:
        // (a) Brand-new nested type `LoadState.NewNested: P1` MUST NOT attach to parent `LoadState` (0 changes).
        // (b) Existing nested type `extension VMA.ExistingNested: P1 {}` in separate file Main.swift
        //     MUST attach to `ExistingNested` (NOT `VMA`) and emit `ConformanceAdded`.
        let case12a_dir = td.path().join("case12a");
        fs::create_dir_all(&case12a_dir).unwrap();
        let main_new_nested = format!(
            "{main_v1}\nextension LoadState {{ public struct NewNested: P1 {{ public var z: Int = 0 }} }}\n"
        );
        let obj12a = compile_patch_obj(
            &case12a_dir,
            &sdk,
            "Main.swift",
            &[
                ("Helper.swift", helper_v1),
                ("Main.swift", &main_new_nested),
            ],
            &[],
        );
        let diff12a = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj12a]);
        assert!(
            diff12a.is_empty(),
            "Case 12a (brand-new nested type with conformance) must NOT falsely flag parent LoadState, got: {diff12a:?}"
        );

        let case12b_dir = td.path().join("case12b");
        fs::create_dir_all(&case12b_dir).unwrap();
        let main_existing_nested_conf =
            format!("{main_v1}\nextension VMA.ExistingNested: P1 {{}}\n");
        let obj12b = compile_patch_obj(
            &case12b_dir,
            &sdk,
            "Main.swift",
            &[
                ("Helper.swift", helper_v1),
                ("Main.swift", &main_existing_nested_conf),
            ],
            &[],
        );
        let diff12b = verify_patch_objects_against_baseline_binary(&baseline_exe, &[obj12b]);
        assert!(
            diff12b.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::ConformanceAdded { mangled_base, .. } if mangled_base.contains("ExistingNested")
            )),
            "Case 12b (separate-file conformance on existing nested type) must resolve to ExistingNested, got: {diff12b:?}"
        );
    }

    fn compile_objc_bridge_baseline(
        td: &Path,
        sdk: &str,
        src: &str,
        implicit_dynamic: bool,
    ) -> std::path::PathBuf {
        let exe = td.join("ObjcBridgeBaseline");
        let swift = td.join("Bridge.swift");
        fs::write(&swift, src).unwrap();
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args([
            "swiftc",
            "-parse-as-library",
            "-module-name",
            "MixedDemo",
            "-enable-testing",
            "-sdk",
            sdk,
        ]);
        if implicit_dynamic {
            cmd.args(["-Xfrontend", "-enable-implicit-dynamic"]);
        }
        cmd.arg(&swift).arg("-o").arg(&exe);
        let out = cmd.output().expect("swiftc objc bridge baseline");
        assert!(
            out.status.success(),
            "objc bridge baseline swiftc failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        exe
    }

    fn compile_objc_bridge_patch_obj(
        td: &Path,
        sdk: &str,
        src: &str,
        implicit_dynamic: bool,
    ) -> std::path::PathBuf {
        let obj = td.join("Bridge.o");
        let swift = td.join("Bridge.swift");
        fs::write(&swift, src).unwrap();
        let mut cmd = Command::new("/usr/bin/xcrun");
        cmd.args([
            "swiftc",
            "-c",
            "-parse-as-library",
            "-module-name",
            "MixedDemo",
            "-enable-testing",
            "-Xfrontend",
            "-enable-private-imports",
            "-sdk",
            sdk,
        ]);
        if implicit_dynamic {
            cmd.args(["-Xfrontend", "-enable-implicit-dynamic"]);
        }
        cmd.arg(&swift).arg("-o").arg(&obj);
        let out = cmd.output().expect("swiftc -c objc bridge patch");
        assert!(
            out.status.success(),
            "objc bridge patch swiftc -c failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        obj
    }

    #[test]
    fn real_swiftc_objc_nsobject_vtable_abi_parity_and_mutations() {
        let sdk = macos_sdk_path();
        let td = TempDir::new().unwrap();

        let bridge_v1 = r#"
import Foundation

@objc public class ObjcBridge: NSObject {
    public var stored: Int = 1
    @objc public class func doubledBase() -> Int { 2 }
    public func swiftFirst() -> Int { 10 }
    public func swiftSecond() -> Int { 20 }
}

@main struct BridgeMain {
    static func main() {
        let b = ObjcBridge()
        _ = ObjcBridge.doubledBase() + b.swiftFirst() + b.swiftSecond()
    }
}
"#;
        let bridge_body_edit = bridge_v1
            .replace("doubledBase() -> Int { 2 }", "doubledBase() -> Int { 3 }")
            .replace("swiftFirst() -> Int { 10 }", "swiftFirst() -> Int { 11 }");
        let bridge_vtable_added = bridge_v1.replace(
            "    public func swiftSecond() -> Int { 20 }",
            "    public func swiftSecond() -> Int { 20 }\n    public func swiftThird() -> Int { 30 }",
        );
        let bridge_vtable_reordered = bridge_v1.replace(
            "    public func swiftFirst() -> Int { 10 }\n    public func swiftSecond() -> Int { 20 }",
            "    public func swiftSecond() -> Int { 20 }\n    public func swiftFirst() -> Int { 10 }",
        );
        let bridge_stored_added = bridge_v1.replace(
            "    public var stored: Int = 1",
            "    public var stored: Int = 1\n    public var extra: Int = 2",
        );

        let base_plain_dir = td.path().join("base_plain");
        let base_dyn_dir = td.path().join("base_dyn");
        fs::create_dir_all(&base_plain_dir).unwrap();
        fs::create_dir_all(&base_dyn_dir).unwrap();
        let base_plain = compile_objc_bridge_baseline(&base_plain_dir, &sdk, bridge_v1, false);
        let base_dyn = compile_objc_bridge_baseline(&base_dyn_dir, &sdk, bridge_v1, true);

        // 1. Matching flags (both without `-enable-implicit-dynamic`): body-only edit passes.
        let p1_dir = td.path().join("p1_plain_body");
        fs::create_dir_all(&p1_dir).unwrap();
        let p1_obj = compile_objc_bridge_patch_obj(&p1_dir, &sdk, &bridge_body_edit, false);
        let d1 = verify_patch_objects_against_baseline_binary(
            &base_plain,
            std::slice::from_ref(&p1_obj),
        );
        assert!(
            d1.is_empty(),
            "matching non-implicit-dynamic body edit must pass, got: {d1:?}"
        );

        // 2. Matching flags (both with `-enable-implicit-dynamic`): body-only edit passes.
        let p2_dir = td.path().join("p2_dyn_body");
        fs::create_dir_all(&p2_dir).unwrap();
        let p2_obj = compile_objc_bridge_patch_obj(&p2_dir, &sdk, &bridge_body_edit, true);
        let d2 =
            verify_patch_objects_against_baseline_binary(&base_dyn, std::slice::from_ref(&p2_obj));
        assert!(
            d2.is_empty(),
            "matching implicit-dynamic body edit must pass, got: {d2:?}"
        );

        // 3. Mismatched `-enable-implicit-dynamic` in EITHER direction MUST fail closed with
        //    VtableOrderOrMethodsChanged because Swift adds/drops the `@objc` method's `Tq` slot
        //    and shifts `swiftFirst`/`swiftSecond` vtable offsets.
        let d_mismatch = verify_patch_objects_against_baseline_binary(&base_plain, &[p2_obj]);
        assert!(
            d_mismatch.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. }
                    if mangled_base.contains("ObjcBridge")
            )),
            "plain baseline vs implicit-dynamic patch must fail closed with VtableOrderOrMethodsChanged, got: {d_mismatch:?}"
        );
        let d_mismatch_rev = verify_patch_objects_against_baseline_binary(&base_dyn, &[p1_obj]);
        assert!(
            d_mismatch_rev.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. }
                    if mangled_base.contains("ObjcBridge")
            )),
            "implicit-dynamic baseline vs plain patch must fail closed with VtableOrderOrMethodsChanged, got: {d_mismatch_rev:?}"
        );

        // 4. Real vtable mutations (add + reorder) MUST fail closed in BOTH modes.
        for (label, base_exe, implicit_dynamic) in [
            ("plain", &base_plain, false),
            ("implicit_dynamic", &base_dyn, true),
        ] {
            let add_dir = td.path().join(format!("add_{label}"));
            fs::create_dir_all(&add_dir).unwrap();
            let add_obj = compile_objc_bridge_patch_obj(
                &add_dir,
                &sdk,
                &bridge_vtable_added,
                implicit_dynamic,
            );
            let d_add = verify_patch_objects_against_baseline_binary(base_exe, &[add_obj]);
            assert!(
                d_add.iter().any(|c| matches!(
                    c,
                    BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. }
                        if mangled_base.contains("ObjcBridge")
                )),
                "{label}: added non-final Swift method must trigger VtableOrderOrMethodsChanged, got: {d_add:?}"
            );

            let swap_dir = td.path().join(format!("swap_{label}"));
            fs::create_dir_all(&swap_dir).unwrap();
            let swap_obj = compile_objc_bridge_patch_obj(
                &swap_dir,
                &sdk,
                &bridge_vtable_reordered,
                implicit_dynamic,
            );
            let d_swap = verify_patch_objects_against_baseline_binary(base_exe, &[swap_obj]);
            assert!(
                d_swap.iter().any(|c| matches!(
                    c,
                    BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. }
                        if mangled_base.contains("ObjcBridge")
                )),
                "{label}: reordered Swift vtable methods must trigger VtableOrderOrMethodsChanged, got: {d_swap:?}"
            );

            let field_dir = td.path().join(format!("field_{label}"));
            fs::create_dir_all(&field_dir).unwrap();
            let field_obj = compile_objc_bridge_patch_obj(
                &field_dir,
                &sdk,
                &bridge_stored_added,
                implicit_dynamic,
            );
            let d_field = verify_patch_objects_against_baseline_binary(base_exe, &[field_obj]);
            assert!(
                d_field.iter().any(|c| matches!(
                    c,
                    BinaryLayoutChange::FieldsChanged { mangled_base, .. }
                        if mangled_base.contains("ObjcBridge")
                )),
                "{label}: added stored property must trigger FieldsChanged, got: {d_field:?}"
            );
        }
    }

    #[test]
    fn real_swiftc_catches_protocol_associatedtype_inheritance_and_objc_enum_raw_values() {
        let sdk = macos_sdk_path();
        let td = TempDir::new().unwrap();

        let base_src = r#"
import Foundation

public protocol FeedProto: Equatable {
    associatedtype Item
    associatedtype Tag
    func fetch() -> Item
}

public extension FeedProto {
    func describe() -> String { "v1" }
}

@objc public enum StatusCode: Int {
    case idle = 1
    case active = 2
}

public struct DummyHost {
    public var x: Int = 1
    public func run() -> Int { StatusCode.active.rawValue + x }
}

@main struct ProtoEnumMain {
    static func main() {
        _ = DummyHost().run()
    }
}
"#;
        let base_dir = td.path().join("base");
        fs::create_dir_all(&base_dir).unwrap();
        let base_exe = compile_baseline_exe(&base_dir, &sdk, &[("Main.swift", base_src)]);

        // 1. Body-only edit in protocol extension (separate from @objc enum file? No: put
        //    protocol in its own file so editing protocol extension doesn't recompile @objc enum).
        let proto_base = r#"
public protocol FeedProto: Equatable {
    associatedtype Item
    associatedtype Tag
    func fetch() -> Item
}

public extension FeedProto {
    func describe() -> String { "v1" }
}
"#;
        let objc_base = r#"
import Foundation

@objc public enum StatusCode: Int {
    case idle = 1
    case active = 2
}

public struct DummyHost {
    public var x: Int = 1
    public func run() -> Int { StatusCode.active.rawValue + x }
}

@main struct ProtoEnumMain {
    static func main() {
        _ = DummyHost().run()
    }
}
"#;
        let split_dir = td.path().join("split_base");
        fs::create_dir_all(&split_dir).unwrap();
        let split_exe = compile_baseline_exe(
            &split_dir,
            &sdk,
            &[("Proto.swift", proto_base), ("Main.swift", objc_base)],
        );

        let check_proto = |label: &str, edited_proto: &str| -> Vec<BinaryLayoutChange> {
            let d = td.path().join(format!("proto_{label}"));
            fs::create_dir_all(&d).unwrap();
            let obj = compile_patch_obj(
                &d,
                &sdk,
                "Proto.swift",
                &[("Proto.swift", edited_proto), ("Main.swift", objc_base)],
                &[],
            );
            verify_patch_objects_against_baseline_binary(&split_exe, &[obj])
        };

        // 1a. Protocol extension body edit passes cleanly (0 ABI changes).
        let diff_ok = check_proto("ext_body", &proto_base.replace("\"v1\"", "\"v2\""));
        assert!(
            diff_ok.is_empty(),
            "protocol extension body edit must pass, got: {diff_ok:?}"
        );

        // 1b. Adding an `associatedtype` MUST be caught.
        let diff_add = check_proto(
            "add_assoc",
            &proto_base.replace(
                "associatedtype Tag",
                "associatedtype Tag\n    associatedtype Extra",
            ),
        );
        assert!(
            diff_add.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. }
                    if mangled_base.contains("FeedProto")
            )),
            "adding protocol associatedtype must trigger VtableOrderOrMethodsChanged, got: {diff_add:?}"
        );

        // 1c. Reordering `associatedtype` declarations MUST be caught.
        let diff_reorder = check_proto(
            "reorder_assoc",
            &proto_base.replace(
                "    associatedtype Item\n    associatedtype Tag",
                "    associatedtype Tag\n    associatedtype Item",
            ),
        );
        assert!(
            diff_reorder.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::VtableOrderOrMethodsChanged { mangled_base, .. }
                    if mangled_base.contains("FeedProto")
            )),
            "reordering protocol associatedtypes must trigger VtableOrderOrMethodsChanged, got: {diff_reorder:?}"
        );

        // 1d. Changing protocol inheritance (`Equatable` -> `Hashable`) MUST be caught.
        let diff_inherit = check_proto(
            "inherit_hashable",
            &proto_base.replace(
                "protocol FeedProto: Equatable",
                "protocol FeedProto: Hashable",
            ),
        );
        assert!(
            diff_inherit.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::GenericSignatureChanged { mangled_base, .. }
                    if mangled_base.contains("FeedProto")
            )),
            "changing protocol inheritance must trigger GenericSignatureChanged, got: {diff_inherit:?}"
        );

        // 1e. Adding an `associatedtype` constraint (`associatedtype Item: Equatable`) MUST be caught.
        let diff_where = check_proto(
            "assoc_constraint",
            &proto_base.replace("associatedtype Item", "associatedtype Item: Equatable"),
        );
        assert!(
            diff_where.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::GenericSignatureChanged { mangled_base, .. }
                    if mangled_base.contains("FeedProto")
            )),
            "adding associatedtype constraint must trigger GenericSignatureChanged, got: {diff_where:?}"
        );

        // 2. `@objc enum` raw-value change (`case active = 2` -> `case active = 99`) AND
        //    adding a case (`case done = 3`) MUST fail closed via UnverifiableReflectionMetadata.
        for (label, edited_main) in [
            (
                "objc_raw_change",
                base_src.replace("case active = 2", "case active = 99"),
            ),
            (
                "objc_add_case",
                base_src.replace("case active = 2", "case active = 2\n    case done = 3"),
            ),
        ] {
            let d = td.path().join(label);
            fs::create_dir_all(&d).unwrap();
            let obj =
                compile_patch_obj(&d, &sdk, "Main.swift", &[("Main.swift", &edited_main)], &[]);
            let diff = verify_patch_objects_against_baseline_binary(&base_exe, &[obj]);
            assert!(
                diff.iter().any(|c| matches!(
                    c,
                    BinaryLayoutChange::UnverifiableReflectionMetadata { mangled_base, .. }
                        if mangled_base.contains("StatusCode")
                )),
                "{label}: @objc enum edit must fail closed, got: {diff:?}"
            );
        }

        // 3. Nominal type-kind swap (`struct DummyHost` -> `final class DummyHost`) changes Swift's
        //    mangled suffix from `V` to `C` and MUST fail closed with KindOrSuperclassChanged.
        let swapped_main = base_src.replace(
            "public struct DummyHost {\n    public var x: Int = 1",
            "public final class DummyHost {\n    public var x: Int = 1\n    public init() {}",
        );
        let d_swap = td.path().join("struct_to_class");
        fs::create_dir_all(&d_swap).unwrap();
        let swap_obj = compile_patch_obj(
            &d_swap,
            &sdk,
            "Main.swift",
            &[("Main.swift", &swapped_main)],
            &[],
        );
        let diff_swap = verify_patch_objects_against_baseline_binary(&base_exe, &[swap_obj]);
        assert!(
            diff_swap.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::KindOrSuperclassChanged { mangled_base, .. }
                    if mangled_base.contains("DummyHost")
            )),
            "struct -> final class swap must trigger KindOrSuperclassChanged, got: {diff_swap:?}"
        );

        // 4. Free-function-only opaque-result module (`PureOpaque`, ZERO `Mn`/`Mp` types, only
        //    defined `QOMQ`) populates `defined_swift_modules` so body-only patches pass.
        let po_dir = td.path().join("pure_opaque");
        fs::create_dir_all(&po_dir).unwrap();
        let po_src_a = po_dir.join("Card.swift");
        fs::write(
            &po_src_a,
            "import SwiftUI\npublic func makeCard() -> some View { Text(\"v1\") }\n",
        )
        .unwrap();
        let po_obj_a = po_dir.join("base.o");
        let po_obj_b = po_dir.join("patch.o");
        for (src_text, out_obj) in [
            (
                "import SwiftUI\npublic func makeCard() -> some View { Text(\"v1\") }\n",
                &po_obj_a,
            ),
            (
                "import SwiftUI\npublic func makeCard() -> some View { Text(\"v2\") }\n",
                &po_obj_b,
            ),
        ] {
            fs::write(&po_src_a, src_text).unwrap();
            let out = Command::new("/usr/bin/xcrun")
                .args([
                    "swiftc",
                    "-c",
                    "-parse-as-library",
                    "-Onone",
                    "-module-name",
                    "PureOpaque",
                    "-sdk",
                    &sdk,
                    "-Xfrontend",
                    "-enable-implicit-dynamic",
                ])
                .arg(&po_src_a)
                .arg("-o")
                .arg(out_obj)
                .output()
                .expect("swiftc PureOpaque");
            assert!(
                out.status.success(),
                "swiftc PureOpaque failed:\n{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
        let po_base_bytes = read_bounded_macho_bytes(&po_obj_a).unwrap();
        let po_base_abi = extract_swift_binary_abi(&po_base_bytes).unwrap();
        assert!(
            po_base_abi.types.is_empty(),
            "PureOpaque should define zero Mn/Mp descriptors"
        );
        assert!(
            po_base_abi.defined_swift_modules.contains("PureOpaque"),
            "PureOpaque QOMQ descriptor must populate defined_swift_modules: {:?}",
            po_base_abi.defined_swift_modules
        );
        let (po_diffs, _) = verify_patch_objects_against_baselines_with_overlay(
            std::slice::from_ref(&po_obj_a),
            "PureOpaque",
            true,
            &AcceptedPatchAbiOverlay::default(),
            &[po_obj_b],
        );
        assert!(
            po_diffs.is_empty(),
            "PureOpaque body-only patch must pass module-presence and ABI check, got: {po_diffs:?}"
        );
    }
}

#[cfg(test)]
mod unit_tests {
    use super::super::*;
    use std::fs;

    #[test]
    fn malformed_macho_and_stripped_baselines_fail_closed_without_panic_or_oom() {
        // 1. Truncated / garbage Mach-O slices and malformed Swift mangled names return cleanly
        //    without panicking or integer/UTF-8 slicing overflow.
        assert_eq!(
            extract_swift_mangled_module("_$s18446744073709551615A"),
            None
        );
        assert_eq!(extract_swift_mangled_module("_$s1é"), None);
        assert_eq!(extract_swift_mangled_module("_$s0A"), None);
        assert_eq!(extract_swift_mangled_module("_$s4Demo3BoxV"), Some("Demo"));
        assert!(extract_swift_binary_abi(&[]).is_err());
        assert!(extract_swift_binary_abi(&[0xcf, 0xfa, 0xed, 0xfe, 0, 0]).is_err());
        // FAT64 header magic with truncated body returns clean Err (not unsupported panic).
        let mut fat64 = Vec::new();
        fat64.extend_from_slice(&macho::FAT_MAGIC_64.to_be_bytes());
        fat64.extend_from_slice(&1u32.to_be_bytes());
        assert!(extract_swift_binary_abi(&fat64).is_err());

        // 2. Stripped baseline (empty types / missing __swift5_fieldmd) fails closed.
        let mut patch_types = BTreeMap::new();
        patch_types.insert(
            "_$s4Demo3FooV".to_string(),
            SwiftTypeAbi {
                mangled_base: "_$s4Demo3FooV".to_string(),
                descriptor_kind: DescriptorKind::Nominal,
                field_kind: Some(0),
                superclass: None,
                fields: Some(vec![SwiftFieldRecordAbi {
                    name: "x".into(),
                    flags: 0,
                    mangled_type: "Si".into(),
                }]),
                has_field_descriptor: true,
                reflection_names_present: true,
                ordered_tq_methods: Vec::new(),
                generic_header: None,
                generic_params: Vec::new(),
                generic_requirements: Vec::new(),
                conformances: BTreeSet::new(),
                protocol_flags: None,
                protocol_req_counts: None,
                associated_type_names: None,
                protocol_requirement_flags: Vec::new(),
            },
        );
        let patch = SwiftBinaryAbi {
            types: patch_types.clone(),
            conformances_by_owner: BTreeMap::new(),
            unresolved_conformances: BTreeSet::new(),
            has_fieldmd_section: true,
            opaque_types: BTreeMap::new(),
            defined_swift_modules: BTreeSet::new(),
        };
        let stripped_baseline = SwiftBinaryAbi {
            types: BTreeMap::new(),
            conformances_by_owner: BTreeMap::new(),
            unresolved_conformances: BTreeSet::new(),
            has_fieldmd_section: true,
            opaque_types: BTreeMap::new(),
            defined_swift_modules: BTreeSet::new(),
        };
        let d_stripped = diff_swift_binary_abi(&stripped_baseline, std::slice::from_ref(&patch));
        assert!(
            d_stripped
                .iter()
                .any(|c| matches!(c, BinaryLayoutChange::UnverifiableReflectionMetadata { .. })),
            "stripped baseline must fail closed: {d_stripped:?}"
        );

        // 3. Both sides disabling reflection metadata / reflection names must STILL fail closed.
        let mut no_refl_types = patch_types;
        let ty = no_refl_types.get_mut("_$s4Demo3FooV").unwrap();
        ty.has_field_descriptor = false;
        let no_refl = SwiftBinaryAbi {
            types: no_refl_types,
            conformances_by_owner: BTreeMap::new(),
            unresolved_conformances: BTreeSet::new(),
            has_fieldmd_section: true,
            opaque_types: BTreeMap::new(),
            defined_swift_modules: BTreeSet::new(),
        };
        let d_both_disabled = diff_swift_binary_abi(&no_refl, std::slice::from_ref(&no_refl));
        assert!(
            d_both_disabled
                .iter()
                .any(|c| matches!(c, BinaryLayoutChange::UnverifiableReflectionMetadata { .. })),
            "both sides disabling reflection must fail closed: {d_both_disabled:?}"
        );
    }

    #[test]
    fn opaque_underlying_type_changes_fail_closed_and_unchanged_ones_pass() {
        use OpaqueSubstitutions::{Read, Unreadable};
        const DECL: &str = "_$s4Demo9makeTokenQryF";
        let types = |names: &[&str]| Read(names.iter().map(|n| n.to_string()).collect());
        let abi = |with_types: bool, opaque: Vec<(&str, OpaqueSubstitutions)>| {
            let mut types_map = BTreeMap::new();
            if with_types {
                types_map.insert(
                    "_$s4Demo7PayloadV".to_string(),
                    SwiftTypeAbi {
                        mangled_base: "_$s4Demo7PayloadV".to_string(),
                        descriptor_kind: DescriptorKind::Nominal,
                        field_kind: Some(0),
                        superclass: None,
                        fields: Some(Vec::new()),
                        has_field_descriptor: true,
                        reflection_names_present: true,
                        ordered_tq_methods: Vec::new(),
                        generic_header: None,
                        generic_params: Vec::new(),
                        generic_requirements: Vec::new(),
                        conformances: BTreeSet::new(),
                        protocol_flags: None,
                        protocol_req_counts: None,
                        associated_type_names: None,
                        protocol_requirement_flags: Vec::new(),
                    },
                );
            }
            SwiftBinaryAbi {
                types: types_map,
                has_fieldmd_section: true,
                opaque_types: opaque
                    .into_iter()
                    .map(|(d, substitutions)| {
                        let abi = OpaqueTypeAbi {
                            replaceable: true,
                            substitutions,
                        };
                        (d.to_string(), abi)
                    })
                    .collect(),
                ..Default::default()
            }
        };
        let payload = || types(&["<_$s4Demo7PayloadVMn>"]);
        let any_view = || types(&["<_$s7SwiftUI7AnyViewVMn>"]);
        let unreadable = || Unreadable("generic context flags 0x1 are not decoded".into());

        #[derive(Debug, PartialEq)]
        enum Want {
            Pass,
            Changed,
            Unverifiable,
        }
        let cases = [
            (
                "same underlying type (erased some View)",
                abi(true, vec![(DECL, any_view())]),
                abi(false, vec![(DECL, any_view())]),
                Want::Pass,
            ),
            (
                "body-only edit keeps the underlying type",
                abi(true, vec![(DECL, payload())]),
                abi(false, vec![(DECL, payload())]),
                Want::Pass,
            ),
            (
                "underlying type changed",
                abi(true, vec![(DECL, payload())]),
                abi(false, vec![(DECL, types(&["<_$s4Demo10BigPayloadVMn>"]))]),
                Want::Changed,
            ),
            (
                "second underlying type added",
                abi(true, vec![(DECL, payload())]),
                abi(false, vec![(DECL, types(&["<_$s4Demo7PayloadVMn>", "Si"]))]),
                Want::Changed,
            ),
            (
                "declaration new in the patch",
                abi(true, vec![]),
                abi(false, vec![(DECL, payload())]),
                Want::Pass,
            ),
            (
                "patch descriptor unreadable",
                abi(true, vec![(DECL, payload())]),
                abi(false, vec![(DECL, unreadable())]),
                Want::Unverifiable,
            ),
            (
                "baseline descriptor unreadable",
                abi(true, vec![(DECL, unreadable())]),
                abi(false, vec![(DECL, payload())]),
                Want::Unverifiable,
            ),
            (
                "unreadable baseline descriptor the patch does not touch",
                abi(true, vec![("_$s4Demo5otherQryF", unreadable())]),
                abi(false, vec![(DECL, payload())]),
                Want::Pass,
            ),
            (
                "baseline declaration not replaceable (no QOMk or TX slot)",
                {
                    let mut b = abi(true, vec![(DECL, payload())]);
                    b.opaque_types.get_mut(DECL).unwrap().replaceable = false;
                    b
                },
                abi(false, vec![(DECL, any_view())]),
                Want::Pass,
            ),
            (
                "stripped baseline with only opaque declarations in the patch",
                abi(false, vec![]),
                abi(false, vec![(DECL, payload())]),
                Want::Unverifiable,
            ),
            (
                "free-function baseline (no type descriptors), body-only edit",
                abi(false, vec![(DECL, payload())]),
                abi(false, vec![(DECL, payload())]),
                Want::Pass,
            ),
            (
                "free-function baseline (no type descriptors), underlying type changed",
                abi(false, vec![(DECL, payload())]),
                abi(false, vec![(DECL, types(&["<_$s4Demo10BigPayloadVMn>"]))]),
                Want::Changed,
            ),
        ];
        for (name, baseline, patch, want) in cases {
            let changes = diff_swift_binary_abi(&baseline, std::slice::from_ref(&patch));
            let got = match changes.as_slice() {
                [] => Want::Pass,
                [BinaryLayoutChange::OpaqueUnderlyingTypeChanged { mangled_base, .. }]
                    if mangled_base == DECL =>
                {
                    Want::Changed
                }
                [BinaryLayoutChange::UnverifiableReflectionMetadata { .. }] => Want::Unverifiable,
                other => panic!("{name}: unexpected changes {other:?}"),
            };
            assert_eq!(got, want, "{name}: {changes:?}");
        }

        let changed = diff_swift_binary_abi(
            &abi(true, vec![(DECL, payload())]),
            &[abi(
                false,
                vec![(DECL, types(&["<_$s4Demo10BigPayloadVMn>"]))],
            )],
        );
        assert_eq!(
            changed[0].to_string(),
            "_$s4Demo9makeTokenQryF: underlying type of the opaque result type changed (<_$s4Demo7PayloadVMn> -> <_$s4Demo10BigPayloadVMn>); baseline code the patch does not replace would keep the old type's metadata"
        );
    }

    #[test]
    fn chained_fixups_multi_start_overflow_expands_and_bounds_cleanly() {
        // Synthetic `dyld_chained_starts_in_segment`: 22-byte header + 2 page_starts + 3 overflow starts.
        let mut blob = vec![0u8; 22];
        // page_start[0] = 0x0010 (single start), page_start[1] = 0x8000 | 2 (multi-start at index 2)
        blob.extend_from_slice(&0x0010u16.to_le_bytes());
        blob.extend_from_slice(&(0x8000u16 | 2).to_le_bytes());
        // overflow list starting at page_start[2]: 0x0020, 0x1040, 0x8000 | 0x2080 (LAST)
        blob.extend_from_slice(&0x0020u16.to_le_bytes());
        blob.extend_from_slice(&0x1040u16.to_le_bytes());
        blob.extend_from_slice(&(0x8000u16 | 0x2080).to_le_bytes());
        let seg_end = blob.len();

        assert!(collect_chained_page_starts(&blob, 0, seg_end, 0xFFFF).is_empty());
        assert_eq!(
            collect_chained_page_starts(&blob, 0, seg_end, 0x0010),
            vec![0x0010]
        );
        assert_eq!(
            collect_chained_page_starts(&blob, 0, seg_end, 0x8000 | 2),
            vec![0x0020, 0x1040, 0x2080]
        );
        // Hostile truncated overflow (no START_LAST bit within seg_end) terminates cleanly without OOB.
        assert_eq!(
            collect_chained_page_starts(&blob, 0, seg_end - 2, 0x8000 | 2),
            vec![0x0020, 0x1040]
        );
        assert!(collect_chained_page_starts(&blob, 0, seg_end, 0x8000 | 999).is_empty());
    }

    #[test]
    fn resolve_app_bundle_executable_follows_debug_dylib_and_two_layer_code_image() {
        let td = tempfile::tempdir().unwrap();
        let make_macho = |filetype: u32, dylib: Option<&str>| -> Vec<u8> {
            let mut cmds = Vec::new();
            let mut ncmds: u32 = 0;
            if let Some(p) = dylib {
                let raw_len = 24 + p.len() + 1;
                let cmdsize = (raw_len + 7) & !7;
                cmds.extend_from_slice(&0x0cu32.to_le_bytes()); // LC_LOAD_DYLIB
                cmds.extend_from_slice(&(cmdsize as u32).to_le_bytes());
                cmds.extend_from_slice(&24u32.to_le_bytes());
                cmds.extend_from_slice(&2u32.to_le_bytes());
                cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
                cmds.extend_from_slice(&0x0001_0000u32.to_le_bytes());
                cmds.extend_from_slice(p.as_bytes());
                cmds.push(0);
                while cmds.len() % 8 != 0 {
                    cmds.push(0);
                }
                ncmds += 1;
            }
            let mut out = Vec::with_capacity(32 + cmds.len());
            out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
            out.extend_from_slice(&0x0100_000cu32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&filetype.to_le_bytes());
            out.extend_from_slice(&ncmds.to_le_bytes());
            out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&cmds);
            out
        };

        // 1. XcodeDebugDylib
        let dbg_app = td.path().join("Dbg.app");
        fs::create_dir_all(&dbg_app).unwrap();
        fs::write(
            dbg_app.join("Info.plist"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Dbg</string></dict></plist>",
        )
        .unwrap();
        fs::write(
            dbg_app.join("Dbg"),
            make_macho(2, Some("@rpath/Dbg.debug.dylib")),
        )
        .unwrap();
        // Missing companion fails closed (None).
        assert_eq!(resolve_app_bundle_executable(&dbg_app), None);
        fs::write(dbg_app.join("Dbg.debug.dylib"), make_macho(6, None)).unwrap();
        assert_eq!(
            resolve_app_bundle_executable(&dbg_app),
            Some(dbg_app.join("Dbg.debug.dylib"))
        );

        // 2. XcloomTwoLayer
        let two_app = td.path().join("Two.app");
        fs::create_dir_all(two_app.join("Frameworks")).unwrap();
        fs::write(
            two_app.join("Info.plist"),
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><plist version=\"1.0\"><dict><key>CFBundleExecutable</key><string>Two</string><key>XCLoomCodeDylibRelPath</key><string>Frameworks/libXCLoomAppCode.dylib</string></dict></plist>",
        )
        .unwrap();
        fs::write(two_app.join("Two"), make_macho(2, None)).unwrap();
        fs::write(
            two_app.join("Frameworks/libXCLoomAppCode.dylib"),
            make_macho(6, None),
        )
        .unwrap();
        assert_eq!(
            resolve_app_bundle_executable(&two_app),
            Some(two_app.join("Frameworks/libXCLoomAppCode.dylib"))
        );
    }

    #[test]
    fn multi_patch_abi_overlay_and_module_presence_guard_fail_closed() {
        let make_ty = |base: &str, fields: Vec<(&str, &str)>| SwiftTypeAbi {
            mangled_base: base.into(),
            descriptor_kind: DescriptorKind::Nominal,
            field_kind: Some(1),
            superclass: None,
            fields: Some(
                fields
                    .into_iter()
                    .map(|(n, t)| SwiftFieldRecordAbi {
                        name: n.into(),
                        flags: 2,
                        mangled_type: t.into(),
                    })
                    .collect(),
            ),
            has_field_descriptor: true,
            reflection_names_present: true,
            ordered_tq_methods: Vec::new(),
            generic_header: None,
            generic_params: Vec::new(),
            generic_requirements: Vec::new(),
            conformances: BTreeSet::new(),
            protocol_flags: None,
            protocol_req_counts: None,
            associated_type_names: None,
            protocol_requirement_flags: Vec::new(),
        };

        let mut baseline = SwiftBinaryAbi {
            has_fieldmd_section: true,
            defined_swift_modules: BTreeSet::from(["Demo".to_string()]),
            ..Default::default()
        };
        baseline.types.insert(
            "_$s4Demo8ExistingV".into(),
            make_ty("_$s4Demo8ExistingV", vec![("a", "Si")]),
        );

        // Patch 1 adds a brand-new class `Counter { var n: Int }` and brand-new opaque decl.
        let mut patch1 = SwiftBinaryAbi {
            has_fieldmd_section: true,
            defined_swift_modules: BTreeSet::from(["Demo".to_string()]),
            ..Default::default()
        };
        patch1.types.insert(
            "_$s4Demo7CounterC".into(),
            make_ty("_$s4Demo7CounterC", vec![("n", "Si")]),
        );
        patch1.opaque_types.insert(
            "_$s4Demo7makeNewQryF".into(),
            OpaqueTypeAbi {
                replaceable: true,
                substitutions: OpaqueSubstitutions::Read(vec!["4Demo7PayloadV".into()]),
            },
        );
        assert!(diff_swift_binary_abi(&baseline, std::slice::from_ref(&patch1)).is_empty());

        // Extract overlay from accepted Patch 1 and merge onto baseline for Patch 2.
        let overlay = extract_new_abi_overlay(&baseline, &[patch1]);
        assert!(overlay.types.contains_key("_$s4Demo7CounterC"));
        assert!(overlay.opaque_types.contains_key("_$s4Demo7makeNewQryF"));
        let mut merged = baseline.clone();
        merge_overlay_into_baseline(&mut merged, &overlay);

        // Patch 2 mutates `Counter` (adds second field) and mutates `makeNew`'s opaque type.
        let mut patch2 = SwiftBinaryAbi {
            has_fieldmd_section: true,
            defined_swift_modules: BTreeSet::from(["Demo".to_string()]),
            ..Default::default()
        };
        patch2.types.insert(
            "_$s4Demo7CounterC".into(),
            make_ty("_$s4Demo7CounterC", vec![("n", "Si"), ("extra", "Si")]),
        );
        patch2.opaque_types.insert(
            "_$s4Demo7makeNewQryF".into(),
            OpaqueTypeAbi {
                replaceable: true,
                substitutions: OpaqueSubstitutions::Read(vec!["4Demo10BigPayloadV".into()]),
            },
        );
        let diffs = diff_swift_binary_abi(&merged, std::slice::from_ref(&patch2));
        assert!(
            diffs.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::FieldsChanged { mangled_base, .. }
                    if mangled_base == "_$s4Demo7CounterC"
            )),
            "Patch 2 mutating Counter introduced in Patch 1 must fail closed: {diffs:?}"
        );
        assert!(
            diffs.iter().any(|c| matches!(
                c,
                BinaryLayoutChange::OpaqueUnderlyingTypeChanged { mangled_base, .. }
                    if mangled_base == "_$s4Demo7makeNewQryF"
            )),
            "Patch 2 mutating opaque decl introduced in Patch 1 must fail closed: {diffs:?}"
        );

        // Module-presence guard rejects wrong host image that has 0 defined symbols for FeatureLib.
        let mut feat_patch = SwiftBinaryAbi {
            has_fieldmd_section: true,
            ..Default::default()
        };
        feat_patch.types.insert(
            "_$s10FeatureLib4CardV".into(),
            make_ty("_$s10FeatureLib4CardV", vec![("x", "Si")]),
        );
        let wrong_host = check_module_presence_in_baseline(
            "FeatureLib",
            &baseline,
            std::slice::from_ref(&feat_patch),
            "/build/App.app/App",
        );
        assert!(
            matches!(
                wrong_host,
                Some(BinaryLayoutChange::UnverifiableReflectionMetadata { .. })
            ),
            "baseline missing FeatureLib symbols must fail closed: {wrong_host:?}"
        );

        let mut right_baseline = baseline;
        right_baseline
            .defined_swift_modules
            .insert("FeatureLib".into());
        assert!(check_module_presence_in_baseline(
            "FeatureLib",
            &right_baseline,
            &[feat_patch],
            "/build/FeatureFw.framework/FeatureFw",
        )
        .is_none());

        // Type-kind swap guard catches `struct` -> `class` / `enum` / `protocol` even though the
        // Swift mangled suffix changes (`V` -> `C` / `O` / bare protocol stem).
        for (label, swapped_base, swapped_kind) in [
            (
                "struct_to_class",
                "_$s4Demo8ExistingC",
                DescriptorKind::Nominal,
            ),
            (
                "struct_to_enum",
                "_$s4Demo8ExistingO",
                DescriptorKind::Nominal,
            ),
            (
                "struct_to_protocol",
                "_$s4Demo8Existing",
                DescriptorKind::Protocol,
            ),
        ] {
            let mut ty = make_ty(swapped_base, vec![("a", "Si")]);
            ty.descriptor_kind = swapped_kind;
            let mut swap_patch = SwiftBinaryAbi {
                has_fieldmd_section: true,
                defined_swift_modules: BTreeSet::from(["Demo".to_string()]),
                ..Default::default()
            };
            swap_patch.types.insert(swapped_base.into(), ty);
            let d = diff_swift_binary_abi(&right_baseline, &[swap_patch]);
            assert!(
                d.iter().any(|c| matches!(
                    c,
                    BinaryLayoutChange::KindOrSuperclassChanged { mangled_base, .. }
                        if mangled_base == swapped_base
                )),
                "{label}: expected KindOrSuperclassChanged, got: {d:?}"
            );
        }

        // Free-function-only opaque-result module (`func makeCard() -> some View`, ZERO Mn/Mp
        // descriptors, only QOMQ) records its module in `defined_swift_modules` so body-only
        // patches pass module-presence verification and `diff_swift_binary_abi`.
        let mut pure_opaque_base = SwiftBinaryAbi {
            has_fieldmd_section: false,
            defined_swift_modules: BTreeSet::from(["PureOpaque".to_string()]),
            ..Default::default()
        };
        pure_opaque_base.opaque_types.insert(
            "_$s10PureOpaque8makeCardQryF".into(),
            OpaqueTypeAbi {
                replaceable: true,
                substitutions: OpaqueSubstitutions::Read(vec!["7SwiftUI7AnyViewV".into()]),
            },
        );
        let pure_opaque_patch = pure_opaque_base.clone();
        assert!(check_module_presence_in_baseline(
            "PureOpaque",
            &pure_opaque_base,
            std::slice::from_ref(&pure_opaque_patch),
            "/build/PureOpaque.framework/PureOpaque",
        )
        .is_none());
        assert!(diff_swift_binary_abi(&pure_opaque_base, &[pure_opaque_patch]).is_empty());
    }
}
