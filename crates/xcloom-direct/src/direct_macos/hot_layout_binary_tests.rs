#[cfg(all(test, target_os = "macos", feature = "oracle-tests"))]
mod oracle_tests {
    use super::super::*;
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
}

#[cfg(test)]
mod unit_tests {
    use super::super::*;

    #[test]
    fn malformed_macho_and_stripped_baselines_fail_closed_without_panic_or_oom() {
        // 1. Truncated / garbage Mach-O slices return clean Err without panicking.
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
            },
        );
        let patch = SwiftBinaryAbi {
            types: patch_types.clone(),
            conformances_by_owner: BTreeMap::new(),
            unresolved_conformances: BTreeSet::new(),
            has_fieldmd_section: true,
        };
        let stripped_baseline = SwiftBinaryAbi {
            types: BTreeMap::new(),
            conformances_by_owner: BTreeMap::new(),
            unresolved_conformances: BTreeSet::new(),
            has_fieldmd_section: true,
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
}
