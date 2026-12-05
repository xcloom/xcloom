#![cfg(target_os = "macos")]
//! T1 Real Apple Oracle Tests: proves git 3-way text merge fails on real `.xcodeproj`,
//! then verifies `merge_pbxproj_3way` produces a project passing `/usr/bin/plutil -lint`,
//! real `/usr/bin/xcodebuild`, and executing the compiled Mach-O binary (`stdout == "42"`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;
use tempfile::TempDir;
use xcloom_merge::{
    merge_pbxproj_3way, parse_pbxproj, serialize_pbxproj, verify_pbxproj_integrity, MergeOutcome,
};

const PLUTIL_BIN: &str = "/usr/bin/plutil";
const XCODEBUILD_BIN: &str = "/usr/bin/xcodebuild";
const GIT_BIN: &str = "/usr/bin/git";

const TARGET_ID: &str = "770000000000000000000001";

fn require_apple_oracle_tools() {
    for bin in [PLUTIL_BIN, XCODEBUILD_BIN, GIT_BIN] {
        assert!(
            Path::new(bin).is_file(),
            "required Apple oracle binary missing: {bin} (skipping is forbidden)"
        );
    }
}

fn render_project_pbxproj(
    extra_file: Option<(&str, &str, &str)>, // (file_ref_id, build_file_id, file_name)
    extra_debug_setting: Option<(&str, &str)>,
) -> String {
    let extra_build_file_line = match extra_file {
        Some((fref, bf, name)) => format!(
            "\t\t{bf} /* {name} in Sources */ = {{isa = PBXBuildFile; fileRef = {fref} /* {name} */; }};\n"
        ),
        None => String::new(),
    };
    let extra_file_ref_line = match extra_file {
        Some((fref, _, name)) => format!(
            "\t\t{fref} /* {name} */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = {name}; sourceTree = \"<group>\"; }};\n"
        ),
        None => String::new(),
    };
    let extra_group_child_line = match extra_file {
        Some((fref, _, name)) => format!("\t\t\t\t{fref} /* {name} */,\n"),
        None => String::new(),
    };
    let extra_sources_line = match extra_file {
        Some((_, bf, name)) => format!("\t\t\t\t{bf} /* {name} in Sources */,\n"),
        None => String::new(),
    };
    let extra_setting_line = match extra_debug_setting {
        Some((k, v)) => format!("\t\t\t\t{k} = {v};\n"),
        None => String::new(),
    };

    format!(
        r#"// !$*UTF8*$!
{{
	archiveVersion = 1;
	classes = {{
	}};
	objectVersion = 56;
	objects = {{

/* Begin PBXBuildFile section */
		BB0000000000000000000101 /* Greet.swift in Sources */ = {{isa = PBXBuildFile; fileRef = AA0000000000000000000101 /* Greet.swift */; }};
		BB0000000000000000000102 /* main.swift in Sources */ = {{isa = PBXBuildFile; fileRef = AA0000000000000000000102 /* main.swift */; }};
{extra_build_file_line}/* End PBXBuildFile section */

/* Begin PBXFileReference section */
		330000000000000000000001 /* App */ = {{isa = PBXFileReference; explicitFileType = "compiled.mach-o.executable"; includeInIndex = 0; path = App; sourceTree = BUILT_PRODUCTS_DIR; }};
		AA0000000000000000000101 /* Greet.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = Greet.swift; sourceTree = "<group>"; }};
		AA0000000000000000000102 /* main.swift */ = {{isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = main.swift; sourceTree = "<group>"; }};
{extra_file_ref_line}/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
		550000000000000000000002 /* Frameworks */ = {{
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
		440000000000000000000001 = {{
			isa = PBXGroup;
			children = (
				440000000000000000000002 /* App */,
				440000000000000000000003 /* Products */,
			);
			sourceTree = "<group>";
		}};
		440000000000000000000002 /* App */ = {{
			isa = PBXGroup;
			children = (
				AA0000000000000000000101 /* Greet.swift */,
				AA0000000000000000000102 /* main.swift */,
{extra_group_child_line}			);
			path = App;
			sourceTree = "<group>";
		}};
		440000000000000000000003 /* Products */ = {{
			isa = PBXGroup;
			children = (
				330000000000000000000001 /* App */,
			);
			name = Products;
			sourceTree = "<group>";
		}};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		{TARGET_ID} /* App */ = {{
			isa = PBXNativeTarget;
			buildConfigurationList = 660000000000000000000004 /* Build configuration list for PBXNativeTarget "App" */;
			buildPhases = (
				550000000000000000000001 /* Sources */,
				550000000000000000000002 /* Frameworks */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = App;
			productName = App;
			productReference = 330000000000000000000001 /* App */;
			productType = "com.apple.product-type.tool";
		}};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		990000000000000000000001 /* Project object */ = {{
			isa = PBXProject;
			attributes = {{
				BuildIndependentTargetsInParallel = 1;
				LastSwiftUpdateCheck = 1600;
				LastUpgradeCheck = 1600;
			}};
			buildConfigurationList = 660000000000000000000002 /* Build configuration list for PBXProject "Merged" */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
				Base,
			);
			mainGroup = 440000000000000000000001;
			productRefGroup = 440000000000000000000003 /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				{TARGET_ID} /* App */,
			);
		}};
/* End PBXProject section */

/* Begin PBXSourcesBuildPhase section */
		550000000000000000000001 /* Sources */ = {{
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				BB0000000000000000000101 /* Greet.swift in Sources */,
				BB0000000000000000000102 /* main.swift in Sources */,
{extra_sources_line}			);
			runOnlyForDeploymentPostprocessing = 0;
		}};
/* End PBXSourcesBuildPhase section */

/* Begin XCBuildConfiguration section */
		660000000000000000000001 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				ALWAYS_SEARCH_USER_PATHS = NO;
				MACOSX_DEPLOYMENT_TARGET = 13.0;
				SDKROOT = macosx;
				SWIFT_VERSION = 5.0;
			}};
			name = Debug;
		}};
		660000000000000000000003 /* Debug */ = {{
			isa = XCBuildConfiguration;
			buildSettings = {{
				CODE_SIGN_STYLE = Manual;
				PRODUCT_NAME = "$(TARGET_NAME)";
{extra_setting_line}			}};
			name = Debug;
		}};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		660000000000000000000002 /* Build configuration list for PBXProject "Merged" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				660000000000000000000001 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
		660000000000000000000004 /* Build configuration list for PBXNativeTarget "App" */ = {{
			isa = XCConfigurationList;
			buildConfigurations = (
				660000000000000000000003 /* Debug */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Debug;
		}};
/* End XCConfigurationList section */
	}};
	rootObject = 990000000000000000000001 /* Project object */;
}}
"#
    )
}

fn render_shared_scheme() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme
   LastUpgradeVersion = "1600"
   version = "1.7">
   <BuildAction
      parallelizeBuildables = "YES"
      buildImplicitDependencies = "YES">
      <BuildActionEntries>
         <BuildActionEntry
            buildForTesting = "YES"
            buildForRunning = "YES"
            buildForProfiling = "YES"
            buildForArchiving = "YES"
            buildForAnalyzing = "YES">
            <BuildableReference
               BuildableIdentifier = "primary"
               BlueprintIdentifier = "{TARGET_ID}"
               BuildableName = "App"
               BlueprintName = "App"
               ReferencedContainer = "container:Merged.xcodeproj">
            </BuildableReference>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <LaunchAction
      buildConfiguration = "Debug"
      selectedDebuggerIdentifier = "Xcode.DebuggerFoundation.Debugger.LLDB"
      selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"
      launchStyle = "0"
      useCustomWorkingDirectory = "NO"
      ignoresPersistentStateOnLaunch = "NO"
      debugDocumentVersioning = "YES"
      debugServiceExtension = "internal"
      allowLocationSimulation = "YES">
      <BuildableProductRunnable
         runnableDebuggingMode = "0">
         <BuildableReference
            BuildableIdentifier = "primary"
            BlueprintIdentifier = "{TARGET_ID}"
            BuildableName = "App"
            BlueprintName = "App"
            ReferencedContainer = "container:Merged.xcodeproj">
         </BuildableReference>
      </BuildableProductRunnable>
   </LaunchAction>
</Scheme>
"#
    )
}

struct OracleRun {
    git_merge_exit_code: Option<i32>,
    git_merge_stdout: String,
    merged_pbxproj: String,
    commutative_match: bool,
    plutil_exit_code: Option<i32>,
    plutil_stderr: String,
    xcodebuild_exit_code: Option<i32>,
    xcodebuild_output: String,
    binary_exit_code: Option<i32>,
    binary_stdout: String,
}

fn run_once_xcodebuild_oracle() -> &'static OracleRun {
    static RESULT: OnceLock<OracleRun> = OnceLock::new();
    RESULT.get_or_init(|| {
        require_apple_oracle_tools();

        let tmp = TempDir::new().expect("create tempdir for T1 oracle");
        let work = tmp.path();

        // 1. Construct Base, Branch A (Alpha.swift + SWIFT_ACTIVE_COMPILATION_CONDITIONS),
        //    and Branch B (Beta.swift + SWIFT_OPTIMIZATION_LEVEL) colliding on exact same lines.
        let base_pbx = render_project_pbxproj(None, None);
        let branch_a_pbx = render_project_pbxproj(
            Some((
                "AA0000000000000000000201",
                "BB0000000000000000000201",
                "Alpha.swift",
            )),
            Some(("SWIFT_ACTIVE_COMPILATION_CONDITIONS", "BRANCH_A_ACTIVE")),
        );
        let branch_b_pbx = render_project_pbxproj(
            Some((
                "AA0000000000000000000301",
                "BB0000000000000000000301",
                "Beta.swift",
            )),
            Some(("SWIFT_OPTIMIZATION_LEVEL", "\"-Onone\"")),
        );

        let base_path = work.join("base.pbxproj");
        let ours_path = work.join("branch_a.pbxproj");
        let theirs_path = work.join("branch_b.pbxproj");
        fs::write(&base_path, &base_pbx).unwrap();
        fs::write(&ours_path, &branch_a_pbx).unwrap();
        fs::write(&theirs_path, &branch_b_pbx).unwrap();

        // 2. Prove standard `/usr/bin/git merge-file -p` FAILS with conflict markers.
        let git_out = Command::new(GIT_BIN)
            .args(["merge-file", "-p"])
            .arg(&ours_path)
            .arg(&base_path)
            .arg(&theirs_path)
            .output()
            .expect("spawn /usr/bin/git merge-file");

        let git_merge_exit_code = git_out.status.code();
        let git_merge_stdout = String::from_utf8_lossy(&git_out.stdout).into_owned();

        // 3. Semantic 3-way merge via `merge_pbxproj_3way` (and verify commutativity).
        let ab = merge_pbxproj_3way(&base_pbx, &branch_a_pbx, &branch_b_pbx)
            .expect("merge_pbxproj_3way(base, A, B)");
        let ba = merge_pbxproj_3way(&base_pbx, &branch_b_pbx, &branch_a_pbx)
            .expect("merge_pbxproj_3way(base, B, A)");
        let commutative_match = ab == ba;
        let merged = match ab {
            MergeOutcome::Clean(res) => res,
            MergeOutcome::Conflict(conflicts) => {
                panic!("expected clean semantic merge, got conflicts: {conflicts:?}")
            }
        };
        verify_pbxproj_integrity(&merged.document).expect("post-merge graph integrity must pass");

        // 4. Write real Merged.xcodeproj + Swift sources on disk.
        let xcodeproj_dir = work.join("Merged.xcodeproj");
        let schemes_dir = xcodeproj_dir.join("xcshareddata/xcschemes");
        let app_src_dir = work.join("App");
        let symroot = work.join("build_symroot");
        let objroot = work.join("build_objroot");
        fs::create_dir_all(&schemes_dir).unwrap();
        fs::create_dir_all(&app_src_dir).unwrap();
        fs::create_dir_all(&symroot).unwrap();
        fs::create_dir_all(&objroot).unwrap();

        let merged_pbx_path = xcodeproj_dir.join("project.pbxproj");
        fs::write(&merged_pbx_path, &merged.content).unwrap();
        fs::write(schemes_dir.join("App.xcscheme"), render_shared_scheme()).unwrap();

        // Base source (`greet()`), Branch A source (`alpha()` gated on merged build setting!),
        // Branch B source (`beta()`), and `main.swift` calling `alpha() + beta()`.
        fs::write(
            app_src_dir.join("Greet.swift"),
            "func greet() -> String { \"hello\" }\n",
        )
        .unwrap();
        fs::write(
            app_src_dir.join("Alpha.swift"),
            "#if BRANCH_A_ACTIVE\nfunc alpha() -> Int { 40 }\n#else\nfunc alpha() -> Int { -999 }\n#endif\n",
        )
        .unwrap();
        fs::write(
            app_src_dir.join("Beta.swift"),
            "func beta() -> Int { 2 }\n",
        )
        .unwrap();
        fs::write(
            app_src_dir.join("main.swift"),
            "let _ = greet()\nprint(alpha() + beta())\n",
        )
        .unwrap();

        // 5. Real Apple `/usr/bin/plutil -lint` check on merged `project.pbxproj`.
        let plutil_out = Command::new(PLUTIL_BIN)
            .arg("-lint")
            .arg(&merged_pbx_path)
            .output()
            .expect("spawn /usr/bin/plutil -lint");

        // 6. Real Apple `/usr/bin/xcodebuild` compilation of `Merged.xcodeproj`.
        let xb_out = Command::new(XCODEBUILD_BIN)
            .current_dir(work)
            .args([
                "-project",
                "Merged.xcodeproj",
                "-scheme",
                "App",
                "-configuration",
                "Debug",
            ])
            .arg(format!("SYMROOT={}", symroot.display()))
            .arg(format!("OBJROOT={}", objroot.display()))
            .arg("CODE_SIGNING_ALLOWED=NO")
            .arg("build")
            .output()
            .expect("spawn /usr/bin/xcodebuild");

        let mut xb_combined = String::from_utf8_lossy(&xb_out.stdout).into_owned();
        xb_combined.push_str(&String::from_utf8_lossy(&xb_out.stderr));

        // 7. Execute the compiled Mach-O binary and capture stdout.
        let binary_path = symroot.join("Debug/App");
        let (binary_exit_code, binary_stdout) = if xb_out.status.success() && binary_path.is_file()
        {
            let run_out = Command::new(&binary_path)
                .output()
                .expect("execute compiled Mach-O binary");
            (
                run_out.status.code(),
                String::from_utf8_lossy(&run_out.stdout).into_owned(),
            )
        } else {
            (None, String::new())
        };

        OracleRun {
            git_merge_exit_code,
            git_merge_stdout,
            merged_pbxproj: merged.content,
            commutative_match,
            plutil_exit_code: plutil_out.status.code(),
            plutil_stderr: String::from_utf8_lossy(&plutil_out.stderr).into_owned(),
            xcodebuild_exit_code: xb_out.status.code(),
            xcodebuild_output: xb_combined,
            binary_exit_code,
            binary_stdout,
        }
    })
}

#[test]
fn t1_git_merge_file_conflicts_while_semantic_merge_builds_and_runs_42() {
    let oracle = run_once_xcodebuild_oracle();

    // Step 1: Prove raw git merge-file fails with conflict markers
    assert_ne!(
        oracle.git_merge_exit_code,
        Some(0),
        "git merge-file must fail on colliding pbxproj lines"
    );
    assert!(
        oracle.git_merge_stdout.contains("<<<<<<<")
            && oracle.git_merge_stdout.contains("=======")
            && oracle.git_merge_stdout.contains(">>>>>>>"),
        "git merge-file output must contain standard conflict markers"
    );

    // Step 2: Semantic merge is commutative and passes plutil -lint
    assert!(
        oracle.commutative_match,
        "merge_pbxproj_3way(base, A, B) must equal merge_pbxproj_3way(base, B, A)"
    );
    assert_eq!(
        oracle.plutil_exit_code,
        Some(0),
        "/usr/bin/plutil -lint failed on merged project.pbxproj: {}",
        oracle.plutil_stderr
    );

    // Step 3: Real xcodebuild compiles the merged project cleanly
    assert_eq!(
        oracle.xcodebuild_exit_code,
        Some(0),
        "/usr/bin/xcodebuild failed:\n{}",
        oracle.xcodebuild_output
    );

    // Step 4: Compiled Mach-O binary executes and prints "42"
    // (proving Alpha.swift + Beta.swift + Branch A's BRANCH_A_ACTIVE build setting all merged cleanly)
    assert_eq!(
        oracle.binary_exit_code,
        Some(0),
        "compiled Mach-O binary exited non-zero"
    );
    assert_eq!(
        oracle.binary_stdout.trim(),
        "42",
        "expected compiled Mach-O stdout to equal \"42\", got {:?}",
        oracle.binary_stdout
    );

    // Step 5: Re-parsing the merged project.pbxproj preserves structural equivalence
    let doc = parse_pbxproj(&oracle.merged_pbxproj).expect("re-parse merged pbxproj");
    verify_pbxproj_integrity(&doc).expect("re-parsed integrity");
}

#[test]
fn t1_plutil_lint_validates_dedup_and_escaped_openstep_output() {
    require_apple_oracle_tools();
    let tmp = TempDir::new().unwrap();

    // Same-file independent addition with distinct random 24-hex IDs -> SHA-256 dedup -> plutil -lint
    let base = render_project_pbxproj(None, None);
    let branch_a = render_project_pbxproj(
        Some((
            "CC1111111111111111111111",
            "CC2222222222222222222222",
            "SharedHelper.swift",
        )),
        Some((
            "OTHER_SWIFT_FLAGS",
            "\"-DNOTE=\\\"hello\\\\nworld\\\" -DUTF8=中文\"",
        )),
    );
    let branch_b = render_project_pbxproj(
        Some((
            "DD1111111111111111111111",
            "DD2222222222222222222222",
            "SharedHelper.swift",
        )),
        Some(("SWIFT_OPTIMIZATION_LEVEL", "\"-Onone\"")),
    );

    let outcome = merge_pbxproj_3way(&base, &branch_a, &branch_b).expect("merge dedup");
    let res = outcome.into_clean().expect("dedup merge must succeed");
    assert_eq!(res.stats.objects_deduplicated, 2);

    // Verify re-serialization also passes real Apple plutil -lint
    let reparsed = parse_pbxproj(&res.content).expect("reparse dedup output");
    let canonical = serialize_pbxproj(&reparsed);
    let pbx_path = tmp.path().join("dedup.pbxproj");
    fs::write(&pbx_path, canonical).unwrap();

    let out = Command::new(PLUTIL_BIN)
        .arg("-lint")
        .arg(&pbx_path)
        .output()
        .expect("spawn /usr/bin/plutil");
    assert!(
        out.status.success(),
        "plutil -lint rejected deduplicated/escaped pbxproj: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn t1_plutil_roundtrip_verifies_openstep_escapes_and_hardened_merges() {
    require_apple_oracle_tools();
    let tmp = TempDir::new().unwrap();

    // 1. Differential OpenStep lexer/serializer check against real Apple `/usr/bin/plutil -convert json`.
    let edge_openstep = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {
		000000000000000000000001 = {
			isa = PBXProject;
			// line comment inside dictionary
			lower_u = "\u0041\ufoo";
			short_u = "\U41\U9z\U00410";
			surrogate = "\UD83D\UDE80";
			octal_nextstep = "\101\200\240\300\501";
			unquoted_url = https://example.com/org/repo.git;
			unquoted_slashes = foo//bar;
			'single quoted key' = 'it\'s ok';
		};
	};
	rootObject = 000000000000000000000001;
}
"#;
    let raw_path = tmp.path().join("edge_raw.pbxproj");
    fs::write(&raw_path, edge_openstep).unwrap();

    let raw_json_out = Command::new(PLUTIL_BIN)
        .args(["-convert", "json", "-o", "-"])
        .arg(&raw_path)
        .output()
        .expect("spawn plutil -convert json on raw OpenStep");
    assert!(
        raw_json_out.status.success(),
        "plutil rejected edge OpenStep input: {}",
        String::from_utf8_lossy(&raw_json_out.stderr)
    );
    let plutil_raw: serde_json::Value =
        serde_json::from_slice(&raw_json_out.stdout).expect("parse plutil JSON");

    let doc = parse_pbxproj(edge_openstep).expect("parse_pbxproj must accept valid OpenStep");
    let obj = doc.object_value("000000000000000000000001").unwrap();
    let plutil_obj = &plutil_raw["objects"]["000000000000000000000001"];

    for key in [
        "lower_u",
        "short_u",
        "surrogate",
        "octal_nextstep",
        "unquoted_url",
        "unquoted_slashes",
        "single quoted key",
    ] {
        assert_eq!(
            obj.get_str(key),
            plutil_obj[key].as_str(),
            "OpenStep decode mismatch vs Apple plutil for key `{key}`"
        );
    }

    // Re-serialize and verify Apple plutil -lint + JSON semantic identity on serialized output.
    let serialized = serialize_pbxproj(&doc);
    let ser_path = tmp.path().join("edge_serialized.pbxproj");
    fs::write(&ser_path, &serialized).unwrap();
    let ser_lint = Command::new(PLUTIL_BIN)
        .arg("-lint")
        .arg(&ser_path)
        .output()
        .expect("spawn plutil -lint on serialized OpenStep");
    assert!(
        ser_lint.status.success(),
        "plutil -lint rejected serialized OpenStep: {}",
        String::from_utf8_lossy(&ser_lint.stderr)
    );
    let ser_json_out = Command::new(PLUTIL_BIN)
        .args(["-convert", "json", "-o", "-"])
        .arg(&ser_path)
        .output()
        .expect("spawn plutil -convert json on serialized OpenStep");
    assert!(ser_json_out.status.success());
    let plutil_ser: serde_json::Value =
        serde_json::from_slice(&ser_json_out.stdout).expect("parse serialized plutil JSON");
    assert_eq!(
        plutil_raw, plutil_ser,
        "Apple plutil JSON must be identical before and after parse->serialize round-trip"
    );

    // 2. Verify serialized output with binary `<data>` literal also passes `plutil -lint`.
    let data_pbx = "// !$*UTF8*$!\n{\n\tarchiveVersion = 1;\n\tclasses = {};\n\tobjectVersion = 56;\n\tobjects = {\n\t\t000000000000000000000001 = {\n\t\t\tisa = PBXProject;\n\t\t\tblob = <dead beef 0102>;\n\t\t};\n\t};\n\trootObject = 000000000000000000000001;\n}\n";
    let data_doc = parse_pbxproj(data_pbx).expect("parse data literal");
    let data_ser = serialize_pbxproj(&data_doc);
    let data_path = tmp.path().join("data.pbxproj");
    fs::write(&data_path, &data_ser).unwrap();
    let data_lint = Command::new(PLUTIL_BIN)
        .arg("-lint")
        .arg(&data_path)
        .output()
        .expect("spawn plutil -lint on data literal pbxproj");
    assert!(
        data_lint.status.success(),
        "plutil -lint rejected data literal pbxproj: {}",
        String::from_utf8_lossy(&data_lint.stderr)
    );
}
