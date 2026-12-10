#![cfg(all(target_os = "macos", feature = "oracle-tests"))]
//! Real-toolchain T1 oracle for `.xcframework` cryptographic signature verification and
//! `xcodebuild archive` `Signatures/*.signature` auditing (`ITMS-91065` / `ITMS-91061`).
//!
//! Uses real `/usr/bin/xcrun --sdk iphoneos clang`, `/usr/bin/xcodebuild -create-xcframework`,
//! `/usr/bin/codesign`, and `/usr/bin/xcodebuild archive` without mutating any macOS Keychain.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use xcloom_pack::preflight::preflight_artifact;
use xcloom_sign::der_cms::{build_self_signed_x509_cert_der, CodeSignPrivateKey};
use xcloom_sign::{sign_single_item_pure, SigningMaterial};

const VALID_PRIVACY_PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSPrivacyTracking</key>
    <false/>
    <key>NSPrivacyAccessedAPITypes</key>
    <array/>
</dict>
</plist>
"#;

fn iphoneos_sdk() -> String {
    let out = Command::new("/usr/bin/xcrun")
        .args(["--sdk", "iphoneos", "--show-sdk-path"])
        .output()
        .expect("xcrun --sdk iphoneos --show-sdk-path");
    assert!(
        out.status.success(),
        "failed to locate iphoneos SDK: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn write_framework_plist(path: &Path, name: &str, bundle_id: &str) {
    let mut dict = plist::Dictionary::new();
    dict.insert(
        "CFBundleIdentifier".into(),
        plist::Value::String(bundle_id.into()),
    );
    dict.insert(
        "CFBundleExecutable".into(),
        plist::Value::String(name.into()),
    );
    dict.insert("CFBundleName".into(), plist::Value::String(name.into()));
    dict.insert(
        "CFBundlePackageType".into(),
        plist::Value::String("FMWK".into()),
    );
    dict.insert(
        "CFBundleShortVersionString".into(),
        plist::Value::String("1.0".into()),
    );
    dict.insert("CFBundleVersion".into(), plist::Value::String("1".into()));
    dict.insert(
        "MinimumOSVersion".into(),
        plist::Value::String("16.0".into()),
    );
    dict.insert(
        "CFBundleSupportedPlatforms".into(),
        plist::Value::Array(vec![plist::Value::String("iPhoneOS".into())]),
    );
    plist::Value::Dictionary(dict).to_file_xml(path).unwrap();
}

fn build_real_xcframework(
    root: &Path,
    sdk: &str,
    name: &str,
    bundle_id: &str,
    with_privacy_manifest: bool,
) -> PathBuf {
    let stage = root.join(format!("stage_{name}"));
    let fw_dir = stage.join(format!("{name}.framework"));
    fs::create_dir_all(&fw_dir).unwrap();

    let src = stage.join(format!("{name}.c"));
    fs::write(&src, format!("int {name}_symbol(void) {{ return 1; }}\n")).unwrap();

    let out = Command::new("/usr/bin/xcrun")
        .args([
            "--sdk",
            "iphoneos",
            "clang",
            "-arch",
            "arm64",
            "-isysroot",
            sdk,
            "-mios-version-min=16.0",
            "-dynamiclib",
            "-install_name",
            &format!("@rpath/{name}.framework/{name}"),
            "-o",
        ])
        .arg(fw_dir.join(name))
        .arg(&src)
        .output()
        .expect("xcrun clang framework");
    assert!(
        out.status.success(),
        "clang failed for {name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    write_framework_plist(&fw_dir.join("Info.plist"), name, bundle_id);
    if with_privacy_manifest {
        fs::write(fw_dir.join("PrivacyInfo.xcprivacy"), VALID_PRIVACY_PLIST).unwrap();
    }

    let xcfw_path = root.join(format!("{name}.xcframework"));
    let xcb = Command::new("/usr/bin/xcodebuild")
        .arg("-create-xcframework")
        .arg("-framework")
        .arg(&fw_dir)
        .arg("-output")
        .arg(&xcfw_path)
        .output()
        .expect("xcodebuild -create-xcframework");
    assert!(
        xcb.status.success(),
        "xcodebuild -create-xcframework failed for {name}:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&xcb.stdout),
        String::from_utf8_lossy(&xcb.stderr)
    );
    xcfw_path
}

fn run_codesign_verify(path: &Path) -> std::process::Output {
    Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--verbose=4"])
        .arg(path)
        .output()
        .expect("/usr/bin/codesign --verify")
}

fn self_signed_vendor_material() -> SigningMaterial {
    let key = CodeSignPrivateKey::test_fixture_rsa_2048(0);
    let cert = build_self_signed_x509_cert_der(&key, "Oracle Vendor SDK", "US").unwrap();
    SigningMaterial::Certificate {
        certs_der: vec![cert],
        private_key: key,
        is_apple_issued: false,
    }
}

fn write_minimal_archive_project(project_root: &Path) -> PathBuf {
    let xcodeproj = project_root.join("SigOracleApp.xcodeproj");
    fs::create_dir_all(&xcodeproj).unwrap();
    fs::write(
        project_root.join("main.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();

    // Minimal deterministic pbxproj embedding Alamofire, Kingfisher, and SDWebImage xcframeworks.
    let pbxproj = r#"// !$*UTF8*$!
{
	archiveVersion = 1;
	classes = {
	};
	objectVersion = 56;
	objects = {

/* Begin PBXBuildFile section */
		100000000000000000000001 /* main.c in Sources */ = {isa = PBXBuildFile; fileRef = 200000000000000000000001 /* main.c */; };
		100000000000000000000002 /* Alamofire.xcframework in Frameworks */ = {isa = PBXBuildFile; fileRef = 200000000000000000000002 /* Alamofire.xcframework */; };
		100000000000000000000003 /* Alamofire.xcframework in Embed Frameworks */ = {isa = PBXBuildFile; fileRef = 200000000000000000000002 /* Alamofire.xcframework */; settings = {ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
		100000000000000000000004 /* Kingfisher.xcframework in Frameworks */ = {isa = PBXBuildFile; fileRef = 200000000000000000000003 /* Kingfisher.xcframework */; };
		100000000000000000000005 /* Kingfisher.xcframework in Embed Frameworks */ = {isa = PBXBuildFile; fileRef = 200000000000000000000003 /* Kingfisher.xcframework */; settings = {ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
		100000000000000000000006 /* SDWebImage.xcframework in Frameworks */ = {isa = PBXBuildFile; fileRef = 200000000000000000000004 /* SDWebImage.xcframework */; };
		100000000000000000000007 /* SDWebImage.xcframework in Embed Frameworks */ = {isa = PBXBuildFile; fileRef = 200000000000000000000004 /* SDWebImage.xcframework */; settings = {ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
/* End PBXBuildFile section */

/* Begin PBXCopyFilesBuildPhase section */
		300000000000000000000001 /* Embed Frameworks */ = {
			isa = PBXCopyFilesBuildPhase;
			buildActionMask = 2147483647;
			dstPath = "";
			dstSubfolderSpec = 10;
			files = (
				100000000000000000000003 /* Alamofire.xcframework in Embed Frameworks */,
				100000000000000000000005 /* Kingfisher.xcframework in Embed Frameworks */,
				100000000000000000000007 /* SDWebImage.xcframework in Embed Frameworks */,
			);
			name = "Embed Frameworks";
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXCopyFilesBuildPhase section */

/* Begin PBXFileReference section */
		200000000000000000000000 /* SigOracleApp.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = SigOracleApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		200000000000000000000001 /* main.c */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.c.c; path = main.c; sourceTree = "<group>"; };
		200000000000000000000002 /* Alamofire.xcframework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Alamofire.xcframework; sourceTree = "<group>"; };
		200000000000000000000003 /* Kingfisher.xcframework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = Kingfisher.xcframework; sourceTree = "<group>"; };
		200000000000000000000004 /* SDWebImage.xcframework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; path = SDWebImage.xcframework; sourceTree = "<group>"; };
/* End PBXFileReference section */

/* Begin PBXFrameworksBuildPhase section */
		400000000000000000000001 /* Frameworks */ = {
			isa = PBXFrameworksBuildPhase;
			buildActionMask = 2147483647;
			files = (
				100000000000000000000002 /* Alamofire.xcframework in Frameworks */,
				100000000000000000000004 /* Kingfisher.xcframework in Frameworks */,
				100000000000000000000006 /* SDWebImage.xcframework in Frameworks */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXFrameworksBuildPhase section */

/* Begin PBXGroup section */
		500000000000000000000001 = {
			isa = PBXGroup;
			children = (
				200000000000000000000001 /* main.c */,
				200000000000000000000002 /* Alamofire.xcframework */,
				200000000000000000000003 /* Kingfisher.xcframework */,
				200000000000000000000004 /* SDWebImage.xcframework */,
				500000000000000000000002 /* Products */,
			);
			sourceTree = "<group>";
		};
		500000000000000000000002 /* Products */ = {
			isa = PBXGroup;
			children = (
				200000000000000000000000 /* SigOracleApp.app */,
			);
			name = Products;
			sourceTree = "<group>";
		};
/* End PBXGroup section */

/* Begin PBXNativeTarget section */
		600000000000000000000001 /* SigOracleApp */ = {
			isa = PBXNativeTarget;
			buildConfigurationList = 900000000000000000000002 /* Build configuration list for PBXNativeTarget "SigOracleApp" */;
			buildPhases = (
				700000000000000000000001 /* Sources */,
				400000000000000000000001 /* Frameworks */,
				300000000000000000000001 /* Embed Frameworks */,
			);
			buildRules = (
			);
			dependencies = (
			);
			name = SigOracleApp;
			productName = SigOracleApp;
			productReference = 200000000000000000000000 /* SigOracleApp.app */;
			productType = "com.apple.product-type.application";
		};
/* End PBXNativeTarget section */

/* Begin PBXProject section */
		800000000000000000000001 /* Project object */ = {
			isa = PBXProject;
			attributes = {
				BuildIndependentTargetsInParallel = 1;
				LastUpgradeCheck = 1600;
			};
			buildConfigurationList = 900000000000000000000001 /* Build configuration list for PBXProject "SigOracleApp" */;
			compatibilityVersion = "Xcode 14.0";
			developmentRegion = en;
			hasScannedForEncodings = 0;
			knownRegions = (
				en,
			);
			mainGroup = 500000000000000000000001;
			productRefGroup = 500000000000000000000002 /* Products */;
			projectDirPath = "";
			projectRoot = "";
			targets = (
				600000000000000000000001 /* SigOracleApp */,
			);
		};
/* End PBXProject section */

/* Begin PBXSourcesBuildPhase section */
		700000000000000000000001 /* Sources */ = {
			isa = PBXSourcesBuildPhase;
			buildActionMask = 2147483647;
			files = (
				100000000000000000000001 /* main.c in Sources */,
			);
			runOnlyForDeploymentPostprocessing = 0;
		};
/* End PBXSourcesBuildPhase section */

/* Begin XCBuildConfiguration section */
		A00000000000000000000001 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				SDKROOT = iphoneos;
			};
			name = Release;
		};
		A00000000000000000000002 /* Release */ = {
			isa = XCBuildConfiguration;
			buildSettings = {
				CODE_SIGNING_ALLOWED = NO;
				CODE_SIGNING_REQUIRED = NO;
				CODE_SIGN_IDENTITY = "";
				CURRENT_PROJECT_VERSION = 1;
				GENERATE_INFOPLIST_FILE = YES;
				IPHONEOS_DEPLOYMENT_TARGET = 16.0;
				LD_RUNPATH_SEARCH_PATHS = (
					"$(inherited)",
					"@executable_path/Frameworks",
				);
				MARKETING_VERSION = 1.0;
				PRODUCT_BUNDLE_IDENTIFIER = com.example.sigoracle;
				PRODUCT_NAME = "$(TARGET_NAME)";
				SDKROOT = iphoneos;
				TARGETED_DEVICE_FAMILY = "1,2";
			};
			name = Release;
		};
/* End XCBuildConfiguration section */

/* Begin XCConfigurationList section */
		900000000000000000000001 /* Build configuration list for PBXProject "SigOracleApp" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				A00000000000000000000001 /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
		900000000000000000000002 /* Build configuration list for PBXNativeTarget "SigOracleApp" */ = {
			isa = XCConfigurationList;
			buildConfigurations = (
				A00000000000000000000002 /* Release */,
			);
			defaultConfigurationIsVisible = 0;
			defaultConfigurationName = Release;
		};
/* End XCConfigurationList section */
	};
	rootObject = 800000000000000000000001 /* Project object */;
}
"#;
    fs::write(xcodeproj.join("project.pbxproj"), pbxproj).unwrap();

    let schemes_dir = xcodeproj.join("xcshareddata/xcschemes");
    fs::create_dir_all(&schemes_dir).unwrap();
    let xcscheme = r#"<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="1600" version="1.7">
   <BuildAction parallelizeBuildables="YES" buildImplicitDependencies="YES">
      <BuildActionEntries>
         <BuildActionEntry buildForTesting="YES" buildForRunning="YES" buildForProfiling="YES" buildForArchiving="YES" buildForAnalyzing="YES">
            <BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="600000000000000000000001" BuildableName="SigOracleApp.app" BlueprintName="SigOracleApp" ReferencedContainer="container:SigOracleApp.xcodeproj"/>
         </BuildActionEntry>
      </BuildActionEntries>
   </BuildAction>
   <ArchiveAction buildConfiguration="Release" revealArchiveInOrganizer="NO"/>
</Scheme>
"#;
    fs::write(schemes_dir.join("SigOracleApp.xcscheme"), xcscheme).unwrap();
    xcodeproj
}

#[test]
fn real_codesign_and_xcodebuild_archive_xcframework_signature_oracle() {
    let sdk = iphoneos_sdk();
    let td = tempfile::tempdir().expect("tempdir");

    // --- Part 1: Standalone .xcframework cryptographic verification vs `/usr/bin/codesign` ---
    let standalone_dir = td.path().join("standalone");
    fs::create_dir_all(&standalone_dir).unwrap();
    let xcfw = build_real_xcframework(
        &standalone_dir,
        &sdk,
        "Alamofire",
        "org.alamofire.Alamofire",
        false,
    );

    // 1a. Unsigned & missing privacy manifest -> both ITMS-91065 and ITMS-91061 errors.
    let rep_unsigned = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(!rep_unsigned.ok);
    assert!(rep_unsigned
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "error"));
    assert!(rep_unsigned
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91061" && i.severity == "error"));

    // 1b. Add slice PrivacyInfo.xcprivacy + ad-hoc sign via real `/usr/bin/codesign --sign -`.
    fs::write(
        xcfw.join("ios-arm64/Alamofire.framework/PrivacyInfo.xcprivacy"),
        VALID_PRIVACY_PLIST,
    )
    .unwrap();
    let cs_adhoc = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&xcfw)
        .output()
        .expect("/usr/bin/codesign --sign -");
    assert!(
        cs_adhoc.status.success(),
        "codesign ad-hoc failed: {}",
        String::from_utf8_lossy(&cs_adhoc.stderr)
    );
    let verify_adhoc = run_codesign_verify(&xcfw);
    assert!(
        verify_adhoc.status.success(),
        "codesign --verify failed on ad-hoc xcframework: {}",
        String::from_utf8_lossy(&verify_adhoc.stderr)
    );
    let rep_adhoc = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(!rep_adhoc.ok);
    assert!(
        rep_adhoc.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("ad-hoc")),
        "real codesign --sign - xcframework must fail ITMS-91065: {:?}",
        rep_adhoc.issues
    );
    assert!(!rep_adhoc.issues.iter().any(|i| i.code == "ITMS-91061"));

    // 1c. Real CMS self-signed signature -> `/usr/bin/codesign --verify --strict` passes AND
    //     preflight_artifact succeeds with ITMS-91065 warning (no error).
    let vendor_mat = self_signed_vendor_material();
    sign_single_item_pure(&xcfw, "", None, &vendor_mat).unwrap();
    let verify_signed = run_codesign_verify(&xcfw);
    assert!(
        verify_signed.status.success(),
        "codesign --verify --strict failed on self-signed xcframework: {}",
        String::from_utf8_lossy(&verify_signed.stderr)
    );
    let rep_signed = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(
        rep_signed.ok,
        "valid self-signed xcframework must pass with warning: {:?}",
        rep_signed.issues
    );
    assert!(
        rep_signed
            .issues
            .iter()
            .any(|i| i.code == "ITMS-91065" && i.severity == "warning"),
        "self-signed xcframework should emit ITMS-91065 warning: {:?}",
        rep_signed.issues
    );

    // 1d. Tamper Info.plist -> BOTH `/usr/bin/codesign --verify --strict` AND preflight_artifact fail.
    let info_path = xcfw.join("Info.plist");
    let mut info_xml = fs::read_to_string(&info_path).unwrap();
    info_xml.push_str("\n<!-- tampered -->\n");
    fs::write(&info_path, info_xml).unwrap();

    let verify_tampered = run_codesign_verify(&xcfw);
    assert!(
        !verify_tampered.status.success(),
        "codesign --verify --strict should fail after tampering Info.plist"
    );
    let rep_tampered = preflight_artifact(&xcfw, "app-store").unwrap();
    assert!(
        !rep_tampered.ok,
        "preflight_artifact must fail closed after tampering Info.plist: {:?}",
        rep_tampered.issues
    );
    assert!(rep_tampered
        .issues
        .iter()
        .any(|i| i.code == "ITMS-91065" && i.severity == "error"));

    // --- Part 2: Real `xcodebuild archive` `Signatures/*.signature` emission & audit ---
    let proj_dir = td.path().join("archive_proj");
    fs::create_dir_all(&proj_dir).unwrap();

    let alamofire_xcfw = build_real_xcframework(
        &proj_dir,
        &sdk,
        "Alamofire",
        "org.alamofire.Alamofire",
        true,
    );
    sign_single_item_pure(&alamofire_xcfw, "", None, &vendor_mat).unwrap();

    let kingfisher_xcfw = build_real_xcframework(
        &proj_dir,
        &sdk,
        "Kingfisher",
        "com.onevcat.Kingfisher",
        true,
    );
    let cs_kf = Command::new("/usr/bin/codesign")
        .args(["--force", "--sign", "-"])
        .arg(&kingfisher_xcfw)
        .output()
        .expect("/usr/bin/codesign Kingfisher");
    assert!(
        cs_kf.status.success(),
        "codesign ad-hoc Kingfisher failed: {}",
        String::from_utf8_lossy(&cs_kf.stderr)
    );

    let _sdwebimage_xcfw = build_real_xcframework(
        &proj_dir,
        &sdk,
        "SDWebImage",
        "com.hackemist.SDWebImage",
        true,
    );

    let xcodeproj = write_minimal_archive_project(&proj_dir);
    let archive_path = td.path().join("SigOracleApp.xcarchive");
    let dd_path = td.path().join("DerivedData");
    let xcb_arch = Command::new("/usr/bin/xcodebuild")
        .args(["archive", "-project"])
        .arg(&xcodeproj)
        .args([
            "-scheme",
            "SigOracleApp",
            "-configuration",
            "Release",
            "-destination",
            "generic/platform=iOS",
            "-derivedDataPath",
        ])
        .arg(&dd_path)
        .arg("-archivePath")
        .arg(&archive_path)
        .args([
            "CODE_SIGNING_ALLOWED=NO",
            "CODE_SIGNING_REQUIRED=NO",
            "CODE_SIGN_IDENTITY=",
        ])
        .output()
        .expect("xcodebuild archive");
    assert!(
        xcb_arch.status.success(),
        "xcodebuild archive failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&xcb_arch.stdout),
        String::from_utf8_lossy(&xcb_arch.stderr)
    );

    // Confirm Xcode produced real Signatures/*.signature records.
    let sigs_dir = archive_path.join("Signatures");
    assert!(
        sigs_dir
            .join("Alamofire.xcframework-ios.signature")
            .is_file(),
        "expected Xcode to emit Alamofire.xcframework-ios.signature"
    );
    assert!(
        sigs_dir
            .join("Kingfisher.xcframework-ios.signature")
            .is_file(),
        "expected Xcode to emit Kingfisher.xcframework-ios.signature"
    );
    assert!(
        sigs_dir
            .join("SDWebImage.xcframework-ios.signature")
            .is_file(),
        "expected Xcode to emit SDWebImage.xcframework-ios.signature"
    );

    let rep_archive = preflight_artifact(&archive_path, "app-store").unwrap();
    assert!(
        !rep_archive
            .unchecked_boundaries
            .iter()
            .any(|b| b.contains("ITMS-91065")),
        "real xcodebuild archive with Signatures/ must clear ITMS-91065 unchecked boundary: {:?}",
        rep_archive.unchecked_boundaries
    );
    assert!(
        rep_archive.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("SDWebImage")
            && i.message.contains("signed=false")),
        "expected ITMS-91065 error for unsigned SDWebImage in real archive: {:?}",
        rep_archive.issues
    );
    assert!(
        rep_archive.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("Kingfisher")
            && i.message.contains("ad-hoc")),
        "expected ITMS-91065 error for ad-hoc Kingfisher in real archive: {:?}",
        rep_archive.issues
    );
    assert!(
        rep_archive.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "warning"
            && i.message.contains("Alamofire")
            && i.message.contains("SelfSigned")),
        "expected ITMS-91065 warning (not error) for SelfSigned Alamofire in real archive: {:?}",
        rep_archive.issues
    );
    assert!(
        !rep_archive.issues.iter().any(|i| i.code == "ITMS-91065"
            && i.severity == "error"
            && i.message.contains("Alamofire")),
        "SelfSigned Alamofire must not be emitted as error: {:?}",
        rep_archive.issues
    );
}
