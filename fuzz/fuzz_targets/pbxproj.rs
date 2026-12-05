//! OpenStep-style `project.pbxproj` parser + target resolution (`PbxProject::parse_str`), plus the
//! `Package.swift` executable-product sniffer and `.xcstrings` JSON compiler in `xcloom-direct`.
#![no_main]
use std::path::Path;

use libfuzzer_sys::fuzz_target;
use xcloom_direct::PbxProject;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    // Non-existent root: these calls must never need to touch the filesystem.
    let root = Path::new("/nonexistent-xcloom-fuzz/Proj");
    let pbx = root.join("Proj.xcodeproj/project.pbxproj");
    if let Ok(proj) = PbxProject::parse_str(s, root, &pbx, "Debug") {
        if let Ok(t) = proj.select_application_target(None) {
            let _ = proj.topological_build_order(&t.id);
        }
    }
    let _ = xcloom_direct::parse_spm_executable_from_manifest_str(s);
    let _ = xcloom_direct::compile_xcstrings_json("Localizable", s);
});
