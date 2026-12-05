use std::env;
use std::path::PathBuf;
use std::process::Command;

const DEFAULT_MACOSX_DEPLOYMENT_TARGET: &str = "14.0";

fn resolve_macos_deployment_target(raw: Option<&str>) -> String {
    let Some(candidate) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return DEFAULT_MACOSX_DEPLOYMENT_TARGET.to_string();
    };
    let parts: Vec<&str> = candidate.split('.').collect();
    let valid = (1..=3).contains(&parts.len())
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    if valid {
        candidate.to_string()
    } else {
        DEFAULT_MACOSX_DEPLOYMENT_TARGET.to_string()
    }
}

fn main() {
    println!("cargo:rerun-if-changed=src/duo_hinge_macos.m");
    println!("cargo:rerun-if-changed=src/capture_macos.m");
    println!("cargo:rerun-if-changed=src/ax_macos.m");
    println!("cargo:rerun-if-env-changed=MACOSX_DEPLOYMENT_TARGET");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let deployment_target =
        resolve_macos_deployment_target(env::var("MACOSX_DEPLOYMENT_TARGET").ok().as_deref());
    let version_min_flag = format!("-mmacosx-version-min={deployment_target}");

    let compile_objc = |src: &str, obj_name: &str, lib_name: &str| {
        let obj_path = out_dir.join(obj_name);
        let lib_path = out_dir.join(format!("lib{lib_name}.a"));
        let mut clang = Command::new("clang");
        clang
            .arg("-fobjc-arc")
            .arg("-O2")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(&version_min_flag);
        match target_arch.as_str() {
            "aarch64" => {
                clang.args(["-arch", "arm64"]);
            }
            "x86_64" => {
                clang.args(["-arch", "x86_64"]);
            }
            _ => {}
        }
        let status = clang
            .arg("-c")
            .arg(src)
            .arg("-o")
            .arg(&obj_path)
            .status()
            .unwrap_or_else(|e| panic!("invoke clang for {src}: {e}"));
        assert!(
            status.success(),
            "clang failed compiling {src} (exit={status})"
        );

        let ar_status = Command::new("ar")
            .arg("rcs")
            .arg(&lib_path)
            .arg(&obj_path)
            .status()
            .unwrap_or_else(|e| panic!("invoke ar for lib{lib_name}.a: {e}"));
        assert!(
            ar_status.success(),
            "ar failed archiving lib{lib_name}.a (exit={ar_status})"
        );
        println!("cargo:rustc-link-lib=static={lib_name}");
    };

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    compile_objc(
        "src/duo_hinge_macos.m",
        "duo_hinge_macos.o",
        "xcloom_duo_hinge",
    );
    compile_objc(
        "src/capture_macos.m",
        "capture_macos.o",
        "xcloom_sim_capture",
    );
    compile_objc("src/ax_macos.m", "ax_macos.o", "xcloom_sim_ax");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
    println!("cargo:rustc-link-lib=framework=CoreGraphics");
    println!("cargo:rustc-link-lib=framework=IOKit");
    println!("cargo:rustc-link-lib=framework=IOSurface");
}
