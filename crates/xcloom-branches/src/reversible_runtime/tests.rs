use super::*;

#[test]
fn branch_id_validation_blocks_path_traversal() {
    assert!(BranchSandboxManager::validate_branch_id("branch-1").is_ok());
    assert!(BranchSandboxManager::validate_branch_id("pr_42.v2").is_ok());
    assert!(BranchSandboxManager::validate_branch_id("feat/ocean-theme").is_ok());
    assert!(BranchSandboxManager::validate_branch_id("release/v1.2").is_ok());
    assert!(BranchSandboxManager::validate_branch_id("fix/issue-42/part.1").is_ok());

    for bad in [
        "",
        "..",
        "../etc",
        "../escape",
        "feat/..",
        "a/../b",
        "/abs",
        "feat/",
        "a//b",
        ".hidden",
        "feat/.hidden",
        "feat/.",
        "feat./bar",
        "foo.",
        "a\\b",
        "a\0b",
        "a\nb",
        "feat~ocean",
        "has space",
    ] {
        assert!(
            BranchSandboxManager::validate_branch_id(bad).is_err(),
            "expected '{bad:?}' to be rejected"
        );
    }

    assert_eq!(
        BranchSandboxManager::encode_branch_dir_slug("feat/ocean-theme").unwrap(),
        "feat~ocean-theme"
    );
    assert_eq!(
        BranchSandboxManager::decode_branch_dir_slug("feat~ocean-theme"),
        "feat/ocean-theme"
    );
    assert_eq!(
        BranchSandboxManager::encode_branch_dir_slug("branch-1").unwrap(),
        "branch-1"
    );
}

#[test]
fn sandbox_manager_handles_slash_branch_ids_with_single_component_slug() {
    let td = tempfile::tempdir().unwrap();
    let seed = td.path().join("seed");
    let branches = td.path().join("branches");
    fs::create_dir_all(&seed).unwrap();
    fs::write(seed.join("state.txt"), b"seed").unwrap();

    let mgr = BranchSandboxManager::new(&seed, &branches).unwrap();
    let slash_branch = mgr.ensure_branch("feat/ocean-theme").unwrap();
    let dash_branch = mgr.ensure_branch("feat-ocean-theme").unwrap();
    assert_ne!(slash_branch.path, dash_branch.path);
    assert_eq!(slash_branch.path.parent().unwrap(), branches.as_path());
    assert_eq!(
        slash_branch.path.file_name().unwrap().to_str().unwrap(),
        "feat~ocean-theme"
    );
    assert_eq!(
        mgr.list_branches().unwrap(),
        vec![
            "feat-ocean-theme".to_string(),
            "feat/ocean-theme".to_string(),
        ]
    );
    let reset = mgr.reset_branch("feat/ocean-theme").unwrap();
    assert_eq!(reset.path, slash_branch.path);
    assert!(mgr.remove_branch("feat/ocean-theme").unwrap());
    assert_eq!(
        mgr.list_branches().unwrap(),
        vec!["feat-ocean-theme".to_string()]
    );
}

#[test]
fn sandbox_manager_isolates_writes_and_resets_cleanly() {
    let td = tempfile::tempdir().unwrap();
    let seed = td.path().join("seed");
    let branches = td.path().join("branches");
    fs::create_dir_all(seed.join("nested")).unwrap();
    fs::write(seed.join("db.sqlite"), b"seed-clean").unwrap();
    fs::write(
        seed.join("nested").join("prefs.json"),
        b"{\"theme\":\"light\"}",
    )
    .unwrap();

    let mgr = BranchSandboxManager::new(&seed, &branches).unwrap();
    let b1 = mgr.ensure_branch("branch-1").unwrap();
    let b2 = mgr.ensure_branch("branch-2").unwrap();
    assert!(!b1.reused_existing);
    assert!(!b2.reused_existing);
    #[cfg(target_os = "macos")]
    {
        assert!(b1.used_apfs_clonefile);
        assert!(b2.used_apfs_clonefile);
    }

    fs::write(b1.path.join("db.sqlite"), b"dirty-from-branch1").unwrap();
    fs::write(b1.path.join("db.sqlite-wal"), b"wal-data").unwrap();
    assert_eq!(fs::read(b2.path.join("db.sqlite")).unwrap(), b"seed-clean");
    assert_eq!(fs::read(seed.join("db.sqlite")).unwrap(), b"seed-clean");

    let b1_again = mgr.ensure_branch("branch-1").unwrap();
    assert!(b1_again.reused_existing);
    assert_eq!(
        fs::read(b1_again.path.join("db.sqlite")).unwrap(),
        b"dirty-from-branch1"
    );

    let reset = mgr.reset_branch("branch-1").unwrap();
    assert!(!reset.reused_existing);
    #[cfg(target_os = "macos")]
    assert!(reset.used_apfs_clonefile);
    assert_eq!(
        fs::read(reset.path.join("db.sqlite")).unwrap(),
        b"seed-clean"
    );
    assert!(!reset.path.join("db.sqlite-wal").exists());
    assert_eq!(
        mgr.list_branches().unwrap(),
        vec!["branch-1".to_string(), "branch-2".to_string()]
    );
}

#[test]
fn runtime_c_source_skips_dyld_shared_cache_and_exports_required_symbols() {
    for marker in [
        "MH_DYLIB_IN_CACHE",
        "0x80000000u",
        "XCLOOM_MAX_LOADED_BRANCHES",
        "24u",
        "needs_cold_relaunch",
        "pthread_main_np()",
        "dispatch_sync_f",
        "dispatch_get_main_queue()",
        "XCLoomActiveBranch",
        "XCLoomApiBaseUrl",
        "/active_state.json",
        "XCLoomBranchApiRewriteProtocol",
        "xcloom_branch_switch",
        "xcloom_register_teardown_hook",
        "XCLOOM_API_BASE_URL",
        "xcloom_branch_switch_to",
        "dlopen_preflight",
        "CC_SHA256",
        "xcloom_branch_last_commit_writes",
        "xcloom_branch_last_patch_slot_writes",
        "/launch_attempts",
        "XCLoomBranchRuntime",
        "xcloom_branch_apply_hot_patch",
        "xcloom_branch_host_uuid",
        ".debug.dylib",
        "xcloom_branch_last_applied_swift_count",
        "xcloom_branch_last_applied_objc_count",
        "LC_UUID",
        "host_uuid",
        "SIMCTL_CHILD_XCLOOM_BRANCH_ID",
        "SIMCTL_CHILD_XCLOOM_BRANCH_BUNDLE_DYLIB",
        "SIMCTL_CHILD_XCLOOM_BRANCH_BACKEND_URL",
        "SIMCTL_CHILD_XCLOOM_BRANCH_LOG",
        "xcloom_branch_marker",
    ] {
        assert!(
            XCLOOM_BRANCH_RUNTIME_C.contains(marker),
            "XCLOOM_BRANCH_RUNTIME_C missing `{marker}`"
        );
    }
}

#[test]
fn regression_05_11_rejects_overlapping_seed_and_root_directories() {
    let td = tempfile::tempdir().unwrap();
    let seed = td.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    fs::write(seed.join("state.txt"), b"clean").unwrap();

    let root_inside_seed = seed.join("nested").join("sandbox_root");
    let err1 = ensure_disjoint_directories("seed", &seed, "root", &root_inside_seed).unwrap_err();
    assert!(err1.to_string().contains("inside"), "got: {err1}");
    assert!(!root_inside_seed.exists());

    let root_parent = td.path().to_path_buf();
    let err2 = ensure_disjoint_directories("seed", &seed, "root", &root_parent).unwrap_err();
    assert!(err2.to_string().contains("inside"), "got: {err2}");

    let err3 = ensure_disjoint_directories("seed", &seed, "root", &seed).unwrap_err();
    assert!(err3.to_string().contains("same directory"), "got: {err3}");

    assert!(BranchSandboxManager::new(&seed, seed.join("branches")).is_err());
    assert!(!seed.join("branches").exists());

    let sibling_root = td.path().join("sandboxes");
    ensure_disjoint_directories("seed", &seed, "root", &sibling_root).unwrap();
}

// T1: compiles an ObjC host and 27 patch dylibs with clang, then runs them (about 30 s).
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn runtime_c_hot_patch_is_additive_exceeds_24_saves_and_reports_host_uuid() {
    use std::process::Command;

    // The whole test is macOS-only (cfg above); on macOS a missing clang is a failure, not a skip.
    assert!(
        Path::new("/usr/bin/clang").is_file(),
        "/usr/bin/clang is required on macOS to compile the branch runtime harness (install the Xcode command line tools)"
    );
    let td = tempfile::tempdir().unwrap();
    let rt_c = td.path().join("branch_runtime.c");
    fs::write(&rt_c, XCLOOM_BRANCH_RUNTIME_C).unwrap();

    // Build a minimal ObjC host + 26 tiny patch dylibs to prove:
    // (1) xcloom_branch_host_uuid() returns a real 36-char Mach-O LC_UUID,
    // (2) xcloom_branch_apply_hot_patch() exceeds the 24-branch switch slot cap, and
    // (3) applying patch B does NOT restore/revert patch A's Obj-C method rebind!
    let harness_m = td.path().join("harness.m");
    let harness_src = r#"
#import <Foundation/Foundation.h>
#import <stdio.h>
#import <string.h>

extern int xcloom_branch_apply_hot_patch(const char *dylib_path);
extern const char *xcloom_branch_host_uuid(void);
extern const char *xcloom_branch_last_error(void);
extern size_t xcloom_branch_last_applied_objc_count(void);

@interface XCLoomPatchTargetA : NSObject
- (int)valA;
@end
@implementation XCLoomPatchTargetA
- (int)valA { return 1; }
@end

@interface XCLoomPatchTargetB : NSObject
- (int)valB;
@end
@implementation XCLoomPatchTargetB
- (int)valB { return 2; }
@end

int main(int argc, const char **argv) {
    @autoreleasepool {
        const char *uuid = xcloom_branch_host_uuid();
        if (!uuid || strlen(uuid) != 36) {
            fprintf(stderr, "invalid host uuid: %s\n", uuid ? uuid : "(null)");
            return 2;
        }
        XCLoomPatchTargetA *a = [XCLoomPatchTargetA new];
        XCLoomPatchTargetB *b = [XCLoomPatchTargetB new];
        if ([a valA] != 1 || [b valB] != 2) {
            fprintf(stderr, "baseline mismatch\n");
            return 3;
        }
        for (int i = 1; i < argc; i++) {
            int rc = xcloom_branch_apply_hot_patch(argv[i]);
            if (rc != 0) {
                fprintf(stderr, "patch %d failed: %s\n", i, xcloom_branch_last_error());
                return 4;
            }
        }
        int va = [a valA];
        int vb = [b valB];
        if (va != 100 || vb != 200) {
            fprintf(stderr, "additive hot patch failed: valA=%d valB=%d\n", va, vb);
            return 5;
        }
        printf("OK uuid=%s valA=%d valB=%d patches=%d\n", uuid, va, vb, argc - 1);
    }
    return 0;
}
"#;
    fs::write(&harness_m, harness_src).unwrap();

    let host_bin = td.path().join("host_harness");
    let compile_host = Command::new("/usr/bin/clang")
        .args(["-Wall", "-Wextra", "-framework", "Foundation", "-o"])
        .arg(&host_bin)
        .arg(&rt_c)
        .arg(&harness_m)
        .output()
        .expect("compile branch_runtime.c harness");
    assert!(
        compile_host.status.success(),
        "clang host harness failed:\n{}",
        String::from_utf8_lossy(&compile_host.stderr)
    );

    let mut dylib_args = Vec::new();
    // Patch 1 overrides XCLoomPatchTargetA.valA -> 100
    let patch_a_m = td.path().join("patch_a.m");
    fs::write(
        &patch_a_m,
        r#"
#import <Foundation/Foundation.h>
@interface XCLoomPatchTargetA : NSObject
- (int)valA;
@end
@implementation XCLoomPatchTargetA (PatchA)
- (int)valA { return 100; }
@end
"#,
    )
    .unwrap();
    let patch_a_dylib = td.path().join("patch_a.dylib");
    let st = Command::new("/usr/bin/clang")
        .args([
            "-dynamiclib",
            "-undefined",
            "dynamic_lookup",
            "-framework",
            "Foundation",
            "-o",
        ])
        .arg(&patch_a_dylib)
        .arg(&patch_a_m)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    dylib_args.push(patch_a_dylib);

    // Patch 2 overrides XCLoomPatchTargetB.valB -> 200 (must NOT revert Patch 1!)
    let patch_b_m = td.path().join("patch_b.m");
    fs::write(
        &patch_b_m,
        r#"
#import <Foundation/Foundation.h>
@interface XCLoomPatchTargetB : NSObject
- (int)valB;
@end
@implementation XCLoomPatchTargetB (PatchB)
- (int)valB { return 200; }
@end
"#,
    )
    .unwrap();
    let patch_b_dylib = td.path().join("patch_b.dylib");
    let st = Command::new("/usr/bin/clang")
        .args([
            "-dynamiclib",
            "-undefined",
            "dynamic_lookup",
            "-framework",
            "Foundation",
            "-o",
        ])
        .arg(&patch_b_dylib)
        .arg(&patch_b_m)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    dylib_args.push(patch_b_dylib);

    // 25 additional hot-patch dylibs (total = 27 > XCLOOM_MAX_LOADED_BRANCHES=24)
    let noop_c = td.path().join("noop.c");
    fs::write(&noop_c, "int xcloom_noop_patch_sym(void) { return 42; }\n").unwrap();
    let base_noop = td.path().join("noop_base.dylib");
    let st = Command::new("/usr/bin/clang")
        .args(["-dynamiclib", "-o"])
        .arg(&base_noop)
        .arg(&noop_c)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    for i in 0..25 {
        let dst = td.path().join(format!("noop_{i}.dylib"));
        fs::copy(&base_noop, &dst).unwrap();
        dylib_args.push(dst);
    }

    let run = Command::new(&host_bin)
        .args(&dylib_args)
        .output()
        .expect("run host_harness");
    assert!(
        run.status.success(),
        "host_harness failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(
        stdout.contains("valA=100 valB=200 patches=27"),
        "unexpected harness output: {stdout}"
    );
}

// T1: compiles a real macOS stub linking `@rpath/DebugHost.debug.dylib` with clang and proves
// `xcloom_branch_host_uuid()` agrees with host `resolve_executable_code_uuid` on the `.debug.dylib`
// UUID (not the stub's), and that `xcloom_branch_apply_hot_patch` rebinds a `TX` slot inside the
// companion `.debug.dylib` automatically at boot.
#[cfg(all(target_os = "macos", feature = "oracle-tests"))]
#[test]
fn runtime_c_resolves_debug_dylib_companion_uuid() {
    use std::process::Command;
    use std::time::Duration;
    use xcloom_core::process_guard::output_within;

    assert!(
        Path::new("/usr/bin/clang").is_file(),
        "/usr/bin/clang is required on macOS"
    );
    let td = tempfile::tempdir().unwrap();
    let rt_c = td.path().join("branch_runtime.c");
    fs::write(&rt_c, XCLOOM_BRANCH_RUNTIME_C).unwrap();

    // 1. Build `DebugHost.debug.dylib` holding the app symbol and a Swift-style `_$s...TX` slot.
    let dbg_c = td.path().join("dbg.c");
    fs::write(
        &dbg_c,
        r#"
#include <stddef.h>
static int xcloom_dbg_impl_v1(void) { return 7; }
struct xcloom_tx_slot { void *impl; void *next; };
__attribute__((visibility("default"), used))
struct xcloom_tx_slot _$s9DebugHost4bodyyyFTX __asm__("_$s9DebugHost4bodyyyFTX") = {
    (void *)&xcloom_dbg_impl_v1,
    NULL
};
int xcloom_debug_dylib_entry(void) {
    int (*fn)(void) = (int (*)(void))_$s9DebugHost4bodyyyFTX.impl;
    return fn();
}
"#,
    )
    .unwrap();
    let dbg_dylib = td.path().join("DebugHost.debug.dylib");
    let mut cmd = Command::new("/usr/bin/clang");
    cmd.args([
        "-dynamiclib",
        "-install_name",
        "@rpath/DebugHost.debug.dylib",
        "-o",
    ])
    .arg(&dbg_dylib)
    .arg(&dbg_c);
    let st = output_within(
        cmd,
        Duration::from_secs(30),
        true,
        "clang DebugHost.debug.dylib",
    )
    .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    // 2. Build a hot-patch dylib overriding `_$s9DebugHost4bodyyyF` (target of `_$s9DebugHost4bodyyyFTX`).
    let patch_c = td.path().join("patch_dbg.c");
    fs::write(
        &patch_c,
        r#"
__attribute__((visibility("default"), used))
int xcloom_dbg_impl_v2(void) __asm__("_$s9DebugHost4bodyyyF");
int xcloom_dbg_impl_v2(void) { return 777; }
"#,
    )
    .unwrap();
    let patch_dylib = td.path().join("patch_dbg.dylib");
    let mut cmd = Command::new("/usr/bin/clang");
    cmd.args(["-dynamiclib", "-o"])
        .arg(&patch_dylib)
        .arg(&patch_c);
    let st = output_within(cmd, Duration::from_secs(30), true, "clang patch_dbg.dylib").unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    // 3. Build `DebugHost` stub linking `@rpath/DebugHost.debug.dylib` + `branch_runtime.c`.
    let stub_m = td.path().join("stub.m");
    fs::write(
        &stub_m,
        r#"
#import <Foundation/Foundation.h>
#include <stdio.h>
#include <string.h>

extern int xcloom_debug_dylib_entry(void);
extern const char *xcloom_branch_host_uuid(void);
extern int xcloom_branch_snapshot_baseline(void);
extern int xcloom_branch_apply_hot_patch(const char *dylib_path);
extern size_t xcloom_branch_last_applied_swift_count(void);

int main(int argc, const char **argv) {
    @autoreleasepool {
        if (xcloom_debug_dylib_entry() != 7 || argc < 2) {
            return 2;
        }
        const char *u1 = xcloom_branch_host_uuid();
        const char *u2 = xcloom_branch_host_uuid();
        if (!u1 || u1[0] == '\0' || strcmp(u1, u2) != 0) {
            fprintf(stderr, "xcloom_branch_host_uuid was empty or unstable\n");
            return 3;
        }
        if (xcloom_branch_snapshot_baseline() < 1) {
            fprintf(stderr, "snapshot baseline did not capture debug dylib TX slot\n");
            return 4;
        }
        if (xcloom_branch_apply_hot_patch(argv[1]) != 0) {
            fprintf(stderr, "hot patch on debug dylib failed\n");
            return 5;
        }
        if (xcloom_branch_last_applied_swift_count() < 1 || xcloom_debug_dylib_entry() != 777) {
            fprintf(stderr, "debug dylib TX slot was not rebound: count=%zu val=%d\n",
                    xcloom_branch_last_applied_swift_count(), xcloom_debug_dylib_entry());
            return 6;
        }
        printf("HOST_UUID=%s\nREBOUND=%d\n", u1, xcloom_debug_dylib_entry());
    }
    return 0;
}
"#,
    )
    .unwrap();
    let stub_bin = td.path().join("DebugHost");
    let mut cmd = Command::new("/usr/bin/clang");
    cmd.args([
        "-Wall",
        "-Wextra",
        "-Werror",
        "-framework",
        "Foundation",
        "-Wl,-rpath,@executable_path",
        "-o",
    ])
    .arg(&stub_bin)
    .arg(&rt_c)
    .arg(&stub_m)
    .arg(&dbg_dylib);
    let st = output_within(cmd, Duration::from_secs(30), true, "clang DebugHost").unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );

    let stub_only_uuid = xcloom_core::macho::parse_macho_uuids(&stub_bin)
        .unwrap()
        .into_iter()
        .next()
        .unwrap()
        .uuid;
    let host_identity = xcloom_core::macho::resolve_executable_code_uuid(&stub_bin).unwrap();
    assert_eq!(host_identity.code_image_path, dbg_dylib);
    assert_ne!(host_identity.code_uuid, stub_only_uuid);

    let mut run_cmd = Command::new(&stub_bin);
    run_cmd.arg(&patch_dylib);
    let run = output_within(run_cmd, Duration::from_secs(15), true, "run DebugHost").unwrap();
    assert!(
        run.status.success(),
        "DebugHost failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    let out = String::from_utf8_lossy(&run.stdout);
    assert!(
        out.contains(&format!("HOST_UUID={}", host_identity.code_uuid)),
        "expected HOST_UUID={}, got:\n{out}",
        host_identity.code_uuid
    );
    assert!(
        out.contains("REBOUND=777"),
        "expected REBOUND=777, got:\n{out}"
    );
}
