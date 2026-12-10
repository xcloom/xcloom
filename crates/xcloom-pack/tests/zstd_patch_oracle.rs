//! T1 real-toolchain Darwin loopback, bidirectional `zstd` CLI interoperability, and signed
//! `arm64` Mach-O dylib oracle for `zstd_patch`.
//!
//! Compiles two real `arm64` Mach-O dylibs (`v1.dylib` and `v2.dylib` separated by a 1-line edit)
//! with `/usr/bin/clang`, ad-hoc signs both with `/usr/bin/codesign`, encodes a `zstd -9
//! --patch-from` delta through `encode_patch_file_with_policy`, transfers manifest + patch over a
//! real Darwin TCP loopback (`127.0.0.1:0`), reconstructs `v2_reconstructed.dylib` via
//! `apply_patch_file`, verifies byte-exact SHA-256 and `/usr/bin/codesign --verify --strict`,
//! exercises both tampered-hash and matching-hash corrupt-payload loopback rejections, and proves
//! bidirectional byte-exact interoperability with the real `zstd` CLI (`--patch-from --long=28`).

#![cfg(all(target_os = "macos", feature = "oracle-tests"))]

use std::ffi::{CStr, CString};
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tempfile::TempDir;
use xcloom_core::fs_safe::read_bounded_regular_bytes;
use xcloom_core::process_guard::output_within;
use xcloom_pack::zstd_patch::{
    apply_patch_file, encode_patch_file_with_policy, DeltaApplyError, DeltaConfig,
    DeltaDeliveryPolicy, DeltaPatchManifest, DeltaTransferPlan, DEFAULT_COMPRESSION_LEVEL,
    DEFAULT_WINDOW_LOG, DELTA_PATCH_SCHEMA_VERSION, MAX_DELTA_INPUT_BYTES,
};

struct SignedDylibPairFixture {
    v1_bytes: Vec<u8>,
    v2_bytes: Vec<u8>,
}

static SIGNED_DYLIB_PAIR: OnceLock<SignedDylibPairFixture> = OnceLock::new();

fn generate_dylib_c_source(variant_v2: bool) -> String {
    let mut src = String::with_capacity(2 * 1024 * 1024);
    src.push_str("#include <stdint.h>\n\n");

    // Deterministic 512 KiB high-entropy constant table embedded in __TEXT,__const so plain
    // whole-file zstd cannot compress the dylib without --patch-from referencing v1.dylib.
    src.push_str("const uint8_t xcloom_oracle_table[524288] = {\n");
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    for _row in 0..(524_288 / 16) {
        for col in 0..16 {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let byte = (z & 0xff) as u8;
            let _ = write!(src, "0x{byte:02x},");
            if col == 15 {
                src.push('\n');
            }
        }
    }
    src.push_str("};\n\n");

    // 256 exported arm64 functions exercising real __TEXT,__text and symbol table sections.
    for idx in 0..256u32 {
        let salt = idx.wrapping_mul(0x9e37_79b1) ^ 0xa5a5_5a5a;
        let _ = writeln!(
            src,
            "__attribute__((visibility(\"default\"))) uint32_t xcloom_fn_{idx}(uint32_t x) {{ \
             uint32_t v = x ^ 0x{salt:08x}u; \
             return v + (uint32_t)xcloom_oracle_table[(v + {idx}u) & 0x7ffffu]; }}"
        );
    }

    // 1-line edit differentiating v1.dylib and v2.dylib.
    if variant_v2 {
        src.push_str(
            "\n__attribute__((visibility(\"default\"))) const char *xcloom_version_banner(void) {\n\
             \treturn \"xcloom-delta-oracle-v2-single-line-edit-payload\";\n\
             }\n\
             __attribute__((visibility(\"default\"))) uint32_t xcloom_hot_entry(uint32_t x) {\n\
             \treturn (xcloom_fn_42(x) ^ 0x4242u) + 7u;\n\
             }\n",
        );
    } else {
        src.push_str(
            "\n__attribute__((visibility(\"default\"))) const char *xcloom_version_banner(void) {\n\
             \treturn \"xcloom-delta-oracle-v1-baseline\";\n\
             }\n\
             __attribute__((visibility(\"default\"))) uint32_t xcloom_hot_entry(uint32_t x) {\n\
             \treturn xcloom_fn_42(x) ^ 0x1337u;\n\
             }\n",
        );
    }

    src
}

fn compile_and_sign_arm64_dylib(c_path: &Path, out_dylib: &Path) {
    let mut cc = Command::new("/usr/bin/clang");
    cc.args([
        "-arch",
        "arm64",
        "-dynamiclib",
        "-O2",
        "-Wl,-reproducible",
        "-install_name",
        "@rpath/libXCLoomDeltaOracle.dylib",
        "-o",
    ])
    .arg(out_dylib)
    .arg(c_path);
    let cc_out = output_within(cc, Duration::from_secs(60), true, "clang arm64 dylib")
        .expect("run /usr/bin/clang");
    assert!(
        cc_out.status.success(),
        "clang failed ({}):\nstdout:\n{}\nstderr:\n{}",
        cc_out.status,
        String::from_utf8_lossy(&cc_out.stdout),
        String::from_utf8_lossy(&cc_out.stderr),
    );

    let mut sign = Command::new("/usr/bin/codesign");
    sign.args(["-s", "-", "--force"]).arg(out_dylib);
    let sign_out = output_within(sign, Duration::from_secs(30), true, "codesign adhoc")
        .expect("run /usr/bin/codesign");
    assert!(
        sign_out.status.success(),
        "codesign sign failed ({}):\nstderr:\n{}",
        sign_out.status,
        String::from_utf8_lossy(&sign_out.stderr),
    );

    verify_codesign_strict(out_dylib);
}

fn verify_codesign_strict(dylib_path: &Path) {
    let mut verify = Command::new("/usr/bin/codesign");
    verify
        .args(["--verify", "--strict", "--verbose=2"])
        .arg(dylib_path);
    let out = output_within(verify, Duration::from_secs(30), true, "codesign verify")
        .expect("run /usr/bin/codesign --verify");
    assert!(
        out.status.success(),
        "codesign --verify --strict failed for '{}' ({}):\nstdout:\n{}\nstderr:\n{}",
        dylib_path.display(),
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn resolve_zstd_cli() -> PathBuf {
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join("zstd");
        if let Ok(meta) = fs::metadata(&candidate)
            && meta.is_file()
            && (meta.permissions().mode() & 0o111) != 0
        {
            return candidate;
        }
    }
    panic!(
        "executable `zstd` CLI is required on PATH for bidirectional zstd --patch-from interoperability oracle"
    );
}

fn signed_dylib_pair() -> &'static SignedDylibPairFixture {
    SIGNED_DYLIB_PAIR.get_or_init(|| {
        assert!(
            Path::new("/usr/bin/clang").is_file(),
            "/usr/bin/clang is required for T1 signed-dylib delta oracle"
        );
        assert!(
            Path::new("/usr/bin/codesign").is_file(),
            "/usr/bin/codesign is required for T1 signed-dylib delta oracle"
        );

        // Build inside a scoped TempDir dropped before returning so OnceLock never leaks temp
        // directories on process exit.
        let td = TempDir::new().expect("create oracle compile tempdir");
        let v1_c = td.path().join("v1.c");
        let v2_c = td.path().join("v2.c");
        let v1_dylib = td.path().join("v1.dylib");
        let v2_dylib = td.path().join("v2.dylib");

        fs::write(&v1_c, generate_dylib_c_source(false)).expect("write v1.c");
        fs::write(&v2_c, generate_dylib_c_source(true)).expect("write v2.c");

        compile_and_sign_arm64_dylib(&v1_c, &v1_dylib);
        compile_and_sign_arm64_dylib(&v2_c, &v2_dylib);

        let v1_bytes = read_bounded_regular_bytes(&v1_dylib, MAX_DELTA_INPUT_BYTES, None)
            .expect("read v1.dylib");
        let v2_bytes = read_bounded_regular_bytes(&v2_dylib, MAX_DELTA_INPUT_BYTES, None)
            .expect("read v2.dylib");
        assert_ne!(
            v1_bytes, v2_bytes,
            "v1.dylib and v2.dylib must differ after 1-line edit"
        );

        SignedDylibPairFixture { v1_bytes, v2_bytes }
    })
}

fn materialize_pair(work: &Path, fixture: &SignedDylibPairFixture) -> (PathBuf, PathBuf) {
    let v1_path = work.join("v1.dylib");
    let v2_path = work.join("v2.dylib");
    fs::write(&v1_path, &fixture.v1_bytes).expect("write v1.dylib");
    fs::write(&v2_path, &fixture.v2_bytes).expect("write v2.dylib");
    (v1_path, v2_path)
}

/// Transfer manifest JSON and patch payload over a real Darwin TCP loopback (`127.0.0.1:0`).
fn transfer_over_darwin_loopback(manifest_json: &[u8], patch_bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    let addr = listener.local_addr().expect("loopback local_addr");
    let timeout = Duration::from_secs(10);

    std::thread::scope(|scope| {
        let sender = scope.spawn(|| {
            let (mut stream, _peer) = listener.accept().expect("accept loopback receiver");
            stream
                .set_write_timeout(Some(timeout))
                .expect("set sender write timeout");
            let manifest_len =
                u32::try_from(manifest_json.len()).expect("manifest length fits u32");
            let patch_len = patch_bytes.len() as u64;
            stream
                .write_all(&manifest_len.to_be_bytes())
                .expect("write manifest len");
            stream.write_all(manifest_json).expect("write manifest");
            stream
                .write_all(&patch_len.to_be_bytes())
                .expect("write patch len");
            stream.write_all(patch_bytes).expect("write patch");
            stream.flush().expect("flush sender stream");
        });

        let mut client = TcpStream::connect(addr).expect("connect to loopback sender");
        client
            .set_read_timeout(Some(timeout))
            .expect("set receiver read timeout");

        let mut manifest_len_buf = [0u8; 4];
        client
            .read_exact(&mut manifest_len_buf)
            .expect("read manifest len");
        let manifest_len = u32::from_be_bytes(manifest_len_buf) as usize;
        let mut recv_manifest = vec![0u8; manifest_len];
        client
            .read_exact(&mut recv_manifest)
            .expect("read manifest json");

        let mut patch_len_buf = [0u8; 8];
        client
            .read_exact(&mut patch_len_buf)
            .expect("read patch len");
        let patch_len = u64::from_be_bytes(patch_len_buf) as usize;
        let mut recv_patch = vec![0u8; patch_len];
        client.read_exact(&mut recv_patch).expect("read patch");

        sender.join().expect("join loopback sender");
        (recv_manifest, recv_patch)
    })
}

fn dir_entries(dir: &Path) -> Vec<String> {
    let mut entries: Vec<String> = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| {
            entry
                .expect("dir entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn darwin_loopback_signed_arm64_dylib_delta_round_trip() {
    let fixture = signed_dylib_pair();
    let work = TempDir::new().expect("work tempdir");
    let (v1_path, v2_path) = materialize_pair(work.path(), fixture);
    let patch_path = work.path().join("v1_to_v2.zst");

    let policy = DeltaDeliveryPolicy::Enabled(DeltaConfig {
        compression_level: DEFAULT_COMPRESSION_LEVEL,
        window_log: DEFAULT_WINDOW_LOG,
        ..DeltaConfig::default()
    });
    let plan = encode_patch_file_with_policy(Some(&v1_path), &v2_path, &patch_path, &policy)
        .expect("encode signed arm64 dylib delta");
    let DeltaTransferPlan::DeltaPatch { manifest } = plan else {
        panic!("expected DeltaPatch plan for 1-line dylib edit, got {plan:?}");
    };

    let whole_zstd_bytes =
        zstd::bulk::compress(&fixture.v2_bytes, DEFAULT_COMPRESSION_LEVEL).expect("whole zstd -9");
    let v2_len = fixture.v2_bytes.len() as u64;
    let patch_len = manifest.patch_size_bytes;
    let ratio_pct = (patch_len as f64 / v2_len as f64) * 100.0;

    println!(
        "zstd_patch_oracle: v1={} B ({:.2} KiB), v2={} B ({:.2} KiB), whole_zstd9={} B ({:.2} KiB), \
         patch={} B ({:.2} KiB, {:.2}% of v2), wlog={}",
        fixture.v1_bytes.len(),
        fixture.v1_bytes.len() as f64 / 1024.0,
        v2_len,
        v2_len as f64 / 1024.0,
        whole_zstd_bytes.len(),
        whole_zstd_bytes.len() as f64 / 1024.0,
        patch_len,
        patch_len as f64 / 1024.0,
        ratio_pct,
        manifest.window_log,
    );

    assert!(
        patch_len * 10 < v2_len,
        "expected delta patch ({patch_len} B) < 10% of signed v2.dylib ({v2_len} B)"
    );
    assert!(
        patch_len * 10 < whole_zstd_bytes.len() as u64,
        "expected delta patch ({patch_len} B) < 10% of whole-file zstd -9 ({} B)",
        whole_zstd_bytes.len()
    );

    let manifest_json = manifest.to_json_bytes().expect("serialize manifest");
    let patch_bytes =
        read_bounded_regular_bytes(&patch_path, MAX_DELTA_INPUT_BYTES, None).expect("read patch");

    let (recv_manifest_bytes, recv_patch_bytes) =
        transfer_over_darwin_loopback(&manifest_json, &patch_bytes);
    let recv_manifest =
        DeltaPatchManifest::from_json_bytes(&recv_manifest_bytes).expect("parse received manifest");
    assert_eq!(recv_manifest, manifest);

    let recv_dir = work.path().join("receiver");
    let out_dir = recv_dir.join("out");
    fs::create_dir_all(&out_dir).expect("create receiver out dir");
    let recv_patch_path = recv_dir.join("received.zst");
    let reconstructed_path = out_dir.join("v2_reconstructed.dylib");
    fs::write(&recv_patch_path, &recv_patch_bytes).expect("write received patch");

    let report = apply_patch_file(
        &v1_path,
        &recv_patch_path,
        &recv_manifest,
        &reconstructed_path,
    )
    .expect("reconstruct signed v2.dylib via single-shot mmap decode");

    let reconstructed_bytes =
        read_bounded_regular_bytes(&reconstructed_path, MAX_DELTA_INPUT_BYTES, None)
            .expect("read reconstructed dylib");
    let expected_sha = hex::encode(Sha256::digest(&fixture.v2_bytes));
    let observed_sha = hex::encode(Sha256::digest(&reconstructed_bytes));

    assert_eq!(reconstructed_bytes, fixture.v2_bytes);
    assert_eq!(observed_sha, expected_sha);
    assert_eq!(report.target_sha256, expected_sha);
    assert_eq!(report.target_size_bytes, v2_len);

    verify_codesign_strict(&reconstructed_path);

    // Load the reconstructed signed arm64 dylib via real Darwin dlopen + dlsym (proves the
    // committed vnode is untainted for XNU code-signature enforcement, not killed with SIGKILL).
    let dylib_c = CString::new(reconstructed_path.as_os_str().as_bytes()).expect("dylib cstring");
    // SAFETY: `dylib_c` is a valid NUL-terminated path to our freshly reconstructed signed dylib.
    let handle = unsafe { libc::dlopen(dylib_c.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    if handle.is_null() {
        // SAFETY: `dlerror` returns either null or a valid NUL-terminated error message string.
        let err_ptr = unsafe { libc::dlerror() };
        let err_msg = if err_ptr.is_null() {
            "unknown dlopen error".to_string()
        } else {
            unsafe { CStr::from_ptr(err_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        panic!(
            "dlopen failed on reconstructed signed dylib '{}': {err_msg}",
            reconstructed_path.display()
        );
    }
    let sym_name = CString::new("xcloom_version_banner").expect("sym cstring");
    // SAFETY: `handle` is a valid non-null dlopen handle and `xcloom_version_banner` has C ABI
    // `const char *(*)(void)`.
    let sym = unsafe { libc::dlsym(handle, sym_name.as_ptr()) };
    assert!(!sym.is_null(), "dlsym(xcloom_version_banner) returned null");
    let banner = unsafe {
        let f: extern "C" fn() -> *const libc::c_char = std::mem::transmute(sym);
        CStr::from_ptr(f())
            .to_str()
            .expect("utf8 banner")
            .to_owned()
    };
    // SAFETY: `handle` was returned by `dlopen` above and is closed once.
    assert_eq!(unsafe { libc::dlclose(handle) }, 0, "dlclose failed");
    assert_eq!(banner, "xcloom-delta-oracle-v2-single-line-edit-payload");

    assert_eq!(
        dir_entries(&out_dir),
        vec!["v2_reconstructed.dylib".to_string()]
    );
}

#[test]
fn darwin_loopback_corrupt_patch_rejects_both_tampered_hash_and_libzstd_decode() {
    let fixture = signed_dylib_pair();
    let work = TempDir::new().expect("work tempdir");
    let (v1_path, v2_path) = materialize_pair(work.path(), fixture);
    let patch_path = work.path().join("v1_to_v2.zst");

    let policy = DeltaDeliveryPolicy::Enabled(DeltaConfig::default());
    let DeltaTransferPlan::DeltaPatch { manifest } =
        encode_patch_file_with_policy(Some(&v1_path), &v2_path, &patch_path, &policy)
            .expect("encode signed arm64 dylib delta")
    else {
        panic!("expected DeltaPatch plan");
    };

    let patch_bytes =
        read_bounded_regular_bytes(&patch_path, MAX_DELTA_INPUT_BYTES, None).expect("read patch");
    let mut corrupt_patch = patch_bytes.clone();
    let mid = corrupt_patch.len() / 2;
    corrupt_patch[mid] ^= 0x80;

    // Case 1: 1 byte flipped in transit without updating manifest.patch_sha256 (SHA check rejects).
    let manifest_json = manifest.to_json_bytes().expect("serialize manifest");
    let (recv_m1, recv_p1) = transfer_over_darwin_loopback(&manifest_json, &corrupt_patch);
    let m1 = DeltaPatchManifest::from_json_bytes(&recv_m1).expect("parse m1");

    let out_dir1 = work.path().join("out_sha_mismatch");
    fs::create_dir_all(&out_dir1).expect("mkdir out1");
    let p1_path = work.path().join("corrupt_sha_mismatch.zst");
    let target1 = out_dir1.join("v2_should_not_exist.dylib");
    fs::write(&p1_path, &recv_p1).expect("write p1");

    let err1 = apply_patch_file(&v1_path, &p1_path, &m1, &target1)
        .expect_err("tampered patch over loopback must fail closed");
    assert!(
        matches!(err1, DeltaApplyError::PatchCorrupt { .. })
            && err1.to_string().contains("SHA-256 mismatch"),
        "expected PatchCorrupt SHA-256 mismatch, got {err1:?}"
    );
    assert!(err1.should_fallback_to_whole_file());
    assert!(!target1.exists());
    assert!(dir_entries(&out_dir1).is_empty());

    // Case 2: manifest.patch_sha256 updated to match the corrupted bytes so the payload passes
    // SHA-256 verification and genuinely exercises libzstd decode rejection over loopback.
    let matching_sha_manifest = DeltaPatchManifest {
        patch_sha256: hex::encode(Sha256::digest(&corrupt_patch)),
        ..manifest
    };
    let m2_json = matching_sha_manifest.to_json_bytes().expect("serialize m2");
    let (recv_m2, recv_p2) = transfer_over_darwin_loopback(&m2_json, &corrupt_patch);
    let m2 = DeltaPatchManifest::from_json_bytes(&recv_m2).expect("parse m2");

    let out_dir2 = work.path().join("out_zstd_corrupt");
    fs::create_dir_all(&out_dir2).expect("mkdir out2");
    let p2_path = work.path().join("corrupt_zstd_decode.zst");
    let target2 = out_dir2.join("v2_should_not_exist.dylib");
    fs::write(&p2_path, &recv_p2).expect("write p2");

    let err2 = apply_patch_file(&v1_path, &p2_path, &m2, &target2)
        .expect_err("corrupt patch with matching SHA must fail inside libzstd decode");
    let err2_msg = err2.to_string();
    assert!(
        matches!(err2, DeltaApplyError::PatchCorrupt { .. })
            && err2_msg.contains("zstd")
            && !err2_msg.contains("SHA-256"),
        "expected PatchCorrupt from libzstd decode (not SHA check), got {err2:?}"
    );
    assert!(err2.should_fallback_to_whole_file());
    assert!(!target2.exists());
    assert!(dir_entries(&out_dir2).is_empty());
}

#[test]
fn zstd_cli_bidirectional_patch_from_interop_oracle() {
    let zstd_cli = resolve_zstd_cli();
    let fixture = signed_dylib_pair();
    let work = TempDir::new().expect("work tempdir");
    let (v1_path, v2_path) = materialize_pair(work.path(), fixture);

    // Direction 1: PR-encoded patch decoded by real `zstd -d --patch-from <v1> --long=28`.
    let pr_patch_path = work.path().join("pr_encoded.zst");
    let policy = DeltaDeliveryPolicy::Enabled(DeltaConfig::default());
    let DeltaTransferPlan::DeltaPatch { manifest } =
        encode_patch_file_with_policy(Some(&v1_path), &v2_path, &pr_patch_path, &policy)
            .expect("encode PR patch")
    else {
        panic!("expected DeltaPatch");
    };

    let cli_decoded_path = work.path().join("cli_decoded_v2.dylib");
    let mut dec_cmd = Command::new(&zstd_cli);
    dec_cmd
        .args(["-d", "-f", "--long=28"])
        .arg(format!("--patch-from={}", v1_path.display()))
        .arg(&pr_patch_path)
        .arg("-o")
        .arg(&cli_decoded_path);
    let dec_out = output_within(dec_cmd, Duration::from_secs(30), true, "zstd cli decode")
        .expect("run zstd -d --patch-from");
    assert!(
        dec_out.status.success(),
        "zstd CLI failed decoding PR patch ({}):\nstderr:\n{}",
        dec_out.status,
        String::from_utf8_lossy(&dec_out.stderr),
    );
    let cli_decoded_bytes =
        read_bounded_regular_bytes(&cli_decoded_path, MAX_DELTA_INPUT_BYTES, None)
            .expect("read cli decoded v2");
    assert_eq!(cli_decoded_bytes, fixture.v2_bytes);
    verify_codesign_strict(&cli_decoded_path);

    // Direction 2: Real `zstd -9 --patch-from <v1> --long=28 <v2>` decoded by `apply_patch_file`.
    let cli_patch_path = work.path().join("cli_encoded.zst");
    let mut enc_cmd = Command::new(&zstd_cli);
    enc_cmd
        .args(["-9", "-f", "--long=28"])
        .arg(format!("--patch-from={}", v1_path.display()))
        .arg(&v2_path)
        .arg("-o")
        .arg(&cli_patch_path);
    let enc_out = output_within(enc_cmd, Duration::from_secs(30), true, "zstd cli encode")
        .expect("run zstd -9 --patch-from");
    assert!(
        enc_out.status.success(),
        "zstd CLI failed encoding patch ({}):\nstderr:\n{}",
        enc_out.status,
        String::from_utf8_lossy(&enc_out.stderr),
    );

    let cli_patch_bytes = read_bounded_regular_bytes(&cli_patch_path, MAX_DELTA_INPUT_BYTES, None)
        .expect("read cli patch");
    let cli_manifest = DeltaPatchManifest {
        schema_version: DELTA_PATCH_SCHEMA_VERSION,
        base_sha256: hex::encode(Sha256::digest(&fixture.v1_bytes)),
        target_sha256: hex::encode(Sha256::digest(&fixture.v2_bytes)),
        patch_sha256: hex::encode(Sha256::digest(&cli_patch_bytes)),
        base_size_bytes: fixture.v1_bytes.len() as u64,
        target_size_bytes: fixture.v2_bytes.len() as u64,
        patch_size_bytes: cli_patch_bytes.len() as u64,
        window_log: DEFAULT_WINDOW_LOG,
        compression_level: DEFAULT_COMPRESSION_LEVEL,
    };

    let pr_decoded_path = work.path().join("pr_decoded_from_cli.dylib");
    apply_patch_file(&v1_path, &cli_patch_path, &cli_manifest, &pr_decoded_path)
        .expect("apply_patch_file must decode real zstd CLI --patch-from output");
    let pr_decoded_bytes =
        read_bounded_regular_bytes(&pr_decoded_path, MAX_DELTA_INPUT_BYTES, None)
            .expect("read pr decoded v2");
    assert_eq!(pr_decoded_bytes, fixture.v2_bytes);
    verify_codesign_strict(&pr_decoded_path);

    println!(
        "zstd_cli_interop: pr_patch={} B ({:.2} KiB), cli_patch={} B ({:.2} KiB), v2={} B ({:.2} KiB)",
        manifest.patch_size_bytes,
        manifest.patch_size_bytes as f64 / 1024.0,
        cli_patch_bytes.len(),
        cli_patch_bytes.len() as f64 / 1024.0,
        fixture.v2_bytes.len(),
        fixture.v2_bytes.len() as f64 / 1024.0,
    );
}

#[test]
fn darwin_signed_arm64_executable_delta_preserves_exec_mode_and_runs() {
    assert!(
        Path::new("/usr/bin/clang").is_file(),
        "/usr/bin/clang is required for T1 signed-executable delta oracle"
    );
    assert!(
        Path::new("/usr/bin/codesign").is_file(),
        "/usr/bin/codesign is required for T1 signed-executable delta oracle"
    );

    let work = TempDir::new().expect("exec oracle tempdir");
    let v1_c = work.path().join("exec_v1.c");
    let v2_c = work.path().join("exec_v2.c");
    let v1_bin = work.path().join("exec_v1");
    let v2_bin = work.path().join("exec_v2");

    let make_exec_src = |variant_v2: bool| -> String {
        let mut s = generate_dylib_c_source(variant_v2);
        s.push_str(
            "\n#include <stdio.h>\n\
             int main(void) {\n\
             \tuint32_t acc = xcloom_hot_entry(99u);\n\
             \tprintf(\"%s:%u\\n\", xcloom_version_banner(), acc);\n\
             \treturn 0;\n\
             }\n",
        );
        s
    };
    fs::write(&v1_c, make_exec_src(false)).expect("write exec_v1.c");
    fs::write(&v2_c, make_exec_src(true)).expect("write exec_v2.c");

    for (src, bin) in [(&v1_c, &v1_bin), (&v2_c, &v2_bin)] {
        let mut cc = Command::new("/usr/bin/clang");
        cc.args(["-arch", "arm64", "-O2", "-Wl,-reproducible", "-o"])
            .arg(bin)
            .arg(src);
        let out = output_within(cc, Duration::from_secs(60), true, "clang arm64 exec")
            .expect("run /usr/bin/clang for executable");
        assert!(
            out.status.success(),
            "clang exec failed ({}):\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );

        let mut sign = Command::new("/usr/bin/codesign");
        sign.args(["-s", "-", "--force"]).arg(bin);
        let sign_out = output_within(sign, Duration::from_secs(30), true, "codesign exec")
            .expect("run /usr/bin/codesign for executable");
        assert!(
            sign_out.status.success(),
            "codesign exec failed ({}):\n{}",
            sign_out.status,
            String::from_utf8_lossy(&sign_out.stderr)
        );
        verify_codesign_strict(bin);
    }

    let v1_mode = fs::metadata(&v1_bin)
        .expect("stat v1_bin")
        .permissions()
        .mode()
        & 0o777;
    assert_ne!(v1_mode & 0o111, 0, "compiled v1_bin must be executable");

    let patch_path = work.path().join("exec_v1_to_v2.zst");
    let policy = DeltaDeliveryPolicy::Enabled(DeltaConfig::default());
    let DeltaTransferPlan::DeltaPatch { manifest } =
        encode_patch_file_with_policy(Some(&v1_bin), &v2_bin, &patch_path, &policy)
            .expect("encode signed arm64 executable delta")
    else {
        panic!("expected DeltaPatch for signed arm64 executable");
    };

    let reconstructed_bin = work.path().join("exec_v2_reconstructed");
    apply_patch_file(&v1_bin, &patch_path, &manifest, &reconstructed_bin)
        .expect("reconstruct signed arm64 executable");

    let reconstructed_mode = fs::metadata(&reconstructed_bin)
        .expect("stat reconstructed_bin")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        reconstructed_mode, v1_mode,
        "reconstructed executable must preserve base POSIX mode (0o{v1_mode:o}), got 0o{reconstructed_mode:o}"
    );
    assert_ne!(
        reconstructed_mode & 0o111,
        0,
        "reconstructed executable must retain execute bits"
    );
    verify_codesign_strict(&reconstructed_bin);

    // Execute both reference v2_bin and reconstructed_bin directly (zero EACCES) and compare exact stdout.
    let expected_run = output_within(
        Command::new(&v2_bin),
        Duration::from_secs(10),
        true,
        "run reference v2 arm64 executable",
    )
    .expect("execute reference v2_bin");
    assert!(expected_run.status.success());

    let reconstructed_run = output_within(
        Command::new(&reconstructed_bin),
        Duration::from_secs(10),
        true,
        "run reconstructed v2 arm64 executable",
    )
    .expect("execute reconstructed v2 binary (must not fail with EACCES)");
    assert!(
        reconstructed_run.status.success(),
        "reconstructed executable exited non-zero: {}",
        reconstructed_run.status
    );
    let stdout = String::from_utf8_lossy(&reconstructed_run.stdout);
    assert_eq!(reconstructed_run.stdout, expected_run.stdout);
    assert!(
        stdout.starts_with("xcloom-delta-oracle-v2-single-line-edit-payload:"),
        "unexpected reconstructed executable stdout: {stdout:?}"
    );
    println!(
        "zstd_exec_oracle: v2={} B ({:.2} KiB), patch={} B ({:.2} KiB, {:.2}%), mode=0o{:o}, stdout={}",
        manifest.target_size_bytes,
        manifest.target_size_bytes as f64 / 1024.0,
        manifest.patch_size_bytes,
        manifest.patch_size_bytes as f64 / 1024.0,
        (manifest.patch_size_bytes as f64 / manifest.target_size_bytes as f64) * 100.0,
        reconstructed_mode,
        stdout.trim(),
    );
}
