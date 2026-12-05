//! Offline regression tests for the repository `install.sh`.
//!
//! Every run uses `file://` release assets, a temporary `HOME` / install dir, a
//! `PATH` limited to the system tool directories (no `cargo`), a fake `uname`
//! so the target triple is deterministic, and a dead proxy so any accidental
//! network request fails immediately instead of reaching the internet.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const TARGET: &str = "aarch64-apple-darwin";
const ARCHIVE: &str = "xcloom-aarch64-apple-darwin.tar.gz";

const UNAME_STUB: &str = "#!/bin/sh\nIFS=/ read -r os arch < \"${0%.xcloom_body}.spec\"\ncase \"$1\" in\n  -s) printf '%s\\n' \"$os\" ;;\n  -m) printf '%s\\n' \"$arch\" ;;\n  *) printf '%s\\n' \"$os\" ;;\nesac\n";
/// `sysctl -n sysctl.proc_translated`: prints the spec file (`1` under Rosetta).
const SYSCTL_STUB: &str =
    "#!/bin/sh\n[ \"$2\" = sysctl.proc_translated ] || exit 1\ncat \"${0%.xcloom_body}.spec\"\n";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Sandbox {
    _td: tempfile::TempDir,
    root: PathBuf,
}

impl Sandbox {
    fn new(os: &str, arch: &str) -> Self {
        let td = tempfile::tempdir().unwrap();
        let root = td.path().to_path_buf();
        for d in ["home", "bin", "release", "stage", "tmp"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let uname = root.join("bin/uname");
        fs::write(root.join("bin/uname.spec"), format!("{os}/{arch}\n")).unwrap();
        xcloom_test_support::write_cached_stub_script(&uname, UNAME_STUB);
        let sb = Sandbox { _td: td, root };
        sb.set_rosetta(false);
        xcloom_test_support::write_cached_stub_script(&sb.root.join("bin/sysctl"), SYSCTL_STUB);
        sb
    }

    fn set_rosetta(&self, translated: bool) {
        let v = if translated { "1\n" } else { "0\n" };
        fs::write(self.root.join("bin/sysctl.spec"), v).unwrap();
    }

    fn release(&self) -> PathBuf {
        self.root.join("release")
    }

    fn install_dir(&self) -> PathBuf {
        self.root.join("home/.local/bin")
    }

    /// Writes `xcloom-<target>.tar.gz` (containing a stub `xcloom`) into the fake release dir.
    fn publish_archive(&self) -> PathBuf {
        let archive = self.publish_archive_bytes();
        let path = self.release().join(ARCHIVE);
        fs::write(&path, archive).unwrap();
        path
    }

    fn publish_archive_bytes(&self) -> &'static [u8] {
        static ARCHIVE_BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();

        (ARCHIVE_BYTES.get_or_init(|| {
            let td = tempfile::tempdir().unwrap();
            let stub = td.path().join("xcloom");
            fs::write(&stub, "#!/bin/sh\necho \"xcloom 0.0.0-test\"\n").unwrap();
            make_executable(&stub);
            let archive = td.path().join(ARCHIVE);
            let st = Command::new("tar")
                .arg("-C")
                .arg(td.path())
                .arg("-czf")
                .arg(&archive)
                .arg("xcloom")
                .status()
                .unwrap();
            assert!(st.success());
            fs::read(&archive).unwrap()
        })) as _
    }

    fn publish_checksums(&self, body: &str) {
        fs::write(self.release().join("checksums.txt"), body).unwrap();
    }

    fn run(&self, base_url: &str) -> Output {
        self.run_with(base_url, &[])
    }

    fn run_with(&self, base_url: &str, extra: &[(&str, &str)]) -> Output {
        Command::new("/bin/sh")
            .arg(repo_root().join("install.sh"))
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("TMPDIR", self.root.join("tmp"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            )
            .env("XCLOOM_INSTALL_BASE_URL", base_url)
            .env("XCLOOM_INSTALL_DIR", self.install_dir())
            .env("http_proxy", "http://127.0.0.1:9")
            .env("https_proxy", "http://127.0.0.1:9")
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .envs(extra.iter().copied())
            .output()
            .unwrap()
    }

    fn base_url(&self) -> String {
        format!("file://{}", self.release().display())
    }
}

fn make_executable(p: &Path) {
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
}

fn sha256_hex(p: &Path) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(fs::read(p).unwrap()))
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

#[test]
fn install_sh_installs_archive_whose_sha256_matches_checksums_txt() {
    let sb = Sandbox::new("Darwin", "arm64");
    let archive = sb.publish_archive();
    sb.publish_checksums(&format!(
        "{}  xcloom-x86_64-unknown-linux-gnu.tar.gz\n{}  {ARCHIVE}\n",
        "0".repeat(64),
        sha256_hex(&archive)
    ));
    let out = sb.run_with(&sb.base_url(), &[("SHELL", "/bin/zsh")]);
    assert!(out.status.success(), "install failed:\n{}", text(&out));
    let installed = sb.install_dir().join("xcloom");
    assert!(installed.is_file(), "binary not installed:\n{}", text(&out));
    let msg = text(&out);
    assert!(msg.contains("xcloom 0.0.0-test"));
    assert!(
        msg.contains("echo 'export PATH=\"$HOME/.local/bin:$PATH\"' >> ~/.zshrc"),
        "{msg}"
    );
    assert!(
        msg.contains("doctor")
            && !msg.contains("License: Fair Source")
            && !msg.contains('\u{2014}')
            && msg.contains("enabled by default")
            && msg.contains("not sent on first run or in CI")
            && msg.contains("xcloom telemetry off")
            && msg.contains("DO_NOT_TRACK=1")
            && msg.contains("docs/telemetry.md")
            && msg.contains("export PATH=")
            && msg.contains(&format!("\"{}/xcloom\" init", sb.install_dir().display()))
            && msg.contains(&format!("\"{}/xcloom\" build", sb.install_dir().display())),
        "expected next-step onboarding and opt-out telemetry notice:\n{msg}"
    );
    // The three next steps are doctor, init and build; skills come with `init`.
    assert!(!msg.contains("skill install"), "{msg}");
    // The printed hash is the archive's (what checksums.txt lists), not the binary's.
    assert!(
        msg.contains(&format!("archive sha256 {}", sha256_hex(&archive))),
        "{msg}"
    );
}

#[test]
fn install_sh_refuses_tampered_archive_and_installs_nothing() {
    let sb = Sandbox::new("Darwin", "arm64");
    let archive = sb.publish_archive();
    let good = sha256_hex(&archive);
    let mut bytes = fs::read(&archive).unwrap();
    bytes.extend_from_slice(b"tampered");
    fs::write(&archive, bytes).unwrap();
    sb.publish_checksums(&format!("{good}  {ARCHIVE}\n"));
    let out = sb.run(&sb.base_url());
    assert!(
        !out.status.success(),
        "tampered archive accepted:\n{}",
        text(&out)
    );
    assert!(
        text(&out).to_lowercase().contains("checksum mismatch"),
        "expected a checksum mismatch error:\n{}",
        text(&out)
    );
    assert!(!sb.install_dir().join("xcloom").exists());
}

#[test]
fn install_sh_refuses_archive_missing_from_checksums_txt() {
    let sb = Sandbox::new("Darwin", "arm64");
    sb.publish_archive();
    sb.publish_checksums(&format!(
        "{}  xcloom-x86_64-unknown-linux-gnu.tar.gz\n",
        "0".repeat(64)
    ));
    let out = sb.run(&sb.base_url());
    assert!(!out.status.success());
    assert!(
        text(&out).contains(&format!("no checksum for {ARCHIVE}")),
        "expected a missing-checksum error:\n{}",
        text(&out)
    );
    assert!(!sb.install_dir().join("xcloom").exists());
}

#[test]
fn install_sh_reports_missing_release_clearly_without_fallback() {
    let sb = Sandbox::new("Darwin", "arm64");
    let missing = format!("file://{}/does-not-exist", sb.root.display());
    let out = sb.run(&missing);
    let msg = text(&out);
    assert!(!out.status.success(), "missing release must fail:\n{msg}");
    assert!(
        msg.contains(&format!("{missing}/{ARCHIVE}")),
        "URL not named:\n{msg}"
    );
    assert!(
        msg.contains("cargo install --git") && msg.contains("--no-default-features"),
        "expected open-core --no-default-features build-from-source hint:\n{msg}"
    );
    assert!(
        !msg.contains("building from source via cargo"),
        "silent fallback:\n{msg}"
    );
    assert!(!sb.install_dir().join("xcloom").exists());
}

#[test]
fn install_sh_names_published_targets_for_unsupported_platform() {
    // Intel macOS (`Darwin/x86_64`) is a published target (`release.yml`) and resolves to
    // `xcloom-x86_64-apple-darwin.tar.gz` rather than failing platform detection.
    let intel = Sandbox::new("Darwin", "x86_64");
    let intel_out = intel.run(&intel.base_url());
    let intel_msg = text(&intel_out);
    assert!(
        intel_msg.contains("xcloom-x86_64-apple-darwin.tar.gz"),
        "expected Intel macOS target URL, got:\n{intel_msg}"
    );
    assert!(!intel_msg.contains("no prebuilt xcloom binary is published"));

    let sb = Sandbox::new("FreeBSD", "amd64");
    let out = sb.run(&sb.base_url());
    let msg = text(&out);
    assert!(!out.status.success());
    assert!(msg.contains("FreeBSD/amd64"), "platform not named:\n{msg}");
    for published in [
        TARGET,
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
    ] {
        assert!(msg.contains(published), "{published} not listed:\n{msg}");
    }
    assert!(!sb.install_dir().join("xcloom").exists());
}

#[test]
fn install_sh_installs_the_arm64_build_under_rosetta() {
    let sb = Sandbox::new("Darwin", "x86_64");
    sb.set_rosetta(true);
    let archive = sb.publish_archive();
    sb.publish_checksums(&format!("{}  {ARCHIVE}\n", sha256_hex(&archive)));
    // DO_NOT_TRACK turns telemetry off, so the installer does not say it is on.
    let out = sb.run_with(
        &sb.base_url(),
        &[("SHELL", "/bin/bash"), ("DO_NOT_TRACK", "1")],
    );
    let msg = text(&out);
    assert!(out.status.success(), "install failed:\n{msg}");
    assert!(msg.contains("Rosetta") && msg.contains(TARGET), "{msg}");
    assert!(!msg.contains("enabled by default"), "{msg}");
    assert!(msg.contains(">> ~/.bash_profile"), "{msg}");
    assert!(sb.install_dir().join("xcloom").is_file());
}

#[test]
fn install_sh_prints_path_setup_for_the_users_shell() {
    // zsh and bash PATH setup are asserted alongside the main and Rosetta installs above;
    // run fish and already-on-PATH concurrently here to keep every shell branch covered
    // without multiplying serialized macOS first-exec scans on fresh extracted binaries.
    // The same runs cover the telemetry line: XCLOOM_NO_TELEMETRY=1 hides it, and `0` (as in
    // the CLI) leaves telemetry on, so the line stays.
    let sandboxes: Vec<Sandbox> = (0..2)
        .map(|_| {
            let sb = Sandbox::new("Darwin", "arm64");
            let archive = sb.publish_archive();
            sb.publish_checksums(&format!("{}  {ARCHIVE}\n", sha256_hex(&archive)));
            sb
        })
        .collect();
    let on_path_env = format!(
        "{}:{}:/usr/bin:/bin",
        sandboxes[1].install_dir().display(),
        sandboxes[1].root.join("bin").display()
    );
    let runs: [(&Sandbox, Vec<(&str, &str)>); 2] = [
        (
            &sandboxes[0],
            vec![
                ("SHELL", "/opt/homebrew/bin/fish"),
                ("XCLOOM_NO_TELEMETRY", "1"),
            ],
        ),
        // Already on PATH: the short next steps with the bare command.
        (
            &sandboxes[1],
            vec![("PATH", on_path_env.as_str()), ("DO_NOT_TRACK", "0")],
        ),
    ];
    let outs: Vec<String> = std::thread::scope(|s| {
        let handles: Vec<_> = runs
            .iter()
            .map(|(sb, env)| s.spawn(move || text(&sb.run_with(&sb.base_url(), env))))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let [fish, on_path] = <[String; 2]>::try_from(outs).unwrap();

    let fish_dir = sandboxes[0].install_dir().display().to_string();
    assert!(
        fish.contains(&format!("fish_add_path \"{fish_dir}\"")),
        "{fish}"
    );
    assert!(
        !fish.contains("export PATH="),
        "fish has no export:\n{fish}"
    );
    assert!(!on_path.contains("not on your PATH"), "{on_path}");
    let next: Vec<&str> = on_path
        .lines()
        .skip_while(|l| *l != "Next:")
        .skip(1)
        .take(3)
        .collect();
    assert_eq!(
        next,
        [
            "  xcloom doctor   # check Xcode and simulators",
            "  xcloom init     # in your app's folder",
            "  xcloom build",
        ],
        "{on_path}"
    );
    assert!(!on_path.contains("skill install"), "{on_path}");
    assert!(!fish.contains("enabled by default"), "{fish}");
    assert!(on_path.contains("enabled by default"), "{on_path}");
}
