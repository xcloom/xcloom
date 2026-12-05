//! Stamps `xcloom --version` with the commit it was built from.
//!
//! `XCLOOM_BUILD_COMMIT` (set by release builds) wins; otherwise `git rev-parse` in the source
//! tree. Source archives without git (crates.io, Homebrew source builds) print the bare version.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn main() {
    println!("cargo:rerun-if-env-changed=XCLOOM_BUILD_COMMIT");
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let commit = std::env::var("XCLOOM_BUILD_COMMIT")
        .ok()
        .map(|c| c.trim().chars().take(12).collect::<String>())
        .filter(|c| !c.is_empty() && c.chars().all(|ch| ch.is_ascii_hexdigit()))
        .or_else(|| {
            // Rebuild when HEAD moves: HEAD itself, the branch ref it points to, and packed-refs
            // (where the ref lives once packed). A path that does not exist would make cargo
            // rerun this script on every build, so only existing files are watched.
            let mut watch = vec!["HEAD".to_string(), "packed-refs".to_string()];
            watch.extend(git(&manifest, &["symbolic-ref", "-q", "HEAD"]));
            for name in watch {
                if let Some(rel) = git(&manifest, &["rev-parse", "--git-path", &name]) {
                    let path = manifest.join(rel);
                    if path.is_file() {
                        println!("cargo:rerun-if-changed={}", path.display());
                    }
                }
            }
            git(&manifest, &["rev-parse", "--short=12", "HEAD"])
        });
    let suffix = commit.map(|c| format!(" ({c})")).unwrap_or_default();
    println!("cargo:rustc-env=XCLOOM_VERSION_SUFFIX={suffix}");
}
