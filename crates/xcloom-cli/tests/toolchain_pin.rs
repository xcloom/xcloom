//! Keeps the pinned Rust toolchain, the workspace `rust-version`, and the
//! version stated in the docs in lockstep.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    fs::read_to_string(repo_root().join(rel)).unwrap_or_else(|e| panic!("reading {rel}: {e}"))
}

/// Value of the first `key = "value"` line inside `[section]`.
fn toml_string(doc: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    for line in doc.lines() {
        let t = line.trim();
        if t.starts_with('[') {
            in_section = t == format!("[{section}]");
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = t.split_once('=')
            && k.trim() == key
        {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn workspace_members(root_toml: &str) -> Vec<String> {
    let start = root_toml.find("members = [").expect("workspace members");
    let rest = &root_toml[start..];
    let end = rest.find(']').unwrap();
    rest[..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(String::from)
        .collect()
}

/// Every `Rust 1.N` / `Rust 1.N.M` version mentioned in prose.
fn rust_version_claims(doc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = doc;
    while let Some(i) = rest.find("Rust 1.") {
        let tail = &rest[i + "Rust ".len()..];
        let ver: String = tail
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        out.push(ver.trim_end_matches('.').to_string());
        rest = &rest[i + 1..];
    }
    out
}

#[test]
fn rust_toolchain_file_workspace_msrv_and_docs_agree() {
    let toolchain = read("rust-toolchain.toml");
    let channel = toml_string(&toolchain, "toolchain", "channel").expect("toolchain.channel");
    assert!(
        channel.split('.').count() == 3 && channel.split('.').all(|p| p.parse::<u32>().is_ok()),
        "rust-toolchain.toml must pin an exact x.y.z release, got {channel:?}"
    );
    for comp in ["clippy", "rustfmt"] {
        assert!(
            toolchain.contains(&format!("\"{comp}\"")),
            "missing component {comp}"
        );
    }

    let root_toml = read("Cargo.toml");
    let msrv = toml_string(&root_toml, "workspace.package", "rust-version")
        .expect("[workspace.package] rust-version");
    assert!(
        channel == msrv || channel.starts_with(&format!("{msrv}.")),
        "pinned toolchain {channel} and workspace rust-version {msrv} disagree"
    );

    for member in workspace_members(&root_toml) {
        let doc = read(&format!("{member}/Cargo.toml"));
        assert!(
            doc.lines()
                .any(|l| l.trim() == "rust-version.workspace = true"),
            "{member}/Cargo.toml does not inherit rust-version"
        );
    }

    for doc_name in ["README.md", "README.zh-CN.md", "CONTRIBUTING.md"] {
        let claims = rust_version_claims(&read(doc_name));
        assert!(
            !claims.is_empty(),
            "{doc_name} does not state the Rust version"
        );
        for c in &claims {
            assert_eq!(
                c, &msrv,
                "{doc_name} claims Rust {c}, workspace pins {msrv}"
            );
        }
        assert!(
            read(doc_name).contains("rust-toolchain.toml"),
            "{doc_name} should point at rust-toolchain.toml"
        );
    }
}
