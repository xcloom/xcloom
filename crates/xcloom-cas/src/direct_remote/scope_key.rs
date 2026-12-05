//! Scope-key derivation and repo/project fingerprints that bind direct-CAS entries
//! to a toolchain, platform, configuration, and repository.

use super::*;

// ---------------------------------------------------------------------------
// Scope Key Derivation & Local Direct-CAS Scanner
// ---------------------------------------------------------------------------

/// Compute a 64-hex SHA-256 scope key binding toolchain, platform, configuration, and repo/package fingerprint.
pub fn compute_direct_cas_scope_key(
    domain: &str,
    xcode_build_version: &str,
    swift_version: &str,
    platform: &str,
    configuration: &str,
    fingerprint: &str,
) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-direct-cas-scope-v1\0");
    h.update(domain.as_bytes());
    h.update(b"\0");
    h.update(xcode_build_version.trim().as_bytes());
    h.update(b"\0");
    h.update(swift_version.trim().as_bytes());
    h.update(b"\0");
    h.update(platform.trim().to_ascii_lowercase().as_bytes());
    h.update(b"\0");
    h.update(configuration.trim().as_bytes());
    h.update(b"\0");
    h.update(fingerprint.trim().as_bytes());
    hex::encode(h.finalize())
}

/// Find and hash `Package.resolved` file(s) inside `repo_root` (canonical, repo-name- and
/// path-independent).
pub fn find_package_resolved_fingerprint(repo_root: &Path) -> Option<String> {
    crate::spm_scope::canonical_package_resolved_fingerprint(repo_root)
}

fn strip_url_credentials(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/').trim_end_matches(".git");
    if let Some((scheme, rest)) = trimmed.split_once("://")
        && let Some((_creds, host_and_path)) = rest.split_once('@')
    {
        return format!("{scheme}://{host_and_path}");
    }
    trimmed.to_string()
}

fn git_origin_remote_url(repo_root: &Path) -> Option<String> {
    if !repo_root.join(".git").exists() {
        return None;
    }
    let out = Command::new("git")
        .args([
            "-C",
            &repo_root.to_string_lossy(),
            "config",
            "--get",
            "remote.origin.url",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        None
    } else {
        Some(strip_url_credentials(&raw))
    }
}

fn extract_project_yml_identity(text: &str) -> String {
    let mut name_line = String::new();
    let mut bundle_ids: BTreeSet<String> = BTreeSet::new();
    for line in text.lines() {
        let trim = line.trim();
        if name_line.is_empty()
            && !line.starts_with(' ')
            && !line.starts_with('\t')
            && let Some(rest) = trim.strip_prefix("name:")
        {
            let v = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            if !v.is_empty() {
                name_line = v.to_string();
            }
        }
        if let Some(rest) = trim.strip_prefix("PRODUCT_BUNDLE_IDENTIFIER:") {
            let v = rest.trim().trim_matches(|c| c == '"' || c == '\'');
            if !v.is_empty() {
                bundle_ids.insert(v.to_string());
            }
        }
    }
    if name_line.is_empty() && bundle_ids.is_empty() {
        hex::encode(Sha256::digest(text.as_bytes()))
    } else {
        let ids: Vec<String> = bundle_ids.into_iter().collect();
        format!("yml:{name_line}:{}", ids.join(","))
    }
}

/// Compute a path-independent project scope fingerprint so two clones at completely different
/// filesystem paths compute the exact same scope key, even across non-git `TempDir` clones or
/// feature branches that edit source files.
pub fn compute_project_scope_fingerprint(repo_root: &Path, scheme_hint: Option<&str>) -> String {
    let mut h = Sha256::new();
    h.update(b"xcloom-project-fp-v1\0");
    if let Some(scheme) = scheme_hint.map(str::trim).filter(|s| !s.is_empty()) {
        h.update(b"scheme:");
        h.update(scheme.as_bytes());
        h.update(b"\0");
    }

    if let Some(origin) = git_origin_remote_url(repo_root) {
        h.update(b"origin:");
        h.update(origin.as_bytes());
        h.update(b"\0");
    }

    let mut found_descriptor = false;
    for yml_name in ["project.yml", "project.yaml"] {
        let yp = repo_root.join(yml_name);
        if yp.is_file()
            && let Ok(txt) = fs::read_to_string(&yp)
        {
            h.update(b"xcodegen:");
            h.update(extract_project_yml_identity(&txt).as_bytes());
            h.update(b"\0");
            found_descriptor = true;
            break;
        }
    }

    if !found_descriptor {
        let mut proj_names: Vec<(String, PathBuf)> = fs::read_dir(repo_root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                let name = p.file_name()?.to_str()?.to_string();
                if name.ends_with(".xcodeproj") && p.join("project.pbxproj").is_file() {
                    Some((name, p.join("project.pbxproj")))
                } else {
                    None
                }
            })
            .collect();
        proj_names.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, pbx) in proj_names {
            h.update(b"xcodeproj:");
            h.update(name.as_bytes());
            h.update(b"\0");
            if let Ok(txt) = fs::read_to_string(&pbx) {
                let mut bids = BTreeSet::new();
                for line in txt.lines() {
                    let trim = line.trim();
                    if let Some(rest) = trim.strip_prefix("PRODUCT_BUNDLE_IDENTIFIER =") {
                        let v = rest.trim().trim_end_matches(';').trim().trim_matches('"');
                        if !v.is_empty() && !v.contains("$(") {
                            bids.insert(v.to_string());
                        }
                    }
                }
                for b in bids {
                    h.update(b"bid:");
                    h.update(b.as_bytes());
                    h.update(b"\0");
                }
            }
            found_descriptor = true;
        }
    }

    if !found_descriptor {
        let pkg_swift = repo_root.join("Package.swift");
        if pkg_swift.is_file()
            && let Ok(bytes) = fs::read(&pkg_swift)
        {
            h.update(b"spm:");
            h.update(Sha256::digest(&bytes));
            h.update(b"\0");
        }
    }

    hex::encode(h.finalize())
}
