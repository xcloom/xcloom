//! Simulator `NSUserDefaults` domain discovery, plist normalization, export, import, and snapshot sync.

use super::container::validate_simulator_data_container_path;
use super::launch_env::validate_bundle_id;
#[cfg(target_os = "macos")]
use super::XCRUN_BIN;
use crate::udid::validate_explicit_sim_udid as validate_udid;
use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
#[cfg(target_os = "macos")]
use xcloom_core::config::home_dir;

pub use xcloom_core::plist_ext::{diff_plist_files, diff_plist_values};

#[cfg(any(target_os = "macos", test))]
static SIM_UD_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// RAII-cleaned unique temporary file inside a simulator's own internal-disk `data/tmp` directory
/// (`~/Library/Developer/CoreSimulator/Devices/<udid>/data/tmp/.xcloom-ud-<pid>-<nanos>-<seq>.plist`).
///
/// Using the simulator's internal-disk `data/tmp` avoids external-volume TCC prompts while letting
/// `defaults export/import <domain> <file>` preserve binary plist encoding (including `Date`
/// fractional seconds, which XML stdout export `-` truncates).
pub(super) struct SimDeviceTmpPlistGuard {
    path: PathBuf,
}

impl SimDeviceTmpPlistGuard {
    #[cfg(target_os = "macos")]
    fn allocate(udid: &str) -> Result<Self> {
        let udid = validate_udid(udid)?;
        let tmp_dir = home_dir()
            .join("Library")
            .join("Developer")
            .join("CoreSimulator")
            .join("Devices")
            .join(udid)
            .join("data")
            .join("tmp");
        Self::allocate_in_dir(&tmp_dir)
    }

    #[cfg(any(target_os = "macos", test))]
    pub(super) fn allocate_in_dir(tmp_dir: &Path) -> Result<Self> {
        fs::create_dir_all(tmp_dir)
            .with_context(|| format!("creating simulator tmp dir {}", tmp_dir.display()))?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let seq = SIM_UD_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = tmp_dir.join(format!(
            ".xcloom-ud-{}-{nanos}-{seq}.plist",
            std::process::id()
        ));
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SimDeviceTmpPlistGuard {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok() {
            let _rm = fs::remove_file(&self.path);
        }
    }
}

pub(super) trait SimDefaultsRunner {
    fn allocate_tmp_plist(&self, udid: &str) -> Result<SimDeviceTmpPlistGuard>;
    fn defaults_read(&self, udid: &str, domain_plist: &Path) -> Result<Option<String>>;
    fn defaults_export_to_file(
        &self,
        udid: &str,
        domain_plist: &Path,
        out_file: &Path,
    ) -> Result<()>;
    fn defaults_import_from_file(
        &self,
        udid: &str,
        domain_plist: &Path,
        in_file: &Path,
    ) -> Result<()>;
    fn defaults_delete(&self, udid: &str, domain_plist: &Path) -> Result<()>;
}

#[cfg(target_os = "macos")]
struct RealSimDefaultsRunner;

#[cfg(target_os = "macos")]
impl SimDefaultsRunner for RealSimDefaultsRunner {
    fn allocate_tmp_plist(&self, udid: &str) -> Result<SimDeviceTmpPlistGuard> {
        SimDeviceTmpPlistGuard::allocate(udid)
    }

    fn defaults_read(&self, udid: &str, domain_plist: &Path) -> Result<Option<String>> {
        let out = Command::new(XCRUN_BIN)
            .args(["simctl", "spawn", udid, "defaults", "read"])
            .arg(domain_plist)
            .output()
            .with_context(|| {
                format!(
                    "running xcrun simctl spawn {udid} defaults read {}",
                    domain_plist.display()
                )
            })?;
        if out.status.success() {
            return Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        let lower = stderr.to_ascii_lowercase();
        if lower.contains("does not exist") || lower.contains("not found") {
            return Ok(None);
        }
        bail!(
            "xcrun simctl spawn {udid} defaults read {} failed ({}): {}",
            domain_plist.display(),
            out.status,
            stderr.trim()
        )
    }

    fn defaults_export_to_file(
        &self,
        udid: &str,
        domain_plist: &Path,
        out_file: &Path,
    ) -> Result<()> {
        let out = Command::new(XCRUN_BIN)
            .args(["simctl", "spawn", udid, "defaults", "export"])
            .arg(domain_plist)
            .arg(out_file)
            .output()
            .with_context(|| {
                format!(
                    "running xcrun simctl spawn {udid} defaults export {} {}",
                    domain_plist.display(),
                    out_file.display()
                )
            })?;
        if !out.status.success() {
            bail!(
                "xcrun simctl spawn {udid} defaults export {} failed ({}): {}",
                domain_plist.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn defaults_import_from_file(
        &self,
        udid: &str,
        domain_plist: &Path,
        in_file: &Path,
    ) -> Result<()> {
        let out = Command::new(XCRUN_BIN)
            .args(["simctl", "spawn", udid, "defaults", "import"])
            .arg(domain_plist)
            .arg(in_file)
            .output()
            .with_context(|| {
                format!(
                    "running xcrun simctl spawn {udid} defaults import {} {}",
                    domain_plist.display(),
                    in_file.display()
                )
            })?;
        if !out.status.success() {
            bail!(
                "xcrun simctl spawn {udid} defaults import {} failed ({}): {}",
                domain_plist.display(),
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }

    fn defaults_delete(&self, udid: &str, domain_plist: &Path) -> Result<()> {
        let out = Command::new(XCRUN_BIN)
            .args(["simctl", "spawn", udid, "defaults", "delete"])
            .arg(domain_plist)
            .output()
            .with_context(|| {
                format!(
                    "running xcrun simctl spawn {udid} defaults delete {}",
                    domain_plist.display()
                )
            })?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let lower = stderr.to_ascii_lowercase();
            if !lower.contains("does not exist") && !lower.contains("not found") {
                bail!(
                    "xcrun simctl spawn {udid} defaults delete {} failed ({}): {}",
                    domain_plist.display(),
                    out.status,
                    stderr.trim()
                );
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
const PLUTIL_BIN: &str = "/usr/bin/plutil";

/// Validate a sandboxed UserDefaults domain name (e.g. `com.example.App` or `com.example.App.suite`).
pub fn validate_user_defaults_domain_name(domain_name: &str) -> Result<&str> {
    let trimmed = domain_name.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.contains("..")
        || trimmed.ends_with(".plist")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("invalid UserDefaults domain name '{trimmed}'");
    }
    Ok(trimmed)
}

/// Resolve and validate the sandboxed `Library/Preferences/<domain_name>.plist` path inside a
/// simulator app's Data container.
///
/// Passing this confined `.plist` path directly to `xcrun simctl spawn <udid> defaults ...`
/// speaks straight to the simulator's `cfprefsd` daemon for the sandboxed app or suite domain
/// without relying on `UserDefaults.standard.synchronize()` or stale on-disk plists.
pub fn sim_user_defaults_plist_path_for_domain(
    udid: &str,
    domain_name: &str,
    container_path: &Path,
) -> Result<PathBuf> {
    let udid = validate_udid(udid)?;
    let domain_name = validate_user_defaults_domain_name(domain_name)?;
    validate_simulator_data_container_path(udid, container_path)?;
    Ok(container_path
        .join("Library")
        .join("Preferences")
        .join(format!("{domain_name}.plist")))
}

/// Resolve and validate the sandboxed `Library/Preferences/<bundle_id>.plist` domain path
/// inside a simulator app's Data container.
pub fn sim_user_defaults_domain_path(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
) -> Result<PathBuf> {
    let bundle_id = validate_bundle_id(bundle_id)?;
    sim_user_defaults_plist_path_for_domain(udid, bundle_id, container_path)
}

/// Enumerate all valid UserDefaults domain names inside a preferences directory (`*.plist`,
/// excluding dotfiles and symlinks), optionally unioned with a required standard `bundle_id`.
pub fn list_preferences_dir_domains(
    prefs_dir: &Path,
    required_bundle_id: Option<&str>,
) -> Result<Vec<String>> {
    let mut domains = std::collections::BTreeSet::new();
    if let Some(bid) = required_bundle_id {
        domains.insert(validate_bundle_id(bid)?.to_string());
    }
    match fs::symlink_metadata(prefs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!(
                    "refusing symlinked Preferences directory {}",
                    prefs_dir.display()
                );
            }
            if meta.is_dir() {
                for entry in fs::read_dir(prefs_dir)
                    .with_context(|| format!("reading Preferences dir {}", prefs_dir.display()))?
                {
                    let entry = entry?;
                    let path = entry.path();
                    let em = fs::symlink_metadata(&path)
                        .with_context(|| format!("stat preference file {}", path.display()))?;
                    if em.file_type().is_symlink() || !em.is_file() {
                        continue;
                    }
                    let Some(fname) = entry.file_name().to_str().map(ToString::to_string) else {
                        continue;
                    };
                    if fname.starts_with('.') {
                        continue;
                    }
                    if let Some(stem) = fname.strip_suffix(".plist")
                        && let Ok(valid) = validate_user_defaults_domain_name(stem)
                    {
                        domains.insert(valid.to_string());
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| {
                format!("accessing Preferences directory {}", prefs_dir.display())
            });
        }
    }
    Ok(domains.into_iter().collect())
}

/// Enumerate every UserDefaults domain under `<container_path>/Library/Preferences/*.plist`
/// unioned with `<bundle_id>`.
pub fn list_container_user_defaults_domains(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
) -> Result<Vec<String>> {
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    validate_simulator_data_container_path(udid, container_path)?;
    list_preferences_dir_domains(
        &container_path.join("Library").join("Preferences"),
        Some(bundle_id),
    )
}

/// Canonicalize binary or XML plist bytes into deterministic sorted-key XML1 via `/usr/bin/plutil`
/// (piped over stdin/stdout so no temporary files or external volumes are touched).
#[cfg(target_os = "macos")]
pub fn normalize_plist_to_xml1(bytes: &[u8]) -> Result<Vec<u8>> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new(PLUTIL_BIN)
        .args(["-convert", "xml1", "-o", "-", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawning /usr/bin/plutil -convert xml1 -o - -")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(bytes)
            .context("piping plist bytes into /usr/bin/plutil")?;
    }
    let out = child
        .wait_with_output()
        .context("waiting for /usr/bin/plutil -convert xml1")?;
    if !out.status.success() {
        bail!(
            "plutil failed normalizing plist ({}): {} {}",
            out.status,
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(out.stdout)
}

#[cfg(not(target_os = "macos"))]
pub fn normalize_plist_to_xml1(_bytes: &[u8]) -> Result<Vec<u8>> {
    bail!("plist XML1 normalization requires macOS /usr/bin/plutil")
}

/// Read live `cfprefsd` UserDefaults for a specific container domain via
/// `xcrun simctl spawn <udid> defaults read <container>/Library/Preferences/<domain_name>.plist`.
///
/// Returns `Ok(None)` when the domain does not currently exist in `cfprefsd`.
#[cfg(target_os = "macos")]
pub fn read_sim_user_defaults_domain(
    udid: &str,
    domain_name: &str,
    container_path: &Path,
) -> Result<Option<String>> {
    let udid = validate_udid(udid)?;
    let domain_plist = sim_user_defaults_plist_path_for_domain(udid, domain_name, container_path)?;
    let out = Command::new(XCRUN_BIN)
        .args(["simctl", "spawn", udid, "defaults", "read"])
        .arg(&domain_plist)
        .output()
        .with_context(|| {
            format!(
                "running xcrun simctl spawn {udid} defaults read {}",
                domain_plist.display()
            )
        })?;
    if out.status.success() {
        return Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("does not exist") || lower.contains("not found") {
        return Ok(None);
    }
    bail!(
        "xcrun simctl spawn {udid} defaults read {} failed ({}): {}",
        domain_plist.display(),
        out.status,
        stderr.trim()
    )
}

#[cfg(not(target_os = "macos"))]
pub fn read_sim_user_defaults_domain(
    _udid: &str,
    _domain_name: &str,
    _container_path: &Path,
) -> Result<Option<String>> {
    bail!("simulator UserDefaults access requires macOS with xcrun simctl")
}

/// Read live `cfprefsd` UserDefaults for a sandboxed simulator app's standard domain.
pub fn read_sim_user_defaults(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
) -> Result<Option<String>> {
    let bundle_id = validate_bundle_id(bundle_id)?;
    read_sim_user_defaults_domain(udid, bundle_id, container_path)
}

pub(super) fn export_sim_user_defaults_domain_with_runner(
    runner: &dyn SimDefaultsRunner,
    udid: &str,
    domain_name: &str,
    container_path: &Path,
    out_plist: &Path,
) -> Result<bool> {
    let udid = validate_udid(udid)?;
    let domain_plist = sim_user_defaults_plist_path_for_domain(udid, domain_name, container_path)?;

    if runner.defaults_read(udid, &domain_plist)?.is_none() {
        if fs::symlink_metadata(out_plist).is_ok() {
            fs::remove_file(out_plist).with_context(|| {
                format!(
                    "removing stale exported plist {} for absent domain",
                    out_plist.display()
                )
            })?;
        }
        return Ok(false);
    }

    let tmp_guard = runner.allocate_tmp_plist(udid)?;
    runner.defaults_export_to_file(udid, &domain_plist, tmp_guard.path())?;
    let exported_bytes = fs::read(tmp_guard.path()).with_context(|| {
        format!(
            "reading exported binary plist {}",
            tmp_guard.path().display()
        )
    })?;
    if exported_bytes.is_empty() {
        bail!(
            "xcrun simctl spawn {udid} defaults export {} produced empty plist file",
            domain_plist.display()
        );
    }
    if !exported_bytes.starts_with(b"bplist") {
        bail!(
            "cfprefsd export for domain '{domain_name}' did not produce a binary plist (XML export would truncate Date fractional seconds)"
        );
    }
    // Validate the exported plist parses cleanly as a dictionary before committing to snapshot.
    let (_dict, _fmt) = xcloom_core::plist_ext::read_plist_preserving_format(tmp_guard.path())
        .with_context(|| format!("validating exported binary plist for domain '{domain_name}'"))?;

    if let Some(parent) = out_plist.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("creating parent dir {}", parent.display()))?;
    }
    let tmp_path = out_plist.with_extension(format!("plist.tmp.{}", std::process::id()));
    fs::write(&tmp_path, &exported_bytes)
        .with_context(|| format!("writing temporary exported plist {}", tmp_path.display()))?;
    fs::rename(&tmp_path, out_plist).with_context(|| {
        format!(
            "committing exported plist {} -> {}",
            tmp_path.display(),
            out_plist.display()
        )
    })?;
    Ok(true)
}

/// Export live `cfprefsd` UserDefaults for a specific container domain to `out_plist` via
/// `xcrun simctl spawn <udid> defaults export <domain_plist> <sim_tmp_plist>`, writing a binary
/// plist inside the simulator's internal-disk `data/tmp` (preserving `Date` fractional seconds
/// and avoiding external-volume TCC prompts) and atomically committing those bytes to `out_plist`.
///
/// Returns `Ok(true)` if preferences existed and were exported atomically to `out_plist`,
/// or `Ok(false)` (removing any stale `out_plist`) if the domain does not exist in `cfprefsd`.
#[cfg(target_os = "macos")]
pub fn export_sim_user_defaults_domain(
    udid: &str,
    domain_name: &str,
    container_path: &Path,
    out_plist: &Path,
) -> Result<bool> {
    export_sim_user_defaults_domain_with_runner(
        &RealSimDefaultsRunner,
        udid,
        domain_name,
        container_path,
        out_plist,
    )
}

#[cfg(not(target_os = "macos"))]
pub fn export_sim_user_defaults_domain(
    _udid: &str,
    _domain_name: &str,
    _container_path: &Path,
    _out_plist: &Path,
) -> Result<bool> {
    let _unused = export_sim_user_defaults_domain_with_runner;
    bail!("simulator UserDefaults export requires macOS with xcrun simctl")
}

/// Export live `cfprefsd` UserDefaults for a sandboxed simulator app's standard domain.
pub fn export_sim_user_defaults(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    out_plist: &Path,
) -> Result<bool> {
    let bundle_id = validate_bundle_id(bundle_id)?;
    export_sim_user_defaults_domain(udid, bundle_id, container_path, out_plist)
}

pub(super) fn export_all_sim_user_defaults_with_runner(
    runner: &dyn SimDefaultsRunner,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    snapshot_prefs_dir: &Path,
    extra_domains: &[String],
) -> Result<Vec<String>> {
    let mut domains: std::collections::BTreeSet<String> =
        list_container_user_defaults_domains(udid, bundle_id, container_path)?
            .into_iter()
            .collect();
    for d in extra_domains {
        if let Ok(valid) = validate_user_defaults_domain_name(d) {
            domains.insert(valid.to_string());
        }
    }
    let mut exported = Vec::new();
    for domain in domains {
        let out_plist = snapshot_prefs_dir.join(format!("{domain}.plist"));
        if export_sim_user_defaults_domain_with_runner(
            runner,
            udid,
            &domain,
            container_path,
            &out_plist,
        )? {
            exported.push(domain);
        }
    }
    Ok(exported)
}

/// Export EVERY live `cfprefsd` UserDefaults domain under `<container_path>/Library/Preferences/*.plist`
/// (unioned with `<bundle_id>` and any `extra_domains`) into `snapshot_prefs_dir/<domain>.plist`.
#[cfg(target_os = "macos")]
pub fn export_all_sim_user_defaults(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    snapshot_prefs_dir: &Path,
    extra_domains: &[String],
) -> Result<Vec<String>> {
    export_all_sim_user_defaults_with_runner(
        &RealSimDefaultsRunner,
        udid,
        bundle_id,
        container_path,
        snapshot_prefs_dir,
        extra_domains,
    )
}

#[cfg(not(target_os = "macos"))]
pub fn export_all_sim_user_defaults(
    _udid: &str,
    _bundle_id: &str,
    _container_path: &Path,
    _snapshot_prefs_dir: &Path,
    _extra_domains: &[String],
) -> Result<Vec<String>> {
    let _unused = export_all_sim_user_defaults_with_runner;
    bail!("simulator UserDefaults export requires macOS with xcrun simctl")
}

pub(super) fn verify_readback_with_runner(
    runner: &dyn SimDefaultsRunner,
    udid: &str,
    domain_name: &str,
    domain_plist: &Path,
    expected_plist_file: &Path,
) -> Result<Option<String>> {
    let readback_tmp = runner.allocate_tmp_plist(udid)?;
    runner
        .defaults_export_to_file(udid, domain_plist, readback_tmp.path())
        .with_context(|| {
            format!(
                "cfprefsd domain {} was not readable via defaults export immediately after defaults import",
                domain_plist.display()
            )
        })?;
    let readback_raw = fs::read(readback_tmp.path()).with_context(|| {
        format!(
            "reading cfprefsd readback plist {}",
            readback_tmp.path().display()
        )
    })?;
    if !readback_raw.starts_with(b"bplist") {
        bail!(
            "cfprefsd readback export for domain '{domain_name}' did not produce a binary plist (XML export would truncate Date fractional seconds)"
        );
    }
    diff_plist_files(expected_plist_file, readback_tmp.path()).with_context(|| {
        format!(
            "comparing cfprefsd readback binary plist against expected snapshot for domain '{domain_name}'"
        )
    })
}

/// Verify that live `cfprefsd` for `(udid, domain_name)` exports a binary plist matching
/// `expected_plist` via [`diff_plist_files`] (bit-equal `Real` with `NaN == NaN`, exact sub-second
/// `Date`, `Data`, nested `Dictionary`, and `Array`).
#[cfg(target_os = "macos")]
pub fn verify_sim_user_defaults_readback_matches(
    expected_plist: &Path,
    udid: &str,
    domain_name: &str,
    container_path: &Path,
) -> Result<()> {
    let udid = validate_udid(udid)?;
    let domain_plist = sim_user_defaults_plist_path_for_domain(udid, domain_name, container_path)?;
    if let Some(diff_msg) = verify_readback_with_runner(
        &RealSimDefaultsRunner,
        udid,
        domain_name,
        &domain_plist,
        expected_plist,
    )? {
        bail!(
            "cfprefsd readback content mismatch for domain '{domain_name}' after defaults import: {diff_msg}"
        );
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn verify_sim_user_defaults_readback_matches(
    _expected_plist: &Path,
    _udid: &str,
    _domain_name: &str,
    _container_path: &Path,
) -> Result<()> {
    bail!("simulator UserDefaults readback verification requires macOS with xcrun simctl")
}

pub(super) fn import_or_delete_sim_user_defaults_domain_with_runner(
    runner: &dyn SimDefaultsRunner,
    udid: &str,
    domain_name: &str,
    container_path: &Path,
    src_plist: Option<&Path>,
    strict_readback: bool,
) -> Result<Option<String>> {
    let udid = validate_udid(udid)?;
    let domain_plist = sim_user_defaults_plist_path_for_domain(udid, domain_name, container_path)?;

    if let Some(src) = src_plist {
        let meta = fs::symlink_metadata(src)
            .with_context(|| format!("stat UserDefaults snapshot {}", src.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            bail!(
                "refusing non-regular or symlink UserDefaults snapshot {}",
                src.display()
            );
        }
        let payload = fs::read(src)
            .with_context(|| format!("reading UserDefaults snapshot {}", src.display()))?;
        let import_tmp = runner.allocate_tmp_plist(udid)?;
        fs::write(import_tmp.path(), &payload).with_context(|| {
            format!(
                "staging UserDefaults snapshot into simulator tmp {}",
                import_tmp.path().display()
            )
        })?;
        // Parse expected plist dictionary before touching cfprefsd (fail closed on malformed/non-dict).
        let (_expected_dict, _fmt) = xcloom_core::plist_ext::read_plist_preserving_format(
            import_tmp.path(),
        )
        .with_context(|| {
            format!(
                "parsing source UserDefaults snapshot {} as plist dictionary",
                src.display()
            )
        })?;
        if let Some(parent) = domain_plist.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("creating Preferences dir {}", parent.display()))?;
        }

        runner.defaults_import_from_file(udid, &domain_plist, import_tmp.path())?;

        // Export the live domain back to a binary plist and compare recursively via
        // diff_plist_files (bit-equal Real with NaN == NaN, exact sub-second Date, exact key path).
        if let Some(diff_msg) = verify_readback_with_runner(
            runner,
            udid,
            domain_name,
            &domain_plist,
            import_tmp.path(),
        )? {
            if strict_readback {
                bail!(
                    "cfprefsd readback content mismatch for domain '{domain_name}' after defaults import: {diff_msg}"
                );
            }
            return Ok(Some(format!(
                "cfprefsd readback mismatch for domain '{domain_name}' during recovery: {diff_msg}"
            )));
        }
        return Ok(None);
    }

    runner.defaults_delete(udid, &domain_plist)?;
    if fs::symlink_metadata(&domain_plist).is_ok() {
        let _rm = fs::remove_file(&domain_plist);
    }
    Ok(None)
}

/// Import `src_plist` into live `cfprefsd` for `domain_name` via a simulator-local binary plist
/// temp file (`defaults import <domain_plist> <tmp_file>`), then export back to a second
/// simulator-local binary plist (`defaults export <domain_plist> <readback_file>`) and verify
/// exact structured equality via [`diff_plist_files`] (treating `NaN == NaN`, preserving `Date`
/// fractional seconds, `Data`, `Array`, nested `Dictionary`, and reporting exact key path on
/// mismatch); OR delete the domain via `defaults delete` when `None`.
#[cfg(target_os = "macos")]
pub fn import_or_delete_sim_user_defaults_domain(
    udid: &str,
    domain_name: &str,
    container_path: &Path,
    src_plist: Option<&Path>,
) -> Result<()> {
    let _warn = import_or_delete_sim_user_defaults_domain_with_runner(
        &RealSimDefaultsRunner,
        udid,
        domain_name,
        container_path,
        src_plist,
        true,
    )?;
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub fn import_or_delete_sim_user_defaults_domain(
    _udid: &str,
    _domain_name: &str,
    _container_path: &Path,
    _src_plist: Option<&Path>,
) -> Result<()> {
    let _unused = import_or_delete_sim_user_defaults_domain_with_runner;
    bail!("simulator UserDefaults import/delete requires macOS with xcrun simctl")
}

/// Import `src_plist` into live `cfprefsd` for `<bundle_id>` (with binary-plist content
/// readback verification), or delete the domain when `src_plist` is `None`.
pub fn import_or_delete_sim_user_defaults(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    src_plist: Option<&Path>,
) -> Result<()> {
    let bundle_id = validate_bundle_id(bundle_id)?;
    import_or_delete_sim_user_defaults_domain(udid, bundle_id, container_path, src_plist)
}

pub(super) fn sync_all_sim_user_defaults_from_snapshot_with_runner(
    runner: &dyn SimDefaultsRunner,
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    snapshot_prefs_dir: &Path,
    existing_domains: &[String],
    strict_readback: bool,
) -> Result<(Vec<String>, Vec<String>)> {
    let udid = validate_udid(udid)?;
    let bundle_id = validate_bundle_id(bundle_id)?;
    validate_simulator_data_container_path(udid, container_path)?;

    let snapshot_domains: std::collections::BTreeSet<String> =
        list_preferences_dir_domains(snapshot_prefs_dir, None)?
            .into_iter()
            .collect();

    let mut to_delete: std::collections::BTreeSet<String> = existing_domains
        .iter()
        .filter_map(|d| {
            validate_user_defaults_domain_name(d)
                .ok()
                .map(ToString::to_string)
        })
        .collect();
    to_delete.insert(bundle_id.to_string());
    for d in &snapshot_domains {
        to_delete.remove(d);
    }

    for domain in &to_delete {
        let _warn = import_or_delete_sim_user_defaults_domain_with_runner(
            runner,
            udid,
            domain,
            container_path,
            None,
            strict_readback,
        )?;
    }
    let mut imported = Vec::new();
    let mut warnings = Vec::new();
    for domain in &snapshot_domains {
        let src = snapshot_prefs_dir.join(format!("{domain}.plist"));
        if let Some(w) = import_or_delete_sim_user_defaults_domain_with_runner(
            runner,
            udid,
            domain,
            container_path,
            Some(&src),
            strict_readback,
        )? {
            warnings.push(w);
        }
        imported.push(domain.clone());
    }
    Ok((imported, warnings))
}

/// Synchronize EVERY UserDefaults domain between `snapshot_prefs_dir` and live `cfprefsd`:
/// - Imports every `*.plist` present in `snapshot_prefs_dir` (verifying binary-plist readback).
/// - Deletes from `cfprefsd` every domain in `existing_domains` (plus `bundle_id`) that is NOT
///   present in `snapshot_prefs_dir`, preventing cross-branch suite leakage.
#[cfg(target_os = "macos")]
pub fn sync_all_sim_user_defaults_from_snapshot(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    snapshot_prefs_dir: &Path,
    existing_domains: &[String],
) -> Result<Vec<String>> {
    let (imported, _warnings) = sync_all_sim_user_defaults_from_snapshot_with_runner(
        &RealSimDefaultsRunner,
        udid,
        bundle_id,
        container_path,
        snapshot_prefs_dir,
        existing_domains,
        true,
    )?;
    Ok(imported)
}

#[cfg(not(target_os = "macos"))]
pub fn sync_all_sim_user_defaults_from_snapshot(
    _udid: &str,
    _bundle_id: &str,
    _container_path: &Path,
    _snapshot_prefs_dir: &Path,
    _existing_domains: &[String],
) -> Result<Vec<String>> {
    let _unused = sync_all_sim_user_defaults_from_snapshot_with_runner;
    bail!("simulator UserDefaults sync requires macOS with xcrun simctl")
}

/// Lenient recovery variant of [`sync_all_sim_user_defaults_from_snapshot`] used by `--recover`:
/// restores every snapshot domain and reports any readback mismatches as warnings instead of
/// failing and leaving the store stuck in `switching`.
#[cfg(target_os = "macos")]
pub fn sync_all_sim_user_defaults_from_snapshot_lenient(
    udid: &str,
    bundle_id: &str,
    container_path: &Path,
    snapshot_prefs_dir: &Path,
    existing_domains: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    sync_all_sim_user_defaults_from_snapshot_with_runner(
        &RealSimDefaultsRunner,
        udid,
        bundle_id,
        container_path,
        snapshot_prefs_dir,
        existing_domains,
        false,
    )
}

#[cfg(not(target_os = "macos"))]
pub fn sync_all_sim_user_defaults_from_snapshot_lenient(
    _udid: &str,
    _bundle_id: &str,
    _container_path: &Path,
    _snapshot_prefs_dir: &Path,
    _existing_domains: &[String],
) -> Result<(Vec<String>, Vec<String>)> {
    bail!("simulator UserDefaults recovery sync requires macOS with xcrun simctl")
}
