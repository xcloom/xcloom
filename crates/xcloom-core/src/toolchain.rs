use crate::config::{ApplePlatform, XCLoomRepoConfig};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::time::UNIX_EPOCH;

pub const SDK_MANIFEST_FILENAME: &str = ".xcloom-sdk-manifest.json";
pub const METAL_TOOLCHAIN_INSTALL_HINT: &str = "xcodebuild -downloadComponent MetalToolchain";
const CRYPTEX_MOUNT_ROOT: &str = "/var/run/com.apple.security.cryptexd/mnt";
const MAX_DOT_XCODE_VERSION_BYTES: u64 = 4096;
const MAX_SWIFTINTERFACE_HEADER_SCAN_BYTES: u64 = 65_536;

/// Availability status of Apple's downloadable Xcode Metal Toolchain (`metal` compiler).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetalToolchainStatus {
    pub installed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metal_path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

fn find_cryptex_metal_binary(cryptex_mnt_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(cryptex_mnt_dir).ok()?;
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("com.apple.MobileAsset.MetalToolchain"))
        })
        .collect();
    dirs.sort();
    for dir in dirs.into_iter().rev() {
        let cand = dir.join("Metal.xctoolchain/usr/bin/metal");
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_xcode_bundled_metal_binary(developer_dir: &Path) -> Option<PathBuf> {
    for rel in [
        "Toolchains/Metal.xctoolchain/usr/bin/metal",
        "Toolchains/XcodeDefault.xctoolchain/usr/metal/ios/bin/metal",
        "Toolchains/XcodeDefault.xctoolchain/usr/metal/macos/bin/metal",
    ] {
        let cand = developer_dir.join(rel);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

/// Pure, testable Metal Toolchain availability probe.
///
/// Checks `xcrun_find_metal`, then Cryptex `Metal.xctoolchain` mounts, then bundled Xcode
/// toolchains under `developer_dir`. Returns [`METAL_TOOLCHAIN_INSTALL_HINT`] when missing.
pub fn probe_metal_toolchain_with<F>(
    os: &str,
    developer_dir: Option<&Path>,
    cryptex_mnt_dir: Option<&Path>,
    xcrun_find_metal: F,
) -> MetalToolchainStatus
where
    F: FnOnce(Option<&Path>) -> Option<PathBuf>,
{
    if os != "macos" {
        return MetalToolchainStatus {
            installed: false,
            metal_path: None,
            source: None,
            remediation: Some(METAL_TOOLCHAIN_INSTALL_HINT.to_string()),
        };
    }

    if let Some(path) = xcrun_find_metal(developer_dir).filter(|p| p.is_file()) {
        return MetalToolchainStatus {
            installed: true,
            metal_path: Some(path),
            source: Some("xcrun".to_string()),
            remediation: None,
        };
    }

    if let Some(cryptex_dir) = cryptex_mnt_dir
        && let Some(path) = find_cryptex_metal_binary(cryptex_dir)
    {
        return MetalToolchainStatus {
            installed: true,
            metal_path: Some(path),
            source: Some("cryptex".to_string()),
            remediation: None,
        };
    }

    if let Some(dev_dir) = developer_dir
        && let Some(path) = find_xcode_bundled_metal_binary(dev_dir)
    {
        return MetalToolchainStatus {
            installed: true,
            metal_path: Some(path),
            source: Some("xcode_toolchain".to_string()),
            remediation: None,
        };
    }

    MetalToolchainStatus {
        installed: false,
        metal_path: None,
        source: None,
        remediation: Some(METAL_TOOLCHAIN_INSTALL_HINT.to_string()),
    }
}

fn xcrun_find_metal_on_host(developer_dir: Option<&Path>) -> Option<PathBuf> {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    const CACHE_TTL: Duration = Duration::from_secs(10);
    const CACHE_MAX_ENTRIES: usize = 64;
    type MetalCache = Mutex<HashMap<Option<PathBuf>, (Instant, Option<PathBuf>)>>;
    static CACHE: OnceLock<MetalCache> = OnceLock::new();

    let key = developer_dir
        .map(Path::to_path_buf)
        .or_else(developer_dir_from_env);
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((at, cached)) = guard.get(&key)
        && at.elapsed() < CACHE_TTL
    {
        return cached.clone();
    }

    let xcrun = Path::new("/usr/bin/xcrun");
    let found = if !xcrun.is_file() {
        None
    } else {
        let mut hit = None;
        for args in [
            &["--sdk", "iphonesimulator", "--find", "metal"][..],
            &["--find", "metal"][..],
        ] {
            let mut cmd = Command::new(xcrun);
            cmd.args(args);
            if let Some(dev_dir) = developer_dir {
                cmd.env("DEVELOPER_DIR", dev_dir);
            }
            if let Ok(out) = cmd.output()
                && out.status.success()
            {
                let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !raw.is_empty() {
                    let p = PathBuf::from(raw);
                    if p.is_file() {
                        hit = Some(p);
                        break;
                    }
                }
            }
        }
        hit
    };
    if let Ok(mut guard) = cache.lock() {
        if guard.len() >= CACHE_MAX_ENTRIES {
            guard.retain(|_, (at, _)| at.elapsed() < CACHE_TTL);
            if guard.len() >= CACHE_MAX_ENTRIES {
                guard.clear();
            }
        }
        guard.insert(key, (Instant::now(), found.clone()));
    }
    found
}

/// Probe whether the Xcode Metal Toolchain is installed on the current host.
pub fn probe_metal_toolchain(developer_dir: Option<&Path>) -> MetalToolchainStatus {
    probe_metal_toolchain_with(
        std::env::consts::OS,
        developer_dir,
        Some(Path::new(CRYPTEX_MOUNT_ROOT)),
        xcrun_find_metal_on_host,
    )
}

/// Canonical 3-component Apple / Swift semantic version (`major.minor[.patch]`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct SemanticVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
}

impl SemanticVersion {
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse `"27"`, `"27.1"`, `"18.0"`, or `"16.2.1"` losslessly into `(major, minor, patch)`.
    pub fn parse(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            bail!("empty semantic version string");
        }
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() > 3 {
            bail!("invalid semantic version '{trimmed}': expected 1 to 3 numeric components");
        }
        let parse_part = |part: &str, idx: usize| -> Result<u32> {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid numeric component #{idx} in semantic version '{trimmed}'");
            }
            part.parse::<u32>()
                .with_context(|| format!("overflow in component #{idx} of version '{trimmed}'"))
        };
        let major = parse_part(parts[0], 0)?;
        let minor = if parts.len() >= 2 {
            parse_part(parts[1], 1)?
        } else {
            0
        };
        let patch = if parts.len() == 3 {
            parse_part(parts[2], 2)?
        } else {
            0
        };
        Ok(Self {
            major,
            minor,
            patch,
        })
    }

    /// Encode into Mach-O `LC_BUILD_VERSION` / `LC_VERSION_MIN_*` packed 32-bit `xxxx.yy.zz` format:
    /// `((major << 16) | (minor << 8) | patch)`. Errors if any component exceeds its bitfield width.
    pub fn to_macho_packed(&self) -> Result<u32> {
        if self.major > 0xffff {
            bail!(
                "Mach-O major version {} exceeds 16-bit limit (65535)",
                self.major
            );
        }
        if self.minor > 0xff {
            bail!(
                "Mach-O minor version {} exceeds 8-bit limit (255)",
                self.minor
            );
        }
        if self.patch > 0xff {
            bail!(
                "Mach-O patch version {} exceeds 8-bit limit (255)",
                self.patch
            );
        }
        Ok((self.major << 16) | (self.minor << 8) | self.patch)
    }

    /// Clamped const helper for Mach-O `((major << 16) | (minor << 8) | patch)`.
    pub const fn encode_macho_u32(&self) -> u32 {
        let maj = if self.major > 0xffff {
            0xffff
        } else {
            self.major
        };
        let min = if self.minor > 0xff { 0xff } else { self.minor };
        let pat = if self.patch > 0xff { 0xff } else { self.patch };
        (maj << 16) | (min << 8) | pat
    }

    /// Decode a Mach-O packed 32-bit version `((major << 16) | (minor << 8) | patch)`.
    pub const fn from_macho_packed(packed: u32) -> Self {
        Self {
            major: (packed >> 16) & 0xffff,
            minor: (packed >> 8) & 0xff,
            patch: packed & 0xff,
        }
    }

    /// Alias for [`Self::from_macho_packed`].
    pub const fn decode_macho_u32(packed: u32) -> Self {
        Self::from_macho_packed(packed)
    }

    /// Format Apple `SWBCore`'s `DTXcode` (`XCODE_VERSION_ACTUAL`) code:
    /// `major * 100 + minor * 10 + patch.min(9)` zero-padded to at least 4 digits
    /// (e.g. `27.1.0` -> `"2710"`, `9.4.0` -> `"0940"`, `16.10.0` -> `"1700"`).
    pub fn dt_xcode(&self) -> String {
        let code = self
            .major
            .saturating_mul(100)
            .saturating_add(self.minor.saturating_mul(10))
            .saturating_add(self.patch.min(9));
        format!("{code:04}")
    }

    /// Always emit 3 components (`major.minor.patch`), even when `patch == 0`.
    pub fn to_full_string(&self) -> String {
        format!("{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl fmt::Display for SemanticVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.patch == 0 {
            write!(f, "{}.{}", self.major, self.minor)
        } else {
            write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
        }
    }
}

impl FromStr for SemanticVersion {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

/// Distinguish Apple Developer Beta / Seed Xcode & SDK trains from GM / Release builds.
///
/// ### Detection Rule
/// 1. `app_name`, `display_name`, or `build_ver` contains `"beta"` or `"seed"` (ASCII case-insensitive),
///    e.g. `"Xcode-beta.app"`, `"Xcode 27.2 Beta 2"`, `"Xcode Seed"`; **OR**
/// 2. Excluding Apple's known public Mac App Store Xcode 16.2 GM release (`16C5032` / `16C5032a`),
///    `build_ver` (`ProductBuildVersion` / `DTXcodeBuild` / `DTSDKBuild`) matches Apple's **`5xxx`
///    seed-train numbering**: `<major_digits><1..=3_upper_train_letters><5xxx_seed_digits>[trailing_lower_spin]`,
///    where the numeric sequence starts with `'5'` and is either a 4-digit `5000..=5999` seed number
///    (with or without a trailing spin letter, e.g. `27A5100a`, `27A5100`, `17A5241e`, `16A5171c`,
///    `22ES5012a`) or a 5+ digit `5...` seed number carrying a trailing lowercase spin letter.
///
/// Official GM / hotfix GM builds either use non-`5xxx` 4+ digit sequences (`27A9275`, `27A9275a`,
/// `24A94232`), 1–3 digit release-branch spins (`16A242d`, `15F31d`, `15C500b`, `16B40`), or the
/// allowlisted Xcode 16.2 GM (`16C5032` / `16C5032a`).
pub fn is_beta_xcode_build(build_ver: &str, app_name: &str, display_name: &str) -> bool {
    for text in [app_name, display_name, build_ver] {
        let lower = text.to_ascii_lowercase();
        if lower.contains("beta") || lower.contains("seed") {
            return true;
        }
    }

    let trimmed = build_ver.trim();
    if trimmed.eq_ignore_ascii_case("16C5032") || trimmed.eq_ignore_ascii_case("16C5032a") {
        return false;
    }

    let b = trimmed.as_bytes();
    let mut i = 0usize;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    if i == 0 || i >= b.len() || !b[i].is_ascii_uppercase() {
        return false;
    }

    // Consume 1..=3 uppercase train letters (e.g. `A`, `B`, `C`, `ES`)
    let train_start = i;
    while i < b.len() && b[i].is_ascii_uppercase() {
        i += 1;
    }
    let train_len = i - train_start;
    if train_len == 0 || train_len > 3 || i >= b.len() {
        return false;
    }

    let digits_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let digit_count = i - digits_start;
    if digit_count < 4 || b[digits_start] != b'5' {
        return false;
    }

    let lower_start = i;
    while i < b.len() && b[i].is_ascii_lowercase() {
        i += 1;
    }
    let lower_count = i - lower_start;
    if i != b.len() {
        return false;
    }

    digit_count == 4 || lower_count >= 1
}

/// Policy governing how XCLoom chooses between multiple installed Xcode toolchains on the same Mac.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ToolchainSelectionPolicy {
    /// Prefer the newest `(major, minor, patch)` available, including Beta/Seed Xcode installs.
    #[default]
    Development,
    /// Prefer stable GM/Release Xcode builds (`!is_beta`) over newer Beta/Seed installs so
    /// App Store Connect never rejects an archive with beta-SDK / beta-Xcode `ITMS-*` errors.
    ReleaseAppStore,
}

/// Resolved Xcode or Command Line Tools installation metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XcodeInstall {
    pub developer_dir: PathBuf,
    pub app_path: Option<PathBuf>,
    pub short_version: String,
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    pub dt_xcode: String,
    pub product_build_version: String,
    pub is_beta: bool,
    pub is_clt_only: bool,
}

impl XcodeInstall {
    pub fn clt_only(developer_dir: PathBuf) -> Self {
        Self {
            developer_dir,
            app_path: None,
            short_version: "0.0".to_string(),
            major: 0,
            minor: 0,
            patch: 0,
            dt_xcode: "0000".to_string(),
            product_build_version: String::new(),
            is_beta: false,
            is_clt_only: true,
        }
    }

    pub fn semantic_version(&self) -> SemanticVersion {
        SemanticVersion::new(self.major, self.minor, self.patch)
    }

    /// Verify that this installation resides in a trusted Apple system root
    /// (`/Applications/Xcode*.app` with a verified non-symlink `Contents/version.plist`,
    /// or `/Library/Developer/CommandLineTools`) rather than an untrusted user/repository directory.
    pub fn is_trusted_system_install(&self) -> bool {
        if !self.developer_dir.is_absolute() {
            return false;
        }
        let Ok(canon_dev) = fs::canonicalize(&self.developer_dir) else {
            return false;
        };
        if self.is_clt_only {
            if self.app_path.is_some() {
                return false;
            }
            if canon_dev != Path::new(COMMAND_LINE_TOOLS_DIR) {
                return false;
            }
            return is_nonsymlink_dir(&canon_dev)
                && (canon_dev.join("SDKs").is_dir() || canon_dev.join("usr").join("bin").is_dir());
        }

        let Some(ref app_p) = self.app_path else {
            return false;
        };
        if !app_p.is_absolute() {
            return false;
        }
        let Ok(canon_app) = fs::canonicalize(app_p) else {
            return false;
        };
        if canon_app.parent() != Some(Path::new("/Applications")) {
            return false;
        }
        let Some(fname) = canon_app.file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        let lower = fname.to_ascii_lowercase();
        if !lower.starts_with("xcode") || !lower.ends_with(".app") {
            return false;
        }
        if canon_dev != canon_app.join("Contents").join("Developer") {
            return false;
        }
        is_nonsymlink_regular_file(&canon_app.join("Contents").join("version.plist"))
    }

    /// Resolve the SDK directory for `platform` under this installation.
    pub fn sdk_dir(&self, platform: ApplePlatform) -> PathBuf {
        if self.is_clt_only && platform == ApplePlatform::MacOs {
            let clt_sdk = self.developer_dir.join("SDKs").join("MacOSX.sdk");
            if clt_sdk.is_dir() {
                return clt_sdk;
            }
        }
        let (plat_dir, sdk_dir) = platform.xcode_platform_and_sdk_names();
        self.developer_dir
            .join("Platforms")
            .join(plat_dir)
            .join("Developer")
            .join("SDKs")
            .join(sdk_dir)
    }

    /// Inspect an `Xcode*.app` bundle (`Contents/version.plist` + `Contents/Info.plist`),
    /// requiring non-symlink plist metadata inside `Contents/`.
    pub fn from_app_bundle(app_path: &Path) -> Result<Self> {
        let contents_dir = app_path.join("Contents");
        let developer_dir = contents_dir.join("Developer");
        if !developer_dir.is_dir() {
            bail!(
                "Xcode bundle missing Contents/Developer: {}",
                app_path.display()
            );
        }
        let ver_plist_path = contents_dir.join("version.plist");
        let info_plist_path = contents_dir.join("Info.plist");
        if is_symlink_path(&ver_plist_path) || is_symlink_path(&info_plist_path) {
            bail!(
                "refusing symlinked plist metadata inside Xcode bundle {}",
                app_path.display()
            );
        }

        let version_plist = read_plist_dict_nonsymlink(&ver_plist_path);
        let info_plist = read_plist_dict_nonsymlink(&info_plist_path);
        if version_plist.is_none() && info_plist.is_none() {
            bail!(
                "Xcode bundle missing valid Contents/version.plist and Contents/Info.plist: {}",
                app_path.display()
            );
        }

        let short_version = dict_str(version_plist.as_ref(), "CFBundleShortVersionString")
            .or_else(|| dict_str(info_plist.as_ref(), "CFBundleShortVersionString"))
            .unwrap_or_else(|| "0.0".to_string());

        let sem = parse_version_prefix(&short_version).unwrap_or_default();
        let dt_xcode =
            concrete_plist_str(info_plist.as_ref(), "DTXcode").unwrap_or_else(|| sem.dt_xcode());

        let product_build_version = dict_str(version_plist.as_ref(), "ProductBuildVersion")
            .or_else(|| dict_str(info_plist.as_ref(), "DTXcodeBuild"))
            .unwrap_or_default();

        let app_name = app_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Xcode.app");
        let display_name = dict_str(info_plist.as_ref(), "CFBundleDisplayName")
            .or_else(|| dict_str(info_plist.as_ref(), "CFBundleName"))
            .unwrap_or_default();

        let is_beta = is_beta_xcode_build(&product_build_version, app_name, &display_name);

        Ok(Self {
            developer_dir,
            app_path: Some(app_path.to_path_buf()),
            short_version,
            major: sem.major,
            minor: sem.minor,
            patch: sem.patch,
            dt_xcode,
            product_build_version,
            is_beta,
            is_clt_only: false,
        })
    }

    /// Inspect either an `Xcode*.app` directory, a `<App>.app/Contents/Developer` directory,
    /// or a genuine `CommandLineTools` installation (`.../CommandLineTools` containing `SDKs` or `usr/bin`).
    pub fn from_developer_dir(path: &Path) -> Result<Self> {
        if !path.is_dir() {
            bail!("developer directory does not exist: {}", path.display());
        }
        // 1. Caller passed `/Applications/Xcode*.app` directly
        if path.join("Contents").join("Developer").is_dir() {
            return Self::from_app_bundle(path);
        }
        // 2. Caller passed `<App>.app/Contents/Developer`
        if let Some(contents_dir) = path.parent()
            && contents_dir.file_name().and_then(|s| s.to_str()) == Some("Contents")
            && let Some(app_dir) = contents_dir.parent()
            && (is_nonsymlink_regular_file(&contents_dir.join("version.plist"))
                || is_nonsymlink_regular_file(&contents_dir.join("Info.plist")))
        {
            let mut inst = Self::from_app_bundle(app_dir)?;
            inst.developer_dir = path.to_path_buf();
            return Ok(inst);
        }
        // 3. Genuine Apple CommandLineTools directory (`.../CommandLineTools` with `SDKs/` or `usr/bin/`)
        let is_clt_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n == "CommandLineTools")
            .unwrap_or(false);
        if is_clt_name && (path.join("SDKs").is_dir() || path.join("usr").join("bin").is_dir()) {
            return Ok(Self::clt_only(path.to_path_buf()));
        }

        bail!(
            "unrecognized developer directory '{}' (expected Xcode*.app/Contents/Developer or CommandLineTools)",
            path.display()
        )
    }

    /// Match a version requirement from `--xcode`, `.xcode-version`, or `.xcloom.json`.
    pub fn matches_requirement(&self, raw_req: &str) -> bool {
        let req = raw_req.trim();
        if req.is_empty() || self.is_clt_only {
            return false;
        }
        if !self.product_build_version.is_empty()
            && self.product_build_version.eq_ignore_ascii_case(req)
        {
            return true;
        }
        if let Some(ref app) = self.app_path
            && let Some(fname) = app.file_name().and_then(|s| s.to_str())
        {
            if fname.eq_ignore_ascii_case(req) {
                return true;
            }
            let stem = fname.strip_suffix(".app").unwrap_or(fname);
            if stem.eq_ignore_ascii_case(req) {
                return true;
            }
        }

        let lower = req.to_ascii_lowercase();
        let stripped = lower
            .strip_prefix("xcode-")
            .or_else(|| lower.strip_prefix("xcode "))
            .or_else(|| lower.strip_prefix('v'))
            .unwrap_or(&lower)
            .trim();

        let (ver_part, require_beta) = if let Some(v) = stripped
            .strip_suffix("-beta")
            .or_else(|| stripped.strip_suffix(" beta"))
        {
            (v.trim(), true)
        } else {
            (stripped, false)
        };

        if require_beta && !self.is_beta {
            return false;
        }

        if self.short_version.eq_ignore_ascii_case(ver_part) {
            return true;
        }

        let parts: Vec<&str> = ver_part.split('.').collect();
        if parts.is_empty()
            || parts.len() > 3
            || !parts
                .iter()
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return false;
        }
        let Ok(maj) = parts[0].parse::<u32>() else {
            return false;
        };
        if self.major != maj {
            return false;
        }
        if parts.len() >= 2 {
            let Ok(min) = parts[1].parse::<u32>() else {
                return false;
            };
            if self.minor != min {
                return false;
            }
        }
        if parts.len() == 3 {
            let Ok(pat) = parts[2].parse::<u32>() else {
                return false;
            };
            if self.patch != pat {
                return false;
            }
        }
        true
    }
}

/// Sort discovered Xcode installations in-place according to `policy`.
///
/// - `ReleaseAppStore`: `(!is_beta, major, minor, patch, product_build_version)` descending —
///   a stable GM Xcode **always** beats a newer Beta Xcode on the same Mac.
/// - `Development`: `(major, minor, patch, !is_beta, product_build_version)` descending.
pub fn sort_xcodes_for_policy(xcodes: &mut [XcodeInstall], policy: ToolchainSelectionPolicy) {
    match policy {
        ToolchainSelectionPolicy::ReleaseAppStore => {
            xcodes.sort_by(|a, b| {
                Reverse((
                    !a.is_beta,
                    a.major,
                    a.minor,
                    a.patch,
                    a.product_build_version.as_str(),
                    a.app_path.as_deref(),
                ))
                .cmp(&Reverse((
                    !b.is_beta,
                    b.major,
                    b.minor,
                    b.patch,
                    b.product_build_version.as_str(),
                    b.app_path.as_deref(),
                )))
            });
        }
        ToolchainSelectionPolicy::Development => {
            xcodes.sort_by(|a, b| {
                Reverse((
                    a.major,
                    a.minor,
                    a.patch,
                    !a.is_beta,
                    a.product_build_version.as_str(),
                    a.app_path.as_deref(),
                ))
                .cmp(&Reverse((
                    b.major,
                    b.minor,
                    b.patch,
                    !b.is_beta,
                    b.product_build_version.as_str(),
                    b.app_path.as_deref(),
                )))
            });
        }
    }
}

/// Discover all `Xcode*.app` installations inside `apps_dir` (typically `/Applications`).
pub fn discover_installed_xcodes(apps_dir: &Path) -> Vec<XcodeInstall> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant, SystemTime};

    // Only cache the system `/Applications` scan; test fixtures use fresh temporary dirs that
    // may mutate `Xcode*.app` plists within the same second.
    if apps_dir == Path::new("/Applications") {
        type AppsCacheEntry = (Instant, Option<SystemTime>, Vec<XcodeInstall>);
        const TTL: Duration = Duration::from_secs(10);
        static CACHE: OnceLock<Mutex<Option<AppsCacheEntry>>> = OnceLock::new();
        let mtime = fs::metadata(apps_dir).ok().and_then(|m| m.modified().ok());
        let cell = CACHE.get_or_init(|| Mutex::new(None));
        if let Some((at, prev_mtime, installs)) =
            cell.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
            && at.elapsed() < TTL
            && *prev_mtime == mtime
        {
            return installs.clone();
        }
        let installs = discover_installed_xcodes_uncached(apps_dir);
        *cell.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((Instant::now(), mtime, installs.clone()));
        return installs;
    }
    discover_installed_xcodes_uncached(apps_dir)
}

fn discover_installed_xcodes_uncached(apps_dir: &Path) -> Vec<XcodeInstall> {
    let Ok(entries) = fs::read_dir(apps_dir) else {
        return Vec::new();
    };
    let mut installs = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.starts_with("xcode") || !lower.ends_with(".app") {
            continue;
        }
        if let Ok(inst) = XcodeInstall::from_app_bundle(&path) {
            installs.push(inst);
        }
    }
    sort_xcodes_for_policy(&mut installs, ToolchainSelectionPolicy::Development);
    installs
}

/// Read `<repo_root>/.xcode-version` safely, rejecting symlinks and bounding reads to `4 KiB`.
pub fn read_dot_xcode_version_strict(repo_root: &Path) -> Result<Option<String>> {
    let p = repo_root.join(".xcode-version");
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("stat {}", p.display())),
    };
    if meta.file_type().is_symlink() {
        bail!("refusing symlinked .xcode-version at {}", p.display());
    }
    if !meta.file_type().is_file() {
        bail!(".xcode-version is not a regular file: {}", p.display());
    }
    if meta.len() > MAX_DOT_XCODE_VERSION_BYTES {
        bail!(
            ".xcode-version exceeds 4 KiB safety limit ({} bytes): {}",
            meta.len(),
            p.display()
        );
    }
    let f = File::open(&p).with_context(|| format!("opening {}", p.display()))?;
    let mut raw = String::new();
    f.take(MAX_DOT_XCODE_VERSION_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("reading {}", p.display()))?;
    if raw.len() as u64 > MAX_DOT_XCODE_VERSION_BYTES {
        bail!(".xcode-version exceeds 4 KiB safety limit: {}", p.display());
    }
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            return Ok(Some(trimmed.to_string()));
        }
    }
    Ok(None)
}

/// Convenience non-throwing wrapper around [`read_dot_xcode_version_strict`].
pub fn read_dot_xcode_version(repo_root: &Path) -> Option<String> {
    read_dot_xcode_version_strict(repo_root).ok().flatten()
}

fn read_repo_xcode_requirement(repo_root: &Path) -> Result<Option<String>> {
    if let Some(v) = read_dot_xcode_version_strict(repo_root)? {
        return Ok(Some(v));
    }
    if let Some(cfg) = XCLoomRepoConfig::load_optional(repo_root)? {
        if let Some(v) = cfg.xcode_version.filter(|s| !s.trim().is_empty()) {
            return Ok(Some(v.trim().to_string()));
        }
        if !cfg.xcode.trim().is_empty() {
            return Ok(Some(cfg.xcode.trim().to_string()));
        }
    }
    Ok(None)
}

fn looks_like_filesystem_path_req(req: &str) -> bool {
    req == "."
        || req == ".."
        || req.starts_with("./")
        || req.starts_with("../")
        || req.starts_with("~/")
        || req.contains('/')
        || req.contains('\\')
}

fn query_xcode_select_path() -> Option<PathBuf> {
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    type XcodeSelectEntry = (Instant, Option<PathBuf>);
    const TTL: Duration = Duration::from_secs(10);
    static CACHE: OnceLock<Mutex<Option<XcodeSelectEntry>>> = OnceLock::new();
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    if let Some((at, val)) = cell.lock().unwrap_or_else(|e| e.into_inner()).as_ref()
        && at.elapsed() < TTL
    {
        return val.clone();
    }
    let val = Command::new("xcode-select")
        .arg("-p")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| {
            let txt = String::from_utf8_lossy(&out.stdout).trim().to_string();
            (!txt.is_empty()).then(|| PathBuf::from(txt))
        });
    *cell.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), val.clone()));
    val
}

/// Hermetic, injectable implementation of [`resolve_xcode_install`] without process-global state.
pub fn resolve_xcode_install_with_overrides(
    apps_dir: &Path,
    developer_dir_env: Option<&Path>,
    xcode_select_fallback: Option<&Path>,
    repo_root: Option<&Path>,
    explicit_req: Option<&str>,
    policy: ToolchainSelectionPolicy,
) -> Result<XcodeInstall> {
    resolve_xcode_install_with_lazy_fallback(
        apps_dir,
        developer_dir_env,
        || xcode_select_fallback.map(Path::to_path_buf),
        repo_root,
        explicit_req,
        policy,
    )
}

fn resolve_xcode_install_with_lazy_fallback<F>(
    apps_dir: &Path,
    developer_dir_env: Option<&Path>,
    mut xcode_select_fallback: F,
    repo_root: Option<&Path>,
    explicit_req: Option<&str>,
    policy: ToolchainSelectionPolicy,
) -> Result<XcodeInstall>
where
    F: FnMut() -> Option<PathBuf>,
{
    // 1. DEVELOPER_DIR env var if valid directory
    if let Some(dev_dir) = developer_dir_env
        && !dev_dir.as_os_str().is_empty()
        && dev_dir.is_dir()
    {
        return XcodeInstall::from_developer_dir(dev_dir);
    }

    // 2. explicit_req or <repo_root>/.xcode-version or XCLoomRepoConfig.xcode_version
    let req_opt: Option<String> =
        if let Some(exp) = explicit_req.map(str::trim).filter(|s| !s.is_empty()) {
            Some(exp.to_string())
        } else if let Some(root) = repo_root {
            read_repo_xcode_requirement(root)?
        } else {
            None
        };

    let mut installed = discover_installed_xcodes(apps_dir);
    sort_xcodes_for_policy(&mut installed, policy);

    if let Some(ref req) = req_opt {
        if looks_like_filesystem_path_req(req) {
            let req_path = Path::new(req);
            if !req_path.is_absolute() {
                bail!(
                    "untrusted relative toolchain path '{req}' in Xcode version requirement \
                     (specify a version like '27.1' or a trusted /Applications/Xcode*.app install)"
                );
            }
            if let Some(root) = repo_root {
                let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
                let canon_req =
                    fs::canonicalize(req_path).unwrap_or_else(|_| req_path.to_path_buf());
                if canon_req.starts_with(&canon_root) || req_path.starts_with(root) {
                    bail!(
                        "untrusted repository-local toolchain path '{req}': refusing to load Xcode from inside repository"
                    );
                }
            }
            let inst = XcodeInstall::from_developer_dir(req_path)
                .with_context(|| format!("validating requested system toolchain path '{req}'"))?;
            if !inst.is_trusted_system_install() {
                bail!(
                    "untrusted toolchain path '{req}': path overrides must resolve to a verified \
                     Apple system install under /Applications/Xcode*.app or /Library/Developer/CommandLineTools"
                );
            }
            return Ok(inst);
        }

        if let Some(found) = installed
            .iter()
            .find(|x| x.matches_requirement(req))
            .cloned()
        {
            return Ok(found);
        }
        if let Some(sel) = xcode_select_fallback().filter(|p| p.is_dir())
            && let Ok(fb) = XcodeInstall::from_developer_dir(&sel)
            && fb.matches_requirement(req)
        {
            return Ok(fb);
        }
        let discovered_summary: Vec<String> = installed
            .into_iter()
            .map(|x| {
                format!(
                    "{} ({}{})",
                    x.short_version,
                    x.product_build_version,
                    if x.is_beta { ", beta" } else { "" }
                )
            })
            .collect();
        bail!(
            "requested Xcode '{}' not found in {} (installed: [{}])",
            req,
            apps_dir.display(),
            discovered_summary.join(", ")
        );
    }

    // 3. Scan /Applications/Xcode*.app sorted by ToolchainSelectionPolicy
    if let Some(best) = installed.into_iter().next() {
        return Ok(best);
    }

    // 4. Fallback to `xcode-select -p` (invoked lazily only when /Applications had no match)
    if let Some(sel) = xcode_select_fallback().filter(|p| p.is_dir()) {
        return XcodeInstall::from_developer_dir(&sel);
    }

    bail!(
        "no Xcode installation or Command Line Tools found in {} or via xcode-select",
        apps_dir.display()
    )
}

/// Apple Command Line Tools developer directory (no simulators, no iOS SDKs, no `xcodebuild`).
pub const COMMAND_LINE_TOOLS_DIR: &str = "/Library/Developer/CommandLineTools";

/// Read `DEVELOPER_DIR` the way `xcrun` treats it: unset, empty, or whitespace-only means unset.
pub fn developer_dir_from_env() -> Option<PathBuf> {
    developer_dir_from_env_value(std::env::var_os("DEVELOPER_DIR"))
}

/// Normalize a raw `DEVELOPER_DIR` value (see [`developer_dir_from_env`]).
pub fn developer_dir_from_env_value(raw: Option<std::ffi::OsString>) -> Option<PathBuf> {
    let raw = raw?;
    let trimmed = match raw.to_str() {
        Some(s) => std::ffi::OsString::from(s.trim()),
        None => raw,
    };
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

/// Resolve the active Xcode toolchain according to XCLoom's 4-step precedence chain:
/// 1. `DEVELOPER_DIR` environment variable (if it points to a valid directory);
/// 2. `explicit_req`, `<repo_root>/.xcode-version`, or `XCLoomRepoConfig.xcode_version`;
/// 3. `/Applications/Xcode*.app` sorted by `policy` (`ReleaseAppStore` guarantees stable GM beats Beta);
/// 4. `xcode-select -p` fallback (`is_clt_only = true`, `major = 0` for `/Library/Developer/CommandLineTools`).
pub fn resolve_xcode_install(
    repo_root: Option<&Path>,
    explicit_req: Option<&str>,
    policy: ToolchainSelectionPolicy,
) -> Result<XcodeInstall> {
    let dev_env = developer_dir_from_env();
    if let Some(ref d) = dev_env
        && d.is_dir()
    {
        return XcodeInstall::from_developer_dir(d);
    }
    resolve_xcode_install_with_lazy_fallback(
        Path::new("/Applications"),
        dev_env.as_deref(),
        query_xcode_select_path,
        repo_root,
        explicit_req,
        policy,
    )
}

/// Self-contained Apple SDK metadata manifest (`<sdk_dir>/.xcloom-sdk-manifest.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdkManifest {
    pub platform: String,
    pub canonical_name: String,
    pub sdk_version: String,
    #[serde(default)]
    pub sdk_build_version: String,
    #[serde(default)]
    pub dt_xcode: Option<String>,
    #[serde(default)]
    pub dt_xcode_build: Option<String>,
    #[serde(default)]
    pub xcode_is_beta: bool,
    pub default_deployment_target: String,
    #[serde(default)]
    pub min_deployment_target: Option<String>,
    #[serde(default)]
    pub max_deployment_target: Option<String>,
    pub build_version_platform_id: u32,
    #[serde(default)]
    pub swift_interface_compiler_version: Option<String>,
    #[serde(default)]
    pub swift_concurrency_min_target: Option<String>,
    #[serde(default)]
    pub swift_os_runtime_min_target: Option<String>,
    #[serde(default)]
    pub swift_compat_not_needed_starting_in: BTreeMap<String, String>,
}

impl SdkManifest {
    pub fn manifest_path(sdk_dir: &Path) -> PathBuf {
        sdk_dir.join(SDK_MANIFEST_FILENAME)
    }

    /// Load `<sdk_dir>/.xcloom-sdk-manifest.json` if present and its `source_fingerprint` matches
    /// the current metadata/mtime of `SDKSettings.{json,plist}`, `SystemVersion.plist`, and
    /// enclosing `Xcode.app/Contents/version.plist`; otherwise probe `sdk_dir` fresh and persist
    /// `.xcloom-sdk-manifest.json` on a best-effort basis (tolerating read-only `/Applications`).
    pub fn load_or_probe(sdk_dir: &Path) -> Result<Self> {
        if !sdk_dir.is_dir() {
            bail!("SDK directory does not exist: {}", sdk_dir.display());
        }
        let cache_path = Self::manifest_path(sdk_dir);
        if cache_path.is_file()
            && let Ok(raw) = fs::read_to_string(&cache_path)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        {
            let resolved_sdk = fs::canonicalize(sdk_dir).unwrap_or_else(|_| sdk_dir.to_path_buf());
            let has_live_sdk_settings = resolved_sdk.join("SDKSettings.json").is_file()
                || resolved_sdk.join("SDKSettings.plist").is_file();
            let is_fresh = if has_live_sdk_settings {
                let current_fp = compute_sdk_source_fingerprint(&resolved_sdk);
                let schema_ok = val.get("schema_version").and_then(|v| v.as_u64()) == Some(2);
                schema_ok
                    && val
                        .get("source_fingerprint")
                        .and_then(|v| v.as_str())
                        .map(|saved_fp| saved_fp == current_fp)
                        .unwrap_or(false)
            } else {
                true
            };
            if is_fresh && let Ok(cached) = serde_json::from_value::<Self>(val) {
                return Ok(cached);
            }
        }
        let probed = Self::probe(sdk_dir)?;
        let _ = probed.save(sdk_dir);
        Ok(probed)
    }

    /// Persist `.xcloom-sdk-manifest.json` inside `sdk_dir` alongside a `source_fingerprint`
    /// over `SDKSettings.{json,plist}` and `version.plist` metadata for automatic invalidation.
    pub fn save(&self, sdk_dir: &Path) -> Result<PathBuf> {
        let out_path = Self::manifest_path(sdk_dir);
        let resolved_sdk = fs::canonicalize(sdk_dir).unwrap_or_else(|_| sdk_dir.to_path_buf());
        let mut json_val = serde_json::to_value(self)?;
        if let Some(obj) = json_val.as_object_mut() {
            obj.insert(
                "schema_version".to_string(),
                serde_json::Value::Number(2u64.into()),
            );
            obj.insert(
                "source_fingerprint".to_string(),
                serde_json::Value::String(compute_sdk_source_fingerprint(&resolved_sdk)),
            );
        }
        let json_txt = serde_json::to_string_pretty(&json_val)? + "\n";
        fs::write(&out_path, json_txt)
            .with_context(|| format!("writing {}", out_path.display()))?;
        Ok(out_path)
    }

    /// Probe an Apple `.sdk` directory directly from `SDKSettings.json` / `SDKSettings.plist`,
    /// `SystemVersion.plist`, parent `Platform/Info.plist`, enclosing `Xcode.app`, and
    /// `usr/lib/swift/Swift.swiftmodule/*.swiftinterface`.
    pub fn probe(sdk_dir: &Path) -> Result<Self> {
        if !sdk_dir.is_dir() {
            bail!("SDK directory does not exist: {}", sdk_dir.display());
        }
        let resolved_sdk = fs::canonicalize(sdk_dir).unwrap_or_else(|_| sdk_dir.to_path_buf());

        let settings_json_path = resolved_sdk.join("SDKSettings.json");
        let settings_plist_path = resolved_sdk.join("SDKSettings.plist");

        let settings_val: serde_json::Value = if settings_json_path.is_file() {
            let raw = fs::read_to_string(&settings_json_path)
                .with_context(|| format!("reading {}", settings_json_path.display()))?;
            serde_json::from_str(&raw)
                .with_context(|| format!("parsing {}", settings_json_path.display()))?
        } else if settings_plist_path.is_file() {
            let pv = plist::Value::from_file(&settings_plist_path)
                .with_context(|| format!("parsing {}", settings_plist_path.display()))?;
            plist_to_json_value(&pv)
        } else {
            bail!(
                "SDK directory {} contains neither SDKSettings.json nor SDKSettings.plist",
                sdk_dir.display()
            );
        };

        // Optional System/Library/CoreServices/SystemVersion.plist
        let sys_ver_plist = read_plist_dict_opt(
            &resolved_sdk
                .join("System")
                .join("Library")
                .join("CoreServices")
                .join("SystemVersion.plist"),
        );

        // Optional parent ../../Info.plist (<Platform>.platform/Info.plist)
        let platform_info_plist = resolved_sdk
            .parent()
            .and_then(|p| p.parent())
            .map(|plat_dir| plat_dir.join("Info.plist"))
            .and_then(|p| read_plist_dict_opt(&p));
        let additional_info = platform_info_plist
            .as_ref()
            .and_then(|d| d.get("AdditionalInfo"))
            .and_then(|v| v.as_dictionary());

        // Optional enclosing Xcode*.app bundle
        let enclosing_xcode = find_enclosing_xcode_app(&resolved_sdk)
            .and_then(|app| XcodeInstall::from_app_bundle(&app).ok());

        let mut canonical_name = json_str(&settings_val, "CanonicalName")
            .or_else(|| concrete_plist_str(additional_info, "DTSDKName"))
            .unwrap_or_default();

        let sdk_version = json_str(&settings_val, "Version")
            .or_else(|| json_str(&settings_val, "MinimalDisplayName"))
            .or_else(|| concrete_plist_str(additional_info, "DTPlatformVersion"))
            .or_else(|| dict_str(sys_ver_plist.as_ref(), "ProductVersion"))
            .or_else(|| trailing_version_str(&canonical_name))
            .unwrap_or_else(|| "17.0".to_string());

        let mut platform = concrete_plist_str(additional_info, "DTPlatformName")
            .or_else(|| concrete_plist_str(platform_info_plist.as_ref(), "Name"))
            .or_else(|| strip_trailing_version(&canonical_name))
            .or_else(|| infer_platform_from_sdk_dir(&resolved_sdk))
            .unwrap_or_else(|| "iphoneos".to_string());
        platform.make_ascii_lowercase();

        if canonical_name.is_empty() {
            canonical_name = format!("{platform}{sdk_version}");
        }

        // Select primary target entry in SupportedTargets (preferring exact `platform` key so
        // MacOSX.sdk chooses `"macosx"` over `"iosmac"`).
        let primary_target = settings_val.get("SupportedTargets").and_then(|st| {
            st.get(&platform).or_else(|| {
                st.as_object().and_then(|map| {
                    map.iter()
                        .find(|(k, _)| k.as_str() != "iosmac")
                        .or_else(|| map.iter().next())
                        .map(|(_, v)| v)
                })
            })
        });

        let default_deployment_target = json_str(&settings_val, "DefaultDeploymentTarget")
            .or_else(|| primary_target.and_then(|t| json_str(t, "DefaultDeploymentTarget")))
            .or_else(|| {
                settings_val.get("DefaultProperties").and_then(|dp| {
                    json_str(dp, "IPHONEOS_DEPLOYMENT_TARGET")
                        .or_else(|| json_str(dp, "MACOSX_DEPLOYMENT_TARGET"))
                        .or_else(|| json_str(dp, "WATCHOS_DEPLOYMENT_TARGET"))
                        .or_else(|| json_str(dp, "TVOS_DEPLOYMENT_TARGET"))
                        .or_else(|| json_str(dp, "XROS_DEPLOYMENT_TARGET"))
                })
            })
            .unwrap_or_else(|| {
                if !sdk_version.is_empty() {
                    sdk_version.clone()
                } else {
                    ApplePlatform::from_sdk_platform_name(&platform)
                        .map(|p| p.fallback_min_os().to_string())
                        .unwrap_or_default()
                }
            });

        let min_deployment_target = primary_target
            .and_then(|t| json_str(t, "MinimumDeploymentTarget"))
            .or_else(|| json_str(&settings_val, "MinimumDeploymentTarget"))
            .or_else(|| {
                primary_target
                    .and_then(|t| t.get("ValidDeploymentTargets"))
                    .and_then(|arr| arr.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str().map(str::to_string))
            })
            .or_else(|| {
                settings_val
                    .get("DefaultProperties")
                    .and_then(|dp| dp.get("DEPLOYMENT_TARGET_SUGGESTED_VALUES"))
                    .and_then(|arr| arr.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str().map(str::to_string))
            });

        let max_deployment_target = json_str(&settings_val, "MaximumDeploymentTarget")
            .or_else(|| primary_target.and_then(|t| json_str(t, "MaximumDeploymentTarget")));

        let build_version_platform_id = primary_target
            .and_then(|t| json_u32(t, "BuildVersionPlatformID"))
            .or_else(|| json_u32(&settings_val, "BuildVersionPlatformID"))
            .unwrap_or_else(|| default_platform_id_for_name(&platform));

        let swift_concurrency_min_target = primary_target
            .and_then(|t| json_str(t, "SwiftConcurrencyMinimumDeploymentTarget"))
            .or_else(|| {
                primary_target
                    .and_then(|t| t.get("SwiftCompatibilityLibraryNotNeededStartingIn"))
                    .and_then(|m| json_str(m, "libswift_Concurrency.dylib"))
            });
        let swift_os_runtime_min_target =
            primary_target.and_then(|t| json_str(t, "SwiftOSRuntimeMinimumDeploymentTarget"));
        let mut swift_compat_not_needed_starting_in: BTreeMap<String, String> = BTreeMap::new();
        if let Some(t) = primary_target {
            if let Some(v) = json_str(t, "SwiftConcurrencyMinimumDeploymentTarget") {
                swift_compat_not_needed_starting_in.insert("libswift_Concurrency.dylib".into(), v);
            }
            if let Some(v) = json_str(t, "SwiftSpanMinimumDeploymentTarget") {
                swift_compat_not_needed_starting_in
                    .insert("libswiftCompatibilitySpan.dylib".into(), v);
            }
            if let Some(map) = t
                .get("SwiftCompatibilityLibraryNotNeededStartingIn")
                .and_then(|v| v.as_object())
            {
                for (lib, ver_val) in map {
                    if let Some(v) = ver_val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        swift_compat_not_needed_starting_in.insert(lib.clone(), v.to_string());
                    }
                }
            }
        }

        let sdk_build_version = dict_str(sys_ver_plist.as_ref(), "ProductBuildVersion")
            .or_else(|| concrete_plist_str(additional_info, "DTSDKBuild"))
            .or_else(|| concrete_plist_str(additional_info, "DTPlatformBuild"))
            .or_else(|| json_str(&settings_val, "BuildVersion"))
            .unwrap_or_default();

        let dt_xcode = enclosing_xcode
            .as_ref()
            .map(|x| x.dt_xcode.clone())
            .or_else(|| concrete_plist_str(additional_info, "DTXcode"));

        let dt_xcode_build = enclosing_xcode
            .as_ref()
            .and_then(|x| {
                if x.product_build_version.is_empty() {
                    None
                } else {
                    Some(x.product_build_version.clone())
                }
            })
            .or_else(|| concrete_plist_str(additional_info, "DTXcodeBuild"));

        let xcode_is_beta = enclosing_xcode
            .as_ref()
            .map(|x| x.is_beta)
            .or_else(|| {
                dt_xcode_build
                    .as_deref()
                    .map(|b| is_beta_xcode_build(b, "", ""))
            })
            .unwrap_or(false);

        let swift_interface_compiler_version =
            probe_swift_interface_compiler_version(&resolved_sdk, &platform);

        Ok(Self {
            platform,
            canonical_name,
            sdk_version,
            sdk_build_version,
            dt_xcode,
            dt_xcode_build,
            xcode_is_beta,
            default_deployment_target,
            min_deployment_target,
            max_deployment_target,
            build_version_platform_id,
            swift_interface_compiler_version,
            swift_concurrency_min_target,
            swift_os_runtime_min_target,
            swift_compat_not_needed_starting_in,
        })
    }

    /// The platform this SDK builds for; an error for SDKs XCLoom does not build for
    /// (`driverkit`).
    pub fn apple_platform(&self) -> Result<ApplePlatform> {
        ApplePlatform::from_sdk_platform_name(&self.platform).with_context(|| {
            format!(
                "SDK '{}' is for platform '{}', which XCLoom does not build for",
                self.canonical_name, self.platform
            )
        })
    }

    /// Resolve the effective minimum deployment target OS version:
    /// uses `requested` if non-empty (validating `[min_deployment_target, max_deployment_target]` bounds
    /// when present), otherwise returns `default_deployment_target`.
    pub fn resolve_deployment_target(&self, requested: Option<&str>) -> Result<String> {
        if let Some(req) = requested.map(str::trim).filter(|s| !s.is_empty()) {
            let req_ver = SemanticVersion::parse(req).with_context(|| {
                format!(
                    "invalid deployment target '{req}' for SDK '{}'",
                    self.canonical_name
                )
            })?;
            if let Some(ref min_s) = self
                .min_deployment_target
                .as_ref()
                .filter(|s| !s.trim().is_empty())
            {
                let min_ver = SemanticVersion::parse(min_s)?;
                if req_ver < min_ver {
                    bail!(
                        "deployment target {} is below minimum supported target {} for SDK '{}'",
                        req_ver,
                        min_s,
                        self.canonical_name
                    );
                }
            }
            if let Some(ref max_s) = self
                .max_deployment_target
                .as_ref()
                .filter(|s| !s.trim().is_empty())
            {
                let max_ver = SemanticVersion::parse(max_s)?;
                if req_ver > max_ver {
                    bail!(
                        "deployment target {} exceeds maximum supported target {} for SDK '{}'",
                        req_ver,
                        max_s,
                        self.canonical_name
                    );
                }
            }
            return Ok(req_ver.to_string());
        }

        if !self.default_deployment_target.trim().is_empty() {
            Ok(self.default_deployment_target.trim().to_string())
        } else if !self.sdk_version.trim().is_empty() {
            Ok(self.sdk_version.trim().to_string())
        } else {
            Ok(self.apple_platform()?.fallback_min_os().to_string())
        }
    }

    /// Validate that the host Swift compiler (`swift --version` / `swiftc -version` output) can
    /// consume this SDK's `Swift.swiftmodule/*.swiftinterface` files.
    ///
    /// - **Errors** with actionable remediation guidance when `host_swift < sdk_interface_compiler`
    ///   (including SemVer pre-release ordering where `6.4-dev < 6.4` release).
    /// - **Returns `Ok(warnings)`** with diagnostic warnings when notable major/minor skew exists.
    pub fn check_host_swift_compatibility(
        &self,
        host_swift_version_output: &str,
    ) -> Result<Vec<String>> {
        let (host_ver, host_prerelease) =
            parse_swift_compiler_version_with_tag(host_swift_version_output)?;
        let Some(ref sdk_swift_str) = self
            .swift_interface_compiler_version
            .as_ref()
            .filter(|s| !s.trim().is_empty())
        else {
            return Ok(Vec::new());
        };
        let (sdk_ver, sdk_prerelease) =
            parse_version_prefix_with_tag(sdk_swift_str).ok_or_else(|| {
                anyhow::anyhow!(
                    "invalid swift_interface_compiler_version '{}' in SDK '{}'",
                    sdk_swift_str,
                    self.canonical_name
                )
            })?;

        let host_label = match host_prerelease {
            Some(ref pre) => format!("{host_ver}-{pre}"),
            None => host_ver.to_string(),
        };
        let sdk_label = match sdk_prerelease {
            Some(ref pre) => format!("{sdk_ver}-{pre}"),
            None => sdk_ver.to_string(),
        };

        if host_ver < sdk_ver {
            bail!(
                "host Swift compiler {} is older than SDK '{}' Swift.swiftinterface compiler {} \
                 — older Swift compilers cannot parse newer .swiftinterface modules; \
                 install Swift >= {} on this host or extract an SDK from a matching Xcode version",
                host_label,
                self.canonical_name,
                sdk_label,
                sdk_label
            );
        }

        // SemVer pre-release ordering: `6.4-dev` predates `6.4` GM release (`6.4-dev < 6.4`).
        if host_ver == sdk_ver && host_prerelease.is_some() && sdk_prerelease.is_none() {
            bail!(
                "host Swift pre-release compiler {} predates release SDK '{}' Swift.swiftinterface compiler {} \
                 — pre-release development snapshots may reject finalized {} .swiftinterface syntax; \
                 upgrade host Swift to official {} release or newer",
                host_label,
                self.canonical_name,
                sdk_label,
                sdk_ver,
                sdk_ver
            );
        }

        let mut warnings = Vec::new();
        if host_ver.major > sdk_ver.major {
            warnings.push(format!(
                "major Swift toolchain skew: host Swift {} is newer than SDK '{}' interface Swift {} \
                 (verify ABI/concurrency runtime compatibility on target OS)",
                host_label, self.canonical_name, sdk_label
            ));
        } else if host_ver.minor > sdk_ver.minor {
            warnings.push(format!(
                "minor Swift toolchain skew: host Swift {} is newer than SDK '{}' interface Swift {} \
                 (guard newer Swift stdlib APIs with @available)",
                host_label, self.canonical_name, sdk_label
            ));
        }
        Ok(warnings)
    }

    /// Generate the canonical Apple `DT*` + minimum-OS `Info.plist` entries required by
    /// App Store Connect (`ITMS-90111` / `ITMS-90034` / `ITMS-90725`) and macOS/iOS launch services.
    pub fn dt_info_plist_entries(&self, min_os: &str) -> BTreeMap<String, String> {
        let effective_min_os = if min_os.trim().is_empty() {
            if !self.default_deployment_target.trim().is_empty() {
                self.default_deployment_target.trim().to_string()
            } else {
                self.apple_platform().map_or_else(
                    |_| self.sdk_version.trim().to_string(),
                    |p| p.fallback_min_os().to_string(),
                )
            }
        } else {
            min_os.trim().to_string()
        };

        let dt_xcode = self
            .dt_xcode
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                parse_version_prefix(&self.sdk_version)
                    .map(|v| v.dt_xcode())
                    .unwrap_or_else(|| "1600".to_string())
            });

        let dt_xcode_build = self
            .dt_xcode_build
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| self.sdk_build_version.clone());

        let mut map = BTreeMap::new();
        map.insert("DTPlatformName".to_string(), self.platform.clone());
        map.insert("DTSDKName".to_string(), self.canonical_name.clone());
        map.insert("DTPlatformVersion".to_string(), self.sdk_version.clone());
        map.insert("DTSDKBuild".to_string(), self.sdk_build_version.clone());
        map.insert(
            "DTPlatformBuild".to_string(),
            self.sdk_build_version.clone(),
        );
        map.insert("DTXcode".to_string(), dt_xcode);
        map.insert("DTXcodeBuild".to_string(), dt_xcode_build);
        map.insert(
            "DTCompiler".to_string(),
            "com.apple.compilers.llvm.clang.1_0".to_string(),
        );
        if self.platform == "macosx" {
            map.insert("LSMinimumSystemVersion".to_string(), effective_min_os);
        } else {
            map.insert("MinimumOSVersion".to_string(), effective_min_os);
        }
        map
    }
}

/// Extract the Swift compiler `SemanticVersion` from `swift --version` / `swiftc -version` output
/// (both macOS `"Apple Swift version 6.4 (...)"` and Linux `"Swift version 6.0.3 (swift-6.0.3-RELEASE)"`)
/// or from a bare version string.
pub fn parse_swift_compiler_version(output: &str) -> Result<SemanticVersion> {
    parse_swift_compiler_version_with_tag(output).map(|(v, _)| v)
}

fn parse_swift_compiler_version_with_tag(
    output: &str,
) -> Result<(SemanticVersion, Option<String>)> {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        bail!("empty Swift compiler version output");
    }
    for marker in ["Apple Swift version ", "Swift version "] {
        if let Some(idx) = trimmed.find(marker) {
            let rest = &trimmed[idx + marker.len()..];
            if let Some(parsed) = parse_version_prefix_with_tag(rest) {
                return Ok(parsed);
            }
        }
    }
    if let Some(parsed) = parse_version_prefix_with_tag(trimmed) {
        return Ok(parsed);
    }
    bail!("unable to parse Swift compiler version from '{trimmed}'")
}

fn parse_version_prefix(s: &str) -> Option<SemanticVersion> {
    parse_version_prefix_with_tag(s).map(|(v, _)| v)
}

fn parse_version_prefix_with_tag(s: &str) -> Option<(SemanticVersion, Option<String>)> {
    let start_trimmed = s.trim_start();
    let num_len = start_trimmed
        .bytes()
        .take_while(|b| b.is_ascii_digit() || *b == b'.')
        .count();
    let num_tok = start_trimmed[..num_len].trim_matches('.');
    if num_tok.is_empty() {
        return None;
    }
    let parts: Vec<&str> = num_tok.split('.').take(3).collect();
    let major = parts.first()?.parse::<u32>().ok()?;
    let minor = parts
        .get(1)
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    let patch = parts
        .get(2)
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);

    let after_num = &start_trimmed[num_len..];
    let prerelease = if let Some(rest) = after_num.strip_prefix('-') {
        let tag: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
            .collect();
        let lower_tag = tag.trim_matches('-').to_ascii_lowercase();
        if lower_tag.is_empty() || lower_tag == "release" {
            None
        } else {
            Some(lower_tag)
        }
    } else {
        None
    };

    Some((SemanticVersion::new(major, minor, patch), prerelease))
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_nonsymlink_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

fn is_nonsymlink_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

fn read_plist_dict_nonsymlink(path: &Path) -> Option<plist::Dictionary> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
        return None;
    }
    match plist::Value::from_file(path).ok()? {
        plist::Value::Dictionary(d) => Some(d),
        _ => None,
    }
}

fn read_plist_dict_opt(path: &Path) -> Option<plist::Dictionary> {
    if !path.is_file() {
        return None;
    }
    match plist::Value::from_file(path).ok()? {
        plist::Value::Dictionary(d) => Some(d),
        _ => None,
    }
}

fn compute_sdk_source_fingerprint(resolved_sdk: &Path) -> String {
    let mut candidates: Vec<(&str, PathBuf)> = vec![
        ("sdk_json", resolved_sdk.join("SDKSettings.json")),
        ("sdk_plist", resolved_sdk.join("SDKSettings.plist")),
        (
            "sys_ver",
            resolved_sdk
                .join("System")
                .join("Library")
                .join("CoreServices")
                .join("SystemVersion.plist"),
        ),
    ];
    if let Some(plat_dir) = resolved_sdk.parent().and_then(|p| p.parent()) {
        candidates.push(("plat_info", plat_dir.join("Info.plist")));
    }
    if let Some(xcode_app) = find_enclosing_xcode_app(resolved_sdk) {
        candidates.push(("xc_ver", xcode_app.join("Contents").join("version.plist")));
        candidates.push(("xc_info", xcode_app.join("Contents").join("Info.plist")));
    }

    let mut hasher = Sha256::new();
    for (tag, p) in candidates {
        hasher.update(tag.as_bytes());
        if let Ok(meta) = fs::metadata(&p) {
            hasher.update([1u8]);
            hasher.update(meta.len().to_le_bytes());
            if let Ok(mtime) = meta
                .modified()
                .and_then(|t| t.duration_since(UNIX_EPOCH).map_err(std::io::Error::other))
            {
                hasher.update(mtime.as_secs().to_le_bytes());
                hasher.update(mtime.subsec_nanos().to_le_bytes());
            }
        } else {
            hasher.update([0u8]);
        }
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

fn dict_str(dict: Option<&plist::Dictionary>, key: &str) -> Option<String> {
    dict?
        .get(key)?
        .as_string()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn concrete_plist_str(dict: Option<&plist::Dictionary>, key: &str) -> Option<String> {
    dict_str(dict, key).filter(|s| !s.contains("$("))
}

fn json_str(val: &serde_json::Value, key: &str) -> Option<String> {
    val.get(key)?
        .as_str()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains("$("))
}

fn json_u32(val: &serde_json::Value, key: &str) -> Option<u32> {
    let field = val.get(key)?;
    if let Some(n) = field.as_u64() {
        u32::try_from(n).ok()
    } else if let Some(s) = field.as_str() {
        s.trim().parse::<u32>().ok()
    } else {
        None
    }
}

fn plist_to_json_value(pv: &plist::Value) -> serde_json::Value {
    match pv {
        plist::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(plist_to_json_value).collect())
        }
        plist::Value::Dictionary(dict) => {
            let mut map = serde_json::Map::new();
            for (k, v) in dict {
                map.insert(k.clone(), plist_to_json_value(v));
            }
            serde_json::Value::Object(map)
        }
        plist::Value::Boolean(b) => serde_json::Value::Bool(*b),
        plist::Value::Integer(i) => {
            if let Some(u) = i.as_unsigned() {
                serde_json::Value::Number(u.into())
            } else if let Some(s) = i.as_signed() {
                serde_json::Value::Number(s.into())
            } else {
                serde_json::Value::Null
            }
        }
        plist::Value::Real(r) => serde_json::Number::from_f64(*r)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::Null),
        plist::Value::String(s) => serde_json::Value::String(s.clone()),
        _ => serde_json::Value::Null,
    }
}

fn strip_trailing_version(canonical_name: &str) -> Option<String> {
    let trimmed = canonical_name.trim();
    if trimmed.is_empty() {
        return None;
    }
    let prefix: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if prefix.is_empty() {
        None
    } else {
        Some(prefix.to_ascii_lowercase())
    }
}

fn trailing_version_str(canonical_name: &str) -> Option<String> {
    let ver: String = canonical_name
        .trim()
        .chars()
        .skip_while(|c| c.is_ascii_alphabetic())
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if ver.is_empty() {
        None
    } else {
        Some(ver)
    }
}

fn infer_platform_from_sdk_dir(sdk_dir: &Path) -> Option<String> {
    let fname = sdk_dir.file_name()?.to_str()?;
    let stem = fname.strip_suffix(".sdk").unwrap_or(fname);
    strip_trailing_version(stem)
}

fn find_enclosing_xcode_app(sdk_dir: &Path) -> Option<PathBuf> {
    for anc in sdk_dir.ancestors() {
        if let Some(name) = anc.file_name().and_then(|s| s.to_str())
            && name.to_ascii_lowercase().ends_with(".app")
            && anc.join("Contents").join("Developer").is_dir()
        {
            return Some(anc.to_path_buf());
        }
    }
    None
}

pub fn default_platform_id_for_name(platform: &str) -> u32 {
    match platform.trim().to_ascii_lowercase().as_str() {
        "macosx" | "macos" => 1,
        "iphoneos" | "ios" => 2,
        "appletvos" | "tvos" => 3,
        "watchos" => 4,
        "bridgeos" => 5,
        "iosmac" | "maccatalyst" => 6,
        "iphonesimulator" | "ios-simulator" => 7,
        "appletvsimulator" | "tvsimulator" => 8,
        "watchsimulator" => 9,
        "driverkit" => 10,
        "xros" | "visionos" => 11,
        "xrsimulator" | "visionsimulator" => 12,
        _ => 2,
    }
}

fn probe_swift_interface_compiler_version(sdk_dir: &Path, platform: &str) -> Option<String> {
    let swiftmodule_dir = sdk_dir
        .join("usr")
        .join("lib")
        .join("swift")
        .join("Swift.swiftmodule");
    let entries = fs::read_dir(&swiftmodule_dir).ok()?;
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .and_then(|ext| ext.to_str())
                .map(|ext| ext == "swiftinterface")
                .unwrap_or(false)
        })
        .collect();
    paths.sort();

    // For macosx SDK, prefer native `-macos.swiftinterface` over `-macabi.swiftinterface`.
    if platform == "macosx" {
        paths.sort_by_key(|p| {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            u8::from(name.contains("macabi"))
        });
    }

    for path in paths {
        // Read up to 64 KiB covering the entire leading `//` header comment block!
        let Ok(f) = File::open(&path) else {
            continue;
        };
        let mut raw_bytes = Vec::new();
        if f.take(MAX_SWIFTINTERFACE_HEADER_SCAN_BYTES)
            .read_to_end(&mut raw_bytes)
            .is_err()
            && raw_bytes.is_empty()
        {
            continue;
        }
        let head = String::from_utf8_lossy(&raw_bytes);
        if let Some(ver) = extract_swiftinterface_compiler_version(&head) {
            return Some(ver);
        }
    }
    None
}

fn extract_swiftinterface_compiler_version(header_text: &str) -> Option<String> {
    let mut fallback_compiler_ver: Option<String> = None;
    for line in header_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Stop scanning once we pass the leading `//` comment block into Swift declarations.
        if !trimmed.starts_with("//") {
            break;
        }
        if let Some(idx) = trimmed.find("-interface-compiler-version ") {
            let rest = &trimmed[idx + "-interface-compiler-version ".len()..];
            if let Some((sem, pre)) = parse_version_prefix_with_tag(rest) {
                return Some(match pre {
                    Some(tag) => format!("{sem}-{tag}"),
                    None => sem.to_string(),
                });
            }
        }
        if fallback_compiler_ver.is_none()
            && trimmed.contains("swift-compiler-version:")
            && let Ok((sem, pre)) = parse_swift_compiler_version_with_tag(trimmed)
        {
            fallback_compiler_ver = Some(match pre {
                Some(tag) => format!("{sem}-{tag}"),
                None => sem.to_string(),
            });
        }
    }
    fallback_compiler_ver
}

#[cfg(test)]
#[path = "toolchain_tests.rs"]
mod tests;
