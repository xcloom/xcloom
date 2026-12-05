use crate::symbols::{demangle_symbol, select_preferred_macho_slice_64};
use plist::Value;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Cursor;

const LC_SYMTAB: u32 = 0x02;
const LC_SEGMENT_64: u32 = 0x19;
const SMALL_METHOD_LIST_FLAG: u32 = 0x8000_0000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnusedResourceEntry {
    pub path: String,
    pub bytes: u64,
    /// `medium` (no reference found) or `low` (short name in a Swift binary; see `reason`).
    #[serde(default)]
    pub confidence: String,
    #[serde(default)]
    pub reason: String,
}

pub const UNUSED_RESOURCE_MEDIUM_REASON: &str = "No reference found in string literals (C strings, UTF-16 strings, decoded Swift small strings), property-list strings, or ImageResource/ColorResource symbols.";
pub const UNUSED_RESOURCE_LOW_REASON: &str = "Name is at most 15 UTF-8 bytes and the app contains Swift code: Swift keeps such literals inline in instructions, and only common AArch64 encodings are decoded, so a reference may have been missed.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadFunctionEntry {
    pub symbol: String,
    pub address: String,
    pub bytes: u64,
    /// `medium` or `low`: static analysis found no reference, which is never proof of non-use.
    #[serde(default)]
    pub confidence: String,
    /// Why the confidence is what it is (which dynamic path could still reach it).
    #[serde(default)]
    pub reason: String,
}

/// What the unreferenced-code numbers mean, carried in every report.
pub const UNREFERENCED_CODE_ANALYSIS: &str = "static-unreferenced-candidates";
pub const UNREFERENCED_CODE_CAVEATS: &[&str] = &[
    "Static analysis only: a candidate is code with no reference found from LC_MAIN, initializers, dyld exports, Objective-C selectors, or Swift metadata (conformances, type descriptors, witness tables, relative pointers).",
    "Invisible to this scan: function pointers computed at run time, reflection, dlsym of names built at run time, NSSelectorFromString / performSelector, Storyboard/XIB/Info.plist class names, and code reached only from other processes or extensions.",
    "Confidence is at most `medium`; nothing here is proof that code is unused. Byte totals are upper bounds.",
    "Do not delete code on this basis. Let the linker remove what it can prove unused (`-dead_strip` / DEAD_CODE_STRIPPING=YES) and confirm candidates with tests or runtime coverage.",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeadStripAudit {
    /// Always [`UNREFERENCED_CODE_ANALYSIS`]: `dead_*` fields are candidates, not proof.
    #[serde(default)]
    pub analysis: String,
    #[serde(default)]
    pub caveats: Vec<String>,
    /// Candidates at `medium` confidence (the highest level static analysis can claim).
    #[serde(default)]
    pub medium_confidence_candidate_count: usize,
    #[serde(default)]
    pub medium_confidence_candidate_bytes: u64,
    #[serde(default)]
    pub total_analyzed_functions: usize,
    #[serde(default)]
    pub reachable_functions: usize,
    #[serde(default)]
    pub dead_function_count: usize,
    #[serde(default)]
    pub estimated_reclaimable_code_bytes: u64,
    #[serde(default)]
    pub dead_functions: Vec<DeadFunctionEntry>,
    #[serde(default)]
    pub dead_swift_type_count: usize,
    #[serde(default)]
    pub dead_swift_types: Vec<String>,
    pub defined_objc_selectors: usize,
    pub referenced_objc_selectors: usize,
    pub unreferenced_objc_selector_count: usize,
    pub estimated_dead_objc_bytes: u64,
    pub sample_unreferenced_selectors: Vec<String>,
    pub unused_resource_count: usize,
    pub unused_resource_bytes: u64,
    pub unused_resources: Vec<UnusedResourceEntry>,
    #[serde(default)]
    pub unused_car_facet_count: usize,
    #[serde(default)]
    pub unused_car_facet_bytes: u64,
    #[serde(default)]
    pub unused_car_facets: Vec<UnusedResourceEntry>,
    #[serde(default)]
    pub audited_vector_glyph_count: usize,
    #[serde(default)]
    pub unused_vector_glyph_count: usize,
    #[serde(default)]
    pub unused_vector_glyph_bytes: u64,
    #[serde(default)]
    pub unused_vector_glyphs: Vec<UnusedResourceEntry>,
    /// Loose resources with no reference found whose short name could hide in a Swift
    /// small-string immediate; kept out of `unused_resources` (confidence `low`).
    #[serde(default)]
    pub low_confidence_unused_resource_count: usize,
    #[serde(default)]
    pub low_confidence_unused_resource_bytes: u64,
    #[serde(default)]
    pub low_confidence_unused_resources: Vec<UnusedResourceEntry>,
    /// Same for `Assets.car` facets (vector glyphs included); kept out of `unused_car_facets`.
    #[serde(default)]
    pub low_confidence_unused_car_facet_count: usize,
    #[serde(default)]
    pub low_confidence_unused_car_facet_bytes: u64,
    #[serde(default)]
    pub low_confidence_unused_car_facets: Vec<UnusedResourceEntry>,
}

#[derive(Debug, Clone)]
pub(crate) struct DefinedObjcMethod {
    pub selector: String,
    pub display_name: String,
    pub estimated_bytes: u64,
    /// Getter or setter of a declared `@property` on the same class: called through KVC, KVO,
    /// bindings or the Swift runtime rather than a `__objc_selrefs` entry.
    pub is_property_accessor: bool,
}

#[derive(Debug, Default)]
pub(crate) struct MachoDeadStripFacts {
    pub defined_methods: Vec<DefinedObjcMethod>,
    pub referenced_selectors: HashSet<String>,
    pub resource_tokens: HashSet<String>,
    pub swift_asset_symbol_tokens: Vec<(String, String)>, // (demangled_fn_or_sym, normalized_asset_key)
    pub swift_fieldmd_tokens: HashSet<String>,
    /// The slice carries Swift metadata (`__swift5_*` sections), so short resource names may
    /// only exist as small-string immediates.
    pub has_swift_code: bool,
}

#[derive(Clone, Copy)]
struct SegMap {
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

#[derive(Clone)]
struct SectInfo {
    sect: String,
    vmaddr: u64,
    fileoff: usize,
    size: usize,
    flags: u32,
}

const CPU_TYPE_ARM64: u32 = 0x0100_000c;
const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
/// Upper bound on distinct Swift small-string literals decoded per Mach-O slice.
const MAX_SWIFT_SMALL_STRINGS: usize = 65_536;
/// Both halves of a small string must be materialized within this many instructions.
const SMALL_STRING_PAIR_WINDOW: usize = 24;
/// Swift stores string literals of at most this many UTF-8 bytes inline ("small strings").
pub(crate) const SWIFT_SMALL_STRING_MAX_BYTES: usize = 15;

fn is_zerofill_section(flags: u32) -> bool {
    matches!(flags & 0xff, 0x01 | 0x0c | 0x12)
}

/// Decode a 64-bit Swift small string from its two raw words (`_StringObject` layout:
/// UTF-8 bytes 0..8 in `w0`, bytes 8..15 in the low 7 bytes of `w1`, discriminator in the
/// top byte: `0xE0 | len` for ASCII, `0xA0 | len` for non-ASCII). Only self-consistent
/// values are accepted: length 1..=15, zero padding past the length, no NUL or control
/// characters, valid UTF-8, and an ASCII flag that matches the content.
pub(crate) fn decode_swift_small_string(w0: u64, w1: u64) -> Option<String> {
    let disc = (w1 >> 56) as u8;
    let ascii_flag = match disc >> 4 {
        0xE => true,
        0xA => false,
        _ => return None,
    };
    let len = (disc & 0x0f) as usize;
    if len == 0 {
        return None;
    }
    let mut bytes = [0u8; 15];
    bytes[..8].copy_from_slice(&w0.to_le_bytes());
    bytes[8..].copy_from_slice(&w1.to_le_bytes()[..7]);
    let (content, padding) = bytes.split_at(len);
    if padding.iter().any(|&b| b != 0) || content.contains(&0) || content.is_ascii() != ascii_flag {
        return None;
    }
    let s = std::str::from_utf8(content).ok()?;
    if s.chars().any(char::is_control) {
        return None;
    }
    Some(s.to_string())
}

/// Track the integer constants AArch64 code materializes into general registers
/// (`movz`/`movn`/`movk`, `orr #bitmask`, register `mov`) via `yaxpeax-arm` and decode
/// every pair of registers written within [`SMALL_STRING_PAIR_WINDOW`] instructions that
/// forms a valid Swift small string. Unmodeled instructions conservatively forget the
/// registers they may write; calls forget caller-saved registers; unconditional branches
/// forget all.
fn collect_arm64_small_string_literals(code: &[u8], out: &mut HashSet<String>) {
    crate::arm64::collect_arm64_small_string_literals_yaxpeax(
        code,
        MAX_SWIFT_SMALL_STRINGS,
        SMALL_STRING_PAIR_WINDOW,
        decode_swift_small_string,
        out,
    );
}

/// Decode 16-byte Swift small-string constants (`__const` / `__data`: array storage,
/// globals, static lets) at 8-byte alignment.
fn collect_data_small_string_literals(data: &[u8], vmaddr: u64, out: &mut HashSet<String>) {
    let mut off = ((8 - (vmaddr % 8)) % 8) as usize;
    while off + 16 <= data.len() && out.len() < MAX_SWIFT_SMALL_STRINGS {
        let w1 = u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap());
        if matches!((w1 >> 60) as u8, 0xE | 0xA) {
            let w0 = u64::from_le_bytes(data[off..off + 8].try_into().unwrap());
            if let Some(s) = decode_swift_small_string(w0, w1) {
                out.insert(s);
            }
        }
        off += 8;
    }
}

fn cstr_fixed(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn read_cstr_at(slice: &[u8], off: usize) -> Option<&str> {
    if off >= slice.len() {
        return None;
    }
    let rem = &slice[off..];
    let end = rem.iter().position(|&b| b == 0)?;
    if end == 0 || end > 1024 {
        return None;
    }
    let s = std::str::from_utf8(&rem[..end]).ok()?;
    if s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        Some(s)
    } else {
        None
    }
}

fn map_vmaddr(vm: u64, segs: &[SegMap], slice_len: usize) -> Option<(u64, usize)> {
    for s in segs {
        if vm >= s.vmaddr && vm < s.vmaddr.saturating_add(s.vmsize) {
            let delta = vm - s.vmaddr;
            if delta < s.filesize {
                let foff = s.fileoff.saturating_add(delta) as usize;
                if foff >= 32 && foff < slice_len {
                    return Some((vm, foff));
                }
            }
        }
    }
    None
}

/// Resolve a 64-bit Mach-O pointer across classic VMAddrs, `DYLD_CHAINED_PTR_64`,
/// `DYLD_CHAINED_PTR_64_OFFSET`, and `DYLD_CHAINED_PTR_ARM64E` rebases (ignoring external bind ordinals).
fn resolve_macho_ptr(
    raw_ptr: u64,
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &[SegMap],
    slice_len: usize,
) -> Option<(u64, usize)> {
    if raw_ptr == 0 {
        return None;
    }
    if let Some(hit) = map_vmaddr(raw_ptr, segs, slice_len) {
        return Some(hit);
    }

    if is_arm64e {
        if (raw_ptr >> 62) & 1 == 1 {
            return None;
        }
        if (raw_ptr >> 63) == 1 {
            let target_off = raw_ptr & 0xffff_ffff;
            if target_off >= 32 {
                return map_vmaddr(text_vmaddr.saturating_add(target_off), segs, slice_len);
            }
            return None;
        }
        let target43 = raw_ptr & 0x0000_07ff_ffff_ffff;
        if let Some(hit) = map_vmaddr(target43, segs, slice_len) {
            return Some(hit);
        }
        if target43 >= 32 {
            return map_vmaddr(text_vmaddr.saturating_add(target43), segs, slice_len);
        }
        return None;
    }

    if (raw_ptr >> 63) == 1 {
        return None;
    }
    let target36 = raw_ptr & 0x0000_000f_ffff_ffff;
    if let Some(hit) = map_vmaddr(target36, segs, slice_len) {
        return Some(hit);
    }
    if target36 >= 32 {
        return map_vmaddr(text_vmaddr.saturating_add(target36), segs, slice_len);
    }
    None
}

fn is_apple_runtime_or_lifecycle_selector(sel: &str) -> bool {
    if sel.is_empty() || sel.starts_with('.') || sel.starts_with('_') {
        return true;
    }
    matches!(
        sel,
        "load"
            | "initialize"
            | "init"
            | "new"
            | "alloc"
            | "allocWithZone:"
            | "dealloc"
            | "finalize"
            | "copy"
            | "mutableCopy"
            | "copyWithZone:"
            | "mutableCopyWithZone:"
            | "description"
            | "debugDescription"
            | "hash"
            | "isEqual:"
            | "class"
            | "superclass"
            | "awakeFromNib"
            | "prepareForInterfaceBuilder"
            | "prepareForReuse"
            | "encodeWithCoder:"
            | "initWithCoder:"
            | "supportsSecureCoding"
            | "initWithFrame:"
            | "initWithNibName:bundle:"
            | "initWithStyle:"
            | "initWithStyle:reuseIdentifier:"
            | "loadView"
            | "viewDidLoad"
            | "viewWillAppear:"
            | "viewDidAppear:"
            | "viewWillDisappear:"
            | "viewDidDisappear:"
            | "viewWillLayoutSubviews"
            | "viewDidLayoutSubviews"
            | "layoutSubviews"
            | "sizeThatFits:"
            | "intrinsicContentSize"
            | "updateConstraints"
            | "drawRect:"
            | "traitCollectionDidChange:"
            | "didReceiveMemoryWarning"
            | "touchesBegan:withEvent:"
            | "touchesMoved:withEvent:"
            | "touchesEnded:withEvent:"
            | "touchesCancelled:withEvent:"
            | "hitTest:withEvent:"
            | "pointInside:withEvent:"
            | "canBecomeFirstResponder"
            | "becomeFirstResponder"
            | "resignFirstResponder"
            | "application:didFinishLaunchingWithOptions:"
            | "application:willFinishLaunchingWithOptions:"
            | "applicationDidBecomeActive:"
            | "applicationWillResignActive:"
            | "applicationDidEnterBackground:"
            | "applicationWillEnterForeground:"
            | "applicationWillTerminate:"
            | "application:openURL:options:"
            | "application:continueUserActivity:restorationHandler:"
            | "application:didRegisterForRemoteNotificationsWithDeviceToken:"
            | "application:didFailToRegisterForRemoteNotificationsWithError:"
            | "application:didReceiveRemoteNotification:fetchCompletionHandler:"
            | "scene:willConnectToSession:options:"
            | "sceneDidDisconnect:"
            | "sceneDidBecomeActive:"
            | "sceneWillResignActive:"
            | "sceneWillEnterForeground:"
            | "sceneDidEnterBackground:"
            | "main"
            | "start"
            | "cancel"
            | "observeValueForKeyPath:ofObject:change:context:"
    )
}

fn strip_scale_and_idiom(stem: &str) -> &str {
    let mut s = stem;
    for idiom in ["~iphone", "~ipad", "~mac", "~tv", "~watch", "~carplay"] {
        if let Some(stripped) = s.strip_suffix(idiom) {
            s = stripped;
            break;
        }
    }
    for scale in ["@3x", "@2x", "@1x"] {
        if let Some(stripped) = s.strip_suffix(scale) {
            s = stripped;
            break;
        }
    }
    s
}

/// Canonicalize an asset catalog facet name or Swift `ImageResource` / `ColorResource` property
/// so `onboarding-hero_banner`, `onboarding_hero_banner`, and `onboardingHeroBanner` all fold to `"onboardingherobanner"`!
pub(crate) fn normalize_asset_identifier_key(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn is_known_resource_file_ext(ext: &str) -> bool {
    matches!(
        ext,
        "png"
            | "jpg"
            | "jpeg"
            | "heic"
            | "webp"
            | "gif"
            | "pdf"
            | "svg"
            | "json"
            | "plist"
            | "strings"
            | "stringsdict"
            | "loctable"
            | "ttf"
            | "otf"
            | "mp4"
            | "mov"
            | "m4a"
            | "wav"
            | "car"
            | "nib"
            | "storyboard"
            | "storyboardc"
            | "mlmodel"
            | "mlmodelc"
            | "bin"
            | "dat"
            | "txt"
            | "html"
            | "css"
            | "js"
    )
}

pub(crate) fn insert_resource_literal_tokens(raw_lit: &str, out: &mut HashSet<String>) {
    let trimmed = raw_lit.trim();
    if trimmed.is_empty() || trimmed.len() > 1024 {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() <= 256 {
        out.insert(lower.clone());
        let norm = normalize_asset_identifier_key(&lower);
        if norm.len() >= 3 && norm.len() <= 128 {
            out.insert(norm);
        }
    }

    let push_path_like = |tok: &str, set: &mut HashSet<String>| {
        let t = tok.trim_matches(|c: char| {
            matches!(
                c,
                '/' | '.' | '"' | '\'' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | ':'
            )
        });
        if t.len() < 2 || t.len() > 160 {
            return;
        }
        set.insert(t.to_string());
        let norm_t = normalize_asset_identifier_key(t);
        if norm_t.len() >= 3 {
            set.insert(norm_t);
        }
        let base = t.rsplit('/').next().unwrap_or(t);
        if base.len() >= 2 {
            set.insert(base.to_string());
            if let Some((stem, ext)) = base.rsplit_once('.') {
                if is_known_resource_file_ext(ext) {
                    if stem.len() >= 2 {
                        set.insert(stem.to_string());
                        let clean = strip_scale_and_idiom(stem);
                        if clean.len() >= 2 {
                            set.insert(clean.to_string());
                            let norm_c = normalize_asset_identifier_key(clean);
                            if norm_c.len() >= 3 {
                                set.insert(norm_c);
                            }
                        }
                    }
                } else {
                    // Dot-separated custom SF Symbol or identifier (e.g. `brand.sparkle.fill`):
                    // do NOT strip `.fill` as a file extension so sibling `brand.sparkle` stays distinct!
                    let clean = strip_scale_and_idiom(base);
                    if clean.len() >= 2 {
                        set.insert(clean.to_string());
                        let norm_c = normalize_asset_identifier_key(clean);
                        if norm_c.len() >= 3 {
                            set.insert(norm_c);
                        }
                    }
                }
            } else {
                let clean = strip_scale_and_idiom(base);
                if clean.len() >= 2 {
                    set.insert(clean.to_string());
                    let norm_c = normalize_asset_identifier_key(clean);
                    if norm_c.len() >= 3 {
                        set.insert(norm_c);
                    }
                }
            }
        }
    };

    push_path_like(&lower, out);
    if lower.contains('/')
        || lower.contains('.')
        || lower.contains(' ')
        || lower.contains('"')
        || lower.contains('=')
    {
        for part in lower.split(|c: char| {
            matches!(
                c,
                ' ' | '\t'
                    | '\n'
                    | '\r'
                    | '"'
                    | '\''
                    | '?'
                    | '&'
                    | '='
                    | ','
                    | ';'
                    | '('
                    | ')'
                    | '['
                    | ']'
                    | '{'
                    | '}'
            )
        }) {
            if part.len() >= 2 && part.len() <= 160 {
                push_path_like(part, out);
            }
        }
    }
}

/// Conservative size cap (512 KiB) for bundled `.plist`/`.xcprivacy` files (guards against binary
/// plist shared-reference expansion DoS).
pub(crate) const MAX_PLIST_RESOURCE_SCAN_BYTES: usize = 512 * 1024;
/// Bounded size cap (4 MiB) for bundled `.json` resource catalogs.
pub(crate) const MAX_JSON_RESOURCE_SCAN_BYTES: usize = 4 * 1024 * 1024;

const MAX_CATALOG_WALK_DEPTH: usize = 16;
const MAX_CATALOG_WALK_NODES: usize = 100_000;

fn key_looks_like_resource_ref(key: &str) -> bool {
    let trimmed = key.trim();
    if trimmed.len() < 3 || trimmed.len() > 256 || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return false;
    }
    if trimmed.contains('/') {
        return true;
    }
    trimmed
        .rsplit_once('.')
        .is_some_and(|(_, ext)| is_known_resource_file_ext(&ext.to_ascii_lowercase()))
}

/// Insert resource tokens from a `.json` or `.plist` catalog string value ONLY when the value has
/// a resource-like shape (known resource extension, relative path with `/`, or clean ASCII
/// identifier of length >= 3 with no whitespace and no URL scheme). Never splits prose sentences
/// on whitespace so localization copy or privacy descriptions cannot hide unused assets.
pub(crate) fn insert_catalog_resource_tokens(raw_lit: &str, out: &mut HashSet<String>) {
    let trimmed = raw_lit.trim();
    if trimmed.len() < 3 || trimmed.len() > 256 || trimmed.chars().any(char::is_whitespace) {
        return;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("mailto:")
        || lower.starts_with("tel:")
        || lower.starts_with("data:")
    {
        return;
    }
    let cleaned = lower.trim_matches(|c: char| matches!(c, '/' | '.'));
    if cleaned.len() < 3 || cleaned.len() > 160 {
        return;
    }
    let base = cleaned.rsplit('/').next().unwrap_or(cleaned);
    let has_known_ext = base
        .rsplit_once('.')
        .is_some_and(|(_, ext)| is_known_resource_file_ext(ext));
    let has_slash_path = cleaned.contains('/')
        && cleaned
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@' | '/'));
    let is_clean_ident = cleaned
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'));
    if !(has_known_ext || has_slash_path || is_clean_ident) {
        return;
    }

    out.insert(cleaned.to_string());
    let norm_full = normalize_asset_identifier_key(cleaned);
    if norm_full.len() >= 3 && norm_full.len() <= 128 {
        out.insert(norm_full);
    }
    if base.len() >= 3 {
        out.insert(base.to_string());
        if let Some((stem, ext)) = base.rsplit_once('.') {
            if is_known_resource_file_ext(ext) {
                if stem.len() >= 3 {
                    out.insert(stem.to_string());
                    let clean_stem = strip_scale_and_idiom(stem);
                    if clean_stem.len() >= 3 {
                        out.insert(clean_stem.to_string());
                        let norm_c = normalize_asset_identifier_key(clean_stem);
                        if norm_c.len() >= 3 {
                            out.insert(norm_c);
                        }
                    }
                }
            } else {
                let clean_base = strip_scale_and_idiom(base);
                if clean_base.len() >= 3 {
                    out.insert(clean_base.to_string());
                    let norm_c = normalize_asset_identifier_key(clean_base);
                    if norm_c.len() >= 3 {
                        out.insert(norm_c);
                    }
                }
            }
        } else {
            let clean_base = strip_scale_and_idiom(base);
            if clean_base.len() >= 3 {
                out.insert(clean_base.to_string());
                let norm_c = normalize_asset_identifier_key(clean_base);
                if norm_c.len() >= 3 {
                    out.insert(norm_c);
                }
            }
        }
    }
}

pub(crate) fn collect_plist_resource_tokens(plist_bytes: &[u8], out: &mut HashSet<String>) {
    if plist_bytes.len() > MAX_PLIST_RESOURCE_SCAN_BYTES {
        return;
    }
    fn walk_val(v: &Value, out: &mut HashSet<String>, depth: usize, visited: &mut usize) {
        if depth > MAX_CATALOG_WALK_DEPTH || *visited >= MAX_CATALOG_WALK_NODES {
            return;
        }
        *visited += 1;
        match v {
            Value::String(s) => insert_catalog_resource_tokens(s, out),
            Value::Array(arr) => {
                for item in arr {
                    if *visited >= MAX_CATALOG_WALK_NODES {
                        break;
                    }
                    walk_val(item, out, depth + 1, visited);
                }
            }
            Value::Dictionary(dict) => {
                for (k, val) in dict {
                    if *visited >= MAX_CATALOG_WALK_NODES {
                        break;
                    }
                    if key_looks_like_resource_ref(k) {
                        insert_catalog_resource_tokens(k, out);
                    }
                    walk_val(val, out, depth + 1, visited);
                }
            }
            _ => {}
        }
    }
    if let Ok(val) = Value::from_reader(Cursor::new(plist_bytes)) {
        let mut visited = 0usize;
        walk_val(&val, out, 0, &mut visited);
    }
}

/// Extract resource filename/stem/path tokens referenced inside a bundled `.json` file
/// (bounded by [`MAX_JSON_RESOURCE_SCAN_BYTES`], max depth, and max node count).
pub(crate) fn collect_json_resource_tokens(json_bytes: &[u8], out: &mut HashSet<String>) {
    if json_bytes.len() > MAX_JSON_RESOURCE_SCAN_BYTES {
        return;
    }
    fn walk_json(
        v: &serde_json::Value,
        out: &mut HashSet<String>,
        depth: usize,
        visited: &mut usize,
    ) {
        if depth > MAX_CATALOG_WALK_DEPTH || *visited >= MAX_CATALOG_WALK_NODES {
            return;
        }
        *visited += 1;
        match v {
            serde_json::Value::String(s) => insert_catalog_resource_tokens(s, out),
            serde_json::Value::Array(arr) => {
                for item in arr {
                    if *visited >= MAX_CATALOG_WALK_NODES {
                        break;
                    }
                    walk_json(item, out, depth + 1, visited);
                }
            }
            serde_json::Value::Object(map) => {
                for (k, val) in map {
                    if *visited >= MAX_CATALOG_WALK_NODES {
                        break;
                    }
                    if key_looks_like_resource_ref(k) {
                        insert_catalog_resource_tokens(k, out);
                    }
                    walk_json(val, out, depth + 1, visited);
                }
            }
            _ => {}
        }
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(json_bytes) {
        let mut visited = 0usize;
        walk_json(&val, out, 0, &mut visited);
    }
}

/// Extract Swift Xcode 15+ `ImageResource.<prop>` / `ImageResource.<Namespace>.<prop>` / `ColorResource.<prop>`
/// property identifier from a mangled symbol!
pub(crate) fn extract_swift_asset_resource_ident(raw_sym: &str) -> Option<(String, String)> {
    if !raw_sym.contains("ImageResource") && !raw_sym.contains("ColorResource") {
        return None;
    }
    let dem = demangle_symbol(raw_sym);
    for marker in ["ImageResource.", "ColorResource."] {
        if let Some(idx) = dem.find(marker) {
            let after = &dem[idx + marker.len()..];
            let ident_prefix: String = after
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                .collect();
            let mut segs: Vec<&str> = Vec::new();
            for seg in ident_prefix.split('.') {
                if seg.is_empty() {
                    break;
                }
                if matches!(
                    seg,
                    "getter" | "setter" | "modify" | "unsafeMutableAddressor" | "init"
                ) {
                    break;
                }
                segs.push(seg);
            }
            if !segs.is_empty() {
                let joined = segs.join("/");
                let norm = normalize_asset_identifier_key(&joined);
                if norm.len() >= 3 {
                    return Some((dem, norm));
                }
            }
        }
    }
    None
}

fn estimate_imp_bytes(imp_vmaddr: u64, sorted_text_addrs: &[u64]) -> u64 {
    if imp_vmaddr == 0 || sorted_text_addrs.is_empty() {
        return 64;
    }
    match sorted_text_addrs.binary_search(&imp_vmaddr) {
        Ok(idx) if idx + 1 < sorted_text_addrs.len() => {
            let span = sorted_text_addrs[idx + 1].saturating_sub(imp_vmaddr);
            if (8..=65_536).contains(&span) {
                span + 24
            } else {
                64
            }
        }
        _ => 64,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_method_list_at(
    slice: &[u8],
    mlist_foff: usize,
    mlist_vmaddr: u64,
    owner_name: &str,
    is_meta: bool,
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &[SegMap],
    selrefs_ranges: &[(usize, usize)],
    sorted_text_addrs: &[u64],
    seen_methods: &mut HashSet<String>,
    out_methods: &mut Vec<DefinedObjcMethod>,
) {
    if mlist_foff + 8 > slice.len() {
        return;
    }
    let entsize_and_flags =
        u32::from_le_bytes(slice[mlist_foff..mlist_foff + 4].try_into().unwrap());
    let count =
        u32::from_le_bytes(slice[mlist_foff + 4..mlist_foff + 8].try_into().unwrap()) as usize;
    if count == 0 || count > 16_384 {
        return;
    }
    let is_small = (entsize_and_flags & SMALL_METHOD_LIST_FLAG) != 0;
    let prefix = if is_meta { '+' } else { '-' };

    if is_small {
        for i in 0..count {
            let entry_foff = mlist_foff + 8 + i * 12;
            let entry_vm = mlist_vmaddr + 8 + (i as u64) * 12;
            if entry_foff + 12 > slice.len() {
                break;
            }
            let name_rel =
                i32::from_le_bytes(slice[entry_foff..entry_foff + 4].try_into().unwrap());
            let imp_rel =
                i32::from_le_bytes(slice[entry_foff + 8..entry_foff + 12].try_into().unwrap());

            let name_target_vm = (entry_vm as i64).wrapping_add(name_rel as i64) as u64;
            let imp_target_vm = (entry_vm as i64 + 8).wrapping_add(imp_rel as i64) as u64;

            let Some((_, target_foff)) = map_vmaddr(name_target_vm, segs, slice.len()) else {
                continue;
            };
            let in_selrefs = selrefs_ranges
                .iter()
                .any(|&(s, e)| target_foff >= s && target_foff + 8 <= e);
            let sel_opt = if in_selrefs {
                let raw_p =
                    u64::from_le_bytes(slice[target_foff..target_foff + 8].try_into().unwrap());
                resolve_macho_ptr(raw_p, text_vmaddr, is_arm64e, segs, slice.len())
                    .and_then(|(_, s_foff)| read_cstr_at(slice, s_foff))
            } else {
                read_cstr_at(slice, target_foff)
            };

            if let Some(sel) = sel_opt {
                let disp = format!("{prefix}[{owner_name} {sel}]");
                if seen_methods.insert(disp.clone()) {
                    out_methods.push(DefinedObjcMethod {
                        selector: sel.to_string(),
                        display_name: disp,
                        estimated_bytes: estimate_imp_bytes(imp_target_vm, sorted_text_addrs),
                        is_property_accessor: false,
                    });
                }
            }
        }
    } else {
        let entsize = ((entsize_and_flags & 0x0000_fffc) as usize).max(24);
        if entsize > 64 {
            return;
        }
        for i in 0..count {
            let entry_foff = mlist_foff + 8 + i * entsize;
            if entry_foff + 24 > slice.len() {
                break;
            }
            let raw_name_ptr =
                u64::from_le_bytes(slice[entry_foff..entry_foff + 8].try_into().unwrap());
            let raw_imp_ptr =
                u64::from_le_bytes(slice[entry_foff + 16..entry_foff + 24].try_into().unwrap());
            let Some((_, s_foff)) =
                resolve_macho_ptr(raw_name_ptr, text_vmaddr, is_arm64e, segs, slice.len())
            else {
                continue;
            };
            let imp_vm = resolve_macho_ptr(raw_imp_ptr, text_vmaddr, is_arm64e, segs, slice.len())
                .map(|(vm, _)| vm)
                .unwrap_or(0);
            if let Some(sel) = read_cstr_at(slice, s_foff) {
                let disp = format!("{prefix}[{owner_name} {sel}]");
                if seen_methods.insert(disp.clone()) {
                    out_methods.push(DefinedObjcMethod {
                        selector: sel.to_string(),
                        display_name: disp,
                        estimated_bytes: estimate_imp_bytes(imp_vm, sorted_text_addrs),
                        is_property_accessor: false,
                    });
                }
            }
        }
    }
}

/// Pointer resolution context for one Mach-O slice.
struct ObjcSlice<'a> {
    slice: &'a [u8],
    text_vmaddr: u64,
    is_arm64e: bool,
    segs: &'a [SegMap],
}

impl ObjcSlice<'_> {
    fn ptr_at(&self, foff: usize) -> Option<u64> {
        Some(u64::from_le_bytes(
            self.slice.get(foff..foff + 8)?.try_into().ok()?,
        ))
    }

    fn resolve(&self, raw: u64) -> Option<usize> {
        resolve_macho_ptr(
            raw,
            self.text_vmaddr,
            self.is_arm64e,
            self.segs,
            self.slice.len(),
        )
        .map(|(_, foff)| foff)
    }

    fn cstr_via_ptr_at(&self, foff: usize) -> Option<&str> {
        read_cstr_at(self.slice, self.resolve(self.ptr_at(foff)?)?)
    }
}

/// Getter and (unless `R`eadonly) setter selectors of an Objective-C property, honoring custom
/// `G`etter / `S`etter attributes.
pub(crate) fn property_accessor_selectors(name: &str, attributes: &str) -> Vec<String> {
    let mut getter = name.to_string();
    let mut setter = None;
    let mut readonly = false;
    for attr in attributes.split(',') {
        match attr.as_bytes().first() {
            Some(b'G') => getter = attr[1..].to_string(),
            Some(b'S') => setter = Some(attr[1..].to_string()),
            Some(b'R') if attr.len() == 1 => readonly = true,
            _ => {}
        }
    }
    let mut out = vec![getter];
    if let Some(s) = setter {
        out.push(s);
    } else if !readonly {
        let mut chars = name.chars();
        if let Some(first) = chars.next() {
            out.push(format!(
                "set{}{}:",
                first.to_ascii_uppercase(),
                chars.as_str()
            ));
        }
    }
    out
}

/// Record `-[Owner accessor]` / `+[Owner accessor]` for every property in a `property_list_t`
/// (`entsize`, `count`, then `{name, attributes}` pointer pairs).
fn collect_property_accessors(
    cx: &ObjcSlice<'_>,
    list_raw: u64,
    owner: &str,
    is_meta: bool,
    out: &mut HashSet<String>,
) {
    let Some(foff) = cx.resolve(list_raw) else {
        return;
    };
    let Some(header) = cx.slice.get(foff..foff + 8) else {
        return;
    };
    let entsize = (u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize).max(16);
    let count = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if entsize > 64 || count > 16_384 {
        return;
    }
    let prefix = if is_meta { '+' } else { '-' };
    for i in 0..count {
        let entry = foff + 8 + i * entsize;
        let (Some(name), Some(attrs)) = (cx.cstr_via_ptr_at(entry), cx.cstr_via_ptr_at(entry + 8))
        else {
            continue;
        };
        for sel in property_accessor_selectors(name, attrs) {
            out.insert(format!("{prefix}[{owner} {sel}]"));
        }
    }
}

/// Extract streaming dead-strip & resource-reference facts from a single Mach-O binary in O(1) retained RAM.
pub(crate) fn extract_macho_dead_strip_facts(raw: &[u8]) -> Option<MachoDeadStripFacts> {
    let slice = select_preferred_macho_slice_64(raw)?;
    let cpusubtype = u32::from_le_bytes(slice[8..12].try_into().ok()?) & 0x00ff_ffff;
    let cputype = u32::from_le_bytes(slice[4..8].try_into().ok()?);
    let is_arm64e = cputype == 0x0100_000c && cpusubtype == 2;
    let ncmds = u32::from_le_bytes(slice[16..20].try_into().ok()?) as usize;

    let mut segs = Vec::new();
    let mut sects = Vec::new();
    let mut text_vmaddr = 0x1_0000_0000u64;
    let mut symoff = 0usize;
    let mut nsyms = 0usize;
    let mut stroff = 0usize;
    let mut strsize = 0usize;

    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > slice.len() {
            break;
        }
        let cmd = u32::from_le_bytes(slice[off..off + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(slice[off + 4..off + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || off + cmdsize > slice.len() {
            break;
        }
        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let segname = cstr_fixed(&slice[off + 8..off + 24]);
            let vmaddr = u64::from_le_bytes(slice[off + 24..off + 32].try_into().ok()?);
            let vmsize = u64::from_le_bytes(slice[off + 32..off + 40].try_into().ok()?);
            let fileoff = u64::from_le_bytes(slice[off + 40..off + 48].try_into().ok()?);
            let filesize = u64::from_le_bytes(slice[off + 48..off + 56].try_into().ok()?);
            let nsects = xcloom_core::macho::checked_segment_nsects(
                u32::from_le_bytes(slice[off + 64..off + 68].try_into().ok()?),
                cmdsize,
                true,
            )?;
            if segname == "__TEXT" {
                text_vmaddr = vmaddr;
            }
            if segname != "__PAGEZERO" && vmsize > 0 {
                segs.push(SegMap {
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                });
            }
            for i in 0..nsects {
                let sp = off + 72 + i * 80;
                if sp + 80 <= off + cmdsize {
                    let sect = cstr_fixed(&slice[sp..sp + 16]);
                    let s_vm = u64::from_le_bytes(slice[sp + 32..sp + 40].try_into().ok()?);
                    let s_sz =
                        u64::from_le_bytes(slice[sp + 40..sp + 48].try_into().ok()?) as usize;
                    let s_foff =
                        u32::from_le_bytes(slice[sp + 48..sp + 52].try_into().ok()?) as usize;
                    let s_flags = u32::from_le_bytes(slice[sp + 64..sp + 68].try_into().ok()?);
                    if s_foff.saturating_add(s_sz) <= slice.len() {
                        sects.push(SectInfo {
                            sect,
                            vmaddr: s_vm,
                            fileoff: s_foff,
                            size: s_sz,
                            flags: s_flags,
                        });
                    }
                }
            }
        } else if cmd == LC_SYMTAB && cmdsize >= 24 {
            symoff = u32::from_le_bytes(slice[off + 8..off + 12].try_into().ok()?) as usize;
            nsyms = u32::from_le_bytes(slice[off + 12..off + 16].try_into().ok()?) as usize;
            stroff = u32::from_le_bytes(slice[off + 16..off + 20].try_into().ok()?) as usize;
            strsize = u32::from_le_bytes(slice[off + 20..off + 24].try_into().ok()?) as usize;
        }
        off += cmdsize;
    }

    let mut facts = MachoDeadStripFacts::default();
    let mut sorted_text_addrs: Vec<u64> = Vec::new();

    // 1. Scan LC_SYMTAB for `_objc_msgSend$<sel>` stubs, Swift `ImageResource`/`ColorResource` descriptors, and defined text addresses
    if symoff > 0
        && symoff.saturating_add(nsyms.saturating_mul(16)) <= slice.len()
        && stroff.saturating_add(strsize) <= slice.len()
    {
        let strtab = &slice[stroff..stroff + strsize];
        for i in 0..nsyms {
            let p = symoff + i * 16;
            let strx = u32::from_le_bytes(slice[p..p + 4].try_into().unwrap()) as usize;
            let n_type = slice[p + 4];
            let n_sect = slice[p + 5];
            let n_val = u64::from_le_bytes(slice[p + 8..p + 16].try_into().unwrap());
            if strx < strtab.len() {
                let end = strtab[strx..]
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(strtab.len() - strx);
                if let Ok(sname) = std::str::from_utf8(&strtab[strx..strx + end]) {
                    if let Some(sel) = sname
                        .strip_prefix("_objc_msgSend$")
                        .or_else(|| sname.strip_prefix("objc_msgSend$"))
                        && !sel.is_empty()
                    {
                        facts.referenced_selectors.insert(sel.to_string());
                    }
                    if let Some(pair) = extract_swift_asset_resource_ident(sname) {
                        facts.swift_asset_symbol_tokens.push(pair);
                    }
                    if (n_type & 0xe0) == 0 && (n_type & 0x0e) == 0x0e && n_sect != 0 && n_val > 0 {
                        sorted_text_addrs.push(n_val);
                    }
                }
            }
        }
        sorted_text_addrs.sort_unstable();
        sorted_text_addrs.dedup();
    }

    // 2. Scan `__objc_selrefs` across `__DATA`, `__DATA_CONST`, `__AUTH`
    let mut selrefs_ranges = Vec::new();
    for s in &sects {
        if s.sect == "__objc_selrefs" {
            selrefs_ranges.push((s.fileoff, s.fileoff + s.size));
            let count = (s.size / 8).min(262_144);
            for i in 0..count {
                let p = s.fileoff + i * 8;
                let raw_ptr = u64::from_le_bytes(slice[p..p + 8].try_into().unwrap());
                if let Some((_, str_foff)) =
                    resolve_macho_ptr(raw_ptr, text_vmaddr, is_arm64e, &segs, slice.len())
                    && let Some(sel) = read_cstr_at(slice, str_foff)
                {
                    facts.referenced_selectors.insert(sel.to_string());
                }
            }
        }
    }

    // 3. Parse `__objc_classlist` & `__objc_catlist` -> `class_ro_t` -> `method_list_t`
    let mut seen_methods: HashSet<String> = HashSet::new();
    let mut property_accessors: HashSet<String> = HashSet::new();
    let objc = ObjcSlice {
        slice,
        text_vmaddr,
        is_arm64e,
        segs: &segs,
    };

    for s in &sects {
        if s.sect == "__objc_classlist" && s.size >= 8 {
            let count = (s.size / 8).min(262_144);
            for i in 0..count {
                let p = s.fileoff + i * 8;
                let cls_raw = u64::from_le_bytes(slice[p..p + 8].try_into().unwrap());
                let Some((_, cls_foff)) =
                    resolve_macho_ptr(cls_raw, text_vmaddr, is_arm64e, &segs, slice.len())
                else {
                    continue;
                };
                if cls_foff + 40 > slice.len() {
                    continue;
                }

                let raw_bits =
                    u64::from_le_bytes(slice[cls_foff + 32..cls_foff + 40].try_into().unwrap())
                        & !0x7;
                let mut cls_name = String::from("ObjCClass");
                if let Some((_, ro_foff)) =
                    resolve_macho_ptr(raw_bits, text_vmaddr, is_arm64e, &segs, slice.len())
                    && ro_foff + 40 <= slice.len()
                {
                    let name_ptr =
                        u64::from_le_bytes(slice[ro_foff + 24..ro_foff + 32].try_into().unwrap());
                    if let Some((_, n_foff)) =
                        resolve_macho_ptr(name_ptr, text_vmaddr, is_arm64e, &segs, slice.len())
                        && let Some(cn) = read_cstr_at(slice, n_foff)
                    {
                        cls_name = cn.to_string();
                    }
                    if let Some(props) = objc.ptr_at(ro_foff + 64) {
                        collect_property_accessors(
                            &objc,
                            props,
                            &cls_name,
                            false,
                            &mut property_accessors,
                        );
                    }
                    let mlist_ptr =
                        u64::from_le_bytes(slice[ro_foff + 32..ro_foff + 40].try_into().unwrap());
                    if let Some((ml_vm, ml_foff)) =
                        resolve_macho_ptr(mlist_ptr, text_vmaddr, is_arm64e, &segs, slice.len())
                    {
                        parse_method_list_at(
                            slice,
                            ml_foff,
                            ml_vm,
                            &cls_name,
                            false,
                            text_vmaddr,
                            is_arm64e,
                            &segs,
                            &selrefs_ranges,
                            &sorted_text_addrs,
                            &mut seen_methods,
                            &mut facts.defined_methods,
                        );
                    }
                }

                let isa_raw = u64::from_le_bytes(slice[cls_foff..cls_foff + 8].try_into().unwrap());
                if let Some((_, meta_foff)) =
                    resolve_macho_ptr(isa_raw, text_vmaddr, is_arm64e, &segs, slice.len())
                    && meta_foff + 40 <= slice.len()
                {
                    let meta_bits = u64::from_le_bytes(
                        slice[meta_foff + 32..meta_foff + 40].try_into().unwrap(),
                    ) & !0x7;
                    if let Some((_, mro_foff)) =
                        resolve_macho_ptr(meta_bits, text_vmaddr, is_arm64e, &segs, slice.len())
                        && mro_foff + 40 <= slice.len()
                    {
                        if let Some(props) = objc.ptr_at(mro_foff + 64) {
                            collect_property_accessors(
                                &objc,
                                props,
                                &cls_name,
                                true,
                                &mut property_accessors,
                            );
                        }
                        let mlist_ptr = u64::from_le_bytes(
                            slice[mro_foff + 32..mro_foff + 40].try_into().unwrap(),
                        );
                        if let Some((ml_vm, ml_foff)) =
                            resolve_macho_ptr(mlist_ptr, text_vmaddr, is_arm64e, &segs, slice.len())
                        {
                            parse_method_list_at(
                                slice,
                                ml_foff,
                                ml_vm,
                                &cls_name,
                                true,
                                text_vmaddr,
                                is_arm64e,
                                &segs,
                                &selrefs_ranges,
                                &sorted_text_addrs,
                                &mut seen_methods,
                                &mut facts.defined_methods,
                            );
                        }
                    }
                }
            }
        } else if s.sect == "__objc_catlist" && s.size >= 8 {
            let count = (s.size / 8).min(262_144);
            for i in 0..count {
                let p = s.fileoff + i * 8;
                let cat_raw = u64::from_le_bytes(slice[p..p + 8].try_into().unwrap());
                let Some((_, cat_foff)) =
                    resolve_macho_ptr(cat_raw, text_vmaddr, is_arm64e, &segs, slice.len())
                else {
                    continue;
                };
                if cat_foff + 32 > slice.len() {
                    continue;
                }
                let cat_name_ptr =
                    u64::from_le_bytes(slice[cat_foff..cat_foff + 8].try_into().unwrap());
                let cat_name =
                    resolve_macho_ptr(cat_name_ptr, text_vmaddr, is_arm64e, &segs, slice.len())
                        .and_then(|(_, nf)| read_cstr_at(slice, nf))
                        .unwrap_or("Category")
                        .to_string();
                if let Some(props) = objc.ptr_at(cat_foff + 40) {
                    collect_property_accessors(
                        &objc,
                        props,
                        &cat_name,
                        false,
                        &mut property_accessors,
                    );
                }
                let inst_ml =
                    u64::from_le_bytes(slice[cat_foff + 16..cat_foff + 24].try_into().unwrap());
                if let Some((ml_vm, ml_foff)) =
                    resolve_macho_ptr(inst_ml, text_vmaddr, is_arm64e, &segs, slice.len())
                {
                    parse_method_list_at(
                        slice,
                        ml_foff,
                        ml_vm,
                        &cat_name,
                        false,
                        text_vmaddr,
                        is_arm64e,
                        &segs,
                        &selrefs_ranges,
                        &sorted_text_addrs,
                        &mut seen_methods,
                        &mut facts.defined_methods,
                    );
                }
                let cls_ml =
                    u64::from_le_bytes(slice[cat_foff + 24..cat_foff + 32].try_into().unwrap());
                if let Some((ml_vm, ml_foff)) =
                    resolve_macho_ptr(cls_ml, text_vmaddr, is_arm64e, &segs, slice.len())
                {
                    parse_method_list_at(
                        slice,
                        ml_foff,
                        ml_vm,
                        &cat_name,
                        true,
                        text_vmaddr,
                        is_arm64e,
                        &segs,
                        &selrefs_ranges,
                        &sorted_text_addrs,
                        &mut seen_methods,
                        &mut facts.defined_methods,
                    );
                }
            }
        }
    }

    // Only real method-list entries count as defined methods. `__objc_methname` also holds
    // ivar names, property attribute strings and selectors this binary only calls, so its raw
    // strings are never treated as definitions.
    for dm in &mut facts.defined_methods {
        dm.is_property_accessor = property_accessors.contains(&dm.display_name);
    }

    // 5. Extract resource reference literals from `__cstring`, `__ustring`, AND `__swift5_fieldmd` -> `__swift5_reflstr`!
    for s in &sects {
        if s.sect == "__cstring" && s.size > 0 {
            let sub = &slice[s.fileoff..s.fileoff + s.size];
            for raw_s in sub.split(|&b| b == 0) {
                if raw_s.len() >= 2
                    && raw_s.len() <= 512
                    && let Ok(txt) = std::str::from_utf8(raw_s)
                {
                    insert_resource_literal_tokens(txt, &mut facts.resource_tokens);
                }
            }
        } else if s.sect == "__ustring" && s.size >= 4 {
            let sub = &slice[s.fileoff..s.fileoff + s.size];
            let mut u16_buf: Vec<u16> = Vec::new();
            let mut pos = 0usize;
            while pos + 2 <= sub.len() {
                let cu = u16::from_le_bytes([sub[pos], sub[pos + 1]]);
                pos += 2;
                if cu == 0 {
                    if u16_buf.len() >= 2
                        && u16_buf.len() <= 512
                        && let Ok(txt) = String::from_utf16(&u16_buf)
                    {
                        insert_resource_literal_tokens(&txt, &mut facts.resource_tokens);
                    }
                    u16_buf.clear();
                } else if u16_buf.len() <= 512 {
                    u16_buf.push(cu);
                }
            }
            if u16_buf.len() >= 2
                && u16_buf.len() <= 512
                && let Ok(txt) = String::from_utf16(&u16_buf)
            {
                insert_resource_literal_tokens(&txt, &mut facts.resource_tokens);
            }
        } else if s.sect == "__swift5_fieldmd" && s.size >= 16 {
            // Walk Swift `FieldDescriptor` headers (16B) + `FieldRecord`s (12B each: Flags u32, MangledTypeName rel i32, FieldName rel i32)
            let mut cursor = 0usize;
            while cursor + 16 <= s.size {
                let rec_size = u16::from_le_bytes(
                    slice[s.fileoff + cursor + 10..s.fileoff + cursor + 12]
                        .try_into()
                        .unwrap(),
                ) as usize;
                let num_fields = u32::from_le_bytes(
                    slice[s.fileoff + cursor + 12..s.fileoff + cursor + 16]
                        .try_into()
                        .unwrap(),
                ) as usize;
                if !(12..=64).contains(&rec_size)
                    || num_fields > 16_384
                    || cursor + 16 + num_fields.saturating_mul(rec_size) > s.size
                {
                    break;
                }
                for fi in 0..num_fields {
                    let rec_off = s.fileoff + cursor + 16 + fi * rec_size;
                    let rec_vm = s.vmaddr + (cursor + 16 + fi * rec_size) as u64;
                    // FieldName relative i32 at +8
                    let fn_rel =
                        i32::from_le_bytes(slice[rec_off + 8..rec_off + 12].try_into().unwrap());
                    if fn_rel != 0 {
                        let fn_vm = (rec_vm as i64 + 8).wrapping_add(fn_rel as i64) as u64;
                        if let Some((_, fn_foff)) = map_vmaddr(fn_vm, &segs, slice.len())
                            && let Some(field_name) = read_cstr_at(slice, fn_foff)
                        {
                            let norm = normalize_asset_identifier_key(field_name);
                            if norm.len() >= 3 {
                                facts.swift_fieldmd_tokens.insert(norm);
                            }
                        }
                    }
                }
                cursor += 16 + num_fields * rec_size;
            }
        }
    }

    // 6. Swift small-string literals (<= 15 UTF-8 bytes) never reach `__cstring`: decode them
    //    from AArch64 immediate materialization in code and from 16-byte data constants.
    facts.has_swift_code = sects.iter().any(|s| s.sect.starts_with("__swift5_"));
    let mut small_strings: HashSet<String> = HashSet::new();
    for s in &sects {
        if s.size == 0 || is_zerofill_section(s.flags) {
            continue;
        }
        let data = &slice[s.fileoff..s.fileoff + s.size];
        if s.flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS) != 0 {
            if cputype == CPU_TYPE_ARM64 {
                collect_arm64_small_string_literals(data, &mut small_strings);
            }
        } else if s.sect == "__const" || s.sect == "__data" {
            collect_data_small_string_literals(data, s.vmaddr, &mut small_strings);
        }
    }
    for lit in &small_strings {
        insert_resource_literal_tokens(lit, &mut facts.resource_tokens);
    }

    Some(facts)
}

fn is_candidate_loose_resource(rel_path: &str) -> bool {
    if rel_path.starts_with("_CodeSignature/")
        || rel_path.contains("/_CodeSignature/")
        || rel_path.contains(".dSYM/")
        || rel_path.contains(".mlmodelc/")
        || rel_path.contains(".momd/")
        || rel_path.contains(".storyboardc/")
        || rel_path.contains(".nib/")
        || rel_path.starts_with("SC_Info/")
        || rel_path.ends_with("Assets.car")
    {
        return false;
    }

    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let lower_fname = fname.to_ascii_lowercase();
    if lower_fname.starts_with("appicon")
        || lower_fname.starts_with("launchimage")
        || lower_fname == "contents.json"
        || lower_fname == "manifest.json"
    {
        return false;
    }

    matches!(
        lower_fname.rsplit_once('.').map(|(_, ext)| ext),
        Some("png" | "jpg" | "jpeg" | "heic" | "pdf" | "json")
    )
}

fn is_resource_referenced(rel_path: &str, tokens: &HashSet<String>) -> bool {
    let lower_rel = rel_path.to_ascii_lowercase();
    if tokens.contains(&lower_rel) {
        return true;
    }
    let fname = lower_rel.rsplit('/').next().unwrap_or(&lower_rel);
    if tokens.contains(fname) {
        return true;
    }
    if let Some((stem, ext)) = fname.rsplit_once('.') {
        if tokens.contains(stem) {
            return true;
        }
        let clean_stem = strip_scale_and_idiom(stem);
        if tokens.contains(clean_stem) {
            return true;
        }
        let unscaled_fname = format!("{clean_stem}.{ext}");
        if tokens.contains(&unscaled_fname) {
            return true;
        }
    }
    false
}

pub(crate) fn is_car_facet_referenced(facet_name: &str, tokens: &HashSet<String>) -> bool {
    let lower = facet_name.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.starts_with("appicon")
        || lower.starts_with("launchimage")
        || lower == "accentcolor"
    {
        return true;
    }
    if tokens.contains(&lower) {
        return true;
    }
    let leaf = lower.rsplit('/').next().unwrap_or(&lower);
    if tokens.contains(leaf) {
        return true;
    }
    let norm_full = normalize_asset_identifier_key(&lower);
    if norm_full.len() >= 3 && tokens.contains(&norm_full) {
        return true;
    }
    let norm_leaf = normalize_asset_identifier_key(leaf);
    if norm_leaf.len() >= 3 && tokens.contains(&norm_leaf) {
        return true;
    }
    false
}

/// Cross-check aggregated Mach-O reachability, ObjC definitions/references, loose bundle resources, and `Assets.car` facets (including `AssetKind::VectorGlyph` `.symbolset` SF Symbols)!
///
/// `catalog_tokens_by_source` pairs each `.plist`/`.xcprivacy`/`.json` source path with the
/// resource tokens extracted from it so a candidate loose `.json` file never exempts itself.
pub(crate) fn finalize_dead_strip_audit(
    macho_facts: Vec<MachoDeadStripFacts>,
    reachability_summaries: Vec<crate::reachability::ReachabilitySummary>,
    catalog_tokens_by_source: &[(String, HashSet<String>)],
    bundle_files: &[(String, u64)],
    car_facets: &[(String, crate::car::AssetKind, u64)],
) -> DeadStripAudit {
    let mut total_analyzed_functions = 0usize;
    let mut reachable_functions = 0usize;
    let mut all_dead_fns: Vec<DeadFunctionEntry> = Vec::new();
    let mut estimated_reclaimable_code_bytes = 0u64;
    let mut all_dead_swift_types: Vec<String> = Vec::new();
    let mut dead_fn_symbol_set: HashSet<String> = HashSet::new();
    let mut dead_function_count = 0usize;
    let mut medium_confidence_candidate_count = 0usize;
    let mut medium_confidence_candidate_bytes = 0u64;

    for rs in reachability_summaries {
        total_analyzed_functions += rs.total_functions;
        reachable_functions += rs.reachable_functions;
        estimated_reclaimable_code_bytes += rs.reclaimable_code_bytes;
        dead_function_count += rs.dead_function_count;
        medium_confidence_candidate_count += rs.medium_confidence_count;
        medium_confidence_candidate_bytes += rs.medium_confidence_bytes;
        for df in rs.dead_functions {
            dead_fn_symbol_set.insert(df.symbol.clone());
            all_dead_fns.push(df);
        }
        all_dead_swift_types.extend(rs.dead_swift_types);
    }
    all_dead_fns.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.symbol.cmp(&b.symbol)));
    // Per-binary lists are already capped; the count is the true total across binaries.
    let dead_function_count = dead_function_count.max(all_dead_fns.len());
    all_dead_fns.truncate(50);

    all_dead_swift_types.sort();
    all_dead_swift_types.dedup();
    let dead_swift_type_count = all_dead_swift_types.len();
    all_dead_swift_types.truncate(50);

    let any_swift_code = macho_facts.iter().any(|mf| mf.has_swift_code);
    let mut all_defined: Vec<DefinedObjcMethod> = Vec::new();
    let mut all_referenced_sels: HashSet<String> = HashSet::new();
    let mut macho_resource_tokens: HashSet<String> = HashSet::new();
    let mut car_tokens: HashSet<String> = HashSet::new();
    for (_, toks) in catalog_tokens_by_source {
        car_tokens.extend(toks.iter().cloned());
    }

    for mf in macho_facts {
        all_defined.extend(mf.defined_methods);
        all_referenced_sels.extend(mf.referenced_selectors);
        for tok in &mf.resource_tokens {
            car_tokens.insert(tok.clone());
        }
        macho_resource_tokens.extend(mf.resource_tokens);
        for ftok in mf.swift_fieldmd_tokens {
            car_tokens.insert(ftok);
        }
        for (sym_dem, asset_key) in mf.swift_asset_symbol_tokens {
            // Only count auto-generated `ImageResource`/`ColorResource` getters that are NOT proven dead!
            if !dead_fn_symbol_set.contains(&sym_dem) {
                car_tokens.insert(asset_key);
            }
        }
    }

    let mut defined_selector_set: HashSet<String> = HashSet::new();
    let mut unref_methods: Vec<(String, u64)> = Vec::new();
    let mut seen_unref_disp: HashSet<String> = HashSet::new();

    for dm in &all_defined {
        defined_selector_set.insert(dm.selector.clone());
        if !all_referenced_sels.contains(&dm.selector)
            && !dm.is_property_accessor
            && !is_apple_runtime_or_lifecycle_selector(&dm.selector)
            && seen_unref_disp.insert(dm.display_name.clone())
        {
            unref_methods.push((dm.display_name.clone(), dm.estimated_bytes));
        }
    }

    unref_methods.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let estimated_dead_objc_bytes: u64 = unref_methods.iter().map(|x| x.1).sum();
    let unreferenced_objc_selector_count = unref_methods.len();
    let sample_unreferenced_selectors: Vec<String> = unref_methods
        .into_iter()
        .take(20)
        .map(|(name, _)| name)
        .collect();

    let unused_entry = |path: &str, bytes: u64, short_name: bool| {
        let low = any_swift_code && short_name;
        UnusedResourceEntry {
            path: path.to_string(),
            bytes,
            confidence: if low { "low" } else { "medium" }.to_string(),
            reason: if low {
                UNUSED_RESOURCE_LOW_REASON
            } else {
                UNUSED_RESOURCE_MEDIUM_REASON
            }
            .to_string(),
        }
    };

    let has_any_resource_evidence = !macho_resource_tokens.is_empty()
        || catalog_tokens_by_source
            .iter()
            .any(|(_, toks)| !toks.is_empty());
    let mut unused_resources = Vec::new();
    let mut low_confidence_unused_resources = Vec::new();
    if has_any_resource_evidence {
        for (rel_path, sz) in bundle_files {
            if *sz == 0 || !is_candidate_loose_resource(rel_path) {
                continue;
            }
            let referenced = is_resource_referenced(rel_path, &macho_resource_tokens)
                || catalog_tokens_by_source.iter().any(|(src_path, toks)| {
                    !src_path.eq_ignore_ascii_case(rel_path)
                        && is_resource_referenced(rel_path, toks)
                });
            if !referenced {
                let entry = unused_entry(rel_path, *sz, is_short_resource_name(rel_path));
                if entry.confidence == "low" {
                    low_confidence_unused_resources.push(entry);
                } else {
                    unused_resources.push(entry);
                }
            }
        }
    }
    let (unused_resource_count, unused_resource_bytes) = sort_count_truncate(&mut unused_resources);
    let (low_confidence_unused_resource_count, low_confidence_unused_resource_bytes) =
        sort_count_truncate(&mut low_confidence_unused_resources);

    let mut unused_car_facets = Vec::new();
    let mut low_confidence_unused_car_facets = Vec::new();
    let mut audited_vector_glyph_count = 0usize;
    let mut unused_vector_glyphs = Vec::new();
    for (facet_path, kind, bytes) in car_facets {
        if *bytes == 0 {
            continue;
        }
        let is_vector_glyph = *kind == crate::car::AssetKind::VectorGlyph;
        if is_vector_glyph {
            audited_vector_glyph_count += 1;
        }
        if !car_tokens.is_empty() {
            // `facet_path` may be `Assets.car::HeroImage` or `HeroImage`
            let facet_name = facet_path
                .rsplit_once("::")
                .map(|(_, n)| n)
                .unwrap_or(facet_path.as_str());
            if !is_car_facet_referenced(facet_name, &car_tokens) {
                let entry = unused_entry(facet_path, *bytes, is_short_facet_name(facet_name));
                if entry.confidence == "low" {
                    low_confidence_unused_car_facets.push(entry);
                } else {
                    if is_vector_glyph {
                        unused_vector_glyphs.push(entry.clone());
                    }
                    unused_car_facets.push(entry);
                }
            }
        }
    }
    let (unused_car_facet_count, unused_car_facet_bytes) =
        sort_count_truncate(&mut unused_car_facets);
    let (low_confidence_unused_car_facet_count, low_confidence_unused_car_facet_bytes) =
        sort_count_truncate(&mut low_confidence_unused_car_facets);
    let (unused_vector_glyph_count, unused_vector_glyph_bytes) =
        sort_count_truncate(&mut unused_vector_glyphs);

    DeadStripAudit {
        analysis: UNREFERENCED_CODE_ANALYSIS.to_string(),
        caveats: UNREFERENCED_CODE_CAVEATS
            .iter()
            .map(|c| c.to_string())
            .collect(),
        medium_confidence_candidate_count,
        medium_confidence_candidate_bytes,
        total_analyzed_functions,
        reachable_functions,
        dead_function_count,
        estimated_reclaimable_code_bytes,
        dead_functions: all_dead_fns,
        dead_swift_type_count,
        dead_swift_types: all_dead_swift_types,
        defined_objc_selectors: defined_selector_set.len(),
        referenced_objc_selectors: all_referenced_sels.len(),
        unreferenced_objc_selector_count,
        estimated_dead_objc_bytes,
        sample_unreferenced_selectors,
        unused_resource_count,
        unused_resource_bytes,
        unused_resources,
        unused_car_facet_count,
        unused_car_facet_bytes,
        unused_car_facets,
        audited_vector_glyph_count,
        unused_vector_glyph_count,
        unused_vector_glyph_bytes,
        unused_vector_glyphs,
        low_confidence_unused_resource_count,
        low_confidence_unused_resource_bytes,
        low_confidence_unused_resources,
        low_confidence_unused_car_facet_count,
        low_confidence_unused_car_facet_bytes,
        low_confidence_unused_car_facets,
    }
}

/// Sort largest-first, return the true `(count, bytes)`, then cap the list at 50 entries.
fn sort_count_truncate(entries: &mut Vec<UnusedResourceEntry>) -> (usize, u64) {
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    let count = entries.len();
    let bytes = entries.iter().map(|e| e.bytes).sum();
    entries.truncate(50);
    (count, bytes)
}

/// A loose resource whose file name, or stem (with or without `@Nx~idiom`), fits in a Swift
/// small string, so code may name it only through an inline immediate.
fn is_short_resource_name(rel_path: &str) -> bool {
    let fname = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = fname.rsplit_once('.').map(|(s, _)| s).unwrap_or(fname);
    strip_scale_and_idiom(stem).len() <= SWIFT_SMALL_STRING_MAX_BYTES
}

/// An `Assets.car` facet whose leaf name (the shortest form code can use) fits in a Swift
/// small string.
fn is_short_facet_name(facet_name: &str) -> bool {
    let leaf = facet_name.rsplit('/').next().unwrap_or(facet_name);
    leaf.len() <= SWIFT_SMALL_STRING_MAX_BYTES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_accessor_selectors_follow_default_custom_and_readonly_attributes() {
        assert_eq!(
            property_accessor_selectors("title", "T@\"NSString\",C,N,V_title"),
            vec!["title", "setTitle:"]
        );
        assert_eq!(
            property_accessor_selectors("enabled", "Tc,N,GisEnabled,SsetOn:"),
            vec!["isEnabled", "setOn:"]
        );
        assert_eq!(
            property_accessor_selectors("count", "Tq,R,N"),
            vec!["count"]
        );
    }

    #[test]
    fn resolves_chained_fixups_and_blocks_external_bind_ordinals() {
        let segs = [
            SegMap {
                vmaddr: 0x1_0000_0000,
                vmsize: 0x10_0000,
                fileoff: 0,
                filesize: 0x10_0000,
            },
            SegMap {
                vmaddr: 0x1_0010_0000,
                vmsize: 0x4_0000,
                fileoff: 0x10_0000,
                filesize: 0x4_0000,
            },
        ];

        let chained_offset_ptr = (4u64 << 51) | 0x0010_0200;
        let hit = resolve_macho_ptr(chained_offset_ptr, 0x1_0000_0000, false, &segs, 0x14_0000);
        assert_eq!(hit, Some((0x1_0010_0200, 0x10_0200)));

        let bind_ptr = (1u64 << 63) | 0x0000_0080;
        assert_eq!(
            resolve_macho_ptr(bind_ptr, 0x1_0000_0000, false, &segs, 0x14_0000),
            None
        );

        let arm64e_auth = (1u64 << 63) | (0x1234u64 << 32) | 0x4200;
        let hit_e = resolve_macho_ptr(arm64e_auth, 0x1_0000_0000, true, &segs, 0x14_0000);
        assert_eq!(hit_e, Some((0x1_0000_4200, 0x4200)));
    }

    #[test]
    fn swift_asset_symbol_camel_case_matches_snake_and_kebab_facets() {
        let mut tokens = HashSet::new();
        let sym = "_$s21DeveloperToolsSupport13ImageResourceV4DemoE20onboardingHeroBannerACvgZ";
        let (_, key) = extract_swift_asset_resource_ident(sym).expect("ImageResource prop");
        tokens.insert(key);
        assert!(is_car_facet_referenced("onboarding-hero_banner", &tokens));
        assert!(is_car_facet_referenced(
            "Brand/onboarding_hero_banner",
            &tokens
        ));
        assert!(!is_car_facet_referenced("unused-holiday-promo", &tokens));
    }

    #[test]
    fn symbolset_vector_glyph_cstring_dot_names_do_not_mask_sibling_symbols() {
        let mut tokens = HashSet::new();
        insert_resource_literal_tokens("brand.sparkle.fill", &mut tokens);
        insert_resource_literal_tokens("vip", &mut tokens);
        insert_resource_literal_tokens("Assets/hero_card@3x~iphone.png", &mut tokens);

        // `brand.sparkle.fill` is referenced, so it MUST match `brand.sparkle.fill`:
        assert!(is_car_facet_referenced("brand.sparkle.fill", &tokens));
        // CRITICAL: referencing `brand.sparkle.fill` must NOT falsely mark sibling `brand.sparkle` as referenced!
        assert!(!is_car_facet_referenced("brand.sparkle", &tokens));
        // 3-char symbol/asset `vip` matches:
        assert!(is_car_facet_referenced("vip", &tokens));
        // Known file extension `.png` + `@3x~iphone` scale/idiom stripped cleanly:
        assert!(is_car_facet_referenced("hero_card", &tokens));
    }

    #[test]
    fn swift_image_resource_flat_and_namespaced_symbol_extraction() {
        // Flat custom SF Symbol `brand.sparkle.fill.symbolset` -> `ImageResource.brandSparkleFill`
        let flat_sym = "_$s21DeveloperToolsSupport13ImageResourceV4DemoE16brandSparkleFillACvgZ";
        let (_, flat_key) =
            extract_swift_asset_resource_ident(flat_sym).expect("flat ImageResource");
        assert_eq!(flat_key, "brandsparklefill");

        let mut tokens = HashSet::new();
        tokens.insert(flat_key);
        assert!(is_car_facet_referenced("brand.sparkle.fill", &tokens));
        assert!(!is_car_facet_referenced("brand.sparkle", &tokens));

        // Namespaced `provides-namespace` folder `Brand/Icons/sparkle.fill.symbolset` -> `ImageResource.Brand.Icons.sparkleFill`
        let ns_sym =
            "_$s21DeveloperToolsSupport13ImageResourceV4DemoE5BrandO5IconsO11sparkleFillACvgZ";
        let (_, ns_key) =
            extract_swift_asset_resource_ident(ns_sym).expect("namespaced ImageResource");
        assert_eq!(ns_key, "brandiconssparklefill");
        let mut ns_tokens = HashSet::new();
        ns_tokens.insert(ns_key);
        assert!(is_car_facet_referenced(
            "Brand/Icons/sparkle.fill",
            &ns_tokens
        ));
        assert!(!is_car_facet_referenced(
            "Other/Icons/sparkle.fill",
            &ns_tokens
        ));

        // ColorResource getter
        let color_sym = "_$s21DeveloperToolsSupport13ColorResourceV4DemoE14surfacePrimaryACvgZ";
        let (_, color_key) = extract_swift_asset_resource_ident(color_sym).expect("ColorResource");
        assert_eq!(color_key, "surfaceprimary");

        // Constructor `ImageResource.init(name:bundle:)` must NOT emit a fake `"init"` token!
        let init_sym =
            "_$s21DeveloperToolsSupport13ImageResourceV4name6bundleACSS_So8NSBundleCtcfC";
        assert!(extract_swift_asset_resource_ident(init_sym).is_none());
    }

    #[test]
    fn finalize_dead_strip_audit_separates_vector_glyphs_from_other_car_facets() {
        let mut mf = MachoDeadStripFacts::default();
        insert_resource_literal_tokens("wallet.pass.fill", &mut mf.resource_tokens);

        let facets = vec![
            (
                "Assets.car::wallet.pass.fill".to_string(),
                crate::car::AssetKind::VectorGlyph,
                2048,
            ),
            (
                "Assets.car::wallet.pass".to_string(),
                crate::car::AssetKind::VectorGlyph,
                3072,
            ),
            (
                "Assets.car::UnusedBanner".to_string(),
                crate::car::AssetKind::Image,
                8192,
            ),
        ];

        let audit = finalize_dead_strip_audit(vec![mf], vec![], &[], &[], &facets);
        assert_eq!(audit.audited_vector_glyph_count, 2);
        assert_eq!(audit.unused_vector_glyph_count, 1);
        assert_eq!(audit.unused_vector_glyph_bytes, 3072);
        assert_eq!(
            audit.unused_vector_glyphs[0].path,
            "Assets.car::wallet.pass"
        );
        assert_eq!(audit.unused_car_facet_count, 2);
        assert_eq!(audit.unused_car_facet_bytes, 3072 + 8192);
    }

    #[test]
    fn decode_swift_small_string_accepts_only_self_consistent_words() {
        // "BrandColor": 8 bytes in w0, "or" + discriminator 0xEA in w1.
        assert_eq!(
            decode_swift_small_string(0x6c6f_4364_6e61_7242, 0xea00_0000_0000_726f).as_deref(),
            Some("BrandColor")
        );
        assert_eq!(
            decode_swift_small_string(0x6e6f_736a, 0xe400_0000_0000_0000).as_deref(),
            Some("json")
        );
        // Non-ASCII "café" uses discriminator 0xA5.
        let w0 = u64::from_le_bytes(*b"caf\xc3\xa9\0\0\0");
        assert_eq!(
            decode_swift_small_string(w0, 0xa500_0000_0000_0000).as_deref(),
            Some("café")
        );
        // Length / padding / flag mismatches are rejected.
        assert_eq!(
            decode_swift_small_string(0x6e6f_736a, 0xe500_0000_0000_0000),
            None
        );
        assert_eq!(
            decode_swift_small_string(0x6e6f_736a, 0xe300_0000_0000_0000),
            None
        );
        assert_eq!(
            decode_swift_small_string(0x6e6f_736a, 0xa400_0000_0000_0000),
            None
        );
        assert_eq!(decode_swift_small_string(w0, 0xe500_0000_0000_0000), None);
        assert_eq!(
            decode_swift_small_string(0x6e6f_736a, 0xc400_0000_0000_0000),
            None
        );
        assert_eq!(decode_swift_small_string(0, 0xe000_0000_0000_0000), None);
        assert_eq!(
            decode_swift_small_string(0x0a0d_0a0d, 0xe400_0000_0000_0000),
            None
        );
    }

    #[test]
    fn arm64_bitmask_immediates_decode_like_the_architecture_reference() {
        use yaxpeax_arm::armv8::a64::{Opcode, Operand};

        let decode_orr_imm = |n: u32, imms: u32, immr: u32, is_64: bool| -> Option<u64> {
            if !is_64 && n != 0 {
                return None;
            }
            let sf = u32::from(is_64) << 31;
            let word = sf | 0x3200_0000 | (n << 22) | (immr << 16) | (imms << 10) | (31 << 5);
            let inst = crate::arm64::decode_arm64_word(word.to_le_bytes())?;
            if inst.opcode != Opcode::ORR {
                return None;
            }
            match inst.operands[2] {
                Operand::Immediate(v) if !is_64 && v != 0 && v != u32::MAX => Some(u64::from(v)),
                Operand::Imm64(v) if is_64 && v != 0 && v != u64::MAX => Some(v),
                _ => None,
            }
        };

        // (N, imms, immr) -> value, per the Arm ARM `DecodeBitMasks` pseudocode.
        assert_eq!(decode_orr_imm(1, 0b000000, 0, true), Some(1));
        assert_eq!(
            decode_orr_imm(0, 0b111100, 0, true),
            Some(0x5555_5555_5555_5555)
        );
        assert_eq!(decode_orr_imm(0, 0b000111, 0, false), Some(0xff));
        assert_eq!(decode_orr_imm(1, 0b111111, 0, true), None);
        assert_eq!(decode_orr_imm(1, 0b000000, 0, false), None);
    }

    #[test]
    fn arm64_movz_movk_pairs_decode_and_calls_clobber_argument_registers() {
        fn movz(rd: u32, imm: u32, hw: u32) -> u32 {
            0xd280_0000 | (hw << 21) | (imm << 5) | rd
        }
        fn movk(rd: u32, imm: u32, hw: u32) -> u32 {
            0xf280_0000 | (hw << 21) | (imm << 5) | rd
        }
        let mut code: Vec<u32> = vec![
            // "BrandColor" in x0/x1, interleaved with an unrelated `mov x8, x19`.
            movz(0, 0x7242, 0),
            movk(0, 0x6e61, 1),
            movk(0, 0x4364, 2),
            0xaa13_03e8,
            movk(0, 0x6c6f, 3),
            movz(1, 0x726f, 0),
            movk(1, 0xea00, 3),
            0x9400_0000, // bl
            // After the call x0 holds a return value: a new discriminator word must not pair
            // with the stale "BrandCol" first word.
            movz(1, 0x6f6c, 0),
            movk(1, 0xea00, 3),
        ];
        code.push(0xd65f_03c0); // ret
        let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut out = HashSet::new();
        collect_arm64_small_string_literals(&bytes, &mut out);
        assert_eq!(
            out.into_iter().collect::<Vec<_>>(),
            vec!["BrandColor".to_string()]
        );
    }

    #[test]
    fn finalize_marks_short_names_low_confidence_only_in_swift_binaries() {
        let facets = vec![
            (
                "Assets.car::UnusedTint".to_string(),
                crate::car::AssetKind::Image,
                512,
            ),
            (
                "Assets.car::unused_winter_2022_promo".to_string(),
                crate::car::AssetKind::Image,
                4096,
            ),
        ];
        let files = vec![
            ("stale-kit.json".to_string(), 100u64),
            ("Config/stale_experiments_2022.json".to_string(), 200u64),
        ];
        let swift_facts = || {
            let mut mf = MachoDeadStripFacts {
                has_swift_code: true,
                ..Default::default()
            };
            insert_resource_literal_tokens("referenced-only", &mut mf.resource_tokens);
            mf
        };

        let audit = finalize_dead_strip_audit(vec![swift_facts()], vec![], &[], &files, &facets);
        assert_eq!(audit.unused_car_facet_count, 1);
        assert_eq!(
            audit.unused_car_facets[0].path,
            "Assets.car::unused_winter_2022_promo"
        );
        assert_eq!(audit.unused_car_facets[0].confidence, "medium");
        assert_eq!(audit.low_confidence_unused_car_facet_count, 1);
        assert_eq!(audit.low_confidence_unused_car_facet_bytes, 512);
        assert_eq!(
            audit.low_confidence_unused_car_facets[0].path,
            "Assets.car::UnusedTint"
        );
        assert_eq!(audit.low_confidence_unused_car_facets[0].confidence, "low");
        assert!(!audit.low_confidence_unused_car_facets[0].reason.is_empty());
        assert_eq!(audit.unused_resource_count, 1);
        assert_eq!(
            audit.unused_resources[0].path,
            "Config/stale_experiments_2022.json"
        );
        assert_eq!(audit.low_confidence_unused_resource_count, 1);
        assert_eq!(
            audit.low_confidence_unused_resources[0].path,
            "stale-kit.json"
        );

        // Without Swift code nothing hides in small-string immediates: everything is `medium`.
        let mut objc_only = swift_facts();
        objc_only.has_swift_code = false;
        let audit = finalize_dead_strip_audit(vec![objc_only], vec![], &[], &files, &facets);
        assert_eq!(audit.unused_car_facet_count, 2);
        assert_eq!(audit.unused_resource_count, 2);
        assert_eq!(audit.low_confidence_unused_car_facet_count, 0);
        assert_eq!(audit.low_confidence_unused_resource_count, 0);
        assert!(audit
            .unused_car_facets
            .iter()
            .all(|e| e.confidence == "medium"));
    }

    /// Real `swiftc -O` fixtures: Swift keeps string literals of up to 15 UTF-8 bytes out of
    /// `__cstring` (immediates in code, 16-byte constants in data), so the resource-token scan
    /// must decode them. Compiled once per test binary.
    #[cfg(all(target_os = "macos", feature = "oracle-tests"))]
    mod swift_small_string_literals {
        use super::*;
        use std::process::Command;
        use std::sync::OnceLock;

        const FIXTURE: &str = r#"
import SwiftUI
import Foundation

@inline(never) func loadJSON(_ name: String) -> URL? {
    Bundle.main.url(forResource: name, withExtension: "json")
}

struct Names { static let hero = "onboarding_hero" }
let catalog = ["promo-v2", "BannerImageWideLarge"]

struct Swatch: View {
    var body: some View {
        VStack {
            Color("BrandColor")
            Image("icon")
            Image("onboarding_banner_v2")
            Image("café")
            Text(Names.hero)
        }
    }
}

print(loadJSON("kit-message") as Any, catalog)
print(Swatch().body)
"#;

        struct Fixture {
            _dir: tempfile::TempDir,
            tokens: HashSet<String>,
        }

        fn fixture() -> &'static Fixture {
            static F: OnceLock<Fixture> = OnceLock::new();
            F.get_or_init(|| {
                let dir = tempfile::tempdir().unwrap();
                let src = dir.path().join("main.swift");
                let bin = dir.path().join("SmallStrings");
                std::fs::write(&src, FIXTURE).unwrap();
                let st = Command::new("/usr/bin/xcrun")
                    .args(["swiftc", "-O", "-target", "arm64-apple-macos14.0"])
                    .arg(&src)
                    .arg("-o")
                    .arg(&bin)
                    .status()
                    .expect("invoking swiftc");
                assert!(st.success(), "swiftc failed");
                let raw = std::fs::read(&bin).unwrap();
                let facts = extract_macho_dead_strip_facts(&raw).expect("Mach-O facts");
                Fixture {
                    _dir: dir,
                    tokens: facts.resource_tokens,
                }
            })
        }

        #[test]
        fn swift_small_string_resource_names_count_as_referenced() {
            let tokens = &fixture().tokens;
            // <= 8 bytes, 9..=15 bytes (immediates and 16-byte data constants), >= 16 bytes, non-ASCII.
            for facet in [
                "icon",
                "BrandColor",
                "onboarding_hero",
                "promo-v2",
                "café",
                "onboarding_banner_v2",
                "BannerImageWideLarge",
            ] {
                assert!(
                    is_car_facet_referenced(facet, tokens),
                    "{facet} should be referenced by the swiftc -O fixture"
                );
            }
            assert!(is_resource_referenced(
                "FixtureKit_FixtureKit.bundle/kit-message.json",
                tokens
            ));
        }

        #[test]
        fn swift_small_string_decoding_does_not_mark_absent_short_names() {
            let tokens = &fixture().tokens;
            for facet in ["UnusedTint", "zzq", "onboarding_her"] {
                assert!(
                    !is_car_facet_referenced(facet, tokens),
                    "{facet} is not in the fixture and must stay unreferenced"
                );
            }
            assert!(!is_resource_referenced("stale-kit.json", tokens));
        }
    }
}
