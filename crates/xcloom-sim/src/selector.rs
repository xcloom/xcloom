//! Element selectors for `sim tap`, `sim type`, `sim assert` and flows: parsing, matching, and
//! choosing one element.
//!
//! Forms:
//! - `x,y`: a point; no tree needed.
//! - `@e3` / `e3` (a ref from the last `sim tree` / `sim snapshot`): exactly that element. Refs
//!   are never filtered; before a tap the element is checked for cover
//!   ([`crate::occlusion::check_cached_element`]).
//! - `id:login.submit`: elements whose accessibility identifier is exactly that.
//! - `label:Sign In`, `label~:Sign`: exact / substring label.
//! - `text:Total`, `text~:Tot`: exact / substring label or value.
//! - `type:TextField`: elements of that role.
//! - `focused` / `[focused]`, `selected` / `[selected]`.
//! - a bare word (`login.submit`): elements whose identifier or label is exactly that word, both
//!   at once, so a word that is one element's identifier and another's label matches both.
//!
//! Quoted values (`label:"Order #12"`) and `\#` / `\@` escapes keep `#` and `@` literal. `#N`
//! picks the N-th usable match; `@dx,dy` taps at that offset from the element's top-left corner.
//!
//! Choosing: matches whose frame lies entirely off screen, and matches the occlusion scan found
//! covered (behind a sheet, alert, dialog or other view), are dropped. The rest are ordered
//! controls first (buttons, fields, cells, ...), then tree order. When exactly one remaining
//! match is a control, or exactly one remains, it is the target. When more remain without `#N`
//! (or `first`), resolution fails with `ambiguous_selector` and lists them; when every match was
//! dropped as covered, it fails with `occluded`.

use crate::occlusion::OcclusionScan;
use crate::tree::{clean_role, is_sane_ax_frame, ParsedAxTree, UiElementNode, UiTreeSnapshot};
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// How a selector picks among several usable matches.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOptions {
    /// Take the first usable match instead of failing with `ambiguous_selector` (the same as
    /// `#1`).
    #[serde(default)]
    pub first: bool,
}

/// What a selector names.
#[derive(Debug, Clone, PartialEq)]
enum Target {
    Point(f64, f64),
    Ref(String),
    Focused,
    Selected,
    Match { by: MatchBy, value: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchBy {
    Label,
    LabelContains,
    Text,
    TextContains,
    Type,
    Id,
    /// Identifier or label.
    Bare,
}

/// A parsed selector.
#[derive(Debug, Clone, PartialEq)]
struct Selector {
    target: Target,
    /// `#N` (1-based), when given.
    nth: Option<usize>,
    offset: Option<(f64, f64)>,
}

fn split_selector_prefix(s: &str) -> (Option<MatchBy>, &str) {
    for (prefix, by) in [
        ("label~:", MatchBy::LabelContains),
        ("label:", MatchBy::Label),
        ("text~:", MatchBy::TextContains),
        ("text:", MatchBy::Text),
        ("type:", MatchBy::Type),
        ("id:", MatchBy::Id),
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return (Some(by), rest);
        }
    }
    (None, s)
}

fn parse_offset_suffix(s: &str) -> Option<(f64, f64)> {
    let (dxs, dys) = s.split_once(',')?;
    let dx = dxs.parse::<f64>().ok()?;
    let dy = dys.parse::<f64>().ok()?;
    (dx.is_finite() && dy.is_finite()).then_some((dx, dy))
}

fn unescape(raw: &str, escapable: &[char]) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some(next) if escapable.contains(&next) => out.push(next),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// `#N` and `@dx,dy` after a selector value, each when given.
type Suffixes = (Option<usize>, Option<(f64, f64)>);

fn parse_quoted_tail_suffixes(tail: &str, selector: &str) -> Result<Suffixes> {
    if tail.is_empty() {
        return Ok((None, None));
    }
    let (before_at, offset_xy) = if let Some((lhs, rhs)) = tail.split_once('@') {
        let off = parse_offset_suffix(rhs).ok_or_else(|| {
            anyhow::anyhow!(
                "malformed offset suffix in quoted selector '{selector}': expected '@dx,dy', got '@{rhs}'"
            )
        })?;
        (lhs, Some(off))
    } else {
        (tail, None)
    };
    if before_at.is_empty() {
        return Ok((None, offset_xy));
    }
    let Some(nth_str) = before_at.strip_prefix('#') else {
        bail!(
            "malformed suffix '{before_at}' after closing quote in selector '{selector}' (expected optional '#N' and/or '@dx,dy')"
        );
    };
    let n = nth_str.parse::<usize>().map_err(|_| {
        anyhow::anyhow!(
            "malformed ordinal suffix '#{nth_str}' in quoted selector '{selector}': expected positive integer"
        )
    })?;
    Ok((Some(n.max(1)), offset_xy))
}

/// `(value, nth, offset)` of a quoted value, or `None` when `rest` does not start with a quote.
type QuotedValue = (String, Option<usize>, Option<(f64, f64)>);

fn parse_quoted_value(rest: &str, selector: &str) -> Result<Option<QuotedValue>> {
    if !rest.starts_with('"') {
        return Ok(None);
    }
    let mut escaped = false;
    let mut close_idx = None;
    for (idx, ch) in rest.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            close_idx = Some(idx);
            break;
        }
    }
    let Some(end) = close_idx else {
        bail!("malformed quoted selector '{selector}': unterminated double quote");
    };
    let (nth, offset) = parse_quoted_tail_suffixes(&rest[end + 1..], selector)?;
    Ok(Some((
        unescape(&rest[1..end], &['"', '\\', '#', '@']),
        nth,
        offset,
    )))
}

fn rfind_unescaped(s: &str, needle: char, min_idx: usize) -> Option<usize> {
    let mut escaped = false;
    let mut last = None;
    for (idx, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == needle && idx >= min_idx {
            last = Some(idx);
        }
    }
    last
}

fn is_ref_token(s: &str) -> bool {
    let r = s.strip_prefix('@').unwrap_or(s);
    r.starts_with('e') && r.len() > 1 && r[1..].chars().all(|c| c.is_ascii_digit())
}

/// `x,y` in points when `selector` is a bare coordinate pair rather than an element selector.
pub fn parse_coordinate_selector(selector: &str) -> Option<(f64, f64)> {
    let (xs, ys) = selector.trim().split_once(',')?;
    let x = xs.trim().parse::<f64>().ok()?;
    let y = ys.trim().parse::<f64>().ok()?;
    (x.is_finite() && y.is_finite()).then_some((x, y))
}

/// Returns `true` when `selector` addresses a snapshot-scoped element ref (`@e3` / `e3`,
/// optionally followed by an `@dx,dy` offset suffix such as `@e3@10,12`).
pub fn is_ref_selector(selector: &str) -> bool {
    matches!(parse(selector).map(|s| s.target), Ok(Target::Ref(_)))
}

fn parse(selector: &str) -> Result<Selector> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        bail!("selector cannot be empty");
    }
    if let Some((x, y)) = parse_coordinate_selector(trimmed) {
        return Ok(Selector {
            target: Target::Point(x, y),
            nth: None,
            offset: None,
        });
    }
    let (by, rest) = split_selector_prefix(trimmed);
    if let Some((value, nth, offset)) = parse_quoted_value(rest, trimmed)? {
        return Ok(Selector {
            target: Target::Match {
                by: by.unwrap_or(MatchBy::Bare),
                value,
            },
            nth,
            offset,
        });
    }
    // Optional trailing unescaped `@dx,dy` offset (a leading `@e3` is a ref, not an offset).
    let (core, offset) = match rfind_unescaped(rest, '@', 1) {
        Some(at) => match parse_offset_suffix(&rest[at + 1..]) {
            Some(off) => (&rest[..at], Some(off)),
            None => (rest, None),
        },
        None => (rest, None),
    };
    if by.is_none() && is_ref_token(core) {
        return Ok(Selector {
            target: Target::Ref(core.strip_prefix('@').unwrap_or(core).to_string()),
            nth: None,
            offset,
        });
    }
    // Optional trailing unescaped `#N` 1-based ordinal suffix.
    let (raw, nth) = match rfind_unescaped(core, '#', 1) {
        Some(h) => match core[h + 1..].parse::<usize>() {
            Ok(n) => (&core[..h], Some(n.max(1))),
            Err(_) => (core, None),
        },
        None => (core, None),
    };
    let value = unescape(raw, &['#', '@', '\\']);
    let target = match (by, value.as_str()) {
        (None, "focused" | "[focused]") => Target::Focused,
        (None, "selected" | "[selected]") => Target::Selected,
        (by, _) => Target::Match {
            by: by.unwrap_or(MatchBy::Bare),
            value,
        },
    };
    Ok(Selector {
        target,
        nth,
        offset,
    })
}

fn matches_value(by: MatchBy, value: &str, n: &UiElementNode) -> bool {
    match by {
        MatchBy::Label => n.label == value,
        MatchBy::LabelContains => n.label.contains(value),
        MatchBy::Text => n.label == value || n.value == value,
        MatchBy::TextContains => n.label.contains(value) || n.value.contains(value),
        MatchBy::Type => n.role.eq_ignore_ascii_case(&clean_role(value)),
        MatchBy::Id => n.identifier == value,
        MatchBy::Bare => n.identifier == value || n.label == value,
    }
}

/// Snapshot indices of every element `selector` matches, before any filtering. `None` for a
/// point or a ref.
fn match_indices(sel: &Selector, snap: &UiTreeSnapshot) -> Option<Vec<usize>> {
    let pick = |f: &dyn Fn(&UiElementNode) -> bool| {
        snap.elements
            .iter()
            .enumerate()
            .filter(|(_, n)| f(n))
            .map(|(i, _)| i)
            .collect()
    };
    match &sel.target {
        Target::Point(..) | Target::Ref(_) => None,
        Target::Focused => Some(pick(&|n| n.focused)),
        Target::Selected => Some(pick(&|n| n.selected)),
        Target::Match { by, value } => Some(pick(&|n| matches_value(*by, value, n))),
    }
}

/// Snapshot indices of the on-screen elements `selector` matches (the ones whose cover is worth
/// checking). Empty for points, refs and malformed selectors.
pub fn on_screen_match_indices(selector: &str, snap: &UiTreeSnapshot) -> Vec<usize> {
    let Ok(sel) = parse(selector) else {
        return Vec::new();
    };
    match_indices(&sel, snap)
        .unwrap_or_default()
        .into_iter()
        .filter(|&i| on_screen(&snap.elements[i], snap))
        .collect()
}

/// The first element of `snap` that `selector` matches, in tree order, covered or not (what
/// waiting for a selector to appear looks for). `None` for points and malformed selectors.
pub fn first_match(selector: &str, snap: &UiTreeSnapshot) -> Option<UiElementNode> {
    let sel = parse(selector).ok()?;
    match &sel.target {
        Target::Point(..) => None,
        Target::Ref(r) => snap.elements.iter().find(|n| &n.ref_id == r).cloned(),
        _ => match_indices(&sel, snap)?
            .first()
            .map(|&i| snap.elements[i].clone()),
    }
}

/// Whether `selector` matches any element of `snap`, covered or not (`sim assert --not-exists`).
pub fn matches_any(selector: &str, snap: Option<&UiTreeSnapshot>) -> Result<bool> {
    let sel = parse(selector)?;
    match (&sel.target, snap) {
        (Target::Point(..), _) => Ok(true),
        (Target::Ref(r), Some(s)) => Ok(s.elements.iter().any(|n| &n.ref_id == r)),
        (_, None) => Ok(false),
        (_, Some(s)) => Ok(match_indices(&sel, s).is_some_and(|m| !m.is_empty())),
    }
}

/// `true` when some part of the element's frame lies on screen. Accessibility frames are not
/// clipped by scroll views, so a row scrolled below the fold still has a frame past the viewport.
/// Without a known viewport every element counts.
pub fn on_screen(node: &UiElementNode, snap: &UiTreeSnapshot) -> bool {
    frame_on_screen(node, snap.viewport_width, snap.viewport_height)
}

/// [`on_screen`] for a viewport of `vw` x `vh` points.
pub fn frame_on_screen(node: &UiElementNode, vw: f64, vh: f64) -> bool {
    if vw <= 1.0 || vh <= 1.0 {
        return true;
    }
    is_sane_ax_frame(node.x, node.y, node.width, node.height)
        && node.x + node.width > 0.0
        && node.x < vw
        && node.y + node.height > 0.0
        && node.y < vh
}

/// One element a selector matched, as error messages and JSON list it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Candidate {
    pub ref_id: String,
    pub role: String,
    pub label: String,
    pub identifier: String,
    /// `[x, y, width, height]` in points.
    pub frame: [f64; 4],
}

impl Candidate {
    fn of(n: &UiElementNode) -> Self {
        Self {
            ref_id: n.ref_id.clone(),
            role: n.role.clone(),
            label: n.label.clone(),
            identifier: n.identifier.clone(),
            frame: [n.x, n.y, n.width, n.height],
        }
    }

    /// `@e2 Button "Continue" id="main.continue.a" (145,76 93x34)`.
    pub fn line(&self) -> String {
        let mut s = format!("@{} {}", self.ref_id, self.role);
        if !self.label.is_empty() {
            s.push_str(&format!(" {:?}", self.label));
        }
        if !self.identifier.is_empty() {
            s.push_str(&format!(" id={:?}", self.identifier));
        }
        let [x, y, w, h] = self.frame;
        s.push_str(&format!(" ({x:.0},{y:.0} {w:.0}x{h:.0})"));
        s
    }
}

/// The element and point a selector resolved to.
#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub point: (f64, f64),
    /// `None` for a point selector.
    pub node: Option<UiElementNode>,
    /// Set when the target's cover could not be checked; the text says why.
    pub unchecked: Option<String>,
}

impl Resolved {
    /// `@e3 Button "Sign In" (191,240)` or `(191,240)`.
    pub fn describe(&self) -> String {
        let (x, y) = self.point;
        let mut s = match &self.node {
            Some(m) if !m.label.is_empty() => {
                format!("@{} {} {:?} ({x:.0},{y:.0})", m.ref_id, m.role, m.label)
            }
            Some(m) => format!("@{} {} ({x:.0},{y:.0})", m.ref_id, m.role),
            None => format!("({x:.0},{y:.0})"),
        };
        if let Some(why) = &self.unchecked {
            s.push_str(&format!(" [cover not checked: {why}]"));
        }
        s
    }
}

fn point_of(node: &UiElementNode, offset: Option<(f64, f64)>) -> (f64, f64) {
    match offset {
        Some((dx, dy)) => (node.x + dx, node.y + dy),
        None => node.center_point(),
    }
}

/// Why a match was dropped.
enum Dropped {
    OffScreen,
    Covered(String),
}

fn dropped_line(n: &UiElementNode, why: &Dropped) -> String {
    match why {
        Dropped::OffScreen => format!(
            "{} lies outside the screen at ({:.0},{:.0} {:.0}x{:.0}); scroll it into view first",
            n.concise_tag(),
            n.x,
            n.y,
            n.width,
            n.height
        ),
        Dropped::Covered(by) => format!(
            "{} is covered by {by} (a sheet, alert or other view above it); dismiss it first",
            n.concise_tag()
        ),
    }
}

/// Resolve `selector` against `snap`. With `scan`, matches it found covered are dropped and
/// matches it could not check carry that note.
pub fn resolve(
    selector: &str,
    snap: Option<&UiTreeSnapshot>,
    scan: Option<&OcclusionScan>,
    opts: SelectOptions,
) -> Result<Resolved> {
    let sel = parse(selector)?;
    if let Target::Point(x, y) = sel.target {
        return Ok(Resolved {
            point: (x, y),
            node: None,
            unchecked: None,
        });
    }
    let snap =
        snap.ok_or_else(|| anyhow::anyhow!("UI tree required to resolve selector '{selector}'"))?;
    let unchecked = |n: &UiElementNode| {
        scan.and_then(|s| s.unchecked_reason(&n.ref_id))
            .map(String::from)
    };
    if let Target::Ref(r) = &sel.target {
        let Some(node) = snap.elements.iter().find(|n| &n.ref_id == r) else {
            bail!(
                "ref '{r}' not found in UI snapshot ({} elements)",
                snap.element_count
            );
        };
        return Ok(Resolved {
            point: point_of(node, sel.offset),
            node: Some(node.clone()),
            unchecked: None,
        });
    }
    let all = match_indices(&sel, snap).unwrap_or_default();
    let mut kept: Vec<&UiElementNode> = Vec::new();
    let mut dropped: Vec<(&UiElementNode, Dropped)> = Vec::new();
    for &i in &all {
        let n = &snap.elements[i];
        if !on_screen(n, snap) {
            dropped.push((n, Dropped::OffScreen));
        } else if let Some(by) = scan.and_then(|s| s.covered_by(&n.ref_id)) {
            dropped.push((n, Dropped::Covered(by.to_string())));
        } else {
            kept.push(n);
        }
    }
    // Controls first, then tree order (a stable sort keeps tree order within each group).
    kept.sort_by_key(|n| !n.is_interactive_control());

    let chosen = match (sel.nth, kept.len()) {
        (_, 0) => return Err(no_usable_match(selector, all.len(), &dropped)),
        (Some(n), len) if n > len => bail!(
            "selector '{selector}' matched {len} usable element(s), needed #{n}:\n{}",
            numbered(&kept)
        ),
        (Some(n), _) => kept[n - 1],
        (None, _) if opts.first => kept[0],
        (None, 1) => kept[0],
        (None, _) => {
            let controls = kept.iter().filter(|n| n.is_interactive_control()).count();
            if controls == 1 {
                kept[0]
            } else {
                return Err(ambiguous(selector, &kept, &dropped));
            }
        }
    };
    Ok(Resolved {
        point: point_of(chosen, sel.offset),
        node: Some(chosen.clone()),
        unchecked: unchecked(chosen),
    })
}

fn numbered(kept: &[&UiElementNode]) -> String {
    kept.iter()
        .enumerate()
        .map(|(i, n)| format!("  #{} {}", i + 1, Candidate::of(n).line()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn ambiguous(
    selector: &str,
    kept: &[&UiElementNode],
    dropped: &[(&UiElementNode, Dropped)],
) -> anyhow::Error {
    let mut msg = format!(
        "selector '{selector}' matches {} elements; add #N (counted in this order) or use --first:\n{}",
        kept.len(),
        numbered(kept)
    );
    if !dropped.is_empty() {
        msg.push_str("\nnot counted:");
        for (n, why) in dropped {
            msg.push_str(&format!("\n  {}", dropped_line(n, why)));
        }
    }
    crate::error::SimError::err("ambiguous_selector", msg)
}

fn no_usable_match(
    selector: &str,
    total: usize,
    dropped: &[(&UiElementNode, Dropped)],
) -> anyhow::Error {
    if total == 0 {
        return anyhow::anyhow!("selector '{selector}' matched 0 element(s)");
    }
    let lines: Vec<String> = dropped
        .iter()
        .map(|(n, why)| dropped_line(n, why))
        .collect();
    let msg = if lines.len() == 1 {
        lines[0].clone()
    } else {
        format!(
            "selector '{selector}' matched {total} element(s), none usable:\n  {}",
            lines.join("\n  ")
        )
    };
    if dropped
        .iter()
        .any(|(_, why)| matches!(why, Dropped::Covered(_)))
    {
        crate::error::SimError::err("occluded", msg)
    } else {
        anyhow::anyhow!(msg)
    }
}

/// The tree a selector action (`tap`, `type`) resolves against.
pub enum ActionTree {
    /// A tree captured for this action (element selectors).
    Live(ParsedAxTree),
    /// The cached tree an `@eN` ref belongs to.
    Cached(UiTreeSnapshot),
}

impl ActionTree {
    /// The snapshot the tree holds.
    pub fn into_snapshot(self) -> UiTreeSnapshot {
        match self {
            Self::Live(p) => p.snapshot,
            Self::Cached(s) => s,
        }
    }
}

/// Resolve the target of a tap or type. `hit` is the accessibility hit test at a UI point of
/// the action's display; `fresh` captures the tree as it is now (used only when an `@eN` target
/// is not found at its own centre). The matches of an element selector are each checked with a
/// hit test ([`crate::occlusion::scan_elements`]) before one is chosen; an `@eN` target is
/// checked with [`crate::occlusion::check_cached_element`]. A covered target fails with
/// `occluded`, and nothing is sent.
pub fn resolve_action_target<H, F>(
    selector: &str,
    tree: &ActionTree,
    opts: SelectOptions,
    hit: H,
    fresh: F,
) -> Result<Resolved>
where
    H: Fn(f64, f64) -> Result<serde_json::Value> + Sync,
    F: FnOnce() -> Result<ParsedAxTree>,
{
    let snap = match tree {
        ActionTree::Live(p) => &p.snapshot,
        ActionTree::Cached(s) => s,
    };
    let resolved = match tree {
        ActionTree::Live(parsed) => {
            if is_ref_selector(selector) {
                let r = resolve(selector, Some(snap), None, opts)?;
                let Some(node) = &r.node else {
                    return Ok(r);
                };
                let idx: Vec<usize> = snap
                    .elements
                    .iter()
                    .position(|e| e.ref_id == node.ref_id)
                    .into_iter()
                    .collect();
                let scan = crate::occlusion::scan_elements(parsed, &idx, &hit);
                if let Some(by) = scan.covered_by(&node.ref_id) {
                    return Err(ref_occluded(node, by));
                }
                return Ok(Resolved {
                    unchecked: scan.unchecked_reason(&node.ref_id).map(String::from),
                    ..r
                });
            }
            let idx = on_screen_match_indices(selector, &parsed.snapshot);
            let scan = crate::occlusion::scan_elements(parsed, &idx, &hit);
            resolve(selector, Some(snap), Some(&scan), opts)?
        }
        ActionTree::Cached(_) => {
            let mut r = resolve(selector, Some(snap), None, opts)?;
            if let (Some(node), true) = (&r.node, is_ref_selector(selector)) {
                let (x, y) = r.point;
                let h = hit(x, y);
                if crate::occlusion::hit_shows_element(node, &h) {
                    return Ok(r);
                }
                let fresh = fresh();
                match crate::occlusion::check_cached_element(node, &h, fresh.as_ref()) {
                    crate::occlusion::CachedCheck::Clear => {}
                    crate::occlusion::CachedCheck::Covered(by) => {
                        return Err(ref_occluded(node, &by))
                    }
                    crate::occlusion::CachedCheck::Unchecked(why) => r.unchecked = Some(why),
                }
            }
            r
        }
    };
    Ok(resolved)
}

/// The `occluded` error for an `@eN` target covered by `by`.
pub fn ref_occluded(node: &UiElementNode, by: &str) -> anyhow::Error {
    crate::error::SimError::err(
        "occluded",
        format!(
            "not sending: {} is covered by {by}; dismiss what covers it, or run `xcloom sim tree` again",
            Candidate::of(node).line()
        ),
    )
}

/// Resolve `selector` against a snapshot alone (no occlusion data), failing on ambiguity.
pub fn resolve_selector_point(
    selector: &str,
    snap: Option<&UiTreeSnapshot>,
) -> Result<((f64, f64), Option<UiElementNode>)> {
    let r = resolve(selector, snap, None, SelectOptions::default())?;
    Ok((r.point, r.node))
}

#[cfg(test)]
#[path = "selector_tests.rs"]
mod tests;
