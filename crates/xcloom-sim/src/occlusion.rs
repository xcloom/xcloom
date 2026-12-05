//! Which elements of a simulator accessibility tree something else covers.
//!
//! Three kinds of cover are recognised, each from what the simulator's accessibility output
//! actually shows (observed on iOS 27.3, iPhone Duo, SwiftUI fixture `tests/fixtures/select-probe`):
//!
//! 1. A later presentation layer. When the tree has windows and layers (the children of the
//!    `Application` node are windows, each window's children are its presentation layers, later
//!    layers drawn on top), elements outside the frontmost layer whose centre lies under a node of
//!    a later layer get a hit test at their centre. They count as covered when the hit test returns
//!    a node whose frame contains that centre and that belongs to a later layer (or to another
//!    process, such as a system alert). A hit on a node whose frame misses the point is not a
//!    cover: SpringBoard's hit test can return the neighbouring icon of the same page.
//! 2. A modal dismiss region in the same layer. A presented sheet, popover or confirmation dialog
//!    puts a `Group` with identifier `PopoverDismissRegion` (label "dismiss popup") in front of
//!    the presenting screen. Its frame is the screen tripled around itself (`-466,-678 1398x2034`
//!    on the 466x678 pt cover display, `-951,-669 2853x2007` on the inner display) and the in-app
//!    inspector reports it as `UIDimmingView`. The tree lists it before the presented content and
//!    after the presenting screen (inspector order: screen views, dimming view, sheet views), and
//!    hit tests at the presenting screen's buttons return it. So elements that precede the region
//!    in document order, other than its ancestors, are covered by it.
//! 3. A modal container the tree does not list. With a confirmation dialog or a view marked
//!    `.accessibilityAddTraits(.isModal)` the tree only lists the modal content, while a hit test
//!    at a button behind it returns a full-screen `Group` (`PopoverDismissRegion`, or the modal
//!    view's own container with its identifier) that is absent from the tree. A hit node that the
//!    tree does not list, whose frame holds the element's whole frame, is a cover.
//!
//! What is not detected, and is reported as not checked where it shows up: a hit test that
//! returns nothing (it does at blank points too), an unrelated node of the same layer, and
//! elements merged from the in-app inspector that have no place in the accessibility tree.
//! Overlays drawn in the same window without an accessibility container (a `ZStack` card over the
//! screen) are invisible to both the tree and hit tests: the hit test returns the button under
//! the card although a real touch lands on the card, so nothing here can see them.

use crate::tree::{clean_role, ParsedAxTree, UiElementNode, UiTreeSnapshot};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// `(x, y, width, height)` in points.
type Frame = (f64, f64, f64, f64);

/// Hit tests run at most this many at once.
const MAX_PARALLEL_HIT_TESTS: usize = 8;

/// Identifier of the region UIKit puts in front of the screen that presents a sheet, popover or
/// confirmation dialog (see the module docs).
pub const DISMISS_REGION_ID: &str = "PopoverDismissRegion";

/// One element whose centre another view covers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiOcclusion {
    pub ref_id: String,
    /// The node that covers the element.
    pub covered_by: String,
}

/// One element whose cover could not be decided.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiUnchecked {
    pub ref_id: String,
    pub reason: String,
}

/// Result of [`scan_occlusion`].
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OcclusionScan {
    /// `checked` (covers were looked for), `single_layer` (one layer and no modal region,
    /// nothing to test) or `unavailable` (see `reason`).
    pub status: String,
    pub hit_tests: usize,
    pub covered: Vec<UiOcclusion>,
    /// Elements that were looked at but could not be decided. They are not reported as
    /// uncovered.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<UiUnchecked>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl OcclusionScan {
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            status: "unavailable".into(),
            reason: Some(reason.into()),
            ..Default::default()
        }
    }

    /// What covers element `ref_id`, when it is covered.
    pub fn covered_by(&self, ref_id: &str) -> Option<&str> {
        self.covered
            .iter()
            .find(|c| c.ref_id == ref_id)
            .map(|c| c.covered_by.as_str())
    }

    /// Why the cover of `ref_id` could not be decided, when it could not.
    pub fn unchecked_reason(&self, ref_id: &str) -> Option<&str> {
        if self.covered_by(ref_id).is_some() {
            return None;
        }
        self.unchecked
            .iter()
            .find(|c| c.ref_id == ref_id)
            .map(|c| c.reason.as_str())
            .or_else(|| (self.status == "unavailable").then_some("occlusion was not checked"))
    }

    /// Add the findings of `other`, a scan of more elements of the same tree.
    pub fn absorb(&mut self, other: OcclusionScan) {
        for c in other.covered {
            if self.covered_by(&c.ref_id).is_none() {
                self.unchecked.retain(|u| u.ref_id != c.ref_id);
                self.covered.push(c);
            }
        }
        for u in other.unchecked {
            if self.covered_by(&u.ref_id).is_none()
                && !self.unchecked.iter().any(|x| x.ref_id == u.ref_id)
            {
                self.unchecked.push(u);
            }
        }
        self.hit_tests += other.hit_tests;
        if other.hit_tests > 0 || self.status.is_empty() {
            self.status = "checked".into();
        }
        if self.reason.is_none() {
            self.reason = other.reason;
        }
        sort_by_ref(&mut self.covered, |c| &c.ref_id);
        sort_by_ref(&mut self.unchecked, |c| &c.ref_id);
    }
}

fn ref_number(r: &str) -> usize {
    r.trim_start_matches('e').parse().unwrap_or(usize::MAX)
}

fn sort_by_ref<T>(v: &mut [T], key: impl Fn(&T) -> &str) {
    v.sort_by_key(|x| ref_number(key(x)));
}

/// A raw hierarchy node with its child-index path.
struct RawNode<'a> {
    path: Vec<usize>,
    node: &'a Map<String, Value>,
}

fn collect_raw_nodes<'a>(val: &'a Value, path: &mut Vec<usize>, out: &mut Vec<RawNode<'a>>) {
    if path.len() > 66 {
        return;
    }
    if let Some(arr) = val.as_array() {
        for (i, item) in arr.iter().enumerate() {
            path.push(i);
            collect_raw_nodes(item, path, out);
            path.pop();
        }
        return;
    }
    let Some(obj) = val.as_object() else {
        return;
    };
    out.push(RawNode {
        path: path.clone(),
        node: obj,
    });
    if let Some(children) = obj.get("children") {
        collect_raw_nodes(children, path, out);
    }
}

fn frame_of(obj: &Map<String, Value>) -> Option<Frame> {
    let f = obj.get("frame")?;
    Some((
        f.get("x")?.as_f64()?,
        f.get("y")?.as_f64()?,
        f.get("width")?.as_f64()?,
        f.get("height")?.as_f64()?,
    ))
}

fn contains_point((x, y, w, h): Frame, (px, py): (f64, f64)) -> bool {
    w > 0.5 && h > 0.5 && px >= x && px <= x + w && py >= y && py <= y + h
}

fn contains_frame(outer: Frame, inner: Frame) -> bool {
    const TOL: f64 = 0.5;
    outer.0 <= inner.0 + TOL
        && outer.1 <= inner.1 + TOL
        && outer.0 + outer.2 + TOL >= inner.0 + inner.2
        && outer.1 + outer.3 + TOL >= inner.1 + inner.3
}

fn same_frame(a: Frame, b: Frame) -> bool {
    (a.0 - b.0).abs() <= 0.5
        && (a.1 - b.1).abs() <= 0.5
        && (a.2 - b.2).abs() <= 0.5
        && (a.3 - b.3).abs() <= 0.5
}

fn element_frame(el: &UiElementNode) -> Frame {
    (el.x, el.y, el.width, el.height)
}

fn str_field<'a>(obj: &'a Map<String, Value>, key: &str) -> &'a str {
    obj.get(key).and_then(Value::as_str).unwrap_or("")
}

/// `Button label="Close" (20,82 58x36)` for a raw node.
fn describe_raw(obj: &Map<String, Value>) -> String {
    let mut s = str_field(obj, "type").to_string();
    if s.is_empty() {
        s = "Element".into();
    }
    let ident = str_field(obj, "AXUniqueId");
    if !ident.is_empty() {
        s.push_str(&format!(" id={ident:?}"));
    }
    let label = str_field(obj, "AXLabel");
    if !label.is_empty() {
        s.push_str(&format!(" label={label:?}"));
    }
    if let Some((x, y, w, h)) = frame_of(obj) {
        s.push_str(&format!(" ({x:.0},{y:.0} {w:.0}x{h:.0})"));
    }
    s
}

fn is_related(a: &[usize], b: &[usize]) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Length of the path prefix that names a presentation layer: root element, window, layer.
fn layer_key_len(raw: &Value) -> usize {
    if raw.is_array() {
        3
    } else {
        2
    }
}

/// `true` when `obj` is the dismiss region in front of a presenting screen (module docs, 2).
fn is_dismiss_region(obj: &Map<String, Value>) -> bool {
    str_field(obj, "AXUniqueId") == DISMISS_REGION_ID
}

/// Equal strings, or one of them empty: a snapshot merged with the in-app inspector can carry a
/// label or identifier the accessibility node lacks.
fn compatible(a: &str, b: &str) -> bool {
    a.is_empty() || b.is_empty() || a == b
}

/// Whether the hit-test node `hit` is element `el` itself (same role and frame, compatible
/// label and identifier).
fn hit_is_element(hit: &Map<String, Value>, el: &UiElementNode) -> bool {
    clean_role(str_field(hit, "type")) == el.role
        && compatible(str_field(hit, "AXLabel").trim(), &el.label)
        && compatible(str_field(hit, "AXUniqueId").trim(), &el.identifier)
        && frame_of(hit).is_some_and(|f| same_frame(f, element_frame(el)))
}

/// The same element in two snapshots.
fn same_element(a: &UiElementNode, b: &UiElementNode) -> bool {
    a.role == b.role
        && compatible(&a.label, &b.label)
        && compatible(&a.identifier, &b.identifier)
        && same_frame(element_frame(a), element_frame(b))
}

/// A node that covers an element.
struct Cover {
    description: String,
    frame: Frame,
    /// Raw path of the covering node; `None` for another process or a node the tree does not
    /// list.
    path: Option<Vec<usize>>,
    /// Whether the cover also covers the other pending elements of earlier layers inside its
    /// frame (later layers and other processes do; a modal region or unlisted container is
    /// confirmed per element).
    spreads: bool,
}

/// What a hit test at an element's centre says about it.
enum Verdict {
    Clear,
    Covered(Cover),
    Unchecked(String),
}

/// The tree facts every check needs.
struct Scene<'a> {
    parsed: &'a ParsedAxTree,
    nodes: Vec<RawNode<'a>>,
    app_pid: Option<i64>,
    key_len: usize,
    truncated: bool,
    /// Raw path, frame and description of the frontmost dismiss region.
    region: Option<(Vec<usize>, Frame, String)>,
}

impl<'a> Scene<'a> {
    fn new(parsed: &'a ParsedAxTree) -> Self {
        let mut nodes = Vec::new();
        collect_raw_nodes(&parsed.raw, &mut Vec::new(), &mut nodes);
        let app_pid = nodes
            .first()
            .and_then(|n| n.node.get("pid"))
            .and_then(Value::as_i64);
        let truncated = nodes
            .iter()
            .any(|n| n.node.get("truncated").and_then(Value::as_bool) == Some(true));
        let region = nodes
            .iter()
            .rev()
            .find(|n| is_dismiss_region(n.node))
            .and_then(|n| Some((n.path.clone(), frame_of(n.node)?, describe_raw(n.node))));
        Self {
            parsed,
            nodes,
            app_pid,
            key_len: layer_key_len(&parsed.raw),
            truncated,
            region,
        }
    }

    fn snapshot(&self) -> &UiTreeSnapshot {
        &self.parsed.snapshot
    }

    /// Raw path of element `i`; `None` for elements merged from the in-app inspector.
    fn path(&self, i: usize) -> Option<&[usize]> {
        self.parsed
            .paths
            .get(i)
            .map(Vec::as_slice)
            .filter(|p| !p.is_empty())
    }

    fn layer_of<'p>(&self, path: &'p [usize]) -> Option<&'p [usize]> {
        (path.len() >= self.key_len).then(|| &path[..self.key_len])
    }

    /// Whether element `i` lies behind the dismiss region (module docs, 2), and what it is.
    fn behind_region(&self, i: usize) -> Option<&str> {
        let (rpath, rframe, desc) = self.region.as_ref()?;
        let path = self.path(i)?;
        let before = path < rpath.as_slice() && !rpath.starts_with(path);
        (before && contains_point(*rframe, self.snapshot().elements[i].center_point()))
            .then_some(desc.as_str())
    }

    fn describe_path(&self, path: &[usize], fallback: &Map<String, Value>) -> String {
        self.parsed
            .paths
            .iter()
            .position(|p| p == path)
            .and_then(|i| self.snapshot().elements.get(i))
            .map(UiElementNode::concise_tag)
            .unwrap_or_else(|| describe_raw(fallback))
    }

    /// Decide what `hit`, the hit-test result at the centre of element `i`, says.
    fn classify(&self, i: usize, hit: &Value) -> Verdict {
        let el = &self.snapshot().elements[i];
        let point = el.center_point();
        let Some(hit_obj) = hit
            .as_array()
            .and_then(|a| a.first())
            .unwrap_or(hit)
            .as_object()
        else {
            return Verdict::Unchecked("the hit test returned no element".into());
        };
        let Some(hit_frame) = frame_of(hit_obj) else {
            return Verdict::Unchecked("the hit test returned an element without a frame".into());
        };
        if !contains_point(hit_frame, point) {
            return Verdict::Clear;
        }
        let hit_pid = hit_obj.get("pid").and_then(Value::as_i64);
        if let (Some(hp), Some(ap)) = (hit_pid, self.app_pid)
            && hp != ap
        {
            return Verdict::Covered(Cover {
                description: format!("{} (system UI)", describe_raw(hit_obj)),
                frame: hit_frame,
                path: None,
                spreads: true,
            });
        }
        if hit_is_element(hit_obj, el) {
            return Verdict::Clear;
        }
        let same = |n: &RawNode<'_>| {
            str_field(n.node, "type") == str_field(hit_obj, "type")
                && str_field(n.node, "AXLabel") == str_field(hit_obj, "AXLabel")
                && frame_of(n.node).is_some_and(|f| same_frame(f, hit_frame))
        };
        let matches: Vec<&RawNode<'_>> = self.nodes.iter().filter(|n| same(n)).collect();
        if let Some(path) = self.path(i) {
            if matches.iter().any(|m| is_related(&m.path, path)) {
                return Verdict::Clear;
            }
            if let Some(element_layer) = self.layer_of(path)
                && let Some(m) = matches
                    .iter()
                    .find(|m| self.layer_of(&m.path).is_some_and(|l| l > element_layer))
            {
                return Verdict::Covered(Cover {
                    description: self.describe_path(&m.path, m.node),
                    frame: hit_frame,
                    path: Some(m.path.clone()),
                    spreads: true,
                });
            }
        } else if contains_frame(element_frame(el), hit_frame) {
            // An element merged from the inspector has no path; a hit inside its frame is the
            // element or a part of it.
            return Verdict::Clear;
        }
        if is_dismiss_region(hit_obj) {
            return Verdict::Covered(Cover {
                description: describe_raw(hit_obj),
                frame: hit_frame,
                path: matches.first().map(|m| m.path.clone()),
                spreads: false,
            });
        }
        if matches.is_empty() {
            if !self.truncated && contains_frame(hit_frame, element_frame(el)) {
                return Verdict::Covered(Cover {
                    description: format!("{} (not listed in the tree)", describe_raw(hit_obj)),
                    frame: hit_frame,
                    path: None,
                    spreads: false,
                });
            }
            return Verdict::Unchecked(format!(
                "the hit test at its centre returned {}, which the tree does not list",
                describe_raw(hit_obj)
            ));
        }
        Verdict::Unchecked(format!(
            "the hit test at its centre returned {} in the same layer",
            describe_raw(hit_obj)
        ))
    }

    /// Run hit tests at the centres of `pending` and record covers. A cover from a later layer,
    /// another process or a modal region also covers every pending element of an earlier layer
    /// whose centre lies in its frame, so those need no hit test of their own.
    /// Returns `true` when every hit test failed.
    fn hit_test<F>(&self, mut pending: Vec<usize>, hit: &F, scan: &mut OcclusionScan) -> bool
    where
        F: Fn(f64, f64) -> Result<Value> + Sync,
    {
        let snap = self.snapshot();
        let mut failures = Vec::new();
        let mut run = 0usize;
        while !pending.is_empty() {
            let batch: Vec<usize> = pending
                .drain(..pending.len().min(MAX_PARALLEL_HIT_TESTS))
                .collect();
            run += batch.len();
            let results: Vec<(usize, Result<Value>)> = std::thread::scope(|scope| {
                batch
                    .iter()
                    .map(|&i| {
                        scope.spawn(move || {
                            let (x, y) = snap.elements[i].center_point();
                            (i, hit(x, y))
                        })
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .filter_map(|h| h.join().ok())
                    .collect()
            });
            for (i, res) in results {
                let ref_id = snap.elements[i].ref_id.clone();
                let v = match res {
                    Ok(v) => v,
                    Err(e) => {
                        failures.push(format!("{ref_id}: {e:#}"));
                        scan.unchecked.push(UiUnchecked {
                            ref_id,
                            reason: format!("the hit test failed: {e:#}"),
                        });
                        continue;
                    }
                };
                let cover = match self.classify(i, &v) {
                    Verdict::Clear => continue,
                    Verdict::Unchecked(reason) => {
                        scan.unchecked.push(UiUnchecked { ref_id, reason });
                        continue;
                    }
                    Verdict::Covered(cover) => cover,
                };
                let cover_layer = cover.path.as_deref().and_then(|p| self.layer_of(p));
                pending.retain(|&j| {
                    let jl = self.path(j).and_then(|p| self.layer_of(p));
                    let inside = cover.spreads
                        && contains_point(cover.frame, snap.elements[j].center_point())
                        && match (cover_layer, jl) {
                            (Some(cl), Some(jl)) => cl > jl,
                            (None, _) => true,
                            _ => false,
                        };
                    if inside {
                        scan.covered.push(UiOcclusion {
                            ref_id: snap.elements[j].ref_id.clone(),
                            covered_by: cover.description.clone(),
                        });
                    }
                    !inside
                });
                scan.covered.push(UiOcclusion {
                    ref_id,
                    covered_by: cover.description,
                });
            }
        }
        scan.hit_tests += run;
        let all_failed = run > 0 && failures.len() == run;
        if !failures.is_empty() {
            let msg = if all_failed {
                format!(
                    "every hit test failed: {}",
                    failures.first().map(String::as_str).unwrap_or("")
                )
            } else {
                format!(
                    "{} hit test(s) failed: {}",
                    failures.len(),
                    failures.join("; ")
                )
            };
            scan.reason = Some(msg);
        }
        all_failed
    }

    /// Elements behind the dismiss region, recorded without hit tests.
    fn region_covers(&self, scan: &mut OcclusionScan) {
        for (i, el) in self.snapshot().elements.iter().enumerate() {
            if let Some(desc) = self.behind_region(i) {
                scan.covered.push(UiOcclusion {
                    ref_id: el.ref_id.clone(),
                    covered_by: desc.to_string(),
                });
            }
        }
    }
}

/// Snapshot elements of an earlier presentation layer whose centre lies under a node of a later
/// layer (a presented sheet, alert or menu), without running hit tests. `None` when the tree has
/// a single layer. These are the candidates [`scan_occlusion`] confirms with hit tests.
pub fn under_later_layer_indices(parsed: &ParsedAxTree) -> Option<Vec<usize>> {
    let snap = &parsed.snapshot;
    let key_len = layer_key_len(&parsed.raw);
    let layer_of = |path: &[usize]| (path.len() >= key_len).then(|| path[..key_len].to_vec());
    let layers: Vec<Vec<usize>> = parsed.paths.iter().filter_map(|p| layer_of(p)).collect();
    let front = layers.iter().max().cloned()?;
    if layers.iter().all(|l| *l == front) {
        return None;
    }

    let mut nodes = Vec::new();
    collect_raw_nodes(&parsed.raw, &mut Vec::new(), &mut nodes);
    // Nodes of a later layer that can cover something: leaves (dimming views, keys) and the
    // elements the snapshot kept.
    let occluders: Vec<(Vec<usize>, Frame)> = nodes
        .iter()
        .filter(|n| {
            let leaf = n
                .node
                .get("children")
                .and_then(Value::as_array)
                .is_none_or(|c| c.is_empty());
            leaf || parsed.paths.contains(&n.path)
        })
        .filter_map(|n| Some((layer_of(&n.path)?, frame_of(n.node)?)))
        .collect();

    let (vw, vh) = (snap.viewport_width, snap.viewport_height);
    Some(
        snap.elements
            .iter()
            .enumerate()
            .filter(|(i, el)| {
                let Some(layer) = parsed.paths.get(*i).and_then(|p| layer_of(p)) else {
                    return false;
                };
                let c = el.center_point();
                layer < front
                    && c.0 >= 0.0
                    && c.0 <= vw
                    && c.1 >= 0.0
                    && c.1 <= vh
                    && occluders
                        .iter()
                        .any(|(l, f)| *l > layer && contains_point(*f, c))
            })
            .map(|(i, _)| i)
            .collect(),
    )
}

/// Find covered elements in `parsed`. `hit` returns the accessibility hit-test result at a UI
/// point (see [`crate::hit_test::HitTester`]).
pub fn scan_occlusion<F>(parsed: &ParsedAxTree, hit: F) -> OcclusionScan
where
    F: Fn(f64, f64) -> Result<Value> + Sync,
{
    let scene = Scene::new(parsed);
    let mut scan = OcclusionScan::default();
    scene.region_covers(&mut scan);
    for (i, el) in parsed.snapshot.elements.iter().enumerate() {
        if scene.path(i).is_none() {
            scan.unchecked.push(UiUnchecked {
                ref_id: el.ref_id.clone(),
                reason:
                    "it comes from the in-app inspector and has no place in the accessibility tree"
                        .into(),
            });
        }
    }
    let candidates = under_later_layer_indices(parsed);
    let layered = candidates.is_some();
    let pending: Vec<usize> = candidates
        .unwrap_or_default()
        .into_iter()
        .filter(|&i| {
            scan.covered_by(&parsed.snapshot.elements[i].ref_id)
                .is_none()
        })
        .collect();
    let all_failed = !pending.is_empty() && scene.hit_test(pending, &hit, &mut scan);
    scan.status = if all_failed {
        "unavailable".into()
    } else if layered || scene.region.is_some() || !scan.unchecked.is_empty() {
        "checked".into()
    } else {
        "single_layer".into()
    };
    sort_by_ref(&mut scan.covered, |c| &c.ref_id);
    sort_by_ref(&mut scan.unchecked, |c| &c.ref_id);
    scan
}

/// Check elements `indices` of `parsed` with a hit test each (on top of the dismiss-region rule,
/// which needs none). Selector resolution uses this for the elements a selector matched, so a
/// cover is found whatever layer the element is in.
pub fn scan_elements<F>(parsed: &ParsedAxTree, indices: &[usize], hit: F) -> OcclusionScan
where
    F: Fn(f64, f64) -> Result<Value> + Sync,
{
    let scene = Scene::new(parsed);
    let mut scan = OcclusionScan {
        status: "checked".into(),
        ..Default::default()
    };
    scene.region_covers(&mut scan);
    let mut pending: Vec<usize> = indices
        .iter()
        .copied()
        .filter(|&i| i < parsed.snapshot.elements.len())
        .filter(|&i| {
            scan.covered_by(&parsed.snapshot.elements[i].ref_id)
                .is_none()
        })
        .collect();
    pending.sort_unstable();
    pending.dedup();
    if !pending.is_empty() {
        scene.hit_test(pending, &hit, &mut scan);
    }
    sort_by_ref(&mut scan.covered, |c| &c.ref_id);
    sort_by_ref(&mut scan.unchecked, |c| &c.ref_id);
    scan
}

fn hit_object(hit: &Result<Value>) -> Option<Map<String, Value>> {
    let v = hit.as_ref().ok()?;
    v.as_array()
        .and_then(|a| a.first())
        .unwrap_or(v)
        .as_object()
        .cloned()
}

/// Whether the hit test `hit` returned `node` itself or a node inside its frame, so the element
/// is still where the snapshot put it and nothing covers that point.
pub fn hit_shows_element(node: &UiElementNode, hit: &Result<Value>) -> bool {
    hit_object(hit).is_some_and(|h| {
        hit_is_element(&h, node)
            || frame_of(&h).is_some_and(|f| contains_frame(element_frame(node), f))
    })
}

/// Outcome of [`check_cached_element`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedCheck {
    /// The element is still the one at its centre.
    Clear,
    /// Something else is at its centre; the text says what.
    Covered(String),
    /// Could not be decided; the text says why.
    Unchecked(String),
}

/// Whether `node`, taken from an earlier snapshot (an `@eN` ref), is still the element at its
/// centre. `hit` is the hit test at that centre; `fresh` is the tree as it is now.
///
/// When a sheet, alert, dialog or `isModal` view appears after the snapshot, the tree stops
/// listing the elements behind it (observed for all four), and the hit test at such an element
/// returns the modal region or nothing at all (an alert). So an element the fresh tree no longer
/// lists, at whose centre the hit test does not find it, is covered.
pub fn check_cached_element(
    node: &UiElementNode,
    hit: &Result<Value>,
    fresh: Result<&ParsedAxTree, &anyhow::Error>,
) -> CachedCheck {
    if hit_shows_element(node, hit) {
        return CachedCheck::Clear;
    }
    let hit_obj = hit_object(hit);
    let parsed = match fresh {
        Ok(p) => p,
        Err(e) => return CachedCheck::Unchecked(format!("could not read the tree again: {e:#}")),
    };
    let now = parsed
        .snapshot
        .elements
        .iter()
        .position(|e| same_element(e, node));
    if let Some(i) = now {
        let Ok(v) = hit else {
            return CachedCheck::Unchecked("the hit test at its centre returned nothing".into());
        };
        return match Scene::new(parsed).classify(i, v) {
            Verdict::Clear => CachedCheck::Clear,
            Verdict::Covered(c) => CachedCheck::Covered(c.description),
            Verdict::Unchecked(r) => CachedCheck::Unchecked(r),
        };
    }
    match hit_obj {
        Some(h) => CachedCheck::Covered(format!(
            "{} (the tree no longer lists the element)",
            describe_raw(&h)
        )),
        None => CachedCheck::Covered(
            "a view that hides it from accessibility: the tree no longer lists the element and \
             nothing is found at its centre (an alert does this; so does a screen change)"
                .into(),
        ),
    }
}

/// `sim tree --json` document: the snapshot with `covered_by` (or `occlusion_unchecked`) on
/// elements and the scan summary under `occlusion`.
pub fn ui_tree_json(snap: &UiTreeSnapshot, scan: &OcclusionScan) -> Result<Value> {
    let mut doc = serde_json::to_value(snap)?;
    if let Some(elements) = doc["elements"].as_array_mut() {
        for el in elements {
            let Some(r) = el["ref_id"].as_str().map(String::from) else {
                continue;
            };
            if let Some(by) = scan.covered_by(&r) {
                el["covered_by"] = json!(by);
            } else if let Some(why) = scan.unchecked.iter().find(|u| u.ref_id == r) {
                el["occlusion_unchecked"] = json!(why.reason);
            }
        }
    }
    doc["occlusion"] = serde_json::to_value(scan)?;
    Ok(doc)
}

/// `sim tree` text with `[covered by ...]` markers and a header line saying how many elements
/// something covers.
pub fn format_compact_tree_with_occlusion(snap: &UiTreeSnapshot, scan: &OcclusionScan) -> String {
    let mut out = crate::tree::format_compact_tree_marked(snap, |r| scan.covered_by(r));
    if !scan.covered.is_empty() {
        out.push_str(&format!(
            "# {} element(s) are covered by a sheet, alert or other view above them; taps and `sim assert` do not reach them\n",
            scan.covered.len()
        ));
    }
    if !scan.unchecked.is_empty() {
        out.push_str(&format!(
            "# {} element(s) could not be checked for cover (see `sim tree --json`, `occlusion.unchecked`)\n",
            scan.unchecked.len()
        ));
    }
    if scan.status == "unavailable" {
        out.push_str(&format!(
            "# occlusion not checked: {}\n",
            scan.reason.as_deref().unwrap_or("unavailable")
        ));
    }
    out
}

#[cfg(test)]
#[path = "occlusion_tests.rs"]
mod tests;
