//! Read-back check for `sim type`.
//!
//! `sim type` sends hardware key events. They land in whatever holds keyboard focus, which the
//! accessibility tree does not report, and an input method such as Pinyin turns Latin key events
//! into composition or converted text. So the command compares the text fields before and after
//! typing and succeeds only when a field's value now holds the typed text.
//!
//! Focusing a field can move it (a search field slides into the navigation bar) and renumber
//! every element, so the field `--target` names is identified before the tap ([`TypeTarget`])
//! and found again after typing by what it is, never by its `@eN` number.

use crate::tree::{is_ref_selector, resolve_selector_point, UiElementNode, UiTreeSnapshot};
use std::fmt;

/// Accessibility roles that accept typed text.
const TEXT_INPUT_ROLES: [&str; 5] = [
    "TextField",
    "SecureTextField",
    "TextArea",
    "SearchField",
    "ComboBox",
];

/// Identifiers UIKit gives software keyboard keys, independent of the keyboard language.
const KEYBOARD_KEY_IDS: [&str; 4] = ["space", "Return", "delete", "shift"];

/// iOS separates the syllables of uncommitted input-method text with U+2006 SIX-PER-EM SPACE.
const MARKED_TEXT_SEPARATOR: char = '\u{2006}';

pub fn is_text_input(node: &UiElementNode) -> bool {
    TEXT_INPUT_ROLES.contains(&node.role.as_str())
}

pub fn software_keyboard_visible(snap: &UiTreeSnapshot) -> bool {
    snap.elements
        .iter()
        .any(|e| KEYBOARD_KEY_IDS.contains(&e.identifier.as_str()))
}

/// `true` for keyboard input modes (`zh_Hans-Pinyin@sw=Pinyin-Simplified;hw=Automatic`) whose
/// input method composes Latin key presses into another script.
pub fn input_mode_composes(mode: &str) -> bool {
    let lang = mode
        .split(['@', '-', '_', ';'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(lang.as_str(), "zh" | "ja" | "ko" | "yue" | "wuu" | "vi")
        || [
            "Pinyin",
            "Zhuyin",
            "Cangjie",
            "Wubi",
            "Stroke",
            "Kana",
            "Romaji",
            "Shuangpin",
            "Sucheng",
            "HWR",
        ]
        .iter()
        .any(|k| mode.contains(k))
}

/// The keyboard `sim type` will type through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyboardMode {
    /// The input mode the simulator recorded as current (`KeyboardsCurrentAndNext`, else the
    /// first of `AppleKeyboards`).
    Recorded(String),
    /// Nothing recorded yet: a new simulator writes its keyboard preferences only once a
    /// keyboard has been used, and starts with the keyboard of its first preferred language
    /// (`AppleLanguages`), which this holds.
    LanguageDefault(String),
}

impl KeyboardMode {
    pub fn composes(&self) -> bool {
        match self {
            Self::Recorded(m) | Self::LanguageDefault(m) => input_mode_composes(m),
        }
    }
}

impl fmt::Display for KeyboardMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Recorded(m) => write!(f, "the simulator keyboard input mode is `{m}`"),
            Self::LanguageDefault(lang) => write!(
                f,
                "the simulator has not recorded a keyboard yet, so it types through the default \
                 keyboard of its system language `{lang}`"
            ),
        }
    }
}

/// The first item of a `defaults read` array (`(\n    "zh-Hans",\n    en\n)`), quoted or not.
pub fn first_defaults_array_item(text: &str) -> Option<String> {
    let body = text.trim().strip_prefix('(')?.strip_suffix(')')?;
    let first = body.split(',').next()?.trim().trim_matches('"').trim();
    (!first.is_empty()).then(|| first.to_string())
}

/// The refusal message when `text` would go through a composing input method, else `None`.
/// Only text with ASCII letters is refused: digits and symbols reach the field and are checked
/// after typing.
pub fn composing_input_mode_refusal(mode: Option<&KeyboardMode>, text: &str) -> Option<String> {
    let mode = mode?;
    if !mode.composes() || !text.chars().any(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    Some(format!(
        "refusing to type: {mode}, an input method that turns typed Latin letters into \
         uncommitted composition or converted text. Make a Latin layout (such as English) the \
         current keyboard in the simulator (Settings > General > Keyboard > Keyboards, then pick \
         it with the keyboard's globe key) and run the command again"
    ))
}

/// The field `--target` named, identified in the tree the selector was resolved against before
/// the tap that focuses it.
#[derive(Debug, Clone)]
pub struct TypeTarget {
    pub selector: String,
    /// The text input the selector named; `None` when that tree was not available or the
    /// selector is a point or names no text input.
    pub field: Option<UiElementNode>,
}

impl TypeTarget {
    /// The target of a tap that resolved `selector` to `tapped`: that element when it accepts
    /// text. A container is resolved again in the tree after typing.
    pub fn from_tapped(selector: &str, tapped: Option<UiElementNode>) -> Self {
        Self {
            selector: selector.to_string(),
            field: tapped.filter(is_text_input),
        }
    }

    pub fn resolve(selector: &str, before_tap: Option<&UiTreeSnapshot>) -> Self {
        Self {
            selector: selector.to_string(),
            field: before_tap
                .and_then(|snap| field_for_selector(snap, selector))
                .cloned(),
        }
    }
}

/// The one element of `inputs` that `pred` accepts.
fn unique<'a>(
    inputs: &[&'a UiElementNode],
    pred: impl Fn(&UiElementNode) -> bool,
) -> Option<&'a UiElementNode> {
    let mut it = inputs.iter().filter(|e| pred(e));
    let first = it.next()?;
    it.next().is_none().then_some(*first)
}

/// The field `target` named, found in `post` by identifier, keyboard focus, position, label
/// and type, in that order, each only when exactly one text input matches.
fn find_target<'a>(
    post: &'a UiTreeSnapshot,
    pre: Option<&UiTreeSnapshot>,
    target: &TypeTarget,
) -> Option<&'a UiElementNode> {
    let inputs: Vec<&UiElementNode> = post.elements.iter().filter(|e| is_text_input(e)).collect();
    let focused_or_only =
        || unique(&inputs, |e| e.focused).or_else(|| (inputs.len() == 1).then(|| inputs[0]));
    let Some(want) = &target.field else {
        // `@eN` numbers and points belong to the tree from before the tap; only a selector by
        // identifier, label or type can be resolved again.
        let sel = target.selector.as_str();
        let point = resolve_selector_point(sel, None).is_ok();
        if is_ref_selector(sel) || point {
            return focused_or_only();
        }
        return field_for_selector(post, sel).or_else(|| {
            pre.and_then(|p| field_for_selector(p, sel))
                .and_then(|n| counterpart(post, n))
        });
    };
    (!want.identifier.is_empty())
        .then(|| unique(&inputs, |e| e.identifier == want.identifier))
        .flatten()
        .or_else(|| unique(&inputs, |e| e.focused))
        .or_else(|| unique(&inputs, |e| same_place(e, want)))
        .or_else(|| {
            (!want.label.is_empty())
                .then(|| unique(&inputs, |e| e.role == want.role && e.label == want.label))
                .flatten()
        })
        .or_else(|| unique(&inputs, |e| e.role == want.role))
        .or_else(|| (inputs.len() == 1).then(|| inputs[0]))
}

fn occurrences(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        0
    } else {
        haystack.matches(needle).count()
    }
}

fn same_place(a: &UiElementNode, b: &UiElementNode) -> bool {
    a.role == b.role
        && (a.x - b.x).abs() <= 1.0
        && (a.y - b.y).abs() <= 1.0
        && (a.width - b.width).abs() <= 1.0
}

/// The same field in another snapshot (same role and position).
fn counterpart<'a>(snap: &'a UiTreeSnapshot, node: &UiElementNode) -> Option<&'a UiElementNode> {
    snap.elements.iter().find(|e| same_place(e, node))
}

fn landed(before: &str, after: &str, node: &UiElementNode, text: &str) -> bool {
    if node.role == "SecureTextField" {
        // Secure fields expose one bullet per character.
        return after.chars().count() >= before.chars().count() + text.chars().count();
    }
    occurrences(after, text) > occurrences(before, text)
}

/// The field a selector names: the element itself when it accepts text, else the first text
/// input inside its frame.
fn field_for_selector<'a>(snap: &'a UiTreeSnapshot, selector: &str) -> Option<&'a UiElementNode> {
    let (_, node) = resolve_selector_point(selector, Some(snap)).ok()?;
    let node = node?;
    if is_text_input(&node) {
        return counterpart(snap, &node);
    }
    snap.elements.iter().find(|e| {
        is_text_input(e)
            && e.x >= node.x
            && e.y >= node.y
            && e.x + e.width <= node.x + node.width + 0.5
            && e.y + e.height <= node.y + node.height + 0.5
    })
}

fn composed_message(node: &UiElementNode, after: &str, mode: Option<&KeyboardMode>) -> String {
    let marked = if after.contains(MARKED_TEXT_SEPARATOR) {
        " (uncommitted input-method text)"
    } else {
        ""
    };
    let mode = mode.map(|m| format!(" Note: {m}.")).unwrap_or_default();
    format!(
        "the typed text did not land as typed: {} now reads {after:?}{marked}, which does not \
         contain it; the keyboard's input method composed or converted the key presses.{mode}",
        node.concise_tag()
    )
}

/// Compare text fields before (`pre`, taken after the focusing tap) and after (`post`) typing
/// `text`. `target` is the field that should have received it (`--target`), `mode` the keyboard
/// input mode when known. Returns a short success detail, or the failure message.
pub fn verify_typed_text(
    pre: Option<&UiTreeSnapshot>,
    post: &UiTreeSnapshot,
    target: Option<&TypeTarget>,
    text: &str,
    mode: Option<&KeyboardMode>,
) -> Result<String, String> {
    // A trailing newline submits rather than inserts; check the text before it.
    let expected = text.trim_end_matches(['\n', '\r']);
    if expected.trim().is_empty() {
        return Ok("typed whitespace only; field value not checked".into());
    }
    let n = expected.chars().count();
    let before_of = |node: &UiElementNode| -> String {
        pre.and_then(|p| counterpart(p, node))
            .map(|e| e.value.clone())
            .unwrap_or_default()
    };

    if let Some(target) = target {
        let Some(node) = find_target(post, pre, target) else {
            let named = target
                .field
                .as_ref()
                .map(|f| format!(" ({} before the tap)", f.concise_tag()))
                .unwrap_or_default();
            let fields = post.elements.iter().filter(|e| is_text_input(e)).count();
            return Err(format!(
                "cannot read back the typed text: none of the {fields} text field(s) on screen \
                 after typing can be matched to `{}`{named} by identifier, focus, position, \
                 label or type",
                target.selector
            ));
        };
        let before = before_of(node);
        if landed(&before, &node.value, node, expected) {
            return Ok(format!("{} now holds the text", node.concise_tag()));
        }
        if node.value == before {
            return Err(format!(
                "the {n} typed char(s) did not reach {}: its value is unchanged ({:?}); the \
                 field did not take keyboard focus or the key events were not delivered",
                node.concise_tag(),
                node.value
            ));
        }
        return Err(composed_message(node, &node.value, mode));
    }

    let inputs: Vec<&UiElementNode> = post.elements.iter().filter(|e| is_text_input(e)).collect();
    if let Some(node) = inputs
        .iter()
        .find(|e| landed(&before_of(e), &e.value, e, expected))
    {
        return Ok(format!("{} now holds the text", node.concise_tag()));
    }
    if let Some(node) = inputs
        .iter()
        .find(|e| pre.is_some() && e.value != before_of(e))
    {
        return Err(composed_message(node, &node.value, mode));
    }
    if inputs.is_empty() {
        return Err(format!(
            "no text field is on screen, so the {n} typed char(s) went nowhere"
        ));
    }
    if !software_keyboard_visible(post) {
        return Err(format!(
            "no text field has keyboard focus (no software keyboard on screen), so the {n} typed \
             char(s) went nowhere; pass --target <field selector> or tap a field first"
        ));
    }
    Err(format!(
        "the keyboard is on screen but no text field changed after typing {n} char(s); the key \
         events were not delivered"
    ))
}

#[cfg(test)]
#[path = "type_verify_tests.rs"]
mod tests;
