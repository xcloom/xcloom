//! One-pass matching of needle-group rules against log lines.
//!
//! A rule is a list of needle groups: a line matches when it contains every needle of at least
//! one group. Checking each needle with `str::contains` walks a line once per needle, and the
//! catalog and the hand-written rules together have several hundred needles, so a 4 MiB log tail
//! was walked several hundred times. [`LineRules`] walks each line once: needles are grouped by
//! their first two bytes, and a candidate is confirmed byte for byte, so the needles it finds in
//! a line are exactly those for which `line.contains(needle)` holds. Only the rules that use a
//! found needle are then checked.

use super::catalog::all_rules;
use super::line_rules::LineRule;
use std::collections::HashMap;
use std::sync::LazyLock;

/// Needle groups of one rule; every needle is lower case.
pub(super) type AnyOf = &'static [&'static [&'static str]];

/// Number of two-byte prefixes.
const PAIRS: usize = 1 << 16;

fn pair_key(a: u8, b: u8) -> usize {
    (usize::from(a) << 8) | usize::from(b)
}

pub(super) struct LineRules {
    needles: Vec<&'static [u8]>,
    /// Needles starting with the two bytes of key `k` are `pair_ids[pair_start[k]..pair_start[k + 1]]`.
    pair_start: Vec<u16>,
    pair_ids: Vec<u16>,
    /// Needles shorter than two bytes, checked on their own.
    short_ids: Vec<u16>,
    /// Per rule, its groups as needle ids.
    rules: Vec<Vec<Vec<u16>>>,
    /// Per needle id, the rules that use it.
    rules_of_needle: Vec<Vec<usize>>,
    /// Rules with an empty group, which match every line.
    match_every_line: Vec<usize>,
}

impl LineRules {
    fn new(rules: impl IntoIterator<Item = AnyOf>) -> Self {
        let mut needles: Vec<&'static [u8]> = Vec::new();
        let mut id_of: HashMap<&'static str, u16> = HashMap::new();
        let mut rules_of_needle: Vec<Vec<usize>> = Vec::new();
        let mut match_every_line = Vec::new();
        let rules: Vec<Vec<Vec<u16>>> = rules
            .into_iter()
            .enumerate()
            .map(|(rule, any_of)| {
                if any_of.iter().any(|g| g.is_empty()) {
                    match_every_line.push(rule);
                }
                any_of
                    .iter()
                    .map(|group| {
                        group
                            .iter()
                            .map(|&needle| {
                                let id = *id_of.entry(needle).or_insert_with(|| {
                                    needles.push(needle.as_bytes());
                                    rules_of_needle.push(Vec::new());
                                    u16::try_from(needles.len() - 1).expect("< 65536 needles")
                                });
                                let users = &mut rules_of_needle[usize::from(id)];
                                if users.last() != Some(&rule) {
                                    users.push(rule);
                                }
                                id
                            })
                            .collect()
                    })
                    .collect()
            })
            .collect();

        let mut by_pair: Vec<(usize, u16)> = Vec::new();
        let mut short_ids = Vec::new();
        for (id, needle) in (0u16..).zip(&needles) {
            match needle {
                [a, b, ..] => by_pair.push((pair_key(*a, *b), id)),
                _ => short_ids.push(id),
            }
        }
        by_pair.sort_unstable();
        let mut pair_start = Vec::with_capacity(PAIRS + 1);
        let mut next = 0;
        for key in 0..PAIRS {
            pair_start.push(next as u16);
            while next < by_pair.len() && by_pair[next].0 == key {
                next += 1;
            }
        }
        pair_start.push(next as u16);
        Self {
            needles,
            pair_start,
            pair_ids: by_pair.into_iter().map(|(_, id)| id).collect(),
            short_ids,
            rules,
            rules_of_needle,
            match_every_line,
        }
    }

    /// Set `found[id]` and push `id` to `hits` for every needle that occurs in `line`. `found`
    /// must be all `false` on entry.
    fn find_needles(&self, line: &[u8], found: &mut [bool], hits: &mut Vec<u16>) {
        for &id in &self.short_ids {
            let needle = self.needles[usize::from(id)];
            if needle.is_empty() || line.windows(needle.len()).any(|w| w == needle) {
                found[usize::from(id)] = true;
                hits.push(id);
            }
        }
        // Plain index arithmetic keeps this loop cheap in unoptimized builds, where it runs once
        // per byte of a log that can be several MiB.
        let mut i = 1;
        while i < line.len() {
            let key = pair_key(line[i - 1], line[i]);
            let mut k = self.pair_start[key];
            while k < self.pair_start[key + 1] {
                let id = self.pair_ids[usize::from(k)];
                if !found[usize::from(id)]
                    && line[i - 1..].starts_with(self.needles[usize::from(id)])
                {
                    found[usize::from(id)] = true;
                    hits.push(id);
                }
                k += 1;
            }
            i += 1;
        }
    }

    /// For each rule, the indices of the lines it matches, in order. `lower_lines` must already
    /// be ASCII-lower-cased.
    pub(super) fn matching_lines(&self, lower_lines: &[String]) -> Vec<Vec<usize>> {
        let mut matches: Vec<Vec<usize>> = vec![Vec::new(); self.rules.len()];
        let mut found = vec![false; self.needles.len()];
        let mut hits: Vec<u16> = Vec::new();
        let mut checked: Vec<usize> = Vec::new();
        for (idx, line) in lower_lines.iter().enumerate() {
            self.find_needles(line.as_bytes(), &mut found, &mut hits);
            let candidates = hits
                .iter()
                .flat_map(|&id| &self.rules_of_needle[usize::from(id)])
                .chain(&self.match_every_line);
            for &rule in candidates {
                if checked.contains(&rule) {
                    continue;
                }
                checked.push(rule);
                if self.rules[rule]
                    .iter()
                    .any(|g| g.iter().all(|&id| found[usize::from(id)]))
                {
                    matches[rule].push(idx);
                }
            }
            checked.clear();
            for id in hits.drain(..) {
                found[usize::from(id)] = false;
            }
        }
        matches
    }
}

/// The hand-written rules of [`LineRule::ALL`] followed by the catalog rules of
/// [`super::catalog::all_rules`], so one walk over a log serves both.
pub(super) fn explain_rules() -> &'static LineRules {
    static RULES: LazyLock<LineRules> = LazyLock::new(|| {
        LineRules::new(
            LineRule::ALL
                .iter()
                .map(|r| r.any_of())
                .chain(all_rules().map(|r| r.any_of)),
        )
    });
    &RULES
}
