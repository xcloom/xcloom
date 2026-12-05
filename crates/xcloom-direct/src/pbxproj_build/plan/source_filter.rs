//! `EXCLUDED_SOURCE_FILE_NAMES` / `INCLUDED_SOURCE_FILE_NAMES`: which files of a target's build
//! phases take part in the build.
//!
//! Xcode drops a file when one of the excluded patterns matches it, unless one of the included
//! patterns matches it too (an included pattern alone excludes nothing). Patterns are fnmatch(3)
//! patterns without `FNM_PATHNAME`, so `*` also crosses `/`; each is tried against the file's
//! absolute path and against its name, which covers both `Mock*.swift` and `*/Mocks/*`.

use super::{PbxResourceItem, ResolvedPbxTarget};
use crate::pbxproj_build::setting_values;
use crate::unsupported::UnsupportedInput;
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The two settings compiled into glob sets.
#[derive(Debug, Clone)]
pub struct SourceFileFilter {
    excluded: GlobSet,
    included: GlobSet,
}

fn patterns(settings: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    setting_values::list(settings, key)
}

fn glob_set(pats: &[String]) -> Result<GlobSet, String> {
    let mut b = GlobSetBuilder::new();
    for p in pats {
        let g = GlobBuilder::new(p)
            .literal_separator(false)
            .backslash_escape(true)
            .build()
            .map_err(|_| p.clone())?;
        b.add(g);
    }
    b.build().map_err(|e| e.to_string())
}

impl SourceFileFilter {
    /// `Ok(None)` when nothing is excluded. `Err(pattern)` for a pattern that is not a valid
    /// glob or names an unknown setting; the target then falls back (see `eligibility`).
    pub fn from_settings(settings: &BTreeMap<String, String>) -> Result<Option<Self>, String> {
        let excluded = patterns(settings, "EXCLUDED_SOURCE_FILE_NAMES");
        let included = patterns(settings, "INCLUDED_SOURCE_FILE_NAMES");
        if let Some(p) = excluded
            .iter()
            .chain(included.iter())
            .find(|p| setting_values::has_unresolved(p))
        {
            return Err(p.clone());
        }
        if excluded.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            excluded: glob_set(&excluded)?,
            included: glob_set(&included)?,
        }))
    }

    fn matches(set: &GlobSet, path: &Path) -> bool {
        set.is_match(path) || path.file_name().is_some_and(|n| set.is_match(Path::new(n)))
    }

    /// Whether `path` stays in the build.
    pub fn keeps(&self, path: &Path) -> bool {
        !Self::matches(&self.excluded, path) || Self::matches(&self.included, path)
    }
}

fn retain_paths(list: &mut Vec<PathBuf>, f: &SourceFileFilter) {
    list.retain(|p| f.keeps(p));
}

impl ResolvedPbxTarget {
    /// Drop the files `EXCLUDED_SOURCE_FILE_NAMES` / `INCLUDED_SOURCE_FILE_NAMES` take out of
    /// every build phase (sources, headers, resources, the files compiled into resources, Copy
    /// Files items and build-rule inputs), and the unsupported inputs `unsupported` records for
    /// those files. Planning already leaves excluded files out (`TargetFiles`); this also covers
    /// settings that arrive after planning (an XcodeGen command-line override). Leaves the target
    /// unchanged when a pattern is invalid.
    pub fn apply_source_file_name_filters(&mut self, unsupported: &mut Vec<UnsupportedInput>) {
        let Ok(Some(f)) = SourceFileFilter::from_settings(&self.build_settings) else {
            return;
        };
        unsupported.retain(|u| {
            u.target.as_deref() != Some(self.name.as_str())
                || u.path.as_deref().is_none_or(|p| f.keeps(p))
        });
        self.copy_files.retain(|c| f.keeps(&c.src));
        self.sources.retain(|s| f.keeps(&s.path));
        self.resources.retain(|r| match r {
            PbxResourceItem::XcStrings(p)
            | PbxResourceItem::XcAssets(p)
            | PbxResourceItem::BundleFile(p)
            | PbxResourceItem::LocalizedFile { path: p, .. } => f.keeps(p),
        });
        for list in [
            &mut self.public_headers,
            &mut self.private_headers,
            &mut self.project_headers,
            &mut self.interface_builder_files,
            &mut self.metal_sources,
            &mut self.icon_bundles,
            &mut self.core_data_models,
            &mut self.core_data_mapping_models,
            &mut self.intent_definitions,
            &mut self.ml_models,
            &mut self.scn_assets,
            &mut self.sprite_atlases,
            &mut self.extra_build_rule_inputs,
        ] {
            retain_paths(list, &f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn excluded_patterns_drop_files_and_included_patterns_bring_them_back() {
        let f = SourceFileFilter::from_settings(&s(&[
            (
                "EXCLUDED_SOURCE_FILE_NAMES",
                "$(inherited) Mock*.swift \"*/Fixtures/*\" *.$(SKIP_EXT)",
            ),
            ("INCLUDED_SOURCE_FILE_NAMES", "MockClock.swift"),
            ("SKIP_EXT", "md"),
        ]))
        .unwrap()
        .unwrap();
        for (path, kept) in [
            ("/P/App/MockNetwork.swift", false),
            ("/P/App/MockClock.swift", true),
            ("/P/App/Real.swift", true),
            ("/P/App/Fixtures/data.json", false),
            ("/P/App/Notes.md", false),
            ("/P/App/Fixtures.swift", true),
        ] {
            assert_eq!(f.keeps(Path::new(path)), kept, "{path}");
        }
        // Included alone excludes nothing.
        assert!(SourceFileFilter::from_settings(&s(&[(
            "INCLUDED_SOURCE_FILE_NAMES",
            "Only.swift"
        )]))
        .unwrap()
        .is_none());
        assert_eq!(
            SourceFileFilter::from_settings(&s(&[("EXCLUDED_SOURCE_FILE_NAMES", "a[")]))
                .unwrap_err(),
            "a["
        );
    }
}
