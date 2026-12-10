//! Which build a target's file takes part in, decided once for every way a target lists files:
//! `PBXSourcesBuildPhase` / `PBXResourcesBuildPhase` entries, Xcode 16 synchronized folders,
//! SwiftPM target directories and XcodeGen `sources`.
//!
//! [`classify_build_file`] maps a path (or a `PBXFileReference`'s `explicitFileType`) to a
//! [`BuildFileKind`]; [`TargetFiles::add`] files it into the target's typed lists (sources,
//! resources, Metal sources, Interface Builder files, ...) and records the unsupported input
//! the Linux builder reports for kinds it cannot compile. The planners only walk their
//! structures; none of them classifies files itself, and none reads typed files back out of
//! unsupported-input strings.
//!
//! `EXCLUDED_SOURCE_FILE_NAMES` / `INCLUDED_SOURCE_FILE_NAMES` are applied here, before any
//! input is recorded, so an excluded file never makes a target fall back.

use super::{PbxResourceItem, PbxSourceFile, SourceFileFilter, SourceLanguage};
use crate::pbxproj_build::display_rel;
use crate::unsupported::{is_ignorable_source_member, UnsupportedInput};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// What a file is to the build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildFileKind {
    Source(SourceLanguage),
    Header,
    /// Lives in the project for the build settings that name it (`.entitlements`, `.pch`,
    /// `.modulemap`); not copied by a folder.
    NotInBundle,
    InterfaceBuilder,
    CoreDataModel,
    CoreDataMappingModel,
    Metal,
    IntentDefinition,
    MlModel,
    ScnAssets,
    SpriteAtlas,
    IconBundle,
    AssetCatalog,
    StickerPack,
    StringCatalog,
    /// A kind no builder compiles (`.rcproject`): reported under this category.
    Unsupported(&'static str),
    /// Anything else: a resource copied into the bundle (unknown files in a Sources phase are
    /// reported instead).
    Other,
}

/// `explicitFileType` values that decide a kind regardless of the extension.
const FILE_TYPES: &[(&str, BuildFileKind)] = &[
    (
        "sourcecode.swift",
        BuildFileKind::Source(SourceLanguage::Swift),
    ),
    ("sourcecode.c.c", BuildFileKind::Source(SourceLanguage::C)),
    (
        "sourcecode.c.objc",
        BuildFileKind::Source(SourceLanguage::ObjC),
    ),
    (
        "sourcecode.cpp.cpp",
        BuildFileKind::Source(SourceLanguage::Cpp),
    ),
    (
        "sourcecode.cpp.objcpp",
        BuildFileKind::Source(SourceLanguage::ObjCpp),
    ),
    (
        "sourcecode.asm",
        BuildFileKind::Source(SourceLanguage::Assembly),
    ),
    ("sourcecode.c.h", BuildFileKind::Header),
    ("sourcecode.cpp.h", BuildFileKind::Header),
    ("sourcecode.metal", BuildFileKind::Metal),
    ("file.storyboard", BuildFileKind::InterfaceBuilder),
    ("file.xib", BuildFileKind::InterfaceBuilder),
    ("wrapper.xcdatamodel", BuildFileKind::CoreDataModel),
    (
        "wrapper.xcmappingmodel",
        BuildFileKind::CoreDataMappingModel,
    ),
    ("file.intentdefinition", BuildFileKind::IntentDefinition),
    ("file.mlmodel", BuildFileKind::MlModel),
    ("folder.assetcatalog", BuildFileKind::AssetCatalog),
    ("text.json.xcstrings", BuildFileKind::StringCatalog),
];

/// The kind of `path`; `explicit_file_type` (a `PBXFileReference` `explicitFileType`) wins
/// when it is one Xcode builds by type.
pub fn classify_build_file(path: &Path, explicit_file_type: Option<&str>) -> BuildFileKind {
    if let Some(kind) = explicit_file_type
        .and_then(|t| FILE_TYPES.iter().find(|(name, _)| *name == t))
        .map(|(_, k)| k.clone())
    {
        return kind;
    }
    if let Some(lang) = SourceLanguage::from_path_with_assembly(path) {
        return BuildFileKind::Source(lang);
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "h" | "hh" | "hpp" | "hxx" | "inc" | "def" => BuildFileKind::Header,
        "entitlements" | "pch" | "modulemap" => BuildFileKind::NotInBundle,
        "storyboard" | "xib" => BuildFileKind::InterfaceBuilder,
        "xcdatamodeld" | "xcdatamodel" => BuildFileKind::CoreDataModel,
        "xcmappingmodel" => BuildFileKind::CoreDataMappingModel,
        "metal" => BuildFileKind::Metal,
        "intentdefinition" => BuildFileKind::IntentDefinition,
        "mlmodel" | "mlpackage" => BuildFileKind::MlModel,
        "scnassets" => BuildFileKind::ScnAssets,
        "spriteatlas" => BuildFileKind::SpriteAtlas,
        "icon" => BuildFileKind::IconBundle,
        "xcassets" => BuildFileKind::AssetCatalog,
        "xcstickers" => BuildFileKind::StickerPack,
        "xcstrings" => BuildFileKind::StringCatalog,
        "rcproject" => BuildFileKind::Unsupported("compiled-resource"),
        _ => BuildFileKind::Other,
    }
}

impl BuildFileKind {
    /// The unsupported-input category the Linux builder reports for this kind (the Direct
    /// engine compiles them and filters these categories out).
    pub(crate) fn linux_category(&self) -> Option<&'static str> {
        match self {
            Self::InterfaceBuilder => Some("interface-builder"),
            Self::CoreDataModel | Self::CoreDataMappingModel => Some("core-data-model"),
            Self::Metal => Some("metal"),
            Self::IntentDefinition => Some("intents"),
            Self::MlModel => Some("ml-model"),
            Self::ScnAssets | Self::SpriteAtlas | Self::IconBundle | Self::StickerPack => {
                Some("compiled-resource")
            }
            Self::Unsupported(cat) => Some(cat),
            _ => None,
        }
    }
}

/// Where a file was listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePhase {
    /// `PBXSourcesBuildPhase` (and XcodeGen sources in the default phase).
    Sources,
    /// `PBXResourcesBuildPhase` (and XcodeGen `buildPhase: resources`).
    Resources,
    /// A synchronized folder or a SwiftPM target directory: sources compile, headers add a
    /// header directory, the rest are resources.
    Folder,
}

/// The typed file lists of one target.
#[derive(Debug, Default)]
pub struct TargetFiles {
    pub sources: Vec<PbxSourceFile>,
    pub resources: Vec<PbxResourceItem>,
    pub header_dirs: BTreeSet<PathBuf>,
    pub interface_builder_files: Vec<PathBuf>,
    pub metal_sources: Vec<PathBuf>,
    pub icon_bundles: Vec<PathBuf>,
    pub core_data_models: Vec<PathBuf>,
    pub core_data_mapping_models: Vec<PathBuf>,
    pub intent_definitions: Vec<PathBuf>,
    pub ml_models: Vec<PathBuf>,
    pub scn_assets: Vec<PathBuf>,
    pub sprite_atlases: Vec<PathBuf>,
    filter: Option<SourceFileFilter>,
}

/// Where [`TargetFiles::add`] records unsupported inputs.
pub struct FileIssues<'a> {
    pub unsupported: &'a mut Vec<UnsupportedInput>,
    pub target_name: &'a str,
    pub source_root: &'a Path,
}

impl FileIssues<'_> {
    pub(crate) fn push(&mut self, category: &str, path: &Path) {
        let input = UnsupportedInput::new(
            category,
            Some(self.target_name),
            display_rel(path, self.source_root),
        )
        .with_path(path);
        if !self.unsupported.contains(&input) {
            self.unsupported.push(input);
        }
    }
}

fn push_unique<T: PartialEq>(list: &mut Vec<T>, item: T) {
    if !list.contains(&item) {
        list.push(item);
    }
}

impl TargetFiles {
    /// Lists that leave out what `filter` (the target's source-file-name filter) excludes.
    pub fn new(filter: Option<SourceFileFilter>) -> Self {
        Self {
            filter,
            ..Self::default()
        }
    }

    /// Whether the target's `EXCLUDED_SOURCE_FILE_NAMES` keep `path`.
    pub fn keeps(&self, path: &Path) -> bool {
        self.filter.as_ref().is_none_or(|f| f.keeps(path))
    }

    /// File `path` (of `kind`, see [`classify_build_file`]) listed in `phase`, with its
    /// per-file compiler flags.
    pub fn add(
        &mut self,
        path: &Path,
        kind: BuildFileKind,
        phase: FilePhase,
        compiler_flags: Vec<String>,
        issues: &mut FileIssues<'_>,
    ) {
        if !self.keeps(path) {
            return;
        }
        if let Some(cat) = kind.linux_category() {
            issues.push(cat, path);
        }
        let p = path.to_path_buf();
        match kind {
            BuildFileKind::Source(lang) if phase != FilePhase::Resources => {
                if lang == SourceLanguage::Assembly && phase == FilePhase::Sources {
                    issues.push("unsupported-source", path);
                }
                if !self.sources.iter().any(|s| s.path == p) {
                    self.sources.push(PbxSourceFile {
                        path: p,
                        language: lang,
                        compiler_flags,
                    });
                }
            }
            BuildFileKind::Header if phase == FilePhase::Folder => {
                if let Some(parent) = path.parent() {
                    self.header_dirs.insert(parent.to_path_buf());
                }
            }
            BuildFileKind::Header | BuildFileKind::NotInBundle if phase != FilePhase::Resources => {
            }
            BuildFileKind::InterfaceBuilder => push_unique(&mut self.interface_builder_files, p),
            BuildFileKind::CoreDataModel => push_unique(&mut self.core_data_models, p),
            BuildFileKind::CoreDataMappingModel => {
                push_unique(&mut self.core_data_mapping_models, p)
            }
            BuildFileKind::Metal => push_unique(&mut self.metal_sources, p),
            BuildFileKind::IntentDefinition => push_unique(&mut self.intent_definitions, p),
            BuildFileKind::MlModel => push_unique(&mut self.ml_models, p),
            BuildFileKind::ScnAssets => push_unique(&mut self.scn_assets, p),
            BuildFileKind::SpriteAtlas => push_unique(&mut self.sprite_atlases, p),
            BuildFileKind::IconBundle => push_unique(&mut self.icon_bundles, p),
            BuildFileKind::AssetCatalog | BuildFileKind::StickerPack => {
                push_unique(&mut self.resources, PbxResourceItem::XcAssets(p))
            }
            BuildFileKind::StringCatalog => {
                push_unique(&mut self.resources, PbxResourceItem::XcStrings(p))
            }
            BuildFileKind::Unsupported(_) => {}
            BuildFileKind::Other if phase == FilePhase::Sources => {
                if !is_ignorable_source_member(path) {
                    issues.push("unsupported-source", path);
                }
            }
            // A resource: a source, header or anything else listed as one.
            _ => {
                let lang = path
                    .parent()
                    .and_then(|d| d.file_name())
                    .and_then(|n| n.to_str())
                    .and_then(|n| n.strip_suffix(".lproj"));
                let item = match lang {
                    Some(lang) => PbxResourceItem::LocalizedFile {
                        lang: lang.to_string(),
                        path: p,
                    },
                    None => PbxResourceItem::BundleFile(p),
                };
                push_unique(&mut self.resources, item);
            }
        }
    }

    /// [`Self::add`] with the kind from [`classify_build_file`].
    pub fn add_path(
        &mut self,
        path: &Path,
        explicit_file_type: Option<&str>,
        phase: FilePhase,
        compiler_flags: Vec<String>,
        issues: &mut FileIssues<'_>,
    ) {
        let kind = classify_build_file(path, explicit_file_type);
        self.add(path, kind, phase, compiler_flags, issues);
    }

    /// One language's file of a localized resource (`PBXVariantGroup`, `<lang>.lproj/`).
    pub fn add_localized(&mut self, lang: &str, path: &Path, issues: &mut FileIssues<'_>) {
        if !self.keeps(path) {
            return;
        }
        let kind = classify_build_file(path, None);
        if kind.linux_category().is_some() {
            self.add(path, kind, FilePhase::Resources, Vec::new(), issues);
            return;
        }
        push_unique(
            &mut self.resources,
            PbxResourceItem::LocalizedFile {
                lang: lang.to_string(),
                path: path.to_path_buf(),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn issues_for(unsupported: &mut Vec<UnsupportedInput>) -> FileIssues<'_> {
        FileIssues {
            unsupported,
            target_name: "App",
            source_root: Path::new("/P"),
        }
    }

    #[test]
    fn one_classification_for_every_phase() {
        let mut un = Vec::new();
        let mut f = TargetFiles::new(None);
        let mut add = |p: &str, phase| {
            f.add_path(Path::new(p), None, phase, vec![], &mut issues_for(&mut un))
        };
        for (p, phase) in [
            ("/P/A.swift", FilePhase::Sources),
            ("/P/S/Shader.metal", FilePhase::Folder),
            ("/P/S/Model.mlmodel", FilePhase::Folder),
            ("/P/S/Intents.intentdefinition", FilePhase::Folder),
            ("/P/S/Art.scnassets", FilePhase::Folder),
            ("/P/S/Sprites.spriteatlas", FilePhase::Folder),
            ("/P/S/AppIcon.icon", FilePhase::Folder),
            ("/P/S/Main.storyboard", FilePhase::Sources),
            ("/P/S/Hdr.h", FilePhase::Folder),
            ("/P/S/Notes.txt", FilePhase::Sources),
            ("/P/S/Data.json", FilePhase::Resources),
            ("/P/S/en.lproj/Help.html", FilePhase::Folder),
            ("/P/S/Template.swift", FilePhase::Resources),
            ("/P/S/Scene.rcproject", FilePhase::Folder),
            ("/P/S/Odd.xyz", FilePhase::Sources),
            ("/P/S/fast.s", FilePhase::Sources),
        ] {
            add(p, phase);
        }
        let paths = |v: &[PathBuf]| {
            v.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            f.sources
                .iter()
                .map(|s| s.path.display().to_string())
                .collect::<Vec<_>>(),
            ["/P/A.swift", "/P/S/fast.s"]
        );
        assert_eq!(paths(&f.metal_sources), ["/P/S/Shader.metal"]);
        assert_eq!(paths(&f.ml_models), ["/P/S/Model.mlmodel"]);
        assert_eq!(
            paths(&f.intent_definitions),
            ["/P/S/Intents.intentdefinition"]
        );
        assert_eq!(paths(&f.scn_assets), ["/P/S/Art.scnassets"]);
        assert_eq!(paths(&f.sprite_atlases), ["/P/S/Sprites.spriteatlas"]);
        assert_eq!(paths(&f.icon_bundles), ["/P/S/AppIcon.icon"]);
        assert_eq!(paths(&f.interface_builder_files), ["/P/S/Main.storyboard"]);
        assert_eq!(
            f.header_dirs.iter().cloned().collect::<Vec<_>>(),
            [PathBuf::from("/P/S")]
        );
        assert_eq!(
            f.resources,
            [
                PbxResourceItem::BundleFile("/P/S/Data.json".into()),
                PbxResourceItem::LocalizedFile {
                    lang: "en".into(),
                    path: "/P/S/en.lproj/Help.html".into()
                },
                PbxResourceItem::BundleFile("/P/S/Template.swift".into()),
            ]
        );
        let cats: Vec<(&str, &str)> = un
            .iter()
            .map(|u| (u.category.as_str(), u.item.as_str()))
            .collect();
        assert!(cats.contains(&("compiled-resource", "S/Scene.rcproject")));
        assert!(cats.contains(&("unsupported-source", "S/Odd.xyz")));
        assert!(cats.contains(&("unsupported-source", "S/fast.s")));
        assert!(!cats.iter().any(|(_, i)| *i == "S/Notes.txt"));
        // explicitFileType wins over the extension.
        assert_eq!(
            classify_build_file(Path::new("/P/gen.inc"), Some("sourcecode.c.c")),
            BuildFileKind::Source(SourceLanguage::C)
        );
    }

    #[test]
    fn excluded_files_record_nothing() {
        let settings: BTreeMap<String, String> = [(
            "EXCLUDED_SOURCE_FILE_NAMES".to_string(),
            "Legacy.rcproject *.metal".to_string(),
        )]
        .into_iter()
        .collect();
        let mut un = Vec::new();
        let mut f = TargetFiles::new(SourceFileFilter::from_settings(&settings).unwrap());
        for p in ["/P/Legacy.rcproject", "/P/Shader.metal", "/P/A.swift"] {
            f.add_path(
                Path::new(p),
                None,
                FilePhase::Folder,
                vec![],
                &mut issues_for(&mut un),
            );
        }
        assert!(un.is_empty(), "{un:?}");
        assert!(f.metal_sources.is_empty());
        assert_eq!(f.sources.len(), 1);
    }
}
