use super::*;
use crate::car::CarThinning;
use crate::macho_deep::{MachoSliceBuildVersion, MachoSliceSize};

fn file(path: &str, uncompressed: u64, compressed: u64) -> FileSizeEntry {
    FileSizeEntry {
        path: path.into(),
        category: String::new(),
        uncompressed_bytes: uncompressed,
        compressed_bytes: compressed,
        sha256: String::new(),
    }
}

fn binary(path: &str, platform: &str, slices: &[(&str, u64)]) -> MachoBinaryAudit {
    MachoBinaryAudit {
        relative_path: path.into(),
        total_file_bytes: slices.iter().map(|s| s.1).sum(),
        build_versions: vec![MachoSliceBuildVersion {
            arch: "arm64".into(),
            platform: platform.into(),
            ..Default::default()
        }],
        fat_slices: if slices.len() > 1 {
            slices
                .iter()
                .map(|(a, b)| MachoSliceSize {
                    arch: (*a).into(),
                    bytes: *b,
                })
                .collect()
        } else {
            Vec::new()
        },
        ..Default::default()
    }
}

fn inputs<'a>(
    files: &'a [FileSizeEntry],
    binaries: &'a [MachoBinaryAudit],
    cars: &'a BTreeMap<String, CarSummary>,
    unparsed: &'a [String],
) -> ThinningInputs<'a> {
    ThinningInputs {
        files,
        binaries,
        cars,
        unparsed_cars: unparsed,
        is_bundle: true,
    }
}

#[test]
fn pad_icon_renditions_are_removed_at_the_catalog_compression_ratio() {
    let files = vec![
        file("Assets.car", 4_000_000, 3_000_000),
        file("App", 1_000_000, 400_000),
    ];
    let binaries = vec![binary("App", "ios", &[("arm64", 1_000_000)])];
    let mut cars = BTreeMap::new();
    cars.insert(
        "Assets.car".to_string(),
        CarSummary {
            iphone_thinning: CarThinning {
                other_idiom_bytes: 2_000_000,
                other_scale_bytes: 400_000,
            },
            ..Default::default()
        },
    );
    let est = estimate_iphone_thinning(&inputs(&files, &binaries, &cars, &[])).unwrap();
    assert_eq!(est.device, THINNING_DEVICE);
    assert_eq!(est.other_idiom_asset_bytes, 1_500_000);
    assert_eq!(est.other_scale_asset_bytes, 300_000);
    assert_eq!(est.other_arch_slice_bytes, 0);
    assert_eq!(est.total_removed(), 1_800_000);
}

#[test]
fn fat_binary_keeps_only_the_arm64_slice() {
    let files = vec![file("App", 3_000_000, 1_500_000)];
    let binaries = vec![binary(
        "App",
        "ios",
        &[("armv7", 1_000_000), ("arm64", 2_000_000)],
    )];
    let cars = BTreeMap::new();
    let est = estimate_iphone_thinning(&inputs(&files, &binaries, &cars, &[])).unwrap();
    assert_eq!(est.other_arch_slice_bytes, 500_000);
}

#[test]
fn dsym_inside_bundle_is_removed() {
    let files = vec![
        file("App.dSYM/Contents/Resources/DWARF/App", 800, 300),
        file("App", 1_000, 400),
    ];
    let cars = BTreeMap::new();
    let est = estimate_iphone_thinning(&inputs(&files, &[], &cars, &[])).unwrap();
    assert_eq!(est.dsym_bytes, 300);
}

#[test]
fn nothing_to_thin_is_a_computed_zero() {
    let files = vec![file("App", 1_000, 400)];
    let binaries = vec![binary("App", "ios", &[("arm64", 1_000)])];
    let cars = BTreeMap::new();
    let est = estimate_iphone_thinning(&inputs(&files, &binaries, &cars, &[])).unwrap();
    assert_eq!(est.total_removed(), 0);
}

#[test]
fn macos_app_bare_macho_and_unparsed_catalog_are_unavailable() {
    let files = vec![file("Contents/MacOS/App", 1_000, 400)];
    let mac = vec![binary("Contents/MacOS/App", "macos", &[("arm64", 1_000)])];
    let cars = BTreeMap::new();
    let err = estimate_iphone_thinning(&inputs(&files, &mac, &cars, &[])).unwrap_err();
    assert!(err.contains("macOS"), "{err}");

    let mut bare = inputs(&files, &[], &cars, &[]);
    bare.is_bundle = false;
    let err = estimate_iphone_thinning(&bare).unwrap_err();
    assert!(err.contains("bare Mach-O"), "{err}");

    let unparsed = vec!["Assets.car".to_string()];
    let err = estimate_iphone_thinning(&inputs(&files, &[], &cars, &unparsed)).unwrap_err();
    assert!(err.contains("Assets.car could not be parsed"), "{err}");
}
