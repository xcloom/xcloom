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
    let (_, flat_key) = extract_swift_asset_resource_ident(flat_sym).expect("flat ImageResource");
    assert_eq!(flat_key, "brandsparklefill");

    let mut tokens = HashSet::new();
    tokens.insert(flat_key);
    assert!(is_car_facet_referenced("brand.sparkle.fill", &tokens));
    assert!(!is_car_facet_referenced("brand.sparkle", &tokens));

    // Namespaced `provides-namespace` folder `Brand/Icons/sparkle.fill.symbolset` -> `ImageResource.Brand.Icons.sparkleFill`
    let ns_sym = "_$s21DeveloperToolsSupport13ImageResourceV4DemoE5BrandO5IconsO11sparkleFillACvgZ";
    let (_, ns_key) = extract_swift_asset_resource_ident(ns_sym).expect("namespaced ImageResource");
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
    let init_sym = "_$s21DeveloperToolsSupport13ImageResourceV4name6bundleACSS_So8NSBundleCtcfC";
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
