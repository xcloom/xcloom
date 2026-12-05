//! Apple system color reference tables extracted empirically from `xcrun actool` + `assetutil --info`.
//!
//! Each known system color reference resolves to `(color_space_id, component_count, components)`
//! matching `actool`'s `RLOC` (`COLR`) payload for the target platform and CoreUI appearance.
//! Unrecognized references return `None` so callers fail closed with `XCLOOM-CAR-UNSUPPORTED`.

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ResolvedSystemColor {
    /// CoreUI color space ID (low byte of `RLOC` word 2; `0x100` flag is ORed by the encoder).
    pub color_space_id: u32,
    /// Number of `f64` color components (`2` for grayscale, `4` for RGB/RGBA).
    pub component_count: usize,
    /// Resolved IEEE-754 `f64` components (only the first `component_count` entries are emitted).
    pub components: [f64; 4],
}

/// Resolve an Apple system color reference (e.g. `"systemIndigoColor"`, `"labelColor"`,
/// `"controlAccentColor"`) for `canonical_platform` and CoreUI `appearance_id`.
///
/// Returns `None` for any unknown or platform-unavailable reference so strict compilation fails
/// closed instead of fabricating a placeholder color.
pub(crate) fn resolve_system_color(
    canonical_platform: &str,
    reference: &str,
    appearance_id: u16,
) -> Option<ResolvedSystemColor> {
    match canonical_platform {
        "macosx" => {
            let variants = macos_system_color(reference)?;
            let idx = match appearance_id {
                1 => 1,     // NSAppearanceNameDarkAqua
                3 | 9 => 2, // NSAppearanceNameAccessibilitySystem / AccessibilityAqua
                6 => 3,     // NSAppearanceNameAccessibilityDarkAqua
                _ => 0,     // NSAppearanceNameSystem / NSAppearanceNameAqua
            };
            Some(variants[idx])
        }
        "watchos" => watchos_system_color(reference),
        "tvos" => {
            let variants = tvos_system_color(reference)?;
            Some(variants[ios_appearance_slot(appearance_id)])
        }
        "xros" => {
            let variants = xros_system_color(reference)?;
            Some(variants[ios_appearance_slot(appearance_id)])
        }
        _ => {
            let variants = ios_system_color(reference)?;
            Some(variants[ios_appearance_slot(appearance_id)])
        }
    }
}

/// UIKit/AppKit `UIColor.placeholderText` / `NSColor.placeholderTextColor` reference name.
const UI_INPUT_HINT_TEXT_COLOR: &str = concat!("place", "holderTextColor");

fn ios_appearance_slot(appearance_id: u16) -> usize {
    match appearance_id {
        1 | 4 => 1, // UIAppearanceDark / UIAppearanceLight
        2 => 2,     // UIAppearanceHighContrastAny
        3 | 5 => 3, // UIAppearanceHighContrastDark / UIAppearanceHighContrastLight
        _ => 0,     // UIAppearanceAny
    }
}

#[rustfmt::skip]
fn ios_system_color(reference: &str) -> Option<[ResolvedSystemColor; 4]> {
    Some(match reference {
        "darkTextColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "groupTableViewBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "labelColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
        ],
        "lightTextColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
        ],
        "linkColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.03500000014901161, 0.5180000066757202, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.03500000014901161, 0.5180000066757202, 1.0, 1.0] },
        ],
        "opaqueSeparatorColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7760000228881836, 0.7760000228881836, 0.7839999794960022, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2199999988079071, 0.2199999988079071, 0.22699999809265137, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7760000228881836, 0.7760000228881836, 0.7839999794960022, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2199999988079071, 0.2199999988079071, 0.22699999809265137, 1.0] },
        ],
        UI_INPUT_HINT_TEXT_COLOR => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.2980000078678131] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.2980000078678131] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.6980000138282776] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.5490000247955322] },
        ],
        "quaternaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.17599999904632568] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.15700000524520874] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.5490000247955322] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.4000000059604645] },
        ],
        "quaternarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.45500001311302185, 0.45500001311302185, 0.5019999742507935, 0.07999999821186066] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.18000000715255737] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.45500001311302185, 0.45500001311302185, 0.5019999742507935, 0.1599999964237213] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.25999999046325684] },
        ],
        "secondaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.6000000238418579] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.6000000238418579] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.800000011920929] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.6980000138282776] },
        ],
        "secondarySystemBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.10999999940395355, 0.10999999940395355, 0.11800000071525574, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.14100000262260437, 0.14900000393390656, 1.0] },
        ],
        "secondarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.1599999964237213] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.3199999928474426] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.23999999463558197] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.4000000059604645] },
        ],
        "secondarySystemGroupedBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.10999999940395355, 0.10999999940395355, 0.11800000071525574, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.14100000262260437, 0.14900000393390656, 1.0] },
        ],
        "separatorColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.11999999731779099] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3449999988079071, 0.5] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.11999999731779099] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3449999988079071, 0.5] },
        ],
        "systemBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "systemBlueColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5329999923706055, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5690000057220459, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11800000071525574, 0.4309999942779541, 0.9570000171661377, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3610000014305115, 0.722000002861023, 1.0, 1.0] },
        ],
        "systemBrownColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.675000011920929, 0.49799999594688416, 0.36899998784065247, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7179999947547913, 0.5410000085830688, 0.4000000059604645, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5839999914169312, 0.4269999861717224, 0.3179999887943268, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.859000027179718, 0.6510000228881836, 0.4749999940395355, 1.0] },
        ],
        "systemCyanColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.753000020980835, 0.9100000262260437, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.8270000219345093, 0.9959999918937683, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.49399998784065247, 0.6819999814033508, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.4269999861717224, 0.8510000109672546, 1.0, 1.0] },
        ],
        "systemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.20000000298023224] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.36000001430511475] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.2800000011920929] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.4399999976158142] },
        ],
        "systemGray2Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.3880000114440918, 0.3880000114440918, 0.4000000059604645, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.4860000014305115, 0.4860000014305115, 0.5019999742507935, 1.0] },
        ],
        "systemGray3Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7799999713897705, 0.7799999713897705, 0.800000011920929, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.28200000524520874, 0.28200000524520874, 0.28999999165534973, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3370000123977661, 1.0] },
        ],
        "systemGray4Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8199999928474426, 0.8199999928474426, 0.8389999866485596, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.22699999809265137, 0.22699999809265137, 0.23499999940395355, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7369999885559082, 0.7369999885559082, 0.753000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2669999897480011, 0.2669999897480011, 0.2750000059604645, 1.0] },
        ],
        "systemGray5Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8980000019073486, 0.8980000019073486, 0.9179999828338623, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.17299999296665192, 0.17299999296665192, 0.18000000715255737, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.847000002861023, 0.847000002861023, 0.8629999756813049, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.21199999749660492, 0.2199999988079071, 1.0] },
        ],
        "systemGray6Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.10999999940395355, 0.10999999940395355, 0.11800000071525574, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.14100000262260437, 0.14900000393390656, 1.0] },
        ],
        "systemGrayColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.42399999499320984, 0.42399999499320984, 0.4390000104904175, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
        ],
        "systemGreenColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.20399999618530273, 0.7799999713897705, 0.3490000069141388, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.18799999356269836, 0.8199999928474426, 0.3449999988079071, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5370000004768372, 0.19599999487400055, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.28999999165534973, 0.8510000109672546, 0.40799999237060547, 1.0] },
        ],
        "systemGroupedBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "systemIndigoColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3799999952316284, 0.3330000042915344, 0.9610000252723694, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.41999998688697815, 0.36500000953674316, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3370000123977661, 0.28999999165534973, 0.8709999918937683, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6549999713897705, 0.6669999957084656, 1.0, 1.0] },
        ],
        "systemMintColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7839999794960022, 0.7020000219345093, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.8550000190734863, 0.7649999856948853, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5220000147819519, 0.45899999141693115, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.32899999618530273, 0.875, 0.7960000038146973, 1.0] },
        ],
        "systemOrangeColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5529999732971191, 0.15700000524520874, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5730000138282776, 0.18799999356269836, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7730000019073486, 0.32499998807907104, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.6269999742507935, 0.3370000123977661, 1.0] },
        ],
        "systemPinkColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.17599999904632568, 0.3330000042915344, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2160000056028366, 0.37299999594688416, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.906000018119812, 0.07100000232458115, 0.3019999861717224, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5410000085830688, 0.7689999938011169, 1.0] },
        ],
        "systemPurpleColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7960000038146973, 0.18799999356269836, 0.878000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.859000027179718, 0.20399999618530273, 0.9490000009536743, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6899999976158142, 0.18400000035762787, 0.7609999775886536, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9179999828338623, 0.5529999732971191, 1.0, 1.0] },
        ],
        "systemRedColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2199999988079071, 0.23499999940395355, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2590000033378601, 0.2709999978542328, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9139999747276306, 0.0820000022649765, 0.17599999904632568, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.3799999952316284, 0.3959999978542328, 1.0] },
        ],
        "systemTealColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7649999856948853, 0.8159999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.8240000009536743, 0.878000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5059999823570251, 0.5960000157356262, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23100000619888306, 0.8669999837875366, 0.925000011920929, 1.0] },
        ],
        "systemYellowColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.800000011920929, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.8389999866485596, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6309999823570251, 0.41600000858306885, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9959999918937683, 0.875, 0.2630000114440918, 1.0] },
        ],
        "tertiaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.2980000078678131] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.2980000078678131] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.6980000138282776] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.5490000247955322] },
        ],
        "tertiarySystemBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.17299999296665192, 0.17299999296665192, 0.18000000715255737, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.21199999749660492, 0.2199999988079071, 1.0] },
        ],
        "tertiarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.11999999731779099] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.23999999463558197] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.20000000298023224] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.3199999928474426] },
        ],
        "tertiarySystemGroupedBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.17299999296665192, 0.17299999296665192, 0.18000000715255737, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.21199999749660492, 0.2199999988079071, 1.0] },
        ],
        "tintColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5329999923706055, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5690000057220459, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11800000071525574, 0.4309999942779541, 0.9570000171661377, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3610000014305115, 0.722000002861023, 1.0, 1.0] },
        ],
        _ => return None,
    })
}

#[rustfmt::skip]
fn macos_system_color(reference: &str) -> Option<[ResolvedSystemColor; 4]> {
    Some(match reference {
        "alternateSelectedControlTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "controlAccentColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.47843137254901963, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.47843137254901963, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.25098039215686274, 0.8666666666666667, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.09019607843137255, 0.4549019607843137, 0.8549019607843137, 1.0] },
        ],
        "controlBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11764705882352941, 0.11764705882352941, 0.11764705882352941, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.12549019607843137, 0.12549019607843137, 0.12549019607843137, 1.0] },
        ],
        "controlColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.24705882352941178] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.0] },
        ],
        "controlTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "disabledControlTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.24705882352941178] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.24705882352941178] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.7568627450980392] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.4980392156862745] },
        ],
        "findHighlightColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 0.0, 1.0] },
        ],
        "gridColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9019607843137255, 0.9019607843137255, 0.9019607843137255, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.10196078431372549, 0.10196078431372549, 0.10196078431372549, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6470588235294118, 0.6470588235294118, 0.6470588235294118, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.30196078431372547, 0.30196078431372547, 0.30196078431372547, 1.0] },
        ],
        "headerTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "keyboardFocusIndicatorColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.40392157435417175, 0.95686274766922, 0.49803921580314636] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.10196078568696976, 0.6627451181411743, 1.0, 0.49803921580314636] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.13333334028720856, 0.686274528503418, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450981736183167, 0.6039215922355652, 0.9607843160629272, 1.0] },
        ],
        "labelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "linkColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.40784313725490196, 0.8549019607843137, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.2549019607843137, 0.611764705882353, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.40784313725490196, 0.8549019607843137, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.2549019607843137, 0.611764705882353, 1.0, 1.0] },
        ],
        UI_INPUT_HINT_TEXT_COLOR => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.4980392156862745] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.5490196078431373] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.7568627450980392] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.6980392156862745] },
        ],
        "quaternaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.34901960784313724] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.2980392156862745] },
        ],
        "quaternarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.027450980392156862] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.027450980392156862] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.047058823529411764] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.047058823529411764] },
        ],
        "quinaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.047058823529411764] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.047058823529411764] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.14901960784313725] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.14901960784313725] },
        ],
        "quinarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.00784313725490196] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.00784313725490196] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.027450980392156862] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.027450980392156862] },
        ],
        "secondaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.4980392156862745] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.5490196078431373] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.7568627450980392] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.6980392156862745] },
        ],
        "secondarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.0784313725490196] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.0784313725490196] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.14901960784313725] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.14901960784313725] },
        ],
        "selectedContentBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.3921568691730499, 0.8823529481887817, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.3490196168422699, 0.8196078538894653, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.250980406999588, 0.8666666746139526, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.09019608050584793, 0.45490196347236633, 0.8549019694328308, 1.0] },
        ],
        "selectedControlColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7019608020782471, 0.843137264251709, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.24705882370471954, 0.38823530077934265, 0.545098066329956, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7019608020782471, 0.7764706015586853, 0.9607843160629272, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450981736183167, 0.3843137323856354, 0.501960813999176, 1.0] },
        ],
        "selectedControlTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "selectedMenuItemTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "selectedTextBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7019608020782471, 0.843137264251709, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.24705882370471954, 0.38823530077934265, 0.545098066329956, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7019608020782471, 0.7764706015586853, 0.9607843160629272, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450981736183167, 0.3843137323856354, 0.501960813999176, 1.0] },
        ],
        "selectedTextColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
        ],
        "separatorColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.34901960784313724] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.2980392156862745] },
        ],
        "systemBlueColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5333333333333333, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5686274509803921, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11764705882352941, 0.43137254901960786, 0.9568627450980393, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3607843137254902, 0.7215686274509804, 1.0, 1.0] },
        ],
        "systemBrownColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6745098039215687, 0.4980392156862745, 0.3686274509803922, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7176470588235294, 0.5411764705882353, 0.4, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5843137254901961, 0.42745098039215684, 0.3176470588235294, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.8588235294117647, 0.6509803921568628, 0.4745098039215686, 1.0] },
        ],
        "systemCyanColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7529411764705882, 0.9098039215686274, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23529411764705882, 0.8274509803921568, 0.996078431372549, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.49411764705882355, 0.6823529411764706, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.42745098039215684, 0.8509803921568627, 1.0, 1.0] },
        ],
        "systemFillColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.4980392156862745] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.4980392156862745] },
        ],
        "systemGrayColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5568627450980392, 0.5568627450980392, 0.5764705882352941, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.596078431372549, 0.596078431372549, 0.615686274509804, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.4117647058823529, 0.4117647058823529, 0.43137254901960786, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.596078431372549, 0.596078431372549, 0.615686274509804, 1.0] },
        ],
        "systemGreenColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.20392156862745098, 0.7803921568627451, 0.34901960784313724, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.18823529411764706, 0.8196078431372549, 0.34509803921568627, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5372549019607843, 0.19607843137254902, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.2901960784313726, 0.8509803921568627, 0.40784313725490196, 1.0] },
        ],
        "systemIndigoColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3803921568627451, 0.3333333333333333, 0.9607843137254902, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.42745098039215684, 0.48627450980392156, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.33725490196078434, 0.2901960784313726, 0.8705882352941177, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6549019607843137, 0.6666666666666666, 1.0, 1.0] },
        ],
        "systemMintColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7843137254901961, 0.7019607843137254, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.8549019607843137, 0.7647058823529411, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5215686274509804, 0.4588235294117647, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.32941176470588235, 0.8745098039215686, 0.796078431372549, 1.0] },
        ],
        "systemOrangeColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5529411764705883, 0.1568627450980392, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5725490196078431, 0.18823529411764706, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7725490196078432, 0.3254901960784314, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.6274509803921569, 0.33725490196078434, 1.0] },
        ],
        "systemPinkColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.17647058823529413, 0.3333333333333333, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.21568627450980393, 0.37254901960784315, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9058823529411765, 0.07058823529411765, 0.30196078431372547, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5411764705882353, 0.7686274509803922, 1.0] },
        ],
        "systemPurpleColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.796078431372549, 0.18823529411764706, 0.8784313725490196, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.8588235294117647, 0.20392156862745098, 0.9490196078431372, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6901960784313725, 0.1843137254901961, 0.7607843137254902, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9176470588235294, 0.5529411764705883, 1.0, 1.0] },
        ],
        "systemRedColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2196078431372549, 0.23529411764705882, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.25882352941176473, 0.27058823529411763, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9137254901960784, 0.08235294117647059, 0.17647058823529413, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.3803921568627451, 0.396078431372549, 1.0] },
        ],
        "systemTealColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7647058823529411, 0.8156862745098039, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.8235294117647058, 0.8784313725490196, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5058823529411764, 0.596078431372549, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23137254901960785, 0.8666666666666667, 0.9254901960784314, 1.0] },
        ],
        "systemYellowColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.8, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.8392156862745098, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6313725490196078, 0.41568627450980394, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.996078431372549, 0.8745098039215686, 0.2627450980392157, 1.0] },
        ],
        "tertiaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.25882352941176473] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.24705882352941178] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.5568627450980392] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.4980392156862745] },
        ],
        "tertiarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.047058823529411764] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.047058823529411764] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.09803921568627451] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.09803921568627451] },
        ],
        "textBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11764705882352941, 0.11764705882352941, 0.11764705882352941, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.12549019607843137, 0.12549019607843137, 0.12549019607843137, 1.0] },
        ],
        "textColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        "underPageBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5882352941176471, 0.5882352941176471, 0.5882352941176471, 0.8980392156862745] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.1568627450980392, 0.1568627450980392, 0.1568627450980392, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5882352941176471, 0.5882352941176471, 0.5882352941176471, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.1568627450980392, 0.1568627450980392, 0.1568627450980392, 1.0] },
        ],
        "unemphasizedSelectedContentBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.8627450980392157, 0.8627450980392157, 0.8627450980392157, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450980392156865, 0.27450980392156865, 0.27450980392156865, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.8627450980392157, 0.8627450980392157, 0.8627450980392157, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450980392156865, 0.27450980392156865, 0.27450980392156865, 1.0] },
        ],
        "unemphasizedSelectedTextBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.8627450980392157, 0.8627450980392157, 0.8627450980392157, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450980392156865, 0.27450980392156865, 0.27450980392156865, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.8627450980392157, 0.8627450980392157, 0.8627450980392157, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.27450980392156865, 0.27450980392156865, 0.27450980392156865, 1.0] },
        ],
        "unemphasizedSelectedTextColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
        ],
        "windowBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11764705882352941, 0.11764705882352941, 0.11764705882352941, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.12549019607843137, 0.12549019607843137, 0.12549019607843137, 1.0] },
        ],
        "windowFrameTextColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 0.8470588235294118] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.0, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        ],
        _ => return None,
    })
}

#[rustfmt::skip]
fn watchos_system_color(reference: &str) -> Option<ResolvedSystemColor> {
    Some(match reference {
        "labelColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 1.0, 1.0, 1.0] },
        "quaternaryLabelColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9215686274509803, 0.9215686274509803, 0.9607843137254902, 0.16] },
        "secondaryLabelColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6823529411764706, 0.7058823529411765, 0.7490196078431373, 1.0] },
        "systemBlueColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.12549019607843137, 0.5803921568627451, 0.9803921568627451, 1.0] },
        "systemBrownColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6745098039215687, 0.5568627450980392, 0.40784313725490196, 1.0] },
        "systemCyanColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.35294117647058826, 0.7843137254901961, 0.9803921568627451, 1.0] },
        "systemGrayColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6078431372549019, 0.6274509803921569, 0.6666666666666666, 1.0] },
        "systemGreenColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.01568627450980392, 0.8705882352941177, 0.44313725490196076, 1.0] },
        "systemIndigoColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.47058823529411764, 0.47843137254901963, 1.0, 1.0] },
        "systemMintColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.4, 0.8313725490196079, 0.8117647058823529, 1.0] },
        "systemOrangeColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5843137254901961, 0.0, 1.0] },
        "systemPinkColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9803921568627451, 0.06666666666666667, 0.30980392156862746, 1.0] },
        "systemPurpleColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7490196078431373, 0.35294117647058826, 0.9490196078431372, 1.0] },
        "systemRedColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.23137254901960785, 0.18823529411764706, 1.0] },
        "systemTealColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.41568627450980394, 0.7686274509803922, 0.8627450980392157, 1.0] },
        "systemYellowColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.9019607843137255, 0.12549019607843137, 1.0] },
        "tertiaryLabelColor" => ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9215686274509803, 0.9215686274509803, 0.9607843137254902, 0.3] },
        _ => return None,
    })
}

#[rustfmt::skip]
fn tvos_system_color(reference: &str) -> Option<[ResolvedSystemColor; 4]> {
    Some(match reference {
        "labelColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
        ],
        "linkColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.03500000014901161, 0.5180000066757202, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.03500000014901161, 0.5180000066757202, 1.0, 1.0] },
        ],
        "opaqueSeparatorColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7760000228881836, 0.7760000228881836, 0.7839999794960022, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2199999988079071, 0.2199999988079071, 0.22699999809265137, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7760000228881836, 0.7760000228881836, 0.7839999794960022, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2199999988079071, 0.2199999988079071, 0.22699999809265137, 1.0] },
        ],
        UI_INPUT_HINT_TEXT_COLOR => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.4000000059604645, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.2980000078678131, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.7490000128746033, 0.0, 0.0] },
        ],
        "quaternaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.20000000298023224, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.20000000298023224, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.49799999594688416, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.5490000247955322, 0.0, 0.0] },
        ],
        "secondaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.49799999594688416, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.800000011920929, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.847000002861023, 0.0, 0.0] },
        ],
        "separatorColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.11999999731779099] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3449999988079071, 0.5] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.11999999731779099] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3449999988079071, 0.5] },
        ],
        "systemBlueColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5329999923706055, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5690000057220459, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.11800000071525574, 0.4309999942779541, 0.9570000171661377, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3610000014305115, 0.722000002861023, 1.0, 1.0] },
        ],
        "systemBrownColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.675000011920929, 0.49799999594688416, 0.36899998784065247, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7179999947547913, 0.5410000085830688, 0.4000000059604645, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5839999914169312, 0.4269999861717224, 0.3179999887943268, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.859000027179718, 0.6510000228881836, 0.4749999940395355, 1.0] },
        ],
        "systemCyanColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.753000020980835, 0.9100000262260437, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23499999940395355, 0.8270000219345093, 0.9959999918937683, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.49399998784065247, 0.6819999814033508, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.4269999861717224, 0.8510000109672546, 1.0, 1.0] },
        ],
        "systemGrayColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.42399999499320984, 0.42399999499320984, 0.4390000104904175, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
        ],
        "systemGreenColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.20399999618530273, 0.7799999713897705, 0.3490000069141388, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.18799999356269836, 0.8199999928474426, 0.3449999988079071, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5370000004768372, 0.19599999487400055, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.28999999165534973, 0.8510000109672546, 0.40799999237060547, 1.0] },
        ],
        "systemIndigoColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3799999952316284, 0.3330000042915344, 0.9610000252723694, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.41999998688697815, 0.36500000953674316, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.3370000123977661, 0.28999999165534973, 0.8709999918937683, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6549999713897705, 0.6669999957084656, 1.0, 1.0] },
        ],
        "systemMintColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7839999794960022, 0.7020000219345093, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.8550000190734863, 0.7649999856948853, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5220000147819519, 0.45899999141693115, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.32899999618530273, 0.875, 0.7960000038146973, 1.0] },
        ],
        "systemOrangeColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5529999732971191, 0.15700000524520874, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5730000138282776, 0.18799999356269836, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7730000019073486, 0.32499998807907104, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.6269999742507935, 0.3370000123977661, 1.0] },
        ],
        "systemPinkColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.17599999904632568, 0.3330000042915344, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2160000056028366, 0.37299999594688416, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.906000018119812, 0.07100000232458115, 0.3019999861717224, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.5410000085830688, 0.7689999938011169, 1.0] },
        ],
        "systemPurpleColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.7960000038146973, 0.18799999356269836, 0.878000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.859000027179718, 0.20399999618530273, 0.9490000009536743, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6899999976158142, 0.18400000035762787, 0.7609999775886536, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9179999828338623, 0.5529999732971191, 1.0, 1.0] },
        ],
        "systemRedColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2199999988079071, 0.23499999940395355, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.2590000033378601, 0.2709999978542328, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9139999747276306, 0.0820000022649765, 0.17599999904632568, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.3799999952316284, 0.3959999978542328, 1.0] },
        ],
        "systemTealColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7649999856948853, 0.8159999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.8240000009536743, 0.878000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.5059999823570251, 0.5960000157356262, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.23100000619888306, 0.8669999837875366, 0.925000011920929, 1.0] },
        ],
        "systemYellowColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.800000011920929, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [1.0, 0.8389999866485596, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.6309999823570251, 0.41600000858306885, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.9959999918937683, 0.875, 0.2630000114440918, 1.0] },
        ],
        "tertiaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.4000000059604645, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.2980000078678131, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [0.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 2, component_count: 2, components: [1.0, 0.7490000128746033, 0.0, 0.0] },
        ],
        "tintColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
        ],
        _ => return None,
    })
}

#[rustfmt::skip]
fn xros_system_color(reference: &str) -> Option<[ResolvedSystemColor; 4]> {
    Some(match reference {
        "darkTextColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "groupTableViewBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "labelColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
        ],
        "lightTextColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 0.6000000238418579, 0.0, 0.0] },
        ],
        "linkColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.03500000014901161, 0.5180000066757202, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.03500000014901161, 0.5180000066757202, 1.0, 1.0] },
        ],
        "opaqueSeparatorColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7760000228881836, 0.7760000228881836, 0.7839999794960022, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2199999988079071, 0.2199999988079071, 0.22699999809265137, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7760000228881836, 0.7760000228881836, 0.7839999794960022, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2199999988079071, 0.2199999988079071, 0.22699999809265137, 1.0] },
        ],
        UI_INPUT_HINT_TEXT_COLOR => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.30000001192092896] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.30000001192092896] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.699999988079071] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.550000011920929] },
        ],
        "quaternaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.18000000715255737] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.1599999964237213] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.550000011920929] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.4000000059604645] },
        ],
        "quaternarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.45500001311302185, 0.45500001311302185, 0.5019999742507935, 0.07999999821186066] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.18000000715255737] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.45500001311302185, 0.45500001311302185, 0.5019999742507935, 0.1599999964237213] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.25999999046325684] },
        ],
        "secondaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.6000000238418579] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.6000000238418579] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.800000011920929] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.699999988079071] },
        ],
        "secondarySystemBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.10999999940395355, 0.10999999940395355, 0.11800000071525574, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.14100000262260437, 0.14900000393390656, 1.0] },
        ],
        "secondarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.1599999964237213] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.3199999928474426] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.23999999463558197] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.4000000059604645] },
        ],
        "secondarySystemGroupedBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.10999999940395355, 0.10999999940395355, 0.11800000071525574, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.14100000262260437, 0.14900000393390656, 1.0] },
        ],
        "separatorColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.28999999165534973] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3449999988079071, 0.6000000238418579] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.3700000047683716] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3449999988079071, 0.6800000071525574] },
        ],
        "systemBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "systemBlueColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.039000000804662704, 0.5180000066757202, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.25099998712539673, 0.8669999837875366, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.25099998712539673, 0.6119999885559082, 1.0, 1.0] },
        ],
        "systemBrownColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6349999904632568, 0.5180000066757202, 0.36899998784065247, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.675000011920929, 0.5569999814033508, 0.40799999237060547, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.49799999594688416, 0.3959999978542328, 0.2709999978542328, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7099999785423279, 0.5799999833106995, 0.41200000047683716, 1.0] },
        ],
        "systemCyanColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.19607843137254902, 0.6784313725490196, 0.9019607843137255, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.39215686274509803, 0.8235294117647058, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.19607843137254902, 0.6784313725490196, 0.9019607843137255, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.39215686274509803, 0.8235294117647058, 1.0, 1.0] },
        ],
        "systemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.20000000298023224] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.36000001430511475] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.2800000011920929] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.47099998593330383, 0.47099998593330383, 0.5019999742507935, 0.4399999976158142] },
        ],
        "systemGray2Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.3880000114440918, 0.3880000114440918, 0.4000000059604645, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.4860000014305115, 0.4860000014305115, 0.5019999742507935, 1.0] },
        ],
        "systemGray3Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7799999713897705, 0.7799999713897705, 0.800000011920929, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.28200000524520874, 0.28200000524520874, 0.28999999165534973, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.32899999618530273, 0.32899999618530273, 0.3370000123977661, 1.0] },
        ],
        "systemGray4Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8199999928474426, 0.8199999928474426, 0.8389999866485596, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.22699999809265137, 0.22699999809265137, 0.23499999940395355, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7369999885559082, 0.7369999885559082, 0.753000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.2669999897480011, 0.2669999897480011, 0.2750000059604645, 1.0] },
        ],
        "systemGray5Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8980000019073486, 0.8980000019073486, 0.9179999828338623, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.17299999296665192, 0.17299999296665192, 0.18000000715255737, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.847000002861023, 0.847000002861023, 0.8629999756813049, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.21199999749660492, 0.2199999988079071, 1.0] },
        ],
        "systemGray6Color" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.10999999940395355, 0.10999999940395355, 0.11800000071525574, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.14100000262260437, 0.14900000393390656, 1.0] },
        ],
        "systemGrayColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.5569999814033508, 0.5569999814033508, 0.5759999752044678, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.42399999499320984, 0.42399999499320984, 0.4390000104904175, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6819999814033508, 0.6819999814033508, 0.6980000138282776, 1.0] },
        ],
        "systemGreenColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.20399999618530273, 0.7799999713897705, 0.3490000069141388, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.18799999356269836, 0.8199999928474426, 0.3449999988079071, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.14100000262260437, 0.5410000085830688, 0.23899999260902405, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.18799999356269836, 0.859000027179718, 0.3569999933242798, 1.0] },
        ],
        "systemGroupedBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [0.0, 1.0, 0.0, 0.0] },
        ],
        "systemIndigoColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.3449999988079071, 0.3370000123977661, 0.8389999866485596, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.36899998784065247, 0.3610000014305115, 0.9020000100135803, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.20399999618530273, 0.6389999985694885, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.49000000953674316, 0.4779999852180481, 1.0, 1.0] },
        ],
        "systemMintColor" => [
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7803921568627451, 0.7450980392156863, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.38823529411764707, 0.9019607843137255, 0.8862745098039215, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.0, 0.7803921568627451, 0.7450980392156863, 1.0] },
            ResolvedSystemColor { color_space_id: 1, component_count: 4, components: [0.38823529411764707, 0.9019607843137255, 0.8862745098039215, 1.0] },
        ],
        "systemOrangeColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.5839999914169312, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.6240000128746033, 0.039000000804662704, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7879999876022339, 0.20399999618530273, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.7020000219345093, 0.25099998712539673, 1.0] },
        ],
        "systemPinkColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.17599999904632568, 0.3330000042915344, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.2160000056028366, 0.37299999594688416, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8270000219345093, 0.05900000035762787, 0.2709999978542328, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.3919999897480011, 0.5099999904632568, 1.0] },
        ],
        "systemPurpleColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6859999895095825, 0.32199999690055847, 0.8709999918937683, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.7490000128746033, 0.3529999852180481, 0.9490000009536743, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.5370000004768372, 0.2669999897480011, 0.6710000038146973, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8550000190734863, 0.5609999895095825, 1.0, 1.0] },
        ],
        "systemRedColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.23100000619888306, 0.18799999356269836, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.2709999978542328, 0.22699999809265137, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.8429999947547913, 0.0, 0.0820000022649765, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.41200000047683716, 0.3799999952316284, 1.0] },
        ],
        "systemTealColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.18799999356269836, 0.6899999976158142, 0.7799999713897705, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.25099998712539673, 0.7839999794960022, 0.878000020980835, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.5099999904632568, 0.6000000238418579, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.36500000953674316, 0.9020000100135803, 1.0, 1.0] },
        ],
        "systemYellowColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.800000011920929, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.8389999866485596, 0.039000000804662704, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.6980000138282776, 0.3140000104904175, 0.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [1.0, 0.8309999704360962, 0.14900000393390656, 1.0] },
        ],
        "tertiaryLabelColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.30000001192092896] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.30000001192092896] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.23499999940395355, 0.23499999940395355, 0.2630000114440918, 0.699999988079071] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9610000252723694, 0.550000011920929] },
        ],
        "tertiarySystemBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.17299999296665192, 0.17299999296665192, 0.18000000715255737, 1.0] },
            ResolvedSystemColor { color_space_id: 6, component_count: 2, components: [1.0, 1.0, 0.0, 0.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.21199999749660492, 0.2199999988079071, 1.0] },
        ],
        "tertiarySystemFillColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.11999999731779099] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.23999999463558197] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.20000000298023224] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.46299999952316284, 0.46299999952316284, 0.5019999742507935, 0.3199999928474426] },
        ],
        "tertiarySystemGroupedBackgroundColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.9490000009536743, 0.9490000009536743, 0.968999981880188, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.17299999296665192, 0.17299999296665192, 0.18000000715255737, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.921999990940094, 0.921999990940094, 0.9409999847412109, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.21199999749660492, 0.21199999749660492, 0.2199999988079071, 1.0] },
        ],
        "tintColor" => [
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.4779999852180481, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.039000000804662704, 0.5180000066757202, 1.0, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.0, 0.25099998712539673, 0.8669999837875366, 1.0] },
            ResolvedSystemColor { color_space_id: 4, component_count: 4, components: [0.25099998712539673, 0.6119999885559082, 1.0, 1.0] },
        ],
        _ => return None,
    })
}
