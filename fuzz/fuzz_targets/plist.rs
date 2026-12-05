//! plist parsing: format-preserving reader (`xcloom_core::plist_ext`), CMS-wrapped
//! `.mobileprovision` plist extraction, provisioning-profile metadata, and `.xcframework`
//! `Info.plist` slice parsing.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_core::plist_ext;
use xcloom_fuzz::scratch_file;

fuzz_target!(|data: &[u8]| {
    let p = scratch_file("plist.plist", data);
    if let Ok((dict, fmt)) = plist_ext::read_plist_preserving_format(&p) {
        let out = scratch_file("plist.out.plist", b"");
        if plist_ext::write_plist_with_format(&out, &dict, fmt).is_ok() {
            let _ = plist_ext::read_plist_preserving_format(&out);
        }
    }
    let _ = plist_ext::extract_cms_plist(data);
    let _ = xcloom_sign::ProvisioningProfileMeta::from_file(&p);
    let _ = xcloom_direct::xcframework::parse_xcframework_info_plist_bytes(data);
});
