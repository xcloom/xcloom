//! DER / CMS / X.509 / PKCS#10 parsing in `xcloom_sign::der_cms` and CoreEntitlements DER
//! decoding in `xcloom_core::macho`.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xcloom_sign::der_cms;

fuzz_target!(|data: &[u8]| {
    let _ = xcloom_core::macho::decode_der_entitlements_to_plist(data);
    let (cd, cms) = xcloom_fuzz::split_by_first_byte(data);
    let _ = der_cms::verify_apple_cms_signature(cms, cd);
    let _ = der_cms::verify_apple_cms_signature(data, b"");
    let _ = der_cms::extract_x509_meta(data);
    let _ = der_cms::extract_x509_issuer_and_serial(data);
    let _ = der_cms::verify_pkcs10_csr_der(data);
    let _ = der_cms::parse_certificates_pem_or_der(data);
    let _ = der_cms::CodeSignPrivateKey::from_pem_or_der(data);
});
