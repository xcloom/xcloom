//! Minimal CMS envelopes for test fixtures.

/// DER `ContentInfo` holding an unsigned `SignedData` (RFC 5652) whose `eContent` is `content`:
/// the shape of a `.mobileprovision` with no signer, for tests that read the signed property
/// list but do not verify a signature.
pub fn cms_signed_data(content: impl AsRef<[u8]>) -> Vec<u8> {
    let content = content.as_ref();
    const ID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    const ID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let encap = tlv(
        0x30,
        &[tlv(0x06, ID_DATA), tlv(0xa0, &tlv(0x04, content))].concat(),
    );
    let signed_data = tlv(
        0x30,
        &[
            tlv(0x02, &[0x01]), // version 1
            tlv(0x31, &[]),     // digestAlgorithms
            encap,
            tlv(0x31, &[]), // signerInfos
        ]
        .concat(),
    );
    tlv(
        0x30,
        &[tlv(0x06, ID_SIGNED_DATA), tlv(0xa0, &signed_data)].concat(),
    )
}

/// One DER TLV with a definite, minimal length.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = vec![tag];
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
    out.extend_from_slice(value);
    out
}
