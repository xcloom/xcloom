use super::*;
use p256::elliptic_curve::PrimeField;

const URL: &str = "xcloom://edge-pair?relay=https%3A%2F%2Fr.example&room=rm_1&host_pub=x";

fn key(n: u8) -> TunnelKeyPair {
    TunnelKeyPair::from_secret_scalar_bytes(&[n; 32]).unwrap()
}

#[test]
fn slot_is_pclh_and_32_hex_and_ignores_the_base64_spelling() {
    let k = key(7);
    let slot = k.host_pair_slot();
    assert!(is_host_pair_slot_id(&slot), "{slot}");
    assert_eq!(slot.len(), HOST_PAIR_SLOT_PREFIX.len() + HOST_PAIR_SLOT_HEX);

    // By hand: the label, then the padded standard base64 of the 65 bytes.
    let std_b64 = k.public_key_x963_b64();
    assert!(std_b64.ends_with('='));
    let digest = hex::encode(Sha256::digest(
        format!("{HOST_PAIR_SLOT_LABEL_V1}{std_b64}").as_bytes(),
    ));
    assert_eq!(slot, format!("pclh_{}", &digest[..32]));

    let url_b64 = B64_URL.encode(k.public_key_x963());
    assert_eq!(
        derive_host_pair_slot_b64(&url_b64).as_deref(),
        Some(slot.as_str())
    );
    assert_eq!(
        derive_host_pair_slot_b64(&std_b64).as_deref(),
        Some(slot.as_str())
    );
    assert_ne!(key(8).host_pair_slot(), slot);
    assert_eq!(derive_host_pair_slot_b64("BA"), None);
    assert_eq!(derive_host_pair_slot_b64(&B64_STD.encode([4u8; 65])), None);
}

#[test]
fn slot_id_shape() {
    let hex32 = "0123456789abcdef0123456789abcdef";
    assert!(is_host_pair_slot_id(&format!("pclh_{hex32}")));
    for bad in [
        format!("pclh_{}", &hex32[..31]),
        format!("pclh_{hex32}0"),
        format!("pclh_{}", hex32.to_uppercase()),
        format!("pcl_{hex32}"),
        format!("PCLH_{hex32}"),
        format!("pclh_{}g", &hex32[..31]),
        String::new(),
    ] {
        assert!(!is_host_pair_slot_id(&bad), "{bad}");
    }
}

#[test]
fn message_is_the_label_then_newline_separated_fields() {
    assert_eq!(
        host_pair_slot_message("pclh_ab", "123456", URL),
        format!("xcloom-pair-slot-v1\npclh_ab\n123456\n{URL}").into_bytes()
    );
}

#[test]
fn signature_verifies_only_for_the_same_key_and_fields() {
    let k = key(7);
    let slot = k.host_pair_slot();
    let pub_raw = k.public_key_x963();
    let sig_b64 = k.sign_host_pair_slot(&slot, "482915", URL);
    assert_eq!(
        sig_b64,
        k.sign_host_pair_slot(&slot, "482915", URL),
        "RFC 6979 signatures are deterministic"
    );
    let sig = B64_STD.decode(&sig_b64).unwrap();
    assert_eq!(sig.len(), HOST_PAIR_SIG_LEN);
    assert!(verify_host_pair_slot_sig(
        &pub_raw, &slot, "482915", URL, &sig
    ));

    let other = key(9).public_key_x963();
    assert!(!verify_host_pair_slot_sig(
        &other, &slot, "482915", URL, &sig
    ));
    assert!(!verify_host_pair_slot_sig(
        &pub_raw, &slot, "482916", URL, &sig
    ));
    assert!(!verify_host_pair_slot_sig(
        &pub_raw,
        &key(9).host_pair_slot(),
        "482915",
        URL,
        &sig
    ));
    assert!(!verify_host_pair_slot_sig(
        &pub_raw,
        &slot,
        "482915",
        &format!("{URL}&x=1"),
        &sig
    ));
    let mut flipped = sig.clone();
    flipped[10] ^= 1;
    assert!(!verify_host_pair_slot_sig(
        &pub_raw, &slot, "482915", URL, &flipped
    ));
    assert!(!verify_host_pair_slot_sig(
        &pub_raw,
        &slot,
        "482915",
        URL,
        &sig[..63]
    ));
    assert!(!verify_host_pair_slot_sig(
        &pub_raw, &slot, "482915", URL, &[0u8; 64]
    ));
    assert!(!verify_host_pair_slot_sig(
        &pub_raw[..64],
        &slot,
        "482915",
        URL,
        &sig
    ));
}

#[test]
fn high_s_signature_also_verifies_like_webcrypto() {
    let k = key(7);
    let slot = k.host_pair_slot();
    let sig = B64_STD
        .decode(k.sign_host_pair_slot(&slot, "000001", URL))
        .unwrap();
    let parsed = Signature::from_slice(&sig).unwrap();
    let (r, s) = parsed.split_scalars();
    let neg_s = -*s.as_ref();
    let mirrored = Signature::from_scalars(r.to_repr(), neg_s.to_repr()).unwrap();
    assert_ne!(mirrored.to_bytes()[..], sig[..]);
    assert!(verify_host_pair_slot_sig(
        &k.public_key_x963(),
        &slot,
        "000001",
        URL,
        &mirrored.to_bytes()
    ));
}
