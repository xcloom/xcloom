use super::*;

#[test]
fn format_bytes_uses_decimal_units() {
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(999), "999 B");
    assert_eq!(format_bytes(1000), "1.0 KB");
    assert_eq!(format_bytes(2048), "2.0 KB");
    assert_eq!(format_bytes(352_800), "352.8 KB");
    assert_eq!(format_bytes(1_000_000), "1.00 MB");
    assert_eq!(format_bytes(11_937_741), "11.94 MB");
    assert_eq!(format_bytes(14_600_000_000), "14.60 GB");
    assert_eq!(format_bytes(2_000_000_000_000), "2.00 TB");
}

#[test]
fn format_bytes_moves_to_the_next_unit_when_rounding_reaches_1000() {
    assert_eq!(format_bytes(999_960), "1.00 MB");
    assert_eq!(format_bytes(999_994_999), "999.99 MB");
    assert_eq!(format_bytes(999_995_000), "1.00 GB");
}

#[test]
fn format_signed_bytes_prefixes_the_sign() {
    assert_eq!(format_signed_bytes(1500), "+1.5 KB");
    assert_eq!(format_signed_bytes(-3_400_000), "-3.40 MB");
    assert_eq!(format_signed_bytes(0), "0 B");
    assert_eq!(format_signed_bytes(i64::MIN), "-9223372.04 TB");
}

#[test]
fn format_bytes_binary_uses_kib_mib_gib_labels() {
    assert_eq!(format_bytes_binary(0), "0 B");
    assert_eq!(format_bytes_binary(1023), "1023 B");
    assert_eq!(format_bytes_binary(1024), "1.0 KiB");
    assert_eq!(format_bytes_binary(303_104), "296.0 KiB");
    assert_eq!(format_bytes_binary(4_404_019), "4.2 MiB");
    assert_eq!(format_bytes_binary(105_906_176), "101.0 MiB");
    assert_eq!(format_bytes_binary(15_676_630_630), "14.6 GiB");
    assert_eq!(format_bytes_binary(3 << 40), "3.0 TiB");
    assert_eq!(format_bytes_binary(u64::MAX), "16777216.0 TiB");
}

#[test]
fn format_bytes_binary_moves_to_the_next_unit_when_rounding_reaches_1024() {
    assert_eq!(format_bytes_binary(1_048_575), "1.0 MiB");
    assert_eq!(format_bytes_binary(1_048_524), "1023.9 KiB");
    assert_eq!(format_bytes_binary((1 << 30) - 1), "1.0 GiB");
}
