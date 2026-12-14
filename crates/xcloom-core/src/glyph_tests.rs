use super::{glyph_5x7, glyph_5x7_or_blank, UNKNOWN_GLYPH_5X7};
use std::collections::HashSet;

#[test]
fn glyph_5x7_covers_uppercase_lowercase_folding_and_digits() {
    let mut seen_letters: HashSet<[u8; 7]> = HashSet::new();
    for upper in 'A'..='Z' {
        let lower = upper.to_ascii_lowercase();
        let rows = glyph_5x7(upper).unwrap_or_else(|| panic!("missing glyph for '{upper}'"));
        assert!(
            rows.iter().any(|&r| r != 0),
            "letter '{upper}' glyph must not be blank"
        );
        assert!(
            rows.iter().all(|&r| r <= 0b11111),
            "letter '{upper}' glyph exceeds 5-bit width"
        );
        assert_eq!(
            glyph_5x7(lower),
            Some(rows),
            "lowercase '{lower}' must fold to '{upper}'"
        );
        assert_eq!(glyph_5x7_or_blank(lower), rows);
        assert!(seen_letters.insert(rows), "duplicate glyph for '{upper}'");
    }
    assert_eq!(seen_letters.len(), 26);

    let mut seen_digits: HashSet<[u8; 7]> = HashSet::new();
    for digit in '0'..='9' {
        let rows = glyph_5x7(digit).unwrap_or_else(|| panic!("missing glyph for '{digit}'"));
        assert!(rows.iter().any(|&r| r != 0));
        assert!(rows.iter().all(|&r| r <= 0b11111));
        assert_eq!(glyph_5x7_or_blank(digit), rows);
        assert!(seen_digits.insert(rows), "duplicate glyph for '{digit}'");
    }
    assert_eq!(seen_digits.len(), 10);
}

#[test]
fn glyph_5x7_handles_punctuation_space_and_unknown_fallback() {
    let punctuation = ['+', '-', ':', '.', '/', '(', ')', '_', '*'];
    let mut seen: HashSet<[u8; 7]> = HashSet::new();
    for ch in punctuation {
        let rows = glyph_5x7(ch).unwrap_or_else(|| panic!("missing punctuation glyph for '{ch}'"));
        assert!(rows.iter().any(|&r| r != 0));
        assert!(rows.iter().all(|&r| r <= 0b11111));
        assert_eq!(glyph_5x7_or_blank(ch), rows);
        assert!(seen.insert(rows), "duplicate punctuation glyph for '{ch}'");
    }
    assert_eq!(glyph_5x7('-').unwrap()[3], 0b11111);
    assert_eq!(glyph_5x7('_').unwrap()[6], 0b11111);
    assert_eq!(glyph_5x7(' '), Some([0; 7]));
    assert_eq!(glyph_5x7_or_blank(' '), [0; 7]);

    for unknown in ['@', '!', '?', '[', ']', '~', '\n', '\t', 'é', '中', '🚀'] {
        assert_eq!(
            glyph_5x7(unknown),
            None,
            "unexpected glyph for unsupported char {unknown:?}"
        );
        assert_eq!(
            glyph_5x7_or_blank(unknown),
            [0; 7],
            "glyph_5x7_or_blank must return blank cell for {unknown:?}"
        );
    }

    assert!(UNKNOWN_GLYPH_5X7.iter().all(|&r| r <= 0b11111));
    assert_eq!(UNKNOWN_GLYPH_5X7[0], 0b11111);
    assert_eq!(UNKNOWN_GLYPH_5X7[6], 0b11111);
}
