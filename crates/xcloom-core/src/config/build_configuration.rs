//! The one rule for a build configuration name a caller passes to a remote build (`Debug`,
//! `Release`, `Staging`): the control plane checks it when a build is requested, and the worker
//! checks it again before it reaches `xcodebuild -configuration`.

/// Longest configuration name accepted.
pub const MAX_CONFIGURATION_NAME_LEN: usize = 128;

/// Whether `name` (already trimmed) may be passed as an Xcode build configuration: 1 to
/// [`MAX_CONFIGURATION_NAME_LEN`] bytes, not starting with `-` (it would read as a flag), and no
/// `=` (a build setting), `/` or `\` (a path), `..`, or control character.
pub fn is_valid_configuration_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CONFIGURATION_NAME_LEN
        && !name.starts_with('-')
        && !name.contains(['=', '/', '\\'])
        && !name.contains("..")
        && !name.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_names_are_plain_words() {
        for ok in [
            "Debug",
            "Release",
            "Staging",
            "App Store",
            "QA-1",
            "Beta_2",
            "Ré.lease",
        ] {
            assert!(is_valid_configuration_name(ok), "{ok:?}");
        }
        let long = "a".repeat(MAX_CONFIGURATION_NAME_LEN);
        assert!(is_valid_configuration_name(&long));
        for bad in [
            "",
            "-quiet",
            "--derivedDataPath",
            "A=B",
            "OTHER_LDFLAGS=-x",
            "../Release",
            "Rel..ease",
            "a/b",
            "a\\b",
            "Re\nlease",
            "Tab\t",
            &"a".repeat(MAX_CONFIGURATION_NAME_LEN + 1),
        ] {
            assert!(!is_valid_configuration_name(bad), "{bad:?}");
        }
    }
}
