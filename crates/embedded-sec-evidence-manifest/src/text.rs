//! Character-set policies for manifest strings.

/// Maximum length of the case id and the creator tool id, in bytes.
pub const MAX_ID_LEN: usize = 64;
/// Maximum length of an artifact id (file name), in bytes.
pub const MAX_ARTIFACT_ID_LEN: usize = 128;
/// Maximum length of a source description, in bytes.
pub const MAX_SOURCE_LEN: usize = 128;

/// Case and tool ids: 1..=[`MAX_ID_LEN`] bytes of `[A-Za-z0-9._:/+-]`.
#[must_use]
pub fn is_valid_identifier(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_ID_LEN
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'+' | b'-'))
}

/// Artifact ids (file names) shared by the JSON writer and the
/// `sha256sum` reader/writer:
///
/// - 1..=[`MAX_ARTIFACT_ID_LEN`] bytes;
/// - `/`-separated components of `[A-Za-z0-9._-]`;
/// - no empty, `.` or `..` component (so no leading/trailing `/`, no `//`,
///   no path traversal);
/// - must not start with `-` (avoids option confusion in shell tools).
///
/// Spaces, backslashes, control characters and non-ASCII are rejected, so a
/// valid id never needs escaping in either output format.
#[must_use]
pub fn is_valid_artifact_id(text: &str) -> bool {
    if text.is_empty() || text.len() > MAX_ARTIFACT_ID_LEN || text.starts_with('-') {
        return false;
    }
    text.split('/').all(|component| {
        !component.is_empty()
            && component != "."
            && component != ".."
            && component
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

/// Source descriptions: 1..=[`MAX_SOURCE_LEN`] bytes of printable ASCII
/// (`0x20..=0x7E`). Quotes and backslashes are allowed (escaped in JSON).
#[must_use]
pub fn is_valid_source(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_SOURCE_LEN
        && text.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers() {
        assert!(is_valid_identifier("CASE-2026-001"));
        assert!(is_valid_identifier("embedded-sec-demo/0.1+build:1"));
        assert!(is_valid_identifier(&"a".repeat(MAX_ID_LEN)));
        assert!(!is_valid_identifier(&"a".repeat(MAX_ID_LEN + 1)));
        assert!(!is_valid_identifier(""));
        assert!(!is_valid_identifier("a b"));
        assert!(!is_valid_identifier("a\"b"));
    }

    #[test]
    fn artifact_ids() {
        for ok in ["fw.bin", "dumps/flash_0.bin", "a", "a/b/c", "x..y", ".hidden"] {
            assert!(is_valid_artifact_id(ok), "{ok}");
        }
        let max = "a".repeat(MAX_ARTIFACT_ID_LEN);
        assert!(is_valid_artifact_id(&max));
        let too_long = "a".repeat(MAX_ARTIFACT_ID_LEN + 1);
        assert!(!is_valid_artifact_id(&too_long));
        for bad in [
            "", "/abs", "trail/", "a//b", "../x", "a/../b", "./a", "a/.", "-rf", "a b",
            "a\\b", "a\nb", "a\tb", "caf\u{e9}", "a*b",
        ] {
            assert!(!is_valid_artifact_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn sources() {
        assert!(is_valid_source("bench reader \"A\" \\ port 1"));
        assert!(is_valid_source(&"~".repeat(MAX_SOURCE_LEN)));
        assert!(!is_valid_source(&"~".repeat(MAX_SOURCE_LEN + 1)));
        assert!(!is_valid_source(""));
        assert!(!is_valid_source("a\nb"));
        assert!(!is_valid_source("\u{7f}"));
        assert!(!is_valid_source("\u{e9}"));
    }
}
