//! Bounded text types: validated ASCII labels and truncating byte strings.

use core::fmt;
use core::hash::{Hash, Hasher};

use crate::Error;

/// Maximum length of a protocol label in bytes.
pub const MAX_PROTOCOL_LABEL_LEN: usize = 16;
/// Maximum length of an authorization reference in bytes.
pub const MAX_AUTHORIZATION_LEN: usize = 32;
/// Maximum stored length of a banner in bytes (longer input is truncated).
pub const MAX_BANNER_LEN: usize = 64;
/// Maximum stored length of a product string in bytes (longer input is truncated).
pub const MAX_PRODUCT_LEN: usize = 32;
/// Maximum stored length of a version string in bytes (longer input is truncated).
pub const MAX_VERSION_LEN: usize = 16;

/// Returns `true` for bytes permitted in a [`Label`]: ASCII letters, digits
/// and `-` `_` `.` `:` `/` `+`.
#[must_use]
pub const fn is_label_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'/' | b'+')
}

/// A non-empty ASCII label of at most `min(N, 255)` bytes.
///
/// Permitted characters: `[A-Za-z0-9._:/+-]`. The restricted set keeps labels
/// safe to embed in JSON, CSV or log lines without escaping and rules out
/// whitespace and control characters.
#[derive(Clone, Copy)]
pub struct Label<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> Label<N> {
    /// Validates and copies `s`.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyField`] if `s` is empty, [`Error::FieldTooLong`] if it
    /// exceeds the capacity, [`Error::InvalidCharacter`] for any byte outside
    /// the permitted set.
    pub fn new(s: &str) -> Result<Self, Error> {
        let bytes = s.as_bytes();
        if bytes.is_empty() {
            return Err(Error::EmptyField);
        }
        if bytes.len() > N {
            return Err(Error::FieldTooLong);
        }
        let len = u8::try_from(bytes.len()).map_err(|_| Error::FieldTooLong)?;
        if !bytes.iter().all(|&b| is_label_byte(b)) {
            return Err(Error::InvalidCharacter);
        }
        let mut buf = [0u8; N];
        let dst = buf.get_mut(..bytes.len()).ok_or(Error::FieldTooLong)?;
        dst.copy_from_slice(bytes);
        Ok(Self { buf, len })
    }

    /// The label bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// The label as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only ASCII bytes are ever stored, so this cannot fail; fall back to
        // an empty string rather than panicking.
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// Length in bytes (never zero).
    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// Always `false`; labels are never empty. Provided for API symmetry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// ASCII case-insensitive comparison with `other`.
    #[must_use]
    pub fn eq_ignore_ascii_case(&self, other: &str) -> bool {
        self.as_bytes().eq_ignore_ascii_case(other.as_bytes())
    }
}

impl<const N: usize> PartialEq for Label<N> {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl<const N: usize> Eq for Label<N> {}

impl<const N: usize> Hash for Label<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl<const N: usize> fmt::Debug for Label<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Label").field(&self.as_str()).finish()
    }
}

impl<const N: usize> fmt::Display for Label<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A caller-supplied protocol label such as `http`, `ssh` or `mqtt`.
pub type ProtocolLabel = Label<MAX_PROTOCOL_LABEL_LEN>;

/// Mandatory engagement/scope reference proving a record was explicitly
/// authorized (for example `ENG-2026-001`).
///
/// The crate cannot verify that the reference corresponds to a real
/// authorization; it guarantees that one was supplied and stays attached to
/// the record.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AuthorizationRef(Label<MAX_AUTHORIZATION_LEN>);

impl AuthorizationRef {
    /// Validates an authorization reference.
    ///
    /// # Errors
    ///
    /// [`Error::MissingAuthorization`] if `s` is empty; otherwise the errors of
    /// [`Label::new`].
    pub fn new(s: &str) -> Result<Self, Error> {
        if s.is_empty() {
            return Err(Error::MissingAuthorization);
        }
        Label::new(s).map(Self)
    }

    /// The reference as `&str`.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for AuthorizationRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("AuthorizationRef").field(&self.as_str()).finish()
    }
}

impl fmt::Display for AuthorizationRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Raw bytes reported by a remote service (banner, product, version), stored
/// up to `min(N, 255)` bytes. Longer input is truncated and flagged.
///
/// Content is arbitrary and possibly hostile: it is escaped on export and
/// redacted by `Debug` (only the length is shown).
#[derive(Clone, Copy)]
pub struct BoundedText<const N: usize> {
    buf: [u8; N],
    len: u8,
    truncated: bool,
}

impl<const N: usize> BoundedText<N> {
    /// Copies up to the capacity from `bytes`; never fails.
    #[must_use]
    pub fn new_truncating(bytes: &[u8]) -> Self {
        let cap = if N < 255 { N } else { 255 };
        let take = if bytes.len() < cap { bytes.len() } else { cap };
        let mut buf = [0u8; N];
        if let (Some(dst), Some(src)) = (buf.get_mut(..take), bytes.get(..take)) {
            dst.copy_from_slice(src);
        }
        Self {
            buf,
            // `take <= 255` by construction.
            len: u8::try_from(take).unwrap_or(u8::MAX),
            truncated: bytes.len() > take,
        }
    }

    /// The stored bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Stored length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    /// `true` when no bytes are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `true` when the input was longer than the capacity.
    #[must_use]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
}

impl<const N: usize> PartialEq for BoundedText<N> {
    fn eq(&self, other: &Self) -> bool {
        self.truncated == other.truncated && self.as_bytes() == other.as_bytes()
    }
}
impl<const N: usize> Eq for BoundedText<N> {}

impl<const N: usize> Hash for BoundedText<N> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
        self.truncated.hash(state);
    }
}

impl<const N: usize> fmt::Debug for BoundedText<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedText")
            .field("len", &self.len)
            .field("truncated", &self.truncated)
            .finish_non_exhaustive()
    }
}

/// Banner text (first bytes a service sent), capacity [`MAX_BANNER_LEN`].
pub type BannerText = BoundedText<MAX_BANNER_LEN>;
/// Product name, capacity [`MAX_PRODUCT_LEN`].
pub type ProductText = BoundedText<MAX_PRODUCT_LEN>;
/// Version string, capacity [`MAX_VERSION_LEN`].
pub type VersionText = BoundedText<MAX_VERSION_LEN>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn label_accepts_permitted_set() {
        let l = ProtocolLabel::new("http/1.1+tls").unwrap();
        assert_eq!(l.as_str(), "http/1.1+tls");
        assert_eq!(l.len(), 12);
        assert!(!l.is_empty());
    }

    #[test]
    fn label_rejects_empty_space_quote_and_non_ascii() {
        assert_eq!(ProtocolLabel::new(""), Err(Error::EmptyField));
        assert_eq!(ProtocolLabel::new("a b"), Err(Error::InvalidCharacter));
        assert_eq!(ProtocolLabel::new("a\"b"), Err(Error::InvalidCharacter));
        assert_eq!(ProtocolLabel::new("a\\b"), Err(Error::InvalidCharacter));
        assert_eq!(ProtocolLabel::new("caf\u{e9}"), Err(Error::InvalidCharacter));
        assert_eq!(ProtocolLabel::new("a\nb"), Err(Error::InvalidCharacter));
    }

    #[test]
    fn label_length_boundaries() {
        let max = "a".repeat(MAX_PROTOCOL_LABEL_LEN);
        let over = "a".repeat(MAX_PROTOCOL_LABEL_LEN + 1);
        assert_eq!(ProtocolLabel::new(&max).unwrap().len(), MAX_PROTOCOL_LABEL_LEN);
        assert_eq!(ProtocolLabel::new(&over), Err(Error::FieldTooLong));
        assert_eq!(ProtocolLabel::new("a").unwrap().len(), 1);
    }

    #[test]
    fn label_capacity_above_255_is_capped() {
        let s = "a".repeat(256);
        assert_eq!(Label::<300>::new(&s), Err(Error::FieldTooLong));
        let ok = "a".repeat(255);
        assert_eq!(Label::<300>::new(&ok).unwrap().len(), 255);
    }

    #[test]
    fn label_case_insensitive_compare() {
        let l = ProtocolLabel::new("HTTP").unwrap();
        assert!(l.eq_ignore_ascii_case("http"));
        assert!(!l.eq_ignore_ascii_case("https"));
    }

    #[test]
    fn authorization_ref_requires_value() {
        assert_eq!(AuthorizationRef::new(""), Err(Error::MissingAuthorization));
        assert_eq!(AuthorizationRef::new("ENG 1"), Err(Error::InvalidCharacter));
        let max = "E".repeat(MAX_AUTHORIZATION_LEN);
        assert!(AuthorizationRef::new(&max).is_ok());
        let over = "E".repeat(MAX_AUTHORIZATION_LEN + 1);
        assert_eq!(AuthorizationRef::new(&over), Err(Error::FieldTooLong));
        assert_eq!(AuthorizationRef::new("ENG-2026-001").unwrap().as_str(), "ENG-2026-001");
    }

    #[test]
    fn bounded_text_truncates_and_flags() {
        let exact = [b'x'; MAX_VERSION_LEN];
        let v = VersionText::new_truncating(&exact);
        assert_eq!(v.len(), MAX_VERSION_LEN);
        assert!(!v.is_truncated());

        let long = [b'y'; MAX_VERSION_LEN + 1];
        let v = VersionText::new_truncating(&long);
        assert_eq!(v.len(), MAX_VERSION_LEN);
        assert!(v.is_truncated());

        let empty = VersionText::new_truncating(&[]);
        assert!(empty.is_empty());
        assert!(!empty.is_truncated());
    }

    #[test]
    fn bounded_text_equality_includes_truncation_flag() {
        let a = VersionText::new_truncating(&[b'z'; MAX_VERSION_LEN]);
        let b = VersionText::new_truncating(&[b'z'; MAX_VERSION_LEN + 4]);
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a, b);
    }

    #[test]
    fn bounded_text_debug_redacts_content() {
        let t = BannerText::new_truncating(b"token=SYNTHETIC-SECRET");
        let dbg = format!("{t:?}");
        assert!(!dbg.contains("SYNTHETIC"));
        assert!(dbg.contains("len"));
    }
}
