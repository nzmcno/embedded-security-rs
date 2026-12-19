//! The fixed-size [`Record`] type and its parts.

use core::fmt;

use crate::Error;

/// Maximum actor/subject identifier length in bytes.
pub const MAX_IDENT_LEN: usize = 32;
/// Maximum field key length in bytes.
pub const MAX_KEY_LEN: usize = 16;
/// Maximum text field value length in bytes.
pub const MAX_TEXT_LEN: usize = 32;
/// Maximum number of fields per record.
pub const MAX_FIELDS: usize = 4;

/// Event kind code. Known codes have associated constants; any other `u16`
/// is preserved unchanged (applications should use `0x8000..=0xFFFF`).
///
/// A newtype rather than an enum so that encoding is canonical: there is no
/// way to express the same code in two ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EventKind(pub u16);

impl EventKind {
    /// Device or tool started.
    pub const STARTUP: Self = Self(0x0001);
    /// Device or tool stopped.
    pub const SHUTDOWN: Self = Self(0x0002);
    /// Configuration changed.
    pub const CONFIG_CHANGE: Self = Self(0x0003);
    /// An authorization scope decision was made.
    pub const SCOPE_CHECK: Self = Self(0x0004);
    /// An operation started.
    pub const OPERATION_STARTED: Self = Self(0x0005);
    /// An operation completed.
    pub const OPERATION_COMPLETED: Self = Self(0x0006);
    /// A finding was raised.
    pub const FINDING_RAISED: Self = Self(0x0007);
    /// Data was exported.
    pub const EXPORT: Self = Self(0x0008);
    /// An integrity check ran.
    pub const INTEGRITY_CHECK: Self = Self(0x0009);
    /// An error occurred.
    pub const ERROR: Self = Self(0x000A);

    /// The numeric code.
    #[must_use]
    pub const fn code(self) -> u16 {
        self.0
    }

    /// Stable snake_case name for known codes.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        match self.0 {
            0x0001 => Some("startup"),
            0x0002 => Some("shutdown"),
            0x0003 => Some("config_change"),
            0x0004 => Some("scope_check"),
            0x0005 => Some("operation_started"),
            0x0006 => Some("operation_completed"),
            0x0007 => Some("finding_raised"),
            0x0008 => Some("export"),
            0x0009 => Some("integrity_check"),
            0x000A => Some("error"),
            _ => None,
        }
    }
}

/// Outcome of the recorded event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Outcome {
    /// Succeeded.
    Success,
    /// Failed.
    Failure,
    /// Refused by policy.
    Denied,
    /// Internal error.
    Error,
    /// Informational, no success/failure semantics.
    Info,
}

impl Outcome {
    /// Binary code (format v1).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::Failure => 1,
            Self::Denied => 2,
            Self::Error => 3,
            Self::Info => 4,
        }
    }

    /// Parses a binary code; `None` for unknown codes (invalid in format v1).
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Success),
            1 => Some(Self::Failure),
            2 => Some(Self::Denied),
            3 => Some(Self::Error),
            4 => Some(Self::Info),
            _ => None,
        }
    }

    /// Stable lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Denied => "denied",
            Self::Error => "error",
            Self::Info => "info",
        }
    }
}

/// Sensitivity of an identifier or field value, ordered
/// `Public < Internal < Sensitive`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Sensitivity {
    /// Safe to publish.
    Public,
    /// Internal to the assessment team.
    Internal,
    /// Personal data or secrets; redacted by default in JSON exports.
    Sensitive,
}

impl Sensitivity {
    /// Binary code (format v1).
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Public => 0,
            Self::Internal => 1,
            Self::Sensitive => 2,
        }
    }

    /// Parses a binary code; `None` for unknown codes.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<Self> {
        match code {
            0 => Some(Self::Public),
            1 => Some(Self::Internal),
            2 => Some(Self::Sensitive),
            _ => None,
        }
    }
}

/// UTF-8 text of at most [`MAX_TEXT_LEN`] bytes, stored inline.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ShortText {
    // Invariant: len <= MAX_TEXT_LEN, bytes[..len] valid UTF-8, bytes[len..] zero.
    len: u8,
    bytes: [u8; MAX_TEXT_LEN],
}

impl ShortText {
    /// Copies `text`.
    ///
    /// # Errors
    ///
    /// [`Error::TextTooLong`] for more than [`MAX_TEXT_LEN`] bytes.
    pub fn new(text: &str) -> Result<Self, Error> {
        let src = text.as_bytes();
        let mut bytes = [0u8; MAX_TEXT_LEN];
        let dst = bytes.get_mut(..src.len()).ok_or(Error::TextTooLong)?;
        dst.copy_from_slice(src);
        let len = u8::try_from(src.len()).map_err(|_| Error::TextTooLong)?;
        Ok(Self { len, bytes })
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// The text bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// Length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// `true` when empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for ShortText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

/// An actor or subject identifier with its sensitivity.
///
/// `Debug` prints the text only when the sensitivity is `Public`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ident {
    text: ShortText,
    sensitivity: Sensitivity,
}

impl Ident {
    /// Creates an identifier of 1..=[`MAX_IDENT_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyIdent`] or [`Error::TextTooLong`].
    pub fn new(text: &str, sensitivity: Sensitivity) -> Result<Self, Error> {
        if text.is_empty() {
            return Err(Error::EmptyIdent);
        }
        Ok(Self {
            text: ShortText::new(text)?,
            sensitivity,
        })
    }

    /// The raw, unredacted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.text.as_str()
    }

    /// Sensitivity.
    #[must_use]
    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
}

impl fmt::Debug for Ident {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Ident");
        if self.sensitivity == Sensitivity::Public {
            d.field("text", &self.text);
        } else {
            d.field("text", &"<redacted>");
        }
        d.field("sensitivity", &self.sensitivity).finish()
    }
}

/// `true` if `key` is a valid field key: 1..=16 bytes, first `a-z`, rest
/// `a-z`, `0-9`, `_`, `.`, `-`.
#[must_use]
pub fn is_valid_key(key: &[u8]) -> bool {
    let Some((&first, rest)) = key.split_first() else {
        return false;
    };
    key.len() <= MAX_KEY_LEN
        && first.is_ascii_lowercase()
        && rest
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
}

/// A validated field key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldKey {
    // Invariant: len in 0..=MAX_KEY_LEN (0 only for internal placeholders),
    // bytes[..len] valid per `is_valid_key`, bytes[len..] zero.
    len: u8,
    bytes: [u8; MAX_KEY_LEN],
}

impl FieldKey {
    const PLACEHOLDER: Self = Self {
        len: 0,
        bytes: [0; MAX_KEY_LEN],
    };

    /// Validates and copies a key.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`].
    pub fn new(key: &str) -> Result<Self, Error> {
        Self::from_bytes(key.as_bytes()).ok_or(Error::InvalidKey)
    }

    pub(crate) fn from_bytes(src: &[u8]) -> Option<Self> {
        if !is_valid_key(src) {
            return None;
        }
        let mut bytes = [0u8; MAX_KEY_LEN];
        bytes.get_mut(..src.len())?.copy_from_slice(src);
        let len = u8::try_from(src.len()).ok()?;
        Some(Self { len, bytes })
    }

    /// The key text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }

    /// The key bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..usize::from(self.len)).unwrap_or(&[])
    }
}

impl fmt::Debug for FieldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self.as_str(), f)
    }
}

/// A field value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FieldValue {
    /// Unsigned integer (binary tag 0).
    U64(u64),
    /// Signed integer (binary tag 1).
    I64(i64),
    /// Boolean (binary tag 2).
    Bool(bool),
    /// Short text (binary tag 3).
    Text(ShortText),
}

impl FieldValue {
    /// Text value helper.
    ///
    /// # Errors
    ///
    /// [`Error::TextTooLong`] for more than [`MAX_TEXT_LEN`] bytes.
    pub fn text(text: &str) -> Result<Self, Error> {
        ShortText::new(text).map(Self::Text)
    }

    /// Binary tag (format v1).
    #[must_use]
    pub const fn tag(&self) -> u8 {
        match self {
            Self::U64(_) => 0,
            Self::I64(_) => 1,
            Self::Bool(_) => 2,
            Self::Text(_) => 3,
        }
    }
}

/// A key/value pair with a sensitivity flag.
///
/// `Debug` prints the value only when the sensitivity is `Public`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Field {
    key: FieldKey,
    value: FieldValue,
    sensitivity: Sensitivity,
}

impl Field {
    const PLACEHOLDER: Self = Self {
        key: FieldKey::PLACEHOLDER,
        value: FieldValue::U64(0),
        sensitivity: Sensitivity::Public,
    };

    /// Creates a field.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] if `key` violates the key charset/length.
    pub fn new(key: &str, value: FieldValue, sensitivity: Sensitivity) -> Result<Self, Error> {
        Ok(Self {
            key: FieldKey::new(key)?,
            value,
            sensitivity,
        })
    }

    pub(crate) const fn from_parts(key: FieldKey, value: FieldValue, sensitivity: Sensitivity) -> Self {
        Self {
            key,
            value,
            sensitivity,
        }
    }

    /// The key.
    #[must_use]
    pub const fn key(&self) -> &FieldKey {
        &self.key
    }

    /// The raw, unredacted value.
    #[must_use]
    pub const fn value(&self) -> &FieldValue {
        &self.value
    }

    /// Sensitivity.
    #[must_use]
    pub const fn sensitivity(&self) -> Sensitivity {
        self.sensitivity
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Field");
        d.field("key", &self.key);
        if self.sensitivity == Sensitivity::Public {
            d.field("value", &self.value);
        } else {
            d.field("value", &"<redacted>");
        }
        d.field("sensitivity", &self.sensitivity).finish()
    }
}

/// A fixed-size structured audit record.
///
/// Built with [`Record::new`] and the `with_*` methods; the sequence number
/// and chain hash are assigned by [`crate::RecordLog::append`] (or restored by
/// [`crate::binary::decode`]).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Record {
    seq: u64,
    timestamp: u64,
    kind: EventKind,
    outcome: Outcome,
    actor: Option<Ident>,
    subject: Option<Ident>,
    // Invariant: field_count <= MAX_FIELDS; fields[field_count..] are placeholders;
    // keys in fields[..field_count] are unique and valid.
    fields: [Field; MAX_FIELDS],
    field_count: u8,
    chain_hash: Option<[u8; 32]>,
}

impl Record {
    /// Creates a record with a caller-supplied timestamp (caller-defined units).
    #[must_use]
    pub const fn new(timestamp: u64, kind: EventKind, outcome: Outcome) -> Self {
        Self {
            seq: 0,
            timestamp,
            kind,
            outcome,
            actor: None,
            subject: None,
            fields: [Field::PLACEHOLDER; MAX_FIELDS],
            field_count: 0,
            chain_hash: None,
        }
    }

    /// Sets the actor.
    #[must_use]
    pub fn with_actor(mut self, actor: Ident) -> Self {
        self.actor = Some(actor);
        self
    }

    /// Sets the subject.
    #[must_use]
    pub fn with_subject(mut self, subject: Ident) -> Self {
        self.subject = Some(subject);
        self
    }

    /// Adds a field (builder form).
    ///
    /// # Errors
    ///
    /// See [`Record::push_field`].
    pub fn with_field(mut self, field: Field) -> Result<Self, Error> {
        self.push_field(field)?;
        Ok(self)
    }

    /// Adds a field.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidKey`] for a placeholder key, [`Error::DuplicateKey`],
    /// or [`Error::FieldsFull`].
    pub fn push_field(&mut self, field: Field) -> Result<(), Error> {
        if field.key.as_bytes().is_empty() {
            return Err(Error::InvalidKey);
        }
        if self.fields().iter().any(|f| f.key == field.key) {
            return Err(Error::DuplicateKey);
        }
        let idx = usize::from(self.field_count);
        let slot = self.fields.get_mut(idx).ok_or(Error::FieldsFull)?;
        *slot = field;
        self.field_count = self.field_count.saturating_add(1);
        Ok(())
    }

    /// Sequence number (0 until appended to a log).
    #[must_use]
    pub const fn seq(&self) -> u64 {
        self.seq
    }

    /// Caller timestamp.
    #[must_use]
    pub const fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// Event kind.
    #[must_use]
    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    /// Outcome.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// Actor, if any.
    #[must_use]
    pub const fn actor(&self) -> Option<&Ident> {
        self.actor.as_ref()
    }

    /// Subject, if any.
    #[must_use]
    pub const fn subject(&self) -> Option<&Ident> {
        self.subject.as_ref()
    }

    /// Fields in insertion order.
    #[must_use]
    pub fn fields(&self) -> &[Field] {
        self.fields
            .get(..usize::from(self.field_count))
            .unwrap_or(&[])
    }

    /// Looks up a field by key.
    #[must_use]
    pub fn field(&self, key: &str) -> Option<&Field> {
        self.fields()
            .iter()
            .find(|f| f.key.as_bytes() == key.as_bytes())
    }

    /// Chain hash, if the record was appended with the `hash-chain` feature
    /// or decoded from a frame carrying one.
    #[must_use]
    pub const fn chain_hash(&self) -> Option<&[u8; 32]> {
        self.chain_hash.as_ref()
    }

    pub(crate) fn set_seq(&mut self, seq: u64) {
        self.seq = seq;
    }

    pub(crate) fn set_chain_hash(&mut self, hash: Option<[u8; 32]>) {
        self.chain_hash = hash;
    }
}

impl fmt::Debug for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Record")
            .field("seq", &self.seq)
            .field("timestamp", &self.timestamp)
            .field("kind", &self.kind)
            .field("outcome", &self.outcome)
            .field("actor", &self.actor)
            .field("subject", &self.subject)
            .field("fields", &self.fields())
            .field("chained", &self.chain_hash.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_validation() {
        assert!(is_valid_key(b"a"));
        assert!(is_valid_key(b"bytes_tx"));
        assert!(is_valid_key(b"x.y-z_0"));
        assert!(is_valid_key(b"abcdefghijklmnop")); // 16 bytes
        assert!(!is_valid_key(b"abcdefghijklmnopq")); // 17 bytes
        assert!(!is_valid_key(b""));
        assert!(!is_valid_key(b"0a"));
        assert!(!is_valid_key(b"_a"));
        assert!(!is_valid_key(b"A"));
        assert!(!is_valid_key(b"a b"));
        assert!(!is_valid_key(b"a\""));
        assert_eq!(FieldKey::new("Bad"), Err(Error::InvalidKey));
    }

    #[test]
    fn ident_bounds() {
        assert_eq!(Ident::new("", Sensitivity::Public), Err(Error::EmptyIdent));
        let max = "a".repeat(MAX_IDENT_LEN);
        assert!(Ident::new(&max, Sensitivity::Public).is_ok());
        let over = "a".repeat(MAX_IDENT_LEN + 1);
        assert_eq!(Ident::new(&over, Sensitivity::Public), Err(Error::TextTooLong));
    }

    #[test]
    fn text_bounds() {
        assert!(ShortText::new("").unwrap().is_empty());
        assert_eq!(ShortText::new(&"x".repeat(MAX_TEXT_LEN)).unwrap().len(), MAX_TEXT_LEN);
        assert_eq!(
            ShortText::new(&"x".repeat(MAX_TEXT_LEN + 1)),
            Err(Error::TextTooLong)
        );
    }

    #[test]
    fn fields_capacity_and_duplicates() {
        let mut r = Record::new(1, EventKind::STARTUP, Outcome::Info);
        for (i, k) in ["a", "b", "c", "d"].iter().enumerate() {
            r.push_field(Field::new(k, FieldValue::U64(i as u64), Sensitivity::Public).unwrap())
                .unwrap();
        }
        assert_eq!(r.fields().len(), MAX_FIELDS);
        assert_eq!(
            r.push_field(Field::new("e", FieldValue::Bool(true), Sensitivity::Public).unwrap()),
            Err(Error::FieldsFull)
        );
        let mut r2 = Record::new(1, EventKind::STARTUP, Outcome::Info);
        r2.push_field(Field::new("a", FieldValue::U64(1), Sensitivity::Public).unwrap())
            .unwrap();
        assert_eq!(
            r2.push_field(Field::new("a", FieldValue::U64(2), Sensitivity::Public).unwrap()),
            Err(Error::DuplicateKey)
        );
        assert_eq!(r2.field("a").unwrap().value(), &FieldValue::U64(1));
        assert!(r2.field("z").is_none());
    }

    #[test]
    fn debug_redacts_non_public() {
        let r = Record::new(1, EventKind::SCOPE_CHECK, Outcome::Denied)
            .with_subject(Ident::new("02:00:00:00:00:01", Sensitivity::Sensitive).unwrap())
            .with_field(
                Field::new("ssid", FieldValue::text("lab-net").unwrap(), Sensitivity::Internal)
                    .unwrap(),
            )
            .unwrap();
        let d = std::format!("{r:?}");
        assert!(!d.contains("02:00:00"));
        assert!(!d.contains("lab-net"));
        assert!(d.contains("<redacted>"));
    }

    #[test]
    fn event_kind_names() {
        assert_eq!(EventKind::STARTUP.name(), Some("startup"));
        assert_eq!(EventKind::ERROR.name(), Some("error"));
        assert_eq!(EventKind(0x8001).name(), None);
        assert_eq!(EventKind(0).name(), None);
    }

    #[test]
    fn code_round_trips() {
        for code in 0u8..=255 {
            if let Some(o) = Outcome::from_code(code) {
                assert_eq!(o.code(), code);
            }
            if let Some(s) = Sensitivity::from_code(code) {
                assert_eq!(s.code(), code);
            }
        }
        assert_eq!(Outcome::from_code(5), None);
        assert_eq!(Sensitivity::from_code(3), None);
    }
}
