use core::fmt;

use crate::ConfigError;

/// Maximum key length in bytes.
pub const MAX_KEY_LEN: usize = 128;

/// `true` if `key` is 1..=[`MAX_KEY_LEN`] bytes of ASCII `[A-Za-z0-9_.-]`.
#[must_use]
pub fn is_valid_key(key: &[u8]) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_LEN
        && key
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// A typed configuration value borrowed from the caller.
///
/// `Debug` never prints string or byte contents (only their length), because
/// configuration values may be credentials.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ConfigValue<'a> {
    /// Boolean (`sdkconfig` `y` / `n` / "is not set").
    Bool(bool),
    /// Signed integer.
    Int(i64),
    /// Unsigned integer (e.g. `sdkconfig` hex values).
    UInt(u64),
    /// Text (not necessarily UTF-8).
    Str(&'a [u8]),
    /// Opaque bytes.
    Bytes(&'a [u8]),
    /// Unquoted `sdkconfig` value that is not `y`, `n` or an integer. ESP-IDF ignores
    /// such an assignment for a string option, so it never compares equal to `Str`,
    /// and checks on text or numbers report a type mismatch.
    Unquoted(&'a [u8]),
}

impl<'a> ConfigValue<'a> {
    /// Short type name: `bool`, `int`, `uint`, `str`, `bytes`, `unquoted`.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        match self {
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::UInt(_) => "uint",
            Self::Str(_) => "str",
            Self::Bytes(_) => "bytes",
            Self::Unquoted(_) => "unquoted",
        }
    }

    /// Byte content of `Str` / `Bytes`.
    #[must_use]
    pub const fn as_bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Str(b) | Self::Bytes(b) => Some(*b),
            Self::Bool(_) | Self::Int(_) | Self::UInt(_) | Self::Unquoted(_) => None,
        }
    }

    /// Numeric value of `Int` / `UInt` widened to `i128` (lossless).
    #[must_use]
    pub const fn as_i128(&self) -> Option<i128> {
        match self {
            Self::Int(v) => Some(*v as i128),
            Self::UInt(v) => Some(*v as i128),
            Self::Bool(_) | Self::Str(_) | Self::Bytes(_) | Self::Unquoted(_) => None,
        }
    }
}

impl fmt::Debug for ConfigValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(v) => f.debug_tuple("Bool").field(v).finish(),
            Self::Int(v) => f.debug_tuple("Int").field(v).finish(),
            Self::UInt(v) => f.debug_tuple("UInt").field(v).finish(),
            Self::Str(b) => write!(f, "Str(len={})", b.len()),
            Self::Bytes(b) => write!(f, "Bytes(len={})", b.len()),
            Self::Unquoted(b) => write!(f, "Unquoted(len={})", b.len()),
        }
    }
}

/// One configuration entry: validated key, value, sensitivity flag.
///
/// `Debug` prints `<redacted>` instead of the value when sensitive.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigEntry<'a> {
    key: &'a [u8],
    value: ConfigValue<'a>,
    sensitive: bool,
}

impl<'a> ConfigEntry<'a> {
    const PLACEHOLDER: Self = Self {
        key: b"",
        value: ConfigValue::Bool(false),
        sensitive: false,
    };

    /// Creates a non-sensitive entry.
    ///
    /// # Errors
    ///
    /// [`ConfigError::InvalidKey`] if [`is_valid_key`] fails.
    pub fn new(key: &'a [u8], value: ConfigValue<'a>) -> Result<Self, ConfigError> {
        if is_valid_key(key) {
            Ok(Self {
                key,
                value,
                sensitive: false,
            })
        } else {
            Err(ConfigError::InvalidKey)
        }
    }

    /// Marks the entry as sensitive (redacted in `Debug` and export).
    #[must_use]
    pub const fn sensitive(self) -> Self {
        self.with_sensitive(true)
    }

    /// Sets the sensitivity flag.
    #[must_use]
    pub const fn with_sensitive(self, sensitive: bool) -> Self {
        Self { sensitive, ..self }
    }

    /// Key bytes.
    #[must_use]
    pub const fn key(&self) -> &'a [u8] {
        self.key
    }

    /// Value.
    #[must_use]
    pub const fn value(&self) -> ConfigValue<'a> {
        self.value
    }

    /// `true` if marked sensitive.
    #[must_use]
    pub const fn is_sensitive(&self) -> bool {
        self.sensitive
    }
}

impl fmt::Debug for ConfigEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = f.debug_struct("ConfigEntry");
        s.field("key", &KeyDebug(self.key));
        if self.sensitive {
            s.field("value", &format_args!("<redacted>"));
        } else {
            s.field("value", &self.value);
        }
        s.field("sensitive", &self.sensitive).finish()
    }
}

/// Prints an ASCII key as text (keys are validated ASCII).
struct KeyDebug<'a>(&'a [u8]);

impl fmt::Debug for KeyDebug<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match core::str::from_utf8(self.0) {
            Ok(s) => fmt::Debug::fmt(s, f),
            Err(_) => write!(f, "<{} bytes>", self.0.len()),
        }
    }
}

/// Returns the **last** entry with `key` (later entries override earlier
/// ones, matching `sdkconfig` semantics).
#[must_use]
pub fn lookup<'c, 'a>(entries: &'c [ConfigEntry<'a>], key: &[u8]) -> Option<&'c ConfigEntry<'a>> {
    entries.iter().rev().find(|e| e.key == key)
}

/// Fixed-capacity table of entries (no heap).
///
/// RAM estimate: `N * size_of::<ConfigEntry>()` (≈ 28 bytes on 32-bit) plus
/// one `usize`.
#[derive(Clone)]
pub struct ConfigTable<'a, const N: usize> {
    items: [ConfigEntry<'a>; N],
    len: usize,
}

impl<'a, const N: usize> ConfigTable<'a, N> {
    /// Empty table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            items: [ConfigEntry::PLACEHOLDER; N],
            len: 0,
        }
    }

    /// Appends an entry.
    ///
    /// # Errors
    ///
    /// [`ConfigError::CapacityExceeded`] when `N` entries are stored.
    pub fn push(&mut self, entry: ConfigEntry<'a>) -> Result<(), ConfigError> {
        let slot = self
            .items
            .get_mut(self.len)
            .ok_or(ConfigError::CapacityExceeded)?;
        *slot = entry;
        self.len += 1;
        Ok(())
    }

    /// Stored entries in insertion order.
    #[must_use]
    pub fn entries(&self) -> &[ConfigEntry<'a>] {
        self.items.get(..self.len).unwrap_or(&[])
    }

    /// Last entry with `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&ConfigEntry<'a>> {
        lookup(self.entries(), key)
    }

    /// Number of stored entries.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// `true` if empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Removes all entries.
    pub fn clear(&mut self) {
        self.len = 0;
    }
}

impl<const N: usize> Default for ConfigTable<'_, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> fmt::Debug for ConfigTable<'_, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.entries()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn key_validation_boundaries() {
        assert!(is_valid_key(b"CONFIG_A"));
        assert!(is_valid_key(b"a.b-c_1"));
        assert!(!is_valid_key(b""));
        assert!(!is_valid_key(b"has space"));
        assert!(!is_valid_key(b"k=v"));
        assert!(!is_valid_key("ключ".as_bytes()));
        let max = [b'K'; MAX_KEY_LEN];
        assert!(is_valid_key(&max));
        let over = [b'K'; MAX_KEY_LEN + 1];
        assert!(!is_valid_key(&over));
    }

    #[test]
    fn entry_new_rejects_bad_key() {
        assert_eq!(
            ConfigEntry::new(b"bad key", ConfigValue::Bool(true)),
            Err(ConfigError::InvalidKey)
        );
    }

    #[test]
    fn debug_never_shows_strings_or_sensitive_values() {
        let e = ConfigEntry::new(b"PASS", ConfigValue::Str(b"hunter2")).unwrap();
        let shown = format!("{e:?}");
        assert!(!shown.contains("hunter2"));
        assert!(shown.contains("Str(len=7)"));
        let e = ConfigEntry::new(b"PASS", ConfigValue::Unquoted(b"hunter2")).unwrap();
        assert!(format!("{e:?}").contains("Unquoted(len=7)"));
        let s = ConfigEntry::new(b"PIN", ConfigValue::Int(4321)).unwrap().sensitive();
        let shown = format!("{s:?}");
        assert!(!shown.contains("4321"));
        assert!(shown.contains("<redacted>"));
        assert!(s.is_sensitive());
    }

    #[test]
    fn numeric_widening() {
        assert_eq!(ConfigValue::UInt(u64::MAX).as_i128(), Some(i128::from(u64::MAX)));
        assert_eq!(ConfigValue::Int(i64::MIN).as_i128(), Some(i128::from(i64::MIN)));
        assert_eq!(ConfigValue::Str(b"1").as_i128(), None);
        assert_eq!(ConfigValue::Bytes(b"x").as_bytes(), Some(&b"x"[..]));
    }

    #[test]
    fn table_capacity_and_last_wins() {
        let mut t: ConfigTable<'_, 2> = ConfigTable::new();
        assert!(t.is_empty());
        t.push(ConfigEntry::new(b"A", ConfigValue::Int(1)).unwrap()).unwrap();
        t.push(ConfigEntry::new(b"A", ConfigValue::Int(2)).unwrap()).unwrap();
        assert_eq!(
            t.push(ConfigEntry::new(b"B", ConfigValue::Int(3)).unwrap()),
            Err(ConfigError::CapacityExceeded)
        );
        assert_eq!(t.len(), 2);
        assert_eq!(t.capacity(), 2);
        assert_eq!(t.get(b"A").map(ConfigEntry::value), Some(ConfigValue::Int(2)));
        assert_eq!(t.get(b"B"), None);
        t.clear();
        assert!(t.entries().is_empty());
        let empty: ConfigTable<'_, 0> = ConfigTable::new();
        assert!(empty.entries().is_empty());
    }
}
