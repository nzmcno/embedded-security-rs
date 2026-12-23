//! What BlueZ makes of a value.
//!
//! Each function takes the value and the number behind `5.` of the release, and
//! returns `None` if this release refuses the value.

/// From this release on, BlueZ reads numbers itself instead of leaving it to GLib.
const OWN_NUMBERS: u8 = 67;

/// The first release with more than `off` and `device` for privacy.
const MORE_PRIVACY: u8 = 63;

/// This release refuses every timeout, by an error that 5.70 corrected.
const NO_TIMEOUTS: u8 = 69;

pub(crate) fn boolean(value: &[u8], _release: u8) -> Option<bool> {
    match value.trim_ascii_end() {
        b"true" | b"1" => Some(true),
        b"false" | b"0" => Some(false),
        _ => None,
    }
}

/// A number. Negative ones and those that do not fit become `u32::MAX`, since they
/// can end up as a very long time.
pub(crate) fn number(value: &[u8], release: u8) -> Option<u32> {
    if release < OWN_NUMBERS {
        return glib_number(value);
    }
    if value.is_empty() {
        return Some(0);
    }
    let (is_negative, digits) = split_sign(value);
    let (radix, digits) = match digits {
        [b'0', b'x' | b'X', digits @ ..] => (16, digits),
        [b'0', digits @ ..] if !digits.is_empty() => (8, digits),
        _ => (10, digits),
    };
    let size = digits_to_number(digits, radix)?;
    Some(with_sign(is_negative, size))
}

fn glib_number(value: &[u8]) -> Option<u32> {
    let (is_negative, rest) = split_sign(value);
    // What follows behind a blank does not matter.
    let digits = rest
        .split(u8::is_ascii_whitespace)
        .next()
        .unwrap_or_default();
    let size = digits_to_number(digits, 10)?;
    // The range of a signed number with 32 bits.
    let limit = (1u32 << 31) - u32::from(!is_negative);
    (size <= limit).then(|| with_sign(is_negative, size))
}

fn split_sign(value: &[u8]) -> (bool, &[u8]) {
    match value {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, value),
    }
}

fn digits_to_number(digits: &[u8], radix: u32) -> Option<u32> {
    if digits.is_empty() {
        return None;
    }
    digits.iter().try_fold(0u32, |number, digit| {
        let digit = char::from(*digit).to_digit(radix)?;
        Some(number.saturating_mul(radix).saturating_add(digit))
    })
}

fn with_sign(is_negative: bool, size: u32) -> u32 {
    if is_negative && size != 0 {
        u32::MAX
    } else {
        size
    }
}

/// Seconds. 0 stands for no limit.
pub(crate) fn timeout(value: &[u8], release: u8) -> Option<u32> {
    if release == NO_TIMEOUTS {
        None
    } else {
        number(value, release)
    }
}

/// Bytes of a key. 0 stands for no demand.
pub(crate) fn key_size(value: &[u8], release: u8) -> Option<u32> {
    // By an error, 5.67 and 5.68 refuse what is below the largest size.
    let smallest = if matches!(release, 67 | 68) { 16 } else { 7 };
    number(value, release).filter(|size| *size == 0 || (smallest..=16).contains(size))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Repairing {
    Never,
    Confirm,
    Always,
}

pub(crate) fn repairing(value: &[u8], _release: u8) -> Option<Repairing> {
    match value {
        b"never" => Some(Repairing::Never),
        b"confirm" => Some(Repairing::Confirm),
        b"always" => Some(Repairing::Always),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Privacy {
    Off,
    /// The fixed address is shown only while the device is discoverable.
    Limited,
    On,
}

pub(crate) fn privacy(value: &[u8], release: u8) -> Option<Privacy> {
    match value {
        b"off" => Some(Privacy::Off),
        b"device" => Some(Privacy::On),
        _ if release < MORE_PRIVACY => None,
        b"network" | b"on" => Some(Privacy::On),
        b"limited-network" | b"limited-device" => Some(Privacy::Limited),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SecureConnections {
    Off,
    On,
    Only,
}

pub(crate) fn secure_connections(value: &[u8], _release: u8) -> Option<SecureConnections> {
    match value {
        b"off" => Some(SecureConnections::Off),
        b"on" => Some(SecureConnections::On),
        b"only" => Some(SecureConnections::Only),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Dual,
    Classic,
    Le,
}

pub(crate) fn mode(value: &[u8], _release: u8) -> Option<Mode> {
    match value {
        b"dual" => Some(Mode::Dual),
        b"bredr" => Some(Mode::Classic),
        b"le" => Some(Mode::Le),
        _ => None,
    }
}

/// Whether a list of features switches something on.
pub(crate) fn features(value: &[u8], _release: u8) -> Option<bool> {
    if value.starts_with(b"*") {
        Some(true)
    } else if has_item(value, &["false", "off"]) {
        Some(false)
    } else if has_item(value, &["true", "on", "*"]) || items(value).any(is_uuid) {
        Some(true)
    } else {
        None
    }
}

fn items(list: &[u8]) -> impl Iterator<Item = &[u8]> {
    list.split(|byte| *byte == b',')
}

fn has_item(list: &[u8], words: &[&str]) -> bool {
    items(list).any(|item| {
        words
            .iter()
            .any(|word| item.eq_ignore_ascii_case(word.as_bytes()))
    })
}

fn is_uuid(item: &[u8]) -> bool {
    item.len() == 36
        && item.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// The interfaces of D-Bus. For a few releases the kernel's features were here too.
/// In these, everything but `false` and `off` switches the interfaces on, even `0`.
pub(crate) fn experimental(value: &[u8], release: u8) -> Option<bool> {
    match release {
        62..=64 => Some(!has_item(value, &["false", "off"])),
        _ => boolean(value, release),
    }
}

/// Whether local programs may write.
pub(crate) fn is_export_writable(value: &[u8], _release: u8) -> Option<bool> {
    match value {
        b"read-write" => Some(true),
        b"read-only" | b"no" | b"false" | b"off" => Some(false),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GattLevel {
    Auto,
    /// No check of the permissions of attributes.
    Low,
    Raised,
}

pub(crate) fn gatt_level(value: &[u8], _release: u8) -> Option<GattLevel> {
    match value {
        b"auto" => Some(GattLevel::Auto),
        b"low" | b"1" => Some(GattLevel::Low),
        b"medium" | b"2" | b"high" | b"3" | b"fips" | b"4" => Some(GattLevel::Raised),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn booleans() {
        for (value, expected) in [
            ("true", Some(true)),
            ("1 \t", Some(true)),
            ("false", Some(false)),
            ("0", Some(false)),
            ("True", None),
            ("yes", None),
            ("on", None),
            ("", None),
            ("true # x", None),
        ] {
            assert_eq!(boolean(value.as_bytes(), 88), expected, "{value:?}");
        }
    }

    #[test]
    fn numbers() {
        const MAX: Option<u32> = Some(u32::MAX);
        // The value, up to 5.66, and since 5.67.
        for (value, old, new) in [
            ("180", Some(180), Some(180)),
            ("+5", Some(5), Some(5)),
            ("0", Some(0), Some(0)),
            ("-0", Some(0), Some(0)),
            ("-1", MAX, MAX),
            ("", None, Some(0)),
            ("0 # x", Some(0), None),
            ("60 ", Some(60), None),
            ("0x10", None, Some(16)),
            ("0x", None, None),
            ("010", Some(10), Some(8)),
            ("08", Some(8), None),
            ("60s", None, None),
            ("-", None, None),
            ("x", None, None),
            ("2147483647", Some(2_147_483_647), Some(2_147_483_647)),
            ("2147483648", None, Some(2_147_483_648)),
            ("-2147483648", MAX, MAX),
            ("-2147483649", None, MAX),
            ("99999999999999999999", None, MAX),
        ] {
            assert_eq!(number(value.as_bytes(), 66), old, "{value:?}, 5.66");
            assert_eq!(number(value.as_bytes(), 67), new, "{value:?}, 5.67");
        }
    }

    #[test]
    fn key_sizes() {
        for (value, expected) in [
            ("0", Some(0)),
            ("6", None),
            ("7", Some(7)),
            ("16", Some(16)),
            ("17", None),
            ("-7", None),
        ] {
            assert_eq!(key_size(value.as_bytes(), 88), expected, "{value:?}");
            assert_eq!(key_size(value.as_bytes(), 60), expected, "{value:?}");
        }
        for release in [67, 68] {
            assert_eq!(key_size(b"0", release), Some(0));
            assert_eq!(key_size(b"15", release), None);
            assert_eq!(key_size(b"16", release), Some(16));
        }
        assert_eq!(key_size(b"15", 66), Some(15));
        assert_eq!(key_size(b"15", 69), Some(15));
    }

    #[test]
    fn timeouts() {
        for release in [22, 68, 70, 88] {
            assert_eq!(timeout(b"60", release), Some(60), "5.{release}");
            assert_eq!(timeout(b"0", release), Some(0), "5.{release}");
        }
        assert_eq!(timeout(b"60", 69), None);
        assert_eq!(timeout(b"0", 69), None);
    }

    #[test]
    fn words() {
        assert_eq!(repairing(b"always", 88), Some(Repairing::Always));
        assert_eq!(repairing(b"confirm", 88), Some(Repairing::Confirm));
        assert_eq!(repairing(b"never", 88), Some(Repairing::Never));
        assert_eq!(repairing(b"never ", 88), None);
        assert_eq!(secure_connections(b"only", 88), Some(SecureConnections::Only));
        assert_eq!(secure_connections(b"on", 88), Some(SecureConnections::On));
        assert_eq!(secure_connections(b"off", 88), Some(SecureConnections::Off));
        assert_eq!(secure_connections(b"true", 88), None);
        assert_eq!(mode(b"le", 88), Some(Mode::Le));
        assert_eq!(mode(b"bredr", 88), Some(Mode::Classic));
        assert_eq!(mode(b"dual", 88), Some(Mode::Dual));
        assert_eq!(mode(b"LE", 88), None);
        assert_eq!(is_export_writable(b"read-write", 88), Some(true));
        assert_eq!(is_export_writable(b"no", 88), Some(false));
        assert_eq!(is_export_writable(b"true", 88), None);
        assert_eq!(gatt_level(b"auto", 88), Some(GattLevel::Auto));
        assert_eq!(gatt_level(b"1", 88), Some(GattLevel::Low));
        assert_eq!(gatt_level(b"fips", 88), Some(GattLevel::Raised));
        assert_eq!(gatt_level(b"0", 88), None);
    }

    #[test]
    fn privacy_by_release() {
        for (value, old, new) in [
            ("off", Some(Privacy::Off), Some(Privacy::Off)),
            ("device", Some(Privacy::On), Some(Privacy::On)),
            ("network", None, Some(Privacy::On)),
            ("on", None, Some(Privacy::On)),
            ("limited-device", None, Some(Privacy::Limited)),
            ("limited-network", None, Some(Privacy::Limited)),
            ("network/on", None, None),
        ] {
            assert_eq!(privacy(value.as_bytes(), 62), old, "{value:?}, 5.62");
            assert_eq!(privacy(value.as_bytes(), 63), new, "{value:?}, 5.63");
        }
    }

    #[test]
    fn feature_lists() {
        const UUID: &str = "15c0a148-c273-11ea-b3de-0242ac130004";
        for (value, expected) in [
            ("true", Some(true)),
            ("ON", Some(true)),
            ("*", Some(true)),
            ("False", Some(false)),
            (UUID, Some(true)),
            ("x,15C0A148-C273-11EA-B3DE-0242AC130004", Some(true)),
            ("true,off", Some(false)),
            ("", None),
            ("1", None),
            (" true", None),
            ("15c0a148", None),
        ] {
            assert_eq!(features(value.as_bytes(), 88), expected, "{value:?}");
        }
        let uuid = UUID.as_bytes();
        assert_eq!(experimental(uuid, 61), None);
        assert_eq!(experimental(uuid, 62), Some(true));
        assert_eq!(experimental(uuid, 64), Some(true));
        assert_eq!(experimental(uuid, 65), None);
        assert_eq!(experimental(b"1", 61), Some(true));
        assert_eq!(experimental(b"0", 61), Some(false));
        for value in ["0", "no", "", "false "] {
            assert_eq!(experimental(value.as_bytes(), 63), Some(true), "{value:?}");
        }
        assert_eq!(experimental(b"FALSE", 63), Some(false));
        assert_eq!(experimental(b"*,off", 63), Some(false));
    }
}
