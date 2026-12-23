//! Numbers, lists of key management methods and ciphers.

use crate::text::words;

/// A setting of one network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Value<T> {
    /// The setting is missing, so the default applies.
    Unset,
    /// The setting is there, but nothing can be concluded from it.
    Unreadable,
    /// The value and its line.
    Set(T, u32),
}

impl<T: Copy> Value<T> {
    pub(crate) const fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }

    /// The line of the setting, or `otherwise`.
    pub(crate) const fn line_or(&self, otherwise: u32) -> u32 {
        match self {
            Self::Set(_, line) => *line,
            Self::Unset | Self::Unreadable => otherwise,
        }
    }
}

/// Reads a number like hostapd, which uses the digits at the beginning and ignores
/// the rest. The second part tells whether the value is an ordinary number of up
/// to nine digits, alone or before a comment.
pub(crate) fn leading_number(value: &[u8]) -> (i32, bool) {
    let mut rest = value;
    while let [b' ' | b'\t'..=b'\r', tail @ ..] = rest {
        rest = tail;
    }
    let negative = rest.first() == Some(&b'-');
    if let [b'-' | b'+', tail @ ..] = rest {
        rest = tail;
    }
    let mut number = 0_i32;
    let mut digits = 0_usize;
    while let [digit @ b'0'..=b'9', tail @ ..] = rest {
        number = number
            .saturating_mul(10)
            .saturating_add(i32::from(*digit - b'0'));
        digits = digits.saturating_add(1);
        rest = tail;
    }
    let plain = value.first().is_some_and(u8::is_ascii_digit) && digits <= 9;
    let after = rest.trim_ascii_start();
    let ends = after.is_empty() || (after.len() < rest.len() && after.starts_with(b"#"));
    let number = if negative { -number } else { number };
    (number, plain && ends)
}

/// Reads a number like wpa_supplicant: decimal, octal after `0`, hexadecimal after
/// `0x`, and nothing behind it. An empty value is 0.
pub(crate) fn whole_number(value: &[u8]) -> Option<i32> {
    let mut rest = value;
    while let [b' ' | b'\t'..=b'\r', tail @ ..] = rest {
        rest = tail;
    }
    let negative = rest.first() == Some(&b'-');
    if let [b'-' | b'+', tail @ ..] = rest {
        rest = tail;
    }
    let (digits, radix) = match rest {
        [b'0', b'x' | b'X', digits @ ..] => (digits, 16),
        [b'0', _, ..] => (rest, 8),
        _ => (rest, 10),
    };
    if digits.is_empty() {
        return if value.is_empty() { Some(0) } else { None };
    }
    let mut number = 0_i32;
    for byte in digits {
        let digit = char::from(*byte).to_digit(radix)?;
        number = number
            .checked_mul(i32::try_from(radix).ok()?)?
            .checked_add(i32::try_from(digit).ok()?)?;
    }
    Some(if negative { -number } else { number })
}

/// Which of the two programs reads a list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Dialect {
    Hostapd,
    Supplicant,
}

/// A set of key management methods.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Akms(u8);

impl Akms {
    pub(crate) const EMPTY: Self = Self(0);
    /// A passphrase or key, WPA or WPA2.
    pub(crate) const PSK: Self = Self(1);
    /// A passphrase with SAE, WPA3.
    pub(crate) const SAE: Self = Self(1 << 1);
    /// 802.1X.
    pub(crate) const EAP: Self = Self(1 << 2);
    /// Encryption without authentication.
    pub(crate) const OWE: Self = Self(1 << 3);
    /// No WPA.
    pub(crate) const NONE: Self = Self(1 << 4);
    /// 802.1X without WPA.
    pub(crate) const DOT1X: Self = Self(1 << 5);
    /// Methods that the crate does not judge.
    pub(crate) const OTHER: Self = Self(1 << 6);

    pub(crate) const fn with(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether the sets have a method in common.
    pub(crate) const fn has(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// Whether there are methods, and all of them are in `allowed`.
    pub(crate) const fn only(self, allowed: Self) -> bool {
        self.0 != 0 && self.0 & !allowed.0 == 0
    }
}

/// Reads a list of key management methods. `None` if the program refuses it.
pub(crate) fn parse_akms(value: &[u8], dialect: Dialect) -> Option<Akms> {
    words(value).try_fold(Akms::EMPTY, |akms, word| {
        let akm = match word {
            b"WPA-PSK" | b"FT-PSK" | b"WPA-PSK-SHA256" => Akms::PSK,
            b"SAE" | b"SAE-EXT-KEY" | b"FT-SAE" | b"FT-SAE-EXT-KEY" => Akms::SAE,
            b"WPA-EAP"
            | b"FT-EAP"
            | b"FT-EAP-SHA384"
            | b"WPA-EAP-SHA256"
            | b"WPA-EAP-SHA384"
            | b"WPA-EAP-SUITE-B"
            | b"WPA-EAP-SUITE-B-192"
            | b"FILS-SHA256"
            | b"FILS-SHA384"
            | b"FT-FILS-SHA256"
            | b"FT-FILS-SHA384" => Akms::EAP,
            b"OWE" => Akms::OWE,
            b"DPP" | b"PASN" | b"EPPKE" => Akms::OTHER,
            _ if dialect == Dialect::Hostapd => return None,
            b"NONE" => Akms::NONE,
            b"IEEE8021X" => Akms::DOT1X,
            b"WPS" | b"WPA-NONE" => Akms::OTHER,
            _ => return None,
        };
        Some(akms.with(akm))
    })
}

/// Where a list of ciphers is used.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum CipherUse {
    Pairwise,
    /// hostapd accepts one group cipher.
    HostapdGroup,
    /// wpa_supplicant accepts several and ignores WEP.
    SupplicantGroup,
}

/// Reads a list of ciphers. The result tells whether TKIP is among them; `None`
/// if the program refuses the list.
pub(crate) fn parse_ciphers(value: &[u8], usage: CipherUse) -> Option<bool> {
    let mut tkip = false;
    let mut count = 0_usize;
    for word in words(value) {
        match word {
            b"CCMP" | b"CCMP-256" | b"GCMP" | b"GCMP-256" => {}
            b"TKIP" => tkip = true,
            b"WEP40" | b"WEP104" if usage == CipherUse::SupplicantGroup => {}
            _ => return None,
        }
        count = count.saturating_add(1);
    }
    let allowed = match usage {
        CipherUse::HostapdGroup => count == 1,
        CipherUse::Pairwise | CipherUse::SupplicantGroup => count != 0,
    };
    allowed.then_some(tkip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_of_hostapd() {
        for (value, expected) in [
            (&b"2"[..], (2, true)),
            (b"02", (2, true)),
            (b"2 ", (2, true)),
            (b"2 # c", (2, true)),
            (b"2#c", (2, false)),
            (b"2 3", (2, false)),
            (b" 2", (2, false)),
            (b"+2", (2, false)),
            (b"-2", (-2, false)),
            (b"2x", (2, false)),
            (b"0x2", (0, false)),
            (b"yes", (0, false)),
            (b"", (0, false)),
            (b"999999999", (999_999_999, true)),
            (b"99999999999", (i32::MAX, false)),
        ] {
            assert_eq!(leading_number(value), expected, "{value:?}");
        }
    }

    #[test]
    fn numbers_of_wpa_supplicant() {
        for (value, expected) in [
            (&b"2"[..], Some(2)),
            (b"", Some(0)),
            (b"0", Some(0)),
            (b"010", Some(8)),
            (b"0x10", Some(16)),
            (b"-1", Some(-1)),
            (b"09", None),
            (b"0x", None),
            (b"-", None),
            (b"2 ", None),
            (b"yes", None),
            (b"99999999999", None),
        ] {
            assert_eq!(whole_number(value), expected, "{value:?}");
        }
    }

    #[test]
    fn key_management() {
        let both = parse_akms(b"WPA-PSK\tSAE ", Dialect::Hostapd);
        assert_eq!(both, Some(Akms::PSK.with(Akms::SAE)));
        assert_eq!(parse_akms(b"", Dialect::Hostapd), Some(Akms::EMPTY));
        assert_eq!(parse_akms(b"NONE", Dialect::Hostapd), None);
        assert_eq!(parse_akms(b"NONE", Dialect::Supplicant), Some(Akms::NONE));
        assert_eq!(parse_akms(b"wpa-psk", Dialect::Supplicant), None);
        assert!(Akms::SAE.only(Akms::SAE.with(Akms::OWE)));
        assert!(!Akms::EMPTY.only(Akms::SAE));
        assert!(!Akms::PSK.with(Akms::SAE).only(Akms::SAE));
    }

    #[test]
    fn ciphers() {
        use CipherUse::{HostapdGroup, Pairwise, SupplicantGroup};
        assert_eq!(parse_ciphers(b"CCMP TKIP", Pairwise), Some(true));
        assert_eq!(parse_ciphers(b"CCMP", Pairwise), Some(false));
        assert_eq!(parse_ciphers(b"", Pairwise), None);
        assert_eq!(parse_ciphers(b"AES", Pairwise), None);
        assert_eq!(parse_ciphers(b"WEP40", Pairwise), None);
        assert_eq!(parse_ciphers(b"CCMP GCMP", HostapdGroup), None);
        assert_eq!(parse_ciphers(b"CCMP WEP104", SupplicantGroup), Some(false));
    }
}
