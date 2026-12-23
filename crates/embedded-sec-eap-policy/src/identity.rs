//! Classification of identities. The identity itself never leaves this module.

/// What an identity in the clear looks like. Never holds the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdentityClass {
    /// Empty, `@realm`, or `anonymous` with or without a realm.
    Anonymous,
    /// Another user part. It may be a real name, a host name, or an encrypted
    /// or temporary name; the text does not tell.
    UserPart,
    /// Looks like a permanent SIM identity, which contains the IMSI.
    SimPermanent,
    /// Looks like a pseudonym or re-authentication identity of a SIM method.
    SimTemporary,
    /// A registered provisioning identity below `eap.arpa` (RFC 9965), or the
    /// older `noob@eap-noob.arpa` (RFC 9140).
    Provisioning,
    /// Cannot be judged: not UTF-8, control characters, an invalid realm behind
    /// an anonymous name, or a decorated name without a user part.
    Unknown,
}

/// Answer to a question about an identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Answer {
    /// Yes.
    Yes,
    /// No.
    No,
    /// The input does not tell.
    Unknown,
}

impl IdentityClass {
    /// Whether the identity looks anonymised.
    #[must_use]
    pub const fn is_anonymised(self) -> Answer {
        match self {
            Self::Anonymous => Answer::Yes,
            Self::Unknown => Answer::Unknown,
            _ => Answer::No,
        }
    }

    /// Whether a user part is visible that may name the user or device.
    #[must_use]
    pub const fn exposes_user_part(self) -> Answer {
        match self {
            Self::UserPart | Self::SimPermanent => Answer::Yes,
            Self::Unknown => Answer::Unknown,
            _ => Answer::No,
        }
    }

    /// Whether the identity looks like a permanent, IMSI-based one.
    #[must_use]
    pub const fn is_permanent_sim_identity(self) -> Answer {
        match self {
            Self::SimPermanent => Answer::Yes,
            Self::Unknown => Answer::Unknown,
            _ => Answer::No,
        }
    }

    const ALL: [Self; 6] = [
        Self::Anonymous,
        Self::UserPart,
        Self::SimPermanent,
        Self::SimTemporary,
        Self::Provisioning,
        Self::Unknown,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// The classes of all identities seen in one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdentitySet(u8);

impl IdentitySet {
    /// Whether an identity of this class was seen.
    #[must_use]
    pub const fn contains(self, class: IdentityClass) -> bool {
        self.0 & class.bit() != 0
    }

    /// Whether no identity was seen.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The classes seen.
    pub fn iter(self) -> impl Iterator<Item = IdentityClass> {
        IdentityClass::ALL
            .into_iter()
            .filter(move |class| self.contains(*class))
    }

    pub(crate) fn insert(&mut self, class: IdentityClass) {
        self.0 |= class.bit();
    }

    pub(crate) fn extend(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// User parts registered for provisioning on 2026-12-03, and `noob` of
/// RFC 9140.
const PROVISIONING_USERS: [&str; 4] = ["", "noob", "portal", "tls-pok-dpp"];

/// Classifies an identity. `in_sim_method` is set for the identity attribute of
/// EAP-SIM, EAP-AKA and EAP-AKA', where the SIM name formats apply without a
/// 3GPP realm.
pub(crate) fn classify(identity: &[u8], in_sim_method: bool) -> IdentityClass {
    if identity.is_empty() {
        return IdentityClass::Anonymous;
    }
    let Ok(text) = core::str::from_utf8(identity) else {
        return IdentityClass::Unknown;
    };
    if text.chars().any(char::is_control) {
        return IdentityClass::Unknown;
    }

    let (user, realm) = match text.rsplit_once('@') {
        Some((user, realm)) => (user, Some(realm)),
        None => (text, None),
    };
    if realm.is_some_and(is_provisioning_realm)
        && PROVISIONING_USERS
            .iter()
            .any(|known| user.eq_ignore_ascii_case(known))
    {
        return IdentityClass::Provisioning;
    }

    // `realm!user` (decorated NAI) and `DOMAIN\user`.
    let (prefix, name) = match user.rsplit_once(['!', '\\']) {
        Some((prefix, name)) => (Some(prefix), name),
        None => (None, user),
    };
    let sim_context =
        in_sim_method || realm.is_some_and(is_3gpp_realm) || prefix.is_some_and(is_3gpp_realm);
    if let Some(class) = classify_sim(name, sim_context) {
        return class;
    }

    if name.is_empty() || name.eq_ignore_ascii_case("anonymous") {
        // The prefix may be a realm or a hidden user name.
        let clean = prefix.is_none() && realm.map_or(true, is_realm);
        return if clean {
            IdentityClass::Anonymous
        } else {
            IdentityClass::Unknown
        };
    }
    IdentityClass::UserPart
}

/// Recognises SIM identities by their shape.
///
/// RFC 4186, RFC 4187 and RFC 9048 put `1`, `0` or `6` in front of an IMSI of at
/// most 15 digits. 5G uses the IMSI without a prefix. The leading digits of
/// temporary identities are those of hostapd's `eap_sim_db.h`.
fn classify_sim(name: &str, sim_context: bool) -> Option<IdentityClass> {
    let bytes = name.as_bytes();
    let first = *bytes.first()?;
    if bytes.iter().all(u8::is_ascii_digit) {
        let permanent = match bytes.len() {
            length if sim_context => length >= 6,
            14 | 15 => true,
            16 => matches!(first, b'0' | b'1' | b'6'),
            _ => false,
        };
        return permanent.then_some(IdentityClass::SimPermanent);
    }
    (sim_context && matches!(first, b'2'..=b'5' | b'7' | b'8'))
        .then_some(IdentityClass::SimTemporary)
}

/// Whether the text has the form of a realm (RFC 7542 section 2.2): at least two
/// labels of letters, digits and inner hyphens.
fn is_realm(text: &str) -> bool {
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || !c.is_ascii())
    };
    text.contains('.') && text.split('.').all(label_ok)
}

fn is_3gpp_realm(text: &str) -> bool {
    has_suffix(text, ".3gppnetwork.org")
}

fn is_provisioning_realm(text: &str) -> bool {
    text.eq_ignore_ascii_case("eap.arpa")
        || text.eq_ignore_ascii_case("eap-noob.arpa")
        || has_suffix(text, ".eap.arpa")
}

fn has_suffix(text: &str, suffix: &str) -> bool {
    text.len()
        .checked_sub(suffix.len())
        .and_then(|start| text.get(start..))
        .is_some_and(|end| end.eq_ignore_ascii_case(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outer(text: &str) -> IdentityClass {
        classify(text.as_bytes(), false)
    }

    #[test]
    fn anonymous_forms() {
        for text in [
            "",
            "@example.org",
            "anonymous",
            "anonymous@example.org",
            "Anonymous@EXAMPLE.org",
            "@b\u{fc}cher.example",
        ] {
            assert_eq!(outer(text), IdentityClass::Anonymous, "{text}");
        }
    }

    #[test]
    fn user_parts() {
        for text in [
            "alice",
            "alice@example.org",
            "anonymous1@example.org",
            " @example.org",
            "\u{200b}@example.org",
            "host/pc1.example.org",
            "EXAMPLE\\alice",
            "home.example!alice@visited.example",
            // Everything before the last `@` is the user part.
            "anonymous@alice@example.org",
            "@alice@example.org",
            // An encrypted name cannot be told from a real one.
            "xCZIN+7y=@example.org",
        ] {
            assert_eq!(outer(text), IdentityClass::UserPart, "{text}");
        }
    }

    #[test]
    fn undecidable_forms() {
        for text in [
            "@",
            "@alice",
            "anonymous@alice",
            "anonymous@example..org",
            "anonymous@-a.example",
            "alice!@example.org",
            "alice!anonymous@example.org",
            "EXAMPLE\\anonymous",
            "anonymous\0",
            "alice\n",
        ] {
            assert_eq!(outer(text), IdentityClass::Unknown, "{text:?}");
        }
        assert_eq!(classify(&[0xFF, b'a'], false), IdentityClass::Unknown);
    }

    // Test network 001-01: 001 + 01 + 1234567890 is an IMSI of 15 digits.
    #[test]
    fn permanent_sim_identities() {
        for text in [
            "0001011234567890@wlan.mnc001.mcc001.3gppnetwork.org",
            "1001011234567890",
            "6001011234567890@example.org",
            "001011234567890@example.org",
            "0001011234567890@WLAN.MNC001.MCC001.3GPPNETWORK.ORG",
            "wlan.mnc001.mcc001.3gppnetwork.org!0001011234567890@visited.example",
            "123456@wlan.mnc001.mcc001.3gppnetwork.org",
        ] {
            assert_eq!(outer(text), IdentityClass::SimPermanent, "{text}");
        }
        assert_eq!(classify(b"123456", true), IdentityClass::SimPermanent);
    }

    #[test]
    fn digits_that_are_no_sim_identity() {
        for text in [
            "1234567890123",     // 13 digits
            "2001011234567890",  // 16 digits, other prefix
            "00010112345678901", // 17 digits
            "12345@wlan.mnc001.mcc001.3gppnetwork.org",
        ] {
            assert_eq!(outer(text), IdentityClass::UserPart, "{text}");
        }
        assert_eq!(outer("12345678901234"), IdentityClass::SimPermanent);
    }

    #[test]
    fn temporary_sim_identities() {
        assert_eq!(
            outer("2abcDEF@wlan.mnc001.mcc001.3gppnetwork.org"),
            IdentityClass::SimTemporary
        );
        assert_eq!(classify(b"8xyz", true), IdentityClass::SimTemporary);
        assert_eq!(outer("2abcDEF@example.org"), IdentityClass::UserPart);
        assert_eq!(classify(b"0abc", true), IdentityClass::UserPart);
    }

    #[test]
    fn provisioning_identities() {
        for text in [
            "@noob.eap.arpa",
            "portal@tls.eap.arpa",
            "tls-pok-dpp@teap.eap.arpa",
            "noob@eap-noob.arpa",
        ] {
            assert_eq!(outer(text), IdentityClass::Provisioning, "{text}");
        }
        assert_eq!(outer("alice@tls.eap.arpa"), IdentityClass::UserPart);
        assert_eq!(outer("portal@fake-eap.arpa"), IdentityClass::UserPart);
    }

    #[test]
    fn answers() {
        assert_eq!(IdentityClass::Anonymous.is_anonymised(), Answer::Yes);
        assert_eq!(IdentityClass::UserPart.exposes_user_part(), Answer::Yes);
        assert_eq!(
            IdentityClass::SimPermanent.is_permanent_sim_identity(),
            Answer::Yes
        );
        assert_eq!(IdentityClass::SimTemporary.exposes_user_part(), Answer::No);
        assert_eq!(IdentityClass::Unknown.is_anonymised(), Answer::Unknown);
    }

    #[test]
    fn set() {
        let mut set = IdentitySet::default();
        assert!(set.is_empty());
        set.insert(IdentityClass::Unknown);
        set.insert(IdentityClass::Anonymous);
        assert!(set.iter().eq([IdentityClass::Anonymous, IdentityClass::Unknown]));
        assert!(!set.contains(IdentityClass::UserPart));
    }
}
