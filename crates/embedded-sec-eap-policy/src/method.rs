//! EAP methods, their names and their ratings.

use core::fmt;

/// Number of vendor-specific methods a [`MethodSet`] can hold.
pub const MAX_VENDOR_METHODS: usize = 4;

/// An EAP method: a type from the IANA registry, or a vendor-specific type.
///
/// A type below 256 with vendor 0 in the expanded format is the same method as
/// the one-byte type (RFC 3748 section 5.7) and compares equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Method {
    vendor: u32,
    kind: u32,
}

impl Method {
    /// MD5-Challenge, type 4.
    pub const MD5_CHALLENGE: Self = Self::ietf(4);
    /// One-Time Password, type 5.
    pub const OTP: Self = Self::ietf(5);
    /// Generic Token Card, type 6.
    pub const GTC: Self = Self::ietf(6);
    /// EAP-TLS, type 13.
    pub const EAP_TLS: Self = Self::ietf(13);
    /// LEAP, registered as "EAP-Cisco Wireless", type 17.
    pub const LEAP: Self = Self::ietf(17);
    /// EAP-SIM, type 18.
    pub const EAP_SIM: Self = Self::ietf(18);
    /// EAP-TTLS, type 21.
    pub const EAP_TTLS: Self = Self::ietf(21);
    /// EAP-AKA, type 23.
    pub const EAP_AKA: Self = Self::ietf(23);
    /// PEAP, type 25.
    pub const PEAP: Self = Self::ietf(25);
    /// EAP-MSCHAPv2, registered as "MS-EAP-Authentication", type 26.
    pub const EAP_MSCHAPV2: Self = Self::ietf(26);
    /// EAP-FAST, type 43.
    pub const EAP_FAST: Self = Self::ietf(43);
    /// EAP-AKA', type 50.
    pub const EAP_AKA_PRIME: Self = Self::ietf(50);
    /// EAP-pwd, type 52.
    pub const EAP_PWD: Self = Self::ietf(52);
    /// TEAP, type 55.
    pub const TEAP: Self = Self::ietf(55);
    /// EAP-NOOB, type 56.
    pub const EAP_NOOB: Self = Self::ietf(56);

    /// The method with this number in the IANA registry.
    #[must_use]
    pub const fn ietf(kind: u8) -> Self {
        Self {
            vendor: 0,
            kind: kind as u32,
        }
    }

    /// The method in the expanded format. Only the lower 24 bits of `vendor`
    /// count, as on the wire.
    #[must_use]
    pub const fn expanded(vendor: u32, kind: u32) -> Self {
        Self {
            vendor: vendor & 0x00FF_FFFF,
            kind,
        }
    }

    /// The vendor number; 0 for the IANA registry.
    #[must_use]
    pub const fn vendor(self) -> u32 {
        self.vendor
    }

    /// The type number within the registry of the vendor.
    #[must_use]
    pub const fn kind(self) -> u32 {
        self.kind
    }

    /// The common name, or `None` if the number is not in the registry of
    /// 2026-12-03 or belongs to a vendor.
    #[must_use]
    pub const fn name(self) -> Option<&'static str> {
        Some(match (self.vendor, self.kind) {
            (0, 4) => "MD5-Challenge",
            (0, 5) => "OTP",
            (0, 6) => "GTC",
            (0, 9) => "RSA Public Key Authentication",
            (0, 10) => "DSS Unilateral",
            (0, 11) => "KEA",
            (0, 12) => "KEA-VALIDATE",
            (0, 13) => "EAP-TLS",
            (0, 14) => "Defender Token",
            (0, 15) => "RSA SecurID",
            (0, 16) => "Arcot Systems EAP",
            (0, 17) => "LEAP",
            (0, 18) => "EAP-SIM",
            (0, 19) => "SRP-SHA1",
            (0, 21) => "EAP-TTLS",
            (0, 22) => "Remote Access Service",
            (0, 23) => "EAP-AKA",
            (0, 24) => "EAP-3Com Wireless",
            (0, 25) => "PEAP",
            (0, 26) => "EAP-MSCHAPv2",
            (0, 27) => "MAKE",
            (0, 28) => "CRYPTOCard",
            (0, 29) => "EAP-MSCHAP-V2 (type 29)",
            (0, 30) => "DynamID",
            (0, 31) => "Rob EAP",
            (0, 32) => "Protected One-Time Password",
            (0, 33) => "MS-Authentication-TLV",
            (0, 34) => "SentriNET",
            (0, 35) => "EAP-Actiontec Wireless",
            (0, 36) => "Cogent Systems Biometrics EAP",
            (0, 37) => "AirFortress EAP",
            (0, 38) => "EAP-HTTP Digest",
            (0, 39) => "SecureSuite EAP",
            (0, 40) => "DeviceConnect EAP",
            (0, 41) => "EAP-SPEKE",
            (0, 42) => "EAP-MOBAC",
            (0, 43) => "EAP-FAST",
            (0, 44) => "ZoneLabs EAP",
            (0, 45) => "EAP-Link",
            (0, 46) => "EAP-PAX",
            (0, 47) => "EAP-PSK",
            (0, 48) => "EAP-SAKE",
            (0, 49) => "EAP-IKEv2",
            (0, 50) => "EAP-AKA'",
            (0, 51) => "EAP-GPSK",
            (0, 52) => "EAP-pwd",
            (0, 53) => "EAP-EKE",
            (0, 54) => "PT-EAP",
            (0, 55) => "TEAP",
            (0, 56) => "EAP-NOOB",
            (0, 57) => "EAP-EDHOC",
            (0, 255) => "Experimental",
            _ => return None,
        })
    }

    /// Whether the method runs a TLS handshake: EAP-TLS, EAP-TTLS, PEAP,
    /// EAP-FAST, TEAP.
    #[must_use]
    pub const fn is_tls_based(self) -> bool {
        self.is_tunnel() || matches!((self.vendor, self.kind), (0, 13))
    }

    /// Whether the method protects an inner authentication with TLS: EAP-TTLS,
    /// PEAP, EAP-FAST, TEAP.
    #[must_use]
    pub const fn is_tunnel(self) -> bool {
        matches!((self.vendor, self.kind), (0, 21 | 25 | 43 | 55))
    }

    /// The rating of the method used directly, not within a tunnel.
    ///
    /// The ratings are the judgement of this crate, not of a standard.
    #[must_use]
    pub const fn rating(self) -> MethodRating {
        const TUNNEL: &str =
            "depends on the certificate check of the client and on the inner method";
        const MUTUAL: &str = "mutual authentication with a 128-bit key";
        match (self.vendor, self.kind) {
            (0, 4) => MethodRating::new(
                Rating::Weak,
                "no server authentication, no keys, open to offline guessing",
                "RFC 3748 section 5.4",
            ),
            (0, 5) => MethodRating::new(
                Rating::Weak,
                "no server authentication, no keys",
                "RFC 3748 section 5.5",
            ),
            (0, 6) => MethodRating::new(
                Rating::Weak,
                "no tunnel, credential is readable",
                "RFC 3748 section 5.6",
            ),
            (0, 17) => MethodRating::new(
                Rating::Weak,
                "no tunnel, password open to offline guessing",
                "CVE-2003-1096",
            ),
            // The advisory is about MS-CHAPv2 in PPTP. That it holds for EAP
            // without a tunnel as well is a conclusion of this crate.
            (0, 26 | 29) => MethodRating::new(
                Rating::Weak,
                "no tunnel, a recorded login can reveal the credentials",
                "Microsoft Security Advisory 2743314",
            ),
            (0, 18) => MethodRating::new(
                Rating::Legacy,
                "key strength can fall to the level of GSM",
                "RFC 4186 section 13",
            ),
            (0, 43) => MethodRating::new(
                Rating::Legacy,
                "tunnel may be set up without server authentication; TEAP is the successor",
                "RFC 4851 section 3.2",
            ),
            (0, 21) => MethodRating::new(Rating::Conditional, TUNNEL, "RFC 5281 section 14.1"),
            (0, 25) => MethodRating::new(Rating::Conditional, TUNNEL, "CVE-2023-52160"),
            (0, 55) => MethodRating::new(Rating::Conditional, TUNNEL, "RFC 9930 section 3.11.3"),
            (0, 52) => MethodRating::new(
                Rating::Conditional,
                "needs an implementation with the fixes of 2019",
                "RFC 5931 section 7, CVE-2019-9497 to CVE-2019-9499",
            ),
            (0, 56) => MethodRating::new(
                Rating::Conditional,
                "depends on an out-of-band step by the user",
                "RFC 9140 section 6.1",
            ),
            (0, 13) => MethodRating::new(
                Rating::Acceptable,
                "certificates on both sides, no password",
                "RFC 5216, RFC 9190",
            ),
            (0, 23) => MethodRating::new(Rating::Acceptable, MUTUAL, "RFC 4187 section 13"),
            (0, 50) => MethodRating::new(Rating::Acceptable, MUTUAL, "RFC 9048 section 7"),
            _ => MethodRating::new(Rating::Unrated, "not evaluated by this crate", "none"),
        }
    }
}

impl fmt::Display for Method {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None if self.vendor == 0 => write!(f, "type {}", self.kind),
            None => write!(f, "vendor {:#08x} type {}", self.vendor, self.kind),
        }
    }
}

/// How good a method is, from worst to best.
///
/// `Unrated` ranks above `Legacy`: an unrated method may be fine, a legacy one
/// is known not to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Rating {
    /// Exposes the credential or does not authenticate the server.
    Weak,
    /// Replaced by a better method, or weak under known conditions.
    Legacy,
    /// Not evaluated by this crate.
    Unrated,
    /// Good only under conditions that the exchange does not show.
    Conditional,
    /// Nothing in the cited sources speaks against it.
    Acceptable,
}

impl fmt::Display for Rating {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Weak => "weak",
            Self::Legacy => "legacy",
            Self::Unrated => "unrated",
            Self::Conditional => "conditional",
            Self::Acceptable => "acceptable",
        })
    }
}

/// A rating with its reason and source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct MethodRating {
    /// The rating.
    pub rating: Rating,
    /// The reason in a few words.
    pub reason: &'static str,
    /// Where the underlying fact is stated.
    pub reference: &'static str,
}

impl MethodRating {
    const fn new(rating: Rating, reason: &'static str, reference: &'static str) -> Self {
        Self {
            rating,
            reason,
            reference,
        }
    }
}

/// A set of methods with fixed storage.
///
/// Holds every type of the IANA range up to 255 and at most
/// [`MAX_VENDOR_METHODS`] others.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct MethodSet {
    ietf: [u32; 8],
    vendor: [Option<Method>; MAX_VENDOR_METHODS],
    overflowed: bool,
}

impl MethodSet {
    /// Whether the set contains `method`.
    #[must_use]
    pub fn contains(&self, method: Method) -> bool {
        match small_type(method) {
            Some(kind) => self.contains_small(kind),
            None => self.vendor.contains(&Some(method)),
        }
    }

    /// Whether the set is empty. A set that overflowed is not.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether a method was left out because the storage was full.
    #[must_use]
    pub const fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// The methods: IANA types in ascending order, then the others in the order
    /// they were seen.
    pub fn iter(&self) -> impl Iterator<Item = Method> + '_ {
        (0..=u8::MAX)
            .filter(move |kind| self.contains_small(*kind))
            .map(Method::ietf)
            .chain(self.vendor.iter().flatten().copied())
    }

    pub(crate) fn insert(&mut self, method: Method) {
        if let Some(kind) = small_type(method) {
            if let Some(word) = self.ietf.get_mut(usize::from(kind >> 5)) {
                *word |= 1_u32 << (kind & 31);
            }
        } else if !self.vendor.contains(&Some(method)) {
            match self.vendor.iter_mut().find(|slot| slot.is_none()) {
                Some(slot) => *slot = Some(method),
                None => self.overflowed = true,
            }
        }
    }

    pub(crate) fn extend(&mut self, other: &Self) {
        for method in other.iter() {
            self.insert(method);
        }
        self.overflowed |= other.overflowed;
    }

    fn contains_small(&self, kind: u8) -> bool {
        self.ietf
            .get(usize::from(kind >> 5))
            .is_some_and(|word| (*word >> (kind & 31)) & 1 == 1)
    }
}

impl fmt::Debug for MethodSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()?;
        if self.overflowed {
            f.write_str(" and more")?;
        }
        Ok(())
    }
}

/// The type number if the method belongs to the one-byte IANA range.
fn small_type(method: Method) -> Option<u8> {
    if method.vendor == 0 {
        u8::try_from(method.kind).ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;
    use std::vec::Vec;

    #[test]
    fn expanded_ietf_types_are_the_same_method() {
        assert_eq!(Method::expanded(0, 4), Method::MD5_CHALLENGE);
        assert_ne!(Method::expanded(1, 4), Method::MD5_CHALLENGE);
        assert_ne!(Method::expanded(0, 260), Method::MD5_CHALLENGE);
        assert_eq!(Method::expanded(0xFF00_0000, 4), Method::MD5_CHALLENGE);
    }

    #[test]
    fn names() {
        assert_eq!(Method::PEAP.to_string(), "PEAP");
        assert_eq!(Method::ietf(200).to_string(), "type 200");
        assert_eq!(Method::expanded(0, 300).to_string(), "type 300");
        assert_eq!(
            Method::expanded(0x37_2A, 1).to_string(),
            "vendor 0x00372a type 1"
        );
    }

    #[test]
    fn every_rated_method_has_a_name_and_a_source() {
        for kind in 0..=u8::MAX {
            let method = Method::ietf(kind);
            let rated = method.rating();
            if rated.rating != Rating::Unrated {
                assert!(method.name().is_some(), "{kind}");
                assert_ne!(rated.reference, "none", "{kind}");
            }
        }
        assert_eq!(Method::expanded(1, 13).rating().rating, Rating::Unrated);
        assert!(!Method::expanded(1, 13).is_tls_based());
    }

    #[test]
    fn rating_order() {
        assert!(Rating::Weak < Rating::Legacy);
        assert!(Rating::Legacy < Rating::Unrated);
        assert!(Rating::Unrated < Rating::Conditional);
        assert!(Rating::Conditional < Rating::Acceptable);
    }

    #[test]
    fn set_covers_the_whole_ietf_range() {
        let mut set = MethodSet::default();
        assert!(set.is_empty());
        for kind in [0, 31, 32, 255] {
            set.insert(Method::ietf(kind));
        }
        let kinds: Vec<u32> = set.iter().map(Method::kind).collect();
        assert_eq!(kinds, [0, 31, 32, 255]);
        assert!(set.contains(Method::ietf(32)) && !set.contains(Method::ietf(33)));
        assert!(!set.overflowed());
    }

    #[test]
    fn set_reports_overflow() {
        let mut set = MethodSet::default();
        for kind in 0..4 {
            set.insert(Method::expanded(9, kind));
        }
        set.insert(Method::expanded(9, 0));
        assert!(!set.overflowed());
        set.insert(Method::expanded(9, 4));
        assert!(set.overflowed());
        assert_eq!(set.iter().count(), MAX_VENDOR_METHODS);

        let mut other = MethodSet::default();
        other.extend(&set);
        assert!(other.overflowed());
    }
}
