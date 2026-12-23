//! Classification of AD structures against rule tables.

use core::fmt;

use crate::ad::AdWalker;
use crate::rules::{Confidence, SeparationState, TrackerFormat, TrackerRule, BUILTIN_RULES};
use crate::Selector;

/// A recognised tracker advertisement.
///
/// Borrows the caller's AD bytes only to keep the documented stable fragment
/// (if any) available for [`crate::CorrelationKey::derive`]; the fragment is
/// not exposed by this API and `Debug` prints only its length.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TrackerCandidate<'a> {
    format: TrackerFormat,
    state: SeparationState,
    confidence: Confidence,
    network_id: Option<u8>,
    fragment: Option<&'a [u8]>,
}

impl<'a> TrackerCandidate<'a> {
    fn from_rule(rule: &TrackerRule, body: &'a [u8]) -> Self {
        Self {
            format: rule.format(),
            state: rule.state_of(body),
            confidence: rule.confidence(),
            network_id: rule.network_id_of(body),
            fragment: rule.fragment_of(body),
        }
    }

    const fn unknown(selector: Selector) -> Self {
        Self {
            format: TrackerFormat::UnknownRegistered(selector),
            state: SeparationState::NotIndicated,
            confidence: Confidence::Low,
            network_id: None,
            fragment: None,
        }
    }

    /// Recognised format.
    #[must_use]
    pub const fn format(&self) -> TrackerFormat {
        self.format
    }

    /// Owner-proximity state, only as documented by the format.
    #[must_use]
    pub const fn state(&self) -> SeparationState {
        self.state
    }

    /// Confidence of the identification and state reading.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// Raw DULT Network ID octet (draft-ietf-dult-accessory-protocol-01
    /// §3.7), if the rule defines one. The expired joint draft listed 0x01
    /// Apple Inc. and 0x02 Google LLC (temporary table); no mapping is
    /// applied here.
    #[must_use]
    pub const fn network_id(&self) -> Option<u8> {
        self.network_id
    }

    /// `true` if a documented, rotation-period-stable payload fragment is
    /// present (correlation then does not depend on the address). A DULT
    /// payload shorter than 6 octets does not count as one.
    #[must_use]
    pub const fn has_stable_fragment(&self) -> bool {
        self.fragment.is_some()
    }

    /// `true` for [`SeparationState::Separated`].
    #[must_use]
    pub const fn is_separated(&self) -> bool {
        matches!(self.state, SeparationState::Separated)
    }

    pub(crate) const fn fragment(&self) -> Option<&'a [u8]> {
        self.fragment
    }
}

impl fmt::Debug for TrackerCandidate<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TrackerCandidate")
            .field("format", &self.format)
            .field("state", &self.state)
            .field("confidence", &self.confidence)
            .field("network_id", &self.network_id)
            .field("fragment_len", &self.fragment.map(<[u8]>::len))
            .finish()
    }
}

/// Classifies `adv` (concatenated AD structures) with [`BUILTIN_RULES`].
///
/// Returns the first full rule match in AD-structure order (rules tried in
/// table order for each structure). If none matches fully but some
/// structure carries a registered tracker marker, returns
/// [`TrackerFormat::UnknownRegistered`] with state
/// [`SeparationState::NotIndicated`] and [`Confidence::Low`]. Otherwise
/// `None`. Never panics; work is bounded by `adv.len() / 2 × rules`.
#[must_use]
pub fn classify(adv: &[u8]) -> Option<TrackerCandidate<'_>> {
    classify_with(adv, &[BUILTIN_RULES])
}

/// Like [`classify`] with caller-supplied rule tables, tried in order (for
/// example `&[BUILTIN_RULES, &MY_RULES]` to extend the built-ins, or
/// `&[&MY_RULES]` to replace them).
#[must_use]
pub fn classify_with<'a>(adv: &'a [u8], tables: &[&[TrackerRule]]) -> Option<TrackerCandidate<'a>> {
    let mut fallback: Option<TrackerCandidate<'a>> = None;
    for (ad_type, data) in AdWalker::new(adv) {
        for rule in tables.iter().flat_map(|t| t.iter()) {
            let Some(body) = rule.selector().body(ad_type, data) else {
                continue;
            };
            if rule.full_match(body) {
                return Some(TrackerCandidate::from_rule(rule, body));
            }
            if fallback.is_none() && rule.marker_match(body) {
                fallback = Some(TrackerCandidate::unknown(rule.selector()));
            }
        }
    }
    fallback
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Prefix, StateRule};

    // Find My separated (full key), synthetic key bytes 0xAA.
    // 1E FF | 4C 00 | 12 19 | 00 status | AA x22 key | 00 key bits | 00 hint
    fn find_my_full() -> [u8; 31] {
        let mut a = [0xAAu8; 31];
        a[0] = 0x1E;
        a[1] = 0xFF;
        a[2] = 0x4C;
        a[3] = 0x00;
        a[4] = 0x12;
        a[5] = 0x19;
        a[6] = 0x00;
        a[29] = 0x00;
        a[30] = 0x00;
        a
    }

    #[test]
    fn find_my_full_is_separated_with_fragment() {
        let a = find_my_full();
        let c = classify(&a).unwrap();
        assert_eq!(c.format(), TrackerFormat::AppleFindMy);
        assert_eq!(c.state(), SeparationState::Separated);
        assert_eq!(c.confidence(), Confidence::High);
        // Fragment = body[3..26] = 22 key octets + key-bits octet.
        assert_eq!(c.fragment().map(<[u8]>::len), Some(23));
        assert!(c.is_separated());
    }

    #[test]
    fn empty_and_tiny_inputs() {
        assert!(classify(&[]).is_none());
        assert!(classify(&[0x00]).is_none());
        assert!(classify(&[0x01]).is_none());
        assert!(classify(&[0x01, 0x16]).is_none());
    }

    #[test]
    fn empty_tables_never_match() {
        assert!(classify_with(&find_my_full(), &[]).is_none());
        assert!(classify_with(&find_my_full(), &[&[]]).is_none());
    }

    #[test]
    fn caller_table_extends_builtins() {
        const RULES: [TrackerRule; 1] = [TrackerRule::new(
            TrackerFormat::Custom(7),
            Selector::ManufacturerData { company_id: 0xFFFF },
            Confidence::Low,
        )
        .with_prefix(Prefix::exact1(0x7E), 1)
        .with_body_len(1, 4)
        .with_state(StateRule::Fixed(SeparationState::Separated))];
        // 04 FF FF FF 7E : company 0xFFFF (SIG: reserved for testing), body [7E].
        let adv = [0x04, 0xFF, 0xFF, 0xFF, 0x7E];
        assert!(classify(&adv).is_none());
        let c = classify_with(&adv, &[BUILTIN_RULES, &RULES]).unwrap();
        assert_eq!(c.format(), TrackerFormat::Custom(7));
        assert_eq!(c.state(), SeparationState::Separated);
        assert!(!c.has_stable_fragment());
        // Marker matches but body too long -> unknown registered (custom selector).
        let long = [0x09, 0xFF, 0xFF, 0xFF, 0x7E, 1, 2, 3, 4, 5];
        let u = classify_with(&long, &[&RULES]).unwrap();
        assert_eq!(
            u.format(),
            TrackerFormat::UnknownRegistered(Selector::ManufacturerData { company_id: 0xFFFF })
        );
    }

    #[test]
    fn debug_redacts_fragment() {
        let a = find_my_full();
        let c = classify(&a).unwrap();
        let s = std::format!("{c:?}");
        assert!(s.contains("fragment_len: Some(23)"));
        assert!(!s.contains("170")); // 0xAA as decimal
        assert!(!s.to_lowercase().contains("aa,"));
    }
}
