//! Property tests: no panics and structural invariants on arbitrary input.

use embedded_sec_rfid_format_inspect::{
    assess, parse_ats, uid_from_cascade_levels, Atqa, CascadeLevel, Findings, Sak,
    TypeAObservation, Uid,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn parse_ats_invariants(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
        if let Ok(ats) = parse_ats(&bytes) {
            let interface = usize::from(ats.ta1_present())
                + usize::from(ats.tb1_present())
                + usize::from(ats.tc1_present());
            let t0 = usize::from(ats.t0().is_some());
            prop_assert_eq!(1 + t0 + interface + ats.historical_bytes().len(), usize::from(ats.tl()));
            prop_assert_eq!(ats.trailing_len() + usize::from(ats.tl()), bytes.len());
            let _ = (ats.fsc(), ats.tb1().fwt_us(), ats.tb1().sfgt_us());
        }
    }

    #[test]
    fn uid_new_accepts_only_valid_lengths(bytes in proptest::collection::vec(any::<u8>(), 0..16)) {
        let valid = matches!(bytes.len(), 4 | 7 | 10);
        let uid = Uid::new(&bytes);
        prop_assert_eq!(uid.is_ok(), valid);
        if let Ok(uid) = uid {
            prop_assert_eq!(uid.as_bytes(), bytes.as_slice());
            let _ = (uid.kind(), uid.final_level_first_byte(), uid.redacted(2).to_string());
        }
    }

    #[test]
    fn cascade_assembly_length(raw in proptest::collection::vec(any::<u8>(), 0..30)) {
        let levels: Vec<CascadeLevel> = raw
            .chunks_exact(5)
            .map(|c| CascadeLevel::from_slice(c).unwrap())
            .collect();
        if let Ok(uid) = uid_from_cascade_levels(&levels) {
            prop_assert_eq!(uid.len(), 4 + 3 * (levels.len() - 1));
        }
    }

    #[test]
    fn assess_never_panics(
        atqa in proptest::option::of(any::<u16>()),
        sak in proptest::option::of(any::<u8>()),
        uid in proptest::collection::vec(any::<u8>(), 0..12),
        raw_levels in proptest::collection::vec(any::<u8>(), 0..30),
        ats in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..40)),
    ) {
        let levels: Vec<CascadeLevel> = raw_levels
            .chunks_exact(5)
            .map(|c| CascadeLevel::from_slice(c).unwrap())
            .collect();
        let mut obs = TypeAObservation::new();
        obs.atqa = atqa.map(Atqa::from_u16);
        obs.sak = sak.map(Sak::from_byte);
        obs.uid = Uid::new(&uid).ok();
        obs.cascade_levels = &levels;
        obs.ats = ats.as_deref();
        let mut findings: Findings<8> = Findings::new();
        let _ = assess(&obs, &mut findings);
        prop_assert!(findings.len() <= 8);
    }
}
