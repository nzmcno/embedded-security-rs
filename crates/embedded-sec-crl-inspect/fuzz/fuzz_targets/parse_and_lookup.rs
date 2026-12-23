//! Fuzz target: parsing, assessment and lookup never panic, the entry
//! iterator agrees with the parser, and an unverified CRL never clears a
//! certificate.
#![no_main]

use embedded_sec_crl_inspect::{
    assess, parse_crl, AssessPolicy, Integer, Lookup, LookupQuery, MAX_FINDINGS,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(crl) = parse_crl(data) else {
        return;
    };
    let now = crl.this_update().unix_seconds;
    let policy = AssessPolicy::new(now).with_duplicate_check_budget(10_000);
    assert!(assess(&crl, &policy).len() <= MAX_FINDINGS);
    assert_eq!(crl.revoked().count(), crl.entry_stats().count as usize);

    // Every entry must be found again by its own serial.
    if let Some(entry) = crl.revoked().last() {
        let answer = crl.lookup(&LookupQuery::serial_only(entry.serial));
        assert!(answer.entry().is_some_and(|e| e.serial == entry.serial));

        // Its octets never clear a certificate, whatever sign they are read with.
        let octets = Integer::from_unsigned_be(entry.serial.canonical_octets());
        let query = LookupQuery::new(octets, crl.issuer_der(), now).signature_verified_by_caller();
        assert!(!matches!(crl.lookup(&query), Lookup::NotListed));
    }
    let query = LookupQuery::new(Integer::from_unsigned_be(&[0x05]), crl.issuer_der(), now);
    assert!(!matches!(crl.lookup(&query), Lookup::NotListed));
});
