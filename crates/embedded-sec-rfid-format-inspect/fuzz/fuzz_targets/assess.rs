//! Fuzz the full assessment. Input layout (each part optional, consumed in
//! order): `[atqa_lo, atqa_hi, sak, uid_len, uid…, level_count, levels (5 bytes each)…, ats…]`.
#![no_main]

use embedded_sec_rfid_format_inspect::{
    assess, Atqa, CascadeLevel, Findings, Sak, TypeAObservation, Uid,
};
use libfuzzer_sys::fuzz_target;

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let current: &'a [u8] = *rest;
    let (head, tail) = current.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}

fn take_byte(rest: &mut &[u8]) -> Option<u8> {
    take(rest, 1).and_then(|b| b.first().copied())
}

fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    let atqa = take(&mut rest, 2)
        .and_then(|b| b.first_chunk::<2>().copied())
        .map(Atqa::from_wire);
    let sak = take_byte(&mut rest).map(Sak::from_byte);
    let uid_len = take_byte(&mut rest).map_or(0, |b| usize::from(b % 11));
    let uid = take(&mut rest, uid_len).and_then(|b| Uid::new(b).ok());
    let level_count = take_byte(&mut rest).map_or(0, |b| usize::from(b % 5));
    let mut levels = [CascadeLevel::new([0; 4], 0); 4];
    let mut n = 0;
    for slot in levels.iter_mut().take(level_count) {
        match take(&mut rest, 5).and_then(|b| CascadeLevel::from_slice(b).ok()) {
            Some(level) => {
                *slot = level;
                n += 1;
            }
            None => break,
        }
    }
    let mut obs = TypeAObservation::new();
    obs.atqa = atqa;
    obs.sak = sak;
    obs.uid = uid;
    obs.cascade_levels = levels.get(..n).unwrap_or(&[]);
    obs.ats = if rest.is_empty() { None } else { Some(rest) };
    let mut findings: Findings<16> = Findings::new();
    let _ = assess(&obs, &mut findings);
    assert!(findings.len() <= 16);
});
