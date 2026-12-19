//! Synthetic fixture layouts for tests only. These lay out *test inputs* from the public
//! timing descriptions; the library itself has no generation or transmit API.
#![allow(dead_code)]

/// NEC (SB-Projects): 9000/4500 leader, 560 µs marks, 560/1690 µs spaces, LSB first.
/// Address 0x59, command 0x16 — the example values used by the SB-Projects NEC page.
pub const NEC_59_16: [u32; 67] = [
    9000, 4500,
    // 0x59 LSB first: 1 0 0 1 1 0 1 0
    560, 1690, 560, 560, 560, 560, 560, 1690, 560, 1690, 560, 560, 560, 1690, 560, 560,
    // 0xA6 (= !0x59) LSB first: 0 1 1 0 0 1 0 1
    560, 560, 560, 1690, 560, 1690, 560, 560, 560, 560, 560, 1690, 560, 560, 560, 1690,
    // 0x16 LSB first: 0 1 1 0 1 0 0 0
    560, 560, 560, 1690, 560, 1690, 560, 560, 560, 1690, 560, 560, 560, 560, 560, 560,
    // 0xE9 (= !0x16) LSB first: 1 0 0 1 0 1 1 1
    560, 1690, 560, 560, 560, 560, 560, 1690, 560, 560, 560, 1690, 560, 1690, 560, 1690,
    // stop burst
    560,
];

/// NEC repeat code: 9 ms mark, 2.25 ms space, 560 µs mark.
pub const NEC_REPEAT: [u32; 3] = [9000, 2250, 560];

/// RC-5 address 5, command 0x35, toggle 0 (SB-Projects example values).
/// Bits MSB first 1 1 0 00101 110101; half bits after the invisible first space:
/// M S MM S M S M SS MM SS M S M S MM SS MM SS M.
pub const RC5_05_35: [u32; 19] = [
    889, 889, 1778, 889, 889, 889, 889, 1778, 1778, 1778, 889, 889, 889, 889, 1778, 1778, 1778,
    1778, 889,
];

/// SIRC 12-bit, address 1, command 19 (SB-Projects example values).
/// Bits LSB first: command 19 = 1 1 0 0 1 0 0, address 1 = 1 0 0 0 0.
pub const SIRC_01_19: [u32; 25] = [
    2400, 600, //
    1200, 600, 1200, 600, 600, 600, 600, 600, 1200, 600, 600, 600, 600, 600, // command
    1200, 600, 600, 600, 600, 600, 600, 600, 600, // address
];

/// Lays out a 32-bit NEC payload with nominal timing (bit `i` = `i`-th bit on air).
pub fn nec_layout(raw: u32) -> Vec<u32> {
    let mut v = vec![9000, 4500];
    for bit in 0..32 {
        v.push(560);
        v.push(if raw & (1 << bit) != 0 { 1690 } else { 560 });
    }
    v.push(560);
    v
}

/// Lays out an RC-5 message (14 bits, MSB first; bit 13 must be 1).
pub fn rc5_layout(bits: u16) -> Vec<u32> {
    let mut halves: Vec<bool> = Vec::new(); // true = mark
    for i in (0..14).rev() {
        if (bits >> i) & 1 == 1 {
            halves.push(false);
            halves.push(true);
        } else {
            halves.push(true);
            halves.push(false);
        }
    }
    // The first half of S1 (=1) is idle and invisible; a final idle half merges into the gap.
    halves.remove(0);
    if halves.last() == Some(&false) {
        halves.pop();
    }
    let mut out = Vec::new();
    let mut previous: Option<bool> = None;
    let mut run = 0u32;
    for h in halves {
        if Some(h) == previous {
            run += 1;
        } else {
            if run > 0 {
                out.push(run * 889);
            }
            previous = Some(h);
            run = 1;
        }
    }
    if run > 0 {
        out.push(run * 889);
    }
    out
}

/// Lays out a SIRC message of `count` bits (LSB first), without trailing gap.
pub fn sirc_layout(raw: u32, count: u32) -> Vec<u32> {
    let mut v = vec![2400, 600];
    for bit in 0..count {
        if bit > 0 {
            v.push(600);
        }
        v.push(if raw & (1 << bit) != 0 { 1200 } else { 600 });
    }
    v
}

/// Scales every duration by `(100 + jitter[i % len]) / 100` (test-only jitter model).
pub fn jitter(durations: &[u32], jitter_percent: &[i32]) -> Vec<u32> {
    durations
        .iter()
        .enumerate()
        .map(|(i, &d)| {
            let j = if jitter_percent.is_empty() {
                0
            } else {
                jitter_percent[i % jitter_percent.len()]
            };
            let scaled = i64::from(d) * i64::from(100 + j) / 100;
            u32::try_from(scaled.max(1)).unwrap_or(u32::MAX)
        })
        .collect()
}
