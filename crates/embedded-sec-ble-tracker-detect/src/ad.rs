//! Minimal, bounded walker over AD structures (Bluetooth Core Spec Vol 3
//! Part C §11). Private: this crate stays independent of
//! `embedded-sec-ble-ad-analysis`; only the two AD types used for tracker
//! recognition are interpreted by callers of this walker.

/// AD type: Service Data – 16-bit UUID (CSS Part A §1.11).
pub(crate) const AD_TYPE_SERVICE_DATA_16: u8 = 0x16;
/// AD type: Manufacturer Specific Data (CSS Part A §1.4).
pub(crate) const AD_TYPE_MANUFACTURER_DATA: u8 = 0xFF;

/// Iterator over `(ad_type, data)` pairs.
///
/// Stops (fused) at the end of input, at a zero Length octet (start of the
/// non-significant part) or at the first structurally invalid structure
/// (Length octet without AD type, or Length exceeding the remaining input).
/// Every yielded item consumes at least two octets, so at most
/// `input.len() / 2` items are produced.
#[derive(Clone)]
pub(crate) struct AdWalker<'a> {
    rest: &'a [u8],
    done: bool,
}

impl<'a> AdWalker<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self {
            rest: input,
            done: false,
        }
    }

    fn stop(&mut self) -> Option<(u8, &'a [u8])> {
        self.done = true;
        None
    }
}

impl<'a> Iterator for AdWalker<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let rest: &'a [u8] = self.rest;
        let Some((&len, after)) = rest.split_first() else {
            return self.stop();
        };
        if len == 0 {
            return self.stop();
        }
        let Some((structure, tail)) = after.split_at_checked(usize::from(len)) else {
            return self.stop();
        };
        let Some((&ad_type, data)) = structure.split_first() else {
            // Unreachable: len >= 1 and structure.len() == len.
            return self.stop();
        };
        self.rest = tail;
        Some((ad_type, data))
    }
}

impl core::iter::FusedIterator for AdWalker<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn empty_input_yields_nothing() {
        assert_eq!(AdWalker::new(&[]).count(), 0);
    }

    #[test]
    fn two_structures() {
        // 02 01 06 | 03 16 AA BB
        let p = [0x02, 0x01, 0x06, 0x03, 0x16, 0xAA, 0xBB];
        let v: Vec<_> = AdWalker::new(&p).collect();
        assert_eq!(v.len(), 2);
        assert_eq!(v[0], (0x01, &[0x06][..]));
        assert_eq!(v[1], (0x16, &[0xAA, 0xBB][..]));
    }

    #[test]
    fn zero_length_stops() {
        let p = [0x02, 0x01, 0x06, 0x00, 0x03, 0x16, 0xAA, 0xBB];
        assert_eq!(AdWalker::new(&p).count(), 1);
    }

    #[test]
    fn overrun_stops_after_valid_prefix() {
        // Second structure declares 5 octets, only 2 remain.
        let p = [0x02, 0x01, 0x06, 0x05, 0xFF, 0x4C];
        let mut w = AdWalker::new(&p);
        assert_eq!(w.next(), Some((0x01, &[0x06][..])));
        assert_eq!(w.next(), None);
        assert_eq!(w.next(), None);
    }

    #[test]
    fn length_octet_at_end_stops() {
        let p = [0x02, 0x01, 0x06, 0x03];
        assert_eq!(AdWalker::new(&p).count(), 1);
    }

    #[test]
    fn length_one_gives_empty_data() {
        let p = [0x01, 0xFF];
        let v: Vec<_> = AdWalker::new(&p).collect();
        assert_eq!(v, [(0xFF, &[][..])]);
    }

    #[test]
    fn item_count_bounded_by_half_length() {
        let p = [0x01u8; 64];
        assert!(AdWalker::new(&p).count() <= p.len() / 2);
    }
}
