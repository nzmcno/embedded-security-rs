//! Speed-dependent numeric rules, paraphrased from USB 2.0 §5.5.3 (control),
//! §5.6.3 (isochronous), §5.7.3 (interrupt), §5.8.3 (bulk), §9.6.1
//! (`bMaxPacketSize0`), §9.6.6 Table 9-13/9-14 (`wMaxPacketSize`,
//! `bInterval`) and USB 3.x §9.6.1/§9.6.6 for SuperSpeed.

use crate::speed::Speed;
use crate::views::TransferType;

/// Why a `wMaxPacketSize` value is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketProblem {
    /// The transfer type does not exist at this speed (bulk/isochronous at low speed).
    NotAllowedAtSpeed,
    /// The size (bits 10..0) is outside the allowed set.
    InvalidSize,
    /// Bits 12..11 are reserved (3), not allowed for this type/speed, or the
    /// size does not reach the minimum required by the declared count.
    InvalidAdditionalTransactions,
}

/// Check a `wMaxPacketSize` split into `size` (bits 10..0) and `mult`
/// (bits 12..11).
pub(crate) fn check_max_packet(
    transfer: TransferType,
    speed: Option<Speed>,
    size: u16,
    mult: u8,
) -> Option<PacketProblem> {
    use PacketProblem::{InvalidAdditionalTransactions, InvalidSize, NotAllowedAtSpeed};
    use TransferType::{Bulk, Control, Interrupt, Isochronous};

    let Some(speed) = speed else {
        // Speed-independent checks only.
        if mult == 3 {
            return Some(InvalidAdditionalTransactions);
        }
        if size > 1024 || (size == 0 && transfer != Isochronous) {
            return Some(InvalidSize);
        }
        return None;
    };

    match speed {
        Speed::Low => {
            if matches!(transfer, Bulk | Isochronous) {
                return Some(NotAllowedAtSpeed);
            }
            if mult != 0 {
                return Some(InvalidAdditionalTransactions);
            }
            let ok = match transfer {
                Control => size == 8,
                _ => (1..=8).contains(&size),
            };
            (!ok).then_some(InvalidSize)
        }
        Speed::Full => {
            if mult != 0 {
                return Some(InvalidAdditionalTransactions);
            }
            let ok = match transfer {
                Control | Bulk => matches!(size, 8 | 16 | 32 | 64),
                Interrupt => (1..=64).contains(&size),
                Isochronous => size <= 1023,
            };
            (!ok).then_some(InvalidSize)
        }
        Speed::High => match transfer {
            Control | Bulk => {
                if mult != 0 {
                    return Some(InvalidAdditionalTransactions);
                }
                let ok = match transfer {
                    Control => size == 64,
                    _ => size == 512,
                };
                (!ok).then_some(InvalidSize)
            }
            Interrupt | Isochronous => {
                // Table 9-14: one extra transaction needs 513..=1024 bytes,
                // two extra need 683..=1024; 3 is reserved.
                match mult {
                    0 => {
                        let ok = if transfer == Interrupt {
                            (1..=1024).contains(&size)
                        } else {
                            size <= 1024
                        };
                        (!ok).then_some(InvalidSize)
                    }
                    1 => (!(513..=1024).contains(&size)).then_some(InvalidAdditionalTransactions),
                    2 => (!(683..=1024).contains(&size)).then_some(InvalidAdditionalTransactions),
                    _ => Some(InvalidAdditionalTransactions),
                }
            }
        },
        // `Speed` is non_exhaustive only for downstream crates; this match is
        // exhaustive here. SuperSpeed family: bits 12..11 reserved (bursting
        // is described by the companion descriptor).
        Speed::Super | Speed::SuperPlus => {
            if mult != 0 {
                return Some(InvalidAdditionalTransactions);
            }
            let ok = match transfer {
                Control => size == 512,
                Bulk => size == 1024,
                Interrupt => (1..=1024).contains(&size),
                Isochronous => size <= 1024,
            };
            (!ok).then_some(InvalidSize)
        }
    }
}

/// `true` if `bInterval` is acceptable for the transfer type and speed.
///
/// Interrupt: full/low speed 1..=255 frames; high speed and SuperSpeed
/// 1..=16 (period 2^(bInterval-1) (micro)frames). Isochronous: 1..=16 at every
/// speed. Control/bulk: not checked (high-speed NAK rate may be any value).
pub(crate) fn interval_valid(transfer: TransferType, speed: Option<Speed>, interval: u8) -> bool {
    match transfer {
        TransferType::Interrupt => match speed {
            Some(Speed::High | Speed::Super | Speed::SuperPlus) => (1..=16).contains(&interval),
            Some(Speed::Low | Speed::Full) | None => interval != 0,
        },
        TransferType::Isochronous => (1..=16).contains(&interval),
        TransferType::Control | TransferType::Bulk => true,
    }
}

/// `true` if `bMaxPacketSize0` is acceptable for the speed.
///
/// Low: 8. Full: 8, 16, 32 or 64. High: 64. SuperSpeed family: 9 (2^9 = 512).
/// Unknown speed: any of these values.
pub(crate) fn max_packet_size0_valid(speed: Option<Speed>, value: u8) -> bool {
    match speed {
        Some(Speed::Low) => value == 8,
        Some(Speed::Full) => matches!(value, 8 | 16 | 32 | 64),
        Some(Speed::High) => value == 64,
        Some(Speed::Super | Speed::SuperPlus) => value == 9,
        None => matches!(value, 8 | 16 | 32 | 64 | 9),
    }
}

/// `true` if every nibble of a binary-coded-decimal value is 0..=9.
pub(crate) fn bcd_valid(value: u16) -> bool {
    (0..4).all(|i| (value >> (i * 4)) & 0x0F <= 9)
}

#[cfg(test)]
mod tests {
    use super::*;
    use TransferType::{Bulk, Control, Interrupt, Isochronous};

    #[test]
    fn full_speed_bulk_sizes() {
        for ok in [8u16, 16, 32, 64] {
            assert_eq!(check_max_packet(Bulk, Some(Speed::Full), ok, 0), None);
        }
        assert_eq!(
            check_max_packet(Bulk, Some(Speed::Full), 512, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(
            check_max_packet(Bulk, Some(Speed::Full), 0, 0),
            Some(PacketProblem::InvalidSize)
        );
    }

    #[test]
    fn high_speed_bulk_must_be_512() {
        assert_eq!(check_max_packet(Bulk, Some(Speed::High), 512, 0), None);
        assert_eq!(
            check_max_packet(Bulk, Some(Speed::High), 64, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(
            check_max_packet(Bulk, Some(Speed::High), 512, 1),
            Some(PacketProblem::InvalidAdditionalTransactions)
        );
    }

    #[test]
    fn low_speed_rejects_bulk_and_iso() {
        assert_eq!(
            check_max_packet(Bulk, Some(Speed::Low), 8, 0),
            Some(PacketProblem::NotAllowedAtSpeed)
        );
        assert_eq!(
            check_max_packet(Isochronous, Some(Speed::Low), 8, 0),
            Some(PacketProblem::NotAllowedAtSpeed)
        );
        assert_eq!(check_max_packet(Interrupt, Some(Speed::Low), 8, 0), None);
        assert_eq!(
            check_max_packet(Interrupt, Some(Speed::Low), 9, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(check_max_packet(Control, Some(Speed::Low), 8, 0), None);
    }

    #[test]
    fn high_speed_periodic_mult_boundaries() {
        // mult 1: 512 is one byte too small, 513 is the minimum.
        assert_eq!(
            check_max_packet(Interrupt, Some(Speed::High), 512, 1),
            Some(PacketProblem::InvalidAdditionalTransactions)
        );
        assert_eq!(check_max_packet(Interrupt, Some(Speed::High), 513, 1), None);
        // mult 2: 682 too small, 683 minimum, 1024 maximum, 1025 too big.
        assert_eq!(
            check_max_packet(Isochronous, Some(Speed::High), 682, 2),
            Some(PacketProblem::InvalidAdditionalTransactions)
        );
        assert_eq!(check_max_packet(Isochronous, Some(Speed::High), 683, 2), None);
        assert_eq!(check_max_packet(Isochronous, Some(Speed::High), 1024, 2), None);
        assert_eq!(
            check_max_packet(Isochronous, Some(Speed::High), 1025, 2),
            Some(PacketProblem::InvalidAdditionalTransactions)
        );
        assert_eq!(
            check_max_packet(Isochronous, Some(Speed::High), 1024, 3),
            Some(PacketProblem::InvalidAdditionalTransactions)
        );
    }

    #[test]
    fn full_speed_iso_boundary() {
        assert_eq!(check_max_packet(Isochronous, Some(Speed::Full), 1023, 0), None);
        assert_eq!(
            check_max_packet(Isochronous, Some(Speed::Full), 1024, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(check_max_packet(Isochronous, Some(Speed::Full), 0, 0), None);
    }

    #[test]
    fn superspeed_sizes() {
        assert_eq!(check_max_packet(Bulk, Some(Speed::Super), 1024, 0), None);
        assert_eq!(
            check_max_packet(Bulk, Some(Speed::Super), 512, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(check_max_packet(Control, Some(Speed::SuperPlus), 512, 0), None);
    }

    #[test]
    fn unknown_speed_generic_checks() {
        assert_eq!(check_max_packet(Bulk, None, 64, 0), None);
        assert_eq!(
            check_max_packet(Bulk, None, 1025, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(
            check_max_packet(Interrupt, None, 0, 0),
            Some(PacketProblem::InvalidSize)
        );
        assert_eq!(check_max_packet(Isochronous, None, 0, 0), None);
        assert_eq!(
            check_max_packet(Interrupt, None, 64, 3),
            Some(PacketProblem::InvalidAdditionalTransactions)
        );
    }

    #[test]
    fn intervals() {
        assert!(!interval_valid(Interrupt, None, 0));
        assert!(interval_valid(Interrupt, Some(Speed::Full), 255));
        assert!(interval_valid(Interrupt, Some(Speed::High), 16));
        assert!(!interval_valid(Interrupt, Some(Speed::High), 17));
        assert!(!interval_valid(Isochronous, Some(Speed::Full), 0));
        assert!(interval_valid(Isochronous, Some(Speed::Full), 1));
        assert!(!interval_valid(Isochronous, None, 17));
        assert!(interval_valid(Bulk, Some(Speed::High), 0));
        assert!(interval_valid(Control, None, 255));
    }

    #[test]
    fn mps0() {
        assert!(max_packet_size0_valid(Some(Speed::Low), 8));
        assert!(!max_packet_size0_valid(Some(Speed::Low), 64));
        assert!(max_packet_size0_valid(Some(Speed::Full), 32));
        assert!(!max_packet_size0_valid(Some(Speed::Full), 9));
        assert!(max_packet_size0_valid(Some(Speed::High), 64));
        assert!(!max_packet_size0_valid(Some(Speed::High), 32));
        assert!(max_packet_size0_valid(Some(Speed::Super), 9));
        assert!(max_packet_size0_valid(None, 9));
        assert!(!max_packet_size0_valid(None, 0));
        assert!(!max_packet_size0_valid(None, 7));
    }

    #[test]
    fn bcd() {
        assert!(bcd_valid(0x0200));
        assert!(bcd_valid(0x0999));
        assert!(!bcd_valid(0x020A));
        assert!(!bcd_valid(0xF000));
    }
}
