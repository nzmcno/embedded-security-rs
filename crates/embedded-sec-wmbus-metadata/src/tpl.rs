//! CI field, transport header, status byte and configuration field.

use crate::address::{LinkableNumber, MeterAddress};
use crate::framing::Cursor;
use crate::link::Direction;
use crate::Error;

/// Kind of transport header that a CI field announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HeaderKind {
    /// No header, so no security mode is stated.
    None,
    /// Access number, status, configuration field.
    Short,
    /// The same, with the address of the meter before it.
    Long,
}

/// What a CI field announces behind the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Content {
    /// Data of the meter, or commands to it.
    Application,
    /// Errors, alarms, selections, network management, handshake: no readings
    /// are expected in it.
    Service,
    /// Nothing.
    None,
}

/// Meaning of a CI field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CiKind {
    /// Extended link layer.
    ExtendedLink {
        /// The receiver address is present.
        receiver: bool,
        /// The session number is present.
        session: bool,
    },
    /// Authentication and fragmentation layer.
    Authentication,
    /// Transport layer.
    Transport {
        /// Kind of header.
        header: HeaderKind,
        /// Kind of content.
        content: Content,
        /// Direction that the CI field stands for.
        direction: Direction,
    },
    /// Manufacturer specific (`A0` to `B7`).
    ManufacturerSpecific,
    /// Not known to this crate.
    Unknown,
}

/// The CI field of the innermost layer that was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CiField(u8);

impl CiField {
    /// Wraps the raw byte.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// The raw byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Meaning (OMS Vol. 2 issue 5.0.1 §2.2 Table 1). The entries `69` to
    /// `6B`, `73`, `78`, `79`, `7B`, `8D`, `8F` and `A0` to `B7` are not in that
    /// table; see the specification of this crate.
    #[must_use]
    pub const fn kind(self) -> CiKind {
        use Content::{Application, None as Nothing, Service};
        use Direction::{FromMeter as Up, ToMeter as Down};
        use HeaderKind::{Long, None as Bare, Short};

        let (header, content, direction) = match self.0 {
            0x8C => return CiKind::ExtendedLink { receiver: false, session: false },
            0x8D => return CiKind::ExtendedLink { receiver: false, session: true },
            0x8E => return CiKind::ExtendedLink { receiver: true, session: false },
            0x8F => return CiKind::ExtendedLink { receiver: true, session: true },
            0x90 => return CiKind::Authentication,
            0xA0..=0xB7 => return CiKind::ManufacturerSpecific,

            0x51 => (Bare, Application, Down),
            0x5A | 0x61 | 0x65 | 0xC6 | 0xC7 => (Short, Application, Down),
            0x5B | 0x60 | 0x64 | 0xC0 | 0xC3 => (Long, Application, Down),
            0x78 | 0x79 => (Bare, Application, Up),
            0x7A | 0x7B | 0x7D | 0x7F | 0xC1 | 0xC4 => (Short, Application, Up),
            0x72 | 0x73 | 0x7C | 0x7E | 0xC2 | 0xC5 => (Long, Application, Up),

            0x50 | 0x52 | 0x54 | 0xB8 | 0xBB | 0xBD..=0xBF => (Bare, Service, Down),
            0x56 | 0x57 | 0x62 | 0x92 => (Short, Service, Down),
            0x53 | 0x55 | 0x5F | 0x6C | 0x6D | 0x82 => (Long, Service, Down),
            0x66 | 0x69 | 0x70 | 0x71 => (Bare, Service, Up),
            0x67 | 0x6A | 0x6E | 0x74 | 0x88 | 0x9E => (Short, Service, Up),
            0x68 | 0x6B | 0x6F | 0x75 | 0x87 | 0x9F => (Long, Service, Up),

            0x80 => (Long, Nothing, Down),
            0x93 => (Short, Nothing, Down),
            0x8A => (Short, Nothing, Up),
            0x8B => (Long, Nothing, Up),
            _ => return CiKind::Unknown,
        };
        CiKind::Transport { header, content, direction }
    }

    /// DLMS, SML and security transfer (SITP). They can encrypt by themselves,
    /// whatever the security mode says (OMS Vol. 2 issue 5.0.1 Table 42).
    pub(crate) const fn can_protect_itself(self) -> bool {
        matches!(self.0, 0x60 | 0x61 | 0x64 | 0x65 | 0x7C..=0x7F | 0xC3..=0xC6)
    }
}

/// Security mode from the configuration field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SecurityMode {
    /// Mode 0: no encryption.
    None,
    /// Mode 1: chosen by the manufacturer.
    ManufacturerSpecific,
    /// Modes 2 and 3: DES. Obsolete.
    Des(u8),
    /// Mode 4: AES-CBC with a static start value. Obsolete.
    AesCbcStaticIv,
    /// Mode 5: AES-CBC with a fixed key.
    AesCbc,
    /// Mode 7: AES-CBC with a key per message.
    AesCbcEphemeralKey,
    /// Mode 8: AES-CTR by name. Not judged.
    AesCtr,
    /// Mode 9: AES-GCM by name. Not judged.
    AesGcm,
    /// Mode 10: AES-CCM with a key per message.
    AesCcm,
    /// Mode 13: TLS.
    Tls,
    /// Any other mode. Not judged.
    Other(u8),
}

/// The configuration field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConfigurationField(u16);

impl ConfigurationField {
    /// Wraps the raw 16-bit field.
    #[must_use]
    pub const fn new(raw: u16) -> Self {
        Self(raw)
    }

    /// The raw 16-bit field.
    #[must_use]
    pub const fn raw(self) -> u16 {
        self.0
    }

    /// Security mode, bits 12 to 8.
    ///
    /// Until issue 3.0.1 of OMS Vol. 2, bit 12 was reserved. A device that set
    /// it would be read as another mode here.
    #[must_use]
    pub const fn mode(self) -> SecurityMode {
        // Five bits, so the conversion keeps the value.
        match ((self.0 >> 8) & 0x1F) as u8 {
            0 => SecurityMode::None,
            1 => SecurityMode::ManufacturerSpecific,
            mode @ (2 | 3) => SecurityMode::Des(mode),
            4 => SecurityMode::AesCbcStaticIv,
            5 => SecurityMode::AesCbc,
            7 => SecurityMode::AesCbcEphemeralKey,
            8 => SecurityMode::AesCtr,
            9 => SecurityMode::AesGcm,
            10 => SecurityMode::AesCcm,
            13 => SecurityMode::Tls,
            other => SecurityMode::Other(other),
        }
    }

    /// Bits 7 to 4: number of encrypted blocks in modes 4, 5 and 7.
    pub(crate) const fn blocks(self) -> u16 {
        (self.0 >> 4) & 0x0F
    }

    /// Bits 7 to 0: number of encrypted bytes in modes 10 and 13.
    pub(crate) const fn count(self) -> u16 {
        self.0 & 0xFF
    }

    /// Whether the field has the link control bits (modes 0 and 5).
    const fn has_link_control(self) -> bool {
        matches!(self.mode(), SecurityMode::None | SecurityMode::AesCbc)
    }

    /// Bit 13 in modes 0 and 5: synchronous transmission. `None` in the other
    /// modes, which do not say it here.
    #[must_use]
    pub const fn synchronous(self) -> Option<bool> {
        if self.has_link_control() {
            Some(self.0 & 0x2000 != 0)
        } else {
            None
        }
    }

    /// Bits 1 and 0 in modes 0 and 5: a repeater sent this copy.
    #[must_use]
    pub const fn from_repeater(self) -> Option<bool> {
        if self.has_link_control() {
            Some(self.0 & 0x0003 != 0)
        } else {
            None
        }
    }
}

/// Status byte of a meter. It is sent in clear, and it is the meter's own
/// statement. There is no standard bit for tampering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MeterStatus(u8);

impl MeterStatus {
    /// Wraps the raw byte.
    #[must_use]
    pub const fn new(raw: u8) -> Self {
        Self(raw)
    }

    /// The raw byte.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Bits 1 and 0 are `10`: an application error.
    #[must_use]
    pub const fn application_error(self) -> bool {
        self.0 & 0x03 == 0x02
    }

    /// Bits 1 and 0 are `11`: abnormal condition or alarm.
    #[must_use]
    pub const fn alarm(self) -> bool {
        self.0 & 0x03 == 0x03
    }

    /// Bit 2: low power.
    #[must_use]
    pub const fn low_power(self) -> bool {
        self.0 & 0x04 != 0
    }

    /// Bit 3: permanent error.
    #[must_use]
    pub const fn permanent_error(self) -> bool {
        self.0 & 0x08 != 0
    }

    /// Bit 4: temporary error.
    #[must_use]
    pub const fn temporary_error(self) -> bool {
        self.0 & 0x10 != 0
    }

    /// Bits 7 to 5, whose meaning only the manufacturer knows.
    #[must_use]
    pub const fn manufacturer_bits(self) -> u8 {
        self.0 >> 5
    }
}

/// Transport header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransportHeader {
    /// Address in a long header. From a meter it is the meter itself, to a
    /// meter it is the receiver.
    pub address: Option<MeterAddress>,
    /// Access number of the transport layer.
    pub access_number: u8,
    /// Status byte as received. Only frames from a meter hold a
    /// [`MeterStatus`]; see [`Report::meter_status`](crate::Report::meter_status).
    pub status: u8,
    /// Configuration field.
    pub configuration: ConfigurationField,
    /// Message counter of mode 10.
    pub counter: Option<LinkableNumber>,
    /// Number of the key in modes 7 and 10. Every key has its own counter.
    pub(crate) key_id: Option<u8>,
}

impl TransportHeader {
    /// Reads the fixed part, up to the configuration field.
    pub(crate) fn read(long: bool, cursor: &mut Cursor<'_>) -> Result<Self, Error> {
        let address =
            if long { Some(MeterAddress::read_transport_order(cursor)?) } else { None };
        Ok(Self {
            address,
            access_number: cursor.u8()?,
            status: cursor.u8()?,
            configuration: ConfigurationField(cursor.u16_le()?),
            counter: None,
            key_id: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ci_table() {
        let up_short = CiKind::Transport {
            header: HeaderKind::Short,
            content: Content::Application,
            direction: Direction::FromMeter,
        };
        assert_eq!(CiField::new(0x7A).kind(), up_short);
        assert_eq!(CiField::new(0xC1).kind(), up_short);
        assert_eq!(
            CiField::new(0x72).kind(),
            CiKind::Transport {
                header: HeaderKind::Long,
                content: Content::Application,
                direction: Direction::FromMeter,
            }
        );
        assert_eq!(
            CiField::new(0xC7).kind(),
            CiKind::Transport {
                header: HeaderKind::Short,
                content: Content::Application,
                direction: Direction::ToMeter,
            }
        );
        assert_eq!(CiField::new(0x90).kind(), CiKind::Authentication);
        assert_eq!(CiField::new(0xA0).kind(), CiKind::ManufacturerSpecific);
        assert_eq!(CiField::new(0xB7).kind(), CiKind::ManufacturerSpecific);
        for unknown in [0x00, 0x58, 0x86, 0x91, 0x9D, 0xB9, 0xCF, 0xFF] {
            assert_eq!(CiField::new(unknown).kind(), CiKind::Unknown, "{unknown:02X}");
        }
    }

    #[test]
    fn modes() {
        for (raw, mode) in [
            (0x0000, SecurityMode::None),
            (0x0100, SecurityMode::ManufacturerSpecific),
            (0x0308, SecurityMode::Des(3)),
            (0x0410, SecurityMode::AesCbcStaticIv),
            (0x8550, SecurityMode::AesCbc),
            (0x0600, SecurityMode::Other(6)),
            (0x0710, SecurityMode::AesCbcEphemeralKey),
            (0x0800, SecurityMode::AesCtr),
            (0x0900, SecurityMode::AesGcm),
            (0x2AFF, SecurityMode::AesCcm),
            (0x0D40, SecurityMode::Tls),
            (0x1500, SecurityMode::Other(21)),
        ] {
            assert_eq!(ConfigurationField::new(raw).mode(), mode, "{raw:04X}");
        }
    }

    #[test]
    fn link_control_only_in_modes_0_and_5() {
        let mode5 = ConfigurationField::new(0x2511);
        assert_eq!(mode5.synchronous(), Some(true));
        assert_eq!(mode5.from_repeater(), Some(true));
        assert_eq!(mode5.blocks(), 1);
        let mode10 = ConfigurationField::new(0x2A11);
        assert_eq!(mode10.synchronous(), None);
        assert_eq!(mode10.from_repeater(), None);
        assert_eq!(mode10.count(), 0x11);
    }

    #[test]
    fn status_bits() {
        let status = MeterStatus::new(0b1010_1111);
        assert!(status.alarm() && !status.application_error());
        assert!(status.low_power() && status.permanent_error());
        assert!(!status.temporary_error());
        assert_eq!(status.manufacturer_bits(), 0b101);
        assert!(MeterStatus::new(0x02).application_error());
        // 01 means busy: neither an error nor an alarm.
        let busy = MeterStatus::new(0x01);
        assert!(!busy.alarm() && !busy.application_error());
    }
}
