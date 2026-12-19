//! Exact-layout classification of two publicly documented beacon formats.
//!
//! - iBeacon layout (Apple "Proximity Beacon Specification", public layout):
//!   Manufacturer Specific Data with company identifier 0x004C followed by
//!   type 0x02, length 0x15 (21), a 16-octet proximity UUID, major and minor
//!   (big-endian u16) and a signed measured-power octet.
//! - Eddystone (google/eddystone protocol specification, Apache-2.0): Service
//!   Data for 16-bit UUID 0xFEAA whose first octet is the frame type
//!   (0x00 UID, 0x10 URL, 0x20 TLM, 0x30 EID). Multi-octet TLM fields are
//!   big-endian.
//!
//! Nothing is guessed: a structure is classified only on an exact layout
//! match. A structure that starts like one of these formats but does not
//! match exactly yields [`Classification::NearMiss`]. Other vendor payloads
//! (including other Apple manufacturer data types) are
//! [`Classification::NotApplicable`].

use core::fmt;

use crate::{AdStructure, AdType};

/// Company identifier assigned to Apple, Inc. (Assigned Numbers, Company Identifiers).
pub const APPLE_COMPANY_ID: u16 = 0x004C;
/// 16-bit service UUID used by Eddystone frames.
pub const EDDYSTONE_SERVICE_UUID: u16 = 0xFEAA;

const IBEACON_TYPE: u8 = 0x02;
const IBEACON_LEN: u8 = 0x15;
/// Octets after the company identifier in an iBeacon structure (2 + 21).
const IBEACON_DATA_LEN: usize = 23;

/// Fields of the iBeacon layout. Measured power is the calibrated RSSI at 1 m
/// in dBm.
///
/// `Debug` does not print the beacon identifiers (proximity UUID, major,
/// minor); it prints placeholders and the non-identifying measured power.
/// Read the fields explicitly when the identifiers are needed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct IBeacon {
    /// Proximity UUID as a number (transmitted most significant octet first).
    pub proximity_uuid: u128,
    /// Major value.
    pub major: u16,
    /// Minor value.
    pub minor: u16,
    /// Measured power at 1 m, dBm.
    pub measured_power: i8,
}

/// Eddystone-URL scheme prefix code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EddystoneUrlScheme {
    /// 0x00 `http://www.`
    HttpWww,
    /// 0x01 `https://www.`
    HttpsWww,
    /// 0x02 `http://`
    Http,
    /// 0x03 `https://`
    Https,
    /// Any other value (not defined by the specification).
    Unknown(u8),
}

impl EddystoneUrlScheme {
    /// Maps the raw octet.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::HttpWww,
            0x01 => Self::HttpsWww,
            0x02 => Self::Http,
            0x03 => Self::Https,
            other => Self::Unknown(other),
        }
    }

    /// The prefix text, or `None` for unknown codes.
    #[must_use]
    pub const fn prefix(self) -> Option<&'static str> {
        match self {
            Self::HttpWww => Some("http://www."),
            Self::HttpsWww => Some("https://www."),
            Self::Http => Some("http://"),
            Self::Https => Some("https://"),
            Self::Unknown(_) => None,
        }
    }
}

/// Eddystone-TLM content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EddystoneTlm {
    /// Version 0x00 (unencrypted), all values as transmitted.
    Plain {
        /// Battery voltage in mV; 0 means not supported.
        battery_mv: u16,
        /// Temperature as signed 8.8 fixed point (degrees Celsius × 256);
        /// raw 0x8000 means not supported.
        temperature_raw: u16,
        /// Advertising PDU count since power-up or reboot.
        adv_count: u32,
        /// Time since power-up or reboot in 0.1 s units.
        uptime_deciseconds: u32,
    },
    /// Version 0x01 (encrypted TLM). Contents are opaque and not decrypted.
    Encrypted,
}

impl EddystoneTlm {
    /// Temperature in 1/256 °C if version 0x00 and supported.
    #[must_use]
    pub const fn temperature_256ths(&self) -> Option<i16> {
        match *self {
            Self::Plain {
                temperature_raw, ..
            } if temperature_raw != 0x8000 => Some(i16::from_be_bytes(temperature_raw.to_be_bytes())),
            _ => None,
        }
    }
}

/// An Eddystone frame.
///
/// `Debug` does not print identifiers or opaque octets: UID namespace and
/// instance, the EID and the encoded URL are shown as placeholders or
/// lengths. TX power, the URL scheme code, the RFU flag and TLM telemetry
/// (battery, temperature, counters) are printed.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EddystoneFrame<'a> {
    /// UID frame (0x00).
    Uid {
        /// Calibrated TX power at 0 m, dBm.
        tx_power_0m: i8,
        /// 10-octet namespace.
        namespace: [u8; 10],
        /// 6-octet instance.
        instance: [u8; 6],
        /// `true` if the two reserved (RFU) octets were present.
        rfu_present: bool,
    },
    /// URL frame (0x10). The URL is reported encoded (expansion codes not
    /// applied).
    Url {
        /// Calibrated TX power at 0 m, dBm.
        tx_power_0m: i8,
        /// Scheme prefix code.
        scheme: EddystoneUrlScheme,
        /// Encoded URL octets (0..=17).
        encoded: &'a [u8],
    },
    /// TLM frame (0x20).
    Tlm(EddystoneTlm),
    /// EID frame (0x30).
    Eid {
        /// Calibrated TX power at 0 m, dBm.
        tx_power_0m: i8,
        /// 8-octet ephemeral identifier.
        eid: [u8; 8],
    },
}

/// `Debug` placeholder printed verbatim in place of a redacted value.
struct Redacted(&'static str);

impl fmt::Debug for Redacted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl fmt::Debug for IBeacon {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IBeacon")
            .field("proximity_uuid", &Redacted("<16 octets>"))
            .field("major", &Redacted("<redacted>"))
            .field("minor", &Redacted("<redacted>"))
            .field("measured_power", &self.measured_power)
            .finish()
    }
}

impl fmt::Debug for EddystoneFrame<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Uid {
                tx_power_0m,
                rfu_present,
                ..
            } => f
                .debug_struct("Uid")
                .field("tx_power_0m", tx_power_0m)
                .field("namespace", &Redacted("<10 octets>"))
                .field("instance", &Redacted("<6 octets>"))
                .field("rfu_present", rfu_present)
                .finish(),
            Self::Url {
                tx_power_0m,
                scheme,
                encoded,
            } => f
                .debug_struct("Url")
                .field("tx_power_0m", tx_power_0m)
                .field("scheme", scheme)
                .field("encoded_len", &encoded.len())
                .finish_non_exhaustive(),
            Self::Tlm(tlm) => f.debug_tuple("Tlm").field(tlm).finish(),
            Self::Eid { tx_power_0m, .. } => f
                .debug_struct("Eid")
                .field("tx_power_0m", tx_power_0m)
                .field("eid", &Redacted("<8 octets>"))
                .finish(),
        }
    }
}

/// A classified beacon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Beacon<'a> {
    /// iBeacon layout.
    IBeacon(IBeacon),
    /// Eddystone frame.
    Eddystone(EddystoneFrame<'a>),
}

/// A structure that starts like a known format but does not match it exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NearMiss {
    /// Company 0x004C with prefix 0x02 0x15 but data length (after the
    /// company identifier) is not 23.
    IBeaconLength {
        /// Observed length after the company identifier.
        len: usize,
    },
    /// Eddystone service data with no frame octets.
    EddystoneEmpty,
    /// Eddystone frame type not defined by the specification.
    EddystoneUnknownFrame(u8),
    /// Eddystone frame with a length that does not fit its type.
    EddystoneLength {
        /// Frame type octet.
        frame_type: u8,
        /// Observed frame length (including the frame type octet).
        len: usize,
    },
    /// Eddystone-TLM with an unknown version octet.
    EddystoneTlmVersion(u8),
    /// Eddystone-UID with non-zero reserved octets.
    EddystoneUidReservedNonZero,
}

/// Result of classifying one AD structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Classification<'a> {
    /// Not a structure of a supported format.
    NotApplicable,
    /// Exact layout match.
    Beacon(Beacon<'a>),
    /// Starts like a supported format but does not match exactly.
    NearMiss(NearMiss),
}

/// Classifies one AD structure against the supported beacon layouts.
#[must_use]
pub fn classify<'a>(s: &AdStructure<'a>) -> Classification<'a> {
    let data = s.data();
    match s.ad_type() {
        AdType::ManufacturerSpecificData => classify_ibeacon(data),
        AdType::ServiceData16 => match data.split_first_chunk::<2>() {
            Some((uuid, frame)) if u16::from_le_bytes(*uuid) == EDDYSTONE_SERVICE_UUID => {
                classify_eddystone(frame)
            }
            _ => Classification::NotApplicable,
        },
        _ => Classification::NotApplicable,
    }
}

fn classify_ibeacon(data: &[u8]) -> Classification<'_> {
    let Some((company, rest)) = data.split_first_chunk::<2>() else {
        return Classification::NotApplicable;
    };
    if u16::from_le_bytes(*company) != APPLE_COMPANY_ID {
        return Classification::NotApplicable;
    }
    match rest {
        [IBEACON_TYPE, IBEACON_LEN, ..] => {}
        _ => return Classification::NotApplicable,
    }
    let Some(b) = rest.first_chunk::<IBEACON_DATA_LEN>() else {
        return Classification::NearMiss(NearMiss::IBeaconLength { len: rest.len() });
    };
    if rest.len() != IBEACON_DATA_LEN {
        return Classification::NearMiss(NearMiss::IBeaconLength { len: rest.len() });
    }
    // Layout: [0]=0x02 [1]=0x15 [2..18]=UUID [18..20]=major [20..22]=minor [22]=power
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&b[2..18]);
    Classification::Beacon(Beacon::IBeacon(IBeacon {
        proximity_uuid: u128::from_be_bytes(uuid),
        major: u16::from_be_bytes([b[18], b[19]]),
        minor: u16::from_be_bytes([b[20], b[21]]),
        measured_power: i8::from_be_bytes([b[22]]),
    }))
}

fn eddystone_length(frame_type: u8, len: usize) -> Classification<'static> {
    Classification::NearMiss(NearMiss::EddystoneLength { frame_type, len })
}

fn classify_eddystone(frame: &[u8]) -> Classification<'_> {
    let Some((&frame_type, _)) = frame.split_first() else {
        return Classification::NearMiss(NearMiss::EddystoneEmpty);
    };
    let len = frame.len();
    let beacon = match frame_type {
        0x00 => {
            // [0]=type [1]=tx [2..12]=namespace [12..18]=instance [18..20]=RFU
            let Some(b) = frame.first_chunk::<18>() else {
                return eddystone_length(frame_type, len);
            };
            let rfu_present = match frame.get(18..) {
                Some([]) => false,
                Some([0, 0]) => true,
                Some([_, _]) => {
                    return Classification::NearMiss(NearMiss::EddystoneUidReservedNonZero)
                }
                _ => return eddystone_length(frame_type, len),
            };
            let mut namespace = [0u8; 10];
            namespace.copy_from_slice(&b[2..12]);
            let mut instance = [0u8; 6];
            instance.copy_from_slice(&b[12..18]);
            EddystoneFrame::Uid {
                tx_power_0m: i8::from_be_bytes([b[1]]),
                namespace,
                instance,
                rfu_present,
            }
        }
        0x10 => {
            // [0]=type [1]=tx [2]=scheme [3..]=encoded URL (0..=17 octets)
            if !(3..=20).contains(&len) {
                return eddystone_length(frame_type, len);
            }
            let Some((head, encoded)) = frame.split_first_chunk::<3>() else {
                return eddystone_length(frame_type, len);
            };
            EddystoneFrame::Url {
                tx_power_0m: i8::from_be_bytes([head[1]]),
                scheme: EddystoneUrlScheme::from_u8(head[2]),
                encoded,
            }
        }
        0x20 => {
            let Some(&version) = frame.get(1) else {
                return eddystone_length(frame_type, len);
            };
            match version {
                0x00 => {
                    // [2..4]=VBATT [4..6]=TEMP [6..10]=ADV_CNT [10..14]=SEC_CNT
                    let Some(b) = frame.first_chunk::<14>() else {
                        return eddystone_length(frame_type, len);
                    };
                    if len != 14 {
                        return eddystone_length(frame_type, len);
                    }
                    EddystoneFrame::Tlm(EddystoneTlm::Plain {
                        battery_mv: u16::from_be_bytes([b[2], b[3]]),
                        temperature_raw: u16::from_be_bytes([b[4], b[5]]),
                        adv_count: u32::from_be_bytes([b[6], b[7], b[8], b[9]]),
                        uptime_deciseconds: u32::from_be_bytes([b[10], b[11], b[12], b[13]]),
                    })
                }
                0x01 => {
                    // [2..14]=encrypted TLM [14..16]=salt [16..18]=MIC
                    if len != 18 {
                        return eddystone_length(frame_type, len);
                    }
                    EddystoneFrame::Tlm(EddystoneTlm::Encrypted)
                }
                other => return Classification::NearMiss(NearMiss::EddystoneTlmVersion(other)),
            }
        }
        0x30 => {
            // [0]=type [1]=tx [2..10]=EID
            let Some(b) = frame.first_chunk::<10>() else {
                return eddystone_length(frame_type, len);
            };
            if len != 10 {
                return eddystone_length(frame_type, len);
            }
            let mut eid = [0u8; 8];
            eid.copy_from_slice(&b[2..10]);
            EddystoneFrame::Eid {
                tx_power_0m: i8::from_be_bytes([b[1]]),
                eid,
            }
        }
        other => return Classification::NearMiss(NearMiss::EddystoneUnknownFrame(other)),
    };
    Classification::Beacon(Beacon::Eddystone(beacon))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iter_ad;

    fn classify_bytes(p: &[u8]) -> Classification<'_> {
        let s = iter_ad(p).next().unwrap().unwrap();
        classify(&s)
    }

    fn ibeacon_payload() -> [u8; 27] {
        // Len 0x1A (26) = type + 25 data: 4C 00 02 15 UUID(16) major(2) minor(2) power(1)
        let mut p = [0u8; 27];
        p[0] = 0x1A;
        p[1] = 0xFF;
        p[2] = 0x4C;
        p[3] = 0x00;
        p[4] = 0x02;
        p[5] = 0x15;
        for b in &mut p[6..22] {
            *b = 0x11;
        }
        p[22] = 0x00;
        p[23] = 0x01; // major = 1
        p[24] = 0x00;
        p[25] = 0x02; // minor = 2
        p[26] = 0xC5; // -59 dBm
        p
    }

    #[test]
    fn ibeacon_exact() {
        let p = ibeacon_payload();
        assert_eq!(
            classify_bytes(&p),
            Classification::Beacon(Beacon::IBeacon(IBeacon {
                proximity_uuid: 0x1111_1111_1111_1111_1111_1111_1111_1111,
                major: 1,
                minor: 2,
                measured_power: -59,
            }))
        );
    }

    #[test]
    fn ibeacon_near_miss_length() {
        let p = ibeacon_payload();
        let mut short = [0u8; 26];
        short.copy_from_slice(&p[..26]);
        short[0] = 0x19;
        assert_eq!(
            classify_bytes(&short),
            Classification::NearMiss(NearMiss::IBeaconLength { len: 22 })
        );
    }

    #[test]
    fn apple_other_type_not_guessed() {
        let p = [0x05, 0xFF, 0x4C, 0x00, 0x10, 0x01];
        assert_eq!(classify_bytes(&p), Classification::NotApplicable);
    }

    #[test]
    fn other_company_not_applicable() {
        let mut p = ibeacon_payload();
        p[2] = 0xFF;
        p[3] = 0xFF;
        assert_eq!(classify_bytes(&p), Classification::NotApplicable);
    }

    #[test]
    fn eddystone_uid() {
        // 0x17 = type + 22 data: AA FE + 20-octet frame.
        let mut p = [0u8; 24];
        p[0] = 0x17;
        p[1] = 0x16;
        p[2] = 0xAA;
        p[3] = 0xFE;
        p[4] = 0x00; // UID
        p[5] = 0xEE; // -18 dBm
        for (i, b) in p[6..16].iter_mut().enumerate() {
            *b = i as u8; // namespace 00..09
        }
        for b in &mut p[16..22] {
            *b = 0xAB;
        }
        let Classification::Beacon(Beacon::Eddystone(EddystoneFrame::Uid {
            tx_power_0m,
            namespace,
            instance,
            rfu_present,
        })) = classify_bytes(&p)
        else {
            panic!("not UID");
        };
        assert_eq!(tx_power_0m, -18);
        assert_eq!(namespace, [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(instance, [0xAB; 6]);
        assert!(rfu_present);

        // Without RFU (18-octet frame).
        let mut q = [0u8; 22];
        q.copy_from_slice(&p[..22]);
        q[0] = 0x15;
        assert!(matches!(
            classify_bytes(&q),
            Classification::Beacon(Beacon::Eddystone(EddystoneFrame::Uid {
                rfu_present: false,
                ..
            }))
        ));

        // Non-zero RFU.
        p[23] = 0x01;
        assert_eq!(
            classify_bytes(&p),
            Classification::NearMiss(NearMiss::EddystoneUidReservedNonZero)
        );
    }

    #[test]
    fn eddystone_url() {
        // frame: 10 F4 03 'a' '.' 't' -> https://, encoded "a.t"
        let p = [0x09, 0x16, 0xAA, 0xFE, 0x10, 0xF4, 0x03, b'a', b'.', b't'];
        assert_eq!(
            classify_bytes(&p),
            Classification::Beacon(Beacon::Eddystone(EddystoneFrame::Url {
                tx_power_0m: -12,
                scheme: EddystoneUrlScheme::Https,
                encoded: b"a.t",
            }))
        );
        // Frame of 2 octets is too short.
        let q = [0x05, 0x16, 0xAA, 0xFE, 0x10, 0xF4];
        assert_eq!(
            classify_bytes(&q),
            Classification::NearMiss(NearMiss::EddystoneLength {
                frame_type: 0x10,
                len: 2
            })
        );
        // 21-octet frame (18 encoded octets) is too long.
        let mut r = [0u8; 25];
        r[0] = 0x18;
        r[1] = 0x16;
        r[2] = 0xAA;
        r[3] = 0xFE;
        r[4] = 0x10;
        assert_eq!(
            classify_bytes(&r),
            Classification::NearMiss(NearMiss::EddystoneLength {
                frame_type: 0x10,
                len: 21
            })
        );
    }

    #[test]
    fn eddystone_tlm_plain() {
        // 20 00 | 0B B8 (3000 mV) | 18 80 (24.5 C) | 00 00 01 00 | 00 00 00 0A
        let p = [
            0x11, 0x16, 0xAA, 0xFE, 0x20, 0x00, 0x0B, 0xB8, 0x18, 0x80, 0x00, 0x00, 0x01, 0x00,
            0x00, 0x00, 0x00, 0x0A,
        ];
        let c = classify_bytes(&p);
        let Classification::Beacon(Beacon::Eddystone(EddystoneFrame::Tlm(tlm))) = c else {
            panic!("not TLM");
        };
        assert_eq!(
            tlm,
            EddystoneTlm::Plain {
                battery_mv: 3000,
                temperature_raw: 0x1880,
                adv_count: 256,
                uptime_deciseconds: 10,
            }
        );
        // 0x1880 = 24.5 * 256 = 6272.
        assert_eq!(tlm.temperature_256ths(), Some(6272));
    }

    #[test]
    fn eddystone_tlm_versions() {
        let mut enc = [0u8; 22];
        enc[0] = 0x15;
        enc[1] = 0x16;
        enc[2] = 0xAA;
        enc[3] = 0xFE;
        enc[4] = 0x20;
        enc[5] = 0x01;
        assert_eq!(
            classify_bytes(&enc),
            Classification::Beacon(Beacon::Eddystone(EddystoneFrame::Tlm(
                EddystoneTlm::Encrypted
            )))
        );
        let bad = [0x05, 0x16, 0xAA, 0xFE, 0x20, 0x07];
        assert_eq!(
            classify_bytes(&bad),
            Classification::NearMiss(NearMiss::EddystoneTlmVersion(0x07))
        );
        let only_type = [0x04, 0x16, 0xAA, 0xFE, 0x20];
        assert_eq!(
            classify_bytes(&only_type),
            Classification::NearMiss(NearMiss::EddystoneLength {
                frame_type: 0x20,
                len: 1
            })
        );
    }

    #[test]
    fn eddystone_eid_and_unknown() {
        let p = [0x0D, 0x16, 0xAA, 0xFE, 0x30, 0x00, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(
            classify_bytes(&p),
            Classification::Beacon(Beacon::Eddystone(EddystoneFrame::Eid {
                tx_power_0m: 0,
                eid: [1, 2, 3, 4, 5, 6, 7, 8],
            }))
        );
        let u = [0x04, 0x16, 0xAA, 0xFE, 0x40];
        assert_eq!(
            classify_bytes(&u),
            Classification::NearMiss(NearMiss::EddystoneUnknownFrame(0x40))
        );
        let e = [0x03, 0x16, 0xAA, 0xFE];
        assert_eq!(
            classify_bytes(&e),
            Classification::NearMiss(NearMiss::EddystoneEmpty)
        );
        let other_uuid = [0x04, 0x16, 0x0F, 0x18, 0x64];
        assert_eq!(classify_bytes(&other_uuid), Classification::NotApplicable);
    }

    #[test]
    fn url_scheme_prefixes() {
        assert_eq!(EddystoneUrlScheme::from_u8(0).prefix(), Some("http://www."));
        assert_eq!(EddystoneUrlScheme::from_u8(9).prefix(), None);
    }

    #[test]
    fn ibeacon_debug_redacts_identifiers() {
        // major 0xBEEF = 48879, minor 0x1234 = 4660, UUID octets all 0x11.
        let b = IBeacon {
            proximity_uuid: 0x1111_1111_1111_1111_1111_1111_1111_1111,
            major: 0xBEEF,
            minor: 0x1234,
            measured_power: -59,
        };
        let text = std::format!("{b:?}");
        assert_eq!(
            text,
            "IBeacon { proximity_uuid: <16 octets>, major: <redacted>, \
             minor: <redacted>, measured_power: -59 }"
        );
        for needle in ["1111", "48879", "BEEF", "beef", "4660"] {
            assert!(!text.contains(needle), "{needle} leaked");
        }
        // Wrapping types delegate to the redacting impl.
        let c = Classification::Beacon(Beacon::IBeacon(b));
        let wrapped = std::format!("{c:?}");
        assert!(wrapped.contains("<16 octets>"));
        assert!(!wrapped.contains("48879"));
    }

    #[test]
    fn eddystone_debug_redacts_identifiers() {
        let uid = EddystoneFrame::Uid {
            tx_power_0m: -18,
            namespace: [0xA5; 10],
            instance: [0x5A; 6],
            rfu_present: true,
        };
        assert_eq!(
            std::format!("{uid:?}"),
            "Uid { tx_power_0m: -18, namespace: <10 octets>, instance: <6 octets>, \
             rfu_present: true }"
        );
        let eid = EddystoneFrame::Eid {
            tx_power_0m: 0,
            eid: [0xC3; 8],
        };
        assert_eq!(
            std::format!("{eid:?}"),
            "Eid { tx_power_0m: 0, eid: <8 octets> }"
        );
        let url = EddystoneFrame::Url {
            tx_power_0m: -12,
            scheme: EddystoneUrlScheme::Https,
            encoded: b"zq.t",
        };
        assert_eq!(
            std::format!("{url:?}"),
            "Url { tx_power_0m: -12, scheme: Https, encoded_len: 4, .. }"
        );
        // 0xA5 = 165, 0x5A = 90, 0xC3 = 195; 'z' = 122, 'q' = 113.
        for text in [
            std::format!("{uid:?}"),
            std::format!("{eid:?}"),
            std::format!("{url:?}"),
        ] {
            for needle in ["165", "90", "195", "122", "113", "zq"] {
                assert!(!text.contains(needle), "{needle} leaked in {text}");
            }
        }
    }
}
