//! `embedded-sec-rfid-format-inspect`: interpretation of **public**
//! ISO/IEC 14443 Type A activation metadata supplied by the caller — ATQA,
//! SAK, UID, anti-collision cascade levels (BCC) and the ISO/IEC 14443-4 ATS —
//! with consistency findings and advisory family hints for asset owners.
//!
//! Strictly defensive scope: no credential cloning, no UID emulation, no key
//! recovery, no authentication, no memory access and no frame generation. The
//! library performs no I/O; on an ESP32-S3 (which has no NFC/RFID radio) the
//! metadata comes from an external reader front end.
//!
//! UIDs are identifiers: [`Uid`] and [`CascadeLevel`] have redacting `Debug`,
//! and [`Uid::redacted`] gives a masked `Display`. Findings never carry UID
//! bytes. Family hints are heuristics (NXP AN10833-style), labelled as such.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_rfid_format_inspect::{assess, Atqa, Findings, Sak, TypeAObservation, Uid};
//!
//! let uid = Uid::new(&[0x08, 0x11, 0x22, 0x33])?; // synthetic random-ID UID
//! let mut obs = TypeAObservation::new();
//! obs.atqa = Some(Atqa::from_u16(0x0004));
//! obs.sak = Some(Sak::from_byte(0x08));
//! obs.uid = Some(uid);
//! let mut findings: Findings<8> = Findings::new();
//! let summary = assess(&obs, &mut findings);
//! for kind in findings.iter() {
//!     let _ = (kind.code(), kind.severity(), kind.is_heuristic());
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod atqa_sak;
mod ats;
mod error;
mod family;
mod uid;

pub use assess::{
    assess, AssessSummary, FindingClass, FindingKind, Findings, Severity, TypeAObservation,
};
pub use atqa_sak::{Atqa, Sak, UidSize};
pub use ats::{
    fsci_to_fsc, parse_ats, Ats, Ta1, Tb1, Tc1, DEFAULT_FSCI, DEFAULT_TA1, DEFAULT_TB1,
    DEFAULT_TC1, FSCI_BASE_MAX,
};
pub use error::Error;
pub use family::{family_hint, FamilyHint};
pub use uid::{uid_from_cascade_levels, CascadeLevel, RedactedUid, Uid, UidKind, CASCADE_TAG};
