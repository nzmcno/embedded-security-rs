//! Inspection of IETF SUIT firmware update manifests
//! (draft-ietf-suit-manifest-38) without a heap: what is in an envelope, and
//! what a device could refuse or what weakens it.
//!
//! **No signature or MAC is verified.** That a manifest is signed does not
//! mean that the signature is valid. Nothing is executed, fetched or
//! decrypted. The format is an Internet-Draft in the RFC Editor queue, not an
//! RFC; key numbers changed between drafts.
//!
//! ```
//! use embedded_sec_suit_manifest_inspect::{assess, parse, AssessPolicy, Section};
//!
//! // An envelope with a digest, no signature, and an almost empty manifest.
//! let input = [
//!     0xD8, 0x6B, 0xA2, // tag 107, map of 2
//!     0x02, 0x47, 0x81, 0x45, 0x82, 0x2F, 0x42, 0xAA, 0xBB, // 2: << [<< [-16, h'AABB'] >>] >>
//!     0x03, 0x45, 0xA2, 0x01, 0x01, 0x02, 0x05, // 3: << {1: 1, 2: 5} >>
//! ];
//! let envelope = parse(&input)?;
//! let manifest = envelope.manifest().ok_or("no manifest")?;
//! assert_eq!(manifest.sequence_number(), Some(5));
//! assert!(envelope.commands(Section::Install).is_none());
//!
//! let findings = assess(&envelope, &AssessPolicy::new());
//! assert!(findings.iter().any(|f| f.code() == "SUIT-AUTH-NO-BLOCK"));
//! assert!(findings.iter().any(|f| f.code() == "SUIT-DIGEST-LENGTH"));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod auth;
mod cbor;
mod digest;
mod envelope;
mod error;
mod finding;
mod flow;
mod names;
mod sequence;
mod sets;

pub use assess::{assess, AssessPolicy};
pub use auth::{
    AlgorithmHeader, Authentication, Authenticator, BlockKind, MAX_AUTHENTICATORS,
};
pub use cbor::{EncodingNotes, Tally, MAX_CBOR_DEPTH, MAX_MAP_ENTRIES};
pub use digest::{DigestCheck, NotCheckedReason, SuitDigest};
pub use envelope::{
    parse, ComponentId, ComponentSummary, Envelope, FetchCheck, IntegratedMember,
    IntegratedMembers, Manifest, SectionState,
};
pub use error::{Error, ErrorKind, Part};
pub use finding::{DigestSubject, Finding, Findings, Severity, MAX_FINDINGS};
pub use flow::Evidence;
pub use names::{
    Algorithm, AlgorithmPurpose, AlgorithmStatus, Command, DigestAlgorithm, Parameter, Section,
};
pub use sequence::{
    Commands, ParameterEntry, ParameterValue, Parameters, Step, MAX_SEQUENCE_DEPTH,
};
pub use sets::{CommandSet, ComponentSet, MAX_COMPONENTS};
