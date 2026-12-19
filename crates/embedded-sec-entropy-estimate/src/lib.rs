//! `embedded-sec-entropy-estimate`: integer-only, allocation-free statistical
//! entropy estimates over supplied bytes.
//!
//! **Statistical estimates, not cryptographic guarantees.** Every value
//! describes the *sample of bytes you supplied*. A high value does not prove
//! data is encrypted, random or secure; a low value does not prove it is
//! plaintext. Nothing in this crate qualifies an entropy source for a
//! cryptographic RNG (that needs a full NIST SP 800-90B or AIS 31 assessment
//! of the noise source itself).
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # What is provided
//!
//! - [`ByteHistogram`]: streaming 256-bin byte histogram with saturating counts.
//! - [`shannon_entropy`]: Shannon entropy in bits per byte, computed with a
//!   fixed-point base-2 logarithm ([`fixed::log2_q16`]); no floating point,
//!   no `libm`.
//! - [`chi_square`]: chi-square statistic against the uniform byte
//!   distribution (255 degrees of freedom).
//! - [`min_entropy_mcv`]: the simple "most common value" min-entropy estimate
//!   (paraphrasing NIST SP 800-90B §6.3.1), with its 99 % upper bound.
//! - [`entropy_profile`] and [`classify_regions`]: sliding-window entropy into a
//!   caller slice and low/medium/high run classification for binary triage.
//!
//! All results are [`EntropyBits`] (unsigned Q16.16) or plain integers.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_entropy_estimate::{shannon_entropy, EntropyBits};
//!
//! let all_values: [u8; 256] = core::array::from_fn(|i| i as u8);
//! assert_eq!(shannon_entropy(&all_values), Ok(EntropyBits::MAX_PER_BYTE));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod bits;
mod error;
mod estimators;
pub mod fixed;
mod histogram;
mod profile;

pub use bits::EntropyBits;
pub use error::Error;
pub use estimators::{chi_square, min_entropy_mcv, shannon_entropy, ChiSquare, MinEntropyEstimate};
pub use histogram::ByteHistogram;
pub use profile::{
    classify_regions, entropy_profile, total_windows, ClassThresholds, EntropyClass,
    ProfileSummary, Region, RegionSummary, WindowConfig, WindowEntropy,
};
