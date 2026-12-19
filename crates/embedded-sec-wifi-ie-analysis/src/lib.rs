//! `embedded-sec-wifi-ie-analysis`: bounded, allocation-free walking and
//! structural validation of IEEE 802.11 information-element (IE) regions
//! taken from Beacon and Probe Response frame bodies supplied by the caller.
//!
//! The crate offers two layers:
//!
//! - [`Elements`]: a lazy, fused, element-count-limited iterator yielding
//!   borrowed [`Element`] views (typed [`ElementId`], Element ID Extension
//!   handling, Vendor Specific [`Oui`] extraction, unknown IDs preserved).
//! - [`validate`](fn@validate) / [`validate_with`]: structural checks producing typed
//!   [`Finding`]s — truncation, duplicate singleton elements, advisory
//!   ordering, over-long SSID, invalid DSSS channel, length violations,
//!   missing extension IDs, missing mandatory elements and budget
//!   exhaustion — configured by [`ValidationConfig`].
//!
//! It is intended for authorized, receive-only, defensive analysis of
//! supplied bytes. It neither builds nor transmits frames.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_wifi_ie_analysis::{validate, Elements, ValidationConfig};
//!
//! // SSID "lab", Supported Rates {1 Mb/s basic}, DSSS channel 6.
//! let ies = [0x00, 0x03, b'l', b'a', b'b', 0x01, 0x01, 0x82, 0x03, 0x01, 0x06];
//! for element in Elements::new(&ies) {
//!     let element = element?;
//!     let _ = (element.id(), element.body_len());
//! }
//! let report = validate::<8>(&ies, &ValidationConfig::new());
//! assert!(report.is_clean());
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod element_id;
mod elements;
mod error;
mod validate;

pub use element_id::{ElementId, ExtElementId, LengthRule};
pub use elements::{Element, Elements, Oui, DEFAULT_MAX_ELEMENTS};
pub use error::Error;
pub use validate::{
    validate, validate_with, Finding, FindingKind, Report, Severity, Summary, ValidationConfig,
    MAX_SSID_LEN,
};
