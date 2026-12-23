//! `embedded-sec-sbom-export`: allocation-free SBOM writers over a component
//! inventory that the caller supplies.
//!
//! * [`CycloneDx`] writes CycloneDX 1.6 JSON.
//! * [`SpdxTagValue`] writes SPDX 2.3 tag-value text.
//!
//! Both write to any [`core::fmt::Write`] and validate the whole document
//! first, so a validation error never leaves a partial document in the sink.
//! Names, descriptions and other strings are treated as hostile: JSON strings
//! are escaped, and text that could add a tag to the line-oriented SPDX format
//! is rejected with a typed [`Error`].
//!
//! Timestamps, serial numbers and namespaces come from the caller. The crate
//! never invents them, so equal input gives equal output.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod check;
mod cyclonedx;
mod error;
mod id;
mod json;
mod license;
mod model;
mod purl;
mod spdx;

pub use cyclonedx::{CycloneDx, Tool};
pub use error::{Error, ErrorKind, Field, Location};
pub use id::SpdxId;
pub use model::{
    Checksum, Component, ComponentKind, Dependency, HashAlgorithm, Inventory, License, Supplier,
};
pub use purl::{check_purl, PurlError};
pub use spdx::{Creator, ExtractedLicense, SpdxHeader, SpdxTagValue};
