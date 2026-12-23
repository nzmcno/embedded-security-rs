//! `embedded-sec-fit-image-inspect`: reads a **supplied** U-Boot FIT image and says what is signed, what is
//! not, and whether U-Boot would insist on a signature.
//!
//! [`inspect`] takes the bytes of a FIT (Flattened Image Tree) and, if you have it, the control device tree
//! of U-Boot with the public keys. The [`Report`] has a [`Summary`], typed [`Finding`]s with stable codes,
//! and access to every image, configuration, signature and key.
//!
//! **"Signature present" does not mean "signature valid".** This crate verifies no signature and calculates
//! no hash. Use `fit_check_sign` of the U-Boot project for that.
//!
//! Names are looked up by the rules of libfdt, which U-Boot uses: the first of two equal nodes counts, and
//! `kernel` also finds `kernel@1`. Where that can hide something from a reader, there is a finding.
//!
//! The input is treated as hostile: every offset is checked, every loop is bounded, nothing is allocated and
//! nothing recurses. Only a tree without a readable header and root node is an [`Error`].
//!
//! The absence of findings does not mean that a device boots securely.
//!
//! **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a
//! design target, not a verified claim. Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_fit_image_inspect::{inspect, Policy};
//!
//! let report = inspect(fit_bytes, Some(control_dtb), &Policy::DEFAULT)?;
//! println!("{:?} {:?}", report.summary().signing, report.summary().enforcement);
//! for finding in report.findings() {
//!     println!("{finding}");
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod algorithm;
mod control;
mod error;
mod finding;
mod fit;
mod inspect;
mod text;
mod tree;

pub use algorithm::{HashAlgorithm, HashStrength, PublicKeyAlgorithm, SignatureAlgorithm};
pub use control::{ControlTree, Key, Required, RequiredMode};
pub use error::{Block, Error};
pub use finding::{Finding, FindingKind, Input, Place, Severity, MAX_FINDINGS};
pub use fit::{
    Configuration, DataSource, Fit, HashNode, HashedStrings, Image, ImageData, Padding,
    ReferenceKind, ReferenceProperty, Signature,
};
pub use inspect::{inspect, Enforcement, Policy, Report, SigningScheme, Summary};
pub use text::{List, Name, Strings, Text};
pub use tree::{
    Children, Defect, DefectKind, Header, Marked, Node, Number, Properties, Property, Tree,
    FDT_MAGIC, MAX_PROPERTY_NAME,
};
