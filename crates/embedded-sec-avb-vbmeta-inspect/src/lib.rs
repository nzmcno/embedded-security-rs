//! Inspection of Android Verified Boot (AVB 2.0) metadata without a heap: what
//! is in a vbmeta structure, and what weakens it or makes a device refuse it.
//!
//! **No signature is verified.** That an image is signed does not mean that the
//! signature is valid or that a device trusts the key. The lock state of a
//! device and its stored rollback indexes cannot be seen in an image.
//!
//! ```
//! use embedded_sec_avb_vbmeta_inspect::{assess, parse_vbmeta, Error, Finding, ImageRole, Policy};
//!
//! // Only a header that requires libavb 1.0: no signature and no descriptors.
//! let mut input = [0_u8; 256];
//! input[..4].copy_from_slice(b"AVB0");
//! input[7] = 1;
//!
//! let image = parse_vbmeta(&input)?;
//! let report = assess(&image, &Policy::new(ImageRole::TopLevel));
//! assert!(report.contains(Finding::AlgorithmNone));
//! assert!(report.contains(Finding::NothingCovered));
//!
//! // A missing structure is an error, never a clean report.
//! assert_eq!(parse_vbmeta(&[0; 256]).unwrap_err(), Error::Erased);
//! # Ok::<(), Error>(())
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod algorithm;
mod assess;
mod bytes;
mod cmdline;
mod coverage;
mod descriptor;
mod error;
mod finding;
mod footer;
mod image;
mod key;
mod name;
mod policy;

pub use algorithm::{Algorithm, AlgorithmLengths, HashName};
pub use assess::{assess, MAX_DESCRIPTORS};
pub use coverage::{compare_digest, coverage, Coverage, DigestComparison};
pub use descriptor::{
    ChainPartitionDescriptor, Descriptor, DescriptorError, DescriptorErrorKind, DescriptorKind,
    Descriptors, HashDescriptor, HashtreeDescriptor, KernelCmdlineDescriptor, Located,
    PropertyDescriptor, UnknownDescriptor,
};
pub use error::{Error, Field};
pub use finding::{Finding, Place, Report, ReportEntry, Severity};
pub use footer::{parse_footer, Footer, FOOTER_LEN};
pub use image::{parse_partition, parse_vbmeta, VbmetaImage, HEADER_LEN, MAX_VBMETA_LEN};
pub use key::{published_test_key, TestKey};
pub use name::{PartitionName, MAX_PARTITION_NAME};
pub use policy::{CheckedBy, ExpectedPartition, ImageRole, Policy};
