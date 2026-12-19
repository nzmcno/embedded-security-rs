//! `embedded-sec-dependency-manifest`: bounded, allocation-free reading of
//! supplied dependency metadata and supply-chain policy findings.
//!
//! - [`LockReader`] / [`PackageTable`]: a line-oriented reader for the TOML
//!   subset that Cargo writes in `Cargo.lock` (`[[package]]` stanzas with
//!   `name`, `version`, `source`, `checksum`, `dependencies`). Anything outside
//!   the documented subset is rejected with [`LockErrorKind::UnsupportedSyntax`].
//! - [`LicenseExpression`]: SPDX license expression parser (SPDX 2.3 Annex D:
//!   `AND`/`OR`/`WITH`, parentheses, `+`, `LicenseRef-`/`DocumentRef-`) into a
//!   fixed-capacity postfix form, with bounded depth and token count, and
//!   evaluation against a caller allow/deny list ([`LicensePolicy`]).
//! - [`audit_lock`] / [`audit_licenses`]: findings for duplicate versions,
//!   git/local/unknown sources, disallowed registries, missing checksums,
//!   caller-listed yanked releases, denied/not-allowed/unknown licenses.
//!
//! CycloneDX/SPDX document parsing is out of scope for this version.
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

mod audit;
mod error;
mod finding;
mod lock;
mod spdx;

pub use audit::{
    audit_licenses, audit_lock, AuditSummary, LockPolicy, PackageLicense, YankedRelease,
    MAX_AUDIT_NODES,
};
pub use error::{LockError, LockErrorKind, SpdxError};
pub use finding::{DependencyFinding, FindingBuffer, FindingKind, FindingSink, Severity};
pub use lock::{LockLimits, LockPackage, LockReader, PackageTable, SourceKind};
pub use spdx::{
    LicenseExpression, LicenseLeaf, LicensePolicy, LicenseVerdict, Node, SpdxLimits,
    MAX_DEPTH_CAP,
};
