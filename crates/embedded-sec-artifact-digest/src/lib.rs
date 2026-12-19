//! `embedded-sec-artifact-digest`: bounded, streaming evidence hashing for `no_std`.
//!
//! A thin, typed wrapper over RustCrypto: [`ArtifactHasher`] feeds chunks into SHA-256
//! (optionally SHA-512, or SHA-1 for legacy records), tracks the exact byte length and
//! chunk count with overflow checks, and enforces caller [`HasherLimits`].
//! [`DigestValue`] (aliases [`Digest256`], `Digest512`, `LegacySha1Digest`) compares in
//! constant time via `subtle`, renders lowercase hex without allocation and parses hex
//! strictly. [`Manifest`] holds up to `N` `(id, length, SHA-256)` entries and verifies
//! re-hashed artifacts. No hash algorithm is implemented here.
//!
//! ```rust,ignore
//! use embedded_sec_artifact_digest::{ArtifactHasher, ArtifactId, HasherLimits, Manifest, ManifestEntry};
//!
//! let mut h = ArtifactHasher::new(HasherLimits::new(16 * 1024 * 1024, 1 << 20));
//! for chunk in source_chunks {
//!     h.update(chunk)?;
//! }
//! let d = h.finalize();
//! let mut manifest = Manifest::<8>::new();
//! manifest.push(ManifestEntry::from_digests(ArtifactId::new("app0.bin")?, &d))?;
//! ```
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

mod error;
mod hasher;
mod manifest;
mod value;

pub use error::Error;
pub use hasher::{sha256, ArtifactDigests, ArtifactHasher, HasherLimits};
pub use manifest::{ArtifactId, Manifest, ManifestEntry, VerifyOutcome, ARTIFACT_ID_MAX_LEN};
pub use subtle::{Choice, ConstantTimeEq};
pub use value::{Digest256, Digest512, DigestValue, LegacySha1Digest};
