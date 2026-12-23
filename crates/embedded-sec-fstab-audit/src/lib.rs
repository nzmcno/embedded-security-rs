//! `embedded-sec-fstab-audit`: reads the text of an `fstab` from the owner's
//! firmware image and says where the mounted file systems weaken the device.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! The crate opens no files and mounts nothing. Findings have a kind, a severity,
//! line numbers and counts. They never contain text from the input: no devices,
//! paths, hosts, users or passwords.
//!
//! # Example
//!
//! ```
//! use embedded_sec_fstab_audit::{audit, Context, FindingKind, Findings, Place, Reader};
//!
//! let text = b"/dev/mmcblk0p2 / ext4 ro 0 1
//! tmpfs /tmp tmpfs nosuid,nodev,noexec,size=16m 0 0
//! /dev/sda1 /media/stick ext4 nodev,noexec,noauto 0 0
//! ";
//! let context = Context::new(Reader::BusyBox);
//! let findings: Findings<16> = audit(text, &context);
//!
//! // A setuid program on the stick would run with the rights of its owner.
//! let kind = FindingKind::SuidAllowed(Place::RemovableByPath);
//! assert_eq!(findings.contains(kind), Some(true));
//! assert_eq!(findings.len(), 1);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod entry;
mod family;
mod finding;
mod network;
mod place;
mod report;
mod special;
mod text;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use place::Place;

/// The program that reads the file and mounts.
///
/// It decides whether options next to `bind` have an effect, and what `user`
/// implies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum Reader {
    /// Not known. Protections that depend on the reader do not count.
    #[default]
    Unknown,
    /// `mount` of util-linux 2.27 or later, without systemd. Options for dm-verity
    /// need 2.35 and a build with libcryptsetup, `nosuid=recursive` and the like
    /// 2.39, `ro=vfs` 2.41; that is not checked.
    UtilLinux,
    /// `mount` of util-linux before 2.27, without systemd.
    UtilLinuxBefore2_27,
    /// `mount` of BusyBox. Its abilities depend on its build. `nosuid`, `nodev` and
    /// `noexec` count, although a small build may not know them.
    BusyBox,
    /// systemd, which calls `mount` of util-linux 2.27 or later.
    Systemd,
}

/// What the caller knows and the text does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct Context<'a> {
    /// The program that reads the file.
    pub reader: Reader,
    /// Sources that can be removed or exchanged, such as a card or a USB stick. Each
    /// is written like the first field, with a real blank for `\040`. The whole
    /// field has to be equal: `/dev/sda1` does not match `UUID=...`.
    pub removable: &'a [&'a [u8]],
}

impl<'a> Context<'a> {
    /// A context without removable sources.
    #[must_use]
    pub const fn new(reader: Reader) -> Self {
        Self {
            reader,
            removable: &[],
        }
    }

    /// The same context with removable sources.
    #[must_use]
    pub const fn with_removable(self, removable: &'a [&'a [u8]]) -> Self {
        Self { removable, ..self }
    }
}

/// Audits the text of an `fstab`.
///
/// Mounts that come from elsewhere are not visible: initramfs, units, scripts,
/// kernel command line. At most `N` findings are stored. See
/// [`Findings::dropped`].
#[must_use]
pub fn audit<const N: usize>(text: &[u8], context: &Context<'_>) -> Findings<N> {
    let mut findings = Findings::new();
    report::run(text, context, &mut |finding| findings.push(finding));
    findings
}
