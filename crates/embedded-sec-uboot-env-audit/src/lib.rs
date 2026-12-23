//! Hardening check for a **supplied** U-Boot environment, from the owner's flash image or from
//! the text that `printenv` or `fw_printenv` prints.
//!
//! The crate reads bytes and returns findings. It never executes commands, never writes an
//! environment and never shows a value, except for the number in `bootdelay`.
//!
//! - [`inspect_image`] checks the CRC of one or two stored copies and says which one the loader
//!   uses. [`audit_image`] audits it.
//! - [`audit_text`] audits printed variables.
//! - [`Context`] holds facts that no environment can show, such as build options. What is not
//!   stated there never counts as safe.
//! - Whatever could not be judged is a finding too, see [`Report::is_incomplete`].
//!
//! # Example
//!
//! ```rust
//! use embedded_sec_uboot_env_audit::{audit_text, Context, DeviceStage, FindingKind};
//!
//! let context = Context::new().with_stage(DeviceStage::Production);
//! let report = audit_text(b"bootcmd=dhcp; bootm\nbootdelay=3\n", &context);
//! assert!(report
//!     .findings()
//!     .iter()
//!     .any(|finding| finding.kind == FindingKind::NetworkLoad("dhcp")));
//! ```
//!
//! Experimental: authored without compiling or running anything. See the README.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod args;
mod audit;
mod bytes;
mod command;
mod context;
mod crc;
mod error;
mod finding;
mod image;
mod kernel;
mod layout;
mod names;
mod shell;
mod variables;
mod walk;

pub use audit::{audit_image, audit_text, BootDelay, Report};
pub use context::{Context, DeviceStage, LinuxAccess};
pub use crc::crc32;
pub use error::Error;
pub use finding::{
    CopyIndex, Finding, FindingKind, FindingList, Limit, Reach, Severity, UnresolvedReason,
    MAX_FINDINGS,
};
pub use image::{
    inspect_image, CopyState, EnvCopy, Fit, Image, Selection, MIN_ENVIRONMENT_SIZE,
    SIZE_SEARCH_STEP,
};
pub use layout::{ByteOrder, FlagScheme, Layout};
pub use variables::{Iter, Name, Variable, Variables, MAX_NAME_DISPLAY};
