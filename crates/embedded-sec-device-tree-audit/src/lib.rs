//! `embedded-sec-device-tree-audit`: judges a **supplied** device tree blob (DTB) from your own device or
//! firmware image.
//!
//! [`audit()`] needs to know what the blob is for, because the blob does not say it:
//!
//! - [`Purpose::ControlTree`]: the tree of U-Boot or its SPL. Are there public keys in `/signature`, does
//!   U-Boot insist on them, and what does `/config` set for the boot command and the console?
//! - [`Purpose::LinuxTree`]: the tree that Linux gets. Kernel arguments, consoles, enabled debug nodes and
//!   serial ports, stored random seeds, reserved memory, interfaces to secure firmware.
//!
//! The [`Report`] has typed [`Finding`]s with stable codes. [`find_trees`] finds the trees inside a larger
//! file, such as an SPL image.
//!
//! **A required key does not make a boot chain secure.** The blob cannot show whether the U-Boot build checks
//! signatures, or whether somebody can replace the control tree itself. This crate verifies no signature.
//!
//! **Not judged:** overlays, the memory reservation block, and the content of the boot command. An overlay
//! that is applied later can change the kernel arguments and enable devices.
//!
//! Kernel arguments, boot commands and seeds are never printed. Node names are escaped.
//!
//! The input is treated as hostile: every offset is checked, every walk is paid for from a budget, nothing is
//! allocated and nothing recurses. Only a tree without a readable header and root node is an [`Error`].
//!
//! **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a
//! design target, not a verified claim. Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_device_tree_audit::{audit, Context, DeviceStage, Purpose};
//!
//! let context = Context::new().with_stage(DeviceStage::Production);
//! let report = audit(control_dtb, Purpose::ControlTree, &context)?;
//! println!("{:?}", report.enforcement());
//! for finding in report.findings() {
//!     println!("{finding}");
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod audit;
mod context;
mod control;
mod error;
mod finding;
mod kernel;
mod key;
mod linux;
mod locate;
mod memory;
mod text;
mod tree;

pub use audit::{audit, Enforcement, Report};
pub use context::{Context, DeviceStage, Purpose};
pub use error::{Block, Error};
pub use finding::{Finding, FindingKind, Place, Severity, MAX_FINDINGS};
pub use key::{Key, Required};
pub use locate::{find_trees, FoundTree, FoundTrees};
pub use text::{Name, Text};
pub use tree::{
    Children, Defect, DefectKind, Header, Node, Properties, Property, Tree, FDT_MAGIC,
    MAX_PROPERTY_NAME,
};
