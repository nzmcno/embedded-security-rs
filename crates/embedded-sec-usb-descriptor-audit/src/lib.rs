//! `embedded-sec-usb-descriptor-audit`: bounded, allocation-free validation and
//! security review of USB descriptor bytes supplied by the caller.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Role
//!
//! This crate analyses descriptor bytes that the caller already obtained, for
//! example a host that read `GET_DESCRIPTOR(DEVICE)` and
//! `GET_DESCRIPTOR(CONFIGURATION)` replies from a device it is authorized to
//! inspect. It contains no USB stack, performs no transfers and never acts as a
//! device.
//!
//! # Layers
//!
//! 1. [`descriptors`] — a lazy, bounded iterator over `bLength`/`bDescriptorType`
//!    records, with typed views ([`DescriptorView`]) for device, configuration,
//!    interface, endpoint, interface association, string (header only) and BOS
//!    (header only) descriptors. Unknown types are preserved.
//! 2. [`audit_device`] / [`audit_configuration`] — USB 2.0 chapter 9 consistency
//!    checks plus caller-[`Policy`]-driven security review findings, written into
//!    a bounded [`Findings`] sink.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_usb_descriptor_audit::{audit_configuration, AuditConfig, Findings, Speed};
//!
//! let config = AuditConfig::new().with_speed(Speed::Full);
//! let mut findings: Findings<16> = Findings::new();
//! let summary = audit_configuration(config_bytes, &config, &mut findings)?;
//! for finding in findings.iter() {
//!     // finding.kind.severity(), finding.kind.code(), finding.offset
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod audit;
mod class;
mod descriptor;
mod error;
mod finding;
mod policy;
mod rules;
mod speed;
mod views;

pub use audit::{audit_configuration, audit_device, ConfigurationSummary};
pub use class::{ClassPattern, ClassTriple, UsbClass};
pub use descriptor::{descriptors, DescriptorType, DescriptorView, Descriptors, RawDescriptor};
pub use error::Error;
pub use finding::{Finding, FindingKind, Findings, Severity, StringField};
pub use policy::{AuditConfig, Policy};
pub use speed::Speed;
pub use views::{
    BosDescriptor, ConfigurationDescriptor, DeviceDescriptor, Direction, EndpointDescriptor,
    InterfaceAssociationDescriptor, InterfaceDescriptor, StringDescriptorHeader, TransferType,
};
