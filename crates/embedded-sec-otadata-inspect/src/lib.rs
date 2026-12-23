//! `embedded-sec-otadata-inspect`: a `no_std`, read-only inspector for **supplied** bytes of
//! an ESP-IDF OTA data partition (`data/ota`, "otadata").
//!
//! It decodes the two `esp_ota_select_entry_t` records, checks the CRC over `ota_seq`,
//! determines the active entry with the bootloader's rules, predicts which app the
//! second-stage bootloader tries first (OTA slot, factory or `ota_0`), and reports typed
//! findings: erased or corrupt entries, unconfirmed (`PENDING_VERIFY`) or rolled back
//! (`ABORTED` / `INVALID`) updates, sequence edge values, non-default label bytes and slots
//! without a partition.
//!
//! Behaviour follows ESP-IDF v6.1.1. Not modelled: anti-rollback (eFuse secure version),
//! app image verification, GPIO factory-reset / test-app overrides, deep-sleep fast boot
//! and the TEE OTA data. A matching CRC is no proof of authenticity.
//!
//! For authorized, defensive review of devices and images you are permitted to examine.
//! No flash access, no writing, no decryption.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_otadata_inspect::{inspect, BootContext, RollbackConfig};
//!
//! let ctx = BootContext::new()
//!     .with_ota_app_count(2)
//!     .with_factory(true)
//!     .with_rollback(RollbackConfig::Enabled);
//! let report = inspect(otadata_bytes, &ctx)?;
//! println!("{:?} {:?}", report.posture, report.prediction.target);
//! for finding in report.findings.iter() {
//!     println!("[{:?}] {finding}", finding.severity());
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod assess;
mod boot;
mod crc;
mod entry;
mod error;
mod finding;
mod layout;
mod otadata;
mod state;

pub use assess::{assess, assess_with_layout, inspect, Posture, Report};
pub use boot::{
    predict_boot, slot_for_sequence, BootContext, BootPrediction, BootTarget, DefaultApp,
    DefaultReason, RollbackConfig, MAX_OTA_SLOTS,
};
pub use crc::{crc32_le, ota_select_crc, OTA_SELECT_CRC_SEED};
pub use entry::{EntryCondition, SelectEntry, ENTRY_SIZE, SEQUENCE_ERASED, SEQ_LABEL_LEN};
pub use error::Error;
pub use finding::{Finding, FindingList, Severity, MAX_FINDINGS, SEQUENCE_NEAR_MAX};
pub use layout::{AppLayout, AppPartition, SUBTYPE_FACTORY, SUBTYPE_OTA_0, SUBTYPE_OTA_15};
pub use otadata::{parse_otadata, EntryIndex, OtaData, OTADATA_MIN_LEN, SECTOR_SIZE};
pub use state::{
    OtaImageState, STATE_ABORTED, STATE_INVALID, STATE_NEW, STATE_PENDING_VERIFY, STATE_UNDEFINED,
    STATE_VALID,
};
