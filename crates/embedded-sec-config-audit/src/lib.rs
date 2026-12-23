//! `embedded-sec-config-audit`: a small, table-driven, allocation-free rule
//! engine that evaluates caller-supplied typed configuration (key/value
//! entries) against caller-supplied static rules and emits value-free findings
//! into a bounded sink. Includes a bounded ESP-IDF `sdkconfig` line parser.
//!
//! - Values: [`ConfigValue`] (`Bool`, `Int`, `UInt`, `Str`, `Bytes`, `Unquoted`);
//!   entries can be marked sensitive ([`ConfigEntry::sensitive`]).
//! - Rules: [`Rule`] = id + [`Severity`] + key + [`Check`] + description.
//! - Secret quality checks ([`Check::Secret`]) compare against known defaults
//!   with `subtle::ConstantTimeEq` and never store or print the value.
//! - Findings ([`Finding`]) reference only the rule id and the rule's key.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_config_audit::*;
//!
//! static RULES: &[Rule<'static>] = &[
//!     Rule::new("SB-1", Severity::High, b"CONFIG_SECURE_BOOT", Check::BoolMust(true), "secure boot on"),
//! ];
//! let mut table: ConfigTable<'_, 32> = ConfigTable::new();
//! let mut scratch = [0u8; 256];
//! parse_sdkconfig(text, &mut scratch, &SdkconfigOptions::new(&[]), &mut table)?;
//! let mut findings: FindingBuffer<'static, 16> = FindingBuffer::new();
//! let summary = evaluate(table.entries(), RULES, &mut findings);
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod engine;
mod error;
mod export;
mod finding;
mod rule;
mod sdkconfig;
mod value;

pub use engine::{evaluate, Summary};
pub use error::{ConfigError, RuleError, RuleErrorKind, SdkconfigError, SdkconfigErrorKind};
pub use export::{write_entry_json, write_finding_json};
pub use finding::{Finding, FindingBuffer, FindingKind, FindingSink};
pub use rule::{validate_rules, Check, OnMissing, Rule, SecretPolicy, Severity};
pub use sdkconfig::{
    parse_sdkconfig, parse_sdkconfig_line, QuotedStr, SdkValue, SdkconfigLine, SdkconfigOptions,
    SdkconfigStats, MAX_SDKCONFIG_LINE_LEN,
};
pub use value::{is_valid_key, lookup, ConfigEntry, ConfigTable, ConfigValue, MAX_KEY_LEN};
