//! `embedded-sec-wifi-security-profile`: interpret the security
//! configuration an IEEE 802.11 access point advertises in a supplied
//! Beacon / Probe Response — RSN element (IEEE 802.11-2020 clause 9.4.2.24),
//! pre-RSN WPA vendor element and the Capability Information Privacy bit —
//! classify it into a profile (Open, OWE, WEP, WPA, WPA2/WPA3 Personal and
//! Enterprise, transition modes) and report deprecated or weak settings as
//! typed findings under an explicit [`SecurityPolicy`].
//!
//! Layers:
//!
//! - Parsing: [`parse_rsne`], [`parse_wpa_ie`] → [`Rsne`], [`WpaIe`] with
//!   bounded [`SuiteList`]s ([`MAX_LISTED_SUITES`]) and complete
//!   [`CipherSet`] / [`AkmSet`] membership for every declared suite.
//! - Classification: [`classify`] → [`SecurityProfile`].
//! - Policy: [`assess`](fn@assess) → [`Assessment`] with up to `N` [`Finding`]s.
//!
//! Receive-only, supplied-data analysis for authorized defensive use. No
//! key material is processed; PMKIDs are counted, never stored. Findings
//! describe what is advertised, which a spoofing transmitter controls.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! ```rust,ignore
//! use embedded_sec_wifi_security_profile::{assess, FindingKind, SecurityPolicy, SecurityProfile};
//!
//! // Capability Information with Privacy (bit 4) set; IE region holding a
//! // WPA2-PSK RSN element without PMF.
//! let ies = [
//!     0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,
//!     0x01, 0x00, 0x00, 0x0f, 0xac, 0x02, 0x0c, 0x00,
//! ];
//! let a = assess::<8>(0x0011, &ies, &SecurityPolicy::recommended());
//! assert_eq!(a.profile(), SecurityProfile::Wpa2Personal);
//! assert!(a.contains(FindingKind::PmfNotCapable));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod assess;
mod error;
mod policy;
mod profile;
mod rsn;
mod suite;
mod wire;
mod wpa;

pub use assess::{
    assess, Assessment, Finding, FindingKind, SecurityElement, SuiteField, DEFAULT_MAX_ELEMENTS,
    PRIVACY_BIT,
};
pub use error::{Field, ParseError};
pub use policy::{SecurityPolicy, Severity};
pub use profile::{classify, SecurityProfile};
pub use rsn::{parse_rsne, RsnCapabilities, Rsne};
pub use suite::{
    AkmSet, AkmSuite, CipherSet, CipherSuite, SuiteList, SuiteSelector, IEEE_OUI,
    MAX_LISTED_SUITES, WPA_OUI,
};
pub use wpa::{is_wpa_vendor_body, parse_wpa_ie, WpaIe, WPA_OUI_TYPE};
