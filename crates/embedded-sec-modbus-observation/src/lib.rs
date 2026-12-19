//! `embedded-sec-modbus-observation`: passive validation of supplied Modbus TCP and RTU frames
//! and read-only policy findings, for authorized defensive monitoring of industrial networks.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! Layers:
//! - parsing: [`parse_tcp_adu`] (MBAP header), [`parse_rtu_adu`] (address + PDU + CRC-16),
//!   [`Pdu`], [`crc16_modbus`];
//! - field validation: [`validate_request`], [`validate_response`];
//! - policy and pairing: [`Observer`] driven by an [`ObservationPolicy`], producing
//!   [`Findings`].
//!
//! The crate never sends Modbus traffic. Frame delimitation (RTU silent intervals, TCP
//! reassembly) and direction (request vs response) are supplied by the caller.
//!
//! ```rust
//! use embedded_sec_modbus_observation::{Direction, Observer};
//!
//! // Write Single Register to unit 0 (broadcast): txn 2, len 6, unit 0, FC 6, addr 1, value 3.
//! let frame = [0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00, 0x01, 0x00, 0x03];
//! let mut observer: Observer<8, 16> = Observer::default(); // read-only policy
//! let findings = observer.observe_tcp(&frame, Direction::Request, 0);
//! assert!(findings.contains_code("MODBUS-FUNCTION-NOT-PERMITTED"));
//! assert!(findings.contains_code("MODBUS-BROADCAST-WRITE"));
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod crc;
mod error;
mod finding;
mod function;
mod observer;
mod pdu;
mod policy;
mod rtu;
mod tcp;
mod validate;

pub use crc::crc16_modbus;
pub use error::Error;
pub use finding::{Finding, FindingClass, Findings, Severity, MAX_FINDINGS};
pub use function::{
    ExceptionCode, FunctionCategory, FunctionCode, EXCEPTION_BIT, MEI_READ_DEVICE_ID,
};
pub use observer::{Observer, Stats};
pub use pdu::{Pdu, MAX_PDU_LEN};
pub use policy::{Direction, FunctionSet, ObservationPolicy};
pub use rtu::{
    is_reserved_address, parse_rtu_adu, RtuAdu, BROADCAST_ADDRESS, MAX_RTU_ADU_LEN,
    MIN_RTU_ADU_LEN,
};
pub use tcp::{parse_tcp_adu, MbapHeader, TcpAdu, MAX_TCP_ADU_LEN, MBAP_LEN};
pub use validate::{
    diagnostics_sub_function, validate_request, validate_response, FieldIssue,
    MAX_READ_BITS, MAX_READ_REGISTERS, MAX_RW_WRITE_REGISTERS, MAX_WRITE_COILS,
    MAX_WRITE_REGISTERS, STATE_CHANGING_DIAGNOSTICS,
};
