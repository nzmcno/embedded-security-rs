//! `embedded-sec-mqtt-policy`: bounded, allocation-free analysis of supplied
//! MQTT 3.1 / 3.1.1 / 5.0 control packets for authorized defensive assessment.
//!
//! **Experimental source.** Code and tests authored but not compiled or
//! executed. ESP32 compatibility is a design target, not a verified claim.
//! Not ready for production use.
//!
//! # Layers
//!
//! 1. **Decoding** — [`parse_fixed_header`], [`parse_packet`]: borrowed views of
//!    CONNECT, CONNACK, PUBLISH, SUBSCRIBE, UNSUBSCRIBE and the packet
//!    identifier of other types. Password bytes are never stored; the user name
//!    is a length unless [`ParseOptions::with_username_capture`] is enabled.
//! 2. **Validation** — [`validate_frame`]: normative rules from MQTT 3.1.1 and
//!    MQTT 5.0 reported as [`FindingKind::ProtocolViolation`].
//! 3. **Policy** — [`assess_frame`] with caller metadata ([`ConnectionContext`])
//!    and an explicit [`MqttPolicy`]; [`SessionMonitor`] adds counters and a
//!    QoS 2 rate window with caller-supplied time.
//!
//! # Example
//!
//! ```rust,ignore
//! use embedded_sec_mqtt_policy::{
//!     ConnectionContext, Findings, MqttPolicy, ParseOptions, ProtocolVersion,
//!     SessionMonitor, Transport,
//! };
//!
//! let ctx = ConnectionContext::new(Transport::Plaintext, ProtocolVersion::V3_1_1);
//! let mut monitor = SessionMonitor::new(ctx);
//! let mut findings: Findings<16> = Findings::new();
//! let packet: &[u8] = &[
//!     0x10, 0x0E, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3C,
//!     0x00, 0x02, b'c', b'1',
//! ];
//! monitor.observe(packet, 0, &MqttPolicy::new(), &ParseOptions::new(), &mut findings)?;
//! for finding in findings.iter() {
//!     // PlaintextTransport, AnonymousConnect
//! }
//! ```
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod error;
mod finding;
mod header;
mod monitor;
mod packet;
mod policy;
mod topic;
mod types;
mod validate;
mod wire;

pub use error::Error;
pub use finding::{Finding, FindingKind, Findings, Severity, Violation};
pub use header::{parse_fixed_header, FixedHeader};
pub use monitor::{Counters, SessionMonitor};
pub use packet::{
    parse_packet, CapturedUsername, ConnackInfo, ConnackStatus, ConnectInfo, Frame, OtherInfo,
    Packet, ParseOptions, PublishInfo, SubscribeInfo, Subscription, Subscriptions, TopicFilters,
    UnsubscribeInfo, WillInfo, USERNAME_CAPTURE_CAPACITY,
};
pub use policy::{
    assess_frame, ConnectionContext, MqttPolicy, Transport, DEFAULT_MAX_KEEP_ALIVE_SECS,
    DEFAULT_QOS2_STORM_THRESHOLD, DEFAULT_QOS2_WINDOW_MS,
};
pub use topic::{validate_topic_filter, validate_topic_name, FilterShape, TopicError};
pub use types::{PacketType, ProtocolName, ProtocolVersion, QoS};
pub use validate::validate_frame;
pub use wire::{
    decode_variable_byte_integer, minimal_variable_byte_integer_len, MAX_VARIABLE_BYTE_INTEGER,
};
