//! Builder for synthetic packets, and shortcuts for assertions.
#![allow(dead_code)] // Not every test file uses every helper.

use embedded_sec_radius_observation::{assess, Context, Finding, Protection, Transport};

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
pub const ACCOUNTING_REQUEST: u8 = 4;
pub const ACCESS_CHALLENGE: u8 = 11;
pub const STATUS_SERVER: u8 = 12;
pub const DISCONNECT_REQUEST: u8 = 40;
pub const COA_REQUEST: u8 = 43;
pub const PROTOCOL_ERROR: u8 = 52;

/// A packet under construction. The length field is set by [`Wire::bytes`].
pub struct Wire(Vec<u8>);

impl Wire {
    pub fn new(code: u8) -> Self {
        let mut header = vec![0x11; 20];
        header[0] = code;
        Self(header)
    }

    pub fn attr(mut self, kind: u8, value: &[u8]) -> Self {
        let length = u8::try_from(value.len() + 2).expect("value of at most 253 bytes");
        self.0.push(kind);
        self.0.push(length);
        self.0.extend_from_slice(value);
        self
    }

    /// A Message-Authenticator of the right length. Its value is arbitrary.
    pub fn ma(self) -> Self {
        self.attr(80, &[0xA5; 16])
    }

    /// A Vendor-Specific attribute.
    pub fn vendor(self, vendor: u32, data: &[u8]) -> Self {
        let mut value = vendor.to_be_bytes().to_vec();
        value.extend_from_slice(data);
        self.attr(26, &value)
    }

    /// Bytes without any framing of their own.
    pub fn raw(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    pub fn bytes(mut self) -> Vec<u8> {
        let length = u16::try_from(self.0.len()).expect("packet of at most 65535 bytes");
        self.0[2..4].copy_from_slice(&length.to_be_bytes());
        self.0
    }
}

/// UDP, and nothing protects it.
pub fn udp() -> Context {
    Context::new()
        .with_transport(Transport::Udp)
        .with_protection(Protection::None)
}

pub fn tls() -> Context {
    Context::new().with_transport(Transport::Tls)
}

pub fn findings(payload: &[u8], context: &Context) -> Vec<Finding> {
    let mut found = Vec::new();
    assess(payload, context, |finding| found.push(finding));
    found
}

pub fn codes(payload: &[u8], context: &Context) -> Vec<&'static str> {
    findings(payload, context).iter().map(Finding::code).collect()
}

pub fn has(payload: &[u8], context: &Context, code: &str) -> bool {
    codes(payload, context).contains(&code)
}
