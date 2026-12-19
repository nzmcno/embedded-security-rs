//! Synthetic mDNS message builder for integration tests (no compression).
//! All names and addresses are synthetic; addresses use the documentation
//! ranges 192.0.2.0/24 (RFC 5737) and 2001:db8::/32 (RFC 3849).
#![allow(dead_code)]

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;

pub fn encode_name(out: &mut Vec<u8>, dotted: &str) {
    for label in dotted.split('.').filter(|l| !l.is_empty()) {
        out.push(u8::try_from(label.len()).expect("test label <= 255"));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

pub fn ptr_rdata(target: &str) -> Vec<u8> {
    let mut v = Vec::new();
    encode_name(&mut v, target);
    v
}

pub fn srv_rdata(priority: u16, weight: u16, port: u16, target: &str) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(&priority.to_be_bytes());
    v.extend_from_slice(&weight.to_be_bytes());
    v.extend_from_slice(&port.to_be_bytes());
    encode_name(&mut v, target);
    v
}

pub fn txt_rdata(strings: &[&[u8]]) -> Vec<u8> {
    let mut v = Vec::new();
    for s in strings {
        v.push(u8::try_from(s.len()).expect("test string <= 255"));
        v.extend_from_slice(s);
    }
    v
}

#[derive(Default)]
pub struct MsgBuilder {
    flags: u16,
    questions: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
    additional: Vec<Vec<u8>>,
}

fn record(owner: &str, rtype: u16, cache_flush: bool, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    encode_name(&mut v, owner);
    v.extend_from_slice(&rtype.to_be_bytes());
    let class: u16 = if cache_flush { 0x8001 } else { 0x0001 };
    v.extend_from_slice(&class.to_be_bytes());
    v.extend_from_slice(&ttl.to_be_bytes());
    v.extend_from_slice(&u16::try_from(rdata.len()).expect("rdata fits").to_be_bytes());
    v.extend_from_slice(rdata);
    v
}

impl MsgBuilder {
    /// QR=1, AA=1.
    pub fn response() -> Self {
        Self {
            flags: 0x8400,
            ..Self::default()
        }
    }

    /// QR=0.
    pub fn query() -> Self {
        Self::default()
    }

    pub fn flags(mut self, flags: u16) -> Self {
        self.flags = flags;
        self
    }

    pub fn question(mut self, name: &str, qtype: u16, unicast: bool) -> Self {
        let mut v = Vec::new();
        encode_name(&mut v, name);
        v.extend_from_slice(&qtype.to_be_bytes());
        let class: u16 = if unicast { 0x8001 } else { 0x0001 };
        v.extend_from_slice(&class.to_be_bytes());
        self.questions.push(v);
        self
    }

    pub fn answer(mut self, owner: &str, rtype: u16, flush: bool, ttl: u32, rdata: &[u8]) -> Self {
        self.answers.push(record(owner, rtype, flush, ttl, rdata));
        self
    }

    pub fn additional(
        mut self,
        owner: &str,
        rtype: u16,
        flush: bool,
        ttl: u32,
        rdata: &[u8],
    ) -> Self {
        self.additional.push(record(owner, rtype, flush, ttl, rdata));
        self
    }

    pub fn build(self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0u16.to_be_bytes());
        v.extend_from_slice(&self.flags.to_be_bytes());
        for n in [self.questions.len(), self.answers.len(), 0, self.additional.len()] {
            v.extend_from_slice(&u16::try_from(n).expect("count fits").to_be_bytes());
        }
        for part in self.questions.iter().chain(&self.answers).chain(&self.additional) {
            v.extend_from_slice(part);
        }
        v
    }
}

/// A full DNS-SD announcement for `Printer._ipp._tcp.local` on
/// `printer-01.local` port 631, address 192.0.2.10, TXT with a synthetic
/// serial number.
pub fn printer_announcement(ttl: u32) -> Vec<u8> {
    MsgBuilder::response()
        .answer("_ipp._tcp.local", TYPE_PTR, false, ttl, &ptr_rdata("Printer._ipp._tcp.local"))
        .answer(
            "Printer._ipp._tcp.local",
            TYPE_SRV,
            true,
            ttl,
            &srv_rdata(0, 0, 631, "printer-01.local"),
        )
        .answer(
            "Printer._ipp._tcp.local",
            TYPE_TXT,
            true,
            ttl,
            &txt_rdata(&[&b"txtvers=1"[..], &b"rp=ipp/print"[..], &b"Serial=SYNTH-0001"[..]]),
        )
        .additional("printer-01.local", TYPE_A, true, ttl, &[192, 0, 2, 10])
        .build()
}
