//! Fuzz the strict text parsers: no panics, and accepted values satisfy
//! basic invariants (a parsed network contains its own network address; a
//! DNS name is within itself).
#![no_main]

use embedded_sec_scope_policy::{DnsName, Ipv4Cidr, Ipv6Cidr, MacAddr, MacPrefix};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(c) = Ipv4Cidr::parse(text) {
        assert!(c.contains(c.network()));
    }
    if let Ok(c) = Ipv6Cidr::parse(text) {
        assert!(c.contains(c.network()));
    }
    if let Ok(m) = MacAddr::parse(text) {
        assert!(MacPrefix::exact(m).contains(m));
    }
    let _ = MacPrefix::parse(text);
    if let Ok(n) = DnsName::new(text) {
        assert!(n.is_within(&n));
    }
});
