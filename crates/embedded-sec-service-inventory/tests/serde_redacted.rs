//! `serde` output of raw records vs. the opt-in `RedactedRecord` wrapper (feature `serde`).
//!
//! No serializer crate is added as a dev-dependency. `TextSer` below is a minimal serializer,
//! written for these tests, that renders a compact JSON-like text: structs as `{"field":value}`,
//! `None`/unit as `null`, strings via `{:?}`, and byte strings as `0x` + lowercase hex.
//! Synthetic data only: RFC 5737 / RFC 3849 documentation addresses, made-up engagement ids.
#![cfg(feature = "serde")]

use std::fmt::{self, Display, Write as _};
use std::format;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::string::{String, ToString};

use embedded_sec_service_inventory::{
    AddressRedaction, AuthorizationRef, ExportOptions, Inventory, Observation, PortState,
    ProtocolLabel, RedactedRecord, ServiceKey, ServiceRecord, SourceId, Transport,
    MAX_BANNER_LEN,
};
use serde::ser::{self, Serialize, Serializer};

// ---------------------------------------------------------------------------------------------
// Minimal text serializer (test-only).
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct TestError(String);

impl Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TestError {}

impl ser::Error for TestError {
    fn custom<T: Display>(msg: T) -> Self {
        TestError(msg.to_string())
    }
}

#[derive(Default)]
struct TextSer {
    out: String,
}

impl TextSer {
    fn put(&mut self, args: fmt::Arguments<'_>) -> Result<(), TestError> {
        self.out
            .write_fmt(args)
            .map_err(|_| TestError(String::from("fmt")))
    }
}

struct Compound<'a> {
    ser: &'a mut TextSer,
    first: bool,
    close: char,
}

impl Compound<'_> {
    fn sep(&mut self) {
        if self.first {
            self.first = false;
        } else {
            self.ser.out.push(',');
        }
    }

    fn element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestError> {
        self.sep();
        value.serialize(&mut *self.ser)
    }

    fn field<T: ?Sized + Serialize>(&mut self, key: &str, value: &T) -> Result<(), TestError> {
        self.sep();
        self.ser.put(format_args!("{key:?}:"))?;
        value.serialize(&mut *self.ser)
    }

    fn close(self) -> Result<(), TestError> {
        self.ser.out.push(self.close);
        Ok(())
    }
}

impl<'a> Serializer for &'a mut TextSer {
    type Ok = ();
    type Error = TestError;
    type SerializeSeq = Compound<'a>;
    type SerializeTuple = Compound<'a>;
    type SerializeTupleStruct = Compound<'a>;
    type SerializeTupleVariant = Compound<'a>;
    type SerializeMap = Compound<'a>;
    type SerializeStruct = Compound<'a>;
    type SerializeStructVariant = Compound<'a>;

    fn serialize_bool(self, v: bool) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_i8(self, v: i8) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_i16(self, v: i16) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_i32(self, v: i32) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_i64(self, v: i64) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_u8(self, v: u8) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_u16(self, v: u16) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_u32(self, v: u32) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_u64(self, v: u64) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_f32(self, v: f32) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_f64(self, v: f64) -> Result<(), TestError> {
        self.put(format_args!("{v}"))
    }
    fn serialize_char(self, v: char) -> Result<(), TestError> {
        self.put(format_args!("{:?}", v.to_string()))
    }
    fn serialize_str(self, v: &str) -> Result<(), TestError> {
        self.put(format_args!("{v:?}"))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<(), TestError> {
        self.put(format_args!("0x{}", hex(v)))
    }
    fn serialize_none(self) -> Result<(), TestError> {
        self.put(format_args!("null"))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), TestError> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), TestError> {
        self.put(format_args!("null"))
    }
    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), TestError> {
        self.put(format_args!("null"))
    }
    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), TestError> {
        self.serialize_str(variant)
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), TestError> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), TestError> {
        self.put(format_args!("{{{variant:?}:"))?;
        value.serialize(&mut *self)?;
        self.put(format_args!("}}"))
    }
    fn serialize_seq(self, _len: Option<usize>) -> Result<Compound<'a>, TestError> {
        self.out.push('[');
        Ok(Compound { ser: self, first: true, close: ']' })
    }
    fn serialize_tuple(self, _len: usize) -> Result<Compound<'a>, TestError> {
        self.serialize_seq(None)
    }
    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Compound<'a>, TestError> {
        self.serialize_seq(None)
    }
    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Compound<'a>, TestError> {
        Err(TestError(String::from("tuple variants unsupported")))
    }
    fn serialize_map(self, _len: Option<usize>) -> Result<Compound<'a>, TestError> {
        self.out.push('{');
        Ok(Compound { ser: self, first: true, close: '}' })
    }
    fn serialize_struct(self, _name: &'static str, _len: usize) -> Result<Compound<'a>, TestError> {
        self.serialize_map(None)
    }
    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        _variant: &'static str,
        _len: usize,
    ) -> Result<Compound<'a>, TestError> {
        Err(TestError(String::from("struct variants unsupported")))
    }
    fn collect_str<T: ?Sized + Display>(self, value: &T) -> Result<(), TestError> {
        self.serialize_str(&value.to_string())
    }
}

impl ser::SerializeSeq for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestError> {
        self.element(value)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

impl ser::SerializeTuple for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestError> {
        self.element(value)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

impl ser::SerializeTupleStruct for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestError> {
        self.element(value)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

impl ser::SerializeTupleVariant for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_field<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestError> {
        self.element(value)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

impl ser::SerializeMap for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), TestError> {
        self.element(key)
    }
    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), TestError> {
        self.ser.out.push(':');
        value.serialize(&mut *self.ser)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

impl ser::SerializeStruct for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), TestError> {
        self.field(key, value)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

impl ser::SerializeStructVariant for Compound<'_> {
    type Ok = ();
    type Error = TestError;
    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), TestError> {
        self.field(key, value)
    }
    fn end(self) -> Result<(), TestError> {
        self.close()
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for b in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn to_text<T: Serialize>(value: &T) -> String {
    let mut ser = TextSer::default();
    value.serialize(&mut ser).expect("test serializer accepts these types");
    ser.out
}

// ---------------------------------------------------------------------------------------------
// Fixtures.
// ---------------------------------------------------------------------------------------------

const BANNER: &[u8] = b"SSH-2.0-Synthetic_1.0"; // 21 bytes: "SSH-2.0-" 8 + "Synthetic" 9 + "_1.0" 4

fn auth() -> AuthorizationRef {
    AuthorizationRef::new("ENG-2026-001").expect("valid synthetic reference")
}

/// One record at `addr`:22/tcp, open, protocol `ssh`, optional banner, observed at 1000.
fn record(addr: IpAddr, banner: Option<&[u8]>) -> ServiceRecord {
    let key = ServiceKey::new(addr, Transport::Tcp, 22).expect("non-zero port");
    let mut obs = Observation::new(key, PortState::Open, auth(), 1_000, SourceId(1))
        .with_protocol(ProtocolLabel::new("ssh").expect("valid label"));
    if let Some(b) = banner {
        obs = obs.with_banner(b);
    }
    let mut inv: Inventory<2> = Inventory::new();
    inv.observe(&obs).expect("capacity available");
    inv.get(&key).expect("record present").clone()
}

fn v4_record() -> ServiceRecord {
    record(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77)), Some(BANNER))
}

// ---------------------------------------------------------------------------------------------
// Tests.
// ---------------------------------------------------------------------------------------------

#[test]
fn raw_impl_emits_full_address_and_banner() {
    // Documented behaviour: the plain `Serialize for ServiceRecord` is NOT redacted.
    let text = to_text(&v4_record());
    assert!(text.contains("\"addr\":\"192.0.2.77\""), "{text}");
    assert!(text.contains(&format!("\"banner\":0x{}", hex(BANNER))), "{text}");
}

#[test]
fn preset_redacts_address_and_banner() {
    let rec = v4_record();
    let text = to_text(&RedactedRecord::preset(&rec));
    // Preset: IPv4 /24 (192.0.2.77 -> 192.0.2.0), banner omitted, length 21 kept.
    assert_eq!(
        text,
        "{\"key\":{\"addr\":\"192.0.2.0\",\"prefix_len\":24,\"transport\":\"tcp\",\"port\":22},\
         \"state\":\"open\",\"protocol\":\"ssh\",\"tls\":null,\"product\":null,\"version\":null,\
         \"banner\":null,\"banner_len\":21,\"banner_truncated\":false,\
         \"first_seen\":1000,\"last_seen\":1000,\"source\":1,\
         \"authorization\":\"ENG-2026-001\",\"change_count\":0}"
    );
    assert!(!text.contains("192.0.2.77"));
    assert!(!text.contains(&hex(BANNER)));
}

#[test]
fn caller_prefix_lengths_are_applied() {
    let rec = v4_record();
    let opts = ExportOptions::new().with_address(AddressRedaction::Prefix {
        v4_bits: 16,
        v6_bits: 32,
    });
    let text = to_text(&RedactedRecord::new(&rec, opts));
    // 192.0.2.77 /16 -> 192.0.0.0; banners included because `ExportOptions::new()` keeps them.
    assert!(text.contains("\"addr\":\"192.0.0.0\",\"prefix_len\":16"), "{text}");
    assert!(text.contains(&format!("\"banner\":0x{}", hex(BANNER))), "{text}");

    // 2001:db8:1:2::5 /32 -> 2001:db8:: (RFC 5952 text from `Display for Ipv6Addr`).
    let v6 = record(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 2, 0, 0, 0, 5)),
        None,
    );
    let text = to_text(&RedactedRecord::new(&v6, opts));
    assert!(text.contains("\"addr\":\"2001:db8::\",\"prefix_len\":32"), "{text}");
}

#[test]
fn preset_ipv6_uses_48_bits() {
    // 2001:db8:1:2::5 /48 -> 2001:db8:1::
    let v6 = record(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 2, 0, 0, 0, 5)),
        Some(BANNER),
    );
    let text = to_text(&RedactedRecord::preset(&v6));
    assert!(text.contains("\"addr\":\"2001:db8:1::\",\"prefix_len\":48"), "{text}");
    assert!(text.contains("\"banner\":null,\"banner_len\":21"), "{text}");
}

#[test]
fn prefix_boundaries_zero_and_clamped() {
    let rec = v4_record();
    let zero = ExportOptions::redacted().with_address(AddressRedaction::Prefix {
        v4_bits: 0,
        v6_bits: 0,
    });
    let text = to_text(&RedactedRecord::new(&rec, zero));
    assert!(text.contains("\"addr\":\"0.0.0.0\",\"prefix_len\":0"), "{text}");

    // Values above 32 are clamped to 32 by `redact_addr`: the full address is kept.
    let wide = ExportOptions::redacted().with_address(AddressRedaction::Prefix {
        v4_bits: 200,
        v6_bits: 255,
    });
    let text = to_text(&RedactedRecord::new(&rec, wide));
    assert!(text.contains("\"addr\":\"192.0.2.77\",\"prefix_len\":32"), "{text}");
}

#[test]
fn no_redaction_options_pass_full_values() {
    // `ExportOptions::new()` = no address redaction, banners included (documented).
    let rec = v4_record();
    let text = to_text(&RedactedRecord::new(&rec, ExportOptions::new()));
    assert!(text.contains("\"addr\":\"192.0.2.77\",\"prefix_len\":null"), "{text}");
    assert!(text.contains(&format!("\"banner\":0x{}", hex(BANNER))), "{text}");
}

#[test]
fn truncated_and_absent_banners() {
    let long = [b'A'; 100];
    let rec = record(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), Some(&long[..]));
    let text = to_text(&RedactedRecord::preset(&rec));
    let want = format!("\"banner\":null,\"banner_len\":{MAX_BANNER_LEN},\"banner_truncated\":true");
    assert!(text.contains(&want), "{text}");

    let rec = record(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), None);
    let text = to_text(&RedactedRecord::preset(&rec));
    assert!(
        text.contains("\"banner\":null,\"banner_len\":null,\"banner_truncated\":null"),
        "{text}"
    );
}

#[test]
fn debug_shows_options_only() {
    let rec = v4_record();
    let wrapped = RedactedRecord::preset(&rec);
    let dbg = format!("{wrapped:?}");
    assert!(dbg.starts_with("RedactedRecord"), "{dbg}");
    assert!(!dbg.contains("192"), "{dbg}");
    assert!(!dbg.contains("SSH"), "{dbg}");
    assert_eq!(wrapped.options(), ExportOptions::redacted());
    assert_eq!(wrapped.record(), &rec);
}
