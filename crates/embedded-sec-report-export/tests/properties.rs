//! Property tests: escaping round-trips through an independent JSON parser,
//! CBOR heads are minimal and decode to the encoded value, and arbitrary
//! call sequences never panic and never produce invalid JSON when `finish`
//! succeeds.

use embedded_sec_report_export::{CborEncoder, Column, Align, JsonWriter, Scalar, TableWriter};
use proptest::prelude::*;

/// Independent decoder for a single unsigned/negative integer head
/// (RFC 8949 §3.1), written from the spec, used only to check the encoder.
fn decode_int(bytes: &[u8]) -> Option<(u8, u64, usize)> {
    let first = *bytes.first()?;
    let major = first >> 5;
    let ai = first & 0x1f;
    let (arg, len) = match ai {
        0..=23 => (u64::from(ai), 1),
        24 => (u64::from(*bytes.get(1)?), 2),
        25 => (u64::from(u16::from_be_bytes(bytes.get(1..3)?.try_into().ok()?)), 3),
        26 => (u64::from(u32::from_be_bytes(bytes.get(1..5)?.try_into().ok()?)), 5),
        27 => (u64::from_be_bytes(bytes.get(1..9)?.try_into().ok()?), 9),
        _ => return None,
    };
    Some((major, arg, len))
}

fn minimal_len(arg: u64) -> usize {
    match arg {
        0..=23 => 1,
        24..=0xff => 2,
        0x100..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[derive(Debug, Clone)]
enum Op {
    BeginObject,
    EndObject,
    BeginArray,
    EndArray,
    Key(String),
    Str(String),
    U64(u64),
    I64(i64),
    Null,
}

/// Strings drawn from the whole `char` range. `any::<String>()` is `\PC*`
/// (no control characters), which would never exercise escaping or
/// terminal-control sanitisation; `any::<char>()` includes control and
/// bidirectional-override characters.
fn text() -> impl Strategy<Value = String> {
    proptest::collection::vec(any::<char>(), 0..48).prop_map(|v| v.into_iter().collect())
}

/// Strings built only from characters that must be escaped or replaced.
fn hostile_text() -> impl Strategy<Value = String> {
    let special = prop_oneof![
        (0u32..0x20).prop_map(|c| char::from_u32(c).unwrap_or('\0')),
        Just('\u{7F}'),
        Just('\u{85}'),
        Just('"'),
        Just('\\'),
        Just('\u{202E}'),
        Just('\u{2066}'),
    ];
    proptest::collection::vec(special, 1..32).prop_map(|v| v.into_iter().collect())
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        Just(Op::BeginObject),
        Just(Op::EndObject),
        Just(Op::BeginArray),
        Just(Op::EndArray),
        text().prop_map(Op::Key),
        text().prop_map(Op::Str),
        any::<u64>().prop_map(Op::U64),
        any::<i64>().prop_map(Op::I64),
        Just(Op::Null),
    ]
}

proptest! {
    #[test]
    fn json_string_round_trips(s in prop_oneof![any::<String>(), text(), hostile_text()]) {
        let mut out = String::new();
        let mut j = JsonWriter::<_, 1>::new(&mut out);
        j.str(&s).unwrap();
        j.finish().unwrap();
        // RFC 8259 §7: no unescaped U+0000..U+001F in the output.
        prop_assert!(!out.chars().any(|c| u32::from(c) < 0x20), "raw control: {:?}", out);
        let back: String = serde_json::from_str(&out).unwrap();
        prop_assert_eq!(back, s);
    }

    #[test]
    fn random_call_sequences_never_produce_invalid_json(ops in proptest::collection::vec(op(), 0..64)) {
        let mut out = String::new();
        let mut j = JsonWriter::<_, 4>::new(&mut out);
        for o in &ops {
            let before = j.depth();
            let _ = match o {
                Op::BeginObject => j.begin_object(),
                Op::EndObject => j.end_object(),
                Op::BeginArray => j.begin_array(),
                Op::EndArray => j.end_array(),
                Op::Key(k) => j.key(k),
                Op::Str(s) => j.str(s),
                Op::U64(v) => j.u64(*v),
                Op::I64(v) => j.i64(*v),
                Op::Null => j.null(),
            };
            prop_assert!(j.depth() <= 4);
            prop_assert!(j.depth().abs_diff(before) <= 1);
        }
        if j.finish().is_ok() {
            let parsed: Result<serde_json::Value, _> = serde_json::from_str(&out);
            prop_assert!(parsed.is_ok(), "invalid JSON: {}", out);
        }
    }

    #[test]
    fn cbor_u64_head_is_minimal(v in any::<u64>()) {
        let mut buf = [0u8; 9];
        let mut c = CborEncoder::<0>::new(&mut buf);
        c.u64(v).unwrap();
        let bytes = c.finish().unwrap();
        let (major, arg, len) = decode_int(bytes).unwrap();
        prop_assert_eq!(major, 0);
        prop_assert_eq!(arg, v);
        prop_assert_eq!(len, bytes.len());
        prop_assert_eq!(len, minimal_len(v));
    }

    #[test]
    fn cbor_i64_decodes(v in any::<i64>()) {
        let mut buf = [0u8; 9];
        let mut c = CborEncoder::<0>::new(&mut buf);
        c.value(Scalar::I64(v)).unwrap();
        let bytes = c.finish().unwrap();
        let (major, arg, len) = decode_int(bytes).unwrap();
        prop_assert_eq!(len, bytes.len());
        prop_assert_eq!(len, minimal_len(arg));
        let decoded: i128 = if major == 0 { i128::from(arg) } else { -1 - i128::from(arg) };
        prop_assert!(major == 0 || major == 1);
        prop_assert_eq!(decoded, i128::from(v));
    }

    #[test]
    fn cbor_text_has_exact_length_prefix(s in any::<String>()) {
        let mut buf = vec![0u8; s.len() + 9];
        let mut c = CborEncoder::<0>::new(&mut buf);
        c.str(&s).unwrap();
        let bytes = c.finish().unwrap();
        let (major, arg, len) = decode_int(bytes).unwrap();
        prop_assert_eq!(major, 3);
        prop_assert_eq!(arg, s.len() as u64);
        prop_assert_eq!(&bytes[len..], s.as_bytes());
    }

    #[test]
    fn table_lines_have_bounded_width(
        cells in proptest::collection::vec(prop_oneof![any::<String>(), text(), hostile_text()], 2),
        w0 in 1u8..20,
        w1 in 1u8..20
    ) {
        let mut out = String::new();
        let mut t = TableWriter::new(
            &mut out,
            [Column::new("a", w0, Align::Left), Column::new("b", w1, Align::Right)],
        ).unwrap();
        t.row(&[cells[0].as_str(), cells[1].as_str()]).unwrap();
        let line = out.strip_suffix('\n').unwrap();
        prop_assert_eq!(line.chars().count(), usize::from(w0) + 2 + usize::from(w1));
        prop_assert!(!line.chars().any(|c| c.is_control()));
    }
}
