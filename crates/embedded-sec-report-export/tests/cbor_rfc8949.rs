//! Known-answer tests from RFC 8949 Appendix A ("Examples of Encoded CBOR
//! Data Items", <https://www.rfc-editor.org/rfc/rfc8949#appendix-A>).
//! Only items within this crate's supported subset are used.

use embedded_sec_report_export::{CborEncoder, Error, Scalar};

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn enc(f: impl FnOnce(&mut CborEncoder<'_, 4>) -> Result<(), Error>) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let mut c = CborEncoder::<4>::new(&mut buf);
    f(&mut c).unwrap();
    c.finish().unwrap().to_vec()
}

#[test]
fn appendix_a_unsigned_integers() {
    let cases: [(u64, &str); 11] = [
        (0, "00"),
        (1, "01"),
        (10, "0a"),
        (23, "17"),
        (24, "1818"),
        (25, "1819"),
        (100, "1864"),
        (1000, "1903e8"),
        (1_000_000, "1a000f4240"),
        (1_000_000_000_000, "1b000000e8d4a51000"),
        (18_446_744_073_709_551_615, "1bffffffffffffffff"),
    ];
    for (v, want) in cases {
        assert_eq!(enc(|c| c.u64(v)), hex(want), "value {v}");
    }
}

#[test]
fn appendix_a_negative_integers() {
    let cases: [(i64, &str); 4] = [(-1, "20"), (-10, "29"), (-100, "3863"), (-1000, "3903e7")];
    for (v, want) in cases {
        assert_eq!(enc(|c| c.i64(v)), hex(want), "value {v}");
    }
    // Non-negative i64 uses major type 0.
    assert_eq!(enc(|c| c.i64(100)), hex("1864"));
}

#[test]
fn appendix_a_simple_values() {
    assert_eq!(enc(|c| c.bool(false)), hex("f4"));
    assert_eq!(enc(|c| c.bool(true)), hex("f5"));
    assert_eq!(enc(|c| c.null()), hex("f6"));
    assert_eq!(enc(|c| c.undefined()), hex("f7"));
}

#[test]
fn appendix_a_strings() {
    assert_eq!(enc(|c| c.bytes(&[])), hex("40"));
    assert_eq!(enc(|c| c.bytes(&[1, 2, 3, 4])), hex("4401020304"));
    assert_eq!(enc(|c| c.str("")), hex("60"));
    assert_eq!(enc(|c| c.str("a")), hex("6161"));
    assert_eq!(enc(|c| c.str("IETF")), hex("6449455446"));
    assert_eq!(enc(|c| c.str("\"\\")), hex("62225c"));
    assert_eq!(enc(|c| c.str("\u{00fc}")), hex("62c3bc"));
    assert_eq!(enc(|c| c.str("\u{6c34}")), hex("63e6b0b4"));
}

#[test]
fn appendix_a_arrays_and_maps() {
    assert_eq!(enc(|c| c.array(0)), hex("80"));
    assert_eq!(
        enc(|c| {
            c.array(3)?;
            c.u64(1)?;
            c.u64(2)?;
            c.u64(3)
        }),
        hex("83010203")
    );
    // [1, [2, 3], [4, 5]]
    assert_eq!(
        enc(|c| {
            c.array(3)?;
            c.u64(1)?;
            c.array(2)?;
            c.u64(2)?;
            c.u64(3)?;
            c.array(2)?;
            c.u64(4)?;
            c.u64(5)
        }),
        hex("8301820203820405")
    );
    // [1, 2, ..., 25]
    assert_eq!(
        enc(|c| {
            c.array(25)?;
            for i in 1..=25 {
                c.u64(i)?;
            }
            Ok(())
        }),
        hex("98190102030405060708090a0b0c0d0e0f101112131415161718181819")
    );
    assert_eq!(enc(|c| c.map(0)), hex("a0"));
    // {1: 2, 3: 4}
    assert_eq!(
        enc(|c| {
            c.map(2)?;
            c.u64(1)?;
            c.u64(2)?;
            c.u64(3)?;
            c.u64(4)
        }),
        hex("a201020304")
    );
    // {"a": 1, "b": [2, 3]}
    assert_eq!(
        enc(|c| {
            c.map(2)?;
            c.str("a")?;
            c.u64(1)?;
            c.str("b")?;
            c.array(2)?;
            c.u64(2)?;
            c.u64(3)
        }),
        hex("a26161016162820203")
    );
    // ["a", {"b": "c"}]
    assert_eq!(
        enc(|c| {
            c.array(2)?;
            c.str("a")?;
            c.map(1)?;
            c.str("b")?;
            c.str("c")
        }),
        hex("826161a161626163")
    );
}

#[test]
fn scalar_dispatch_matches_direct_calls() {
    assert_eq!(enc(|c| c.value(Scalar::U64(1000))), hex("1903e8"));
    assert_eq!(enc(|c| c.value(Scalar::I64(-1000))), hex("3903e7"));
    assert_eq!(enc(|c| c.value(Scalar::Str("IETF"))), hex("6449455446"));
    assert_eq!(enc(|c| c.value(Scalar::Bytes(&[1, 2, 3, 4]))), hex("4401020304"));
    assert_eq!(enc(|c| c.value(Scalar::Null)), hex("f6"));
    assert_eq!(enc(|c| c.value(Scalar::Bool(true))), hex("f5"));
}

#[test]
fn cbor_sequence_of_top_level_items() {
    // RFC 8742: several top-level items are allowed.
    assert_eq!(
        enc(|c| {
            c.u64(1)?;
            c.str("a")
        }),
        hex("016161")
    );
}

#[test]
fn every_buffer_size_is_atomic() {
    // {"a": 1, "b": [2, 3]} is 9 bytes; smaller buffers must fail cleanly and
    // the written prefix must always be a prefix of the full encoding.
    let full = hex("a26161016162820203");
    for cap in 0..=full.len() {
        let mut buf = vec![0u8; cap];
        let mut c = CborEncoder::<2>::new(&mut buf);
        let r = (|| {
            c.map(2)?;
            c.str("a")?;
            c.u64(1)?;
            c.str("b")?;
            c.array(2)?;
            c.u64(2)?;
            c.u64(3)
        })();
        let written = c.as_bytes().to_vec();
        assert_eq!(&full[..written.len()], &written[..]);
        if cap == full.len() {
            assert_eq!(r, Ok(()));
            assert_eq!(c.finish().unwrap(), &full[..]);
        } else if written.is_empty() {
            // Not even the map head fitted: nothing is open, empty sequence.
            assert_eq!(r, Err(Error::BufferFull));
            assert_eq!(c.finish(), Ok(&[][..]));
        } else {
            assert_eq!(r, Err(Error::BufferFull));
            assert_eq!(c.finish(), Err(Error::Incomplete));
        }
    }
}
