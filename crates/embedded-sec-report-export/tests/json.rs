//! Integration tests for the JSON writer (public API only).

use embedded_sec_report_export::{Error, JsonWriter, Scalar, SliceWriter};

#[test]
fn nested_document_matches_literal() {
    let mut out = String::new();
    let mut j = JsonWriter::<_, 4>::new(&mut out);
    j.begin_object().unwrap();
    j.field("a", Scalar::U64(1)).unwrap();
    j.key("b").unwrap();
    j.begin_array().unwrap();
    j.bool(true).unwrap();
    j.null().unwrap();
    j.i64(-5).unwrap();
    j.end_array().unwrap();
    j.field("c", Scalar::Str("x\"y")).unwrap();
    j.end_object().unwrap();
    j.finish().unwrap();
    assert_eq!(out, r#"{"a":1,"b":[true,null,-5],"c":"x\"y"}"#);
}

#[test]
fn empty_containers_and_nested_commas() {
    let mut out = String::new();
    let mut j = JsonWriter::<_, 3>::new(&mut out);
    j.begin_array().unwrap();
    j.begin_object().unwrap();
    j.end_object().unwrap();
    j.begin_array().unwrap();
    j.end_array().unwrap();
    j.begin_object().unwrap();
    j.key("k").unwrap();
    j.begin_array().unwrap();
    j.u64(0).unwrap();
    j.u64(u64::MAX).unwrap();
    j.end_array().unwrap();
    j.field("e", Scalar::Bytes(&[])).unwrap();
    j.end_object().unwrap();
    j.end_array().unwrap();
    j.finish().unwrap();
    assert_eq!(out, r#"[{},[],{"k":[0,18446744073709551615],"e":""}]"#);
}

#[test]
fn hex_and_scalar_values() {
    let mut out = String::new();
    let mut j = JsonWriter::<_, 1>::new(&mut out);
    j.begin_array().unwrap();
    j.hex(&[0x02, 0x00, 0xab]).unwrap();
    j.value(Scalar::I64(i64::MIN)).unwrap();
    j.value(Scalar::Bool(false)).unwrap();
    j.value(Scalar::Null).unwrap();
    j.end_array().unwrap();
    j.finish().unwrap();
    assert_eq!(out, r#"["0200ab",-9223372036854775808,false,null]"#);
}

#[test]
fn top_level_scalar_is_complete() {
    let mut out = String::new();
    let mut j = JsonWriter::<_, 1>::new(&mut out);
    j.str("tab\there").unwrap();
    assert!(j.is_complete());
    assert_eq!(j.str("again"), Err(Error::AlreadyComplete));
    j.finish().unwrap();
    assert_eq!(out, r#""tab\there""#);
}

#[test]
fn every_misuse_is_typed_and_writes_nothing() {
    let mut out = String::new();
    let mut j = JsonWriter::<_, 2>::new(&mut out);
    assert_eq!(j.key("x"), Err(Error::KeyOutsideObject));
    j.begin_array().unwrap();
    assert_eq!(j.key("x"), Err(Error::KeyOutsideObject));
    assert_eq!(j.end_object(), Err(Error::UnbalancedEnd));
    j.begin_object().unwrap();
    assert_eq!(j.begin_array(), Err(Error::ExpectedKey));
    assert_eq!(j.str("v"), Err(Error::ExpectedKey));
    j.key("k").unwrap();
    assert_eq!(j.begin_object(), Err(Error::DepthExceeded));
    assert_eq!(j.key("k2"), Err(Error::KeyWithoutValue));
    assert_eq!(j.end_object(), Err(Error::KeyWithoutValue));
    j.u64(1).unwrap();
    j.end_object().unwrap();
    assert_eq!(j.end_object(), Err(Error::UnbalancedEnd));
    j.end_array().unwrap();
    assert_eq!(j.end_array(), Err(Error::UnbalancedEnd));
    j.finish().unwrap();
    assert_eq!(out, r#"[{"k":1}]"#);
}

#[test]
fn json_lines_with_fixed_buffer() {
    use core::fmt::Write;
    let mut buf = [0u8; 128];
    let mut sink = SliceWriter::new(&mut buf);
    for seq in 0u64..3 {
        let mut j = JsonWriter::<_, 2>::new(&mut sink);
        j.begin_object().unwrap();
        j.field("seq", Scalar::U64(seq)).unwrap();
        j.end_object().unwrap();
        j.finish().unwrap();
        sink.write_char('\n').unwrap();
    }
    assert_eq!(sink.as_str(), "{\"seq\":0}\n{\"seq\":1}\n{\"seq\":2}\n");
}

#[test]
fn output_is_parseable_by_serde_json() {
    let mut out = String::new();
    let mut j = JsonWriter::<_, 4>::new(&mut out);
    j.begin_object().unwrap();
    j.field("ctl", Scalar::Str("\u{0}\u{1f}\u{7f}\"\\/")).unwrap();
    j.field("uni", Scalar::Str("é€😀")).unwrap();
    j.end_object().unwrap();
    j.finish().unwrap();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ctl"], "\u{0}\u{1f}\u{7f}\"\\/");
    assert_eq!(v["uni"], "é€😀");
}

#[test]
fn sink_exhaustion_at_every_length_never_panics_and_poisons() {
    // Write the same document into buffers of every size up to the full
    // length; each run either completes or reports Error::Write.
    let full = r#"{"a":[1,2],"b":"c"}"#;
    for cap in 0..=full.len() {
        let mut buf = vec![0u8; cap];
        let mut sink = SliceWriter::new(&mut buf);
        let mut j = JsonWriter::<_, 2>::new(&mut sink);
        let r = (|| {
            j.begin_object()?;
            j.key("a")?;
            j.begin_array()?;
            j.u64(1)?;
            j.u64(2)?;
            j.end_array()?;
            j.field("b", Scalar::Str("c"))?;
            j.end_object()
        })();
        if cap == full.len() {
            assert_eq!(r, Ok(()));
            j.finish().unwrap();
            assert_eq!(sink.as_str(), full);
        } else {
            assert_eq!(r, Err(Error::Write));
            assert_eq!(j.null(), Err(Error::Write));
        }
    }
}
