//! Renders one synthetic finding as JSON, CBOR and a text table using only
//! fixed-size stack buffers (the same code works in `no_std` firmware).
//!
//! Not executed in the authoring phase.

use embedded_sec_report_export::{
    Align, CborEncoder, Column, Error, JsonWriter, Scalar, SliceWriter, TableWriter,
};

struct Finding<'a> {
    code: &'a str,
    severity: &'a str,
    count: u64,
    // Already redacted by the caller (locally administered synthetic address).
    subject: &'a [u8],
}

fn main() -> Result<(), Error> {
    let f = Finding {
        code: "wifi.open-network",
        severity: "medium",
        count: 3,
        subject: &[0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
    };

    // JSON
    let mut json_buf = [0u8; 128];
    let mut sink = SliceWriter::new(&mut json_buf);
    let mut j = JsonWriter::<_, 4>::new(&mut sink);
    j.begin_object()?;
    j.field("code", Scalar::Str(f.code))?;
    j.field("severity", Scalar::Str(f.severity))?;
    j.field("count", Scalar::U64(f.count))?;
    j.field("subject", Scalar::Bytes(f.subject))?;
    j.end_object()?;
    j.finish()?;
    println!("json: {}", sink.as_str());

    // CBOR
    let mut cbor_buf = [0u8; 96];
    let mut c = CborEncoder::<4>::new(&mut cbor_buf);
    c.map(4)?;
    c.str("code")?;
    c.str(f.code)?;
    c.str("severity")?;
    c.str(f.severity)?;
    c.str("count")?;
    c.u64(f.count)?;
    c.str("subject")?;
    c.bytes(f.subject)?;
    let cbor = c.finish()?;
    print!("cbor: ");
    for b in cbor {
        print!("{b:02x}");
    }
    println!();

    // Text
    let mut text_buf = [0u8; 256];
    let mut text = SliceWriter::new(&mut text_buf);
    let mut t = TableWriter::new(
        &mut text,
        [
            Column::new("code", 18, Align::Left),
            Column::new("severity", 8, Align::Left),
            Column::new("count", 5, Align::Right),
        ],
    )?;
    t.header()?;
    t.row_display(&[&f.code, &f.severity, &f.count])?;
    print!("{}", text.as_str());
    Ok(())
}
