//! Integration tests for the text table writer.

use embedded_sec_report_export::{Align, Column, Error, Scalar, SliceWriter, TableWriter};

#[test]
fn findings_table_layout() {
    let mut out = String::new();
    let mut t = TableWriter::new(
        &mut out,
        [
            Column::new("sev", 4, Align::Left),
            Column::new("count", 5, Align::Right),
            Column::new("detail", 10, Align::Left),
        ],
    )
    .unwrap();
    t.header().unwrap();
    t.row(&["high", "3", "weak cipher"]).unwrap();
    t.row_display(&[&"low", &12u32, &Scalar::Bytes(&[0x02, 0x00])])
        .unwrap();
    assert_eq!(
        out,
        concat!(
            "sev   count  detail\n",
            "----  -----  ----------\n",
            "high      3  weak ciph~\n",
            "low      12  0200\n",
        )
    );
}

#[test]
fn row_with_wrong_cell_count_is_rejected() {
    let mut out = String::new();
    let mut t = TableWriter::new(&mut out, [Column::new("a", 1, Align::Left)]).unwrap();
    assert_eq!(t.row(&[]), Err(Error::ColumnCountMismatch));
    assert_eq!(t.row(&["1", "2"]), Err(Error::ColumnCountMismatch));
    t.row(&["1"]).unwrap();
    assert_eq!(out, "1\n");
}

#[test]
fn max_width_column() {
    let mut out = String::new();
    let mut t = TableWriter::new(&mut out, [Column::new("w", 255, Align::Right)]).unwrap();
    let long: String = core::iter::repeat('x').take(300).collect();
    t.row(&[long.as_str()]).unwrap();
    let line = out.trim_end_matches('\n');
    assert_eq!(line.chars().count(), 255);
    assert!(line.ends_with("x~"));
}

#[test]
fn fixed_buffer_sink_overflow_reports_write() {
    let mut buf = [0u8; 10];
    let mut sink = SliceWriter::new(&mut buf);
    let mut t = TableWriter::new(&mut sink, [Column::new("name", 20, Align::Left)]).unwrap();
    assert_eq!(t.header(), Err(Error::Write));
    assert_eq!(t.row(&["x"]), Err(Error::Write));
}
