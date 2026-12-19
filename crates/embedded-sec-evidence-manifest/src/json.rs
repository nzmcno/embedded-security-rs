//! Canonical JSON serialization.
//!
//! The output follows the JSON Canonicalization Scheme (RFC 8785) for the
//! subset of values this crate emits:
//!
//! - object members sorted by key (all keys are ASCII, so byte order equals
//!   RFC 8785 §3.2.3 UTF-16 code-unit order);
//! - no insignificant whitespace;
//! - strings escaped per RFC 8785 §3.2.2.2: `\"`, `\\`, `\b`, `\f`, `\n`,
//!   `\r`, `\t`, other controls as `\u00XX` with lowercase hex, everything
//!   else verbatim;
//! - integers in `0..=2^53-1` written as plain decimal, which equals the
//!   ECMAScript number serialization RFC 8785 §3.2.2.3 requires;
//! - absent optional values written as `null` so the schema is fixed.

use core::fmt::{self, Write};

use crate::model::HexDigest;
use crate::{Entry, Error, Manifest, SliceWriter};

/// Value of the top-level `"format"` member.
pub const FORMAT_NAME: &str = "embedded-sec-evidence-manifest";
/// Value of the top-level `"version"` member.
pub const FORMAT_VERSION: u32 = 1;

/// Writes `text` as a JSON string literal (with quotes), escaped per
/// RFC 8785 §3.2.2.2.
pub(crate) fn write_json_string<W: Write>(w: &mut W, text: &str) -> fmt::Result {
    w.write_char('"')?;
    for c in text.chars() {
        match c {
            '"' => w.write_str("\\\"")?,
            '\\' => w.write_str("\\\\")?,
            '\u{08}' => w.write_str("\\b")?,
            '\u{0C}' => w.write_str("\\f")?,
            '\n' => w.write_str("\\n")?,
            '\r' => w.write_str("\\r")?,
            '\t' => w.write_str("\\t")?,
            c if u32::from(c) < 0x20 => write!(w, "\\u{:04x}", u32::from(c))?,
            c => w.write_char(c)?,
        }
    }
    w.write_char('"')
}

fn write_entry<W: Write>(w: &mut W, e: &Entry<'_>) -> fmt::Result {
    // Keys in byte order: acquired_at, id, kind, sensitivity, sha256, size, source.
    w.write_str("{\"acquired_at\":")?;
    match e.acquired_at() {
        Some(t) => write!(w, "\"{t}\"")?,
        None => w.write_str("null")?,
    }
    w.write_str(",\"id\":")?;
    write_json_string(w, e.id())?;
    w.write_str(",\"kind\":")?;
    write_json_string(w, e.kind().as_str())?;
    w.write_str(",\"sensitivity\":")?;
    write_json_string(w, e.sensitivity().as_str())?;
    write!(w, ",\"sha256\":\"{}\"", HexDigest(e.sha256()))?;
    write!(w, ",\"size\":{}", e.size())?;
    w.write_str(",\"source\":")?;
    match e.source() {
        Some(s) => write_json_string(w, s)?,
        None => w.write_str("null")?,
    }
    w.write_char('}')
}

impl<const N: usize> Manifest<'_, N> {
    fn write_json_inner<W: Write>(&self, w: &mut W) -> fmt::Result {
        // Keys in byte order: case_id, created_at, creator_tool, entries,
        // format, version.
        w.write_str("{\"case_id\":")?;
        write_json_string(w, self.case_id())?;
        write!(w, ",\"created_at\":\"{}\"", self.created_at())?;
        w.write_str(",\"creator_tool\":")?;
        write_json_string(w, self.creator_tool())?;
        w.write_str(",\"entries\":[")?;
        for (i, e) in self.entries().iter().enumerate() {
            if i > 0 {
                w.write_char(',')?;
            }
            write_entry(w, e)?;
        }
        w.write_str("],\"format\":")?;
        write_json_string(w, FORMAT_NAME)?;
        write!(w, ",\"version\":{FORMAT_VERSION}}}")
    }

    /// Writes the canonical JSON form to any `core::fmt::Write` sink.
    ///
    /// Deterministic: the same manifest always produces the same bytes. No
    /// trailing newline.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] if the sink fails.
    pub fn write_canonical_json<W: Write>(&self, w: &mut W) -> Result<(), Error> {
        self.write_json_inner(w).map_err(|_| Error::Write)
    }

    /// Writes the canonical JSON form into `buf` and returns the length used.
    ///
    /// # Errors
    ///
    /// [`Error::BufferTooSmall`] if `buf` cannot hold the output (its
    /// contents are then unspecified).
    pub fn to_canonical_json(&self, buf: &mut [u8]) -> Result<usize, Error> {
        let mut w = SliceWriter::new(buf);
        match self.write_json_inner(&mut w) {
            Ok(()) => Ok(w.len()),
            Err(_) if w.overflowed() => Err(Error::BufferTooSmall),
            Err(_) => Err(Error::Write),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ArtifactKind, Sensitivity};
    use std::string::String;

    fn esc(s: &str) -> String {
        let mut out = String::new();
        write_json_string(&mut out, s).unwrap();
        out
    }

    #[test]
    fn string_escaping_rfc8785() {
        assert_eq!(esc("plain"), "\"plain\"");
        assert_eq!(esc("a\"b\\c"), "\"a\\\"b\\\\c\"");
        assert_eq!(esc("\u{08}\u{0C}\n\r\t"), "\"\\b\\f\\n\\r\\t\"");
        assert_eq!(esc("\u{00}\u{1F}"), "\"\\u0000\\u001f\"");
        assert_eq!(esc("/\u{7F}\u{e9}"), "\"/\u{7F}\u{e9}\"");
        assert_eq!(esc(""), "\"\"");
    }

    fn digest() -> [u8; 32] {
        let mut d = [0u8; 32];
        for (i, b) in d.iter_mut().enumerate() {
            *b = i as u8;
        }
        d
    }

    const DIGEST_HEX: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    #[test]
    fn canonical_json_exact() {
        let mut m = Manifest::<4>::new("CASE-2026-001", "embedded-sec-demo/0.1", 1_798_761_600)
            .unwrap();
        m.push(
            Entry::new("fw/app.bin", ArtifactKind::FirmwareImage, 16, digest())
                .unwrap()
                .with_source("bench \"A\"")
                .unwrap()
                .with_acquired_at(0)
                .unwrap(),
        )
        .unwrap();
        m.push(
            Entry::new("log.txt", ArtifactKind::Log, 0, [0xFF; 32])
                .unwrap()
                .with_sensitivity(Sensitivity::Internal),
        )
        .unwrap();
        let mut s = String::new();
        m.write_canonical_json(&mut s).unwrap();
        let expected = std::format!(
            concat!(
                "{{\"case_id\":\"CASE-2026-001\",\"created_at\":\"2027-01-01T00:00:00Z\",",
                "\"creator_tool\":\"embedded-sec-demo/0.1\",\"entries\":[",
                "{{\"acquired_at\":\"1970-01-01T00:00:00Z\",\"id\":\"fw/app.bin\",",
                "\"kind\":\"firmware_image\",\"sensitivity\":\"confidential\",",
                "\"sha256\":\"{}\",\"size\":16,\"source\":\"bench \\\"A\\\"\"}},",
                "{{\"acquired_at\":null,\"id\":\"log.txt\",\"kind\":\"log\",",
                "\"sensitivity\":\"internal\",\"sha256\":\"{}\",\"size\":0,\"source\":null}}",
                "],\"format\":\"embedded-sec-evidence-manifest\",\"version\":1}}"
            ),
            DIGEST_HEX,
            "ff".repeat(32)
        );
        assert_eq!(s, expected);

        // Deterministic, and the slice writer produces identical bytes.
        let mut s2 = String::new();
        m.write_canonical_json(&mut s2).unwrap();
        assert_eq!(s, s2);
        let mut buf = [0u8; 1024];
        let n = m.to_canonical_json(&mut buf).unwrap();
        assert_eq!(&buf[..n], s.as_bytes());
    }

    #[test]
    fn empty_manifest_json() {
        let m = Manifest::<0>::new("C", "T", 0).unwrap();
        let mut s = String::new();
        m.write_canonical_json(&mut s).unwrap();
        assert_eq!(
            s,
            "{\"case_id\":\"C\",\"created_at\":\"1970-01-01T00:00:00Z\",\"creator_tool\":\"T\",\
             \"entries\":[],\"format\":\"embedded-sec-evidence-manifest\",\"version\":1}"
        );
    }

    #[test]
    fn buffer_too_small_at_every_length() {
        let mut m = Manifest::<1>::new("C", "T", 0).unwrap();
        m.push(Entry::new("a", ArtifactKind::Other, 1, digest()).unwrap())
            .unwrap();
        let mut full = [0u8; 512];
        let n = m.to_canonical_json(&mut full).unwrap();
        for len in 0..n {
            let mut small = [0u8; 512];
            assert_eq!(
                m.to_canonical_json(&mut small[..len]),
                Err(Error::BufferTooSmall),
                "len {len}"
            );
        }
        let mut exact = [0u8; 512];
        assert_eq!(m.to_canonical_json(&mut exact[..n]), Ok(n));
    }

    struct FailingSink;
    impl Write for FailingSink {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    #[test]
    fn sink_error_maps_to_write() {
        let m = Manifest::<0>::new("C", "T", 0).unwrap();
        assert_eq!(m.write_canonical_json(&mut FailingSink), Err(Error::Write));
    }
}
