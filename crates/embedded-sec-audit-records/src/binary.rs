//! Compact, deterministic, versioned binary encoding (format v1).
//!
//! All integers are little-endian. One frame per record:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 2 | `body_len` (u16): bytes following this field |
//! | 2 | 1 | `version` = [`FORMAT_VERSION`] |
//! | 3 | 1 | `flags`: bit0 actor, bit1 subject, bit2 chain hash; bits 3..7 zero |
//! | 4 | 8 | `seq` (u64) |
//! | 12 | 8 | `timestamp` (u64) |
//! | 20 | 2 | `kind` (u16) |
//! | 22 | 1 | `outcome` (0..=4) |
//! | .. | 2+n | actor if bit0: sensitivity u8, len u8 (1..=32), UTF-8 bytes |
//! | .. | 2+n | subject if bit1: same layout |
//! | .. | 1 | `field_count` (0..=4) |
//! | .. | var | per field: key_len u8 (1..=16), key, sensitivity u8, tag u8, value |
//! | .. | 32 | chain hash if bit2 |
//!
//! Field values: tag 0 `u64` (8 bytes), tag 1 `i64` (8 bytes, two's
//! complement), tag 2 `bool` (1 byte, 0 or 1), tag 3 text (len u8 0..=32 +
//! UTF-8). Decoding is strict, so every record has exactly one encoding.

use crate::record::{
    is_valid_key, Field, FieldKey, FieldValue, Ident, MAX_FIELDS, MAX_IDENT_LEN, MAX_TEXT_LEN,
};
use crate::{DecodeError, EncodeError, EventKind, Outcome, Record, Sensitivity, ShortText};

/// Binary format version written and accepted by this crate.
pub const FORMAT_VERSION: u8 = 1;

/// Fixed header size inside the body: version, flags, seq, timestamp, kind, outcome.
const HEADER_LEN: usize = 1 + 1 + 8 + 8 + 2 + 1;
/// Maximum encoded identifier: sensitivity + len + text.
const MAX_IDENT_ENC: usize = 2 + MAX_IDENT_LEN;
/// Maximum encoded field: key_len + key + sensitivity + tag + (len + text).
const MAX_FIELD_ENC: usize = 1 + crate::record::MAX_KEY_LEN + 1 + 1 + 1 + MAX_TEXT_LEN;

/// Maximum body length: 21 + 34 + 34 + 1 + 4 * 52 + 32 = 330 bytes.
pub const MAX_BODY_LEN: usize = HEADER_LEN + 2 * MAX_IDENT_ENC + 1 + MAX_FIELDS * MAX_FIELD_ENC + 32;
/// Maximum frame length including the 2-byte length prefix (332 bytes).
pub const MAX_FRAME_LEN: usize = 2 + MAX_BODY_LEN;

const FLAG_ACTOR: u8 = 0x01;
const FLAG_SUBJECT: u8 = 0x02;
const FLAG_HASH: u8 = 0x04;
const FLAG_RESERVED: u8 = !(FLAG_ACTOR | FLAG_SUBJECT | FLAG_HASH);

struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl Writer<'_> {
    fn put(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        let end = self
            .pos
            .checked_add(bytes.len())
            .ok_or(EncodeError::BufferTooSmall)?;
        let dst = self
            .buf
            .get_mut(self.pos..end)
            .ok_or(EncodeError::BufferTooSmall)?;
        dst.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn u8(&mut self, v: u8) -> Result<(), EncodeError> {
        self.put(&[v])
    }

    fn short_bytes(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        // Lengths are bounded (<= 32) by construction of the types.
        let len = u8::try_from(bytes.len()).map_err(|_| EncodeError::BufferTooSmall)?;
        self.u8(len)?;
        self.put(bytes)
    }

    fn ident(&mut self, ident: &Ident) -> Result<(), EncodeError> {
        self.u8(ident.sensitivity().code())?;
        self.short_bytes(ident.as_str().as_bytes())
    }
}

/// Encodes the body (without the length prefix). With `include_hash ==
/// false` the hash flag is cleared and no hash is written: this is the
/// canonical form covered by the hash chain.
pub(crate) fn encode_body(
    record: &Record,
    include_hash: bool,
    out: &mut [u8],
) -> Result<usize, EncodeError> {
    let mut w = Writer { buf: out, pos: 0 };
    let hash = if include_hash {
        record.chain_hash()
    } else {
        None
    };
    let mut flags = 0u8;
    if record.actor().is_some() {
        flags |= FLAG_ACTOR;
    }
    if record.subject().is_some() {
        flags |= FLAG_SUBJECT;
    }
    if hash.is_some() {
        flags |= FLAG_HASH;
    }
    w.u8(FORMAT_VERSION)?;
    w.u8(flags)?;
    w.put(&record.seq().to_le_bytes())?;
    w.put(&record.timestamp().to_le_bytes())?;
    w.put(&record.kind().code().to_le_bytes())?;
    w.u8(record.outcome().code())?;
    if let Some(a) = record.actor() {
        w.ident(a)?;
    }
    if let Some(s) = record.subject() {
        w.ident(s)?;
    }
    let fields = record.fields();
    let count = u8::try_from(fields.len()).map_err(|_| EncodeError::BufferTooSmall)?;
    w.u8(count)?;
    for f in fields {
        w.short_bytes(f.key().as_bytes())?;
        w.u8(f.sensitivity().code())?;
        w.u8(f.value().tag())?;
        match f.value() {
            FieldValue::U64(v) => w.put(&v.to_le_bytes())?,
            FieldValue::I64(v) => w.put(&v.to_le_bytes())?,
            FieldValue::Bool(v) => w.u8(u8::from(*v))?,
            FieldValue::Text(t) => w.short_bytes(t.as_bytes())?,
        }
    }
    if let Some(h) = hash {
        w.put(h)?;
    }
    Ok(w.pos)
}

/// Exact encoded frame length of `record` (including the length prefix).
#[must_use]
pub fn encoded_len(record: &Record) -> usize {
    let mut n = 2 + HEADER_LEN + 1;
    for ident in [record.actor(), record.subject()].into_iter().flatten() {
        n += 2 + ident.as_str().len();
    }
    for f in record.fields() {
        n += 1 + f.key().as_bytes().len() + 2;
        n += match f.value() {
            FieldValue::U64(_) | FieldValue::I64(_) => 8,
            FieldValue::Bool(_) => 1,
            FieldValue::Text(t) => 1 + t.len(),
        };
    }
    if record.chain_hash().is_some() {
        n += 32;
    }
    // Bounded by MAX_FRAME_LEN (332), so the additions above cannot overflow.
    n
}

/// Encodes one frame into `out`, returning the number of bytes written.
///
/// # Errors
///
/// [`EncodeError::BufferTooSmall`] if `out` is shorter than
/// [`encoded_len`]; `out` may then contain a partial frame.
pub fn encode(record: &Record, out: &mut [u8]) -> Result<usize, EncodeError> {
    let (prefix, body) = out
        .split_at_mut_checked(2)
        .ok_or(EncodeError::BufferTooSmall)?;
    let n = encode_body(record, true, body)?;
    let n16 = u16::try_from(n).map_err(|_| EncodeError::BufferTooSmall)?;
    prefix.copy_from_slice(&n16.to_le_bytes());
    n.checked_add(2).ok_or(EncodeError::BufferTooSmall)
}

/// Encodes consecutive frames for `records` into `out`.
///
/// # Errors
///
/// [`EncodeError::BufferTooSmall`] if the frames do not all fit.
pub fn encode_all<'r, I>(records: I, out: &mut [u8]) -> Result<usize, EncodeError>
where
    I: IntoIterator<Item = &'r Record>,
{
    let mut pos = 0usize;
    for r in records {
        let rest = out.get_mut(pos..).ok_or(EncodeError::BufferTooSmall)?;
        let n = encode(r, rest)?;
        pos = pos.checked_add(n).ok_or(EncodeError::BufferTooSmall)?;
    }
    Ok(pos)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.pos.checked_add(n).ok_or(DecodeError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(DecodeError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        let s = self.take(1)?;
        s.first().copied().ok_or(DecodeError::Truncated)
    }

    fn array<const K: usize>(&mut self) -> Result<[u8; K], DecodeError> {
        let s = self.take(K)?;
        <[u8; K]>::try_from(s).map_err(|_| DecodeError::Truncated)
    }

    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn sensitivity(&mut self) -> Result<Sensitivity, DecodeError> {
        let code = self.u8()?;
        Sensitivity::from_code(code).ok_or(DecodeError::InvalidSensitivity(code))
    }

    fn text(&mut self, min: usize, max: usize) -> Result<&'a str, DecodeError> {
        let len = usize::from(self.u8()?);
        if len < min || len > max {
            return Err(DecodeError::InvalidLength);
        }
        let bytes = self.take(len)?;
        core::str::from_utf8(bytes).map_err(|_| DecodeError::InvalidUtf8)
    }

    fn ident(&mut self) -> Result<Ident, DecodeError> {
        let sensitivity = self.sensitivity()?;
        let text = self.text(1, MAX_IDENT_LEN)?;
        Ident::new(text, sensitivity).map_err(|_| DecodeError::InvalidLength)
    }
}

fn decode_body(body: &[u8]) -> Result<Record, DecodeError> {
    let mut r = Reader { buf: body, pos: 0 };
    let version = r.u8()?;
    if version != FORMAT_VERSION {
        return Err(DecodeError::UnsupportedVersion(version));
    }
    let flags = r.u8()?;
    if flags & FLAG_RESERVED != 0 {
        return Err(DecodeError::ReservedFlags(flags));
    }
    let seq = u64::from_le_bytes(r.array::<8>()?);
    let timestamp = u64::from_le_bytes(r.array::<8>()?);
    let kind = EventKind(u16::from_le_bytes(r.array::<2>()?));
    let outcome_code = r.u8()?;
    let outcome = Outcome::from_code(outcome_code).ok_or(DecodeError::InvalidOutcome(outcome_code))?;

    let mut record = Record::new(timestamp, kind, outcome);
    record.set_seq(seq);
    if flags & FLAG_ACTOR != 0 {
        record = record.with_actor(r.ident()?);
    }
    if flags & FLAG_SUBJECT != 0 {
        record = record.with_subject(r.ident()?);
    }

    let count = r.u8()?;
    if usize::from(count) > MAX_FIELDS {
        return Err(DecodeError::TooManyFields(count));
    }
    for _ in 0..count {
        let key_len = usize::from(r.u8()?);
        let key_bytes = r.take(key_len)?;
        if !is_valid_key(key_bytes) {
            return Err(DecodeError::InvalidKey);
        }
        let key = FieldKey::from_bytes(key_bytes).ok_or(DecodeError::InvalidKey)?;
        let sensitivity = r.sensitivity()?;
        let tag = r.u8()?;
        let value = match tag {
            0 => FieldValue::U64(u64::from_le_bytes(r.array::<8>()?)),
            1 => FieldValue::I64(i64::from_le_bytes(r.array::<8>()?)),
            2 => match r.u8()? {
                0 => FieldValue::Bool(false),
                1 => FieldValue::Bool(true),
                other => return Err(DecodeError::InvalidBool(other)),
            },
            3 => {
                let text = r.text(0, MAX_TEXT_LEN)?;
                FieldValue::Text(ShortText::new(text).map_err(|_| DecodeError::InvalidLength)?)
            }
            other => return Err(DecodeError::InvalidValueTag(other)),
        };
        record
            .push_field(Field::from_parts(key, value, sensitivity))
            .map_err(|e| match e {
                crate::Error::DuplicateKey => DecodeError::DuplicateKey,
                crate::Error::FieldsFull => DecodeError::TooManyFields(count),
                _ => DecodeError::InvalidKey,
            })?;
    }
    if flags & FLAG_HASH != 0 {
        record.set_chain_hash(Some(r.array::<32>()?));
    }
    if r.remaining() != 0 {
        return Err(DecodeError::TrailingBytes);
    }
    Ok(record)
}

/// Decodes one frame from the start of `input`.
///
/// Returns the record and the number of bytes consumed (frame length).
///
/// # Errors
///
/// Any [`DecodeError`]; never panics on arbitrary input.
pub fn decode(input: &[u8]) -> Result<(Record, usize), DecodeError> {
    let mut r = Reader { buf: input, pos: 0 };
    let body_len = usize::from(u16::from_le_bytes(r.array::<2>()?));
    if body_len > MAX_BODY_LEN {
        return Err(DecodeError::BodyTooLong);
    }
    let body = r.take(body_len)?;
    let record = decode_body(body)?;
    Ok((record, r.pos))
}

/// Iterator over consecutive frames. Stops after the first error (which is
/// yielded) or at the end of input.
#[derive(Debug, Clone)]
pub struct Frames<'a> {
    rest: &'a [u8],
    failed: bool,
}

/// Iterates over the frames in `input`.
#[must_use]
pub fn frames(input: &[u8]) -> Frames<'_> {
    Frames {
        rest: input,
        failed: false,
    }
}

impl Frames<'_> {
    /// Bytes not yet consumed (after an error: starting at the failing frame).
    #[must_use]
    pub fn remaining(&self) -> &[u8] {
        self.rest
    }
}

impl Iterator for Frames<'_> {
    type Item = Result<Record, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed || self.rest.is_empty() {
            return None;
        }
        match decode(self.rest) {
            Ok((record, used)) => {
                self.rest = self.rest.get(used..).unwrap_or(&[]);
                Some(Ok(record))
            }
            Err(e) => {
                self.failed = true;
                Some(Err(e))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_record() -> Record {
        let mut r = Record::new(0x0102_0304_0506_0708, EventKind::SCOPE_CHECK, Outcome::Denied)
            .with_actor(Ident::new(&"a".repeat(MAX_IDENT_LEN), Sensitivity::Internal).unwrap())
            .with_subject(Ident::new(&"s".repeat(MAX_IDENT_LEN), Sensitivity::Sensitive).unwrap());
        for (i, key) in ["kkkkkkkkkkkkkkk1", "kkkkkkkkkkkkkkk2", "kkkkkkkkkkkkkkk3", "kkkkkkkkkkkkkkk4"]
            .iter()
            .enumerate()
        {
            let v = FieldValue::text(&std::format!("{i}").repeat(MAX_TEXT_LEN)).unwrap();
            r.push_field(Field::new(key, v, Sensitivity::Public).unwrap())
                .unwrap();
        }
        r.set_seq(u64::MAX);
        r.set_chain_hash(Some([0x5A; 32]));
        r
    }

    #[test]
    fn max_sizes_match_documentation() {
        assert_eq!(HEADER_LEN, 21);
        assert_eq!(MAX_BODY_LEN, 330);
        assert_eq!(MAX_FRAME_LEN, 332);
        let r = full_record();
        assert_eq!(encoded_len(&r), MAX_FRAME_LEN);
        let mut buf = [0u8; MAX_FRAME_LEN];
        assert_eq!(encode(&r, &mut buf), Ok(MAX_FRAME_LEN));
    }

    #[test]
    fn minimal_record_known_bytes() {
        // Hand-derived from the format table:
        // body_len = 21 + 1 = 22 -> [22, 0]; version 1; flags 0; seq 7 (LE);
        // timestamp 0x0100 (LE); kind 0x0001 (LE); outcome 0; field_count 0.
        let mut r = Record::new(0x0100, EventKind::STARTUP, Outcome::Success);
        r.set_seq(7);
        let mut buf = [0u8; 64];
        let n = encode(&r, &mut buf).unwrap();
        let expected: [u8; 24] = [
            22, 0, // body_len
            1, 0, // version, flags
            7, 0, 0, 0, 0, 0, 0, 0, // seq
            0, 1, 0, 0, 0, 0, 0, 0, // timestamp
            1, 0, // kind
            0, // outcome
            0, // field_count
        ];
        assert_eq!(&buf[..n], &expected[..]);
        assert_eq!(encoded_len(&r), 24);
        let (back, used) = decode(&buf[..n]).unwrap();
        assert_eq!(used, 24);
        assert_eq!(back, r);
    }

    #[test]
    fn round_trip_all_value_tags() {
        let mut r = Record::new(5, EventKind(0x8001), Outcome::Info)
            .with_field(Field::new("u", FieldValue::U64(u64::MAX), Sensitivity::Public).unwrap())
            .unwrap()
            .with_field(Field::new("i", FieldValue::I64(i64::MIN), Sensitivity::Internal).unwrap())
            .unwrap()
            .with_field(Field::new("b", FieldValue::Bool(true), Sensitivity::Sensitive).unwrap())
            .unwrap()
            .with_field(Field::new("t", FieldValue::text("").unwrap(), Sensitivity::Public).unwrap())
            .unwrap();
        r.set_seq(3);
        let mut buf = [0u8; MAX_FRAME_LEN];
        let n = encode(&r, &mut buf).unwrap();
        assert_eq!(n, encoded_len(&r));
        assert_eq!(decode(&buf[..n]).unwrap(), (r, n));
        let full = full_record();
        let n = encode(&full, &mut buf).unwrap();
        assert_eq!(decode(&buf[..n]).unwrap(), (full, n));
    }

    #[test]
    fn buffer_too_small_at_every_length() {
        let r = full_record();
        let mut buf = [0u8; MAX_FRAME_LEN];
        for len in 0..MAX_FRAME_LEN {
            assert_eq!(
                encode(&r, &mut buf[..len]),
                Err(EncodeError::BufferTooSmall),
                "len {len}"
            );
        }
    }

    #[test]
    fn truncation_at_every_offset_is_an_error() {
        let r = full_record();
        let mut buf = [0u8; MAX_FRAME_LEN];
        let n = encode(&r, &mut buf).unwrap();
        for cut in 0..n {
            assert!(decode(&buf[..cut]).is_err(), "cut {cut}");
        }
    }

    fn encode_min(seq: u64) -> ([u8; MAX_FRAME_LEN], usize) {
        let mut r = Record::new(1, EventKind::STARTUP, Outcome::Success);
        r.set_seq(seq);
        let mut buf = [0u8; MAX_FRAME_LEN];
        let n = encode(&r, &mut buf).unwrap();
        (buf, n)
    }

    #[test]
    fn strictness_rules() {
        let (mut buf, n) = encode_min(1);
        buf[2] = 2;
        assert_eq!(decode(&buf[..n]), Err(DecodeError::UnsupportedVersion(2)));

        let (mut buf, n) = encode_min(1);
        buf[3] = 0x08;
        assert_eq!(decode(&buf[..n]), Err(DecodeError::ReservedFlags(0x08)));

        let (mut buf, n) = encode_min(1);
        buf[22] = 5; // outcome
        assert_eq!(decode(&buf[..n]), Err(DecodeError::InvalidOutcome(5)));

        let (mut buf, n) = encode_min(1);
        buf[23] = 5; // field_count
        assert_eq!(decode(&buf[..n]), Err(DecodeError::TooManyFields(5)));

        // Actor flag set but no actor bytes: field_count byte (0) is read as a
        // sensitivity (Public), then the length read runs past the body.
        let (mut buf, n) = encode_min(1);
        buf[3] = 0x01;
        assert_eq!(decode(&buf[..n]), Err(DecodeError::Truncated));

        // Body length larger than the maximum.
        let big = ((MAX_BODY_LEN + 1) as u16).to_le_bytes();
        let (mut buf, n) = encode_min(1);
        buf[0] = big[0];
        buf[1] = big[1];
        assert_eq!(decode(&buf[..n]), Err(DecodeError::BodyTooLong));

        // Trailing byte inside the frame.
        let (mut buf, n) = encode_min(1);
        buf[0] = 23; // body_len 22 -> 23
        buf[n] = 0;
        assert_eq!(decode(&buf[..n + 1]), Err(DecodeError::TrailingBytes));
    }

    #[test]
    fn field_strictness() {
        let r = Record::new(1, EventKind::STARTUP, Outcome::Success)
            .with_field(Field::new("b", FieldValue::Bool(false), Sensitivity::Public).unwrap())
            .unwrap();
        let mut buf = [0u8; MAX_FRAME_LEN];
        let n = encode(&r, &mut buf).unwrap();
        // Layout after header (offset 24): key_len=1, 'b', sens, tag=2, value.
        assert_eq!(&buf[24..29], &[1, b'b', 0, 2, 0]);

        let mut bad = buf;
        bad[28] = 2;
        assert_eq!(decode(&bad[..n]), Err(DecodeError::InvalidBool(2)));

        let mut bad = buf;
        bad[27] = 9;
        assert_eq!(decode(&bad[..n]), Err(DecodeError::InvalidValueTag(9)));

        let mut bad = buf;
        bad[26] = 3;
        assert_eq!(decode(&bad[..n]), Err(DecodeError::InvalidSensitivity(3)));

        let mut bad = buf;
        bad[25] = b'B';
        assert_eq!(decode(&bad[..n]), Err(DecodeError::InvalidKey));

        let mut bad = buf;
        bad[24] = 0; // key_len 0 -> empty key, then 'b' read as sensitivity
        assert!(decode(&bad[..n]).is_err());
    }

    #[test]
    fn duplicate_keys_and_invalid_utf8_rejected() {
        // Hand-built body: header + 2 fields with key "a".
        let mut body = std::vec::Vec::new();
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.push(0);
        body.push(2);
        for _ in 0..2 {
            body.extend_from_slice(&[1, b'a', 0, 2, 1]);
        }
        let mut frame = std::vec::Vec::new();
        frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
        frame.extend_from_slice(&body);
        assert_eq!(decode(&frame), Err(DecodeError::DuplicateKey));

        let mut body = std::vec::Vec::new();
        body.extend_from_slice(&[1, 0x01]);
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.push(0);
        body.extend_from_slice(&[0, 2, 0xC3, 0x28]); // invalid UTF-8 sequence
        body.push(0);
        let mut frame = std::vec::Vec::new();
        frame.extend_from_slice(&(body.len() as u16).to_le_bytes());
        frame.extend_from_slice(&body);
        assert_eq!(decode(&frame), Err(DecodeError::InvalidUtf8));
    }

    #[test]
    fn frames_iterates_and_stops_on_error() {
        let (a, na) = encode_min(1);
        let (b, nb) = encode_min(2);
        let mut buf = std::vec::Vec::new();
        buf.extend_from_slice(&a[..na]);
        buf.extend_from_slice(&b[..nb]);
        let seqs: std::vec::Vec<u64> = frames(&buf).map(|r| r.unwrap().seq()).collect();
        assert_eq!(seqs, std::vec![1, 2]);

        buf.push(0xFF); // a truncated third frame
        let mut it = frames(&buf);
        assert!(it.next().unwrap().is_ok());
        assert!(it.next().unwrap().is_ok());
        assert_eq!(it.next(), Some(Err(DecodeError::Truncated)));
        assert_eq!(it.remaining(), &[0xFF]);
        assert_eq!(it.next(), None);
        assert_eq!(frames(&[]).next(), None);
    }

    #[test]
    fn encode_all_concatenates() {
        let mut r1 = Record::new(1, EventKind::STARTUP, Outcome::Success);
        r1.set_seq(1);
        let mut r2 = Record::new(2, EventKind::SHUTDOWN, Outcome::Success);
        r2.set_seq(2);
        let mut buf = [0u8; 2 * MAX_FRAME_LEN];
        let n = encode_all([&r1, &r2], &mut buf).unwrap();
        assert_eq!(n, encoded_len(&r1) + encoded_len(&r2));
        let back: std::vec::Vec<Record> = frames(&buf[..n]).map(Result::unwrap).collect();
        assert_eq!(back, std::vec![r1.clone(), r2.clone()]);
        assert_eq!(
            encode_all([&r1, &r2], &mut buf[..30]),
            Err(EncodeError::BufferTooSmall)
        );
    }
}
