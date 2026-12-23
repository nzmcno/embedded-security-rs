//! Synthetic NVS page builder for tests. All fixtures are synthetic.
//!
//! Byte layout written (ESP-IDF "Non-Volatile Storage Library" > Internals):
//! header `state u32 LE | seq u32 LE | version u8 | 19 x 0xFF | crc32 u32 LE`, where the
//! CRC covers bytes 4..28; bitmap at 32..64 with entry `i` at byte `32 + i / 4`, bit
//! shift `(i % 4) * 2`; entries at `64 + 32 * i` laid out as
//! `ns | type | span | chunk | crc32 | key[16] | data[8]` with the entry CRC over bytes
//! 0..4 and 8..32. CRCs are computed with the crate's own `crc32_le`/`nvs_crc32` (whose
//! check value is tested separately), so tests assert structure, not hard-coded CRCs.
#![allow(dead_code)]

use embedded_sec_nvs_inspect::{crc32_le, nvs_crc32, NVS_CRC_SEED, PAGE_SIZE};

pub const STATE_UNINIT: u32 = 0xFFFF_FFFF;
pub const STATE_ACTIVE: u32 = 0xFFFF_FFFE;
pub const STATE_FULL: u32 = 0xFFFF_FFFC;
pub const STATE_FREEING: u32 = 0xFFFF_FFF8;
pub const STATE_CORRUPT: u32 = 0xFFFF_FFF0;

pub const VERSION_1: u8 = 0xFF;
pub const VERSION_2: u8 = 0xFE;

pub const T_U8: u8 = 0x01;
pub const T_I8: u8 = 0x11;
pub const T_U16: u8 = 0x02;
pub const T_U32: u8 = 0x04;
pub const T_I32: u8 = 0x14;
pub const T_U64: u8 = 0x08;
pub const T_STR: u8 = 0x21;
pub const T_BLOB_V1: u8 = 0x41;
pub const T_BLOB_DATA: u8 = 0x42;
pub const T_BLOB_IDX: u8 = 0x48;

pub const BITS_EMPTY: u8 = 0b11;
pub const BITS_WRITTEN: u8 = 0b10;
pub const BITS_ERASED: u8 = 0b00;
pub const BITS_ILLEGAL: u8 = 0b01;

/// Entry CRC as NVS defines it: over bytes 0..4 and 8..32.
pub fn entry_crc(e: &[u8]) -> u32 {
    crc32_le(crc32_le(NVS_CRC_SEED, &e[0..4]), &e[8..32])
}

pub struct PageBuilder {
    pub bytes: Vec<u8>,
    next: usize,
}

impl PageBuilder {
    /// Erased page with a header (CRC fixed).
    pub fn new(state: u32, seq: u32, version: u8) -> Self {
        let mut b = Self {
            bytes: vec![0xFF; PAGE_SIZE],
            next: 0,
        };
        b.write_header(state, seq, version);
        b
    }

    pub fn active() -> Self {
        Self::new(STATE_ACTIVE, 0, VERSION_2)
    }

    pub fn write_header(&mut self, state: u32, seq: u32, version: u8) {
        self.bytes[0..4].copy_from_slice(&state.to_le_bytes());
        self.bytes[4..8].copy_from_slice(&seq.to_le_bytes());
        self.bytes[8] = version;
        self.fix_header_crc();
    }

    pub fn fix_header_crc(&mut self) {
        let crc = nvs_crc32(&self.bytes[4..28]);
        self.bytes[28..32].copy_from_slice(&crc.to_le_bytes());
    }

    pub fn set_state(&mut self, entry: usize, bits: u8) {
        let byte = 32 + entry / 4;
        let shift = (entry % 4) * 2;
        self.bytes[byte] = (self.bytes[byte] & !(0b11u8 << shift)) | ((bits & 0b11) << shift);
    }

    pub fn entry_mut(&mut self, entry: usize) -> &mut [u8] {
        let start = 64 + entry * 32;
        &mut self.bytes[start..start + 32]
    }

    /// Copies raw bytes to the start of `entry` and marks it written.
    pub fn put_raw(&mut self, entry: usize, raw: &[u8]) {
        self.entry_mut(entry)[..raw.len()].copy_from_slice(raw);
        self.set_state(entry, BITS_WRITTEN);
    }

    /// Next free entry index used by the append helpers.
    pub fn next(&self) -> usize {
        self.next
    }

    pub fn skip_to(&mut self, entry: usize) {
        self.next = entry;
    }

    /// Writes a header entry with a correct CRC at `entry` and marks it written.
    /// `key` may be up to 16 bytes (16 = unterminated, for negative tests).
    #[allow(clippy::too_many_arguments)]
    pub fn put_header(
        &mut self,
        entry: usize,
        ns: u8,
        ty: u8,
        span: u8,
        chunk: u8,
        key: &[u8],
        data: [u8; 8],
    ) {
        let mut e = [0u8; 32];
        e[0] = ns;
        e[1] = ty;
        e[2] = span;
        e[3] = chunk;
        e[8..8 + key.len()].copy_from_slice(key);
        e[24..32].copy_from_slice(&data);
        let crc = entry_crc(&e);
        e[4..8].copy_from_slice(&crc.to_le_bytes());
        self.entry_mut(entry).copy_from_slice(&e);
        self.set_state(entry, BITS_WRITTEN);
    }

    /// Appends a primitive item; `value` is padded with 0xFF to 8 bytes.
    pub fn primitive(&mut self, ns: u8, ty: u8, key: &str, value: &[u8]) -> usize {
        let mut data = [0xFF; 8];
        data[..value.len()].copy_from_slice(value);
        let i = self.next;
        self.put_header(i, ns, ty, 1, 0xFF, key.as_bytes(), data);
        self.next += 1;
        i
    }

    /// Appends a namespace-table entry mapping `name` to `index`.
    pub fn namespace(&mut self, name: &str, index: u8) -> usize {
        self.primitive(0, T_U8, name, &[index])
    }

    /// Appends a variable-length item (string, legacy blob or blob data chunk):
    /// header with size and data CRC, then the payload in the following entries.
    /// Span = ceil(len / 32) + 1.
    pub fn variable(&mut self, ns: u8, ty: u8, chunk: u8, key: &str, payload: &[u8]) -> usize {
        let size = payload.len();
        let span = size.div_ceil(32) + 1;
        let mut data = [0xFF; 8];
        data[0..2].copy_from_slice(&(size as u16).to_le_bytes());
        data[4..8].copy_from_slice(&nvs_crc32(payload).to_le_bytes());
        let i = self.next;
        self.put_header(i, ns, ty, span as u8, chunk, key.as_bytes(), data);
        for (k, part) in payload.chunks(32).enumerate() {
            self.entry_mut(i + 1 + k)[..part.len()].copy_from_slice(part);
            self.set_state(i + 1 + k, BITS_WRITTEN);
        }
        self.next += span;
        i
    }

    /// Appends a format-2 blob index.
    pub fn blob_index(&mut self, ns: u8, key: &str, total: u32, count: u8, start: u8) -> usize {
        let mut data = [0xFF; 8];
        data[0..4].copy_from_slice(&total.to_le_bytes());
        data[4] = count;
        data[5] = start;
        let i = self.next;
        self.put_header(i, ns, T_BLOB_IDX, 1, 0xFF, key.as_bytes(), data);
        self.next += 1;
        i
    }

    /// Appends `n` written entries of ciphertext-like bytes whose stored CRC is the
    /// bit-inverse of the correct one, so they can never verify.
    pub fn unverifiable(&mut self, n: usize) {
        for k in 0..n {
            let i = self.next;
            let mut e = [0u8; 32];
            for (j, b) in e.iter_mut().enumerate() {
                *b = ((i * 31 + j * 17 + k * 7) % 251) as u8;
            }
            let bad = !entry_crc(&e);
            e[4..8].copy_from_slice(&bad.to_le_bytes());
            self.entry_mut(i).copy_from_slice(&e);
            self.set_state(i, BITS_WRITTEN);
            self.next += 1;
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub fn erased_page() -> Vec<u8> {
    vec![0xFF; PAGE_SIZE]
}

pub fn concat(pages: &[Vec<u8>]) -> Vec<u8> {
    pages.concat()
}

/// Synthetic 40-byte blob payload (no meaning).
pub fn blob_payload() -> Vec<u8> {
    (0u8..40).collect()
}

/// The reference "clean" fixture: page 0 active (format 2), page 1 erased.
///
/// | entry | content                                     |
/// |-------|---------------------------------------------|
/// | 0     | namespace table: "app" -> 1                 |
/// | 1     | ns 1, u32 "boot_count"                      |
/// | 2..=3 | ns 1, str "label", 10 bytes -> span 2       |
/// | 4     | ns 1, blob index "blob", 40 bytes, 1 chunk  |
/// | 5..=7 | ns 1, blob data "blob" chunk 0, 40 bytes -> span ceil(40/32)+1 = 3 |
///
/// Five items verify; nothing else is written.
pub fn clean_partition() -> Vec<u8> {
    concat(&[clean_page().finish(), erased_page()])
}

/// Page 0 of [`clean_partition`] as a builder (next free entry = 8).
pub fn clean_page() -> PageBuilder {
    let mut p = PageBuilder::active();
    p.namespace("app", 1);
    p.primitive(1, T_U32, "boot_count", &7u32.to_le_bytes());
    p.variable(1, T_STR, 0xFF, "label", b"synthetic\0");
    p.blob_index(1, "blob", 40, 1, 0);
    p.variable(1, T_BLOB_DATA, 0, "blob", &blob_payload());
    assert_eq!(p.next(), 8);
    p
}

/// Runs `assess` with a vector-backed sink.
pub fn run_with(
    bytes: &[u8],
    policy: &embedded_sec_nvs_inspect::AuditPolicy<'_>,
    scratch_len: usize,
) -> (
    Vec<embedded_sec_nvs_inspect::Finding>,
    embedded_sec_nvs_inspect::AuditReport,
) {
    let partition = embedded_sec_nvs_inspect::parse_partition(bytes).unwrap();
    let mut scratch = vec![embedded_sec_nvs_inspect::ItemRef::EMPTY; scratch_len];
    let mut findings = Vec::new();
    let report = embedded_sec_nvs_inspect::assess(&partition, policy, &mut scratch, |f| {
        findings.push(f)
    });
    (findings, report)
}

/// Runs `assess` with the default policy and 256 scratch slots.
pub fn run(
    bytes: &[u8],
) -> (
    Vec<embedded_sec_nvs_inspect::Finding>,
    embedded_sec_nvs_inspect::AuditReport,
) {
    run_with(bytes, &embedded_sec_nvs_inspect::AuditPolicy::new(), 256)
}

/// Data field of a primitive u8 entry.
pub fn u8_data(v: u8) -> [u8; 8] {
    [v, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]
}

/// Data field of a variable-length header with the given size and a data CRC of the
/// empty payload (callers that need a real payload use `PageBuilder::variable`).
pub fn var_data(size: u16) -> [u8; 8] {
    let mut d = [0xFF; 8];
    d[0..2].copy_from_slice(&size.to_le_bytes());
    d[4..8].copy_from_slice(&nvs_crc32(&[]).to_le_bytes());
    d
}

/// Distinctive bytes for non-disclosure tests: a full, unterminated key field and a data
/// field. Synthetic, no meaning.
pub const SECRET_KEY: &[u8; 16] = b"LEAKED-KEY-BYTES";
pub const SECRET_DATA: [u8; 8] = *b"LEAKDATA";
/// Namespace, type, span and chunk bytes of the fixture. Namespace, type and chunk are
/// above 126 and not 255, so they cannot be confused with an entry index or a count.
pub const SECRET_HEAD: [u8; 4] = [0xC3, 0xA7, 1, 0xD9];

/// 32 bytes of "value" engineered to pass the item CRC check, as a crafted payload would.
/// The item CRC covers bytes 0..4 and 8..32, i.e. `nvs_crc32(head ++ key ++ data)`.
pub fn crafted_entry(head: [u8; 4], key: &[u8; 16], data: [u8; 8]) -> [u8; 32] {
    let mut covered = Vec::with_capacity(28);
    covered.extend_from_slice(&head);
    covered.extend_from_slice(key);
    covered.extend_from_slice(&data);
    let mut e = [0u8; 32];
    e[0..4].copy_from_slice(&head);
    e[4..8].copy_from_slice(&nvs_crc32(&covered).to_le_bytes());
    e[8..24].copy_from_slice(key);
    e[24..32].copy_from_slice(&data);
    e
}

/// The standard crafted payload entry; see [`crafted_entry`].
pub fn secret_entry() -> [u8; 32] {
    crafted_entry(SECRET_HEAD, SECRET_KEY, SECRET_DATA)
}

/// Every text the public API can produce for `bytes`: record `Debug`, item accessors,
/// summary, report and findings, each key-bearing one under every redaction. Page
/// `Debug` is left out because it prints header CRCs, whose digits are arbitrary.
pub fn rendered_outputs(bytes: &[u8]) -> Vec<String> {
    use embedded_sec_nvs_inspect::{parse_partition, summarize, EntryRecord, KeyRedaction};
    let modes = [KeyRedaction::Full, KeyRedaction::LengthOnly, KeyRedaction::Hidden];
    let mut out = Vec::new();
    let partition = parse_partition(bytes).unwrap();
    for page in partition.pages() {
        for record in page.entries() {
            out.push(format!("{record:?}"));
            if let EntryRecord::Item(item) = record {
                let key = item.key();
                out.push(format!(
                    "{} {} {} {} {} {:?} {:?} {:?} {:?}",
                    item.location(),
                    item.namespace(),
                    item.item_type(),
                    item.span(),
                    item.chunk_index(),
                    key.as_str(),
                    item.shape(),
                    item.key_issue(),
                    item.namespace_definition()
                ));
                for mode in modes {
                    out.push(format!("{}", key.display(mode)));
                }
            }
        }
    }
    out.push(format!("{:?}", summarize::<8>(&partition, 64)));
    let (findings, report) = run(bytes);
    out.push(format!("{report:?}"));
    for f in &findings {
        out.push(format!("{f:?}"));
        out.push(format!("{f}"));
        for mode in modes {
            out.push(format!("{}", f.display(mode)));
            out.push(format!("{:?}", f.display(mode)));
        }
    }
    out
}

/// Text forms in which bytes of [`secret_entry`] could surface: ASCII, a byte array's
/// decimal `Debug`, single header bytes, the key length and the stored CRC.
pub fn secret_needles() -> Vec<String> {
    let e = secret_entry();
    let crc = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
    let mut needles: Vec<String> = ["LEAK", "KEY-BYTES", "76, 69, 65, 75", "16 bytes"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    for b in [SECRET_HEAD[0], SECRET_HEAD[1], SECRET_HEAD[3]] {
        needles.push(format!("{b}"));
        needles.push(format!("0x{b:02x}"));
    }
    needles.push(format!("{crc}"));
    needles.push(format!("{crc:08x}"));
    needles
}

/// Asserts that no byte of [`secret_entry`] shows up in any output for `bytes`.
pub fn assert_secret_not_disclosed(bytes: &[u8]) {
    let needles = secret_needles();
    for text in rendered_outputs(bytes) {
        for needle in &needles {
            assert!(!text.contains(needle.as_str()), "{needle} leaked in {text}");
        }
    }
}

/// Entry indexes of the decoded items on page 0.
pub fn item_entries(bytes: &[u8]) -> Vec<u8> {
    let partition = embedded_sec_nvs_inspect::parse_partition(bytes).unwrap();
    let page = partition.page(0).unwrap();
    let mut entries = Vec::new();
    for record in page.entries() {
        if let embedded_sec_nvs_inspect::EntryRecord::Item(item) = record {
            entries.push(item.location().entry);
        }
    }
    entries
}
