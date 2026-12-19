# Specification: embedded-sec-dns-observation

| Field | Value |
|---|---|
| Priority | P0 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-06.md`) |
| Validation | NOT_RUN |
| Owner | agent-06 |

## Problem

Defensive tooling on small devices (ESP32-S3 class, no heap assumed) needs to look
at DNS messages it has been *given* (captured by an authorized sensor, replayed
from a sanitized fixture, or produced by the device's own resolver) and answer
two questions:

1. Is this message well formed according to RFC 1035 wire format, and if not,
   exactly how is it malformed (truncated, section count larger than the data,
   trailing bytes, compression pointer loop, forward pointer, over-long label or
   name, rdata length inconsistent with the record type)?
2. Is a well-formed message suspicious under an explicit, caller-supplied policy
   (TC bit set, unexpected QR direction, error RCODEs, very low TTLs, unusually
   long names or labels, high-entropy-looking labels as an *advisory* heuristic,
   answers that do not belong to the question, very many answers, EDNS(0)
   anomalies)?

Existing Rust DNS crates are resolvers/codecs: they return a single error and
stop, most require `alloc`, and none produces typed defensive findings.

## Non-goals

- Resolving names, sending queries, caching, DNSSEC validation, zone parsing.
- Building or encoding DNS messages (read-only analysis).
- mDNS/DNS-SD semantics (cache-flush bit, unicast-response bit) — see the P1
  `mdns-inventory` capability. The parser does accept mDNS messages as plain DNS.
- RFC 3597 generic rdata presentation, DNSSEC record types (typed as `Unknown`).
- Detecting DNS tunnelling or exfiltration with any accuracy claim. The entropy
  check is an advisory heuristic only.

## Evidence of gap

Checked 2026-12-19. Source of each crate was downloaded from
`https://static.crates.io/crates/<name>/<name>-<version>.crate` and its
`Cargo.toml` / `src/lib.rs` inspected (no build, no execution).

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `domain` | 0.13.1 | https://crates.io/crates/domain | BSD-3-Clause | `#![no_std]` in lib.rs; `alloc` feature pulls `hashbrown` | Large general codec; parse errors are coarse; no findings/policy; extra dependency tree (`octseq`, ...) |
| `simple-dns` | 0.13.1 | https://crates.io/crates/simple-dns | MIT | `cfg_attr(not(feature="std"), no_std)` but README says the `alloc` feature is "Required for no_std support"; `Packet` holds `Vec<Question>` etc. | Requires heap; single error; no findings |
| `hickory-proto` | 0.26.4 | https://crates.io/crates/hickory-proto | MIT OR Apache-2.0 | `#![no_std]` with unconditional `extern crate alloc` | Requires heap; resolver-oriented; large |
| `dns-parser` | 0.8.0 | https://crates.io/crates/dns-parser | MIT/Apache-2.0 | no `no_std` attribute in lib.rs (std crate); last release 2018 | std only; unmaintained |
| `dnsparse` | 0.3.0 | https://crates.io/crates/dnsparse | MIT OR Apache-2.0 | `cfg_attr(not(any(test, feature="std")), no_std)` | Exposes `pub unsafe fn` setters; single `Error::Pointer`; no findings; last release 2022 |
| `flex-dns` | 1.0.1 | https://crates.io/crates/flex-dns | MIT | `#![no_std]`, default features `arrayvec`, `heapless` | Codec only; no findings |
| `edge-mdns` (edge-net) | 0.9.0 | https://crates.io/crates/edge-mdns | MIT OR Apache-2.0 | `cfg_attr(not(feature="std"), no_std)`; depends on `domain` | mDNS responder, not an analyzer |

Search queries run on the crates.io API (`q=dns`, `q=dns+parser`, `q=dns+no_std`).
Negative search results are not proof that no suitable crate exists.

Decision: **CREATE** a small, zero-dependency, allocation-free validating reader
plus an analysis/policy layer. Wrapping `domain` was considered; it would add a
BSD-3-Clause dependency tree and still not expose the fine-grained malformation
classification required for findings. An optional bridge can be added later if
users already depend on `domain`.

## Public API (sketch)

```rust,ignore
// Wire-format reader
pub struct Limits { pub max_message_len: usize, pub max_records_per_section: u16, pub max_pointer_jumps: u8 }
pub struct Message<'a>;           // parse(bytes, Limits) -> Result<Message, Error>
impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8], limits: Limits) -> Result<Self, Error>;
    pub fn header(&self) -> Header;
    pub fn entries(&self) -> Entries<'a>;   // lazy: Iterator<Item = Result<Entry<'a>, Error>>
}
pub struct Header { pub id: u16, pub flags: Flags, pub qdcount: u16, pub ancount: u16, pub nscount: u16, pub arcount: u16 }
pub struct Flags(pub u16);        // qr(), opcode(), aa(), tc(), rd(), ra(), z(), ad(), cd(), rcode()
pub enum Opcode { Query, IQuery, Status, Notify, Update, Dso, Unknown(u8) }
pub enum Rcode  { NoError, FormErr, ServFail, NxDomain, NotImp, Refused, YxDomain, YxRrSet, NxRrSet, NotAuth, NotZone, Unknown(u8) }
pub enum Section { Question, Answer, Authority, Additional }
pub enum Entry<'a> { Question(Question<'a>), Record(Section, Record<'a>) }
pub struct Name<'a>;              // validated, possibly compressed name view
impl Name<'a> { labels(), wire_len(), label_count(), is_root(), eq_ignore_ascii_case(), write_text(&mut [u8]) }  // + Display
pub enum RecordType { A, Ns, Cname, Soa, Ptr, Mx, Txt, Aaaa, Srv, Opt, Any, Unknown(u16) }
pub enum Class { In, Ch, Hs, None, Any, Unknown(u16) }
pub struct Question<'a> { pub name, pub qtype, pub qclass }
pub struct Record<'a> { pub name, pub rtype, pub class_raw, pub ttl, ... }  // data() -> Result<RData<'a>, Error>
pub enum RData<'a> { A(Ipv4Addr), Aaaa(Ipv6Addr), Cname(Name), Ns(Name), Ptr(Name), Mx{..}, Txt(TxtStrings), Soa{..}, Srv{..}, Opt(EdnsOptions), Unknown{rtype, data} }

// Analysis
pub struct Policy { pub limits, pub expect: Direction, pub min_ttl_secs, pub max_answers, pub long_name_wire_len, pub long_label_len, pub entropy_min_label_len, pub entropy_threshold_centibits, pub check_answer_names }
pub fn analyze<const N: usize>(bytes: &[u8], policy: &Policy) -> Report<N>;
pub struct Report<const N: usize>;  // header(), counts(), findings(), dropped(), is_well_formed()
pub struct Finding { pub kind: FindingKind, pub severity: Severity, pub section: Option<Section>, pub index: Option<u16> }
pub struct RcodeStats;              // RCODE distribution across many messages
pub fn label_entropy_centibits(label: &[u8]) -> u16;
```

## Input/output formats

Input: one complete DNS message in RFC 1035 §4 wire format (no TCP two-byte
length prefix; strip it first). Output: borrowed views into the input, typed
findings in a fixed-capacity `Report<N>`, and textual names written into a
caller-provided `&mut [u8]` using RFC 1035 §5.1 master-file escaping
(`\.`, `\\`, `\DDD`).

## Invariants

- Header is 12 bytes, big-endian fields (RFC 1035 §4.1.1).
- Labels are 0..=63 octets; label bytes with the top two bits `00` are lengths,
  `11` are compression pointers (RFC 1035 §4.1.4); `01`/`10` (octets `0x40..=0xBF`) are
  rejected as `LabelTooLong` (over-long label or extended label type, RFC 6891 §5).
- Wire length of a decoded name, counting length octets and the terminating
  root octet, is at most 255 (RFC 1035 §2.3.4, §3.1).
- Compression pointer acceptance rule: a pointer's target must be strictly
  less than the start offset of the label run currently being read. Targets
  that point at or after the pointer are `ForwardPointer`; targets inside the
  current run (between its start and the pointer) are `PointerLoop`. Because
  each accepted jump strictly decreases the run start, decoding always
  terminates; `max_pointer_jumps` additionally bounds work.
- Every section is read sequentially; the iterator is fused after the first
  error. A count that exceeds the data and stops exactly on an entry boundary is
  `CountExceedsData`; otherwise a short read is `Truncated`.
- Typed rdata: A = 4 octets, AAAA = 16 (RFC 3596 §2.2), CNAME/NS/PTR = one name
  exactly filling rdata, MX = u16 + name, SOA = 2 names + 5×u32, SRV = 3×u16 +
  name (RFC 2782), TXT = one or more character-strings exactly filling rdata,
  OPT = sequence of {u16 code, u16 len, data} (RFC 6891 §6.1.2). Names inside
  rdata must not extend past the rdata end (pointers may target earlier data).

## Resource limits

- No heap. `Message`, `Name`, `Record` are a few machine words each.
- Work per name ≤ 255 label octets + `max_pointer_jumps` jumps.
- Entries visited ≤ 4 × `max_records_per_section` (default 256).
- `Report<N>`: roughly `N × 24` bytes + header (estimate, not measured).
- Answer-name tracking uses a fixed array of 8 names (≈ 8 × 4 words).
- Stack use is small (no recursion); estimate < 1 KiB for `analyze`.

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`TooLong`, `Truncated`, `CountExceedsData`, `TooManyRecords`, `LabelTooLong`,
`NameTooLong`, `ForwardPointer`, `PointerLoop`, `TooManyPointerJumps`,
`InvalidRdLength`, `BufferTooSmall`.
Analysis never fails: parse errors become `FindingKind::Malformed(Error)` or
`FindingKind::InvalidRdata { .. }` findings.

## Dependencies / features

Zero runtime dependencies. Features: `alloc` (reserved, no effect), `std`
(implies `alloc`; enables `std` for tests). Dev: `proptest`.

## Licensing rationale

Independently authored from IETF RFC text (RFC 1035, 2181, 2782, 3596, 4035,
4343, 6891). No code copied from any crate or GPL tool. `MIT OR Apache-2.0`.

## Threat model

Input is adversarial: malicious responders, corrupted captures, fuzzed data.
Threats: panics, out-of-bounds reads, unbounded loops via compression pointers,
quadratic work, stack exhaustion through recursion, oversized output. Mitigated
by checked slicing, the strictly-decreasing pointer rule, explicit limits,
no recursion, and caller-sized buffers. Findings may contain names from the
message; callers exporting reports should treat names as potentially personal
data. The entropy heuristic can be evaded and produces false positives; it is
labelled advisory and severity `Info`.

## Synthetic examples

All fixtures use RFC 2606 reserved names (`example.com`, `example`), documentation
addresses (RFC 5737 `192.0.2.0/24`, RFC 3849 `2001:db8::/32`). Fixtures are
hand-assembled byte arrays with per-field comments in `tests/`.

## Acceptance cases

1. Query for `www.example.com A` parses; one question; no malformation findings.
2. Response with compressed answer name (pointer to offset 12) decodes and the
   name text is `www.example.com`.
3. Pointer to itself → `PointerLoop`; pointer forward → `ForwardPointer`;
   pointer into its own label run → `PointerLoop`.
4. Label length 64 → `LabelTooLong`; name with 256 wire octets → `NameTooLong`.
5. ancount = 2 with one record present → `CountExceedsData`.
6. Extra bytes after the last record → `TrailingBytes` finding.
7. A record with rdlength 3 → `InvalidRdata { rtype: A, error: InvalidRdLength }`.
8. TC bit set → `TruncatedFlag`; QR = 0 while policy expects responses →
   `UnexpectedDirection`.
9. TTL below policy → `LowTtl`; NXDOMAIN → `ErrorRcode`.
10. Two OPT records → `MultipleOpt`.
11. Answer owner name unrelated to the question → `AnswerNameMismatch`; CNAME
    chain is followed.
12. Label of 16 distinct bytes → entropy exactly 400 centibits (log2 16 = 4).
13. proptest/fuzz: arbitrary bytes never panic.

## Validation status

NOT_RUN.
