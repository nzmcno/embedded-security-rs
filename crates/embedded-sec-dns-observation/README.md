# embedded-sec-dns-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free validation and defensive analysis of DNS messages
(RFC 1035 wire format) that the operator is authorized to inspect: captures
from an authorized sensor, sanitized fixtures, or the device's own resolver
traffic. A lazy reader validates header, names (with compression), questions
and records; an analysis layer reports malformations (truncation, section
counts larger than the data, trailing bytes, compression loops and forward
pointers, over-long labels/names, rdata lengths invalid for the type) and
suspicious-but-legal patterns (TC bit, unexpected QR direction, error RCODEs,
very low TTLs, long names, high-entropy-looking labels as an advisory
heuristic, answers not belonging to the question, many answers, EDNS(0)
anomalies) under an explicit `Policy`. Receive-only: nothing is sent or
resolved.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| Runtime dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; currently no effect |
| `std` | no | implies `alloc`; links `std` (tests always do) |

## Example

```rust,ignore
use embedded_sec_dns_observation::{analyze, FindingKind, Policy, Severity};

let mut policy = Policy::default();
policy.min_ttl_secs = 60;

let report = analyze::<16>(&bytes, &policy);
if !report.is_well_formed() {
    // at least one Malformed / InvalidRdata / TrailingBytes finding
}
for f in report.findings().filter(|f| f.severity >= Severity::Medium) {
    // f.kind, f.section, f.index
}
```

Lower-level reader:

```rust,ignore
use embedded_sec_dns_observation::{Entry, Limits, Message, RData};

let msg = Message::parse(&bytes, Limits::default())?;
for entry in msg.entries() {
    match entry? {
        Entry::Question { question, .. } => { /* question.name, qtype */ }
        Entry::Record { section, record, .. } => {
            if let Ok(RData::A(addr)) = record.data() { /* ... */ }
        }
    }
}
```

See `examples/inspect_response.rs`.

## Resource use (estimates, not measurements)

- No heap; no recursion. All views borrow the input slice.
- `Name`, `Question`, `Record`: a few machine words each.
- `Report<N>`: about `N × 32` bytes plus a few words (estimate).
- Analysis keeps 8 names for the CNAME chain check (about 8 × 4 words).
- Work: at most `4 × max_records_per_section` entries; per name at most 255
  label octets and `max_pointer_jumps` jumps; the entropy heuristic is
  O(n²) over a label of at most 63 octets.

## Limitations and unsupported cases

- No message building, resolution, caching or DNSSEC validation.
- Extended/reserved label types (`0x40..=0xBF` length octets) are rejected as
  `LabelTooLong`.
- Typed rdata for A, AAAA, NS, CNAME, PTR, MX, TXT, SOA, SRV and OPT only;
  everything else is `RData::Unknown`.
- The CNAME-chain answer check assumes conventional record ordering and
  tracks at most 8 names; it can produce advisory false positives.
- The entropy heuristic is advisory (severity `Info`), easy to evade and
  prone to false positives (CDN and hashed labels).
- mDNS-specific bits (cache-flush, unicast-response) are not interpreted.
- TCP framing (two-byte length prefix) must be removed by the caller.
- Names from analyzed traffic may be personal data; redact before export.

## Reused crates vs. new code

All code is new and independently written from RFC 1035, 2181, 2782, 3596,
4035, 4343 and 6891. Existing crates (`domain`, `simple-dns`,
`hickory-proto`, `dns-parser`, `dnsparse`, `flex-dns`, `edge-mdns`) were
evaluated; see `docs/design.md` and `../../specifications/dns-observation.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
