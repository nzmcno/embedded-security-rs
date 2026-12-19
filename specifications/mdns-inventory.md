# Specification: embedded-sec-mdns-inventory

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-12.md`) |
| Validation | NOT_RUN |
| Owner | agent-12 |

## Problem

An authorized defensive sensor (for example an ESP32-S3 joined to a lab network)
receives multicast DNS (RFC 6762) and DNS-SD (RFC 6763) responses that other
devices announce on the link. The operator wants a small, bounded, heap-free
inventory of announced service instances (instance name, service type, host
target, port, addresses, TXT summary, first/last seen, expiry) and a set of
typed findings about the records: non-zero opcode/rcode (RFC 6762 §18.3,
§18.11), names outside the link-local scopes (RFC 6762 §3, §4), oversized
records/messages (RFC 6762 §17, RFC 6763 §6.2), malformed TXT data (RFC 6763
§6.1–§6.4), TXT keys on a *caller-supplied* watchlist, and conflicting SRV data
for one instance name (RFC 6762 §9 conflict situation, reported as advisory).

## Non-goals

- Sending queries, probing, announcing, answering or conflict resolution.
  The package never transmits; it only interprets bytes the caller supplies.
- Guessing which TXT keys leak information. The caller supplies a watchlist.
- Full DNS analysis (EDNS, DNSSEC, generic presentation format). The general
  DNS analyzer is `embedded-sec-dns-observation` (agent-06); this package is
  deliberately self-contained (see "Duplication" below).
- Per-address TTL tracking (addresses are bound to the instance lifetime).
- Known-answer suppression, probe tie-breaking, NSEC interpretation.

## Evidence of gap

Checked 2026-12-19 via the crates.io API (`q=mdns`, `q=dns-sd`) and docs.rs
source view of `lib.rs` (no build, no execution).

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `mdns-sd` | 0.23.1 | https://crates.io/crates/mdns-sd | MIT OR Apache-2.0 (crates.io metadata) | std daemon with sockets/threads (crate description "no async runtime dependency") | Active querier/responder; std; no findings |
| `mdns-proto` | 0.3.0 | https://crates.io/crates/mdns-proto | MIT OR Apache-2.0 | `no_std` attribute present in lib.rs source view | Sans-I/O querier/responder state machines; not an inventory or policy analyzer |
| `edge-mdns` | 0.9.0 | https://crates.io/crates/edge-mdns | MIT OR Apache-2.0 | `no_std` attribute present; depends on `domain`, `heapless`, `rand_core` | Responder/querier for embedded; no observation inventory or findings |
| `simple-dns` | 0.13.1 | https://crates.io/crates/simple-dns | MIT | `no_std` attribute present, but agent-06 recorded that its README requires `alloc` | Heap-backed packet; no findings |
| `domain` | 0.13.1 | https://crates.io/crates/domain | BSD-3-Clause | `no_std` capable | General DNS codec; no DNS-SD inventory or findings |
| `mdns` | 3.0.0 | https://crates.io/crates/mdns | (not checked) | async std client | Discovery client only |

Evidence URLs: https://crates.io/api/v1/crates?q=mdns, https://crates.io/api/v1/crates?q=dns-sd,
https://docs.rs/crate/mdns-proto/0.3.0/source/src/lib.rs, https://docs.rs/crate/edge-mdns/0.9.0/source/src/lib.rs,
https://docs.rs/crate/simple-dns/0.13.1/source/src/lib.rs.
Negative search results are not proof that no suitable crate exists.

Decision: CREATE an observation/inventory/policy layer with its own small
bounded DNS message reader. Reusing `domain` or `simple-dns` would add a
dependency tree or require `alloc` for a reader of roughly 400 lines.

### Duplication with `embedded-sec-dns-observation`

`standards/architecture.md` allows small duplication to preserve package
independence. This package contains its own bounded name reader (compression
pointer loop protection, jump limit, 255-octet limit) and record reader. If a
stable shared contract emerges, a future option is to depend on the
`embedded-sec-dns-observation` reader behind a feature, or to extract a tiny
shared `dns-wire` package. Not done now: both packages are unvalidated and their
APIs are not stable.

## Public API (sketch)

```rust,ignore
let msg = Message::parse(bytes)?;               // validates the whole message once
for q in msg.questions() { q.name; q.qtype; q.unicast_response; }
for r in msg.records() { r.name; r.rtype; r.cache_flush; r.ttl; r.data /* RData */ }

let policy = MdnsPolicy::new().with_txt_key_watchlist(&[b"serial", b"mac"]);
let mut inv: Inventory<16> = Inventory::new();
let summary = inv.observe(&msg, now_ms, &policy, |finding| { /* bounded sink */ });
inv.expire(now_ms);
for inst in inv.iter() { inst.instance_name(); inst.port(); inst.addresses(); }
```

## Input/output formats

- Input: one mDNS message (UDP payload) as `&[u8]`; caller time `now_ms: u64`.
- Output: borrowed views (`Name<'a>`, `Txt<'a>`), fixed-capacity `NameBuf<L>`
  copies in the inventory, `Finding` values passed to a caller closure.

## Invariants

- Parsing never panics and never reads out of bounds.
- A name read follows at most `MAX_POINTER_JUMPS` (16) pointers, every pointer
  must point strictly before the start of the current label run, uncompressed length ≤ 255 octets, labels ≤ 63.
- Each record's embedded names (PTR target, SRV target) must end exactly at the
  end of RDATA.
- `Message::parse` validates all sections; iterators then cannot fail.
- Inventory never exceeds `N` instances / 16 service types; overflow yields an
  `InventoryFull` finding.
- Goodbye (TTL 0) records never create entries.

## Resource limits

- No heap. `Inventory<N>` ≈ `N × ~420 B + 16 × ~90 B` (estimate, not measured).
- Work per message is linear in message length (three passes).
- Watchlist: first 32 keys considered.

## Error model

`Error` (non_exhaustive, Copy): `Truncated`, `InvalidLabelType(u8)`,
`ForwardPointer`, `TooManyPointers`, `NameTooLong`, `BadRdataLength{rtype,len}`,
`RdataNameOverrun`. Findings are not errors.

## Dependencies / features

None at runtime. Features `alloc`, `std` (reserved, no effect yet).
Dev: `proptest`.

## Licensing rationale

Independently authored from RFC 1035, RFC 6762, RFC 6763 (paraphrased, sections
cited). MIT OR Apache-2.0.

## Threat model

Adversarial packets on the local link: compression loops, deep pointer chains,
huge counts with short data, rdata length lies, oversized TXT, names with
control bytes (escaped in `Display`), floods of unique instance names (bounded
table, `InventoryFull` finding, no eviction of live entries), spoofed
conflicting SRV records (advisory finding). `Debug` of names/TXT is redacted
because instance and host names often contain personal names.

## Synthetic examples

`Printer._ipp._tcp.local` on host `printer-01.local` at `192.0.2.10:631`
(documentation addresses only), TXT `rp=ipp/print`, `serial=SYNTH-0001`.

## Acceptance cases

1. Hand-encoded PTR with compression pointer parses to the instance name.
2. Self-pointer and pointer into its own label run → `ForwardPointer`; 17-pointer backward chain → `TooManyPointers`; 16 → OK.
3. 255-octet name OK, 256 → `NameTooLong`; label byte 0x40/0x80 → `InvalidLabelType`.
4. A record with rdlength 3 → `BadRdataLength`.
5. PTR+SRV+TXT+A response creates one instance with port, target, address, TXT hash.
6. TTL 0 PTR with grace 0 removes the instance; with grace 1000 it expires 1 s later.
7. Second SRV with different port → `ConflictingSrv`.
8. Watchlisted TXT key reported once per record, case-insensitively.
9. Owner `printer.example.com` → `NameNotLocal`; `10.1.254.169.in-addr.arpa` is local.
10. Opcode ≠ 0 → finding and message ignored.
11. Table full → `InventoryFull`.
12. Random bytes never panic (proptest, fuzz).

## Validation status

NOT_RUN.
