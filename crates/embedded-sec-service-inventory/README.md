# embedded-sec-service-inventory

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

A bounded, `no_std`, allocation-free inventory of network service metadata
reported by the operator's own, explicitly authorized tooling: address
(IPv4/IPv6), transport, port, reported state, protocol label,
banner/product/version, TLS flag, first/last seen and source. Every record
carries a mandatory authorization (engagement/scope) reference; observations
without one cannot be constructed (`Error::MissingAuthorization`), and an
inventory can be pinned to one engagement. The crate **never probes,
connects or scans** — it records, merges, queries, diffs and exports.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no allocating API yet |
| `std` | no | implies `alloc` |
| `serde` | no | hand-written `serde::Serialize` for keys, records and value types (no derive macro, `default-features = false`); no `Deserialize`. `ServiceRecord`/`ServiceKey` serialize **raw** (full address, full banner bytes); wrap in `RedactedRecord::new(&rec, opts)` / `RedactedRecord::preset(&rec)` for prefix-truncated addresses and length-only banners |

## Example

```rust,ignore
use core::net::{IpAddr, Ipv4Addr};
use embedded_sec_service_inventory::*;

let auth = AuthorizationRef::new("ENG-2026-001")?;
let key = ServiceKey::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), Transport::Tcp, 22)?;
let mut inv: Inventory<32> = Inventory::with_scope(auth);
inv.observe(
    &Observation::new(key, PortState::Open, auth, 1_000, SourceId(1))
        .with_protocol(ProtocolLabel::new("ssh")?)
        .with_banner(b"SSH-2.0-Synthetic_1.0"),
)?;
// Later snapshot comparison
let mut changes = [DiffEntry { key, kind: DiffKind::Added }; 16];
let summary = diff(&yesterday, &inv, &mut changes);
// Redacted JSON Lines (IPv4 /24, IPv6 /48, banners omitted)
write_jsonl(&mut sink, &inv, &ExportOptions::redacted())?;
```

See `examples/record_and_export.rs`.

### Merge semantics

| Situation | Outcome |
|---|---|
| new key | `Inserted` (fails with `CapacityExhausted` when full; nothing evicted) |
| `observed_at >= last_seen`, fields differ | `Updated(ChangeSet)`; `change_count += 1` (saturating) |
| `observed_at >= last_seen`, nothing differs | `Refreshed` (`last_seen`, source updated) |
| `observed_at < last_seen` | `Stale`: fields untouched, `first_seen` may move earlier |

Optional fields that an observation does not carry (`None`) never erase
recorded values.

### JSON Lines format

One object per record, fixed key order: `addr, transport, port, state,
protocol, tls, product, version, banner, banner_truncated, first_seen,
last_seen, source, authorization, changes`. Absent values are `null`. Strings
escape `"` and `\`, use `\n` `\r` `\t`, and write every other byte outside
0x20..=0x7E as `\u00XX` (byte-preserving; no UTF-8 decoding), so output is
always single-line ASCII. Address redaction writes CIDR form
(`192.0.2.0/24`, `2001:db8::/48`).

## Resource use (estimates, not measurements)

- Per record slot roughly 220–240 bytes (key ≈ 20 B, protocol label 17 B,
  banner 66 B, product 34 B, version 18 B, authorization 33 B, times and
  counters ≈ 24 B, `Option` tags and padding). `Inventory<64>` ≈ 14–15 KiB:
  place it in a `static` on small targets.
- `observe`: O(log N) binary search + O(N) shift on insert. `diff`: O(A + B).
  Export: O(N × record size), no buffering.
- No heap, no recursion, no clocks.

## Limitations and unsupported cases

- No deserialization or persistence format other than JSON Lines output.
- No eviction policy; callers remove or expire (`remove_not_seen_since`).
- Banner/product/version are truncated (64/32/16 bytes); only banner
  truncation is exported explicitly (`banner_truncated`).
- Authorization references are opaque labels `[A-Za-z0-9._:/+-]{1,32}`; the
  crate cannot verify that a reference corresponds to a real authorization.
  For target/time/budget scope enforcement see `embedded-sec-scope-policy`.
- Diff ignores timestamps, sources and counters.

## Reused crates vs. new code

- Reused: `core::net::IpAddr` (Rust ≥ 1.77) and its RFC 5952 IPv6 formatting.
- Optional: `serde` (Serialize only).
- New: bounded labels, merge/diff logic, escaping, redaction, export.

## License

Licensed under either of MIT or Apache-2.0 at your option.
