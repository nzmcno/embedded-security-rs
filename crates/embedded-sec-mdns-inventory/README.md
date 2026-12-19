# embedded-sec-mdns-inventory

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Interprets multicast DNS (RFC 6762) and DNS-SD (RFC 6763) messages that an
authorized, passive sensor or an offline fixture **supplies**, and keeps a
bounded, heap-free inventory of announced service instances: instance name,
service type, SRV target/port, addresses, a TXT change hash and watchlisted TXT
keys, first/last seen and TTL expiry using caller time. Goodbye records
(TTL 0) remove entries after the RFC 6762 §10.1 one-second grace period
(configurable). It produces typed findings for non-zero opcode/rcode,
oversized messages/records, names outside the mDNS link-local scopes, malformed
TXT data, caller-watchlisted TXT keys and conflicting SRV data. It never sends,
probes or answers anything.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API yet |
| `std` | no | Reserved; implies `alloc` |

## Example

```rust,ignore
use embedded_sec_mdns_inventory::{Inventory, MdnsPolicy, Message};

let watch: &[&[u8]] = &[&b"serial"[..], &b"mac"[..]];
let policy = MdnsPolicy::new().with_txt_key_watchlist(watch);
let mut inventory: Inventory<16> = Inventory::new();

let msg = Message::parse(datagram)?;            // whole message validated once
inventory.observe(&msg, now_ms, &policy, |finding| {
    // finding.kind.code(), finding.severity(), finding.location
});
inventory.expire(now_ms);
for inst in inventory.iter() {
    // Display prints escaped names; Debug is redacted.
    let _ = (inst.instance_name(), inst.port(), inst.addresses());
}
```

See `examples/inventory.rs` for a byte-annotated datagram with compression.

## Resource use (estimates, not measurements)

- `Inventory<N>`: about `N × 420 B` (three fixed name buffers of 128/64/96 B,
  four addresses, counters) plus `16 × ~90 B` for enumerated service types.
  `Inventory<16>` ≈ 8 KB. Place large inventories in `static` storage rather than
  on a small task stack.
- `Message` and record views: a few machine words; no heap.
- Work: linear in message length; `observe` walks the records twice after
  `Message::parse` validated them once; table operations are O(N) per record.

## Limitations and unsupported cases

- Receive-only. No querying, probing, announcing, conflict resolution or
  known-answer suppression.
- Only responses (QR = 1) update the inventory; known answers in queries are
  checked for findings but not stored.
- Addresses do not have their own TTL; they live as long as the instance (or
  until an address goodbye or SRV target change).
- Names longer than the fixed buffers are not stored (`NameExceedsCapacity`).
- Only the first 32 watchlist keys are used. The crate does not decide which
  TXT keys are sensitive.
- `eq_dotted`/`get_dotted` do not interpret escapes; labels containing `.` can
  only be compared via `Name`/`NameBuf` methods.
- Spoofed goodbye packets are honoured (as RFC 6762 requires); a local attacker
  can remove entries. `ConflictingSrv` is advisory.
- NSEC, EDNS(0) and DNSSEC records are kept as raw `RData::Other`.

## Reused crates vs. new code

No runtime dependencies. Evaluated and not used: `mdns-sd`, `mdns-proto`,
`edge-mdns`, `simple-dns`, `domain` (see `docs/design.md`). The bounded name
reader deliberately duplicates a small part of `embedded-sec-dns-observation`
to keep this package independent.

## License

Licensed under either of MIT or Apache-2.0 at your option.
