# embedded-sec-dhcp-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free validation of DHCPv4 messages (RFC 2131 / RFC 2132)
observed on a network segment the operator is authorized to monitor, plus
defensive lease-configuration findings and rogue-DHCP-server detection. The
reader validates the fixed BOOTP header and magic cookie and iterates options
across the `options`, `file` and `sname` fields with option overload. The
analysis layer reports malformed options, a missing message type, T1 ≥ T2,
T2 ≥ lease, leases outside policy, non-contiguous subnet masks, routers
outside the subnet, network/broadcast address offers, servers and DNS servers
outside caller allowlists, and — through a bounded `ServerTable` — multiple
DHCP servers on a segment and different servers answering the same
transaction. Receive-only: nothing is built or sent.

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
use core::net::Ipv4Addr;
use embedded_sec_dhcp_observation::{analyze_segment, FindingKind, Policy, ServerTable};

const AUTHORIZED: [Ipv4Addr; 1] = [Ipv4Addr::new(192, 0, 2, 1)];

let mut policy = Policy::default();
policy.allowed_servers = &AUTHORIZED;
policy.min_lease_secs = 600;

let mut table = ServerTable::<8>::new();
let report = analyze_segment::<16, 8>(&udp_payload, &policy, &mut table, now_ms);
if report.any(|k| matches!(k, FindingKind::UnexpectedServer(_))) {
    // raise an alert
}
```

Reader only:

```rust,ignore
use embedded_sec_dhcp_observation::{Limits, Message, OptionView};

let msg = Message::parse(&udp_payload, Limits::default())?;
for option in msg.options() {
    let option = option?;
    if let Ok(OptionView::LeaseTime(secs)) = option.view() { /* ... */ }
}
let summary = msg.summary()?;
```

See `examples/watch_segment.rs`.

## Resource use (estimates, not measurements)

- No heap, no recursion; views borrow the input.
- `Message`: about 16 words. `OptionSummary`: about 20 words.
- `Report<N>`: about `N × 20` bytes plus a few words.
- `ServerTable<S>`: about `S × 48` bytes.
- Work: options ≤ `max_options` (default 255) and ≤ message length;
  server table operations are O(S).

## Limitations and unsupported cases

- DHCPv4 only; no DHCPv6. Plain BOOTP without the RFC 1497 magic cookie is
  rejected as `BadMagicCookie`.
- RFC 3396 long-option concatenation is not performed; duplicates are
  reported and the first instance is used.
- Relay agent information (option 82) and other options are `Unknown`.
- Server-side checks apply to OFFER/ACK/NAK; lease/addressing/DNS checks to
  OFFER/ACK only.
- The server table remembers only the latest transaction id per server, so
  conflict detection is approximate; spoofed server identifiers can evade or
  trigger it. Redundant (failover) DHCP servers legitimately produce
  `MultipleServers`/`ConflictingServersForTransaction`; list them in
  `allowed_servers` and interpret accordingly.
- Client hardware addresses and client identifiers are personal data;
  `Debug` redacts them, but exported findings contain IP addresses.

## Reused crates vs. new code

All code is new, independently written from RFC 951, 1542, 2131, 2132, 3021
and 3396. Existing crates (`dhcproto`, `edge-dhcp`, `smoltcp`, `dhcparse`,
`littlecore-dhcp`) were evaluated; see `docs/design.md` and
`../../specifications/dhcp-observation.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
