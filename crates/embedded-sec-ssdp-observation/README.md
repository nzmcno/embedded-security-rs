# embedded-sec-ssdp-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Parses and validates SSDP discovery datagrams (UPnP Device Architecture 2.0,
clause 1: `NOTIFY * HTTP/1.1` with `ssdp:alive`/`ssdp:byebye`/`ssdp:update`,
`M-SEARCH * HTTP/1.1`, and `HTTP/1.1 200 OK` search responses) that an
authorized passive sensor or an offline fixture **supplies**. It reports typed
findings (missing mandatory headers per message type, `MAN` and `MX` problems,
`max-age` outside policy, malformed `USN`, duplicate headers, `LOCATION` that
is invalid, too long, or an IPv4 literal outside private/loopback/link-local
ranges) and keeps a bounded device inventory keyed by `USN` with `max-age`
expiry and `ssdp:byebye` removal. It never sends searches, never answers, and
never fetches `LOCATION` URLs.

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
use embedded_sec_ssdp_observation::{validate, DeviceInventory, ParseLimits, SsdpMessage, SsdpPolicy};

let msg: SsdpMessage<'_, 32> = SsdpMessage::parse(datagram, &ParseLimits::new())?;
let report = validate(&msg, &SsdpPolicy::new(), |finding| {
    // finding.kind.code(), finding.severity()
});
let mut devices: DeviceInventory<16> = DeviceInventory::new();
devices.observe(&msg, now_ms);
devices.expire(now_ms);
```

Field helpers are public in `embedded_sec_ssdp_observation::fields`
(`parse_max_age`, `parse_usn`, `parse_location`, `classify_ipv4`, ...).
See `examples/observe.rs`.

## Resource use (estimates, not measurements)

- `SsdpMessage<'a, H>`: `H` header slots of two slices (≈ 16 B each on 32-bit
  targets) plus ~40 B. `H = 32` ≈ 0.6 KB of stack.
- `DeviceInventory<N>`: ≈ `N × 480 B` (USN 128 B, LOCATION 160 B, SERVER 64 B,
  NT/ST 96 B, counters). `N = 16` ≈ 7.7 KB; prefer `static` storage.
- Work: linear in datagram length for parsing; validation is
  `O(18 × headers)`; inventory operations `O(N)`.

## Limitations and unsupported cases

- Receive-only; no M-SEARCH generation, no GENA, no description fetch.
- `LOCATION` IPv6 literals are recognised but their range is not classified;
  zone identifiers are rejected as invalid. Hostnames are reported as
  `LocationHostname` (not resolved).
- Obsolete line folding is rejected; header values are bytes (no charset).
- Inventory keys are exact `USN` bytes (case-sensitive). A device announces
  several USNs and therefore occupies several entries.
- `ssdp:byebye` is honoured as-is; a spoofed byebye removes an entry.
- `CONFIGID` upper bound (2^24 − 1) matches UDA 2.0 §1.2.2 (checked by an
  independent reviewer against the 2020-04-17 OCF PDF); larger 31-bit values
  are reserved, so they are reported as `ConfigIdInvalid`.
- UDA 2.0 §1.3.2 marks `CPFN.UPNP.ORG` as required in multicast `M-SEARCH`;
  its absence is reported only with `SsdpPolicy::with_require_uda20_cpfn(true)`
  (default off, because UDA 1.0/1.1 control points never send it). Unicast
  `M-SEARCH` is not checked for it.

## Reused crates vs. new code

No runtime dependencies. Evaluated and not used: `cotton-ssdp` (SSDP engine,
CC0-1.0), `ssdp-client`, `ssdp`, `httparse` (generic HTTP parser without line
limits or SSDP semantics). See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
