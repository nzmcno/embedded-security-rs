# Changelog

## Unreleased

- Follow-up (followup-01): `Unparsed` is now `#[non_exhaustive]` (only the redactor builds it; tests, example and fuzz target only read its fields). Other crates can no longer build it with a struct literal and must use `..` when destructuring. Integration test added for field access, `..` destructuring and `Display`.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `Redactor` with `ethernet`, `ieee80211`, `radiotap` and `raw_ip` entry points: in-place, bounded header walking (Ethernet II + up to 2 VLAN tags, ARP, IPv4 incl. options, IPv6 + Hop-by-Hop/Fragment, TCP, UDP, 802.11 MAC headers with LLC/SNAP).
- `RedactionPolicy` (MAC zero/keep-OUI/flag bits, IPv4/IPv6 prefix masks, payload keep/zero/truncate, conservative fallback truncate/zero/drop, IPv4 header checksum recomputation, UDP-over-IPv4 checksum zeroing) and `RedactionReport`.
- Optional `pseudonymize` feature: keyed HMAC-SHA256 pseudonyms via RustCrypto `hmac` 0.12 / `sha2` 0.10, key wiped with `zeroize`.
- `ipv4_header_checksum` helper (RFC 1071).
