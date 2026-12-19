# Changelog

## Unreleased

- Follow-up (followup-01): `tests/arp.rs` (`every_truncation_of_a_frame_is_an_error`) copies the `const` frames into locals before calling `.get(..)`, so the kept borrows no longer rely on constant promotion of the autoref. Tests only.

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Dependency-free `parse_arp` / `parse_ethernet_arp` (RFC 826, Ethernet/IPv4, one 802.1Q tag).
- `ArpMonitor<N, R>` with typed findings: inconsistent mapping, MAC claiming many IPs, gratuitous ARP, RFC 5227 probe, unsolicited reply (optional), Ethernet/ARP sender mismatch, invalid sender MAC, unknown operation. Bounded `Findings<M>` output with drop counter.
- Fuzz target `parse_arp`.
