# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- IEEE 802.15.4 MHR parser (2003/2006 PAN ID rules, 2015 Table 7-2, sequence number suppression, header IE length skipping, auxiliary security header metadata, CRC-16/KERMIT FCS).
- Beacon superframe / Zigbee beacon payload, Zigbee NWK header + NWK auxiliary header, APS header parsers.
- `Analyzer<N>` with bounded MAC/NWK frame counter tables and typed findings.
- Optional `ieee802154-bridge` differential cross-check.
