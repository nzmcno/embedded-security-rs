# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23 by the coordinator for 1.12.0 (both texts included) |
| libfuzzer-sys | fuzz harness only (`fuzz/`, separate package) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23 by the coordinator for 0.4.13 (no NCSA text file) |

No runtime dependencies. No third-party code is copied into this package. `src/mac.rs` is duplicated from
`embedded-sec-ndp-observation` in this repository, with changed comments.

Specifications consulted (cited, not copied):

- IEEE 802.1 public contribution, "merged BPDU encoding", P802.1aq/D1.5++, May 2009, clause 14:
  https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-bpdu-encoding-0509.pdf (unapproved draft text)
- IEEE 802.1 public contribution, "merged spanning tree protocols", P802.1aq/D1.5++, May 2009, clause 13:
  https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-spanning-tree-protocols-0509.pdf (unapproved draft text)
- UNH-IOL test suites for RSTP and MSTP (what they say about IEEE 802.1D-2004 and 802.1Q-2011):
  https://www.iol.unh.edu/sites/default/files/testsuites/bfc/rstp_D.op.test.suite.pdf and
  https://www.iol.unh.edu/sites/default/files/testsuites/bfc/MSTP_conformance.pdf
- RFC 4188 and RFC 4318 (bridge and RSTP management objects)
- Cisco documents 24063, 24062 and 19120:
  https://www.cisco.com/c/en/us/support/docs/lan-switching/spanning-tree-protocol/24063-pvid-inconsistency-24063.html
- Extreme Networks SLX-OS pages on PVST+ BPDU headers:
  https://documentation.extremenetworks.com/slxos/SW/20xx/l2config/GUID-CE19D925-047C-4E22-96F5-37BF2A8671F5.shtml

The published IEEE standards were not available to the author. No GPL source was opened (Wireshark, tcpdump forks, Linux
bridge, mstpd, Yersinia, Oryx). Part of `packet-dissector-stp` 0.6.3 (MIT OR Apache-2.0) was read for the comparison in
the specification; no code was taken from it.
