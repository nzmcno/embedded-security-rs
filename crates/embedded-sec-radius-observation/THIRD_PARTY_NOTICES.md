# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23, recorded by earlier packages of this repository for 1.12.0; not read again |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23, recorded by earlier packages of this repository for 0.4.13; not read again |

No runtime dependencies. No code was copied from any dependency, crate or tool.

Publications consulted for facts, not copied:

- RFC 2548, 2865, 2866, 2868, 2869, 3579, 5080, 5090, 5176, 5904, 5997, 6613, 6614, 6929, 7360, 7542, 7930, 8044,
  9765.
- Internet-Drafts: draft-ietf-radext-deprecating-radius-10, draft-ietf-radext-radiusdtls-bis-18.
- IANA, "RADIUS Types", last updated 2026-10-09.
- "RADIUS/UDP Considered Harmful" (Blast-RADIUS), https://www.blastradius.fail; NVD entry of CVE-2024-3596;
  CERT/CC VU#456537.

The byte values in `tests/rfc_packets.rs` and the extended attributes in `tests/attributes.rs` are example packets from
RFC 2865 section 7, RFC 5997 section 6 and RFC 6929 section 9, used as test vectors. All other fixtures are synthetic.

Software read for behaviour, not copied: hostapd `src/radius/radius.c`, `radius.h` and `radius_client.c` (BSD licence);
parts of the published sources of the crates compared in the specification.

FreeRADIUS and Wireshark (GPL-2.0) were not opened.
