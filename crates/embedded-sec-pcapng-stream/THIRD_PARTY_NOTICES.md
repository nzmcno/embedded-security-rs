# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19 (local registry copy proptest-1.12.0 Cargo.toml) |
| libfuzzer-sys | fuzz crate only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-19 (crates.io metadata for 0.4.11–0.4.13; license files not inspected) |

The library itself has no runtime dependencies.

Specifications consulted (cited, not copied):

- IETF Internet-Draft draft-ietf-opsawg-pcapng-06, "PCAP Now Generic (pcapng) Capture File Format", 19 September 2026, https://www.ietf.org/archive/id/draft-ietf-opsawg-pcapng-06.txt — sections 3.1–3.6, 4.1–4.8, 10.1 paraphrased. Internet-Drafts are subject to the IETF Trust Legal Provisions; no text was reproduced.

Crates evaluated but not used (no code copied): pcap-parser 0.17.0 (MIT/Apache-2.0), pcap-file 3.0.0 (MIT), pcapng 1.0.0 (MIT), pcapng-writer 0.1.0 (MIT), pcarp 2.0.0, pcapng-lib 0.1.1 (MIT).

Synthetic fixture values: IPv4 192.0.2.1 (RFC 5737 documentation range), locally administered MAC 02:00:00:00:00:01/02, Private Enterprise Number 32473 (RFC 5612 documentation PEN), EtherType 0x88B5 (IEEE local experimental).
