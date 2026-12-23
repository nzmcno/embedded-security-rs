# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz (separate crate in `fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No third-party code is copied into this package; no
ntpd, chrony, ntpd-rs or sntpc source was consulted for the implementation.

Specifications consulted (cited, not copied):

- RFC 5905 §6 (time formats, eras), §7.3 (header), §7.4 (Kiss-o'-Death),
  §7.5 (extension fields, MAC), §8 (on-wire protocol, offset/delay, bogus test).
- RFC 7822 (extension field length rules and MAC disambiguation).
- RFC 8915 §5.7 (`NTSN` kiss code).
- RFC 9327 (mode 6 control messages); RFC 1305 Appendix B (control opcodes).
- CVE-2013-5211 public advisories (mode 7 `MON_GETLIST`/`MON_GETLIST_1`).
- RFC 5737 (documentation addresses used in fixtures).
