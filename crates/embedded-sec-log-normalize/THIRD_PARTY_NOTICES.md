# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy); it declares `rust-version` 1.88, which affects host tests only |
| libfuzzer-sys | fuzz (separate package) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications and algorithms consulted (cited, not copied):

- RFC 5424 The Syslog Protocol (§6 ABNF, §6.2.1 PRI tables, §6.2.3 TIMESTAMP, §6.3.3 PARAM-VALUE escapes, §6.4 MSG/BOM, §6.5 examples used as test vectors).
- RFC 3164 The BSD syslog Protocol (§4.1, informational).
- RFC 3339 Date and Time on the Internet (§5.6).
- RFC 8259 JSON (§7 string escaping).
- Espressif ESP-IDF Programming Guide, Logging library, "Log Format" (https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/system/log.html, checked 2026-12-19).
- Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms", `days_from_civil` (http://howardhinnant.github.io/date_algorithms.html), placed in the public domain by its author; re-expressed in Rust.
