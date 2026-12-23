# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, paraphrased, not copied; checked 2026-12-19):

- SB-Projects, "NEC Protocol", https://www.sbprojects.net/knowledge/ir/nec.php
- SB-Projects, "Philips RC-5 Protocol", https://www.sbprojects.net/knowledge/ir/rc5.php
- SB-Projects, "Sony SIRC Protocol", https://www.sbprojects.net/knowledge/ir/sirc.php

Crates reviewed but not used: `infrared` 0.14.2 (MIT OR Apache-2.0; no code copied), `irp`
0.3.4 (MIT; host-only), `infrared-rs` (GPL-2.0-only; not consulted beyond its metadata).
