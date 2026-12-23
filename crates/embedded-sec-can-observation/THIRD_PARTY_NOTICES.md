# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| embedded-can | optional (feature `embedded-can`) | `0.4` | MIT OR Apache-2.0 | https://github.com/rust-embedded/embedded-hal (tag `embedded-can-v0.4.1`) | 2026-12-19, Cargo.toml at tag `embedded-can-v0.4.1`; crates.io API: 0.4.0/0.4.1 declare no `rust-version` |
| nb | transitive via embedded-can | `1` | MIT OR Apache-2.0 | https://crates.io/crates/nb | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.1.0 read on docs.rs; `rust-version` 1.60 (1.1.0), none (1.0.0) |
| proptest | dev-dependency (host tests only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |

Specifications and literature consulted (cited, not copied):

- ISO 11898-1:2015, *Road vehicles — Controller area network (CAN) — Part 1: Data link layer
  and physical signalling*: frame formats, DLC coding, fault confinement thresholds. This is a
  restricted standard: only clause concepts are paraphrased.
- Robert Bosch GmbH, *CAN Specification 2.0* (1991) and *CAN with Flexible Data-Rate
  Specification 1.0* (2012).
- R. I. Davis, A. Burns, R. J. Bril, J. J. Lukkien, "Controller Area Network (CAN)
  schedulability analysis: Refuted, revisited and revised", *Real-Time Systems* 35(3), 2007:
  worst-case frame length formula.
- Fowler–Noll–Vo hash (FNV-1a, 32-bit) parameters, public domain (http://www.isthe.com/chongo/tech/comp/fnv/).
