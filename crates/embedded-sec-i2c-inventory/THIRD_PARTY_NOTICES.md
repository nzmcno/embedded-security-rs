# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| embedded-hal | optional (`embedded-hal` feature) | 1.0 | MIT OR Apache-2.0 | https://github.com/rust-embedded/embedded-hal (tag `embedded-hal-v1.0.0`) | 2026-12-19 (`embedded-hal/Cargo.toml` at the tag: `license = "MIT OR Apache-2.0"`, `rust-version = "1.60"`) |
| embedded-hal-mock | dev-dependency, `default-features = false`, `features = ["eh1"]` | 0.11 | MIT OR Apache-2.0 | https://github.com/dbrgn/embedded-hal-mock (tag `v0.11.1`) | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 0.11.1 read on docs.rs |
| proptest | dev-dependency | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |

Transitive (dev, via `embedded-hal-mock` `eh1`): `embedded-hal-nb` 1.0 (MIT OR
Apache-2.0, per crates.io metadata; license file not inspected — UNVERIFIED).

No code was copied from any dependency or tool. Linux `i2c-tools`/`i2cdetect`
(GPL) was not consulted.

Specifications consulted (cited, not copied):

- NXP UM10204 "I2C-bus specification and user manual", Rev. 7.0, 2021-10-01,
  §3.1.12 "Reserved addresses" (paraphrased address classes only),
  https://www.nxp.com/docs/en/user-guide/UM10204.pdf.
