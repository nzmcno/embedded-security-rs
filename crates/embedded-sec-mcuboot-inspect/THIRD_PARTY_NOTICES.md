# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23, checked by the project: 1.12.0, both texts included |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23, checked by the project: 0.4.13, no NCSA text file included |

No runtime dependencies.

Sources consulted on 2026-12-23 (cited, not copied; facts paraphrased):

- MCUboot, Apache-2.0, https://github.com/mcu-tools/mcuboot : sources in `boot/bootutil`, `scripts/imgtool`,
  `docs`, and the Zephyr `Kconfig`, at tag v2.5.0. Parts of `boot/bootutil` also at v1.0.0 to v2.4.0.
- NIST SP 800-57 part 1 rev. 5, https://doi.org/10.6028/NIST.SP.800-57pt1r5 , tables 2 and 4, and the
  initial public draft of NIST IR 8547, https://doi.org/10.6028/NIST.IR.8547.ipd , table 2.

Crates read only to assess the gap (no code used): `mcuboot-meta` 0.1.5, `mcumgr-toolkit` 0.21.1,
`pamoja-update` 0.2.1.

No GPL material was consulted.
