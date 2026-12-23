# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: 1.12.0, both texts included (checked earlier in this repository) |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: 0.4.13, no NCSA text file (checked earlier in this repository) |

No runtime dependencies.

## Read on 2026-12-23

Facts were taken from these sources. No code, comment or documentation text was copied or closely paraphrased.
Names of nodes, properties, algorithms and configuration options are interface facts.

| Source | License | Used for |
|---|---|---|
| Devicetree Specification, chapters 2 and 5, https://github.com/devicetree-org/devicetree-specification | Apache-2.0 | Binary format, order of properties and nodes, name lengths |
| Flat Image Tree Specification, main branch at `768a54b3a882`, https://github.com/open-source-firmware/flat-image-tree | LICENSE file Apache-2.0; the chapter files say GPL-2.0+ | FIT nodes and properties, algorithm names, what a signature covers |
| libfdt from https://github.com/dgibson/dtc: `fdt.c`, `fdt_ro.c`, `fdt_check.c` | GPL-2.0-or-later OR BSD-2-Clause, read under BSD-2-Clause | Lookup rules, header checks |
| U-Boot, https://source.denx.de/u-boot/u-boot : `boot/image-fit-sig.c`, `boot/image-fit.c`, `boot/image-sig.c`, `boot/Kconfig`, `tools/image-host.c`, `lib/rsa/rsa-verify.c`, `lib/rsa/rsa-sign.c`, `lib/ecdsa/ecdsa-verify.c`, `common/spl/spl_fit.c`, `common/hash.c`, `include/image.h`, `doc/usage/fit/signature.rst`; some of them at several tags from v2025.10 to v2027.01-rc5, the documentation also at v2025.01 | GPL-2.0+ | Behaviour of the consumer |
| NVD entries CVE-2021-27097, CVE-2021-27138, CVE-2026-46728 | public | Affected versions, commits |
| NIST SP 800-131A Rev. 2, sections 3 and 9 | public | RSA key length, SHA-1 in signatures |
| RFC 6151, section 2 | IETF Trust | MD5 |

Because the author read GPL sources, reviewer-54 compared `src/` with `boot/image-fit-sig.c` and `boot/image-fit.c`
on 2026-12-23 and found no translated code; see the report in `../../reports/reviewer-54.md`. For the review these U-Boot
files were read as well, for facts only: `boot/bootm.c`, `tools/fit_check_sign.c`, `lib/rsa/rsa-mod-exp.c`.

Source code of other crates was read only to decide about reuse; nothing was taken: `dtoolkit` 0.6.0 (Apache-2.0
OR MIT), `fdt-rs` 0.4.5 (MIT), `dtb-walker` 0.2.0-alpha.3 (MIT), `hermit-dtb` 0.1.1 and `fdt-raw` 0.3.0 (MIT OR
Apache-2.0). Of `deforest` 0.3.2 (MIT) only the manifest and readme were read, of `device_tree_blob` 0.2.0 and
`fitimage` 0.1.7 only the published description.
