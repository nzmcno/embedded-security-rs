# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23, earlier in this repository |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23, earlier in this repository |

No runtime dependencies.

## Adapted from this repository

Same project, same license (MIT OR Apache-2.0):

- `src/tree.rs`, `src/text.rs`, `src/error.rs`, the algorithm rules in `src/key.rs` and `tests/common/mod.rs` from
  `embedded-sec-fit-image-inspect`.
- The table and the name rules in `src/kernel.rs` from `embedded-sec-uboot-env-audit`.

## Read on 2026-12-23

Facts were taken from these sources. No code, comment or documentation text was copied or closely paraphrased. Names of
nodes, properties, parameters and configuration options are interface facts.

| Source | License | Used for |
|---|---|---|
| Devicetree Specification, chapters 2, 3 and 5, https://github.com/devicetree-org/devicetree-specification | Apache-2.0 | Format, `status` values, `/chosen`, `/reserved-memory` |
| libfdt from https://github.com/dgibson/dtc: `fdt.c`, `fdt_ro.c`, `fdt_check.c` | GPL-2.0-or-later OR BSD-2-Clause, read under BSD-2-Clause | Header checks, lookup rules |
| `chosen.yaml` of https://github.com/devicetree-org/dt-schema | GPL-2.0-only OR BSD-2-Clause, read under BSD-2-Clause | Properties of `/chosen` |
| U-Boot, https://source.denx.de/u-boot/u-boot : `boot/image-fit-sig.c`, `boot/image-pre-load.c`, `boot/fdt_support.c`, `boot/Kconfig`, `common/autoboot.c`, `common/cli.c`, `common/main.c`, `common/board_r.c`, `common/console.c`, `common/spl/spl_fit.c`, `drivers/core/ofnode.c`, `lib/fdtdec.c`, `lib/rsa/rsa-verify.c`, `lib/rsa/rsa-mod-exp.c`, `lib/ecdsa/ecdsa-verify.c`, `include/image.h`, documentation of the control tree, `/config`, FIT signatures and UEFI; v2026.10, some also at v2025.10 and v2027.01-rc5 | GPL-2.0+ | Behaviour of the consumer |
| Linux, https://git.kernel.org : `drivers/of/fdt.c`, `drivers/of/base.c`, `drivers/of/of_reserved_mem.c`, `lib/cmdline.c`, `lib/ctype.c`, `kernel/params.c`, `kernel/printk/printk.c`, `init/main.c`, `drivers/char/random.c`, `arch/arm64/kernel/pi/kaslr_early.c`; v7.3 or the master branch of the day | GPL-2.0 | Behaviour of the consumer |
| Linux bindings: `arm,coresight-cpu-debug`, `arm,dcc`, `arm,embedded-trace-extension`, `arm,trace-buffer-extension`, `arm,scmi`, `psci`, `linaro,optee-tz`, `qcom,scm`, `serial` | GPL-2.0-only or dual with BSD-2-Clause, depending on the file | Names in `compatible` |

Because the author read GPL sources, an independent reviewer should compare `src/control.rs`, `src/linux.rs`,
`src/memory.rs` and the splitting of arguments in `src/kernel.rs` with them. That has not happened yet.

Source code of other crates was read only to decide about reuse; nothing was taken: `dtoolkit` 0.6.0, `device_tree_blob`
0.2.0, `hfdt-rs` 0.1.0, `moa_fdt` 0.8.0, `kawal` 0.3.0 (Apache-2.0), and in a few places `lfdt` 0.1.0 (MPL-2.0) and `bitvex`
0.3.1 (SSPL-1.0). The specification has the full list with licenses.
