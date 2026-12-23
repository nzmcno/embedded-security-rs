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

Also read by reviewer-67, for facts: U-Boot `boot/image-fit.c`, `boot/bootm.c`, `boot/image-sig.c`,
`drivers/core/of_access.c` (GPL-2.0+); Linux `drivers/md/dm-verity-target.c`, `drivers/md/dm-init.c`, `init/do_mounts.c`,
all at v7.3 (GPL-2.0); the manual page systemd-veritysetup-generator(8) (LGPL-2.1-or-later).

Read by agent-77, for facts: the Linux kernel documentation v7.4.0 (GPL-2.0), pages admin-guide/kernel-parameters, sysrq,
sysctl/kernel and sysctl/fs, and kernel-parameters also of v5.10, v6.1, v6.12, v6.18 and v7.0. No C source was opened for this change. The code for `sysctl.*=` and for numbers was
written for this change and is the same in `embedded-sec-uboot-env-audit`.

Read by reviewer-77, for facts: the kernel documentation of v5.10, v6.12, v7.0 and v7.4; Linux `init/main.c`,
`init/do_mounts.c`, `lib/cmdline.c`, `arch/x86/kernel/alternative.c` and `security/apparmor/lsm.c` (GPL-2.0); systemd v257 `proc-cmdline.c`
(LGPL-2.1-or-later); `dracut-lib.sh` of dracut and `init` of initramfs-tools 0.140 (both GPL-2.0-or-later).

Read by agent-84, for facts, no C source: Linux documentation (GPL-2.0), kernel-parameters of v5.10, v5.15, v6.1, v6.6, v6.12,
v6.18, v7.0 and v7.4; in some of these versions also device-mapper/verity, module-signing, LSM/apparmor, LSM/LoadPin, LSM/ipe,
printk-formats, mm/slub, admin-guide/mm/slab, kgdb, kasan, netconsole, debugging-via-ohci1394, x86 boot-options and iommu,
keys/trusted-encrypted, core-api/kernel-api, the ABI notes on checkreqprot, and hw-vuln pages (multihit, spectre, vmscape,
indirect-target-selection, srso, attack_vector_controls); Kconfig help texts of security, hardening, init, kernel/module,
drivers/md, drivers/iommu, KASAN and powerpc debugging. The AppArmor wiki, pages AppArmorInterfaces and Kernel_interfaces
(license not checked, nothing copied).

Read by reviewer-83, for facts, no C source: most of the same documents, and of Linux (GPL-2.0) driver-api/vfio,
core-api/protection-keys and the Kconfig help texts of arch/x86, mm, fs/proc, drivers/firmware/efi and drivers/iommu/arm.

Because the author read GPL sources, reviewer-67 compared `src/control.rs`, `src/key.rs`, `src/linux.rs`, `src/memory.rs`
and `src/kernel.rs` with them on 2026-12-23. No wording, comment or table was taken over. The splitting of
arguments went through the text in the same steps as Linux, so it was written anew from the rules. See
`reports/reviewer-67.md` in the repository.

Source code of other crates was read only to decide about reuse; nothing was taken: `dtoolkit` 0.6.0, `device_tree_blob`
0.2.0, `hfdt-rs` 0.1.0, `moa_fdt` 0.8.0, `kawal` 0.3.0 (Apache-2.0), and in a few places `lfdt` 0.1.0 (MPL-2.0) and `bitvex`
0.3.1 (SSPL-1.0). The specification has the full list with licenses.
