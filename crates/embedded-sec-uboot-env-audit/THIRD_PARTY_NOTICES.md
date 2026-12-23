# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23 for 1.12.0 (both texts included), as recorded in tasks/AGENT_BRIEF.md |
| libfuzzer-sys | fuzz only (`fuzz/`) | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23 for 0.4.13 (no NCSA text file included), as recorded in tasks/AGENT_BRIEF.md |

No runtime dependencies.

## Sources consulted (2026-12-23)

No code, comment or text was copied. Names of variables, commands and parameters are interface facts. **The
author opened no C source file of U-Boot or libubootenv.** Some facts come from web search summaries, which can
themselves rest on that source; the specification marks them as not confirmed.

U-Boot (GPL-2.0), documentation only:

- https://docs.u-boot.org : usage/environment, usage/cmdline, develop/environment, develop/bootstd/index,
  usage/cmd (env, source, bootm, bootd, bootflow, bootz, booti, bootefi and the command index),
  usage/fit/signature, usage/fit/verified-boot
- From the source tree: README, doc/README.autoboot, doc/README.silent, doc/README.update,
  doc/usage/netconsole.rst, printenv.rst, bootmenu.rst, pxe.rst, doc/develop/distro.rst,
  bootstd/overview.rst, tools/env/README, tools/env/fw_env.config, Licenses/README, and the help texts in
  env/Kconfig, boot/Kconfig, common/Kconfig, cmd/Kconfig
- DENX "DULG" manual, pages UBootEnvVariables and UBootCommandLineInterface (archived copy of 2020)

U-Boot v2025.10 source (GPL-2.0), read by reviewer-58 for facts only, nothing copied: `lib/hashtable.c`,
`lib/strto.c`, `env/common.c`, `env/flash.c`, `common/cli_hush.c`, `common/cli_simple.c`, `common/cli.c`,
`common/command.c`, `common/autoboot.c`, `common/main.c`, `cmd/nvedit.c`, `cmd/bootm.c`, `cmd/bootmenu.c`,
`cmd/usb.c`, `cmd/blk_common.c`, `boot/bootm.c`, `boot/image-fit.c`, `boot/image-fdt.c`, `boot/pxe_utils.c`,
`drivers/fastboot/fb_common.c`, `tools/env/fw_env.c`; and `common/image.c` of v2010.12 and v2012.10.

Other projects:

- libubootenv README.md and docs/fw_env_config.md (LGPL-2.1), documentation only
- snapd package documentation: https://pkg.go.dev/github.com/snapcore/snapd/bootloader/ubootenv
- Linux kernel documentation (GPL-2.0): admin-guide/kernel-parameters, device-mapper/dm-init; read again by agent-74
  in v7.0 with admin-guide/serial-console and device-mapper/verity. No C source of Linux was opened. agent-74 also
  compared the splitter in `src/shell.rs` with what is known of `next_arg` in the kernel: it does not follow its
  steps, so it was not rewritten. agent-77 read v7.4.0 of admin-guide/kernel-parameters, sysrq, sysctl/kernel and
  sysctl/fs, kernel-parameters also of v5.10, v6.1, v6.12, v6.18 and v7.0, and no C source
- Manual pages: systemd kernel-command-line(7), systemd-veritysetup-generator(8), dracut.cmdline(7), Debian initramfs-tools(7)
- Read by reviewer-77, for facts: the kernel documentation of v5.10, v6.12, v7.0 and v7.4; Linux `init/main.c`,
  `init/do_mounts.c`, `lib/cmdline.c`, `arch/x86/kernel/alternative.c` and `security/apparmor/lsm.c` (GPL-2.0); systemd v257 `proc-cmdline.c`
  (LGPL-2.1-or-later); `dracut-lib.sh` of dracut and `init` of initramfs-tools 0.140 (both GPL-2.0-or-later)
- Read by agent-84, for facts, no C source: Linux documentation (GPL-2.0), kernel-parameters of v5.10, v5.15, v6.1, v6.6,
  v6.12, v6.18, v7.0 and v7.4; in some of these versions also device-mapper/verity, module-signing, LSM/apparmor, LSM/LoadPin,
  LSM/ipe, printk-formats, mm/slub, admin-guide/mm/slab, kgdb, kasan, netconsole, debugging-via-ohci1394, x86 boot-options and
  iommu, keys/trusted-encrypted, core-api/kernel-api, the ABI notes on checkreqprot, and hw-vuln pages (multihit, spectre,
  vmscape, indirect-target-selection, srso, attack_vector_controls); Kconfig help texts of security, hardening, init,
  kernel/module, drivers/md, drivers/iommu, KASAN and powerpc debugging. The AppArmor wiki, pages AppArmorInterfaces and
  Kernel_interfaces (license not checked, nothing copied)
- Read by reviewer-83, for facts, no C source: most of the same documents, and of Linux (GPL-2.0) driver-api/vfio,
  core-api/protection-keys and the Kconfig help texts of arch/x86, mm, fs/proc, drivers/firmware/efi and drivers/iommu/arm
- CRC-32/ISO-HDLC: published parameters and check value

Crates inspected for the gap analysis only: `fw_env` 0.1.0 (MIT, source and LICENSE read), `libubootenv` 0.1.2
and `libubootenv-sys` 0.1.1 (GPL-2.0-or-later, Cargo.toml and README), `uboot-shell` 0.2.12 (MIT, Cargo.toml
and README), `linux-kernel-cmdline` 0.1.1 (MIT OR Apache-2.0), `fat-toolkit-bootloader` 2.1.0 (FSL-1.1-ALv2,
README and a text search in one file).
