# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: 1.12.0, manifest and both license texts |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: 0.4.13, manifest and license files; the archive has no NCSA text |

No runtime dependencies.

Read for facts, not copied:

| Source | License |
|---|---|
| Linux: Kconfig files (v3.6 to v7.4), `scripts/kconfig/confdata.c`, `scripts/kconfig/symbol.c`, `lib/cmdline.c`, `security/lockdown/lockdown.c`, `security/lsm_init.c`, `kernel/kexec_file.c`, `fs/debugfs/inode.c`, `init/do_mounts.c`, `Documentation/admin-guide` | GPL-2.0 |
| Headings: U-Boot v2024.01 `Kconfig` (GPL-2.0), BusyBox 1.36.1 and Linux v2.6.32 `scripts/kconfig/confdata.c` (GPL-2.0), esp-idf-kconfig v2.0.2 `kconfgen/core.py` (Apache-2.0) | as named |
| Kernel Self Protection Project, Recommended Settings, https://kspp.github.io/Recommended_Settings | GPL-2.0 (`LICENSE` of its repository) |
| kernel_lockdown(7), https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html | see man-pages |
| https://crates.io/crates/kcheck 0.2.1, `src/kconfig.rs` | MPL-2.0 |

From this repository (MIT OR Apache-2.0): the table of kernel arguments in `src/arguments.rs` follows `embedded-sec-uboot-env-audit`; the rules for weak options of dm-verity and unnamed consoles follow `embedded-sec-device-tree-audit`. The rules for `sysctl.*=` and for numbers in `selinux=` are the same as in both.

agent-77 read the kernel documentation v7.4.0 (kernel-parameters, sysrq, sysctl/kernel, sysctl/fs) and, for `clearcpuid=`, `kernel-parameters` of v5.10, v6.1, v6.12, v6.18 and v7.0; all GPL-2.0, for facts. No C source was opened for that change.

reviewer-77 read, for facts: the kernel documentation of v5.10, v6.12, v7.0 and v7.4; Linux `init/main.c`, `init/do_mounts.c`, `lib/cmdline.c`, `arch/x86/kernel/alternative.c` and `security/apparmor/lsm.c` (GPL-2.0); systemd v257 `proc-cmdline.c` (LGPL-2.1-or-later); `dracut-lib.sh` of dracut and `init` of initramfs-tools 0.140 (both GPL-2.0-or-later).

agent-84 read, for facts, no C source: Linux documentation (GPL-2.0), kernel-parameters of v5.10, v5.15, v6.1, v6.6, v6.12, v6.18, v7.0 and v7.4; in some of these versions also device-mapper/verity, module-signing, LSM/apparmor, LSM/LoadPin, LSM/ipe, printk-formats, mm/slub, admin-guide/mm/slab, kgdb, kasan, netconsole, debugging-via-ohci1394, x86 boot-options and iommu, keys/trusted-encrypted, core-api/kernel-api, the ABI notes on checkreqprot, and hw-vuln pages (multihit, spectre, vmscape, indirect-target-selection, srso, attack_vector_controls); Kconfig help texts of security, hardening, init, kernel/module, drivers/md, drivers/iommu, KASAN and powerpc debugging. The AppArmor wiki, pages AppArmorInterfaces and Kernel_interfaces (license not checked, nothing copied).

reviewer-83 read, for facts, no C source: most of the same documents, and of Linux (GPL-2.0) driver-api/vfio, core-api/protection-keys and the Kconfig help texts of arch/x86, mm, fs/proc, drivers/firmware/efi and drivers/iommu/arm.

Not opened: kernel-hardening-checker (GPL-3.0) and its rule files. Of `hardhat` 0.1.0 (GPL-3.0-only) only the README and the manifest were read.

All configurations in tests, documentation and the example are synthetic.
