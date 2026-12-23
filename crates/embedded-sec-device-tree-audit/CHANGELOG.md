# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `audit`: findings `DTA-001` to `DTA-056` for U-Boot control trees and Linux device trees.
- After the review by reviewer-67: `DTA-053`, weak options of dm-verity in `DTA-041`, `rng-seed` of zeros is Medium,
  `/config` with a unit address and `required` without NUL are uncertain, long values count in the budget for regions.
- Kernel arguments, aligned with `embedded-sec-uboot-env-audit` and `embedded-sec-sysctl-config-audit`. Not compiled or
  run.
  - New: `DTA-054` (`KernelSysRq`). `sysrq_always_enabled` has this code and is Medium, Info in development; it was
    `DTA-042`, High. `DTA-042` now means a kernel debugger only.
  - New: `DTA-055` (`KernelValueUnclear`). `selinux=` and `enforcing=` need a number: 0 is off, 1 is on, anything else is
    unclear. Before, `no` counted as off, and `on` or `2` gave no finding.
  - `sysctl.*=` is judged for six settings, among them `kernel.sysrq` and `fs.suid_dumpable`. `/` is accepted as a
    separator; `sysctl/...=` gave no finding before.
  - Weak options of dm-verity: the subject of `DTA-041` is the option, no longer the parameter, and both options are
    reported if both are there.
  - `DTA-034` also for a URL with a password and for a private key in PEM form. `menukey` and `hotkey` are no secrets.
  - `rw=1` no longer counts as `rw`. Linux ignores it.
  - New in the table: `kgdboc_earlycon`, `ekgdboc`, `kgdbdbgp`, `hardened_usercopy`, `debugfs=on`, `riscv_nousercfi`,
    `tpm.disable_pcr_integrity`; not judged: `clearcpuid`, `dm_verity.keyring_unsealed`.
- Kernel arguments, after an independent review. Not compiled or run.
  - A kernel debugger (`DTA-042`) is Info in development, as in `embedded-sec-kernel-config-audit`. It was High.
  - After `--`: `init=`, `rw`, `root=`, `break=`, `systemd.*`, `rd.*` and names that look like a secret are judged, because
    systemd, dracut and initramfs-tools read the whole line. `-- init=/bin/sh` gave no finding.
  - `cfi=` is a list: `cfi=warn` and `cfi=kcfi,off` are reported. `apparmor=` takes 0 or 1, like `selinux=`.
  - New in the table: `noexec=off`, `arm64.nogcs`, `ipe.enforce=0`.
- Kernel arguments, gaps named by that review. The same in the two related crates. Not compiled or run.
  - New: `DTA-056` (`KernelQuoteOpen`), a quote in `bootargs` that is never closed. Medium.
  - `module.sig_enforce=0` is Info ("not judged"); it was High. No way to switch the check off is documented.
  - New, Medium: `nobp=0`, `kvm-intel.vmentry_l1d_flush=never`, `kasan=off`, `stack_guard_gap` below 256, `checkreqprot=1`,
    `slab_debug`, `slub_debug`, `iommu` with `off`, `pt` or `soft`, `iommu.passthrough=1`, `intel_iommu=off`, `amd_iommu=off`,
    `trusted.debug`, `trusted.dcp_skip_zk_test`.
  - New, Low: `init_on_free=0`, `proc_mem.force_override=always`, `iommu.strict=0`, `kvm.nx_huge_pages=off`,
    `debug_boot_weak_hash`, `loadpin.exclude`; and values that keep a part of a protection, such as `tsa=user` and
    `spectre_bhi=vmexit`.
  - New, High: `apparmor.enabled=0`, `loadpin.enforce=0`, `loadpin.enabled=0`; as debuggers `kgdboc.kgdboc`, `xmon`,
    `ohci1394_dma=early`, `firewire_ohci.remote_dma`.
  - New, others: `netconsole.netconsole` (console), `printk.ignore_loglevel` (messages); not judged:
    `bpf.keyring_unsealed`, `initcall_blacklist`, `dm_verity.require_signatures=0`.
- Kernel arguments, after an independent review of that change. The same in the two related crates. Not compiled or run.
  - `xmon=nobt` is a debugger; it counted as off. `=disable` counts as off, as in Linux 7.0 (`kpti=disable`).
  - New, Medium: `arm-smmu.disable_bypass=0`.
  - New, Low: `intremap=off` and `nosid`, `nointremap`, `pci=disable_acs_redir=`, `efi=no_disable_early_pci_dma`,
    `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`, `intel_iommu=nobounce`.
- `find_trees`: places of device trees in a larger file.
- `Tree`, `Node`, `Property`: bounded reader for versions 16 and 17 with the lookup rules of libfdt.
