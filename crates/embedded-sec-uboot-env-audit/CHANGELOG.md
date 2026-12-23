# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: parentheses, escaped line ends, blanks before names, `verify` values, four more
  variables with commands, `UEA-078` for backslashes. Not compiled or run.
- Kernel arguments, after the review of `embedded-sec-device-tree-audit`. Not compiled or run.
  - Weak options of dm-verity are reported as `UEA-069`. Before, they counted as a good check.
  - `ro=1` no longer hides `rw`. `selinux=` and `enforcing=` need a number; other values are unresolved
    (`UnresolvedReason::ValueUnclear`).
  - New: `UEA-079` (no console named) and `UEA-080` (1024 bytes or more).
  - An empty `bootargs` counts as "not seen". Blanks in the value of a referenced variable end the argument, and
    all white space of the kernel separates arguments.
  - Text around a reference is no longer searched again for each variable of the same name.
- Kernel arguments, aligned with `embedded-sec-device-tree-audit` and `embedded-sec-sysctl-config-audit`. Not compiled
  or run.
  - New: `UEA-081` (`KernelSysRq`). `sysrq_always_enabled` has this code and is Medium, Info in development; it was
    `UEA-070`, High. `UEA-070` now means a kernel debugger only.
  - `sysctl.*=` is judged for six settings, among them `kernel.sysrq` and `fs.suid_dumpable`. `/` is accepted as a
    separator; `sysctl/...=` gave no finding before.
  - `selinux=` and `enforcing=`: only 0 and 1 have a meaning. Other numbers are unresolved; they counted as "on".
  - `rw=1` no longer counts as `rw`. Linux ignores it.
  - New in the table: `kgdboc_earlycon`, `ekgdboc`, `kgdbdbgp`, `hardened_usercopy`, `debugfs=on`, `riscv_nousercfi`,
    `tpm.disable_pcr_integrity`; not judged: `clearcpuid`, `dm_verity.keyring_unsealed`.
- Kernel arguments, after an independent review. Not compiled or run.
  - A kernel debugger (`UEA-070`) is Info in development, as in `embedded-sec-kernel-config-audit`. It was High.
  - After `--`: `init=`, `rw`, `root=`, `break=`, `systemd.*` and `rd.*` are judged, because systemd, dracut and
    initramfs-tools read them there. `-- init=/bin/sh` and `-- systemd.unit=rescue.target` gave no finding.
  - `cfi=` is a list: `cfi=warn` and `cfi=kcfi,off` are reported. `apparmor=` takes 0 or 1, like `selinux=`.
  - New in the table: `noexec=off`, `arm64.nogcs`, `ipe.enforce=0`.
- Kernel arguments, gaps named by that review. The same in the two related crates. Not compiled or run.
  - New: `UEA-082` (`KernelQuoteOpen`), a quote in `bootargs` that is never closed. Medium.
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
