# Changelog

## 0.1.0 — unreleased

- Initial experimental source: reader for `.config`, 92 options with their mainline versions and architectures, reasons for missing options, built-in command line, findings without text of the file, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Arguments of the command line, aligned with `embedded-sec-uboot-env-audit`, `embedded-sec-device-tree-audit` and `embedded-sec-sysctl-config-audit`. Not compiled or run.
  - New: `ArgumentEffect::SysRq`. `sysrq_always_enabled` has this effect and is Medium, Info in development; it was `Debugger`, High.
  - New: `ArgumentEffect::ValueUnclear`. `selinux=` and `enforcing=` need a number: 0 is off, 1 is on, anything else is unclear. Before, `no` counted as off, and `on` or `2` gave no finding.
  - `sysctl.*=` is judged for six settings. `/` is accepted as a separator; `sysctl/...=` gave no finding before.
  - Weak options of dm-verity are reported by the name of the option, both if both are there. An option list of systemd that is too long is reported.
  - Secrets: also a private key in PEM form, a URL with a password as an argument of its own, and arguments behind `--`. A blank ends the host of a URL.
  - New in the table: `kgdboc_earlycon`, `ekgdboc`, `kgdbdbgp`, `riscv_nousercfi`, `tpm.disable_pcr_integrity`; not judged: `clearcpuid`, `dm_verity.keyring_unsealed`.
- `KCA-SYSRQ` is Medium for a mask above 0x1ff; it could be Low.
- Arguments of the command line, after an independent review. Not compiled or run.
  - After `--`: `init=`, `rw`, `root=`, `break=`, `systemd.*` and `rd.*` are judged, because systemd, dracut and initramfs-tools read them there. `-- init=/bin/sh` gave no finding.
  - `cfi=` is a list: `cfi=warn` and `cfi=kcfi,off` are reported. `apparmor=` takes 0 or 1, like `selinux=`.
  - New in the table: `noexec=off`, `arm64.nogcs`, `ipe.enforce=0`.
- Arguments of the command line, gaps named by that review. The same in the two related crates. Not compiled or run.
  - New: `ArgumentEffect::QuoteOpen`, a quote that is never closed. Medium.
  - `module.sig_enforce=0` is Info ("not judged"); it was High. No way to switch the check off is documented.
  - New, Medium: `nobp=0`, `kvm-intel.vmentry_l1d_flush=never`, `kasan=off`, `stack_guard_gap` below 256, `checkreqprot=1`, `slab_debug`, `slub_debug`, `iommu` with `off`, `pt` or `soft`, `iommu.passthrough=1`, `intel_iommu=off`, `amd_iommu=off`, `trusted.debug`, `trusted.dcp_skip_zk_test`.
  - New, Low: `init_on_free=0`, `proc_mem.force_override=always`, `iommu.strict=0`, `kvm.nx_huge_pages=off`, `debug_boot_weak_hash`, `loadpin.exclude`; and values that keep a part of a protection, such as `tsa=user` and `spectre_bhi=vmexit`.
  - New, High: `apparmor.enabled=0`, `loadpin.enforce=0`, `loadpin.enabled=0`; as debuggers `kgdboc.kgdboc`, `xmon`, `ohci1394_dma=early`, `firewire_ohci.remote_dma`.
  - New, others: `netconsole.netconsole` (console), `printk.ignore_loglevel` (messages); not judged: `bpf.keyring_unsealed`, `initcall_blacklist`, `dm_verity.require_signatures=0`.
- Arguments of the command line, after an independent review of that change. The same in the two related crates. Not compiled or run.
  - `xmon=nobt` is a debugger; it counted as off. `=disable` counts as off, as in Linux 7.0 (`kpti=disable`).
  - New, Medium: `arm-smmu.disable_bypass=0`.
  - New, Low: `intremap=off` and `nosid`, `nointremap`, `pci=disable_acs_redir=`, `efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`, `intel_iommu=nobounce`.
