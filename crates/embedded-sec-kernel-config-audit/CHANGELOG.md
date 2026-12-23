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
