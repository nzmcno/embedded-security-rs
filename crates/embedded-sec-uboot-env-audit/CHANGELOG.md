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
