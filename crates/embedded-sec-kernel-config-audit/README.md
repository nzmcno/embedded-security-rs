# embedded-sec-kernel-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the `.config` of the Linux kernel in your own embedded build. It reports kernel memory without protection, modules and kexec without required signatures, raw access to memory, debug interfaces and risky arguments in the built-in command line. You supply the text of the file, or the unpacked content of `/proc/config.gz`, as bytes. The crate opens no files and looks at no running kernel.

Related: [`embedded-sec-uboot-env-audit`](../embedded-sec-uboot-env-audit) checks the arguments that the boot loader passes, [`embedded-sec-elf-hardening`](../embedded-sec-elf-hardening) the programs on the device.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_kernel_config_audit::{audit_config, Context, DeviceStage, Severity};

let text = b"CONFIG_DEVMEM=y\n# CONFIG_STRICT_DEVMEM is not set\n";
let context = Context::new().with_stage(DeviceStage::Production);
let report = audit_config::<64>(text, &context);
for finding in report.iter() {
    println!("{finding}");
}
assert_eq!(report.highest_severity(), Some(Severity::High));
assert!(report.is_incomplete()); // two lines are not a whole configuration
```

- `Context` holds what you know: stage of the device, version, architecture, and whether the text is complete. All are optional. If they contradict the text, a finding says so and the fact counts as unknown.
- `Report<N>` keeps up to `N` findings, severe ones first of all. Look at `dropped()`. `visit_findings` passes on all findings without storing them.
- `visit_options` gives the state of all 92 options that the crate reads.

An empty report means that none of these checks found anything. It does not mean that the kernel is safe. `is_incomplete() == false` only means that the options which the crate knows could be judged.

## A missing option is not "off"

`# CONFIG_X is not set`, `CONFIG_X=n` and no line at all are three different states. For a missing option the finding says why it is missing, as far as the text shows it:

| `MissingReason` | Meaning | Protection missing | Risk missing |
|---|---|---|---|
| `DependencyOff` | Another option that it needs is off | As if off | Nothing to report |
| `NotOnArchitecture` | Mainline does not offer it there | At most Medium | Nothing to report |
| `NotYetInVersion` | Mainline got it later | At most Medium | Reported if older kernels always behave that way |
| `NoLongerInVersion` | Mainline removed it earlier | Info | Nothing to report |
| `Fragment` | The text is not complete | Info | Info |
| `Unexplained` | None of these. Not active, unless a line was removed or this kernel has another name for it | As if off. One step less if version or architecture is not known | Info |

`is_incomplete()` is true if something could not be judged. The findings concerned have `kind.is_unknown()`.

A text counts as complete if it has the heading that the kernel build writes, the end of the file, at least one line "is not set", and lines for `MODULES`, `NET`, `DEBUG_KERNEL` and the architecture, which the build always writes. A single other line that somebody removed is not noticed. A defconfig is not complete: it leaves out options that have their default value. Audit the generated `.config` instead.

## Findings

Severities are this crate's own judgement. Sources and versions of the options are in [`specifications/kernel-config-audit.md`](../../specifications/kernel-config-audit.md).

### Protections

| Code | Severity | Meaning |
|---|---|---|
| `KCA-OFF` | High: `STRICT_KERNEL_RWX`, `STRICT_MODULE_RWX`, `MODULE_SIG`, `MODULE_SIG_FORCE`. Medium: stack protector, `HARDENED_USERCOPY` and its `_DEFAULT_ON`, `FORTIFY_SOURCE`, `RANDOMIZE_BASE`, `CPU_MITIGATIONS`, page table isolation, `UNMAP_KERNEL_AT_EL0`, `SECCOMP`, `SECCOMP_FILTER`, `BPF_UNPRIV_DEFAULT_OFF`. Low: `VMAP_STACK`, `INIT_ON_ALLOC_DEFAULT_ON`, `SLAB_FREELIST_*`, `ARM64_SW_TTBR0_PAN`, `ARM_PAN`, `CPU_SW_DOMAIN_PAN`, `SECURITY`, `SECURITY_YAMA`, `SECURITY_DMESG_RESTRICT` | A protection is off. Older names are known, such as `DEBUG_RODATA`. For `MODULE_SIG_FORCE`, other ways to require signatures are not seen, see [Limitations](#limitations) |
| `KCA-MISSING` | See above | A protection is not in the text |
| `KCA-STACK-WEAK` | Low | Only the weaker form of the stack protector |
| `KCA-STACK-AUTO` | Low | 4.16 and 4.17: the compiler decided |
| `KCA-LOW-ADDRESS` | Medium | `DEFAULT_MMAP_MIN_ADDR` below 4096. The help text recommends 65536, on ARM at most 32768 |
| `KCA-MODULE-HASH` | Low | Modules are signed with SHA-1 |
| `KCA-NO-MMU` | Medium | No memory management unit. Options that need one are not judged |
| `KCA-LOCKDOWN` | Info | Lockdown is always active. Findings about modules without a required signature, kexec, `/dev/mem`, `/dev/kmem`, `/dev/port`, MSRs, debugfs and hibernation are at most Low then. Not lowered: `KEXEC_FILE` without `KEXEC_SIG`, because lockdown is not asked there |
| `KCA-LOCKDOWN-LSM` | Info | Lockdown is configured, but starts only if `CONFIG_LSM` or `lsm=` names it. Also if a part of it is missing or contradicted. Nothing is lowered |

### Access

| Code | Severity | Meaning |
|---|---|---|
| `KCA-DEVMEM` | High, Medium, Low | `/dev/mem`: all memory; device registers; only unused registers. Limits not shown: Medium, or High if the text is complete and has no line for `STRICT_DEVMEM` |
| `KCA-KEXEC` | High | Another kernel can be started without a valid signature. `KEXEC` never checks one; `KEXEC_FILE` insists on one only with `KEXEC_SIG_FORCE` or, up to 5.3, `KEXEC_VERIFY_SIG` |
| `KCA-KEXEC-UNKNOWN` | Medium; High if the text is complete | The text does not show whether a signature is required |
| `KCA-RISK` | High: `DEVKMEM`. Medium: `DEVPORT`, `PROC_KCORE`, `X86_MSR`, `LKDTM`. Low: `HIBERNATION`, `COMPAT_BRK`, `MODULE_FORCE_LOAD`, `LDISC_AUTOLOAD`, `LEGACY_TIOCSTI`, `SECURITY_SELINUX_BOOTPARAM`, `_DEVELOP`, `_DISABLE`. Info: `KPROBES` | The option is on |
| `KCA-RISK-ALWAYS` | Low | `LDISC_AUTOLOAD` before 5.1, `LEGACY_TIOCSTI` before 6.2: cannot be switched off |
| `KCA-RISK-MISSING` | Info | Not in the text, not judged |
| `KCA-KGDB` | High with a serial console, else Medium | Kernel debugger |
| `KCA-DEBUGFS` | Medium, or Low if it cannot be mounted | debugfs. Nothing is reported with `DEBUG_FS_ALLOW_NONE`, but `debugfs=on` from the boot loader undoes it |
| `KCA-SYSRQ` | Medium: everything, memory dumps or signals, not shown, or above 0x1ff. Info: only sync, read-only remount and reboot, or nothing. Low: others | Magic SysRq key, functions at boot |

With `DeviceStage::Development`, `KCA-KGDB`, `KCA-DEBUGFS`, `KCA-SYSRQ` and `LKDTM` are Info, and so are arguments that enable a debugger or SysRq.

### Command line

| Code | Severity | Meaning |
|---|---|---|
| `KCA-CMDLINE` | Info | There is a built-in command line, and when it is used |
| `KCA-CMDLINE-MISSING` | Info | The text does not show whether there is one |
| `KCA-BOOT-ARGS` | Info | The boot loader can add or replace arguments, for example `nokaslr`. Check what protects them |
| `KCA-ARG` | High: shell instead of init, rescue mode, access control or integrity check off (also dm-verity with `ignore_corruption`), debugger, network root, secret. Medium: protection off, dm-verity with `check_at_most_once`, `sysrq_always_enabled`, value without a documented meaning (`selinux=no`), quote that is never closed, writable root, word too long. Low: protection weakened but partly there (`tsa=user`), other init, root without visible integrity check. Info: more messages, not judged. After `--`, only what other programs than the kernel read. `sysctl.kernel.sysrq=`: like `KCA-SYSRQ`, but nothing for 0. Other `sysctl.*=`: by the value, see [Limitations](#limitations). Console, or no console named if the built-in text is the only one: Medium for `Production`, Low for `Unknown`, Info for `Development` | One argument |
| `KCA-ARG-LIMIT` | Medium | More than 1024 arguments |

### Text

| Code | Severity | Meaning |
|---|---|---|
| `KCA-TOO-LARGE` | High | Over 1 MiB. Nothing was judged |
| `KCA-OTHER-PROJECT` | High | Configuration of U-Boot, BusyBox, ESP-IDF or similar. Nothing was judged |
| `KCA-NOT-COMPLETE` | Medium; Info if you said so | Missing options can have any value |
| `KCA-VERSION`, `KCA-ARCH`, `KCA-ARCH-OTHER` | Low | Version or architecture is not known or not covered |
| `KCA-VERSION-CONFLICT`, `KCA-ARCH-CONFLICT` | Medium | Different ones are named |
| `KCA-VALUE` | Medium | The kernel build ignores this value, or not every version reads the line |
| `KCA-DUPLICATE` | Medium if they differ, else Low | Assigned more than once. The last valid line counts |
| `KCA-STALE` | Low | Removed before this version; not judged |
| `KCA-LINES` | Low | Lines that the kernel build ignores, for example indented ones |
| `KCA-NUL` | Low | NUL byte; the line was read up to it |

## No text in findings

The built-in command line can contain passwords. A finding carries names from the crate's own tables, line numbers, counts and the SysRq mask, and **no text from the file**. `visit_options` says that an option has a value, but not which. The file itself still contains everything. `/proc/config.gz` shows it to every user of the device, and `/proc/cmdline` shows the arguments: do not put a secret there.

## What to do about it

1. **Try every change on a development unit that you can recover**, for example over the serial boot loader. A wrong kernel configuration can keep a device from booting, and an update can bring it to all devices at once.
2. **Change options with `make menuconfig`**, not by hand. Kconfig recalculates dependencies and can undo an edit without an error. Audit the generated file.
3. **Before `MODULE_SIG_FORCE`**, sign all modules, those from vendors included. Others no longer load, and a missing driver can cost you storage or network.
4. **Before removing `/dev/mem`, debugfs, SysRq or kexec**, look for programs that need them: tools of the vendor, crash dumps (kdump uses kexec), watchdog scripts.
5. **Before removing the console or SysRq in production**, have another tested way to repair a device.
6. **Protect the boot chain too.** A signature on modules helps little if the kernel, its arguments or the root file system can be replaced.

## Limitations

- **92 options, not all.** Not covered are, for example, IOMMU settings, `INIT_ON_FREE`, KFENCE, CFI, shadow stacks, `USERFAULTFD`, `USER_NS`, dm-verity, IMA, and the choice of security modules in `CONFIG_LSM`.
- **Versions are those of mainline.** Stable and vendor kernels take over options from later versions. An option in the text is judged even if mainline got it later. Releases before 3.10 were not compared: an option that is in 3.10 counts as always there.
- **Architectures:** x86, ARM, arm64, RISC-V and MIPS, compared in every release from 3.10 to 7.4. x86 is not divided into 32 and 64 bits, although `VMAP_STACK` and `KEXEC_FILE` exist only on x86_64. For other architectures, only the first release for any architecture is known, and a missing option counts one step less.
- **Dependencies:** only the main ones are known. `Unexplained` can mean one that the crate does not know, for example a compiler without support.
- **Signatures by other means are not seen.** `module.sig_enforce=1`, in the built-in command line or from the boot loader, or an IMA policy can require signatures too. `KCA-OFF` for `MODULE_SIG_FORCE` stays.
- **Lockdown by other means is not seen.** `CONFIG_LSM`, `lsm=` and `lockdown=` are not judged. Findings that lockdown would lower stay as they are.
- **Settings at run time** are not visible: `sysctl`, `kernel.modules_disabled`, `kernel.kexec_load_disabled`, mount options.
- **Of `sysctl.*=` in the command line, six settings are judged:** `kernel.sysrq`, `kernel.randomize_va_space` (0 Medium, 1 Low), `kernel.unprivileged_bpf_disabled` (0 Medium), `fs.suid_dumpable` (1 High, 2 Low), `fs.protected_symlinks` and `fs.protected_hardlinks` (0 Medium). All others are "not judged", even if the value is weak. Files of the running system can change them again; `embedded-sec-sysctl-config-audit` looks at those files.
- **Some arguments are only named, not judged:** `clearcpuid=` (it can switch off a protection of the CPU, such as `smap`) and `dm_verity.keyring_unsealed=1` (user space can add keys until it closes the keyring), `bpf.keyring_unsealed`, `initcall_blacklist=`, and `module.sig_enforce=0` and `dm_verity.require_signatures=0`, which bring back the default but cannot undo a stricter build.
- **Arguments are judged without the version and the architecture.** `slab_debug` is reported because newer kernels then print addresses; `checkreqprot=1` has no effect on newer ones; `=disable` means off only since 7.0. The design notes list what each parameter means.
- **After `--` the kernel reads nothing, but other programs do.** Judged there: words for init, `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot`, `rw`, and secrets. `roothash=` there is not seen as an integrity check.
- **The text behind a quote that is never closed is judged as one argument**, as the kernel does. The open quote itself is a finding, unless there are more than 1024 arguments.
- **A line that looks right is believed.** The crate does not see whether the file belongs to the kernel on the device.

Differences to Kconfig:

- Values are taken as they stand. Kconfig calculates them again from dependencies and `select`.
- Lines "is not set" with more text at the end are reported as `KCA-VALUE`. Kernels before 6.8 accept them.
- Unknown options are not reported. Kconfig ignores them as well.
- Of the command line, each argument is judged alone. For the kernel often the last one counts. Only the first 512 bytes of an argument are read. A longer one is reported, except if it is not in the crate's table and holds no URL.

## Resource estimates (not measured)

No heap. One pass over the text, then a constant amount of work. On a 32-bit target the states of the options take about 3 KB of stack and a stored finding about 36 bytes, so `Report<64>` about 2.4 KB. Allow about 8 KB of stack.

## Reused and new

No runtime dependencies. New: the reader, the table of options and the judgement. The table of kernel arguments follows `embedded-sec-uboot-env-audit`, the rules for weak dm-verity and unnamed consoles `embedded-sec-device-tree-audit`. Compared with `hardhat` (GPL-3.0-only), `kcheck`, `autokernel` and others; see the specification. No list was taken from kernel-hardening-checker or from the page of the Kernel Self Protection Project, whose licenses do not fit this repository.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
