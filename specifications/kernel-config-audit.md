# Specification: embedded-sec-kernel-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (author, reviewer-71) |
| Validation | NOT_RUN |
| Owner | agent-66 |

## Problem

The `.config` of a Linux kernel decides whether kernel memory is protected, who may load code into the kernel, and
which debug interfaces are built in. Embedded builds often start from a vendor file with development settings. This
package reads the text of a `.config`, or the unpacked content of `/proc/config.gz`, that the developer of the image
supplies, and returns typed findings. An option that is missing from the text is neither fine nor bad; the finding
says why it is missing, as far as the text shows it.

## Non-goals

- Reading files, unpacking gzip, looking at a running kernel, sysctl values, or the source tree.
- Resolving Kconfig: `select`, `depends on` and defaults are not computed. A short list of dependencies is in the crate.
- A complete list of hardening options, or a statement that a kernel is safe.
- Generating or changing a configuration. Any description of how to attack a kernel.

## Evidence of gap

Checked 2026-12-23. crates.io API queries: `kernel config`, `kconfig`, `kernel hardening`, `defconfig`,
`kernel .config audit`, `config.gz`. Negative search results are not proof of absence.

| Crate | Version | License | no_std | What it does | Missing |
|---|---|---|---|---|---|
| [hardhat](https://crates.io/crates/hardhat), [hardhat-core](https://crates.io/crates/hardhat-core) | 0.1.0 | GPL-3.0-only | no (`flate2`, `thiserror`, file access) | Checks `.config`, command line and sysctl. Its README says that the rules are generated from kernel-hardening-checker | License not usable here. x86_64 and arm64 only, others are refused. Its handling of missing options was not read, because the rule files are generated from a GPL-3.0 tool |
| [kcheck](https://crates.io/crates/kcheck) | 0.2.1 | MPL-2.0 | no (`regex`, `nix`, `serde`, `flate2`) | Compares a configuration with a wanted state in TOML or JSON | No rules. Has a state "not found", but its check treats not found, not set and off as equal (`src/kconfig.rs` read) |
| [kcheck-utils](https://crates.io/crates/kcheck-utils) | 0.1.3 | MPL-2.0 | not checked | Helper of kcheck, 2 KB | Same project |
| [autokernel](https://crates.io/crates/autokernel) | 2.0.2 | MIT | no | Builds a valid `.config` with the Kconfig code of a source tree | No security judgement, needs the source tree (README read) |
| [kconfirm-lib](https://crates.io/crates/kconfirm-lib) | 0.9.1 | GPL-2.0-only | no | Finds errors in Kconfig files | Other input (README read) |
| [nom-kconfig](https://crates.io/crates/nom-kconfig) | 0.13.0 | MIT | no | Parses Kconfig files | Other input, no `.config`, no judgement (README read) |
| [kconfig-represent](https://crates.io/crates/kconfig-represent) | 0.1.1 | MIT OR GPL-2.0-or-later OR Apache-2.0 | not checked | Reads and writes `.config` for cargo-kconfig | No judgement (README read) |
| [bitvex](https://crates.io/crates/bitvex) | 0.3.1 | SSPL-1.0 | no | Filters CVEs by kernel configuration | Other purpose, license (README searched) |
| [kawal](https://crates.io/crates/kawal) | 0.3.0 | Apache-2.0 | no | Merge checks for Android kernels | Finds dropped options, not weak ones (README searched) |
| embedded-sec-config-audit | this repo | MIT OR Apache-2.0 | yes | Build options | Not Linux |

Decision **CREATE**: no crate with a usable license judges a `.config` without `std`, and none that was read says why
an option is missing.

## Sources

Facts only; no text, table or code was copied.

| Source | License | Used for |
|---|---|---|
| Kconfig files of Linux, tags v3.6 to v7.4 (`raw.githubusercontent.com/torvalds/linux`) | GPL-2.0 | Names, types, versions, dependencies, architectures |
| `scripts/kconfig/confdata.c` and `symbol.c`, v4.4, v5.0 to v5.4, v6.6 to v6.12 | GPL-2.0 | How a `.config` is read |
| `lib/cmdline.c` v6.12, `security/lockdown/lockdown.c` v6.12 | GPL-2.0 | Splitting of arguments; when lockdown takes effect |
| `kernel/kexec_file.c`, `security/lsm_init.c`, `fs/debugfs/inode.c`, `init/do_mounts.c` v7.4 | GPL-2.0 | Where lockdown is asked; early modules; `debugfs=`; `ro` and `rw` |
| Headings: U-Boot v2024.01 `Kconfig`, BusyBox 1.36.1 and Linux v2.6.32 `scripts/kconfig/confdata.c`, [esp-idf-kconfig](https://github.com/espressif/esp-idf-kconfig) v2.0.2 `kconfgen/core.py` | GPL-2.0; the last one Apache-2.0 | How the files of other projects and old kernels begin |
| `Documentation/admin-guide/sysrq.rst` v6.12 | GPL-2.0 | Bits of the SysRq mask |
| kernel_lockdown(7), man-pages 6.20 | see man-pages | What lockdown restricts |
| [Kernel Self Protection Project, Recommended Settings](https://kspp.github.io/Recommended_Settings) | GPL-2.0 (`LICENSE` in the repository of the page) | Which settings matter; the values 65536 and 32768. Facts only, because the license does not allow its list to be copied here |
| Kernel arguments: `../crates/embedded-sec-uboot-env-audit/src/kernel.rs` | MIT OR Apache-2.0, this repository | Table of arguments |
| Kernel documentation 7.4.0: `admin-guide/kernel-parameters`, `sysrq`, `sysctl/kernel`, `sysctl/fs`; `kernel-parameters` of 7.0 for `clearcpuid=` | GPL-2.0 | Values of `selinux=`, `sysctl.*=`, SysRq, debuggers and other arguments |

kernel-hardening-checker (GPL-3.0) was not opened. The README of hardhat shows the names of two failing options and the
number of checks; nothing was taken from it.

## Input format

As Kconfig v6.12 reads it. "Older" means before v6.8 where not stated otherwise.

| Text | Meaning |
|---|---|
| `CONFIG_X=y` at the start of a line | Only the first letter counts: `y`, `n`, for three-state options also `m`. `Y`, `1` or `m` for a yes/no option is invalid and the line has no effect |
| `# CONFIG_X is not set` | Same effect as `=n`. The line must be exactly this. Older versions accept more text at the end; such a line is reported as unreadable |
| `#CONFIG_X is not set`, `# CONFIG_X=y` | A comment |
| ` CONFIG_X=y`, `CONFIG_X =y` | Ignored. Reported as unexpected line |
| Same option twice | The last valid line counts. An invalid one does not replace a valid one |
| `"text"` | A backslash takes the next character literally. Text behind the closing quote is ignored. Without quotes, or without a closing one, the line has no effect |
| Integer | Optional minus sign, digits, no leading zero |
| Hexadecimal | Optional `0x`, at least one digit |
| CRLF | One carriage return before the line feed is removed. On a last line without a line feed it stays |
| NUL | Ends the line |

Kconfig writes a heading, then the options that are visible or have a value. The heading names architecture and version
(`# Linux/arm64 6.1.0 Kernel Configuration`; older: `# Linux kernel version: 2.6.32`).

**Complete or not.** A text counts as complete if it has this heading, has the end of the file, has at least one line
"is not set", and has a line for MODULES, NET, DEBUG_KERNEL and, on a covered architecture, for the option that names it.
These have a visible prompt or a fixed value and no dependency in v3.10 to v7.4, so Kconfig always writes them, at the
beginning, in the middle and near the end. The end is recognised by `# end of Kernel hacking` (comments of this form exist since v5.2) or, in older
files, by the headings "Kernel hacking", "Security options" and "Library routines". Everything else is a fragment, such
as a defconfig, which leaves out options that have their default value. The caller can state the kind. `Complete` replaces
only the heading: a text that lacks one of the others stays a fragment, whatever the caller says. A single other line
that somebody removed is not noticed.

**Another project.** U-Boot, BusyBox and ESP-IDF use the same format. If the line behind "Automatically generated" does
not name Linux, nothing is judged and a High finding says so.

## Why an option is missing

Checked in this order:

| Reason | Meaning |
|---|---|
| `DependencyOff` | The text switches off an option that it needs |
| `NotOnArchitecture` | Mainline does not offer it on this architecture in any release from v3.10 to v7.4 |
| `NotYetInVersion`, `NoLongerInVersion` | Mainline of this version does not have it. Stable and vendor kernels can differ |
| `Fragment` | The text is not complete, so the option can have any value |
| `Unexplained` | The text is complete and nothing above fits. Kconfig writes every option that can be chosen, so this one is not active, unless a line was removed or this kernel has another name for it |

## Options

"Since" and "last" are mainline releases, found by comparing the Kconfig files of all releases from v3.10 to v7.4. "-"
means that the option is already in v3.10. "Since" is the first release for any architecture; the next table has those
that differ.

| Option | Since | Last | Severity | Remarks |
|---|---|---|---|---|
| STRICT_KERNEL_RWX | 4.11 | | High if off | Before: DEBUG_RODATA, last 4.10. Not on MIPS |
| STRICT_MODULE_RWX | 4.11 | | High if off | Before: DEBUG_SET_MODULE_RONX, last 4.10. Not on MIPS |
| STACKPROTECTOR | 4.18 | | Medium if off | Before: CC_STACKPROTECTOR, last 4.15; 4.16 and 4.17 have only the choice below |
| STACKPROTECTOR_STRONG | 4.18 | | Low if only the weak form is on | Before: CC_STACKPROTECTOR_STRONG, 3.14 to 4.17; `_REGULAR`, `_NONE` in the same choice; `_AUTO` in 4.16 and 4.17 |
| HARDENED_USERCOPY | 4.8 | | Medium if off | |
| HARDENED_USERCOPY_DEFAULT_ON | 6.15 | | Medium if off | |
| FORTIFY_SOURCE | 4.13 | | Medium if off | |
| RANDOMIZE_BASE | x86 3.14, arm64 4.6, MIPS 4.7, RISC-V 6.6 | | Medium if off | Not on 32-bit ARM |
| VMAP_STACK | 4.9 | | Low if off | Not on MIPS |
| INIT_ON_ALLOC_DEFAULT_ON | 5.3 | | Low if off | |
| SLAB_FREELIST_RANDOM, SLAB_FREELIST_HARDENED | 4.7, 4.14 | | Low if off | |
| CPU_MITIGATIONS | 6.9 | | Medium if off | Judged when missing on x86 only: elsewhere it has no prompt and is always on. Before: SPECULATION_MITIGATIONS, 5.19 to 6.8 |
| MITIGATION_PAGE_TABLE_ISOLATION | 6.9 | | Medium if off | x86. Before: PAGE_TABLE_ISOLATION, 4.15 to 6.8. Needs the common option above since 5.19 |
| UNMAP_KERNEL_AT_EL0 | 4.16 | | Medium if off | arm64 |
| ARM64_SW_TTBR0_PAN | 4.10 | | Low if off | arm64 |
| ARM_PAN | 6.10 | | Low if off | ARM. Before: CPU_SW_DOMAIN_PAN, since 4.3. Since 6.10 that one follows from ARM_PAN and is missing with large page tables |
| SECCOMP, SECCOMP_FILTER | - | | Medium if off | |
| BPF_UNPRIV_DEFAULT_OFF | 5.13 | | Medium if off | Only with BPF_SYSCALL |
| SECURITY, SECURITY_YAMA, SECURITY_DMESG_RESTRICT | - | | Low if off | |
| DEFAULT_MMAP_MIN_ADDR | - | | Medium below 4096 | 4096 is the default |
| MODULE_SIG, MODULE_SIG_FORCE | 3.7 | | High if off | Only with MODULES |
| MODULE_SIG_HASH | 3.7 | | Low for `sha1` | |
| MODULE_FORCE_LOAD | - | | Low if on | Only with MODULES |
| DEVMEM | 4.0 | | see below | Before 4.0 the device could not be switched off |
| STRICT_DEVMEM, IO_STRICT_DEVMEM | -, 4.5 | | see below | Not on MIPS |
| DEVKMEM | - | 5.12 | High if on | |
| DEVPORT, PROC_KCORE, X86_MSR | - | | Medium if on | PROC_KCORE cannot be chosen on 32-bit ARM |
| KEXEC, KEXEC_FILE | -, 3.17 | | High without a required signature | See below |
| HIBERNATION, COMPAT_BRK | - | | Low if on | |
| LDISC_AUTOLOAD, LEGACY_TIOCSTI | 5.1, 6.2 | | Low if on | Before: always on |
| SECURITY_SELINUX_BOOTPARAM, `_DEVELOP`, `_DISABLE` | - | `_DISABLE` 6.3 | Low if on | Only with SECURITY_SELINUX |
| KGDB | - | | High with a serial console, else Medium | |
| DEBUG_FS | - | | Medium; Low if it cannot be mounted | Quiet with DEBUG_FS_ALLOW_NONE (since 5.9), unless DEBUG_FS_ALLOW_ALL is on as well. DEBUG_FS_DISALLOW_MOUNT: 5.9 to 6.18 |
| MAGIC_SYSRQ | - | | By its mask, see below | |
| LKDTM | - | | Medium if on | |
| KPROBES | - | | Info if on | |
| MMU | | | Medium if off | One finding; options that need an MMU are not judged then |

First releases per architecture where they differ. "no" means in no release up to v7.4.

| Option | x86 | ARM | arm64 | RISC-V | MIPS |
|---|---|---|---|---|---|
| RELOCATABLE | - | no | 4.6 | 6.4 | 4.7 |
| STRICT_KERNEL_RWX | 4.11 | 4.11 | 4.11 | 5.7 | no |
| DEBUG_RODATA | - | 3.19 | 4.0 | no | no |
| STRICT_MODULE_RWX | 4.11 | 4.11 | 4.11 | 5.13 | no |
| DEBUG_SET_MODULE_RONX | - | 3.14 | 3.18 | no | no |
| STACKPROTECTOR, `_STRONG` | 4.18 | 4.18 | 4.18 | 5.9 | 4.18 |
| CC_STACKPROTECTOR | - | - | 3.17 | no | 3.11 |
| CC_STACKPROTECTOR_NONE, `_REGULAR`, `_STRONG` | 3.14 | 3.14 | 3.17 | no | 3.14 |
| HARDENED_USERCOPY | 4.8 | 4.8 | 4.8 | 4.15 | 4.9 |
| FORTIFY_SOURCE | 4.13 | 4.17 | 4.13 | 5.13 | 5.5 |
| RANDOMIZE_BASE | 3.14 | no | 4.6 | 6.6 | 4.7 |
| VMAP_STACK | 4.9 | 5.18 | 4.14 | 5.14 | no |
| SECCOMP | - | - | 3.19 | 5.5 | - |
| SECCOMP_FILTER | - | - | 3.19 | 5.5 | 3.15 |
| STRICT_DEVMEM | - | - | 3.15 | 5.11 | no |
| IO_STRICT_DEVMEM | 4.5 | 4.5 | 4.5 | 5.11 | no |
| KEXEC | - | - | 4.8 | 5.13 | - |
| KEXEC_FILE | 3.17 | no | 5.0 | 5.19 | no |
| KEXEC_SIG | 5.4 | no | 5.4 | no | no |
| KEXEC_VERIFY_SIG | 3.17 | no | 5.0 | no | no |
| HIBERNATION | - | 3.16 | 4.7 | 6.4 | - |
| KGDB | - | - | 3.15 | 5.8 | - |
| KPROBES | - | - | 4.8 | 5.12 | - |
| CMDLINE_BOOL, CMDLINE_OVERRIDE | - | no | no | 4.15 | - |
| CMDLINE_FORCE | no | - | - | 4.17 | no |
| CMDLINE_EXTEND | no | - | 5.11 | 5.0 | no |
| CMDLINE_FROM_BOOTLOADER | no | - | 5.11 | no | no |
| CMDLINE_FALLBACK | no | no | no | 5.0 | no |

KGDB_SERIAL_CONSOLE is like KGDB. CC_STACKPROTECTOR_AUTO (4.16 and 4.17) is not on RISC-V.

x86 only: SPECULATION_MITIGATIONS, both names of page table isolation, X86_MSR, KEXEC_SIG_FORCE. arm64 only:
UNMAP_KERNEL_AT_EL0, ARM64_SW_TTBR0_PAN. ARM only: ARM_PAN, CPU_SW_DOMAIN_PAN. PROC_KCORE: not on ARM. RANDOMIZE_BASE needs
RELOCATABLE on x86, on MIPS and, since 7.2, on RISC-V; elsewhere it switches it on.

- **/dev/mem**: no STRICT_DEVMEM: High. Without IO_STRICT_DEVMEM: Medium. With both: Low. STRICT_DEVMEM missing without
  a reason: not judged; as severe as off in a complete text, Medium in a fragment.
- **kexec**: `kexec_load` (KEXEC) checks no signature: High. `kexec_file_load` (KEXEC_FILE) is fine only with
  KEXEC_SIG_FORCE (5.4 and later, x86) or KEXEC_VERIFY_SIG (3.17 to 5.3). KEXEC_SIG alone still allows images without a
  signature: High.
- **SysRq mask**: 1 (everything), or a bit for dumps (0x8) or signals (0x40): Medium. Only sync, read-only remount and
  reboot (0xb0), or 0: Info. Others up to 0x1ff: Low. Above that nothing is documented: Medium. No mask in the text:
  Medium, not judged; the default is 1.
- **Lockdown** (5.4 and later): with SECURITY, SECURITY_LOCKDOWN_LSM, SECURITY_LOCKDOWN_LSM_EARLY and one of the two FORCE
  options all written as on, and LOCK_DOWN_KERNEL_FORCE_NONE not on, findings about module signatures, kexec, `/dev/mem`,
  `/dev/kmem`, `/dev/port`, MSRs, debugfs and hibernation are at most Low. KEXEC_FILE is lowered only with KEXEC_SIG:
  without it, the kernel does not ask lockdown in `kexec_file_load`. Without EARLY, lockdown depends on CONFIG_LSM and
  `lsm=`; then nothing is lowered.
- **Stable and vendor kernels** take over options from later versions. An option that is written in the text is judged
  even if its mainline version is later. An option that mainline has already removed is reported as `KCA-STALE` and has no
  other effect.

## Severities

They are this crate's own judgement and appear in no standard.

- Everything that lets root change the running kernel without a signature is High: modules, kexec, `/dev/mem`,
  `/dev/kmem`. The effect is the same. `module.sig_enforce=0` in the command line is Info: it cannot undo MODULE_SIG_FORCE.
- Writable kernel code is High, like writable and executable segments in `elf-hardening`.
- Protections that make an existing bug harder to use are Medium or Low. `uboot-env-audit` gives Medium for `nokaslr`,
  `nopti` and `rodata=off`; the last one is weaker there than STRICT_KERNEL_RWX here.
- A missing protection: `DependencyOff` counts as off. `NotOnArchitecture` and `NotYetInVersion` are at most Medium,
  because the configuration cannot change it. `Unexplained` counts as off too, because a complete text has a line for
  every option that can be chosen; it is one step less if version or architecture is not known. `Fragment` and
  `NoLongerInVersion` are Info.
- A risky option that is missing gives an Info finding for `Fragment` and `Unexplained`, and none if the text, version or
  architecture explains it.
- With the stage `Development`, findings about debug interfaces are Info. `Unknown` counts like `Production`, except for
  consoles in the command line: Low instead of Medium, as in `uboot-env-audit`.

## Built-in command line

`CONFIG_CMDLINE` is split like the kernel does it: at white space, double quotes keep it together, there is no
backslash, `--` ends the kernel's arguments, `-` and `_` are equal in names. systemd, dracut and the scripts of
initramfs-tools read all of `/proc/cmdline`, so after `--` these are judged too: words for init, `systemd.*`, `rd.*`,
`init`, `break`, `root`, `nfsroot`, `rw`, and secrets. How the text is used:

| Options | Use |
|---|---|
| CMDLINE_FORCE, CMDLINE_OVERRIDE | `Always`: only this text |
| CMDLINE_EXTEND; x86 with CMDLINE_BOOL and without CMDLINE_OVERRIDE | `Combined` with the arguments of the boot loader |
| CMDLINE_FROM_BOOTLOADER, CMDLINE_FALLBACK | `Fallback`: only without arguments of the boot loader |
| else, also if two of these contradict each other | `Unknown`. MIPS has further options for this, which the crate does not read |

Unless it is `Always`, a finding says that the boot loader can add or replace arguments. Every argument is judged alone, so
a later `selinux=1` does not hide `selinux=0`. `rw` and `ro` count only without a value. dm-verity with
`ignore_corruption` is High, with `check_at_most_once` Medium. `debugfs=on` is Medium, because it undoes
DEBUG_FS_ALLOW_NONE. If the use is `Always` and no `console=` is there, Linux chooses a console itself; that counts like
a console. Words longer than 512 bytes are judged by their beginning and reported,
except for arguments that are not in the table and hold no URL, such as partition tables.

`selinux=`, `enforcing=` and `apparmor=` take 0 (High) or 1 (fine), decimal, hexadecimal or octal. Anything else has no documented meaning:
Medium, not judged. `cfi=` is a list with commas; `off` and `warn` (report only) count wherever they stand. `sysrq_always_enabled` is Medium, Info in development. A debugger (`kgdboc`, `kgdboc_earlycon`, `ekgdboc`,
`kgdbdbgp`, `kgdbwait`, `kgdboc.kgdboc`, `xmon`, `ohci1394_dma=early`, `firewire_ohci.remote_dma`) is High, Info in development.
Named as not judged: `clearcpuid=`, `dm_verity.keyring_unsealed=`, `bpf.keyring_unsealed`, `initcall_blacklist=`,
`module.sig_enforce=0`, `dm_verity.require_signatures=0`.

A double quote that is never closed is Medium: the rest of the text is one argument. It is not looked for if there are more
than 1024 arguments.

Low instead of Medium: `init_on_free=0`, `proc_mem.force_override=always`, `iommu.strict=0`, `kvm.nx_huge_pages=off`,
`debug_boot_weak_hash`, `loadpin.exclude=`, `intremap=off` or `nosid`, `nointremap`, `pci=disable_acs_redir=`,
`efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`, and these values, which keep a part
of the protection: `spectre_bhi=vmexit`,
`spec_rstack_overflow=microcode` or `ibpb-vmexit`, `tsa=user` or `vm`, `indirect_target_selection=vmexit`, `rodata=noalias`,
`intel_iommu=igfx_off`, `tboot_noforce` or `nobounce`. For these parameters a value that is not documented is Medium, not judged: `nobp`,
`kvm-intel.vmentry_l1d_flush`, `kvm.nx_huge_pages`, `proc_mem.force_override`, `checkreqprot`, `iommu.passthrough`, `iommu.strict`,
`stack_guard_gap`. Reasons for each parameter are in the design notes of the crate.

Settings of `/proc/sys`, as `sysctl.NAME=` with `.` or `/` as separators, by the severities of `sysctl-config-audit.md`:

| Setting | Value: severity |
|---|---|
| `kernel.sysrq` | 0: nothing. 1, or a mask with 8 or 64: Medium. Mask of only 16, 32 and 128: Info. Other mask up to 511: Low. Development: Info |
| `kernel.randomize_va_space` | 0: Medium. 1: Low. 2: nothing |
| `kernel.unprivileged_bpf_disabled` | 0: Medium. 1, 2: nothing |
| `fs.suid_dumpable` | 0: nothing. 1: High. 2: Low |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | 0: Medium. 1: nothing |

Any other value of these settings has no documented meaning: Medium, not judged. That includes a number with a leading 0
whose octal and decimal readings differ. Other settings, and a setting without `=`: Info, not judged.

## Public API

```rust,ignore
pub fn audit_config<const N: usize>(text: &[u8], context: &Context) -> Report<N>;
pub fn visit_findings(text: &[u8], context: &Context, sink: impl FnMut(Finding)) -> Facts;
pub fn visit_options(text: &[u8], context: &Context, sink: impl FnMut(OptionReport)) -> Facts;

pub struct Context { /* stage, version, architecture, file kind; all optional */ }
pub struct Finding { pub severity: Severity, pub kind: FindingKind, pub option: Option<&'static str>, pub line: Option<u32> }
pub enum OptionState { BuiltIn, Module, No, NotSet, Value, Invalid, Missing(MissingReason) }
```

## Invariants

- No panic on any input. One pass over the text; the command line is walked twice more, the second time only to count quotes.
- No text of the file in any output. Exceptions, all numbers: kernel version, SysRq mask, line numbers, counts.
- `len + dropped` is the number of findings.
- What cannot be judged is a finding with `is_unknown() == true`.

## Resource limits

Text up to 1 MiB, 1024 arguments, words of 512 bytes. No allocation. RAM: see the README of the crate.

## Error model

No errors. A text that cannot be judged gives a finding.

## Dependencies / features

None. `alloc` and `std` are reserved. `proptest` for tests, `libfuzzer-sys` for the fuzz package.

## Licensing rationale

New code under MIT OR Apache-2.0. Names of options and their meaning are facts. No Kconfig help text is quoted.

## Threat model

- Hostile text: bounded work, checked access.
- A file made to look good: contradictions between the heading, the options and the caller make the fact unknown;
  duplicates, unreadable lines and old names are reported. A file that is simply false cannot be recognised.
- Leak of secrets: `CONFIG_CMDLINE` can hold passwords. Findings carry only names from the crate's own tables.

## Synthetic examples

```text
# CONFIG_STRICT_DEVMEM is not set   with CONFIG_DEVMEM=y    -> KCA-DEVMEM, high
CONFIG_MODULE_SIG=y                 without ..._FORCE       -> KCA-OFF, high
CONFIG_CMDLINE="console=ttyS0 nokaslr"                      -> KCA-CMDLINE, KCA-ARG (2)
```

## Acceptance cases

1. A hardened synthetic arm64 file gives only the note about its command line.
2. `=n`, "is not set" and a missing line give three different states.
3. The same missing option gives a different reason for: dependency off, wrong architecture, old version, fragment,
   complete file.
4. A truncated file is not complete, even if the caller says so.
5. Old names count in old versions and are stale in new ones.
6. A U-Boot, BusyBox or ESP-IDF file is refused.
7. A marker in the command line appears in no output.

## Validation status

NOT_RUN.
