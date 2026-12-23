# Specification: embedded-sec-uboot-env-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-53 |

## Problem

U-Boot reads its run-time settings from an environment: a block of `name=value` strings on flash, eMMC
or in a file. It decides whether the boot can be interrupted, where the kernel comes from, whether image
checks run, and which arguments the kernel gets. A device that was hardened in its build options can
still carry development settings there. The block is protected by a CRC, which detects damage and stops
nobody.

This crate reads the block from the owner's flash image, or the text that `printenv` / `fw_printenv`
prints, and returns typed findings. It is a hardening check for one's own device.

## Non-goals

- No description of how to break into a boot process, no writing or repairing of environments.
- No values: a report never contains one, apart from the exceptions listed under "Disclosure".
- No full shell parser, no execution, no evaluation of conditions.
- No check of the images that the boot commands load.
- No reading of devices or of `fw_env.config`, no search for an environment inside a full flash dump.

## Evidence of gap

Checked 2026-12-23 through `https://crates.io/api/v1/crates?q=<terms>`: `u-boot environment`, `uboot env`,
`fw_printenv`, `uboot`, `libubootenv`, `u-boot`, `bootargs`, `kernel command line parser`,
`kernel cmdline`; and the GitHub repository search: `u-boot environment rust`, `uboot-env language:Rust`
(no result printed for either). Negative results are not proof of absence.

| Crate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| fw_env | 0.1.0 | https://crates.io/crates/fw_env | Reads one environment block and finds a variable (`src/lib.rs` read) | std, file based. Reads only the first copy; its comments say that the redundancy flag is not handled. Prints the content of a malformed entry in its error. No text form, no findings | MIT (LICENSE read) |
| libubootenv, libubootenv-sys | 0.1.2, 0.1.1 | https://crates.io/crates/libubootenv | Bindings to the C library | std, needs the C library, returns values, no findings | GPL-2.0-or-later (Cargo.toml) |
| uboot-shell | 0.2.12 | https://crates.io/crates/uboot-shell | Talks to a U-Boot prompt | Needs a live console, no analysis (README and Cargo.toml read) | MIT (Cargo.toml) |
| fat-toolkit-bootloader and the other `fat-toolkit-*` crates | 2.1.0 | https://crates.io/crates/fat-toolkit-bootloader | Firmware emulation toolkit. Its README says that it finds CRC-valid U-Boot environments; `src/env.rs` renders environments for emulation | std, Rust 1.91; no posture findings seen in the crate that was opened; the other crates of the family were not read | FSL-1.1-ALv2 (Cargo.toml), not usable here |
| linux-kernel-cmdline | 0.1.1 | https://crates.io/crates/linux-kernel-cmdline | Splits a kernel command line | std and `anyhow`, Rust 1.87, no judgement | MIT OR Apache-2.0 (Cargo.toml) |
| embedded-sec-config-audit | this repo | ../crates/embedded-sec-config-audit | Build options | Nothing about the run-time environment | MIT OR Apache-2.0 |

Decision **CREATE**.

## Format facts and where they come from

The author did **not** open U-Boot and libubootenv source code, because both are copyleft. Facts come from
documentation, from an MIT crate, and where marked from general knowledge. The independent reviewer
(reviewer-58) read U-Boot v2025.10 for facts only and copied nothing. Facts marked "source" come from there and
can differ in other versions.

| Fact | Source |
|---|---|
| CRC-32 at the start; a bad CRC makes U-Boot use the compiled-in default, before relocation without a message | U-Boot `README`, section on the environment |
| CRC over everything after the header; one flag byte after the CRC in redundant environments; first empty string ends the list; name and value split at the first `=` | `fw_env` 0.1.0 (MIT) |
| Copy with the higher flag is current, 0 follows 255; one bad CRC selects the other copy | documentation of snapd's `ubootenv` package, https://pkg.go.dev/github.com/snapcore/snapd/bootloader/ubootenv |
| Second scheme for NOR flash with 1 = active and 0 = obsolete | source: `env/flash.c`, `tools/env/fw_env.c` |
| Byte order of the CRC follows the CPU | follows from `fw_env` reading it in native order; big-endian boards not confirmed |
| Unused space may be 0xFF or 0x00 | snapd documentation for 0xFF; 0x00 is an assumption |
| If a name occurs twice, the last one counts in U-Boot, and the first one before relocation | source: `lib/hashtable.c`, `env/common.c`. What `fw_printenv name` shows was not checked. The audit judges every occurrence |
| On import, blanks before a name are skipped, entries that begin with `#` and empty values are dropped, and one level of backslashes in values is removed. On export a backslash and the separator get a backslash, so `printenv` without a name shows a line end inside a value as backslash and line end | source: `lib/hashtable.c`, `cmd/nvedit.c` |
| `bootdelay`: seconds; 0 can still be stopped; -1 no autoboot; -2 no delay and no check. A device tree value overrides it | docs.u-boot.org, "Environment Variables" |
| `bootstopkey`, `bootdelaykey`, `bootstopkeysha256` (salt before `:`), `bootstopkeycrypt` | `doc/README.autoboot`, help texts in `boot/Kconfig` |
| `verify`: `n` or `no` switches the image checksum in `bootm` off | DENX "DULG" manual, UBootEnvVariables |
| `verify`: only a value that begins with 1, y, Y, t or T counts as yes; a missing variable counts as yes; everything else is no | source: `env_get_yesno`. In 2010 and 2012 only `n` meant no |
| `verify` off also skips the signature check of a FIT configuration, even if a key is required | source: `boot/image-fit.c` |
| `bootm` takes a separate device tree next to a signed configuration | source: `boot/image-fdt.c` |
| After failed boot commands U-Boot stays at the prompt | source: `common/main.c`, `common/autoboot.c` |
| `failbootcmd`, `fdt_fixup`, `localcmd`, `fastboot_bootcmd` are run as commands if U-Boot is built for it | source: `common/autoboot.c`, `boot/image-fdt.c`, `boot/pxe_utils.c`, `drivers/fastboot/fb_common.c` |
| In the old hush shell parentheses are ordinary characters and `#` starts a comment only at the start of a word; the simple shell knows only `;`, line ends and single quotes | source: `common/cli_hush.c`, `common/cli_simple.c` |
| `autostart`, `serverip`, `silent_linux`, `.flags`, `.callbacks`, `CONFIG_ENV_WRITEABLE_LIST` | docs.u-boot.org, "Environment Variables" and "Environment implementation" |
| `preboot`, `altbootcmd`, `menucmd`, `button_cmd_N`, `bootmenu_N`, `boot_targets` | docs.u-boot.org (altbootcmd: general knowledge) |
| `printenv` hides names that begin with `.` unless `-a` is given and ends with `Environment size: used/capacity bytes` | docs.u-boot.org, "printenv command" |
| Two shells; `;` runs the next command even after a failure; quoting; `#` after white space starts a comment | docs.u-boot.org, "Command-line Parsing", "source command" |
| Commands may be abbreviated | DULG, UBootCommandLineInterface |
| Legacy images cannot be signed and verified | docs.u-boot.org, "source command", "bootm command" |
| Kernel parameters | docs.kernel.org, `admin-guide/kernel-parameters` |
| `selinux=` and `enforcing=` take 0 or 1, defaults 1 and 0; `ro` and `rw` have no value; the command line is limited to between 256 and 4096 characters, depending on the architecture | the same, v7.0. That Linux ignores `ro` and `rw` with a value: reviews of `embedded-sec-device-tree-audit` and `embedded-sec-kernel-config-audit` |
| Without `console=` Linux takes the first device that can be a console, unless it is built with `CONFIG_NULL_TTY_DEFAULT_CONSOLE` | docs.kernel.org, `admin-guide/serial-console`, v7.0 |
| `ignore_corruption` lets reads of damaged blocks succeed; `check_at_most_once` checks a data block only at its first read | docs.kernel.org, `admin-guide/device-mapper/verity`, v7.0 |
| `sysctl.*=` writes a setting of `/proc/sys` before init starts; `.` and `/` are both separators. `sysrq_always_enabled` overrides `kernel.sysrq` | docs.kernel.org, `admin-guide/kernel-parameters`, v7.4.0 |
| `kernel.sysrq`: 0 off, 1 every function, otherwise a mask: 2 log level, 4 keyboard, 8 dumps, 16 sync, 32 read-only, 64 signals, 128 restart, 256 nicing. On a serial console the key is a break. The value does not limit `/proc/sysrq-trigger` | docs.kernel.org, `admin-guide/sysrq`, v7.4.0 |
| Values of `randomize_va_space`, `unprivileged_bpf_disabled`, `suid_dumpable`, `protected_symlinks`, `protected_hardlinks` | docs.kernel.org, `admin-guide/sysctl/kernel` and `fs`, v7.4.0 |
| 0x0B, 0x0C and 0xA0 separate arguments like a space | general knowledge, and review of `embedded-sec-device-tree-audit` |
| `emergency`, `rescue`, `single`, `systemd.unit`, `systemd.debug_shell`, `systemd.break` | kernel-command-line(7) of systemd |
| `rd.break`; `break` | dracut.cmdline(7); initramfs-tools(7) |
| `systemd.verity`, `rd.systemd.verity` | systemd-veritysetup-generator(8) |
| systemd, dracut and initramfs-tools do not stop at `--` | systemd v257 `src/basic/proc-cmdline.c`, `dracut-lib.sh` of dracut, `init` of initramfs-tools 0.140 |

## Public API (sketch)

```rust,ignore
pub fn inspect_image<'a>(first: &'a [u8], second: Option<&'a [u8]>, layout: &Layout) -> Result<Image<'a>, Error>;
pub fn audit_image<'a>(image: &Image<'a>, context: &Context) -> Report<'a>;
pub fn audit_text<'a>(text: &'a [u8], context: &Context) -> Report<'a>;
```

`Layout` holds size, redundancy, byte order and flag scheme, all optional. `Context` holds what the
environment cannot show: device stage, keyed autoboot, device tree boot delay, legacy images, required
signatures, write access from Linux, writeable list, whether the stored block is used at all.

## Input/output formats

### Binary

`crc32 (4) | flag (1, redundant only) | name=value NUL ... NUL | padding`

- Size and redundancy stated: checked exactly as stated. On a mismatch the crate also looks for
  parameters that do fit and names them, but does not audit the content, because the loader would not
  use it.
- Size not stated: every multiple of 256 bytes up to the input length, and the input length itself, is
  tried in one pass, with and without the flag byte. A hit is reported as detected, not as stated. Without a
  hit nothing can be told: a wrong assumption and damage look the same.
- One copy of a redundant pair: valid content is audited, but the crate says that it cannot know which
  copy is used.

| First | Second | Used |
|---|---|---|
| valid | valid | by flag; if the flags do not decide, both are audited |
| valid | broken or blank | first (and the other way round) |
| broken or blank | broken or blank | built-in default, which the crate cannot see |
| any | not verifiable | unknown; valid copies are audited |

### Text

A line begins a variable if the part before its first `=` is not empty and has only letters, digits and
`_ - . , : # + @ * ~ % ^ ?`. Other lines continue the value before them. This is a guess, so a value with
continuation lines gives a finding. Reading ends at the `Environment size:` line or at a NUL byte;
variables behind it give a finding. A warning that a default environment is shown gives a finding.

### Boot commands

Roots: `preboot`, `bootcmd`, `altbootcmd`, `failbootcmd`, `menucmd`, `button_cmd_N`, `localcmd`,
`fastboot_bootcmd`, `fdt_fixup`, and `bootmenu_N` after its title. The walk
follows `run`, `env run`, `boot`, `bootd` and stored variables in command position, up to 8 levels. A
variable that is being walked is not entered again.

Every finding from a command carries a `Reach`: `Direct`, `Fallback` (a boot command came before it),
`Conditional` (inside `if`, a loop, or after `&&`, `||`), `Possible` (comment, name built from a variable).
Conditions are never evaluated: all branches count. In a comment, unknown words give no finding.

Unknown is stated as `Unresolved` with a reason: variable in command position, unknown or ambiguous
command, run target built from a variable, missing or rewritten run target, value from a variable, word
over 64 bytes, load interface from a variable, name in `setenv` from a variable, kernel argument from an
unknown variable, value of a kernel argument without a documented meaning.

`run bootcmd_${target}` follows every variable whose name begins with `bootcmd_`.

### Kernel arguments

Checked where they are stored and where a followed script sets a variable with `args` in its name. A stored
variable counts as a list of arguments if its name begins with `bootargs`, or if its name contains `args`
(any case) and its value does not begin with a known command. The second rule leaves out variables such as
`mmcargs=setenv bootargs ...`, which are judged when a script runs them.
A word that is only a reference is followed up to 4 levels, in stored
variables and in values set by scripts. `name=${x}` takes the stored value of `x` up to the first blank that no quotes
protect; the rest is judged as further arguments. Any other mix of text and
references is not computed and counts as an unknown value. Hyphen and underscore are equal in names.
After `--` the kernel stops, but systemd, dracut and the scripts of initramfs-tools read all of `/proc/cmdline`. Checked
there: words for init, `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot`, `rw`, and names that look like a secret.

## Findings

Codes are stable. Severities are this crate's own grading, not a standard's. "load" means High, or Medium
if the caller states that signatures are required. "U" marks findings that say "not judged" rather than
"weak"; `Report::is_incomplete` is true if one of them is present. A finding with reach `Possible` is one
step less severe, but never below Info.

### Image and text

| Code | Kind | Severity | U | Condition |
|---|---|---|---|---|
| UEA-001 | CrcMismatch | High | | Size stated, CRC does not fit it |
| UEA-002 | CopyBlank | Low | | Copy is all 0xFF or all 0x00 |
| UEA-003 | NotVerified | High | U | Size not stated, no tried size fits |
| UEA-004 | OtherLayoutFits | Medium | | The copy does not fit as stated, but fits other parameters |
| UEA-005 | LayoutDetected | Info | | Copy valid; size or redundancy not stated, or CRC found in big-endian order without a stated order |
| UEA-006 | BuiltInDefaultUsed | High | U | No copy is usable. Medium with a reach: a script runs `env default` |
| UEA-007 | SelectionUndecided | Medium | U | Both copies valid, flags do not decide. Both are audited |
| UEA-008 | SecondCopyMissing | Medium | U | One copy supplied, and it has a flag byte or the layout states redundancy |
| UEA-009 | CopiesDiffer | Medium | | Both copies valid with different size or byte order |
| UEA-010 | OtherCopyNotAudited | Info | U | Both copies valid, the flags select this one |
| UEA-011 | InputBeyondEnvironment | Low | U | Non-blank bytes behind the environment |
| UEA-012 | EndMarkerMissing | Medium | | No empty string before the end of the block |
| UEA-013 | ResidualData | Low | | Non-blank bytes behind the end marker |
| UEA-014 | EntryMalformed | Low | U | Entry without `=` or without a name |
| UEA-015 | NameUnusual | Low | | Name has other characters than those listed under "Text" |
| UEA-016 | NameDuplicated | Medium | | Same name as an earlier variable |
| UEA-017 | NoVariables | High | U | Audited input without a variable; the audit of this input ends here. Also if no copy could be audited and it is not known what the loader uses |
| UEA-018 | TextNotRead | Medium | U | Variables behind the end of the text, or data behind a NUL |
| UEA-019 | TextLinesSkipped | Medium | U | Lines with `=` before the first variable that are not a variable |
| UEA-020 | DefaultEnvironmentShown | High | U | The text warns that a default environment is shown |
| UEA-021 | ValueBoundaryGuessed | Low | U | Value has continuation lines |
| UEA-078 | ValueEscaped | Low | U | Stored value with a backslash. It is judged as written, but U-Boot removes one level of backslashes |

### Context

| Code | Kind | Severity | U | Condition |
|---|---|---|---|---|
| UEA-022 | StoredEnvironmentUnused | High | U | Caller: stored block is not used |
| UEA-023 | WritableFromLinux | Medium | | Caller: read and write |
| UEA-024 | LinuxAccessUnknown | Low | U | Not stated |
| UEA-025 | WriteableListEnforced | Info | | Caller: only listed variables are loaded |

### Settings

Judged for every stored occurrence, and for values that a followed script sets with `setenv`. In the second
case the finding has a reach and names the variable that holds the script.

| Code | Kind | Severity | U | Condition |
|---|---|---|---|---|
| UEA-026 | AccessListStored | Medium | | `.flags` or `.callbacks` present |
| UEA-027 | AutobootInterruptible | keyed: Low; not stated: Medium; not keyed: High; development: Info | | `bootdelay` is a number from 0 |
| UEA-028 | AutobootDisabled | High; development: Info | | `bootdelay` is -1 |
| UEA-029 | BootDelayUnclear | Medium | U | `bootdelay` is another negative number or no plain decimal number |
| UEA-030 | BootDelayMissing | Medium | U | No `bootdelay` stored and none from the device tree |
| UEA-031 | StopStringPlain | High | | Name begins with `bootstopkey` or `bootdelaykey` and is not one of the next row; value not empty |
| UEA-032 | StopStringHashed | with salt: Low; without: Medium | | `bootstopkeysha256` (salt if the value has `:`), `bootstopkeycrypt` (always counted as salted) |
| UEA-033 | ImageCheckOff | High | | `verify` is not empty and begins with anything else but 1, y or t (any case) |
| UEA-034 | ImageCheckUnclear | Medium | U | `verify` is empty (dropped when loaded, but "no" if a script sets it) or has a reference |
| UEA-035 | AutostartEnabled | Medium | | `autostart` begins with 1, y or t |
| UEA-043 | NetworkTarget | load | | A word in `boot_targets` begins with pxe, dhcp, net, eth, tftp or http |
| UEA-045 | UsbTarget | load | | A word in `boot_targets` begins with usb |
| UEA-056 | NetworkUpdateFile | load | | `updatefile` present and not empty |
| UEA-057 | NetworkConsole | High | | `stdin`, `stdout` or `stderr` lists `nc` |
| UEA-058 | UsbKeyboard | Medium | | `stdin` lists `usbkbd` |
| UEA-059 | ConsoleSilent | Info | | `silent` present |
| UEA-060 | NetworkSettings | Low; development: Info | | One of the address variables in `names.rs` is set |
| UEA-061 | SecretStored | High | | Name or value looks like a secret (see below), value not empty |

- `bootdelay` -2 gives no finding: it is the documented setting without a check for a key.
- A device tree `bootdelay` from the context replaces the stored one; its finding names no variable.
- References in `boot_targets` give `Unresolved(ValueFromVariable)`. So does a judged setting that a script
  sets to a value with a reference, or with `setexpr`.
- Secret by name, any case: contains `passw`, `passphrase`, `psk`, `secret`, `token`, `credential`, `private`,
  `privkey` or `wpa`; or has the word `pass`, `pw`, `pwd`, `pin`, `key` or `auth`; or ends in `key`
  (not `menukey`, `hotkey`, or the stop strings above). By value: a PEM private key header, or a URL with
  `user:password@`.

### Boot commands

| Code | Kind | Severity | U | Condition |
|---|---|---|---|---|
| UEA-036 | LegacyImagePossible | caller: accepted High, not accepted no finding; not stated Low | | `bootm` whose image argument has neither `#` nor `:` |
| UEA-037 | ImageWithoutConfiguration | Medium | | `bootm` with `address:image`, or with a further argument other than `-` that has no `#` |
| UEA-038 | UnsignedFormat | Medium | | `bootz`, `booti`, `bootelf`, `bootvx`, `zboot`, `go` |
| UEA-039 | EfiBoot | Low | | `bootefi` |
| UEA-040 | StandardBootScan | Medium | | `bootflow` with a sub-command other than list, info, select, cmdline |
| UEA-041 | MenuShown | Medium | | `bootmenu`, `eficonfig`, `cedit` |
| UEA-042 | NetworkLoad | load | | `tftpboot`, `tftpput`, `tftpsrv`, `dhcp`, `dhcp6`, `bootp`, `rarpboot`, `nfs`, `wget`, `pxe` |
| UEA-044 | UsbLoad | load | | `usbboot`, `usb read`, or a file command with interface `usb` |
| UEA-046 | SerialLoad | load | | `loadb`, `loads`, `loadx`, `loady` |
| UEA-047 | MmcLoad | Info | | A file command with interface `mmc` |
| UEA-048 | DeviceMode | High | | `ums`, `dfu`, `fastboot`, `rockusb`, `sdp`, `thordown` |
| UEA-049 | ExternalScript | load | U | `source`, `autoscr` |
| UEA-050 | ExternalBootConfiguration | `pxe`: load; `sysboot`: Medium | U | `pxe`, `sysboot` |
| UEA-051 | EnvironmentImported | High | U | `env import`, `env load` |
| UEA-052 | EnvironmentSaved | Low | | `saveenv`, `env save` |
| UEA-053 | BootCommandRewritten | Low | | A script sets a root or a name that begins with `bootcmd`. The new value is followed |
| UEA-054 | UserInput | Medium | | `askenv`, `editenv`, `env ask`, `env edit` |
| UEA-055 | BootCommandMissing | Medium | U | No `bootcmd` with a value |

### Kernel arguments

| Code | Kind | Severity | U | Condition |
|---|---|---|---|---|
| UEA-062 | SecretInKernelArguments | High | | Parameter name looks like a secret and has a value |
| UEA-063 | InitShell | High | | `init=` or `rdinit=` names a shell |
| UEA-064 | InitReplaced | Low; value not known: Medium | | `init=` or `rdinit=` names something else |
| UEA-065 | MaintenanceShell | High | | Rescue parameters of systemd, dracut, initramfs-tools; `systemd.unit` with rescue, emergency or debug |
| UEA-066 | RootWritable | Medium | | `rw` without a later `ro` (with a value, both do not count), no integrity hint, root not on the network |
| UEA-067 | RootIntegrityNotSeen | Low | | `root=` without `rw`, no integrity hint, root not on the network |
| UEA-068 | RootOnNetwork | High | | `nfsroot`, `cifsroot`, `root=` with nfs or cifs |
| UEA-069 | ProtectionOff | Medium; a part of a protection, see below: Low; SELinux, AppArmor, LoadPin, IPE, IMA, EVM, systemd's verity set-up, `ignore_corruption` of dm-verity: High; `sysctl.*=`: see below | | Table in `kernel.rs`; weak options of dm-verity and settings of `/proc/sys`, see below |
| UEA-070 | KernelDebugger | High; development: Info | | `kgdboc`, `kgdboc.kgdboc`, `kgdboc_earlycon`, `ekgdboc`, `kgdbdbgp`, `kgdbwait`, `xmon`, `ohci1394_dma=early`, `firewire_ohci.remote_dma` |
| UEA-071 | KernelConsole | production: Medium; development: Info; not stated: Low | | `console` (not empty, `null` or `ttynull`), `earlycon`, `earlyprintk`, `netconsole`, `netconsole.netconsole` |
| UEA-072 | KernelVerbose | Info | | `debug`, `ignore_loglevel`, `printk.ignore_loglevel`, `initcall_debug`, `loglevel` from 7 |
| UEA-073 | KernelParameterNotJudged | Info | U | `lsm`, `security`, `bootconfig`, `clearcpuid`, `dm_verity.keyring_unsealed`, `bpf.keyring_unsealed`, `initcall_blacklist`, `module.sig_enforce=0`, `dm_verity.require_signatures=0`, other `systemd.unit`, `sysctl.*` for settings that are not listed below or without `=` |
| UEA-074 | KernelArgumentsNotSeen | Low | U | No list of arguments stored or set by a followed script, or only empty ones |
| UEA-079 | KernelConsoleDefault | production: Medium; development: Info; not stated: Low | | `bootargs` has arguments but no `console=`, and every part of it is known. An empty value or `null` counts as named |
| UEA-080 | KernelArgumentsLong | Low | | List of about 1024 bytes or more, with the lists that it refers to |
| UEA-081 | KernelSysRq | `sysrq_always_enabled`: Medium; `sysctl.kernel.sysrq=`: see below; development: Info | | SysRq functions enabled |
| UEA-082 | KernelQuoteOpen | Medium | | A double quote in the stored `bootargs` is never closed. Not for scripts or other variables |

Low in UEA-069: `init_on_free=0`, `proc_mem.force_override=always`, `iommu.strict=0`, `kvm.nx_huge_pages=off`,
`debug_boot_weak_hash`, `loadpin.exclude=`, `intremap=off` or `nosid`, `nointremap`, `pci=disable_acs_redir=`,
`efi=no_disable_early_pci_dma`, `slab_merge`, `slub_merge`, `mem_encrypt=off`, `nopku`, and these values, which keep a part
of the protection: `spectre_bhi=vmexit`,
`spec_rstack_overflow=microcode` or `ibpb-vmexit`, `tsa=user` or `vm`, `indirect_target_selection=vmexit`, `rodata=noalias`,
`intel_iommu=igfx_off`, `tboot_noforce` or `nobounce`. For these parameters a value that is not documented is unresolved: `nobp`,
`kvm-intel.vmentry_l1d_flush`, `kvm.nx_huge_pages`, `proc_mem.force_override`, `checkreqprot`, `iommu.passthrough`, `iommu.strict`,
`stack_guard_gap`. Reasons for each parameter are in the design notes of the crate.

An integrity hint is `roothash=` with a value, or `dm-mod.create=` or `dm=` with a verity target. For
`roothash=${x}` and `dm=${x}` the value of `x` counts; if it is not known, the argument is unresolved and no hint.

The weak options of dm-verity are `ignore_corruption` (High) and `check_at_most_once` (Medium), in any case and with
hyphens or underscores. They are looked for in `dm-mod.create=`, `dm=`, `systemd.verity_root_options=` and
`systemd.verity_usr_options=`, and in words without `=`. The integrity hint stays, because the check is there.

`selinux=`, `enforcing=` and `apparmor=` with the number 0 give UEA-069, with the number 1 nothing. Numbers can be decimal,
hexadecimal (`0x`) or octal (leading 0). Anything else (`2`, `no`, `on`, no value behind `=`) is unresolved, because only
0 and 1 are documented. `cfi=` is a list with commas; `off` and `warn` (report only) give UEA-069 wherever they stand.

Settings of `/proc/sys`, as `sysctl.NAME=` with `.` or `/` as separators. The severities are those of
`sysctl-config-audit.md`:

| Setting | Value: severity |
|---|---|
| `kernel.sysrq` | UEA-081. 0: nothing. 1, or a mask with 8 or 64: Medium. Mask of only 16, 32 and 128: Info. Other mask up to 511: Low |
| `kernel.randomize_va_space` | UEA-069. 0: Medium. 1: Low. 2: nothing |
| `kernel.unprivileged_bpf_disabled` | UEA-069. 0: Medium. 1, 2: nothing |
| `fs.suid_dumpable` | UEA-069. 0: nothing. 1: High. 2: Low |
| `fs.protected_symlinks`, `fs.protected_hardlinks` | UEA-069. 0: Medium. 1: nothing |

Any other value of these settings is unresolved, also a number with a leading 0 whose octal and decimal readings
differ.

### Gaps in the audit

| Code | Kind | Severity | U | Condition |
|---|---|---|---|---|
| UEA-075 | Unresolved(reason) | Medium | U | See "Boot commands" and "Kernel arguments" under "Input/output formats" |
| UEA-076 | RunCycle | Info | | A variable runs itself, directly or through others |
| UEA-077 | LimitReached(limit) | Medium | U | A bound under "Resource limits" was reached |

## Disclosure

Report, `Debug` and `Display` contain: variable names, lengths, counts, the flag byte, names of U-Boot
commands and kernel parameters from this crate's own tables, and **one value: the number in `bootdelay`**.

A name is withheld if it may be part of a value: in the text form, an entry whose first line has only `=` and
blanks behind the name, because the last line of a multi-line Base64 value looks like that. Lines that follow such an entry do not change this.
Other lines of a multi-line value that contain `=` can still look like a variable, and their left part is shown.

## Invariants

- No panic and no allocation for any input.
- A block whose CRC does not fit is never audited and never silently ignored.
- An input without a single variable gives a finding.
- If the list of findings is full, severe findings replace less severe ones and the number of lost ones is
  reported.

## Resource limits

64 findings, 8 levels of `run`, 48 visited variables, 32 names set by scripts, 512 variables checked for
duplicates, 4 levels and 4096 words of kernel arguments, 512 variable lookups, 256 bytes in `${...}`. Reaching a limit gives a
finding; a longer reference counts as unknown. RAM estimate on a 64-bit host: report about 3.6 KiB, audit state about 2.3 KiB, stack perhaps
15 KiB at the deepest nesting; less on 32 bit. Not measured.

## Error model

`Error::SizeTooSmall`, `Error::Truncated`, `Error::LayoutConflict` for binary input. Text input cannot fail.
Everything else is a finding.

## Dependencies / features

None at run time. No Cargo features. Dev: `proptest`. Fuzz: `libfuzzer-sys`.

## Licensing rationale

Written from documentation; MIT OR Apache-2.0. No text, comments or code of U-Boot, libubootenv or the
kernel were copied. Variable, command and parameter names are interface facts.

## Threat model

- Hostile block or text: bounded work, no panic, no value in the output.
- Settings written to avoid a finding: quotes, backslashes, abbreviations, comments, duplicates,
  references and nested `setenv` are handled or reported as unresolved. Remaining gaps are listed in the
  README.
- Someone who can write the environment can change it after the audit. The CRC does not prevent that.

## Synthetic examples

All blocks are built in the tests with invented names and documentation addresses (RFC 5737).

## Acceptance cases

Each finding on and off; every selection row; both byte orders; size stated, detected, wrong; truncation at
every length; end marker missing; residual data; text with CRLF, size line, multi-line values; run cycles
and depth; quoting variants; capacity; no value of a synthetic secret in `Debug` or `Display`.

## Validation status

NOT_RUN.
