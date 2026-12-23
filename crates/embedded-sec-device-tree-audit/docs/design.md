# Design

## Problem

Say, offline and without trusting the file, whether a U-Boot control tree insists on signed images, and what a Linux
device tree opens, switches off or gives away.

## Non-goals

No signature verification, no statement that a boot chain is secure, no editing, no overlays, no binding checks.

## Evidence of gap

Checked 2026-12-23. The tables are in `../../specifications/device-tree-audit.md`. In short: sound parsers exist
(`dtoolkit`, `device_tree_blob`), but need Rust 1.88 and refuse unusual trees. `kawal` checks a few Android kernel arguments
and reserved memory with external programs. Nothing was found for the control tree of U-Boot.

## Modules

| Module | Content |
|---|---|
| `tree`, `text`, `error` | Header, one linear check of the structure block, lazy iterators, libfdt lookup, escaped names |
| `locate` | Device trees inside a larger file |
| `context` | Purpose, stage, keyed autoboot, work budget |
| `finding` | Table of kinds, places, bounded list |
| `audit` | Entry point, report, budget, shared look-ups |
| `key`, `control` | Keys, pre-load signature, `/config` |
| `kernel` | Splitting of kernel arguments, table of parameters |
| `linux`, `memory` | `/chosen`, devices, `/reserved-memory` |

## Invariants

- No panic, `unsafe`, recursion or allocation on any input.
- `Tree::parse` walks the structure block once and cuts it at the first defect. For each property it looks at up to
  256 bytes of its name.
- Every token moves the offset forward, so each walk ends.
- The unit of payment is the weight of the whole tree: its tokens plus a sixteenth of the bytes of its structure block. Each
  part of the audit pays for its walks in advance, rounded up. Two things are paid for separately: the bytes of
  `bootargs`, and the comparison of all pairs of reserved regions, which counts the length of the values too.
- A part that cannot pay is left out and gives `DTA-009`. The other parts still run.

## Report size (estimates, 64-bit / 32-bit)

| Part | Bytes |
|---|---|
| `Place` | 72 / 52 |
| `Finding` | 96 / 68 |
| 48 findings | 4608 / 3264 |
| `Tree` and the rest | about 180 / 120 |

The layout was estimated by hand; the compiler may choose another one.

## Decisions

- **Own reader.** The findings depend on what libfdt sees: first match, unit addresses, hidden properties.
- **Purpose as an argument without a default.** A guess would either hide `DTA-011` or report it for every Linux tree.
- **`DTA-020` always appears next to a required key.** The good result must not look like a proof.
- **Findings per kind and subject.** `nokaslr` and `selinux=0` are two findings. A full list keeps the severe ones and
  `is_complete` becomes `false`.
- **No `NoKeys` for a damaged tree.** The key can be behind the defect. `DTA-002` is High already.
- **A `kaslr-seed` of zeros is Info.** U-Boot replaces it, so it is a common placeholder, and Linux does not use it. U-Boot
  keeps another value, and then every device starts with the same one. Linux takes an `rng-seed` of zeros like any
  other, so that is Medium.
- **No console named gives `DTA-053`,** because Linux then uses the first console that registers. Only with kernel
  arguments: without them (`DTA-032`) the loader decides.
- **`config@0` gives `DTA-026` and `DTA-030`,** because U-Boot with a live tree does not find it.
- **An unterminated `status` counts as enabled,** and an undefined value as disabled with a finding. Kernels
  differ on the first; for the second, the kernel read does not use the device.
- **`console=null` hides `stdout-path`,** because Linux takes the console from the tree only without a `console=`
  parameter.
- **Two key nodes with the same name give no finding.** U-Boot goes through all subnodes to find the required keys, so
  both count.
- **Regions with several `reg` entries give `DTA-051`,** because Linux v7.3 reserves only the first one.
- **`selinux=`, `enforcing=` and `apparmor=` take a number.** The kernel documents 0 and 1 only. Another number, or a word
  such as `no` or `on`, is not judged as off or on; it gives `DTA-055`. The kernel may keep its default, which is permissive
  for `enforcing`. `embedded-sec-avb-vbmeta-inspect` does the same for the first two.
- **`--` ends only what the kernel reads.** systemd, dracut and the scripts of initramfs-tools go through all of
  `/proc/cmdline`. So `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot` and `rw` are judged there too, and so are names
  that look like a secret. `ro` and `roothash=` do not count there: they would hide a finding, and without an initramfs
  nothing reads them.
- **SysRq is Medium at most and has its own code.** It needs a keyboard or a serial console and gives dumps, signals and
  a restart, but no shell and no files. A debugger can change memory, so it is High (`DTA-042`). In development both are
  Info, like a console. For masks: 1, or a mask with 8 (dumps) or 64 (signals), is Medium; only 16, 32 and 128 (sync,
  read-only, restart) is Info; anything else is Low. `embedded-sec-sysctl-config-audit` has the same scale.
- **A small table for `sysctl.*=`.** It has six settings that one number decides, with the severities of
  `embedded-sec-sysctl-config-audit`. The crates have no path dependencies on each other, so the table is repeated. All
  other settings stay "not judged", which is a finding. A value without a documented meaning is Medium like every unclear
  argument; that crate has High for `suid_dumpable`, its worst value. A hyphen in the name of a setting is not an
  underscore, because the name is that of a file.
- **A weak dm-verity is still an integrity check.** `DTA-038` and `DTA-039` say that no check is visible, which would be
  wrong. `DTA-041` names the option.
- **A quote in `bootargs` that is never closed gives `DTA-056`, Medium.** Everything behind it belongs to one argument, so a
  protection that stands there has no effect. `embedded-sec-avb-vbmeta-inspect` has the same severity.

## Compared with `embedded-sec-uboot-env-audit`

Both crates judge kernel arguments. The table of parameters, the severities, the shells, the blanks, `ro` and `rw` with a value,
`selinux=`, `sysctl.*=`, the weak options of dm-verity and the words after `--` are the same. If you change one of them
here, change it there too. The remaining differences have a reason:

| Point | Here | There | Reason |
|---|---|---|---|
| Value that is not known | does not occur | Unresolved, Medium; `init=` Medium | Only an environment has references, and words are cut at 64 bytes |
| Quotes | read as the kernel does | in a `setenv` all quotes are dropped, single quotes too; elsewhere double quotes are removed everywhere in a word | The shell of U-Boot takes a level of quotes away first |
| Weak options of dm-verity | only in the value of the parameter | also in words without `=` | Without its quotes, a table falls apart into words |
| Length from which the list may be cut | bytes of the property | sum of the words with one blank each | The list there is put together from several variables |
| No console named | also looks at `stdout-path` | only for `bootargs` with every part known | `stdout-path` is in the device tree |
| Secret in a URL | `DTA-034` on the argument list | on the variable | The value of every variable is searched there |
| `bootstopkey...`, `bootdelaykey...` | a secret by name | not a secret by name, they have their own findings | They are variables of U-Boot, not kernel parameters |
| Quote that is never closed | in the whole property | only in the stored `bootargs` | A variable can hold a part of the list, and in a script the shell removes quotes first |

`embedded-sec-kernel-config-audit` has the same table for the built-in command line. Its design notes list what differs
there.

`clearcpuid=` and `dm_verity.keyring_unsealed=` are "not judged" in all three crates. The first depends on the CPU feature
that it names, the second on what user space does before it closes the keyring.

## Decisions about single kernel parameters

The same in all three crates. Facts are from the kernel documentation of v5.10, v5.15, v6.1, v6.6, v6.12, v6.18, v7.0 and
v7.4. The severities are our own judgement:

- High: access control is off, or a debugger can change memory (Info in development).
- Medium: a protection is off, or a value has no documented meaning.
- Low: a part of the protection stays, few programs use it, or the argument only brings back the usual default of a
  kernel that was built more strictly.
- Info, not judged: the effect depends on something that the argument does not show.

| Argument | Severity | Reason |
|---|---|---|
| `init_on_free=0` | Low | Off is the usual default. The argument undoes `INIT_ON_FREE_DEFAULT_ON` |
| `proc_mem.force_override=always` | Low | Since 6.12. `always` was the default of the build up to 7.0, and the writer needs the right to trace the process |
| `iommu=off` or `soft`, `intel_iommu=off`, `amd_iommu=off` | Medium | The IOMMU is not used, so devices reach all of the memory. `iommu=` is for x86; PowerPC only knows `nobypass`, which is harmless |
| `iommu.passthrough=1`, `iommu=pt` | Medium | Devices that Linux trusts reach all of the memory. The others stay limited |
| `arm-smmu.disable_bypass=0` | Medium | Arm SMMU v1 and v2. Devices that Linux did not attach pass the SMMU without a check. The default is 1 |
| `iommu.strict=0` | Low | A device can use an old mapping for a short time. This is the default on x86 and S390 |
| `intremap=off` or `nosid`, `nointremap` | Low | x86. A device can send interrupts that are not its own. Its access to memory stays limited |
| `pci=disable_acs_redir=` | Low | The named PCI devices are no longer isolated from each other |
| `efi=no_disable_early_pci_dma` | Low | Undoes `EFI_DISABLE_PCI_DMA`, which few kernels have |
| `slab_merge`, `slub_merge` | Low | Undoes a build without `SLAB_MERGE_DEFAULT`. An overflow of the heap then reaches more kinds of objects |
| `mem_encrypt=off` | Low | AMD. Up to 6.6 a kernel could be built with encryption on by default; in 6.12 it is off |
| `nopku` | Low | x86. Memory protection keys are off. Few programs use them |
| `kvm.nx_huge_pages=off` | Low | x86. A guest can stop the host, but not read its memory |
| `kvm-intel.vmentry_l1d_flush=never` | Medium | A guest can read data of the host |
| `checkreqprot=1` | Medium | SELinux checks what the program asked for and not what the kernel does. Newer kernels (since 2023) ignore it |
| `nobp=0` | Medium | S390. Only 0 is documented, so `nobp=1` is unclear |
| `slab_debug`, `slub_debug` | Medium | From 6.18 on, documented to switch off the hashing of pointers. Older documents do not say it, so the finding can be too strict there |
| `kasan=off` | Medium | With memory tagging it is a protection for production, on by default |
| `stack_guard_gap=` below 256 | Medium | 256 pages is the default |
| `debug_boot_weak_hash` | Low | Pointers are still hashed, but early in the boot with a weaker function |
| `trusted.debug`, `trusted.dcp_skip_zk_test` | Medium | Trusted keys are printed, or a check for a test key is skipped |
| `apparmor.enabled=0`, `loadpin.enforce=0`, `loadpin.enabled=0` | High | Access control is off. The name for LoadPin was `enabled` in 5.10 |
| `loadpin.exclude=` | Low | LoadPin stays on for the other kinds of files |
| `xmon`, `ohci1394_dma=early`, `firewire_ohci.remote_dma`, `kgdboc.kgdboc=` | High | They give access to memory like a debugger. Only `xmon=off` is harmless; `xmon=nobt` just turns a backtrace off |
| `initcall_blacklist=` | Info | The effect depends on the function that it names |
| `bpf.keyring_unsealed` | Info | 7.4. It depends on what user space does with the keyring, as for dm-verity |
| `dm_verity.require_signatures=0` | Info | 7.4. Off is the default, and a build that demands signatures cannot be changed by it |
| `module.sig_enforce=0` | Info, was High | Only switching on is documented. With `MODULE_SIG_FORCE` the check always stays on; without it, off is the default |

**A part of a protection is Low:** `spectre_bhi=vmexit`, `spec_rstack_overflow=microcode` or `ibpb-vmexit`, `tsa=user` or `vm`,
`indirect_target_selection=vmexit`, `rodata=noalias`, `intel_iommu=igfx_off`, `tboot_noforce` or `nobounce` (only in 5.10).
Such a value can be enough for a device without guests, but the default covers more. Values that are the default or protect
as well give nothing, such as `spectre_v2_user=prctl`. `mitigations=auto` with exceptions stays Medium, because it covers
all vulnerabilities.

**Words for "off":** a yes/no parameter of the kernel looks at the first letters. Since 7.0 a `d` or `D` also means off, so
`kpti=disable` is reported, for every version. Parameters of systemd do not follow this rule.

**Long names:** a parameter of a built-in module can be written as `module.parameter=`; the general rule is in
`kernel-parameters.rst`. So `kgdboc.kgdboc=`, `netconsole.netconsole=`, `printk.ignore_loglevel` and `apparmor.enabled=` have
the result of the short form. One difference: `apparmor.enabled=N` is off, `apparmor=N` is unclear. The AppArmor wiki
describes Y and N for the long form, and the kernel documentation 0 and 1 for the short one.

**Left out:**

- Not weaker, or the usual default: `lockdown=`, `riscv_isa_fallback`, `swiotlb=noforce`.
- The documentation does not say what is lost, or it depends on the firmware or the device: `pci=config_acs=`,
  `dis_ucode_ldr`, `random.trust_cpu`, `random.trust_bootloader`, `usbcore.authorized_default`.
- Small effect or a special use: `init_pkru`, `no_file_caps`, `ima=off` (for kernels that write a crash dump), `tsx=on`,
  `bdev_allow_write_mounted`, `coresight_cpu_debug.enable`, `kunit.enable`, `sev=nosnp`.
- For `/dev/mem`, only `iomem=relaxed` is documented. It was in the table before.

**Open points:**

- `hash_pointers=always` cancels the effect of `slab_debug` on pointers. This is not taken into account, because every
  argument is judged by itself.
- For parameters that weaken when they are on, such as `trusted.debug`, `=disable` still counts as on. That is a finding too
  many.
- KASAN with hardware tags can be weakened in part (`kasan.mode=async`, `kasan.write_only=on`, `kasan.vmalloc=off`,
  `kasan.page_alloc.sample=`). These parameters give no finding.

## Error model

`Error` only for a header, block or root node that cannot be read. Every later defect is a finding.

## Dependencies and features

None. Dev: `proptest` 1. Fuzz: `libfuzzer-sys` 0.4 in a separate crate.

## Threat model

The blob is attacker-controlled. Considered: offsets and lengths outside the blocks, overlapping blocks, missing
terminators, unknown tokens, deep nesting, duplicates, unit addresses, hidden properties, very many nodes and regions
(budget), control characters in names (escaped), a flood of findings. Not covered: a control tree that is replaced after
the audit.

## Open questions

- Should the memory reservation block be compared with `/reserved-memory`?
- Should the debug module of RISC-V be added? Its `compatible` was not checked in a source.
- Should overlays be judged? They can add `bootargs` or enable a node.
