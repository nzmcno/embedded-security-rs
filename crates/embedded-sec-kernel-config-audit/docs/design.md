# Design

## Problem

Find settings that weaken a device in the `.config` of one's own embedded Linux kernel, and be honest about options that are not in the text. Specification with sources, versions and reading rules: `../../../specifications/kernel-config-audit.md`.

## Structure

| Module | Role |
|---|---|
| `context` | What the caller knows, and what the audit assumed |
| `symbol` | Table of options: name, type, versions, architectures, dependencies |
| `scan` | One pass over the text. Private; types with parts of the text have no `Debug` |
| `audit` | Entry points, reasons for missing options, judgement |
| `arguments` | Built-in command line |
| `finding` | Findings, severities, report |

## Decisions

- **Missing has a reason.** The order is fixed: dependency, architecture, version, then the kind of the text. The first ones hold for a fragment too.
- **Complete needs proof:** heading, end, a line "is not set", and a line for four options that the build always writes. The caller can replace only the heading. Otherwise a truncated file would turn unknown options into "probably off".
- **Missing without a reason counts as off** in a complete text of a known version and architecture. Kconfig writes a line for every option that can be chosen, so a missing one is not active. `DependencyOff` counts as off too, and the effect is the same. With an unknown version or architecture the option can have another name, so it is one step less.
- **Contradictions make a fact unknown.** The crate does not decide who is right.
- **The configuration of another project is refused**, because its missing options would look like weaknesses of a kernel.
- **Several names of one protection:** a name that is off counts more than another one that is on. A name that this version no longer has counts nothing and is reported.
- **Options from later versions count if they are written**, because stable and vendor kernels take them over.
- **Lockdown lowers findings only if it surely starts:** `SECURITY`, the module, `..._EARLY` and a forced mode are all written as on. It does not lower `KEXEC_FILE` without `KEXEC_SIG`, because the kernel does not ask it there. Otherwise its start depends on a list that is not judged.
- **`KEXEC_SIG` is not enough** for `KEXEC_FILE`: without `..._FORCE` an image without a signature still loads.
- **The command line is judged word by word**, like the boot arguments in `uboot-env-audit`, so that a later argument cannot hide an earlier one.
- **The numeric value of `MAGIC_SYSRQ_DEFAULT_ENABLE` is returned.** It is a bit mask and cannot hold a secret in practice. Other values are not returned.
- **A full report keeps severe findings**, because notes about missing options can be many.
- **`selinux=`, `enforcing=` and `apparmor=` take a number.** The kernel documents 0 and 1 only. Anything else, such as `no`, `on` or `2`, is `ValueUnclear`. The kernel may keep its default, which is permissive for `enforcing`.
- **SysRq is Medium at most.** It needs a keyboard or a serial console and gives dumps, signals and a restart, but no shell and no files. A debugger can change memory, so it is High. In development both are Info. One scale for the default mask and for `sysctl.kernel.sysrq=`: 1, or a mask with 8 or 64, is Medium; only 16, 32 and 128 is Info; other documented masks are Low.
- **A small table for `sysctl.*=`**, with the severities of `embedded-sec-sysctl-config-audit`. The crates have no path dependencies on each other, so it is repeated. A hyphen in the name of a setting is not an underscore, because the name is that of a file.
- **`--` ends only what the kernel reads.** systemd, dracut and the scripts of initramfs-tools go through all of `/proc/cmdline`. So `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot` and `rw` are judged there too, and so are secrets. `ro` and `roothash=` do not count there: they would hide a finding, and without an initramfs nothing reads them.

## Compared with `embedded-sec-uboot-env-audit` and `embedded-sec-device-tree-audit`

The table of kernel arguments, `selinux=`, `sysctl.*=`, the weak options of dm-verity, `ro` and `rw` with a value, the shells and the words after `--` are the same in all three. If you change one of them here, change it there too. The remaining differences have a reason:

| Point | Here | There | Reason |
|---|---|---|---|
| `dm-mod.create=`, `dm=` | also "not judged" | only an integrity hint and its weak options | The table is not read any further, and a finding here says so |
| Length | an argument of more than 512 bytes | the whole list from 1024 bytes, and in the environment words of more than 64 bytes | A fixed buffer for a word; the limit of the whole line is not known |
| No console named | only if the built-in text is the only one | also in other cases | The boot loader can name one |
| Quote that is never closed | `KCA-ARG`, not looked for behind 1024 arguments | a code of its own | All arguments have one code here, and the limit is a finding |
| `systemd.unit=`, `rd.systemd.unit=` | rows of the table | judged in code | How the crates are divided; the results are the same |

A quote that is never closed is Medium, as in `embedded-sec-avb-vbmeta-inspect`. Everything behind it belongs to one argument, so a protection that stands there has no effect. If the boot loader adds its arguments behind the built-in text, they are swallowed too.

## Decisions about single kernel parameters

The same in all three crates. Facts are from the kernel documentation of v5.10, v5.15, v6.1, v6.6, v6.12, v6.18, v7.0 and v7.4. The severities are our own judgement:

- High: access control is off, or a debugger can change memory (Info in development).
- Medium: a protection is off, or a value has no documented meaning.
- Low: a part of the protection stays, few programs use it, or the argument only brings back the usual default of a kernel that was built more strictly.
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
| `module.sig_enforce=0` | Info, was High | Only switching on is documented. With `MODULE_SIG_FORCE` the check always stays on; without it, off is the default, and `KCA-OFF` reports the option |

**A part of a protection is Low:** `spectre_bhi=vmexit`, `spec_rstack_overflow=microcode` or `ibpb-vmexit`, `tsa=user` or `vm`, `indirect_target_selection=vmexit`, `rodata=noalias`, `intel_iommu=igfx_off`, `tboot_noforce` or `nobounce` (only in 5.10). Such a value can be enough for a device without guests, but the default covers more. Values that are the default or protect as well give nothing, such as `spectre_v2_user=prctl`. `mitigations=auto` with exceptions stays Medium, because it covers all vulnerabilities.

**Words for "off":** a yes/no parameter of the kernel looks at the first letters. Since 7.0 a `d` or `D` also means off, so `kpti=disable` is reported, for every version. Parameters of systemd do not follow this rule.

**Long names:** a parameter of a built-in module can be written as `module.parameter=`; the general rule is in `kernel-parameters.rst`. So `kgdboc.kgdboc=`, `netconsole.netconsole=`, `printk.ignore_loglevel` and `apparmor.enabled=` have the result of the short form. One difference: `apparmor.enabled=N` is off, `apparmor=N` is unclear. The AppArmor wiki describes Y and N for the long form, and the kernel documentation 0 and 1 for the short one.

**Left out:**

- Not weaker, or the usual default: `lockdown=`, `riscv_isa_fallback`, `swiotlb=noforce`.
- The documentation does not say what is lost, or it depends on the firmware or the device: `pci=config_acs=`, `dis_ucode_ldr`, `random.trust_cpu`, `random.trust_bootloader`, `usbcore.authorized_default`.
- Small effect or a special use: `init_pkru`, `no_file_caps`, `ima=off` (for kernels that write a crash dump), `tsx=on`, `bdev_allow_write_mounted`, `coresight_cpu_debug.enable`, `kunit.enable`, `sev=nosnp`.
- For `/dev/mem`, only `iomem=relaxed` is documented. It was in the table before.

**Open points:**

- `hash_pointers=always` cancels the effect of `slab_debug` on pointers. This is not taken into account, because every argument is judged by itself.
- For parameters that weaken when they are on, such as `trusted.debug`, `=disable` still counts as on. That is a finding too many.
- KASAN with hardware tags can be weakened in part (`kasan.mode=async`, `kasan.write_only=on`, `kasan.vmalloc=off`, `kasan.page_alloc.sample=`). These parameters give no finding.
- Version and architecture of the configuration are known here, but the arguments are judged without them, as in the other two crates.

## Invariants

- No panic on any input: no indexing, no unchecked arithmetic on input.
- One pass over the text, two walks over the command line; the second only counts quotes. Each line is compared with 92 names at most.
- `len + dropped` is the number of findings.
- `DeviceStage` changes severities, never which findings there are.
- A finding that says "not judged" has `is_unknown() == true`.

## Error model

There are no errors. A text that cannot be judged gives a finding.

## Threat model

- Hostile file: bounded work, checked access, fuzz target.
- Leak through reports or logs: excluded by the types, tested with a marker at every position.
- A file that is false: contradictions are reported, but a well-made false file is believed.
- Out of scope: process memory, and the caller's handling of the input.

## Open questions

- Severities are judgement.
- For architectures other than the five covered ones, only the first version on any architecture is known.
