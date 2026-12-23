# Design

The full specification, with evidence, format facts and the table of findings, is
`../../../specifications/uboot-env-audit.md`. This file records the design choices.

## Problem

Judge a stored or printed U-Boot environment without running it, without showing its values, and without
passing over what cannot be judged.

## Non-goals

Searching flash dumps, writing environments, a full shell, evaluating conditions, checking images.

## Structure

| Module | Role |
|---|---|
| `layout`, `context` | What the caller knows about the block and the device |
| `crc`, `image` | Header, CRC, detection of the layout, choice between two copies |
| `variables` | Entries of a block or lines of a text, redacted `Name` |
| `names` | What a variable is for, judged by its name |
| `shell` | Splits command text and kernel arguments into words |
| `command` | Table of U-Boot commands |
| `kernel` | Table of kernel parameters |
| `audit` | `Report`, framing and settings, state of the audit |
| `walk` | Follows boot commands |
| `args` | Judges lists of kernel arguments |
| `finding` | Findings, codes, bounded list |

## Decisions

1. **A copy with a wrong CRC is not audited.** The loader ignores it. Judging it would describe a boot that does
   not happen.
2. **Undocumented behaviour is not guessed.** If the flags do not decide, both copies are audited. If a name occurs
   twice, every occurrence is judged and followed.
3. **Conditions are not evaluated; reach is stated instead.** A tftp command in an `else` branch is still
   a way to boot, but not the same as one that always runs.
4. **One pass over text per reach.** A variable is walked again only if it is reached in a stronger way. This and the
   depth limit bound the work. Texts are identified by their address in the input, not by name, so duplicates
   and values set by scripts need no special case.
5. **Nested text drops quotes.** `setenv x 'a; b'` stores commands. Inside, every separator counts, whatever the
   quoting, because the two shells differ there. Outside, text is split as hush does; what only the simple shell
   would run can be missed.
6. **Values set by scripts are remembered** (name and place in the input), so `setenv x dhcp; run x` is seen. Since order
   and conditions are not known, running such a variable also gives an unresolved finding.
7. **Unknown commands give a finding.** The table therefore lists harmless commands too.
8. **Findings hold only names from tables, numbers, and variable names.** The payload type is `&'static str`, so
   the compiler prevents a value from entering a finding. Only `bootdelay` is a number from the input.
9. **Base64 tails.** In text, the last line of a Base64 value looks like `name=`. Such names are withheld.
10. **A weak dm-verity is still an integrity check.** `ignore_corruption` and `check_at_most_once` give `UEA-069`
    next to the check that they weaken. `UEA-066` and `UEA-067` say that no check is visible, which would be wrong.
11. **`selinux=`, `enforcing=` and `apparmor=` take a number.** The kernel documents 0 and 1 only. Another number, or a
    word such as `no` or `on`, is not judged as off or on; it is unresolved. The kernel may keep its default, which is
    permissive for `enforcing`. `embedded-sec-avb-vbmeta-inspect` does the same for the first two.
12. **A list without `console=` gives `UEA-079`,** because Linux then chooses a console by itself. Only for `bootargs`,
    since other variables hold parts of the list, and only if every part of the list is known.
13. **`init=/init` counts as a replaced init (Low).** `embedded-sec-avb-vbmeta-inspect` has Info there, because Android
    documents it as the normal value.
14. **SysRq is Medium at most and has its own code.** It needs a keyboard or a serial console and gives dumps, signals
    and a restart, but no shell and no files. A debugger can change memory, so it is High (`UEA-070`). In development
    both are Info, like a console. For masks: 1, or a mask with 8 (dumps) or 64 (signals), is Medium; only 16, 32 and 128
    (sync, read-only, restart) is Info; anything else is Low. `embedded-sec-sysctl-config-audit` has the same scale.
15. **A small table for `sysctl.*=`.** It has six settings that one number decides, with the severities of
    `embedded-sec-sysctl-config-audit`. The crates have no path dependencies on each other, so the table is repeated.
    All other settings stay "not judged", which is a finding. A value without a documented meaning is Medium like every
    unresolved argument; that crate has High for `suid_dumpable`, its worst value. A hyphen in the name of a setting is
    not an underscore, because the name is that of a file.
16. **`--` ends only what the kernel reads.** systemd, dracut and the scripts of initramfs-tools go through all of
    `/proc/cmdline`. So `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot` and `rw` are judged there too, and so are
    names that look like a secret. `ro` and `roothash=` do not count there: they would hide a finding, and without an
    initramfs nothing reads them.
17. **A quote in `bootargs` that is never closed gives `UEA-082`, Medium.** Everything behind it belongs to one argument,
    so a protection that stands there has no effect. `embedded-sec-avb-vbmeta-inspect` has the same severity. Only the
    stored `bootargs` is judged. In a variable that holds a part of the list, another part can close the quote, and in a
    script the shell of U-Boot removes quotes first.

## Compared with `embedded-sec-device-tree-audit`

Both crates judge kernel arguments. The table of parameters, the severities, the shells, the blanks, `ro` and `rw` with a value,
`selinux=`, `sysctl.*=`, the weak options of dm-verity and the words after `--` are the same. If you change one of them
here, change it there too. The remaining differences have a reason:

| Point | Here | There | Reason |
|---|---|---|---|
| Value that is not known | Unresolved, Medium; `init=` Medium | does not occur | Only an environment has references, and words are cut at 64 bytes |
| Quotes | in a `setenv` all quotes are dropped, single quotes too; elsewhere double quotes are removed everywhere in a word | read as the kernel does | The shell of U-Boot takes a level of quotes away first |
| Weak options of dm-verity | also in words without `=` | only in the value of the parameter | Without its quotes, a table falls apart into words |
| Length from which the list may be cut | sum of the words with one blank each | bytes of the property | The list here is put together from several variables |
| No console named | only for `bootargs` with every part known | also looks at `stdout-path` | `stdout-path` is in the device tree |
| Secret in a URL | `UEA-061` on the variable | on the argument | The value of every variable is searched here |
| `bootstopkey...`, `bootdelaykey...` | not a secret by name, they have their own findings | a secret by name | They are variables of U-Boot, not kernel parameters |
| Quote that is never closed | only in the stored `bootargs` | in the whole property | Parts of a list and scripts, see decision 17 |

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

## Left out on purpose

- Resolving a load interface or a FIT configuration that comes from a variable: reported as unresolved, or as a
  possible legacy image.
- Joining text and variables in kernel arguments.
- A public function for a caller's own list of variables.

## Invariants

- No panic and no allocation for any input. Every lexer step moves forward.
- At most 64 findings, no two equal.
- Input without a variable gives a finding.

## Error model

`Error` only for input that contradicts the stated layout. Text cannot fail.

## Threat model

Hostile bytes are in scope. Settings written to avoid a finding are handled for quotes, backslashes, abbreviations,
comments, duplicates, references and nested `setenv`; the README lists the gaps that remain.

## Open questions

- Should a value with backslashes be judged as U-Boot loads it? Now it is judged as written, with `UEA-078`.

Answered by the reviewer from the source of U-Boot v2025.10, read for facts only: the last of two equal names counts
(the first before relocation); NOR flash uses 1 and 0; `verify=n` skips the signature check even if a key is
required; `bootm` accepts a separate device tree next to a signed configuration.
