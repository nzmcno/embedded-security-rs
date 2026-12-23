# Report reviewer-77: kernel arguments and SysRq in five packages

Date: 2026-12-23. Independent static review of the rules for Linux kernel arguments and SysRq in `embedded-sec-uboot-env-audit`, `-device-tree-audit`, `-kernel-config-audit`, `-sysctl-config-audit` and `-avb-vbmeta-inspect`, as changed by agent-74 (5a3b633) and agent-77 (34647f0). Nothing was compiled, run or tested. No state-changing git commands. The rest of the packages was not reviewed again.

**Method.** Reading, and tracing of the changed and new tests by hand. Sources were downloaded to the scratchpad with the client name `crate-research/1.0`. Inline Python only replaced text in documents and doc comments.

## Compile errors

None found in the changed files. This is an estimate from reading. Checked on purpose: exhaustive matches after the new variant `When::Lists`, `split_at_checked` (Rust 1.80, MSRV 1.81), borrows in `Auditor::init_word`, coercions in arrays of byte strings.

## Fixed

UEA = uboot-env-audit, DTA = device-tree-audit, KCA = kernel-config-audit.

| Place | Error | Fix |
|---|---|---|
| UEA `src/args.rs:186`, DTA `src/linux.rs:111`, KCA `src/arguments.rs:297` | silent: everything behind `--` except bare words for init. systemd, dracut and initramfs-tools read all of `/proc/cmdline`, so `-- systemd.unit=rescue.target`, `-- init=/bin/sh` or `-- rw` had an effect without a finding | `is_for_user_space`: `systemd.*`, `rd.*`, `init`, `break`, `root`, `nfsroot`, `rw` are judged there. `ro` and `roothash=` are not counted there |
| the same places | silent: secret by name behind `--` (`-- wifi_psk=x`); in KCA also a word cut off there | judged |
| rule `cfi` in UEA `src/kernel.rs`, DTA `src/kernel.rs`, KCA `src/arguments.rs` | silent: `cfi=warn`, `cfi=kcfi,off`. The value is a list, and `warn` only reports | new `When::Lists` |
| rule `apparmor`, same files | `apparmor=no` counted as off, although Linux keeps its default; `apparmor=2` was silent | number, like `selinux=`; anything but 0 and 1 is unclear |
| rule tables, same files | silent: `noexec=off` (documented in 5.10), `arm64.nogcs`, `ipe.enforce=0` | added |
| avb-vbmeta-inspect `src/cmdline.rs`, `judge_word` | `systemd.verity_root_options=ignore-corruption` and the spelling with a hyphen gave only `CMDLINE-OTHER` (Info) | `verity_options`, `is_option` |
| UEA, DTA design notes | said that avb-vbmeta-inspect counts other numbers as "on" | corrected with decision (b) |

A test in DTA expected that `quiet -- init=/bin/sh` gives nothing; that expectation was wrong and was replaced.

## Decisions of the coordinator

- **(a)** A kernel debugger is Info in development, High otherwise, now in UEA and DTA as in KCA. The row about this difference in the KCA design notes is gone.
- **(b)** avb-vbmeta-inspect accepts only the numbers 0 and 1 in `selinux=` and `enforcing=`; the rest is `AVB-CMDLINE-VALUE-UNCLEAR`.

Code, tests, README, changelogs, design notes and specifications were changed for both.

## Checked without an error

- **Tables:** compared row by row; the three are equal. The first two were compared again after the changes and are identical. KCA has two rows more (`dm_mod.create`, `dm`), which its design notes explain, and two for `systemd.unit`, which the others judge in code.
- **SysRq:** the scale is the same in four packages and fits `sysrq.rst`: 0 nothing; 1, 8 and 64 Medium; only 16, 32 and 128 Info; other documented masks Low; anything else unclear.
- **Six `sysctl.*=` settings:** values fit the documentation, severities agree with sysctl-config-audit. An unclear `suid_dumpable` is High there and Medium in the three others; this is explained in the documents. No code of sysctl-config-audit was changed.
- **`rw` and `ro`:** with a value both are ignored, as in `init/do_mounts.c`; the last one without a value counts.
- **Quotes and `=`:** as in `lib/cmdline.c`. `Word::read`, `Word::parts` and `without_last_quote` were not touched.
- **Secrets:** findings hold names from tables and lengths, no text of the input. PEM headers in tests are split with `concat!`.
- **Provenance:** no steps, names, comments or order of tables from the GPL sources were seen in the changed code. The new functions were written from the behaviour.

## Open

Parameters that weaken something and give no finding, in all three argument packages. Which of them belong in the table is a decision about scope:

1. `init_on_free=0`, `proc_mem.force_override=always`, `iommu.passthrough=1`, `iommu.strict=0`, `iommu=off` and `iommu=pt`, `kvm.nx_huge_pages=off`, `checkreqprot=1`, `initcall_blacklist=`, `dm_verity.require_signatures=0`, `bpf.keyring_unsealed`, `nobp=0`; `slab_debug` also switches off the hashing of pointers.
2. Partial mitigations (`tsa=user`, `spectre_bhi=vmexit`).
3. Spellings as module parameters (`kgdboc.kgdboc=`, `apparmor.enabled=`).

Other points:

4. `module.sig_enforce=0` is High, but the documentation describes no way to switch it off. Too strict, not silent.
5. If a parameter stands there twice, both are judged. Only `rw` and `ro` are taken together. The READMEs say so.
6. `roothash=` behind `--` is not seen as an integrity check, which gives a finding too many.
7. UEA: an `init=` that is too long has the reason `KernelArgument`, not `WordTooLong`. Inner quotes are removed, so `r"w"` is read as `rw`.
8. A quote that is never closed gives a finding only in avb-vbmeta-inspect. The READMEs of the others say so.

## Tests, counted by `#[test]`, not run

| Package | Unit | Integration | of these property tests | Doc | Fuzz targets |
|---|---|---|---|---|---|
| uboot-env-audit | 76 | 67 | 4 | 1 | 1 |
| device-tree-audit | 56 | 58 | 5 | 0 (the example is `ignore`) | 1 |
| kernel-config-audit | 42 | 47 | 4 | 1 | 1 |
| sysctl-config-audit | 37 | 35 | 4 | 1 | 1 |
| avb-vbmeta-inspect | 21 | 62 | 7 | 1 | 1 |

## Sources

Kernel documentation v5.10, v6.12 and v7.4 (kernel-parameters, sysrq, sysctl/kernel, sysctl/fs, dm-verity) and v7.0 (kernel-parameters, sysrq, dm-verity); Linux `init/main.c`, `init/do_mounts.c`, `lib/cmdline.c`, `security/apparmor/lsm.c`, `arch/x86/kernel/alternative.c`; systemd v257 `proc-cmdline.c` and `sysctl.c`; `dracut-lib.sh`; `init` of initramfs-tools 0.140. Read for facts, listed in the notices.

## Not checked

- `sysctl/kernel` and `sysctl/fs` of v7.0, `security/selinux/hooks.c`, `kernel/params.c` and `fs/proc/proc_sysctl.c`: the server refused the download (HTTP 429). How Linux treats `selinux=2` is therefore not known, only that it is not documented.
- Releases between the four named above; vendor kernels; init programs other than systemd; hooks that packages add to dracut or initramfs-tools.
- Compilation, clippy, formatting, tests, hardware.
