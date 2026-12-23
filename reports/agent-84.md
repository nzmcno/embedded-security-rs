# Report agent-84 — gaps in the tables of kernel parameters, three packages

Date: 2026-12-23. Phase: maintenance, authoring only. **Nothing was compiled, run or tested.** No state-changing git commands.
Packages: `embedded-sec-uboot-env-audit` (UEA), `embedded-sec-device-tree-audit` (DTA), `embedded-sec-kernel-config-audit` (KCA).
Starting point: "Open" in `reports/reviewer-77.md`. The changes were written after both reviews and are not reviewed
independently.

## Changes, the same in all three

| Severity | Arguments |
|---|---|
| High | `apparmor.enabled=0`, `loadpin.enforce=0`, `loadpin.enabled=0`; as debuggers (Info in development): `kgdboc.kgdboc`, `xmon`, `ohci1394_dma=early`, `firewire_ohci.remote_dma` |
| Medium | `nobp=0`, `kvm-intel.vmentry_l1d_flush=never`, `kasan=off`, `stack_guard_gap` below 256, `checkreqprot=1`, `slab_debug`, `slub_debug`, `iommu` with `off`, `pt` or `soft`, `iommu.passthrough=1`, `intel_iommu=off`, `amd_iommu=off`, `trusted.debug`, `trusted.dcp_skip_zk_test` |
| Low | `init_on_free=0`, `proc_mem.force_override=always`, `iommu.strict=0`, `kvm.nx_huge_pages=off`, `debug_boot_weak_hash`, `loadpin.exclude=` |
| Low, a part of a protection stays | `spectre_bhi=vmexit`, `spec_rstack_overflow=microcode` or `ibpb-vmexit`, `tsa=user` or `vm`, `indirect_target_selection=vmexit`, `rodata=noalias`, `intel_iommu=igfx_off` or `tboot_noforce` |
| Info, not judged | `bpf.keyring_unsealed`, `initcall_blacklist=`, `dm_verity.require_signatures=0`, `module.sig_enforce=0` (was High) |
| As the short form | `netconsole.netconsole` (console), `printk.ignore_loglevel` (Info) |

- 31 rows are new, and `module.sig_enforce` moved.
- For parameters with a fixed set of values, a value that is not documented gets the finding for unclear values (Medium).
- `module.sig_enforce=0`: the documentation from v5.10 to v7.4 describes only how to switch the check on. With
  `MODULE_SIG_FORCE` it always stays on, and without it off is the default.
- A quote that is never closed is Medium, as in `embedded-sec-avb-vbmeta-inspect`: `UEA-082` (only the stored `bootargs`),
  `DTA-056`, and `ArgumentEffect::QuoteOpen` under `KCA-ARG`. The functions that split words were not touched.

The reasons, and what was left out with the reasons, are in `docs/design.md` of each package, "Decisions about single kernel
parameters".

## Comparison of the three tables

Done by extracting the rows with a text command and comparing them, and by reading.

- UEA and DTA: 150 rows, no difference in name, condition and effect. No name occurs twice.
- KCA: the same rows and four more: `dm_mod.create`, `dm`, `systemd.unit`, `rd.systemd.unit`. The other two judge these in code.
- The table of partial values and the table for `sysctl.*=` are equal byte for byte.

## Tests

Counted by `#[test]`, not run.

| Package | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| UEA | 83 (was 76) | 69 (was 67) | 4 | 1 | 1 |
| DTA | 64 (was 56) | 60 (was 58) | 5 | 0 | 1 |
| KCA | 49 (was 42) | 49 (was 47) | 4 | 1 | 1 |

Expected results that changed on purpose: `protections` in KCA (`module.sig-enforce=0`), and
`codes_follow_the_order_of_the_kinds` in DTA (56 kinds).

## Sources

Linux documentation and Kconfig help texts (GPL-2.0), and two pages of the AppArmor wiki, for facts. No C file was opened and no
text was copied. `kernel-parameters.txt` was read for v5.10, v5.15, v6.1, v6.6, v6.12, v6.18, v7.0 and v7.4. The other documents
were read in some of these versions only. The notices of each package list them.

## Open

- Since v7.0 the documentation lists `d` and `D` as a first letter that means off. `kpti=disable` can then switch a protection
  off, but gives no finding. Whether this holds for every yes/no parameter was not settled.
- `hash_pointers=always` cancels the effect of `slab_debug` on pointers. It is not taken into account.
- `slab_debug` on kernels before 6.18: the documentation does not mention pointers. The finding can be too strict there.
- `slab_debug=-,cache` counts as switched on; what it does is not documented clearly.
- `intremap=off`, `nointremap` and `pci=disable_acs_redir=` have no finding. The documentation does not say what is lost, or it
  depends on the devices.
- `apparmor=N` is unclear and `apparmor.enabled=N` is off, because two documents describe different values.
- KCA knows the version and the architecture, but judges arguments without them.
- `bpf/signing.rst` and `l1tf.rst` of v5.10 were not read. No value was tried on a kernel.

Estimated probability that all three packages and their tests compile as they are: 80 percent. This is an estimate from reading,
not a result.
