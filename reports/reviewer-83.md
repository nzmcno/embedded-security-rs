# reviewer-83 — kernel arguments in three packages, change of agent-84

Date: 2026-12-23. Independent review of commit `cb42d3c` in `embedded-sec-uboot-env-audit` (UEA), `embedded-sec-device-tree-audit`
(DTA) and `embedded-sec-kernel-config-audit` (KCA). Method: reading and tracing by hand. **Nothing was compiled or run**: no
cargo, rustc, tests, examples or scripts of the repository, no state-changing git. The rest of the packages was not reviewed.

| Package | Compile errors in the change | Wrong tests in the change | Compiles (estimate) |
|---|---|---|---|
| UEA | 0 found | 0 found | high |
| DTA | 0 found | 0 found | high |
| KCA | 0 found | 0 found | high |

| Tests now (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| UEA | 85 (was 83) | 69 | 4 | 1 | 1 |
| DTA | 66 (was 64) | 60 | 5 | 0 | 1 |
| KCA | 52 (was 49) | 49 | 4 | 1 | 1 |

Sources: the kernel documentation of v5.10, v5.15, v6.1, v6.6, v6.12, v6.18, v7.0 and v7.4, and help texts of Kconfig in some of these
versions. No C source of the kernel was opened.

## Fixed, the same in all three packages

Places: UEA and DTA `src/kernel.rs`, KCA `src/arguments.rs`. Line numbers are those after the change, in the order UEA / DTA / KCA.

| Line | Error | Fix |
|---|---|---|
| 229 / 227 / 231 | **silent:** `xmon=nobt`. It begins like "no", so it counted as off. It only turns off a backtrace of the debugger | new `When::Unless(&["off"])`, High |
| 423 / 377 / 733 | **silent:** `kpti=disable`, `ipe.enforce=disable` and so on. Since 7.0 a `d` or `D` means off. The author had this as an open point | `is_off`, for `When::Off`. Not for `systemd.verity`, which systemd reads |
| 193 / 191 / 195 | **silent:** `arm-smmu.disable_bypass=0`. Kconfig calls the behaviour without it insecure. It matters for ARM boards | new row, Medium |
| 195 / 193 / 197 | **silent:** `intremap=off`, `intremap=nosid`, `nointremap`. "The documentation does not say what is lost" was wrong, see `vfio.rst` | new rows, Low |
| 198 / 196 / 200 | **silent:** `pci=disable_acs_redir=`. `kernel-parameters` says since 5.10 that isolation is lost | new `When::ListStarts`, Low |
| 200 / 198 / 202 | **silent:** `efi=no_disable_early_pci_dma`, which undoes a stricter build | new row, Low |
| 181 / 179 / 183 | **silent:** `slab_merge`, `slub_merge`. The help of `SLAB_MERGE_DEFAULT` names the danger | new rows, Low |
| 184 / 182 / 186 | **silent:** `mem_encrypt=off`. Up to 6.6 the build can switch it on | new row, Low |
| 185 / 183 / 187 | **silent:** `nopku` | new row, Low |
| 277 / 274 / 288 | **silent:** `intel_iommu=nobounce`, documented in 5.10 with a warning about DMA attacks | partial value, Low |

The Low rows follow the rule of the author: an argument that brings back the usual default of a kernel that was built more strictly
is Low (`init_on_free=0`). The same rule was not applied to `slab_merge`, `mem_encrypt=off` and `efi=`.

Texts corrected in `docs/design.md`: `iommu.passthrough=1` and `iommu=pt` free only devices that Linux trusts, `off` all of them;
`iommu=` also exists on PowerPC (`nobypass`, harmless); `debug_boot_weak_hash` uses a weaker function, not a weaker key. The list
"Left out" and the open points were changed to fit. README, CHANGELOG, notices, validation and the three specifications were updated.

Tests: `isolation_of_devices` and `hardening_of_the_build_that_is_undone` are new in all three, `values_that_mean_off` in KCA. More
cases in `off_has_many_spellings` (UEA, DTA), in the tests of the debuggers and in `parameters_that_weaken_a_part`.

## Checked, no error

- **The 31 rows and six partial values:** the others agree with the documentation. Weak values win over partial ones
  (`intel_iommu=igfx_off,off` is Medium). Repeated arguments are judged one by one.
- **`module.sig_enforce=0` as Info is right.** Only switching on is documented, and with `MODULE_SIG_FORCE` the check stays on.
  `ipe.enforce=0` is no parallel: its default is on, and 0 is documented as permissive. High stays.
- **Long names:** no other pair is missing in the older rows, as far as the documentation shows it.
- **Open quotes:** an odd number of double quotes, as the kernel reads it; checked on the whole text, in KCA after the escapes.
- **The three tables:** compared by a text search. UEA and DTA have the same 136 rows, KCA these and four more. `reports/agent-84.md`
  says 150 rows; it was 127, plus 9 now.
- **Severities:** `sysctl-config-audit` and `avb-vbmeta-inspect` do not judge the new parameters. An open quote is Medium there too.
- **Provenance:** no run of six words is common to the lines added since before `cb42d3c` and the downloaded documents. The rows
  are grouped by subject, not in the order of the documentation. This is a technical check, not legal advice.

## Open

1. KASAN with hardware tags: `kasan.mode=async`, `kasan.write_only=on`, `kasan.vmalloc=off` and `kasan.page_alloc.sample=` weaken it
   and give no finding. The severity needs a decision.
2. `pci=config_acs=` (6.12 and later) can remove isolation. It depends on the flags, which are not read.
3. `init_pkru=` can open the protection keys. Not judged.
4. `=disable` with parameters that weaken when on (`trusted.debug=disable`) is a finding too many.
5. `nobp=1` is Medium as "unclear", although it is probably harmless. Only 0 is documented.
6. A quote that opens at the last argument, with nothing behind it, is Medium although nothing is swallowed.
7. A misspelled word in a list, such as `iommu=offx`, gives nothing.
8. `slab_debug` with `hash_pointers=always`, or before 6.18, can be a finding too many. This is in the design notes.
9. `rodata=on` on arm64 covers less than `full` in some versions. Not judged.
10. UEA cuts words at 64 bytes, so a long `pci=` value is unresolved (Medium).
11. KCA knows version and architecture, but judges the arguments without them. It does not look for an open quote behind 1024 arguments;
    the limit has its own finding.
12. Whether `d` means off for a certain vendor kernel cannot be seen. The rule counts for every version, on the safe side.
