# reviewer-67 — device-tree-audit

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits and a text comparison were made with own Python snippets that ran no
repository code. The compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| embedded-sec-device-tree-audit | all, and `specifications/device-tree-audit.md` | 0 found | 8 | medium to high |

## Provenance

**Compared:** `src/control.rs`, `src/key.rs`, `src/linux.rs`, `src/memory.rs`, `src/kernel.rs` with the U-Boot files
(v2026.10, some also at v2020.10 to v2027.01-rc5), Linux files (v7.3) and libfdt files named in `THIRD_PARTY_NOTICES.md`. By
reading, and by a search for equal runs of six words over all sources, tests and documents.

**Result of the search:** names and addresses of licences, one chance phrase ("with the name of a property"), rows of
zeros. Nothing else.

**Result of the reading:** property names, accepted values and rules are facts. No wording, comment or table was taken over.
One part was too close for comfort: `Arguments::next` in `src/kernel.rs` went through the text in the same steps as
`next_arg` in Linux `lib/cmdline.c` (one loop with the quote state, the first `=` and the end). It was not a copy, but I
wrote it anew from the rules: find the end, take off quotes, then look for `=`. I had read the Linux function too, so this
is not a clean-room rewrite.

**Conclusion:** I see no code derived from GPL sources in the crate now. This is a technical reading, not legal advice.

**Not compared:** `chosen.yaml` and the Devicetree Specification.

## Fixed

1. `src/memory.rs` (regions), `src/tree.rs` `Node::weight` (was `tokens`): the budget did not count the length of values. A
   `status` of about 1 MB was read again for each pair of regions, far beyond the budget.
2. `src/linux.rs`, `chosen`: `rng-seed` of zeros was Info. Linux mixes in any `rng-seed` and by default counts it as random.
   Now Medium. The specification was wrong here and is corrected.
3. `src/linux.rs`, `boot_arguments`: `bootargs` without NUL. The comment said that Linux drops the last byte, the code did
   not do it.
4. `src/kernel.rs` `weak_verity`, `src/linux.rs` `argument`: dm-verity with `ignore_corruption` (High) or `check_at_most_once`
   (Medium) had no finding and even silenced DTA-038 and DTA-039. Now DTA-041.
5. `src/linux.rs`, `argument`: `ro=1` after `rw` counted as read-only. Linux ignores `ro` with a value.
6. `src/linux.rs`, `chosen`: arguments without `console=` and without `stdout-path` were silent. New code DTA-053.
7. `src/control.rs`, `keys`: `required` without NUL gave `Enforcement::Nothing`. U-Boot compares with `strcmp` and often
   reads zeros behind it. Now `Unknown`, with DTA-014 as before.
8. `src/control.rs`, `config`: `config@0` was trusted. With `CONFIG_OF_LIVE`, U-Boot looks for the exact name. Now DTA-026 and
   DTA-030 are added, and `boot_delay()` is `None`.
9. README, `src/audit.rs`, `src/lib.rs`, `src/finding.rs`: statements that were too good. `Enforcement::Configurations` does not
   cover `bootm <address>:<image>`, `verify=no`, legacy images or old versions. DTA-021 needs `CONFIG_CMD_BOOTM_PRE_LOAD`, and a
   variable can name another node. Overlays and the memory reservation block are now named where a user sees them.
10. README: new section "Before you change a tree". Following the advice can stop a device from booting; that was not said.

Tests: 6 functions added, 6 extended or changed. Changed expectations: `bootargs` without NUL, and trees without a named console.
README, design, changelog, notices, AGENTS.md and the specification follow.

## Checked without a finding

- Compile points: iterator lifetimes in `tree.rs`, `const fn` at 1.81, returned iterators, the macro in `finding.rs`,
  closures as `fn` pointers in the tests, public API in the tests.
- `required`: only `conf` and `image` count, other values are skipped. `required-mode`: only `any` differs from all; since
  v2021.01. `signature@0` hides `/signature`. `bootdelay`, `bootcmd`, `bootsecure`, `load-environment`, `mandatory`.
- Linux: `status`, `/reserved-memory` with `ranges` and `reg`, order of `stdout-path`, `kaslr-seed`, words after `--`,
  `console=` with an empty value.
- No panic, overflow or endless loop found. Header limits, token counts and sizes were worked out again.
- The table of kernel parameters is identical to the one in `embedded-sec-uboot-env-audit`.

## Open

1. `embedded-sec-uboot-env-audit` (not edited) has items 4 and 5 as well: weak options of dm-verity count as an integrity
   check, and `ro=1` clears `rw` (`src/args.rs`, `parameter`).
2. Differences from `embedded-sec-avb-vbmeta-inspect`: `selinux=no` is High here and "value unclear", Medium, there; another init
   is Low here and Info there; its list of shells has `toolbox` but not `hush` and `sulogin`; `androidboot.*` is judged only
   there.
3. Linux compares some old parameters without `=` by their start (`norandmapsX`). The table compares whole names.
4. RSA lengths and curves that U-Boot does not know count as usable. A missing exponent counts as incomplete, although
   U-Boot has a default.
5. `required-mode = "any"` without NUL can work as `any` in U-Boot. Here it is DTA-017 "not known", also Low.
6. Not judged: `no-map` of secure regions, dynamic regions, `/bootstd`, a node for `CONFIG_ENV_IMPORT_FDT`, overlays, the memory
   reservation block.
7. A `status` without NUL counts as enabled, although Linux v7.3 ignores the device. This is on the safe side.
8. Nothing was compiled or run. False alarms on real trees are untested, above all DTA-047 to DTA-051 and DTA-053.
