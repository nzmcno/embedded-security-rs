# Report agent-66 — kernel-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written. Used in the shell besides reading: downloads of public
sources through pipes, crates.io queries, `cp` and `cmp` for the licence files, `mkdir`, `grep` and `awk` checks, one
inline Python count, and two text files with survey results in the scratch directory.

## Decision

| Capability | Decision | Output |
|---|---|---|
| kernel-config-audit (P2) | CREATE `embedded-sec-kernel-config-audit` | crate, `specifications/kernel-config-audit.md`, `tasks/kernel-config-audit.md` |

- `hardhat` 0.1.0 does something close, but is GPL-3.0-only and, by its README, generated from kernel-hardening-checker.
  Only its README and manifest were read. It covers x86_64 and arm64 and needs `std`.
- `kcheck` 0.2.1 (MPL-2.0) compares with a file that the user writes. It has no rules and treats missing options as off.
- kernel-hardening-checker was not opened. The page of the Kernel Self Protection Project is GPL-2.0 (`LICENSE` of its
  repository), so it served for facts only and no list was taken.

## Sources read

Kconfig files of Linux from v3.6 to v7.4 at the tags needed to find the first and last release of each renamed or
late option; `confdata.c`, `symbol.c`, `lib/cmdline.c`, `lockdown.c`; `sysrq.rst`; kernel_lockdown(7). The list with licenses
is in the package's `THIRD_PARTY_NOTICES.md`.

## Results that differ from what one might expect

- Kconfig looks only at the first letter: `=yes` is on, `=Y` is ignored and an earlier value stays.
- `# CONFIG_X is not set` with more text behind it counts before v6.8 and is a comment later.
- `CONFIG_KEXEC_SIG=y` alone still loads images without a signature.
- MIPS has neither `STRICT_KERNEL_RWX` nor `STRICT_DEVMEM` up to v7.4; 32-bit ARM has no `RANDOMIZE_BASE`.
- 4.16 and 4.17 have no `CC_STACKPROTECTOR`, only the choice below it.
- `/dev/mem` could not be switched off before 4.0.
- `LOCK_DOWN_KERNEL_FORCE_*` has an effect only if the lockdown module starts, which needs `..._EARLY` or an entry in
  `CONFIG_LSM` or `lsm=`.

## Choices

- Six reasons for a missing option. A missing protection in a complete file is one step less severe than one that is off.
- A text is complete only with heading, end and a line "is not set". The caller can replace only the heading.
- Severities of kernel arguments follow `uboot-env-audit`.
- Lockdown lowers findings only if it surely starts.

## Static self-review

The code was read once more for compile errors, and the expected values of the tests were traced by hand. Fixed on the
way:

1. A long argument with a URL could lose the `@` behind the limit and hide a password. It is reported now.
2. Any `dm-mod.create=` counted as integrity protection. Now only a table with `verity`.
3. MIPS was treated like x86 for the use of the built-in command line. It has further options, so the use is `Unknown`.
4. The second line of a heading was looked for behind any comment "Automatically generated".
5. `RELOCATABLE` was a dependency of `RANDOMIZE_BASE` everywhere. arm64 and RISC-V select it.
6. An import used only by tests, a closure with an unclear lifetime, and comparisons with empty arrays.

## Registry record

```json
{"id":"kernel-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/hardhat","https://crates.io/crates/kcheck","https://crates.io/crates/autokernel","https://crates.io/crates/nom-kconfig","https://crates.io/crates/kconfig-represent","https://crates.io/crates/bitvex"],"gap":"The one crate found that judges a .config is GPL-3.0-only and needs std; none that was read says why an option is missing","target":"PORTABLE_NO_STD","license_review":"PENDING","owner":"agent-66","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-kernel-config-audit","dependencies":[{"name":"proptest","version":"1","license":"MIT OR Apache-2.0","optional":"dev only"},{"name":"libfuzzer-sys","version":"0.4","license":"(MIT OR Apache-2.0) AND NCSA","optional":"fuzz package only"}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":27,"tests":"31 unit, 36 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```

`files` counts the package only. The license review is pending because GPL sources were read for facts, and nobody else
has compared the code with them yet.

## Open points

- Nothing was compiled or run, and nothing was compared with a file from a real kernel build.
- Not checked: stable branches, vendor kernels, releases before 3.10, powerpc and other architectures, 32-bit x86.
- When an option came to each architecture was looked up only for `RANDOMIZE_BASE` and a few others. Elsewhere a missing
  option can be `Unexplained` although the version is the reason.
- The headings of BusyBox, ESP-IDF and Linux 2.6 are from general knowledge.
- Dependencies are a short list by hand. Severities are judgement.
- Signature checks through `module.sig_enforce=1` or IMA are not seen.
- The sizes in the README are counted by hand.
