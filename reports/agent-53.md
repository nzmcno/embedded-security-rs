# Report agent-53 — uboot-env-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled; no test, example or fuzz target was run. No
state-changing git commands. Only owned paths were written. Short inline Python snippets were used to edit my own
text files; no script of the repository was run.

## Decision

| Capability | Decision | Output |
|---|---|---|
| uboot-env-audit (P2) | CREATE `embedded-sec-uboot-env-audit` | crate, `specifications/uboot-env-audit.md`, `tasks/uboot-env-audit.md` |

`fw_env` 0.1.0 (MIT) reads one copy with std and has no findings. `libubootenv` binds a C library. No crate that
audits an environment was found; that is no proof that none exists. The comparison is in the specification.

## Sources

Documentation of U-Boot, libubootenv, snapd, the kernel, systemd, dracut and initramfs-tools, listed in
`THIRD_PARTY_NOTICES.md`. **No C source of U-Boot or libubootenv was opened.** Some web search summaries quoted facts
that may rest on that source; the specification marks them.

## Choices

- The complete table of findings (UEA-001 to UEA-077) with severity and condition is in the specification.
- A copy with a wrong CRC is not audited. If the flags do not decide, both copies are.
- Every duplicate is judged, because its order of precedence was not found in the documentation.
- Boot commands are followed through `run`, `boot`, variables and values set by scripts; each finding states its
  reach. Conditions are not evaluated.
- The payload of a finding is a number or a name from the crate's own tables, so a value cannot get into it.

## Left out to keep the crate small

- Resolving a load interface that comes from a variable (reported as unresolved) and a FIT configuration that comes
  from a stored variable (reported as a possible legacy image, Low).
- Joining text and variables in kernel arguments (unresolved).
- A public function to audit a caller's own list of variables.

## Static self-review

All files were read again. Found and corrected:

- `kernel.rs`: values were taken as "off" by their first letter, so `mds=full` and `l1tf=flush` would have been reported
  as switched off. Parameters that take words are now compared with "off".
- `variables.rs`: the last line of a Base64 value was withheld as a name only if no other line followed. Now its first
  line decides.
- `walk.rs`: keywords inside a quoted `setenv 'if ...'` were not recognised, which gave false unknown commands and a wrong
  reach. Keywords in a comment changed the reach of later lines.
- `args.rs`: `setenv bootargs ${bootargs} more` would have run into the depth limit on a common pattern. A comparison of
  addresses compared the wrong two slices.
- `audit.rs` and `walk.rs`: `preboot` is walked before `bootcmd`, whatever the order in the listing.
- `image.rs`: for a wrong layout statement, the stated size is tried with other parameters before other sizes.
- Tests: a comparison of a slice with an array type inside `Option` (compile error), a wrong minimum count.
- Specification: removed `audit_variables`; limits and RAM estimate recomputed.

## Not verified

- That the crate compiles, and every expected value in the tests. The expectations were traced by hand.
- Flag values 1 and 0 on NOR flash; precedence of duplicate names; that only the first letter of `verify` counts; that
  U-Boot stays at its prompt when all boot commands fail.
- Whether `bootm` accepts a separate device tree when a signature is required.
- The command table against a real build. A build can add commands, which are reported as unknown.
- RAM and stack figures are estimates.

## Registry record

```json
{"id":"uboot-env-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/fw_env","https://crates.io/crates/libubootenv","https://crates.io/crates/uboot-shell","https://crates.io/crates/linux-kernel-cmdline","https://docs.u-boot.org/en/latest/usage/environment.html","https://docs.kernel.org/admin-guide/kernel-parameters.html"],"gap":"No crate found that audits a U-Boot environment; existing ones read or change it, or talk to a live prompt.","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-53","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-uboot-env-audit","dependencies":[{"name":"proptest","version":"1","license":"MIT OR Apache-2.0","optional":false,"kind":"dev"},{"name":"libfuzzer-sys","version":"0.4","license":"(MIT OR Apache-2.0) AND NCSA","optional":false,"kind":"fuzz"}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":38,"tests":"62 unit, 44 integration, 4 property tests, 1 fuzz target; none run"}
```
