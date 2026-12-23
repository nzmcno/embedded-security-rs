# Report reviewer-73: sysctl-config-audit

Date: 2026-12-23. Independent static review of `crates/embedded-sec-sysctl-config-audit` and `specifications/sysctl-config-audit.md`. Nothing was compiled, run or tested. No state-changing git commands.

**Method.** Documentation was downloaded to the scratchpad with a generic client name. Inline Python was used only to replace text in the owned files, `awk` to compare wording; no project code or script of the repository was run. No source code of the kernel, procps, BusyBox, systemd, kernel-hardening-checker or `hardhat` was opened. A web search about `core_pattern` returned a short summary of kernel patch mails; none was opened. The rule for `@` rests on `systemd-coredump(8)` (`@@`) and, for a single `@`, on that summary.

## Compile errors

None found. Checked on purpose: closure types and borrows in `src/audit.rs`, `Entry::EMPTY`, the `fn(Finding)` sink in the tests, byte string, slice and range patterns, coercions in arrays of tuples, private items in `tests/`.

## Fixed

| Place | Error | Fix |
|---|---|---|
| `src/audit.rs`, `check_interfaces` | `all.rp_filter=0` with `default.rp_filter=1` was Low, `all=0` alone Medium. The specification's own rule 1 says weak | `SCA-WEAK` at `all`, unless a named interface has a good line |
| `src/audit.rs`, `check_interfaces` | `*.accept_redirects=0` with `-...eth0.accept_redirects` counted as set for all interfaces | `SCA-DEFAULT-ONLY` or `SCA-NOT-SETTLED` |
| `src/audit.rs`, `find_counting_lines` | `x = 0`, later `-x`: only Info, although it is not documented that the first line still counts | also `SCA-ORDER` |
| `src/audit.rs`, `check_reset_by_forwarding` | procps, `ip_forward` 1, settings, 0: silent. The documentation says that a change resets, not only switching on | every change is followed |
| `src/judge.rs`, `sysrq` | 510 and 511 allow what 1 allows, but were Medium | High |
| `src/judge.rs`, `secure_redirects` | 1 was silent, but `shared_media` (default on) overrides it | note |
| `src/judge.rs`, `core_pattern` | `@...` names a socket in newer kernels, was a note as a file | judged like a program |
| `src/judge.rs`, `judge_number` | numbers over 32 bits were good values for three settings | `SCA-VALUE` |
| `tests/network.rs` | test with the structure of example 4 of `sysctl.d(5)` | own content |
| README, specification, `src/lib.rs`, `src/input.rs` | promises without limits; missing limits | see `docs/validation.md` |

Tests were added or changed for each code fix. One expected result was changed on purpose: `all=0` with `default=1`.

## Confirmed against the documentation

- Maximum: `rp_filter`, `arp_ignore`, `arp_announce`. At least one: `log_martians`, `secure_redirects`, `send_redirects`. Both: `accept_source_route`. By forwarding: IPv4 `accept_redirects`. `route_localnet` and the IPv6 settings have no stated rule for `all`, except `forwarding`.
- procps: patterns 4.0.0, exclusions 4.0.5, empty values 3.3.13, today's directory order 3.3.17. systemd does not read `/etc/sysctl.conf`; the README explains the link in `sysctl.d`.
- The four values that cannot be taken back; hexadecimal for `sysrq` only.

## Severity of `sysrq=1`

Left at High. Recommendation: Medium in all three packages. It needs a keyboard or serial console and gives dumps, signals and a restart, but no shell or files, unlike a kernel debugger, with which `uboot-env-audit` groups it. `kernel-config-audit` already says Medium for the same functions. If this changes, masks 510 and 511 must follow. The mask 176 is Low here and Info in `kernel-config-audit`; that should be aligned too.

## Open

See "Open" in `docs/validation.md`. The most useful checks on a running system: what BusyBox does with dashes, `;` and `/`; what `ip_forward` and `conf.all.forwarding` reset; whether a later `-name` takes back an earlier line.

Compile confidence: high (estimate, not a compilation result).
