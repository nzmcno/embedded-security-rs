# Report agent-88 — pam-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written, with the write and edit tools. Used in the shell besides
reading: requests to public web sites with a generic client name, `cp` and `cmp` for the licence files, `grep` and `awk`
for text checks. Temporary files are in the scratch folder.

## Decision

| Capability | Decision | Output |
|---|---|---|
| pam-config-audit (P2) | CREATE `embedded-sec-pam-config-audit` | crate, `specifications/pam-config-audit.md`, `tasks/pam-config-audit.md` |

`sootmark-persistence` splits PAM lines and flags single ones, with `std`. The other crates found are bindings to
`libpam` or programs. None was found that follows a whole stack.

## Sources and licences

Linux-PAM (BSD-3-Clause style or GPL, by choice) and OpenPAM (BSD-3-Clause): source and manual pages. Other modules: readmes
and manual pages. `THIRD_PARTY_NOTICES.md` lists each file. The licences of the manual pages from man.archlinux.org were
not checked; only facts were taken. No file that is under the GPL only was opened.

## Choices

- A stack is judged by sets of states, one pass forward and one backward. The work does not grow with the number of
  ways. `docs/design.md` argues why no way is missed, and lists where one can be.
- An unknown module gives `PAM-MODULE-UNKNOWN`, and `PAM-STACK-UNKNOWN` if it alone stands before a yes.
- An include that was not given can do everything, so nothing after it is called closed.
- An unknown version is judged like the worst one.
- `pam_rootok` is Info for `su` and similar programs, High for services such as `sshd`.

## Facts that surprised

- `pam_faillock preauth` returns success. With a check that is only `sufficient` and nothing after it, everybody gets in.
- A stack without a yes or no is refused by Linux-PAM.
- `@include` outside of Debian is an unknown type; the line fails.
- `deny` of `pam_faillock` is read into 16 bits, so 65536 switches the limit off.

## Static self-review

All source files were read again, and expected test results were traced by hand. Fixed on the way:

1. `reset` with several possible earlier states counted as a sure yes. A real way in after `pam_rootok` was missed, and the
   stack was called closed. Now such a state wins only if all of them do, and the line with `reset` is reported.
2. A jump over an include that was not given was followed as if that were one line. The sets of states now assume that it
   can end inside. The walk with the usual results still counts one line; the README says so.
3. A missing include together with `pam_deny` was "closed on purpose" (Info). Now High.
4. With `with_all_files`, a text that was given but could not be judged counted as missing. Now as not seen.
5. An unused function, and a sensitive value in the redaction test that shared eight characters with a message.

Text checks: all 67 codes are constructed in the source and occur in a test and in the README; no line of the checked
files is longer than 100 characters (the table of messages in `src/finding.rs` has longer ones on purpose); licence files
are identical to those of the root.

## Not checked

- Compilation, borrow checks, lints, formatting, sizes and stack use. Numbers in the README are estimates by hand.
- 15 modules are classed from general knowledge only; `docs/design.md` names them. Pages for `pam_oath`, `pam_passwdqc`,
  `pam_script` and `pam_wtmpdb` were not found.
- Nothing was compared with a running Linux-PAM or with real files of distributions. The sets in `tests/typical.rs` were
  written after the structure of such files.
- Changes that distributions make to older versions.

## Unresolved issues

- Arguments that the crate does not know give no finding.
- `local_users_only` of `pam_faillock` is not reported.
- The tests of `pam_succeed_if` are not evaluated.
- Entries that a cycle of includes repeats are not followed.
- OpenPAM files are not judged correctly.

Compile confidence: about 70 % that the library compiles without a change, about 55 % for library and tests together.
Both are estimates, not measurements.

## Registry record

```json
{"id":"pam-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/sootmark-persistence","https://github.com/Sootmark/persistence","https://crates.io/crates/pledgeshield","https://crates.io/crates/u2secure","https://github.com/jupyterj0nes/etcdump","https://github.com/kanidm/pam_tester"],"gap":"No crate found that follows a whole PAM stack with includes and reports ways to a yes without a check; one splits and flags single lines, with std","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-88","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-pam-config-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":39,"tests":"42 unit, 55 integration, 4 property, 1 doc, 1 fuzz target; authored, not run"}
```
