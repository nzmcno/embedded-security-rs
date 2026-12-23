# Report agent-87 — sudoers-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository script and no state-changing
git command was run. Only owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| sudoers-audit (P2) | CREATE `embedded-sec-sudoers-audit` | crate, `specifications/sudoers-audit.md`, `tasks/sudoers-audit.md` |

sudo-rs 0.2.16 has a parser, but declares it `pub(crate)`. It also needs std, `libc`, `glob`, edition 2024 and Rust 1.85,
and refuses text that the original sudo accepts. `pledgeshield` compares single lines and repeats them in its results.
Only the first page of each search was read. The source of eight candidates was read in part.

## Facts that differ from what one may expect

- An undefined command alias matches nothing, so `ALL, !SHELLS` with a misspelled alias refuses nothing.
- Up to 1.9.2, sudo stops at a syntax error; since 1.9.3 it drops the entry. doas refuses everybody.
- sudo reads `/any/path/sudoedit` as the built-in command.
- The chroot support is called outdated since 1.9.17p1, the version that repaired CVE-2025-32463.
- doas knows no wildcards. `deny … cmd su` does not cover `/bin/su`.

## Decisions the task left open

- A program that leads to full rights has the severity of `ALL` in the same place: High without a password, Medium with
  one, Info for the administrators of the policy.
- An unknown program is Low, also without a password. Most rules on devices name scripts of the maker. The README says
  that this is no judgement. A reviewer may see this differently.
- `NOEXEC` and `INTERCEPT` never lower a severity.
- Every refusal is Medium, not only one after `ALL`.
- An unknown version is judged like the worst one, so it gives more findings than a known one.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. All source files were read again for
type and borrow errors. Most expected results in `tests/` were traced through the code by hand, not all. Text searches showed that all 70 codes
are in the README and in the expected results, and that the README names no other code. `cmp` showed that both licence
files equal the root copies. The names and value forms of all 163 options equal `def_data.in` of sudo.

Changed on the way:

1. `Shape` had no `Debug`, which its own unit test needs. This would not have compiled.
2. A `const fn` took a `&mut` parameter, which needs Rust 1.83.
3. A text that is included twice was read once without a finding, although its settings count again. It gives `SDO-LIMIT` now.
4. A text that includes itself gave no finding.
5. A refusal by regular expression, followed by a path that may lift it, gave no `SDO-REFUSAL-CANCELLED`.
6. `NOSETENV` hid variables that `env_keep` lets through.
7. Reading a directory above secret files, such as `/etc`, gave no finding.
8. Two expected results in `tests/files.rs` were wrong, and one value in `tests/redaction.rs` was a word of a message.
9. The README named 1.9.17 instead of 1.9.17p1 for the outdated chroot support.

## Deviations from the task

In the repository, `mkdir -p` and `cp` were used for folders and the two licence files. All other files were made with the
write and edit tools. In the scratch folder, texts were derived with shell redirection.

## Unresolved issues and assumptions

- The commit of sudo's `main` was not recorded. sudo before 1.8.20 was studied only in the release notes.
- The source of OpenBSD's doas was not read, only its manual pages.
- The licences of sudo-rs, `pledgeshield`, `sootmark-persistence` and `unbidden` are known only from their `license` field.
- The licence facts for `proptest` and `libfuzzer-sys` come from `tasks/AGENT_BRIEF.md`.
- The table of programs is from general knowledge and was not compared with any list. Entries can be missing.
- A later rule that cancels an earlier `NOPASSWD` is not taken into account, so results can be too severe.
- Stack use of about 12 KB is an estimate and may be too much for many ESP32 tasks.
- Compile confidence: about 80 % that the library builds at the first attempt, about 65 % that all tests do and pass.
  These are estimates.
