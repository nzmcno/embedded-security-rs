# reviewer-88 — pam-config-audit, package of agent-88

Date: 2026-12-23. First independent review of `crates/embedded-sec-pam-config-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate) |
|---|---|---|
| 0 found | 0 found in those traced; 4 expected values changed because the behaviour changed | about 85 %, after changes in 8 files of `src/` |

| Tests now (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 42 | 59 | 4 | 1 | 1 |
| now | 43 | 63 | 4 | 1 | 1 |

Finding codes: 68 (before 67), each one in the README and in `tests/`. Modules: 77.

Sources: Linux-PAM 1.7.4, 1.5.3 and 1.3.1 under the BSD-style licence (COPYING), its manual pages and `NEWS`. For modules of other
projects: summaries of public documentation from a web search.

**A mistake of mine:** I printed functions of several modules in the same step as the licence check, not after it. So one short function
each of `pam_keyinit.c` (GPL version 2 or later only) and `pam_issue.c` (LGPL version 2 or later) was shown. Nothing was taken from them;
the new class of `pam_issue` follows its manual page. It is recorded in `THIRD_PARTY_NOTICES.md`.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-pam-config-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/modules.rs:221` | **open called closed:** `pam_securetty` offers `account`, too, and says yes there. The table had `auth` only | Pass in both; an `account` stack with it alone is `PAM-STACK-OPEN` |
| `src/services.rs:132` | **no judgement:** with `pam.conf` and one text outside of `pam.d`, such as `/etc/security/x`, `pam.conf` counted as ignored | only a directory `pam.d` replaces `pam.conf` |
| `src/services.rs:235` | **no finding:** an included text that is open alone, but not where it is included. Linux-PAM takes it as a service if a program asks for its name | judged alone, too: `PAM-INCLUDED-OPEN`, Low |
| `src/lines.rs:162`, `:81`, `src/text.rs:57` | **wrong fact:** before 1.6.0 a line of 1024 bytes is not refused. It is split, and its end is a rule. This holds for comments, too, which were not counted | size with the comment; lines with only a comment; High, because what is read then is not judged. The same for `PAM-LINE-JOINED` |
| `src/files.rs:169` | two texts with one name in the same kind of directory: one was ignored with Info | Medium |
| `src/judge.rs:469` | **too mild:** `pam_wheel trust` in a service that runs as root for everybody was Medium | High |
| `src/services.rs:73`, `src/judge.rs:170` | **wrong High** for services that packages of login screens install (`gdm-launch-environment`, `sddm-autologin` and four more) | at most Medium |
| `src/modules.rs:186` | `pam_issue` can say yes | Pass |
| `src/modules.rs:485` | `pam_krb5` in `account`, `ignore_root` and `pam_pkcs11` without a card can be silent; `pam_userdb` without `db=` is an error, not silence | corrected |
| `src/options.rs:133` | `deny=+0` was "no number"; `fail_interval=never` counted as 0; times above 604800 seconds were accepted | signs, largest values; `never` for `unlock_time` of `pam_faillock` only |
| `src/options.rs:238` | `root_unlock_time` of `pam_tally2` locks root, no finding; `deny` above 65535 | `PAM-ATTEMPTS-LOCKOUT`, `PAM-ATTEMPTS-OFF` |
| `src/options.rs:282` | `user_readenv=+1` and `-1` are on | corrected |

New tests: `size_of_a_rule`, `included_texts_that_are_open_alone`, `two_texts_with_one_name`, `login_screens_let_somebody_in_on_purpose`,
`small_systems`; more cases in the unit tests of `modules`, `text`, `files`, `services` and in `tests/` for attempts, files, options, stacks and syntax.

Documents: README (the changed codes, login screens, memory with `pam.conf`, owner, rights and label of a replaced file), design (sources of
the modules), changelog, notices, validation, and in the specification long lines, `pam_issue`, `pam_securetty`, `pam_faillock`, licences.

## Checked, no error

- "Why no way is missed" against `run`, `flow`, `wins`, `ways`: held for all shapes tried by hand, with `reset`, `done`, `die` and jumps.
- Dispatch, brackets, control words, depth of includes and order of directories against 1.7.4; dispatch also against 1.5.3 and 1.3.1.
- `pam_unix`: prefixes, last scheme, versions of `yescrypt` and `bcrypt`, rounds. `pam_env`, `pam_exec`, both orders in the manual of `pam_faillock`.
- Roles of the other modules of Linux-PAM that were compared.
- Limits: each one gives `PAM-LIMIT`. Findings hold no text of the input.
- Stacks as in Debian, Fedora, Arch, Alpine, OpenWrt, Yocto and Buildroot, from memory and summaries: no wrong High is left that I know of.
- README "Before you change this": no step that locks the owner out. Sizes of the types: about 14 KiB of stack, 16 KiB with `pam.conf`.

## Open

1. `pam_ck_connector` and `pam_passwdqc` are classed from general knowledge. For `pam_radius_auth`, `pam_pwdfile`, `pam_p11`, `pam_oath` and `pam_ssh_agent_auth`, nothing was found about `account`.
2. Options of `pam_krb5` in `krb5.conf` can make it silent. They are not seen.
3. The services of login screens are a fixed list. Others with `pam_permit` on purpose get High.
4. A module path with an empty name, such as `/lib/security/`, makes Linux-PAM refuse the whole service. The crate treats the line as failing.
5. An include that names a directory reads as empty in Linux-PAM; the crate treats it as missing.
6. `pam_env` returns an error in `account` and `password`; the crate says only that the type does not fit.
7. `pam_keyinit` offers `auth` only in newer versions; `quiet_log` of `pam_exec` is not known in 1.3.1. No finding.
8. `nullresetok` of `pam_unix` and `local_users_only` of `pam_faillock` give no finding.
9. A bad number makes `pam_tally` refuse everybody. The finding is only Low, its text says it.
10. What old versions read from long or joined lines is not judged; High says so.
11. The files of distributions were not taken from their packages, and nothing was compared with a running system. The steps are in `docs/validation.md`.
