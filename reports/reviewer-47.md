# reviewer-47 — review of account-file-audit and of the change to MUD-014

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or project scripts
were run; no state-changing git commands. Every compile statement is an **estimate**.

| Package | Scope | Compile errors | Behaviour errors fixed | Compiles (estimate) |
|---|---|---|---|---|
| account-file-audit | whole crate, specification | 0 found | 4 | high |
| mud-policy | commit c7dff39d | 0 found | 0 (1 wrong citation) | high |

Sources read: musl 1.2.6 (GitHub mirror `kraj/musl`, tag v1.2.6, because the project's own server did not answer
reliably), Dropbear 2025.88, OpenSSH 10.6p2, `crypt(5)` of libxcrypt 4.5.2, the OWASP Password Storage Cheat Sheet
(current version, not commit fe6d2b9), RFC 8520.

## embedded-sec-account-file-audit

### Fixed

| Place | Issue | Fix |
|---|---|---|
| `src/password.rs`, `classify` | `crypt_des.c`:670 of musl refuses only NUL, newline and colon in a DES salt and copies the salt to the result. `!z` or `*z` and 11 characters is a valid hash there, but was reported as locked (Low). Dropbear only compares the result of `crypt()` | New `is_des`: 13 characters with the last 11 in the alphabet are DES. Tests |
| `src/password.rs`, `parse_bcrypt` | `crypt_blowfish.c`:624 of musl refuses a cost above 19. No finding | `AFA-HASH-NOT-MUSL`. Tests |
| `src/password.rs`, `parse_sha_crypt` | musl refuses a malformed `rounds=`, and rewrites numbers below 1000 or with a leading 0, so the hash never matches. No finding | `AFA-HASH-NOT-MUSL`. Tests |
| `src/audit.rs`, `check_password` | Possible clear text password in `passwd`, which everybody can read, was only Medium | High in `passwd`, Medium elsewhere; the message names clear text. Test |
| `src/audit.rs`, `check_record` | A line in `passwd` that starts with a colon: musl searches the separator from the second character on, so all fields move by one. `:x:<hash>:0:0:…` is a UID 0 account for musl, and the crate reported nothing above Medium | `AFA-NAME-EMPTY` is High in `passwd`; difference documented. Test |
| README, specification, comments | "No published minimum" for scrypt: OWASP has one | Corrected |
| Specification | "Dropbear always" refuses empty passwords: not with `-B` | Corrected |
| README, specification, `src/finding.rs` | Missing final newline: if the last character is a colon, musl skips the entry. NUL at the start of a line: musl reads on behind it | Added |
| README | `AFA-PW-EMPTY` could be read as "Medium with UID 0". Advice did not mention files and services of removed accounts, the bcrypt limit of musl or computing time | Reworded |

The last fix in `check_record` changes one expected value of the author's test `damaged_lines`.

### Found correct

- **Leaks.** No text from the files reaches a public type, `Debug`, `Display` or a panic message, also in damaged lines.
  Records are private and have no `Debug`. There is no indexing and no `unwrap` outside tests. Ranges of the cost are
  visible, as documented; the new musl limits add ranges (bcrypt above 19, rounds below 1000).
- **Lengths.** DES 2+11, BSDi 1+4+4+11, bigcrypt 2+11n up to 178, MD5 22, bcrypt 22+31, SHA-256 43, SHA-512 86,
  yescrypt 43 with a salt up to 86, scrypt 1+5+5 and a salt up to 86, NT 32. Argon2 limits equal OWASP.
- **musl.** Empty ID is 0, remainder modulo 2^32, `#` lines are accounts in passwd and group, 254 bytes plus newline in
  shadow, first valid entry counts, last character cut off.
- **Other programs.** Dropbear reads shadow only for `x` and treats a missing entry as locked. OpenSSH without PAM refuses
  key logins for a leading `!` on Linux, and prefers the shadow entry when it looks for a lock.
- Shadow absent and `x` in passwd: `AFA-NO-SHADOW-ENTRY` for each account. Group not supplied: reported as Low. Duplicates:
  both entries are evaluated, and the worse shell counts.

### Open

- scrypt parameters are not decoded, so the OWASP minimum is not applied.
- Lines that start with a colon are not evaluated as musl reads them; UID 0 can be missed, the line is reported.
- Shadow not supplied is Medium, although then no password was checked. Judgement; not changed.
- Names that start with `.` have no shadow entry for musl (`getspnam_r` refuses them). No finding.
- `*NP*` in `passwd` is High like other unrecognised text.
- 13 characters after which the entry is DES can also be a locked or clear text entry. Documented.
- Behaviour of glibc and BusyBox is unknown.

## embedded-sec-mud-policy, commit c7dff39d

- `src/analysis.rs`, `check_policy`: types and lifetimes are right; `all` on an empty policy is true, so the old case is
  kept. A repeated empty list counts as empty. A missing or ambiguous list does not, and has its own finding.
- The new test gives the expected findings by hand. No other test runs `analyze` on a file that newly gets the finding.
- Fixed: the comment on `EmptyPolicy` in `src/finding.rs` gave section 3.3 for the defaults. They are in section 5
  ("Anything not explicitly permitted is denied"; local DNS and NTP permitted). The specification now names both.
- Open: one empty and one missing list give only `MUD-015`; entries that can never apply give `MUD-021`. Both are reported,
  so nothing is silent.
