# Design

## Problem

Find problem accounts in the `passwd`, `shadow` and `group` files of one's own embedded Linux image, without creating a tool that helps to attack passwords. Specification with sources, reading rules and rating: `../../../specifications/account-file-audit.md`.

## Structure

| Module | Role |
|---|---|
| `input` | Files, origin, size limits |
| `record` | Lines, numbers, fields. Private, without `Debug` |
| `password` | Reduces a password field to a state |
| `finding` | Findings, severities, report |
| `audit` | Checks within and across files |

## Decisions

- **No text in findings.** A redacted password field is not enough: if a colon is missing, a hash is read as a name. Names are therefore not returned either. The line number leads the owner to the entry.
- **The password field is classified inside `Record::parse`.** No later code can reach its text. `PasswordState` holds a scheme, a rating of the cost and two flags.
- **No comparison of hashes**, although "two accounts share a hash" would be a useful finding.
- **Fixed cost limits.** With a caller's own limit, repeated calls would give the exact cost.
- **Only a rating of the cost is reported.** It does tell the reader a range: under 5000, under 100,000, or more. The scheme is named too. Without this the finding could not be acted on.
- **Tolerant evaluation.** An entry that musl skips may be valid for another program. So damaged, commented and NIS lines are evaluated like accounts, and the damage is a finding of its own. False alarms are preferred to missed accounts.
- **UID modulo 2^32.** musl computes it that way, so 4294967296 is UID 0.
- **DES with any salt.** musl accepts any two characters as the salt, so a field that starts with `!` can be a valid hash. It is reported as DES, not as locked.
- **Shell list by full path.** `/opt/nologin` can be anything.
- **An account without a password entry in `shadow` is not called safe or unsafe.** Dropbear treats it as locked; other programs were not checked.
- **Scans instead of tables.** A table for names could fill up and hide a duplicate. The files are limited to 512 lines, so repeated scans are affordable.
- **`Report` drops findings beyond `N`, but counts them**, including their severity.
- **Severity of a set password depends on `FileOrigin`.** The files do not tell whether the image goes to one or many devices.

## Invariants

- No panic on any input: no indexing, no unchecked arithmetic.
- Every line is an entry, a plain comment or blank.
- Findings of whole files come first, then passwd, shadow and group, each by line.
- `len + dropped` is the number of findings.
- A file that was not supplied or is too large never leads to "missing in the other file".

## Error model

There are no errors. What cannot be read is a finding.

## Threat model

- Hostile file: bounded work, checked access, fuzzed.
- Leak through reports or logs: excluded by the types, tested with damaged lines.
- Someone who writes the files so that a finding does not appear: other spellings of 0, spaces, comments, NUL, NIS entries, second entries and DES hashes that look locked are covered. A listed non-login shell can be replaced by another program in the image; that is not covered.
- Out of scope: process memory, and the caller's handling of the input.

## Open questions

- Line handling of glibc and BusyBox. Tests on running systems could answer it without reading their source.
- The 100,000 rounds limit and the list of privileged groups are judgement.
- scrypt: OWASP names minimum parameters. Decoding them needs a source for the encoding in `$7$`; `crypt(5)` only gives the length.
- Lines in passwd that start with a colon could be evaluated a second time as musl reads them. Today they are only reported.
- The manual of libxcrypt gives 86 characters for the SM3 hash, 256 bits need 43. Both are accepted.
