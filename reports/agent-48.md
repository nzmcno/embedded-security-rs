# Report agent-48 — account-file-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| account-file-audit (P2) | CREATE `embedded-sec-account-file-audit` | crate, `specifications/account-file-audit.md`, `tasks/account-file-audit.md` |

`uu_shadow_core` 0.6.0 comes closest. It needs `std` and Rust 1.94, keeps the hash in a public `String` that `Debug`
prints, stops at the first malformed line and has no findings. The full comparison is in the specification.

## Sources read

- Source code: musl 1.2.6 (MIT), parts of Dropbear 2025.88 (MIT style) and OpenSSH 10.6p2 (BSD style).
- Manuals: man-pages, shadow-utils, Linux-PAM, libxcrypt `crypt(5)`, BusyBox.
- OWASP Password Storage Cheat Sheet, NIST SP 800-63B-4, ETSI EN 303 645 V3.1.3, UK SI 2023/1007,
  Regulation (EU) 2024/2847, and the Debian, Docker and LXD pages on groups.
- Not read: source code of glibc, BusyBox, shadow-utils and libxcrypt.

## Decisions the task left open

- Findings carry no text from the files, not even names. In a damaged line a hash can stand where a name should be.
- Cost limits are constants. A configurable limit would let a caller find the exact cost.
- Lines that musl skips are evaluated too, because another program may accept them.
- A set password is Medium for a released image and Info for a single device. ETSI and UK rules make an exception for the
  factory default state, so the crate does not claim a violation.
- No finding for passwords that never expire: NIST is against periodic changes.
- Files over 64 KiB or 512 lines are not evaluated, which is a High finding. There are no tables that could fill up.

## Static self-review

The author wrote and reviewed the code, so an independent review is still needed. The source modules with the reading
rules and checks were re-read in full; the expected results in `tests/findings.rs` were traced by hand. Text searches
(no project code was run) showed that all 41 finding codes are unique, in the README and in `tests/findings.rs`, that
the shadow lines in the fixtures have 9 fields, and that both licence files equal the root copies.

Changed on the way:

1. An empty slice whose element type might not have been inferred was replaced in `src/record.rs`.
2. A readable hash in `group` is Medium instead of High: it only gives membership of the group.
3. Two signatures over 100 characters were wrapped by hand. rustfmt was not run and may want other changes.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: byte string patterns next to slice patterns in `classify`, lifetimes of the
  iterators from `records`, and closures in the tests.
- How glibc and BusyBox treat comments, blank lines, missing fields and bad numbers is **not verified**. The manuals do
  not say. `docs/validation.md` describes a test on running systems.
- The limit of 100,000 rounds, the line limit of 1024 bytes, all severities and part of the list of privileged groups
  (`wheel`, `admin`) are the author's judgement.
- The hash length of `$sm3$` is unclear in the manual; 43 and 86 characters are accepted.
- Accounts or images with the same hash are deliberately not reported.
- The rating of the cost reveals a range (for example under 5000 rounds), and the scheme is named. Needed for a useful
  finding, but worth a look by the reviewer.
- A clear text password of 13 letters and digits is reported as DES.
- Commented entries are rated like accounts, which can cause false alarms on systems without musl.
- The crates.io search does not prove that no other crate exists. Several crates were judged by description and crate root.

## Registry record

```json
{
  "id": "account-file-audit",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://crates.io/crates/uu_shadow_core",
    "https://crates.io/crates/uu_pwck",
    "https://crates.io/crates/pwhash",
    "https://crates.io/crates/users",
    "https://crates.io/crates/nix",
    "https://musl.libc.org/releases/musl-1.2.6.tar.gz"
  ],
  "gap": "No crate found audits supplied passwd, shadow and group files in no_std, keeps hashes out of its types and reports security findings",
  "target": "PORTABLE_NO_STD",
  "license_review": "No runtime dependencies; proptest MIT OR Apache-2.0; libfuzzer-sys (MIT OR Apache-2.0) AND NCSA (fuzz only). musl, Dropbear and OpenSSH read, not copied",
  "owner": "agent-48",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-account-file-audit",
  "dependencies": [
    {"name": "proptest", "version": "1", "license": "MIT OR Apache-2.0", "optional": false},
    {"name": "libfuzzer-sys", "version": "0.4", "license": "(MIT OR Apache-2.0) AND NCSA", "optional": false}
  ],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 24,
  "tests": "47 test functions authored (4 property tests), 1 doctest, 1 fuzz target; none executed"
}
```
