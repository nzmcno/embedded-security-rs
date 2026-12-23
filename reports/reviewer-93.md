# reviewer-93 — package-source-audit, package of agent-94

Date: 2026-12-23. First independent review of `crates/embedded-sec-package-source-audit`. Method: reading and tracing by hand.
**Nothing was compiled or run**: no cargo, rustc, rustfmt, tests, examples or scripts of the repository, no state-changing git.

| Compile errors | Wrong tests | Compiles (estimate, not a compilation result) |
|---|---|---|
| 0 found | 2 expected values followed errors of the crate (`no_check_certificate 0`, `force_signature` for Yocto) and were changed | about 87 % |

| Tests (counted by text search) | Unit | Integration | of these property | Doc | Fuzz targets |
|---|---|---|---|---|---|
| before | 28 | 51 | 5 | 1 | 1 |
| now | 28 | 54 | 5 | 1 | 1 |

Sources: manuals of apt 3.3.9 (sources.list, apt.conf, apt-secure, apt-get, apt_auth.conf, transports), its change log and index of options,
manual of aptitude, opkg.conf(5), opkg(1), opkg-key(1) and change log of the Yocto variant, manuals of apk-tools 3, Yocto manual, messages of
commits of opkg-lede, OpenWrt and opkg, two bug reports of Debian. No source file of apt, opkg or apk-tools was opened. Seen by accident in
results of web searches, and not used: the first line of a changed part of a patch to opkg, the name of a patch file of OpenWrt, a remark about
a table of long options, and a summary of a mail that quotes how apt compares yes and no. `THIRD_PARTY_NOTICES.md` says so.

## Fixed

Line numbers are those after the change, in `crates/embedded-sec-package-source-audit`.

| Place | Error | Fix |
|---|---|---|
| `src/opkg.rs:135` | **too mild (Medium):** `option force_checksum 0`, `force_signature 0` in OpenWrt, where `0` does not switch off | judged as on, High, with the note about the value |
| `src/opkg.rs:87` | **too mild (Low):** no check of the certificate together with `force_checksum` or `force_signature` | the signed list no longer counts as protection |
| `src/opkg.rs:239` | **too mild (Low):** `option 'force_checksum' 1` was an unknown option | read without the marks. For `check_signature` they give a finding and no protection |
| `src/opkg.rs:229` | **too mild (Low):** an option that changes the verifier of OpenWrt | Medium, by `verif` in the name; High in a writable place |
| `src/opkg.rs:175` | wrong: `force_signature` and `no_check_certificate` for Yocto | unknown options there |
| `src/opkg.rs:36` | wrong: `http_timeout` was unknown | known |
| `src/names.rs:79`, `src/apt/entry.rs:163` | **too mild (Medium):** `[trusted="yes"]`, and a trusted source with its address in quotation marks | High; a safe word in quotation marks still does not count |
| `src/apt/settings.rs:203` | **too mild:** `Binary::apt::…AllowInsecureRepositories` with `AllowUnauthenticated`, `Verify-Peer` for one host with a trusted source. Too severe: `Binary::…AllowUnauthenticated` with local sources | judged after the sources, like the general form |
| `src/apt/settings.rs:50`, `:326` | **no finding:** `Ignore-Trust-Violations`, `--allow-unauthenticated` in `DSelect::Options` | like `AllowUnauthenticated` |
| `src/apt/settings.rs:379`, `:467`, `:407`, `:503` | **no finding:** `RootDir`, `Dir::Bin::Methods`, `Assert-Pubkey-Algo`, place of `SSLKey` | added |
| `src/apt/settings.rs:270` | too mild: `TrustCDROM` was Low, `trusted=yes` for a disc Medium | Medium if a source is a disc |
| `src/apk.rs:92` | **too mild (Medium):** `allow-untrusted=true`, `allow-untrusted 0` | on with every value except `no` |
| `src/command.rs:14` | **too mild (Info):** `/usr/bin/env /tmp/a`, `nice -n 5 /tmp/a`, `timeout 10 /tmp/a` | 12 programs that start others, by base name, with their numbers |
| `README.md:27` | advice that does not work: `ssl_ca_file` for OpenWrt, no way for apk, key file not readable for `_apt`, order of steps | table divided by package manager and variant |
| `tests/apt_sources.rs:9` | headers of keys were not divided directly after `BEGIN ` | divided there |

New tests: `zero_does_not_switch_off_in_openwrt`, `a_disc_that_is_trusted`, `for_one_program_or_host`; more cases for options, sources, values,
commands and one property. Documents: README, design, validation, changelog, notices; in the specification facts about switches of OpenWrt,
`src/gz/trusted`, `force_signature`, `RootDir`, aptitude and `allow-untrusted`.

**`force_signature` and `no_check_certificate`: kept for OpenWrt and for an unknown opkg.** Messages of commits show an argument for each
(2015, without its name; 2017). That they work in the file is not documented, but a check that is silently off is worse than a finding too many.
Not for Yocto: its two manuals were made complete in 0.4.4 and have neither.

## Checked, no error

| Subject | Result |
|---|---|
| Compiling under Rust 1.81, all of `src`, `tests`, `examples`, `fuzz` | no error found |
| 57 codes and their table, limits, typical files | agree with the code |
| apt: options and fields, `Enabled`, continued lines, comments, embedded keys, `#clear`, `#include`, nested scopes, lists | as in the manuals |
| Order of files; `apt.conf` last, then `Binary::`; names that are not read; `/etc/apk` before `/lib/apk` | right |
| http with signatures Low, https without High, local places by who can write | sensible, and the same for every setting |
| `AllowInsecureRepositories` alone Medium | right: apt still asks |
| Panics, endless loops, growth | none found; `apt.conf` is now read twice, still linear |
| Text of the input in an output | none found |
| Expected results | all new and changed ones, `typical.rs`, and most cases of the options traced |

## Open

| Subject | Why |
|---|---|
| `"False"` and `Enabled: No` give a finding | apt probably accepts them, but no manual says so. The finding is harmless; the README explains it |
| The name of the OpenWrt option for the verifying script | not documented; found by `verif` in the name |
| `[trusted=yes]` and `src/gz/trusted` in OpenWrt are High | probably without effect there |
| Settings for one program or host, hooks and places count also if a later line replaces them | can be too severe; the README says so |
| `Assert-Pubkey-Algo` and `Acquire::gpgv::Options` | the value is not judged |
| Quotation marks around values of opkg | accepted as before, not documented |

## Not checked

The behaviour of the running programs, the documentation of OpenWrt (check against automatic access), the crates.io searches of the
specification, sizes and stack use on a device. The steps are in `docs/validation.md`.
