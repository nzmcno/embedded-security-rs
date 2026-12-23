# Report reviewer-78: embedded-sec-smb-config-audit

Date: 2026-12-23. Independent static review of `crates/embedded-sec-smb-config-audit` and `specifications/smb-config-audit.md`, written by agent-78. Nothing was compiled, run or tested, and no server was tried. No state-changing git commands.

**Method.** Reading, and tracing of the expected test results by hand. The assumptions of the author were compared with the source code of Samba and ksmbd-tools. Sources were downloaded to the scratchpad with the client name `crate-research/1.0`. Small Python scripts of my own read the downloaded files; one of them also read `src/settings.rs` as text, to compare names, scope and synonyms.

## Compile errors

None found in the original code, none known after the changes. This is an estimate from reading, not a compilation result.

## Fixed

Lines are those after the change. All paths are below `crates/embedded-sec-smb-config-audit/`.

| Place | Error | Fix |
|---|---|---|
| `src/shares.rs:274` | too mild, Samba: `guest ok` without `map to guest` was Low, or Medium if writable. A client without a name gets in all the same | same severity as with mapping, kind `SMB-GUEST-UNMAPPED` |
| `src/shares.rs:224` | wrong, Samba: `guest only` alone was "without effect". It opens the share, against the manual page | counts like `guest ok` |
| `src/shares.rs:250` | too mild, Samba: `invalid users` with the guest account. A client without a name may be another user | no longer makes a finding milder |
| `src/shares.rs:250` | too mild, ksmbd: `valid users` made guest findings milder. ksmbd checks no list of users for guests | lists count in Samba only |
| `src/shares.rs:102`, `src/reader.rs:186` | wrong, Samba: a default in `[global]` behind a share was taken as effective for it. A later `guest ok = no` hid an open share | the share is judged with the defaults before it; new `SMB-GLOBAL-LATE` (Medium) |
| `src/shares.rs:183` | wrong, ksmbd: `writable = no` in a share hid `read only = no` in `[global]`, which counts | judged for each name alone |
| `src/text.rs:292` | silent: lists did not end at `;`, so `hosts allow = 192.168.1.;ALL` gave no `SMB-HOSTS-WIDE` | `;` separates |
| `src/hosts.rs:112`, `:157` | too mild: `FAIL`, `*` and `?` cover everybody and were host names | `SMB-HOSTS-WIDE` |
| `src/hosts.rs:26` | wrong: a list of a share next to a global one was "ignored". A client has to pass both | both judged; `SMB-HOSTS-TWICE` (Info) replaces `SMB-HOSTS-IGNORED` |
| `src/text.rs:165` | silent: `[my share]` and `[myshare]` were judged as one share | blanks count |
| `src/reader.rs:254`, `src/syntax.rs:179` | wrong, ksmbd: a setting with other blanks (`readonly`) was judged as effective, although ksmbd ignores it. Letter case was reported, although it does not matter | ignored and reported; letter case is fine |
| `src/values.rs:176` | wrong: `"no"` in quotes counted as no. Neither program takes it | unclear, judged as the weaker value |
| `src/text.rs:20` | wrong, Samba: a backslash with blanks behind it did not join the next line | joins |
| `src/reader.rs:20`, `src/syntax.rs:76` | too strict, Samba: `[globals]` was High. It is `[global]`. In ksmbd, `[ global ]` was fine and is a share | reported in ksmbd only |
| `src/shares.rs:306` | too strict: `%S` outside `[homes]` was "every user". It is the name of the share | not reported |
| `src/values.rs:35`, `src/server.rs:61` | unknown values `core+`, `default`, role `dc` | known, or judged in spite of the finding |

README corrected: the table of differences; the steps for `hosts allow` and for turning off guests (`map to guest = never` is not enough); wrong values; order of `[global]`. The specification had the same facts wrong and was corrected.

## Checked without an error

- **Tables:** names, scope and inverted synonyms against the parameter lists of Samba 4.25, 4.10 and 4.6.
- **Versions:** defaults and new names in the release notes; fixed versions of CVE-2026-4408 and CVE-2026-4480; `bind interfaces only` in ksmbd-tools works from 3.5.4 on (the source of 3.5.3 lacks it).
- **Commands:** rights and substitutions. No text explains how to use a weakness.
- **README setups:** both were traced and stay right. The example still gives 17 lines.
- **Severities:** agree with the dnsmasq and snmpd packages. The openwrt package does not judge file shares, so there is nothing to compare.
- **Limits:** at most 64 shares and two walks for each; no unchecked arithmetic on input seen.
- **Output:** no text of the input in findings, `Debug` or `Display`.
- **Licence files:** identical to those of the repository.

## Provenance

The author states that no source code was opened. I did open some: parts of Samba 4.6.0, 4.10.0 and 4.25.0 (GPL-3.0), ksmbd-tools 3.4.7, 3.5.2, 3.5.3, 3.5.7 and master (GPL-2.0), and `fs/smb/server` of Linux (GPL-2.0). I read them for facts and copied no code, table, comment or message. In the crate I saw no copied sentences, code or order of rows. This is noted in `THIRD_PARTY_NOTICES.md`, the README, the package's `AGENTS.md` and the specification. The coordinator may want to decide whether that is acceptable for this package, since its `AGENTS.md` forbids it to authors.

## Open

1. `allow insecure wide links`: the release notes name it for ksmbd-tools 3.5.7, the source of the tag 3.5.7 does not have it. The crate judges it as working from 3.5.7 on.
2. ksmbd-tools before 3.5.0 used `hosts allow`, `hosts deny` and `admin users`. The crate says for every version that they do nothing, and does not judge `admin users`.
3. `on`, `off` and fixed words without blanks work in Samba and are reported as unclear.
4. A wrong value can stop Samba from reading the rest, and a wrong line makes ksmbd refuse the file. Only described in the README.
5. `[ global ]` in ksmbd is reported (High), but its settings are still judged as global ones.
6. `winbindd privileged socket directory` of Samba 4.6 is in no table and gives `SMB-NAME-UNKNOWN`.
7. Which user a client without a name is in Samba's lists was only read. It should be tried first (`docs/validation.md`).

## Tests, counted by `#[test]`, not run

| Unit | Integration | of these property tests | Doc | Fuzz targets |
|---|---|---|---|---|
| 46 (before 44) | 49 (before 47) | 5 | 0 (the example is `ignore`) | 1 |

Expected results of the author that were wrong were replaced: `guest only`, `invalid users`, guests without mapping, `%S`, `[globals]`, hosts of a share, and guests with `valid users` in ksmbd.

## Not checked

- Compilation, clippy, formatting, tests, hardware, stack use.
- Samba versions between the three that were read; packages of distributions with their own changes.
- Behaviour of a real server.
