# Report agent-94 — package-source-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No repository scripts and no
state-changing git commands. Only owned paths were written, with the write and edit tools. Used in the shell besides
reading: requests to public web sites with a generic client name, `mkdir` for the folder of the crate, `cp` and `cmp` for
the licence files, `grep`, `sed -n` and `awk` for reading and text checks. Temporary files are in the scratch folder.

## Decision

| Capability | Decision | Output |
|---|---|---|
| package-source-audit (P2) | CREATE `embedded-sec-package-source-audit` | crate, `specifications/package-source-audit.md`, `tasks/package-source-audit.md` |

Parsers for sources of apt exist, all found need `std` or `alloc` and none judges. For opkg and apk nothing was found.

## Sources and licences

apt, opkg and apk-tools are under GPL. Only manuals, change logs, messages of commits and mails were read. Some lines of
source code were seen without looking for them; `THIRD_PARTY_NOTICES.md` names them. The OpenWrt and Alpine wikis and the
git server of the Yocto Project ask for a check against automatic access. It was not gone around; mirrors and manuals
were used instead.

## Facts that surprised

- In the opkg of OpenWrt, `option check_signature 0` leaves the check on. In that of Yocto it switches it off.
- Both variants check nothing unless this option is set.
- apk-tools 3 reads `/etc/apk/config`, where `allow-untrusted` can be set for every call.
- `/etc/apt/apt.conf` is read after `apt.conf.d`, not before.
- apt ignores misspelt options of a source without a message.

## Choices

- The caller names the format and says whether all files were given.
- A missing check is as serious as the place the packages come from ("exposure"). https alone does not lower it.
- `AllowInsecureRepositories` alone is Medium, since apt still asks; High with `AllowUnauthenticated`.
- For opkg every value is kept, because no rule for repeated options was found. For apt the last one counts.

## Static self-review

The source was read again, and expected test results were traced by hand. Fixed on the way:

1. `check_pkg_signature` counted as protection in the opkg of OpenWrt, which does not have it.
2. A trusted source was only Low although it was not certain that the check is off for all.
3. Equal sources filled the table for comparing, so 128 files with the same source gave a wrong finding.
4. A password with `/` in an address, and a login without a scheme, were not seen.
5. Names such as `"/cdrom/"::Mount` in `apt.conf` were read as two statements.
6. Four expected results did not mention the finding that follows from a lost file, and one test text was wrong.

Text checks: all 57 codes are different, are constructed in the source, and occur in a test and in the README; the licence
files are identical to those of the root.

## Not checked

- Compilation, borrow checks, lints, formatting, sizes and stack use. Numbers in the README are estimates by hand.
- Nothing was compared with a running package manager or with real files of a distribution.
- What is not documented is listed in the README under "Not documented, so assumed".
- The licences of `deb822-lossless` and of the DISA text.

## Unresolved issues

- Hooks, proxies and places in `apt.conf` are judged where they stand, also if they are cleared later.
- Variables in the repositories of apk are not replaced.
- Tokens in the path or query of an address are not found.
- `force_signature` of opkg was found in no source that was read. `no_check_certificate` as an option in the file is
  known only from a web search that quoted the source of opkg. Both are judged by their names.

Compile confidence: about 70 % that the library compiles without a change, about 55 % for library and tests together.
Both are estimates, not measurements.

## Registry record

```json
{"id":"package-source-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/apt-sources","https://crates.io/crates/oma-apt-sources-lists","https://crates.io/crates/reforge-lintian-apt","https://crates.io/crates/reforge-apt-signed-by"],"gap":"No crate found that judges whether opkg, apt and apk check what they install; parsers for apt sources need std or alloc and do not judge, nothing found for opkg or apk","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-94","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-package-source-audit","dependencies":[],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":40,"tests":"28 unit, 51 integration (5 property), 1 doc test, 1 fuzz target; authored, not run"}
```
