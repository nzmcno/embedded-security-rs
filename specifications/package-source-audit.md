# Specification: embedded-sec-package-source-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-94 |

## Problem

Whoever can put a package on a device runs code on it as root. A few lines of text
decide from where an embedded Linux device takes its packages and whether it checks
them. The owner wants to know before the release whether a check is switched off, for
all sources or for one, and what else weakens it.

Input: the bytes of named files with an explicit format, and what the caller knows about
the device. Output: typed findings with stable codes, severities, file and line.

## Non-goals

- Opening files, connecting to a server, checking a signature or a key.
- Whether a release still gets support, whether a server exists, whether a key belongs to
  the right person. None of this can be seen in the text.
- Pinning (`apt_preferences`), `auth.conf`, `dpkg.cfg`, `/etc/apk/world`, DNF and RPM.
- Names of packages, architectures and languages.
- Descriptions of attacks.

## Evidence of gap

Checked 2026-12-23. In this repository: a search for `opkg`, `sources.list`, `/etc/apk`,
`apt.conf` and `check_signature` in all crates found only names of programs in
`embedded-sec-sudoers-audit`. `embedded-sec-openwrt-config-audit` reads `/etc/config`, not
the feeds of opkg.

crates.io API queries, first 40 results each: `apt sources`, `sources.list`, `apt-sources`,
`apt config`, `apt.conf`, `opkg`, `opkg feed`, `apk repositories`, `apk-tools`, `alpine
repositories`, `deb822`, `package source audit`, `repository signature audit`, `apt audit`,
`debian repository`, `usign`, `openwrt`, `package manager config lint`, `apt lint`,
`unauthenticated packages`. GitHub repository searches: `opkg audit`, `sources.list lint`,
`apt sources security audit`. Three web searches for linters. Negative search results are
not proof of absence.

| Candidate | Licence | What it does | Missing here |
|---|---|---|---|
| [`apt-sources`](https://crates.io/crates/apt-sources) 0.3.3 | Apache-2.0 | reads and writes deb822 sources | needs `std` (`url`, `regex`, `tokio`, `reqwest`, OpenPGP); no judgement. Read: front page of its documentation, list of dependencies |
| [`oma-apt-sources-lists`](https://crates.io/crates/oma-apt-sources-lists) 0.9.8 | MIT | reads sources of the running system | needs `std`; no judgement. Read: README, dependencies |
| [`reforge-lintian-apt`](https://crates.io/crates/reforge-lintian-apt) 0.1.0 | GPL-2.0-or-later | reports packages that install files into `/etc/apt` | compares names of files only; licence. Read: README |
| [`reforge-apt-signed-by`](https://crates.io/crates/reforge-apt-signed-by) 0.1.0 | GPL-2.0-or-later | finds conflicting `Signed-By` values | one error of apt, needs `alloc`; licence. Read: README |
| `reforge-apt-words`, `reforge-apt-paths`, `reforge-apt-release-window` and similar, 0.1.0 | GPL-2.0-or-later | single rules of apt | licence. Judged by their descriptions |
| [`deb822-fast`](https://crates.io/crates/deb822-fast) 0.2.3, `deb822-lossless` 0.5.21 | Apache-2.0, not checked | read deb822 | return owned text; judged by their descriptions |
| `tree-sitter-apt-config`, `oma-mirror`, `apt-auth-config`, `debctl`, `ferrata`, `ksign` | mostly MIT | grammar, mirrors, logins, solver, signatures | do not judge these files. Judged by their descriptions |
| [DISA STIG for Ubuntu](https://www.tenable.com/audits/items/DISA_STIG_Ubuntu_18.04_LTS_v2r4.audit:e4a7086f1428711258ae845943aa6a68) | not checked | asks for `APT::Get::AllowUnauthenticated "false"` | one option. Known from search results |

Nothing was found for opkg or apk. No parser was found that works without `std` or
`alloc` and keeps line numbers, so REUSE and WRAP do not fit. The formats are lines and
fields; reading them needs less code than an adapter would.

Decision: **CREATE**. The gap is a library without `std` that says whether opkg, apt and
apk check what they install, and what weakens that check.

## Sources

Read on 2026-12-23 as documentation for facts.

- sources.list(5), apt.conf(5), apt-secure(8), apt-get(8), apt-transport-http(1),
  apt-transport-https(1), apt-transport-mirror(1), apt_auth.conf(5) of apt 3.3.9 (Debian
  unstable), compared with those of Debian 13 and 12: <https://manpages.debian.org/>.
  apt-secure(8) of Debian 9 for the exception for `apt-get`.
- The index of options that apt publishes as an example, `doc/examples/configure-index`:
  <https://salsa.debian.org/apt-team/apt>. For names of options.
- dpkg(1) of Debian 13, for `--force-bad-verify`.
- README of unattended-upgrades: <https://github.com/mvo5/unattended-upgrades>.
- Debian Policy, section 5.1, for deb822.
- opkg.conf(5) and opkg(1), the changelog, and messages of commits of the opkg of the Yocto
  Project, in the mirror <https://github.com/oe-mirrors/opkg>. The original server asks for
  a check that this author does not go around.
- Messages of commits of the opkg of OpenWrt and of its packaging:
  <https://github.com/openwrt/opkg-lede>, <https://github.com/openwrt/openwrt>, and its
  default files `opkg.conf`, `customfeeds.conf` and `customfeeds.list`.
- OpenWrt advisory 2020-01-31-1:
  <https://lists.infradead.org/pipermail/openwrt-devel/2020-January/027275.html>.
- Yocto Project manual, "Working with Packages":
  <https://docs.yoctoproject.org/dev/dev-manual/packages.html>.
- apk(8), apk-repositories(5), apk-keys(5), apk-world(5) of apk-tools 3:
  <https://man.archlinux.org/man/apk.8>.

The documentation of OpenWrt itself could not be read (check against automatic access).

**Source code.** apt, opkg and apk-tools are under GPL. No source file was opened. Some
lines were seen by accident: the start of a patch to opkg in a mail of the OpenWrt list,
entries of the option table of opkg that a web search quoted, and small changes to packaging
files of OpenWrt and to a Python file of OpenEmbedded next to commit messages. One name
rests on them: `no_check_certificate` as an option in the file. The commit message has only
the argument. For `force_signature` there is the message of an OpenWrt commit of 2015, which
says that the command line can switch off the check of signatures; the name is not in it.
Both are judged as if they worked in the file, except for the Yocto variant, whose manuals
have neither.

## Facts

### opkg

- Lines: `option NAME VALUE`, `src NAME URL`, `src/gz NAME URL`, `dest NAME PATH`, `arch NAME
  PRIORITY`, `#` at the start for comments. Files: `/etc/opkg.conf` and `/etc/opkg/*.conf`.
- `check_signature` is **off by default** in both variants. It covers the list. The list
  holds checksums of the packages, so packages are covered through it. The advisory of
  OpenWrt shows what happens if checksums are ignored: a signed list then protects nothing.
- `check_pkg_signature` (Yocto only) covers each package.
- **OpenWrt: a switch counts if it is present.** `option check_signature 0` does not switch
  the check off, says the message of the commit that dropped the `1` from the default file.
  It calls this a switch without an argument. So `option force_checksum 0` accepts wrong
  checksums. The manual of the Yocto variant writes `1` and gives 0 as default.
- OpenWrt can take another script for the check of signatures, since 2020. The message of the
  commit does not name the option.
- `signature_type` (Yocto): `gpg` or `gpg-asc`. `openssl` was removed after 0.4.5. OpenWrt
  uses usign and has no such option in what was read.
- One feed without check. Yocto, since 0.3.4: `src/gz NAME URL [trusted=yes]`. For OpenWrt a
  patch proposed `src/gz/trusted` in 2020. No message of a commit up to the end of 2025
  mentions it, so it was probably not accepted.
- Certificates: `ssl_dont_verify_peer` (Yocto, curl), `no_check_certificate` (OpenWrt; the
  commit names the argument `--no-check-certificate`).
- `force_checksum`: "don't fail on checksum mismatches". The manual writes it with a hyphen.
- The order of files, and which of two equal options counts, are not documented.
- opkg has no date after which a list is refused. Old lists can always be replayed.

### apt

- One-line form in `*.list`, deb822 in `*.sources`. Names of files may only have letters,
  digits, `_`, `-` and `.`.
- **Unsupported options are silently ignored.** A misspelt `signed-by` does nothing.
- `trusted=yes` skips the check for a source. `allow-insecure`, `allow-weak` and
  `allow-downgrade-to-insecure` weaken it. `check-valid-until=no` and `check-date=no` switch
  off the protection against old lists; the second includes the first.
- Without `signed-by`, every key of the shared keyring may sign the source.
- `signed-by` takes paths and a key in the text. Manuals up to Debian 13 also name
  fingerprints, that of 3.3.9 does not.
- http: an observer sees what is fetched but cannot change it unnoticed, as long as
  signatures are checked.
- apt.conf: files in `apt.conf.d` by name, **then** `apt.conf`, then settings below
  `Binary::NAME`. The last value counts. Lists only grow; `#clear` empties them. Names are not
  case sensitive. Quotation marks and the semicolon are required.
- `AllowUnauthenticated` skips the question before a package without a check is installed.
  `Acquire::AllowInsecureRepositories` turns the refusal of such lists into a warning. Up to
  Debian 9 `apt-get` only warned anyway.
- aptitude has `Aptitude::CmdLine::Ignore-Trust-Violations` for the same purpose, and
  `DSelect::Options` holds arguments for `apt-get`.
- `RootDir` goes in front of all paths, also absolute ones. `Dir` only in front of relative ones.

### apk

- Signatures are always checked, except with `--allow-untrusted`. The manual describes no value
  for this option.
- **Since apk-tools 3 there is a file for this:** `/etc/apk/config`, or `/lib/apk/config` if
  the first does not exist, holds long options, one for each line. So `allow-untrusted` and
  `no-check-certificate` can be set for every call.
- `/etc/apk/repositories`, then `/etc/apk/repositories.d/*.list`, then
  `/lib/apk/repositories.d/*.list`. A file in `/etc` replaces one of the same name in `/lib`.
- Lines: `[v2|v3] [@tag] URL [component...]`, `ndx [@tag] URL`, `set [-default] NAME=VALUE`,
  `#`. A tagged source is used only for packages that ask for it.
- OpenWrt uses apk since 25.12, with `distfeeds.list` and `customfeeds.list`.

### Not documented, assumed

- Values for yes and no in apt: `yes true with on enable 1` and `no false without off disable
  0`. The manual uses only yes, no, true and false. The task gave the list; a mail of a
  Debian list confirms a part.
- Whether `Yes`, and `"yes"` in a source, count like `yes` in apt. Here they do if they lower a
  protection.
- The effect of a field that appears twice in a stanza. Every one is judged.
- NUL bytes, single carriage returns, byte order marks, lines with only blanks.

## How a text is read here

| Case | This crate |
|---|---|
| UTF-16, more than 256 KiB, more than 128 files | High; not judged |
| First line of another format | High, `PKG-WRONG-FORMAT`; not judged |
| NUL, single carriage return | end the line, so that a comment cannot hide one; finding |
| Line with only blanks in deb822 | ends the stanza; finding |
| Line that cannot be read | finding for each |
| Missing quotation marks or semicolon in apt.conf | finding; judged as if they were there |
| Open comment or bracket at the end of apt.conf | finding |
| `#include` | finding; the file is not known |

## Judgement

| Situation | Severity |
|---|---|
| Nothing checks packages from the network | High, also with https: the server and everybody who can write there is then trusted fully. TLS proves the server, not the package |
| The same for a local source | Low; Medium on media or below `/home`; High where every user can write |
| http or ftp with signatures | Low, once for each file |
| Certificate not checked | Low if signatures are checked, else High |
| Key in the shared keyring | Info, once for each file |
| The check is off by default and not all files were given | Medium |

One cause gives one finding: a check that is switched off for all sources is reported at the
setting, with the severity of the worst source.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(files: &[ConfigFile<'_>], setup: Setup) -> Findings<N>;

struct ConfigFile<'a> { /* new(format: Format, name: &'a str, text: &'a [u8]) */ }
enum Format { OpkgConf, AptList, AptSources, AptConf, ApkRepositories, ApkConfig }
struct Setup { /* new(coverage: Coverage, opkg: OpkgVariant) */ }
enum Coverage { Partial, AllFiles }
enum OpkgVariant { Unknown, OpenWrt, Yocto }
struct Finding { severity, kind, place: Place, related: Option<Place> }
```

The caller names the format. The crate never guesses it, but reports a text that begins like
another one. With `Partial`, missing settings are not judged as final, and a finding says so.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input, no recursion, no allocation.
- No output contains text from the input, also not from names of files.
- A line that is not understood gives a finding. The exception is `apt.conf`, which has
  hundreds of options: unknown ones are not reported unless they resemble a judged one.
- `len + dropped` is the number of findings.
- An unclear value never counts as protection.

## Resource limits

128 files, 256 KiB each. 16 parts in a name of `apt.conf`, 16 open scopes. 64 sources are
compared with each other. Work grows with the length of the text; the number of files enters
squared, for sorting.

## Error model

No error type. What cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change nothing.
Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code from documentation. Names of options are facts. No configuration file was copied;
fixtures are synthetic. MIT OR Apache-2.0.

## Threat model

- Hostile text: bounded, no panic, nothing of it is echoed.
- A wrong "fine": gaps are listed in the README. An empty result does not mean that packages
  are safe.
- Sources are compared by a hash of 64 bits that is not made against deliberate collisions.
  A collision can only add a finding.

## Synthetic examples

`tests/typical.rs` and the README.

## Acceptance cases

Every code present, and absent for the good spelling; the usual files of Debian, OpenWrt,
Yocto with signed feeds and Alpine give nothing above Low; order of files, values that are set
again or cleared; both opkg variants; every row of the tables above; output searched for text
of the input; no panic on arbitrary bytes.

## Validation status

NOT_RUN.
