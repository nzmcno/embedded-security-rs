# Specification: embedded-sec-time-sync-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-81 |

## Problem

A device with a wrong clock accepts expired certificates, refuses valid ones and
writes useless logs. Who controls its time source, or the path to it, controls
its clock. Plain NTP has no protection against that, and the settings of the time
programs have traps: ntpd serves and answers everybody when nothing is set,
chrony lets all clients in with a bare `allow`, a key file without a type column
means MD5 in chrony, and `systemd-timesyncd` cannot authenticate at all.

The owner supplies the text of `chrony.conf`, `ntp.conf` (ntpd of ntp.org or
NTPsec), `timesyncd.conf`, or the arguments of the `ntpd` of BusyBox, and says
which program reads it. The result is a list of typed findings with a stable code,
a severity, a file index and a line.

## Non-goals

- Network or file access. Files that the text names are not opened.
- Packets. `embedded-sec-ntp-observation` judges those.
- File permissions, the firewall, the running program. The caller can state some
  of this in the policy.
- Checking that a value is accepted by the program, or tuning for accuracy.
- Returning names, addresses, paths, key numbers, keys or other text of the input.
- Unit files. `embedded-sec-systemd-unit-audit` judges how the program is started.

## Evidence of gap

Checked 2026-12-23 with the crates.io API (client name `crate-research/1.0`):
`chrony`, `chrony-confile`, `chrony.conf`, `ntp.conf`, `ntpsec`, `timesyncd`, `ntp
config`, `ntp audit`, `time sync audit`, `nts ntp config`, `ntp lint`. Judged by
the API data and the docs.rs page of `chrony-confile`. No source was opened,
nothing was built. A negative search result is not proof of absence.

| Crate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`chrony-confile`](https://crates.io/crates/chrony-confile) | 0.1.0 of 2026-05-19, MIT | reads, checks, edits and writes `chrony.conf`, 96 directives | no security judgement; only chrony; needs Rust 1.95 (here 1.81) and `thiserror`; its documentation shows owned types and does not mention `no_std` (source not checked) |
| [`chrony-candm`](https://crates.io/crates/chrony-candm) | 0.1.3, GPL-2.0-only | control and monitoring protocol of chronyd | not about the file; licence does not fit |
| [`chrony-cmdmon`](https://crates.io/crates/chrony-cmdmon) | 0.1.1, MIT OR Apache-2.0 | client for the same protocol | not about the file |
| [`chrony-rs`](https://crates.io/crates/chrony-rs) | 0.2.1, GPL-2.0-only | reconstruction of chrony | licence does not fit; no audit |
| [`ntpsec-rs`](https://crates.io/crates/ntpsec-rs) | 0.3.50, MIT OR Apache-2.0 | reconstruction of the NTPsec programs | no audit |

Nothing was found for `timesyncd.conf`. Decision: **CREATE**. The gap is the
judgement, for all five programs, without a heap and without returning secrets.

## Sources

All read on 2026-12-23. chrony is GPL-2.0, systemd LGPL-2.1, BusyBox GPL-2.0: only
their documentation was read, no source code, and no text was copied. For ntpd and
NTPsec, too, only documentation was read. The tables of this package are in
alphabetical order.

- **[CC]** chrony.conf(5) of 3.5 and 4.0 to 4.9,
  `https://chrony-project.org/doc/<version>/chrony.conf.html`; **[CD]** chronyd(8)
  and chronyc(1) of 4.9; **[CN]** <https://chrony-project.org/news.html>; **[CF]**
  <https://chrony-project.org/faq.html>.
- **[NO]** documentation of ntp.org 4.2.8,
  `https://www.ntp.org/documentation/4.2.8-series/`, pages `confopt`, `authopt`,
  `accopt`, `miscopt`, `monopt`, `comdex`, `access`, `discover`, `ntpd`, `ntp.conf`,
  `ntpq`; `accopt` and `miscopt` of the 4.2.6 series; driver 28; ntp.keys(5) of the
  Debian packages of 4.2.8p12 and 4.2.8p15 on <https://manpages.debian.org>.
- **[NS]** documentation of NTPsec, `https://docs.ntpsec.org/latest/`: `ntp_conf`,
  `ntp_keys`, `ntpd`, `accopt`, `miscopt`, `authentic`, `nts`, `ntpsec`, the quick
  start for NTS; ntp.conf(5) of the Debian packages of 1.1.3, 1.2.0, 1.2.2, 1.2.3 and
  1.2.5 and ntp.keys(5) of three of them, on <https://manpages.debian.org>.
- **[TS]** timesyncd.conf(5), systemd-timesyncd(8), systemd.syntax(7),
  systemd.time(7), systemd.network(5) of systemd 263 on
  <https://www.freedesktop.org/software/systemd/man/latest/>.
- **[BB]** busybox(1), <https://man.archlinux.org/man/busybox.1.en>.
- RFC 8633 (good practice for NTP), RFC 8915 (NTS), RFC 8573 (MD5 is too weak for
  NTP), RFC 7384 (delay attacks), RFC 5905 (NTP).

## How the programs read the text

| Case | chrony | ntpd, NTPsec | timesyncd |
|---|---|---|---|
| Letter case | names do not depend on it [CC]. For option words this is not documented; assumed the same | not documented. Only lower case is known here, other spellings give a finding | not documented. Exact names here |
| Comment | a line that starts with blanks and then `!`, `;`, `#` or `%` [CC]. **Nothing about comments after a value**: such words give a finding | `#` to the end of the line [NO] | a line that starts with `#` or `;`, also between continued lines [TS] |
| Continuation | none documented | none [NO] | backslash at the end of the line [TS] |
| Sections | none | none | `[Time]`; everything else is reported and not judged |
| Quotes | not documented; part of the word here | not documented; stripped around a path, otherwise part of the word | not documented; part of the word |
| Setting given twice | the last one counts, with documented exceptions [CC 4.0 to 4.9]. The page of 3.5 does not say it | mostly not documented. NTPsec merges the flags of two `restrict` lines with the same address [NS] | the last one counts; lists add up, and an empty value clears them [TS] |
| Order | free, but `allow all` and `deny all` override earlier lines [CC] | `tinker` should come first [NO]; `interface`: the last match counts | sorted files after the main file [TS] |

BusyBox: the first text holds the arguments, one per line. Without `-p`, the
`server` lines of `/etc/ntp.conf` count [BB]. How BusyBox reads that file is not
documented further; it is read here like `ntp.conf`.

## Defaults that matter

| Statement | Holds for | Source |
|---|---|---|
| chrony serves nobody without `allow` | 3.5 to 4.9 | [CC] |
| chrony listens for monitoring on loopback only; port 323 | since 2.0 | [CN] |
| `authselectmode mix`: authenticated sources must agree before others count | since 4.0; before, all sources counted the same | [CC], [CN] |
| `minsources` 1, `maxdistance` 3 s, no `maxchange`, no `makestep` | 3.5 to 4.9 | [CC] |
| chrony takes MD5 for a key without a type | 3.5 to 4.9 | [CC] |
| the user of chronyd is root unless the package was built otherwise | 4.9 | [CC], [CD] |
| ntpd has no restriction without `restrict default`: time and queries for everybody | 4.2.6, 4.2.8 | [NO] |
| NTPsec has `noquery limited` built in | pages of 1.2.0 to 1.2.5. The page of 1.1.3 says "no flags" | [NS] |
| `mode7` off | 4.2.8. The page of 4.2.6 does not have the switch | [NO] |
| panic threshold 1000 s, then ntpd exits, except once with `-g` | 4.2.8, NTPsec | [NO], [NS] |
| `minsane` 1, `maxdist` 1.5 s | 4.2.8 | [NO] |
| `RootDistanceMaxSec` 5 s | since 236 | [TS] |
| without `NTP=`, `FallbackNTP=` counts, or a list chosen when systemd was built | 263 | [TS] |

### First versions

chrony, by comparing the pages: **4.0** `authselectmode bindacqdevice bindcmddevice
binddevice clockprecision confdir dscp maxntsconnections nocerttimecheck
nosystemcert ntsdumpdir ntsntpserver ntsport ntsprocesses ntsratelimit ntsrefresh
ntsrotate ntsservercert ntsserverkey ntstrustedcerts sourcedir`, options `nts
ntsport`; **4.1** options `certset copy`; **4.2** `ptpport`, option `extfield`;
**4.3** option `maxdelayquant`; **4.4** `hwtstimeout refresh`; **4.6** `leapseclist
ptpdomain`, options `ipv4 ipv6`; **4.6.1** `ntsaeads`;
**4.7** `opencommands`; **4.8** option `maxunreach`; **4.9** `maxstratum maxtxbuffers
minstratum`, option `maxntsretry`. Options of `refclock`: `local` 4.3, `maxunreach`
4.8, `optional` 4.9. timesyncd: `NTP`, `FallbackNTP` 216;
`RootDistanceMaxSec`, `PollIntervalMinSec`, `PollIntervalMaxSec` 236;
`ConnectionRetrySec` 248; `SaveIntervalSec` 250.

NTPsec does not have the autokey, broadcast, multicast, manycast and trap commands,
mode 7, `saveconfigdir`; `peer` means `server` there [NS].

## Judgement

- **No authentication: Medium** when no source has it. If some have it: Info when
  chrony ignores the others (`require`, `prefer`), Low with `mix`, else Medium. An
  authenticated source with the options `require` and `trust` has the effect of `mix`
  [CC].
- **`initstepslew` with servers: Medium.** It sets the clock at the start from servers
  that cannot have authentication.
- **Autokey** and **NTS without a certificate check** are Medium themselves and are
  not counted as "without authentication" again, so that weak protection never looks
  worse than none.
- **Fewer than four sources: Low.** RFC 8633 section 3.2 recommends four.
- **`nosystemcert` is no weakness.** It limits trust to the listed certificates. It
  gives a finding only if no list exists. `nocerttimecheck` is Medium, and Low with
  a limited list, as [CC] recommends. Certificate sets other than 0 start empty [CC];
  a source that uses one without any list for such a set cannot work.
- **Steps at any time: Medium**, Low if all sources are authenticated or `maxchange`
  limits them. `maxchange` and `tinker panic` count as a limit up to one day, and
  `maxchange` only if it begins within the first 100 updates. [CC] and [NO] use 1000
  seconds; the two bounds are this crate's own.
- **Restrictions that refuse the answers of the own servers: Medium**, Low if only one
  address family is closed. `restrict source` decides if it is there. `notrust`
  counts if a source has no authentication, `nopeer` for a `pool` of ntpd.
- **No battery-backed clock** and no way to correct a large error: Medium; Low if the
  caller does not say whether there is one.
- **Time service for everybody: Medium**, Low with a rate limit or a firewall. An
  answer is as long as the request, and it tells nothing but the time.
- **Queries for everybody in ntpd: High**, Low with a firewall. The answers are
  longer than the requests, and they describe the device.
- **`ntpport` is a condition, not a protection** [NO], [NS]. `restrict default ignore
  ntpport` holds only for packets from port 123, so everything counts as open. The
  answers of servers come from this port and are refused.
- **Key files** have a function of their own. MD5 is Medium (RFC 8573), SHA-1 Low, a
  key below 80 bits Medium, below 128 bits Low. Names of types count only for the
  program whose documentation has them.

## Public API (sketch)

```rust
pub fn audit<const FINDINGS: usize>(files: &[&[u8]], policy: &Policy) -> Findings<FINDINGS>;
pub fn audit_keys<const FINDINGS: usize>(text: &[u8], policy: &Policy) -> Findings<FINDINGS>;
Policy::new(Program).with_version(Version).with_clock(Clock).with_large_first_step(bool)
    .with_firewall().with_all_files()
```

`Program` is `Chrony`, `Ntpd`, `Ntpsec`, `Timesyncd` or `BusyboxNtpd`.

## Input/output formats

Input: bytes, UTF-8 not required. Texts in the order in which the program reads
them. Output: `Finding { severity, kind, option, place, related, count }`; `option`
comes from a table of the package.

## Invariants

- No panic, no `unsafe`, no heap.
- No byte of the input in `Debug` or `Display` of a result.
- Every line that is not judged gives a finding: unknown name, unknown word of a
  source, NUL byte, UTF-16, missing or malformed value.
- An unknown version is judged like the worst version that was compared.

## Resource limits

One pass for the characters, one for the settings, and for ntpd one more over
`trustedkey`. The state has a fixed size. At most 16 different key numbers are
compared; more give a finding. The number of findings is chosen by the caller,
others are counted.

## Error model

No error type. What cannot be judged is a finding.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` for the fuzz package.
Features `alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0. Names of settings, defaults and their effects are facts taken
from documentation. No text or table was copied.

## Threat model

- The text may be damaged or written by an attacker: bounded work, no panic.
- The text may hold a password (`crypto pw`), key lines in the wrong file or a
  private key: reported, never repeated.
- The audited device faces others in the network who forge or delay packets, use it
  for reflection, or query it; and local users who can write below `/tmp`.

## Synthetic examples

`examples/chrony.conf`. Names end in `.example`, addresses come from the
documentation ranges.

## Acceptance cases

- `server a.example` alone in `chrony.conf`: no authentication, few sources, no step.
- four `nts` servers, `makestep 1 3`, `maxchange 100 1 1`, `user chrony`: nothing above Info.
- `allow` alone: open to everybody. `allow 0/1` and `allow 128/1`: the same.
- empty `ntp.conf`: queries open for everybody, for ntpd; for NTPsec 1.2.0 not.
- `restrict default ignore` for IPv4 only: IPv6 remains open, servers with IPv4 are blocked.
- `restrict default ignore ntpport`: everything remains open, and the servers are blocked.
- `makestep 1 -1` with `maxchange 100000000 1 1`: steps of any size, no useful limit.
- `trustedkey (1 ... 5)` with `key 7`: the key cannot be used.
- `NTP=a.example` followed by `NTP=`: no server.
- every value replaced by another name: the same findings.

## Could not be confirmed

1. Letter case in `ntp.conf` and `timesyncd.conf`, and of option words in `chrony.conf`.
2. What chronyd does with words after a value, and with quotes.
3. Which value ntpd takes when a setting is repeated. Every value is judged.
4. Which NTPsec version brought the built-in `noquery limited` (between 1.1.3 and 1.2.0).
5. Which ntpd version switched off `monlist` by default. 4.2.7p26 is often named; the
   advisory page could not be read.
6. Whether the ntpd of BusyBox limits the size of a step. The manual page does not say.
7. The list of fallback servers that a distribution built into timesyncd.
8. Settled in the independent review: ntp.keys(5) in the Debian packages of ntpd 4.2.8
   names MD5, SHA, SHA1, RMD160 and every digest of OpenSSL, and an optional list of
   addresses after the key. The name `AES128CMAC` is taken from the page of `ntpq`. What
   a given build accepts depends on its OpenSSL.
9. Whether NTPsec lets the answers of its own servers through a closed default
   restriction. Its manual says so for pools; for servers, only a log in the quick start
   for NTS points to it.

## Validation status
NOT_RUN.
