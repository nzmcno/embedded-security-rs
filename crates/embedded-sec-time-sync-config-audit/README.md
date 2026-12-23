# embedded-sec-time-sync-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the time settings of your own Linux device: `chrony.conf`, `ntp.conf` (ntpd of ntp.org or NTPsec), `timesyncd.conf` of systemd, or the arguments of the `ntpd` of BusyBox. You supply the text and say which program reads it. You get findings with a stable code, a severity, the name of the setting and a line number. The crate opens no files and no network connection.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_time_sync_config_audit::{audit, Clock, FindingKind, Policy, Program, Version};

let config: &[u8] = b"server a.example iburst nts
makestep 1 3
";
let policy = Policy::new(Program::Chrony)
    .with_version(Version::new(4, 6, 1))
    .with_clock(Clock::NoBattery);

// Room for 48 findings.
let findings = audit::<48>(&[config], &policy);

assert_eq!(findings.contains(FindingKind::NoAuthentication), Some(false));
// One server alone can be wrong without anybody noticing.
assert_eq!(findings.contains(FindingKind::FewSources), Some(true));
```

`examples/audit.rs` audits `examples/chrony.conf`. Worked out by hand:

```text
[info] TSC-ONE-IS-ENOUGH: a single reachable source is enough to set the clock
[low] TSC-PARTLY-AUTH: file 0, line 2: pool: time source without authentication next to authenticated ones
[medium] TSC-STEP-ANYTIME: file 0, line 5: makestep: clock can jump by any amount at any time
[info] TSC-NO-LIMIT: maxchange: no useful limit for the size of a correction
[medium] TSC-SERVER-OPEN: file 0, line 7: allow: time service answers everybody
[high] TSC-INCLUDE: file 0, line 8: include: more settings are read here, their text can change every result
```

## API

- `audit::<FINDINGS>(files, policy)`. `files` are the texts in the order in which the program reads them. File numbers in findings count from 0, lines from 1.
- `audit_keys::<FINDINGS>(text, policy)` judges the text of a key file by line. Erase the text from memory afterwards.
- `Policy::new(program)`. For `Program::BusyboxNtpd`, the first text holds the arguments, one per line and without the name of the program. A second one is its `/etc/ntp.conf`.
- `with_version`: without it, the oldest version is assumed where a default changed. For ntpd, `4.2.8p18` is `Version::new(4, 2, 8)`; for systemd 257, it is `Version::new(257, 0, 0)`.
- `with_clock`: whether the device has a clock with a battery. Without a statement, findings about a wrong clock after the start are Low.
- `with_large_first_step`: whether ntpd is started with `-g`. This is not in the file.
- `with_firewall`: a firewall refuses UDP ports 123 and 323 from other machines, for IPv4 **and** IPv6. Test this from outside first.
- `with_all_files`: the texts include everything that the program reads.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.

## Before you change a device

A wrong clock can lock you out: certificates, one-time passwords and Kerberos depend on it. Keep a copy of the old file and a way to log in that does not need the right time. `chronyd -p` checks the syntax of a new file without starting the service.

1. **NTS needs a clock that is roughly right**, because it checks certificates. On a device without a battery, a clock that starts years in the past may never be set with NTS alone. Add a battery-backed clock if you can. Without one, `chronyd -s` together with `driftfile` and without `rtcfile` starts with the time of the last stop, which helps unless the device was off for long or never had the right time. With a server of your own, a certificate that is valid for many years, named in `ntstrustedcerts`, avoids the problem except for a clock before its first day. The manual of chrony calls `nocerttimecheck 1` a last resort. If you need it, use it together with `nosystemcert` and a short list in `ntstrustedcerts`, so that few certificates are trusted without a look at their date.
2. **NTS needs TCP port 4460** to the server, besides UDP port 123. Check with `chronyc -N authdata` that it works before you remove the other sources or set `authselectmode require`. With `require`, the clock is not set at all while NTS fails.
3. **Use four sources or more**, from different operators. With `minsources 2` (chrony) or `tos minsane 2` (ntpd), the clock is not set while only one can be reached. With one local server, this would stop it for good.
4. **Limit steps to the start**: `makestep 1 3` corrects a large error in the first three updates only. Do not remove it on a device without a battery.
5. **`maxchange` makes chronyd exit** after too many large errors. Let it start after the first updates (`maxchange 1000 1 2`), not with 0, and make sure that something tells you when chronyd is gone. If the third number is negative, chronyd ignores large errors and does not exit. A clock that is wrong by more than the limit then stays wrong until chronyd starts again.
6. **`restrict default ignore` in `ntp.conf` also blocks the answers of your servers.** `restrict default kod limited nomodify notrap nopeer noquery` does not. With `pool` lines, ntpd needs `restrict source nomodify notrap noquery` as well. Do not write `ignore`, `noserve` or `nopeer` into that line. `notrust` in either line refuses the answers of all servers without a key. Keep the two lines for `127.0.0.1` and `::1`, so that `ntpq` works on the device. In NTPsec, leave out `notrap` and `nopeer`.
7. **`systemd-timesyncd` cannot authenticate and compares no servers.** Its Medium findings cannot be repaired in the file. If the clock matters for security, use another program.

## What stays out of the results

Names, addresses, paths, key numbers, keys and every other text of the input. Names of settings come from the crate's own tables, so an unknown setting is not named. The internal types for words have no `Debug`.

A finding still tells how a clock can be attacked. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: open to everybody in reach, or not judged completely. Medium: a protection is missing, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

"Without a battery" stands for `Clock::NoBattery`: Medium. If the policy says nothing about the clock, the same finding is Low. With `Clock::BatteryBacked`, it is not there.

### Text and settings

| Code | Severity | When |
|---|---|---|
| `TSC-NO-FILE`, `TSC-UTF16`, `TSC-NUL-BYTE` | High | no text; text or line not judged |
| `TSC-FILE-EMPTY` | Low | no settings in a text. The defaults are judged all the same |
| `TSC-BYTE-ORDER-MARK`, `TSC-MISLEADING-CHAR` | Medium | UTF-8 byte order mark; control, invisible or text direction characters |
| `TSC-CARRIAGE-RETURN` | Low | Windows line ends |
| `TSC-SECRET-IN-TEXT` | Medium | `crypto pw`, a line that looks like one of a key file, the header of a private key. Everybody who can read the file has it |
| `TSC-VERSION-OLD`, `TSC-VERSION-NEW` | Medium, Info | version of the policy is outside chrony 3.5 to 4.9, ntpd 4.2.8, NTPsec 1.1.3 to 1.2.5, systemd 236 to 263 |
| `TSC-OPTION-UNKNOWN`, `TSC-OPTION-FOREIGN` | Medium | not in the manual; known from another of these programs |
| `TSC-OPTION-VERSION` | Medium; Info without a version | setting is newer than the version of the policy; or than the oldest one, reported once with a count |
| `TSC-OPTION-REPEATED` | Medium; Low for timesyncd and for chrony from 4.0 | see [Repeated settings](#repeated-settings) |
| `TSC-VALUE-MISSING`, `TSC-VALUE-MALFORMED` | Medium | not used; not judged |
| `TSC-WORD-UNKNOWN` | Medium | extra or unknown word. In `chrony.conf`, this includes a comment after a value |
| `TSC-WRONG-SECTION` | Medium | line of `timesyncd.conf` outside `[Time]` |
| `TSC-NO-EFFECT` | Medium; Low if BusyBox has `-p` and a file | `nts` for a chrony `peer`; `maxsources` for a chrony `server` or `peer`; `key` for a `pool` of ntpd; other lines than `server` in the file of BusyBox |
| `TSC-NOT-JUDGED` | Low | `delrestrict`, `unpeer`, `unrestrict` for anything but `default` |
| `TSC-TOO-MANY-KEYS` | Low | sources name more than 16 different keys |
| `TSC-INCLUDE` | High; Info with `with_all_files` | `include`, `confdir`, `sourcedir`, `includefile`; BusyBox without `-p` and without a second text |
| `TSC-DROP-INS` | Info | timesyncd, without `with_all_files` |

### Sources

| Code | Severity | When |
|---|---|---|
| `TSC-NO-SOURCE` | Medium; Low for timesyncd | no source that can set the clock. For timesyncd: empty `FallbackNTP=` and no `NTP=` |
| `TSC-NO-AUTH` | Medium | no source has authentication. Always for timesyncd |
| `TSC-PARTLY-AUTH` | Info, Low or Medium | some have it. Info if chrony ignores the others (`require`, `prefer`), Low if they have to agree (`mix`, default since 4.0, or `require trust` in the line of an authenticated source), Medium if they count the same: ntpd, NTPsec, `ignore`, chrony before 4.0 |
| `TSC-START-OPEN` | Medium | chrony: `initstepslew` with servers. They cannot have authentication, and what they say at the start is taken whatever its size |
| `TSC-NEVER-SELECTED` | Medium | fewer usable sources than `minsources` or `tos minsane`; `require` without an authenticated source |
| `TSC-FEW-SOURCES` | Low | one to three usable sources. A `pool` counts as four, or as `maxsources`. Always for timesyncd |
| `TSC-ONE-IS-ENOUGH` | Info | four or more, but `minsources` or `minsane` below 2 |
| `TSC-KEY-UNUSABLE` | Medium | source names a key, but there is no key file, or `trustedkey` does not list it |
| `TSC-PEER-OPEN` | Medium | `peer` without a key; not for NTPsec, where it means `server` |
| `TSC-SOURCE-TRUSTED` | Medium; Low with authentication | `trust` in chrony, `true` in ntpd |
| `TSC-VENDOR-SERVERS`, `TSC-NETWORK-SERVERS` | Info | timesyncd: no servers in the file; servers from DHCP or the network settings, always |
| `TSC-AUTOKEY` | Medium | `autokey`, `crypto` |
| `TSC-CERT-UNCHECKED` | Medium | NTPsec: `noval`, or a cipher or curve list with `NULL` |
| `TSC-CERT-TIME` | Medium; Low if only listed certificates are used | `nocerttimecheck` above 0, with NTS |
| `TSC-CERT-NO-ROOTS` | Medium | a source with NTS uses an empty set of certificates: `nosystemcert` without `ntstrustedcerts` for set 0; `certset` other than 0 without `ntstrustedcerts` for such a set |
| `TSC-CERT-ADDED` | Info | `ntstrustedcerts` for set 0 without `nosystemcert`, with NTS |
| `TSC-TLS-OLD` | Low | NTPsec: `mintls` or `maxtls` other than `TLS1.3` |
| `TSC-SHARED-MEMORY` | Medium; Low if others cannot write | shared memory clock: chrony `perm=`, ntpd units from 2 without bit 0 in `mode` |
| `TSC-BROADCAST-CLIENT` | Medium | `broadcastclient`, `multicastclient`, `enable bclient`, `manycastclient` without a key |
| `TSC-AUTH-OFF` | High, Low with a firewall; Medium for NTPsec | `disable auth` |
| `TSC-ROOT-DISTANCE` | Low | above the default: `maxdistance` 3 s, `tos maxdist` 1.5 s, `RootDistanceMaxSec` 5 s |
| `TSC-FIXED-PORT` | Low | `acquisitionport` other than 0 |

`nosystemcert` alone is no weakness: it limits trust to the certificates that you list.

### Clock

| Code | Severity | When |
|---|---|---|
| `TSC-STEP-ANYTIME` | Medium; Low if all sources have authentication, or with a useful `maxchange` | `makestep` with a negative limit; `tinker panic` 0 or above one day. Always Medium for timesyncd |
| `TSC-STEP-FIRST` | Info | ntpd with `-g` |
| `TSC-STEP-UNDOCUMENTED` | Info | BusyBox: the manual names no limit |
| `TSC-NO-STEP` | without a battery | chrony: no `makestep`, or limit 0, and no `initstepslew` with a server. ntpd: `step` 0, or `stepback` and `stepfwd` 0 |
| `TSC-GIVES-UP` | without a battery | `maxchange` that starts at 0. ntpd without `-g`; Low if the policy does not say whether `-g` is there |
| `TSC-NO-LIMIT` | Info | chrony without a useful `maxchange`: none, or one that allows more than one day or begins after more than 100 updates. Both numbers are this crate's own. A smaller limit can still be too large for you |
| `TSC-CLOCK-NOT-SET` | Low | `disable ntp`; `-w` of BusyBox |

### Open services

| Code | Severity | When |
|---|---|---|
| `TSC-SERVER-OPEN` | Medium; Low with a rate limit or a firewall | chrony: `allow` for everybody. ntpd: no `restrict default` that prevents it. BusyBox: `-l` or `-I`. Networks shorter than /8 (IPv4) or /16 (IPv6) count as everybody |
| `TSC-SERVER` | Info | chrony: `allow` for listed networks |
| `TSC-LOCAL-CLOCK` | Low if others are served, else Info | `local`, `tos orphan`, the local clock driver |
| `TSC-QUERY-OPEN` | High; Low with a firewall | ntpd without `noquery` for everybody. Built in for NTPsec from 1.2.0, if the policy names the version |
| `TSC-QUERY-NETWORK` | Info | listed addresses, or `restrict source`, without `noquery` |
| `TSC-MODIFY-OPEN` | Low; Medium with `controlkey` or `requestkey`, but Low with a firewall | neither `noquery` nor `nomodify` |
| `TSC-ASSOCIATIONS` | Low | ntpd: no `nopeer`; no `notrap` with open queries |
| `TSC-MODE7` | Medium; High if queries are open and no firewall is there | `enable mode7` |
| `TSC-SOURCES-BLOCKED` | Medium; Low if only IPv4 or only IPv6 is closed | `restrict source`, or without it the default restriction, also refuses the servers of the device: `ignore`, `noserve`, `notrust` for servers without authentication, `nopeer` for a `pool` of ntpd |
| `TSC-BROADCAST-SERVER` | Low | `broadcast`, `manycastserver` |
| `TSC-MONITORING-OPEN` | Medium; Low with a firewall or for listed networks | chrony: `cmdallow` together with `bindcmdaddress` beyond loopback |
| `TSC-MONITORING-HALF` | Low | only one of the two |
| `TSC-MORE-COMMANDS` | Low | `opencommands` with monitoring from the network |
| `TSC-MS-SNTP` | Low | `ntpsigndsocket`, `mssntp` |
| `TSC-SAVECONFIG` | Low | ntpd: `saveconfigdir` |

### Files, rights, programs

| Code | Severity | When |
|---|---|---|
| `TSC-FILE-REPLACEABLE` | High for keys, certificates, further files, sockets and programs; Medium for the drift file, logs and the like | path below `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user` and similar, or with `..` |
| `TSC-RUNS-AS-ROOT`, `TSC-USER-NOT-SET` | Medium, Info | chrony: `user root`; no `user`. Many packages are built with another user |
| `TSC-PROGRAM` | Info | `mailonchange`; `-S` of BusyBox |

### Key files (`audit_keys`)

| Code | Severity | When |
|---|---|---|
| `TSC-KEYS-FOREIGN` | High | timesyncd has no key file |
| `TSC-KEY-MALFORMED`, `TSC-KEY-TYPE` | Medium | line cannot be judged, or an AES key of chrony has the wrong length; type is not in the documentation of this program, which may refuse it. `AES128` (chrony), `AES-128` (NTPsec) and `AES128CMAC` (ntpd) are not the same name |
| `TSC-KEY-MD5` | Medium | MD5, also because a line in the key file of chrony has no type |
| `TSC-KEY-SHA1` | Low | SHA-1 |
| `TSC-KEY-SHORT` | Medium below 10 bytes, Low below 16 | length of the key. Whether it is random cannot be seen |

The findings about characters are possible here, too.

## Repeated settings

[CC], [NO], [NS] and [TS] are the manuals of chrony, ntp.org, NTPsec and timesyncd; see the specification.

| Settings | Rule | Source |
|---|---|---|
| single settings of chrony | the last one counts | [CC] from 4.0. The page of 3.5 does not say it |
| `allow`, `deny`, `cmdallow`, `cmddeny` | all count; the narrower network wins; `all` overrides earlier lines | [CC] |
| `bindcmdaddress` | the last one for IPv4 and for IPv6 | [CC] |
| `server`, `pool`, `peer`, `refclock` and other lists | all count | [CC], [NO], [TS] or assumption |
| `NTP=`, `FallbackNTP=` | lists add up; an empty value clears them | [TS] |
| other settings of timesyncd | the last one counts | [TS] |
| `restrict` for the same address | NTPsec adds up the flags. ntpd: not documented; only flags in all lines count | [NS]; assumption |
| other single settings of ntpd | not documented | finding |
| `tos minsane` | not documented; the smallest and the largest value are judged | assumption |

## Limitations

- **A result without High or Medium findings does not mean that the time is right or the device is safe.** It covers only the texts you supplied and only what is listed above.
- **Not visible:** command line (except for BusyBox), such as `-x`, `-s`, `-F` or `-g`; file permissions; the firewall; servers from DHCP; keys added at run time; whether the running program uses this file. Packages often start the program with options or files of their own.
- `maxchange` limits each correction, not their sum: several smaller ones can still move the clock far. The finding about steps is only Low then.
- Names are not resolved. Four servers may be the same machine or belong to one operator. An `allow` with a name counts as one address.
- Authentication with a key protects only if the key is secret and random. A certificate shows who the server is, not that its time is right. A delay on the way shifts the clock even with authentication (RFC 7384).
- `deny` for a part of a network and `ntsserverkey` without a certificate give no finding. Sets of certificates other than 0 are not told apart: a list for set 1 also counts for a source with `certset 2`.
- Attached clocks: `trust` for a `refclock` gives no finding, the drivers `RTC` and `SENSOR` are not compared with the version of chrony, and a shared memory segment that another user made before the start is not visible.
- `TSC-SOURCES-BLOCKED` is not reported if listed addresses let time through, since they may be those of the servers. NTPsec may let its own servers through by itself; the finding can be too strict there.
- For ntpd, `kod` without `limited` has no effect and gives no finding of its own. `sysinfo`, `sysstats` and `saveconfig` are reported as unknown.
- Numbers with an exponent, such as `1e3`, are reported as malformed.
- `address/length` in `restrict` is read for NTPsec only; for ntpd, it is malformed. A default restriction with `ntpport` holds for packets from port 123 only and does not count as protection. The flags `flake`, `kod`, `lowpriotrap`, `noepeer`, `nomrulist`, `version`, `ippeerlimit` and `serverresponse` are accepted and not judged.
- Not documented and assumed: letter case of option words in chrony and of everything in the other files; quotes; how BusyBox reads its file; comments in the key file of chrony.
- `SaveIntervalSec=` and time spans over two lines: only their form is checked.
- Which types of keys ntpd accepts depends on the OpenSSL that it was built with. The names come from the manual page of Debian, `AES128CMAC` from the manual of `ntpq`. The key file of BusyBox is not documented and is judged like that of ntpd.
- **Not checked:** the arguments of `local`, `log`, `ratelimit`, `ntsratelimit`, `smoothtime`, `hwtimestamp`, `discard`, `limit`, `mru`, `interface`, `nic`, `trap`, `setvar`, `reset`, `phone`, `filegen`; paths in `crypto`; the same key number twice; polling intervals and accuracy.
- Versions before chrony 3.5, ntpd 4.2.8, NTPsec 1.1.3 and systemd 236 were not studied.
- These programs have had vulnerabilities. The text says nothing about them. Compare the installed version with the advisories, for example with `embedded-sec-advisory-match`.

`embedded-sec-ntp-observation` judges packets, `embedded-sec-systemd-unit-audit` judges how the program is started.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<48>` | about 1.9 KB (40 bytes each) |
| Other stack | about 2 to 3 KB: 1.1 KB for the places of 94 settings, up to 0.8 KB for the state |
| Flash | about 5.2 KB for the 258 table entries (20 bytes each), plus names, code and messages |
| Time | linear in the length of the texts: two walks, three for ntpd |

The texts have to be in memory as a whole.

## Reused and new

No existing crate was found that judges these files. `chrony-confile` 0.1.0 reads and writes `chrony.conf`, without a security judgement and for Rust 1.95. Everything here is new. chrony, systemd and BusyBox are under the GPL or LGPL: only facts from their documentation were used, no text was copied, and no source code was opened. The same holds for ntpd and NTPsec. See `../../specifications/time-sync-config-audit.md`.

## Validation

NOT_RUN. See `docs/validation.md`.
