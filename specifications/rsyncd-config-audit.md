# Specification: embedded-sec-rsyncd-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |

## Problem

Storage boxes, routers, cameras and build devices offer directories with the rsync daemon. One text, `rsyncd.conf`, decides who reads and writes them. Its weak points are easy to overlook:

- A module without `auth users` is open to everybody who reaches the port. Nothing in the text says so.
- `hosts allow` together with `hosts deny` lets in every host that is in neither list.
- A default in a later `[global]` part does not count for the modules before it.
- A user rule with `:rw` makes a module writable that says `read only = yes`.
- Commands of a module run with the rights of the daemon, not with those of the module.

The owner of a device supplies the text, and optionally the texts of the secrets files, and gets typed findings.

## Non-goals

- Opening files, following `&include` and `&merge`, connecting to a daemon.
- File permissions, owners, links and the content of modules.
- The rsync client, `rsync` over ssh, the TLS proxy in front of the daemon.
- A list of vulnerabilities. The version is compared with the two states that have the fixes known on 2026-12-23.
- Any step that uses a weak module.

## Evidence of gap

Date of all searches: 2026-12-23. A negative search is no proof of absence.

This repository: a text search for `rsync` finds the port number 873 in `embedded-sec-firewall-ruleset-audit`, the program name in `embedded-sec-sudoers-audit`, a word in `embedded-sec-fstab-audit` and the registry entry. No crate reads `rsyncd.conf`.

crates.io API, first page of each query, number of all results in brackets: `rsyncd` (3), `rsyncd.conf` (0), `rsyncd-config` (0), `rsync config` (356), `rsync daemon` (167), `rsync audit` (147), `rsync` (640), `rsync security` (219), `rsync server` (342), `nas security audit` (23), `ini lint` (182), `ssync` (10), `config audit` (6773), `secrets file` (14151). The results are clients, tools for synchronisation and other formats.

These archives were downloaded and searched for `rsyncd.conf`, `secrets file`, `hosts allow` and `use chroot`:

| Crate | License | What it is | Missing |
|---|---|---|---|
| [barqsync](https://crates.io/crates/barqsync) 0.5.2 | MIT OR Apache-2.0 | synchronisation, knows the prefix of munged links | does not read the file |
| [blit-daemon](https://crates.io/crates/blit-daemon) 0.1.2 | MIT | daemon with a configuration of its own | the same |
| [cp2](https://crates.io/crates/cp2) 0.3.0, [rsyncer](https://crates.io/crates/rsyncer) 0.1.1 | MIT | copy tools | the same |
| [ssync](https://crates.io/crates/ssync) 0.3.0, [ssync-proto](https://crates.io/crates/ssync-proto) 0.3.0 | Apache-2.0 | protocol of its own | the same |
| [aerorsync](https://crates.io/crates/aerorsync) 0.0.2 | not checked, not used | implementation of the protocol | the same |

`arrsync` 0.2.1, `arrsync-phosphor` 0.2.2 and `ftp2mfs` 0.3.1 are clients by their description; their source was not read. Settings of rsyncd.conf are neither key and value with fixed meaning nor one section each, so `embedded-sec-config-audit` cannot judge them without new code.

## Sources

Read on 2026-12-23. **The source code of rsync was not opened.**

| Short | What | Address |
|---|---|---|
| [MAN] | manual page rsyncd.conf(5) of 3.5.2 | https://download.samba.org/pub/rsync/rsyncd.conf.5 |
| [OLD] | the same page of 3.0.0, 3.0.9, 3.1.0 to 3.1.3, 3.2.0, 3.2.2 to 3.2.4, 3.2.7, 3.2.8, 3.3.0, 3.4.0 to 3.4.4, 3.5.0, 3.5.1; names of settings and changed parts, not read as a whole | https://github.com/RsyncProject/rsync (one tag for each version, manual page only) |
| [NEWS] | release notes | https://download.samba.org/pub/rsync/NEWS.html |
| [SEC] | security page, `SECURITY.md`, advisories of the project | https://rsync.samba.org/security.html, https://github.com/RsyncProject/rsync/security/advisories |
| [CVE] | CVE records | https://www.cve.org/ |
| [SSL] | manual page rsync-ssl(1) | https://download.samba.org/pub/rsync/rsync-ssl.1 |

## Facts used

| Topic | Fact |
|---|---|
| Lines | A line is a comment, a header `[name]`, a directive with `&` or `name = value`. Only a `#` at the start of a line begins a comment. `\` at the end joins the next line [MAN] |
| Names | Blanks in names of settings do not matter [MAN]. **Not documented:** whether letter case matters, what happens with an unknown name, a wrong value, a `;` line, a setting that stands twice, a module that stands twice |
| Yes and no | yes, no, 1, 0, true, false, in any case [MAN] |
| Defaults | Module settings before the first module or behind `[global]` are defaults. A module gets those that are set **at its position**, then its own [MAN]. `[global]` is documented since 3.1.3 [OLD] |
| Variables | `%NAME%` is replaced from the environment, since 3.1.0 [OLD], texts as late as possible [MAN] |
| Other files | `&include` and `&merge` name a file or a folder [MAN] |
| Reading and writing | `read only` is yes, `write only` no by default. Rules `:ro` and `:rw` in `auth users` replace `read only` [MAN] |
| Login | Without `auth users` nobody is asked for a password. The first rule that fits counts. A leading comma means that only commas separate; versions without the fix for CVE-2026-70463 split at blanks too [CVE]. Groups and options since 3.1.0 [MAN] [OLD] |
| Secrets | Lines `name:password` and `@group:password`; `#` as the very first character is a comment. Without a usable file nobody can log in. `strict modes` (default yes) rejects a file that others can read [MAN] |
| Digest | MD5 or MD4 before 3.2.7. Later the best common one, but the choice is not protected on the way. `auth digest` sets the lowest one [MAN] [NEWS] |
| Encryption | None in the daemon protocol. A TLS proxy or ssh adds it [MAN] [SSL] |
| Hosts | `hosts allow` is checked first, then `hosts deny`. **A host in neither list gets in if both exist.** Names depend on DNS. A pattern with `*` is compared with the name of the host [MAN], which the owner of its address chooses |
| User | A daemon started by root changes to `uid`, by default nobody [MAN] |
| chroot | Default yes before 3.2.7. Since then an unset value means: try, and go on without if it fails. A `/./` in the path makes an unset value count as yes [MAN] |
| Links | `munge symlinks` is off by default only for a plain chroot. Since 3.5.0 and 3.2.8 targets of links are cleaned even when it is off [MAN] [OLD] |
| `insecure links` | Default no; exists in 3.2.8 of the 3.2 line and since 3.5.0 [OLD] |
| Commands | `early exec`, `pre-xfer exec`, `post-xfer exec` and `name converter` run as the user that started the daemon, outside the chroot [MAN]. Values of `%RSYNC_...%` were not protected against the shell before 3.5.0 and 3.2.8 [CVE] |
| Options | `refuse options` takes names and patterns, `!` accepts again since 3.2.0. `delete` covers all ways of deleting. `copy-devices` and `write-devices` are refused unless accepted by name [MAN] |
| Filters | They hide files; the project does not regard them as a limit against links [SEC] |
| Proxy | `proxy protocol` lets the sender of the header state the address. `proxy protocol hosts` limits this, in 3.2.8 and since 3.5.0; there, without the list, nobody is believed and all connections fail [MAN] [CVE] |
| Module off | A negative `max connections` switches a module off [MAN]. A module without `path` is refused since 3.0.8 [NEWS] |
| Versions | Supported are 3.5 and the 3.2 line from 3.2.8 on. Fixes known on 2026-12-23 are in 3.5.2 and 3.2.8. 3.5.0 and 3.5.1 lack one, against exhaustion of the processor. All others lack several, some usable without a login [SEC] [CVE] |

## Public API

```rust
pub fn audit<const N: usize>(config: &[u8], secrets: &[SecretsText<'_>], policy: &Policy<'_>) -> Findings<N>;

pub struct SecretsText<'a>;            // new(path, text)
pub struct Version;                    // new(major, minor, patch)
pub enum Reach { Unknown, OtherNetworks, LocalNetwork, Tunnel }
pub struct Policy<'a>;                 // new(), with_version, with_public_modules, with_reach
pub struct Findings<const N: usize>;   // iter, contains, len, is_empty, dropped, highest_severity
pub struct Finding { severity, kind, setting, module, line, secrets, count }
pub enum Severity { Info, Low, Medium, High }
pub enum FindingKind { … }             // ALL, code, message
pub const MAX_TEXT_LEN: usize = 65_536;
pub const MAX_MODULES: usize = 64;
pub const MAX_LIST_ENTRIES: usize = 128;
```

`contains` returns `Option<bool>`: `None` if findings were dropped and the answer is not certain.

## Input/output formats

Input: the bytes of `rsyncd.conf`, and for each secrets file its path as written in the configuration and its bytes. A line that the crate cannot place gives a finding. If a value is not one of the documented ones, the weaker meaning is assumed.

Output: a finding has a severity, a kind with a stable code, the documented name of a setting, the number of the module (from 1, in the order of the text), a line, the number of the secrets text (from 1) and a count. No finding, no error and no `Debug` output has text of the input or of the policy.

## Findings

"Limited" means that `hosts allow` has no entry for everybody or a very large range, and that `hosts deny`, if present, covers everybody; or that the daemon listens on a loopback address only and has no `proxy protocol`. With `Reach::Tunnel` a loopback address is not a limit. "Fixed version" means 3.2.8 to 3.2.x, or 3.5.0 and later. An unknown version is judged like an old one. "Public" is a module that the policy names and that clients cannot write.

| Code | Severity | When |
|---|---|---|
| `RSY-TOO-LARGE` | High | a text is longer than 65536 bytes; the lines behind are not judged |
| `RSY-ENCODING` | High | a text has a NUL byte (also UTF-16) and is not judged |
| `RSY-NO-MODULE` | Info | the text has no module |
| `RSY-TOO-MANY-MODULES` | High | more than 64 modules |
| `RSY-LIST-TOO-LONG` | High | more than 128 entries in one value |
| `RSY-INCLUDE-NOT-SEEN` | High | `&include` or `&merge` |
| `RSY-LINE-UNCLEAR` | Medium | line of unknown form, doubtful header, control or invisible character, comment that ends in `\` |
| `RSY-SETTING-UNKNOWN` | Medium | name is not documented |
| `RSY-SETTING-TOO-NEW` | Medium | the stated version does not have the setting |
| `RSY-SETTING-MISPLACED` | Medium | setting of the daemon inside of a module |
| `RSY-DEFAULT-LATE` | Medium | default behind a module, for which it does not count |
| `RSY-VALUE-UNCLEAR` | Medium | value is empty or not documented; also a relative path or one with `..` |
| `RSY-VALUE-VARIABLE` | Medium; Low for paths | value has a `%NAME%`; a list of hosts with one counts as very large |
| `RSY-SETTING-REPEATED` | Medium | the same setting twice in one part, or one of the daemon twice anywhere; the last one is judged |
| `RSY-MODULE-REPEATED` | Medium | the same module name again, letter case ignored; both are judged |
| `RSY-VERSION-VULNERABLE` | High; Medium for 3.5.0 and 3.5.1 | version without all fixes |
| `RSY-VERSION-UNKNOWN` | Low | no version in the policy |
| `RSY-PROXY-PROTOCOL` | High; Medium if the list is good and the version unknown | clients may state any address |
| `RSY-PROXY-WITHOUT-HOSTS` | Low | fixed version, no `proxy protocol hosts` |
| `RSY-NOT-ENCRYPTED` | Medium; Low with `LocalNetwork`; none with `Tunnel` | first module that is not public; not if only this machine gets in |
| `RSY-LOGIN-DIGEST` | Medium for MD5, MD4 or before 3.2.7; Low for SHA-1 or an unknown version, also with SHA-2; Info if nothing is set later | first module with a login; none with `Tunnel` |
| `RSY-PUBLIC-NAME-UNUSED` | Low | the policy names a module that is not there |
| `RSY-MODULE-OFF` | Info | negative `max connections`, everybody denied, only `:deny` rules, or neither reading nor writing; nothing else is judged for it |
| `RSY-NO-PATH` | Low from 3.0.8 on, otherwise Medium | no `path` |
| `RSY-OPEN-WRITE` | High; Medium if limited | writing without a login |
| `RSY-OPEN-READ` | Medium; Low if limited; Info if public | reading without a login |
| `RSY-PATH-SENSITIVE` | without a login High, or Medium if limited and only readable; with a login Medium, or Low if only readable and not `/` | `/`, or a place with settings, keys, devices or homes; a place with programs if writable |
| `RSY-NO-HOST-LIMIT` | Medium; Low with a login and only readable; none if public | no list of hosts |
| `RSY-HOSTS-DENY-ONLY` | Medium; Info if public | only `hosts deny` |
| `RSY-HOSTS-GAP` | Medium; Info if public | both lists, and `hosts deny` does not cover everybody |
| `RSY-HOSTS-WIDE` | Medium; Info if public | everybody, or shorter than /8 (IPv6: /16, except private ranges), or with all of ::ffff:0:0/96; a mask that cannot be read; a pattern with `*` in its last part |
| `RSY-HOSTS-BY-NAME` | Low in `hosts allow`, Medium in `hosts deny` | names or netgroups, unless the list covers everybody |
| `RSY-RUNS-AS-ROOT` | High if writable, otherwise Medium | `uid` is root or 0 |
| `RSY-GROUP-ROOT` | Medium if writable, otherwise Low | `gid` has root or 0, and `uid` is another one |
| `RSY-CHROOT-OFF` | Medium if writable, otherwise Low | `use chroot = no`, path is not `/` |
| `RSY-CHROOT-MAY-FAIL` | Info | unset, 3.2.7 or later or unknown, no `/./` |
| `RSY-LINKS-NOT-MUNGED` | writable: High, or Medium for a fixed version or with an unset `use chroot`; otherwise Low | `munge symlinks = no` where it is needed |
| `RSY-INSECURE-LINKS` | High if writable, otherwise Medium | `insecure links = yes` |
| `RSY-LOGIN-WITHOUT-SECRETS` | Low | `auth users` without `secrets file`: nobody gets in |
| `RSY-USERS-WILDCARD` | Low | rule `*`: every name in the secrets file |
| `RSY-USERS-CAN-WRITE` | Low | `:rw` in a module with `read only = yes` |
| `RSY-USER-RULE-UNREACHED` | Medium | `:deny` or `:ro` behind a rule `*` |
| `RSY-USER-RULE-SPLIT` | Medium | comma at the start and a blank inside of an entry, not a fixed version; the weaker of both readings is judged |
| `RSY-SECRETS-NOT-CHECKED` | Medium | `strict modes = no` with a login |
| `RSY-SECRETS-IN-MODULE` | High if that module is writable or runs as root, or without `strict modes`; otherwise Medium | secrets file lies below the path of a module |
| `RSY-SECRETS-IN-OPEN-PLACE` | Medium | secrets file in `/tmp` or a similar place |
| `RSY-SECRETS-NOT-SEEN` | Info | text of the secrets file was not supplied |
| `RSY-SECRETS-UNNAMED` | Low | no module with a login names the supplied path |
| `RSY-SECRETS-LINE-UNCLEAR` | Low | line without a name and a colon, or the file has carriage returns |
| `RSY-SECRET-EXAMPLE` | High | password is empty or a well-known one |
| `RSY-SECRET-WEAK` | Medium | shorter than 12, only digits and shorter than 20, fewer than 5 different characters, or it has the user name in it |
| `RSY-USER-WITHOUT-SECRET` | Low | user has no line in the supplied text |
| `RSY-SECRET-UNUSED` | Low | no rule accepts the name of this line |
| `RSY-COMMAND-REPLACEABLE` | High for the program, Medium for other words | path in `/tmp` or below a module that clients can write |
| `RSY-COMMAND-OPEN` | Medium | command in a module that needs no login: any command if writable, otherwise only `early exec` |
| `RSY-COMMAND-VARIABLE` | High; Medium for a fixed version | `%RSYNC_...%` in a command, if clients can influence the value |
| `RSY-COMMAND-RUNS` | Info | a command is set |
| `RSY-DELETE-ALLOWED` | Low | writable, and deleting is not refused |
| `RSY-DEVICES-ALLOWED` | High if `write-devices` is accepted in a writable module or `copy-devices` in a readable one that runs as root; otherwise Medium | `!write-devices`, `!copy-devices` |
| `RSY-FILTER-NOT-PROTECTION` | Low; Info if public | readable, with `filter`, `exclude` or `exclude from` |
| `RSY-INCOMING-MODE` | Medium | `incoming chmod` lets everybody on the device write, or sets the set-user or set-group bit |
| `RSY-LISTED` | Info | first module that is listed and not public |
| `RSY-NOT-LOGGED` | Info | first writable module without `transfer logging` |
| `RSY-NO-CONNECTION-LIMIT` | Low | first module without `max connections` |

The severities are judgements of this crate, not of the rsync project.

## Invariants

- No panic for any input. No loop without a bound given by the length of the texts and the limits above.
- `len() + dropped()` and `highest_severity()` do not depend on `N`.
- A repeated run gives the same result.
- Names, paths, hosts, users and passwords change the result only through their meaning.
- An unknown version never gives a lower severity for the same setting than a known supported one.

## Resource limits

65536 bytes for each text, 64 modules, 128 entries for each value, 64 entries of a secrets text for `RSY-SECRET-UNUSED`, 32 bytes for a name or pattern that is compared with a pattern, 4096 bytes for a path. No heap. The configuration is read twice, and once more for each secrets text. The caller limits the number of secrets texts.

## Error model

There is no error type. What cannot be judged is a finding, so that nobody takes an empty result for a good one.

## Dependencies/features

No runtime dependency. `proptest` for tests, `libfuzzer-sys` in the separate fuzz package. Features `alloc` and `std` are reserved and empty.

## Licensing rationale

rsync is under GPL-3.0-or-later. Only its manual pages, release notes and advisories were read. Names of settings, defaults and effects are facts; no sentence, table or example was copied. The crate is original work under MIT OR Apache-2.0.

## Threat model

Protected: the content of the modules, the device behind them, the passwords. Attackers: hosts that reach the port, users with a login, local users of the device. The text itself may be damaged or hostile, for example from an unknown firmware image; it must not cause a panic, unbounded work or text in the output. Output may be sent to a server or stand in a log.

Not covered: attackers who can change the configuration, the running daemon, weaknesses that are not published.

## Synthetic examples

All names, addresses and passwords in tests and examples are made up; addresses are from the documentation ranges or private.

## Acceptance cases

| Text | Expected |
|---|---|
| read-only mirror with `uid = nobody`, `use chroot = yes`, a connection limit; public by policy; 3.5.2 | `RSY-OPEN-READ` as Info, nothing else |
| the same without a policy for it | no High |
| `read only = no` without `auth users` | `RSY-OPEN-WRITE` High |
| the same with `hosts allow = 192.168.1.0/24` | `RSY-OPEN-WRITE` Medium |
| `path = /etc` without a login | `RSY-PATH-SENSITIVE` High |
| `hosts allow = 10.0.0.1` and `hosts deny = 10.0.0.0/24` | `RSY-HOSTS-GAP` |
| `hosts allow` behind `[global]` after the module | `RSY-DEFAULT-LATE` and `RSY-NO-HOST-LIMIT` |
| `read only = maybe` | `RSY-VALUE-UNCLEAR` and judged as writable |
| `auth user = backup` | `RSY-SETTING-UNKNOWN` and judged as open |
| every code | at least one test with the exact list of findings |
| any output | no run of eight characters of a name, path, host or password |

## Validation status

NOT_RUN. Nothing was compiled or executed. `docs/validation.md` in the package has the commands and the points to compare with a real daemon, above all those marked "not documented".
