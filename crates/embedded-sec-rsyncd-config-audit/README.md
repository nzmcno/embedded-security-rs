# embedded-sec-rsyncd-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of the rsync daemon, `rsyncd.conf`, on your own storage box, router, camera, build device or firmware image. You supply the text, and if you want the texts of the secrets files. You get findings with a stable code, a severity, the number of the module, the name of the setting and a line number. The crate opens no files and no network connection.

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
use embedded_sec_rsyncd_config_audit::{audit, FindingKind, Policy, Severity, Version};

let config = b"uid = nobody
use chroot = yes
[upload]
path = /srv/upload
read only = no
";
let policy = Policy::new().with_version(Version::new(3, 5, 2));

// Room for 32 findings.
let findings = audit::<32>(config, &[], &policy);
assert_eq!(findings.contains(FindingKind::OpenWrite), Some(true));
assert_eq!(findings.highest_severity(), Some(Severity::High));
```

`examples/audit.rs` audits `examples/rsyncd.conf`. Its output, worked out by hand:

```text
[medium] RSY-HOSTS-GAP: module 1: line 13: hosts deny: hosts that are in neither list can connect
[info] RSY-SECRETS-NOT-SEEN: module 1: line 11: secrets file: text of the secrets file was not given, its passwords were not judged
[low] RSY-DELETE-ALLOWED: module 1: line 7: refuse options: clients that can write can also delete
[info] RSY-OPEN-READ: module 2: line 15: auth users: reading needs no login
[high] RSY-VERSION-VULNERABLE: this version lacks published security fixes
[low] RSY-NOT-ENCRYPTED: module 1: line 7: content crosses the network in the clear
[info] RSY-LOGIN-DIGEST: module 1: line 7: auth digest: logins can use a weak digest, which makes guessing passwords easier
[info] RSY-NOT-LOGGED: module 1: line 7: transfer logging: changed files are not logged one by one
[info] RSY-LISTED: module 1: line 7: list: everybody who can connect sees the name of the module
Look at the findings with [high] first.
```

## API

- `audit::<FINDINGS>(config, secrets, policy)`: one configuration and any number of secrets texts.
- `SecretsText::new(path, text)`: `path` must be spelled as the value of `secrets file` in the configuration.
- `Policy::new()`: nothing is known. `with_version` states the version of `rsync --version`. Without it, every rule assumes an old one.
- `with_public_modules(names)`: these modules are meant for everybody. Findings about open reading and missing lists of hosts are Info then or disappear. This does not help a module that clients can write, or one whose path is private.
- `with_reach(reach)`: `Tunnel` only if **all** clients come through a TLS proxy, ssh or a VPN and nothing else reaches the port. `LocalNetwork` if a firewall blocks other networks, for IPv4 **and** IPv6.
- `Finding::module` counts the modules in the order of the text, without `[global]`. `Finding::line` is the line of the setting, or the header of the module if the setting is missing. If `Finding::secrets` is there, the line is one of that secrets text.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.

**Included files.** `&include` and `&merge` give a High finding, since the crate does not see the files. For `&merge`, put the content in the place of the line. For `&include`, do the same if the file has only modules. Defaults that it sets count only inside of it, so a file with defaults has to be audited alone, with the defaults of the main file in front of it.

## Before you change this

The daemon reads the file again for each connection, so a change counts at once, also for tonight's backup. Only settings such as `port` and `address` need a restart. Work in this order. After each step, let every client do one run with `--dry-run`, then one real run, and look at the result.

1. **Keep a way back.** Copy the file. Have a console or ssh to the device that does not depend on rsync. Write down which client uses which module, with which user, and whether it reads or writes.
2. **Limit the hosts.** Put `hosts allow` with the addresses of your clients in the module, or as a default *before* the first module. A client with a changing address (DHCP) needs a reservation or the range of its network. Names stop working when DNS does. Use `hosts deny` only as `hosts deny = *`: with anything else, hosts in neither list get in. If clients come through a proxy or tunnel on the same machine, the daemon sees the address of the proxy; then the list has to allow that one, and the limit belongs in the proxy.
3. **Add a login.** First create the secrets file outside of every module, owned by the user that starts the daemon (usually root), mode 600, with one long random password for each client. Then set `secrets file` and `auth users` together. In the time between, clients without the password are refused, so prepare the scheduled jobs first (`--password-file` on the client). The manual warns that some old clients cannot send more than 8 characters; update such a client instead of using a short password. Passwords that were short, well known or readable for others have to be replaced, not only hidden.
4. **Update rsync.** On 2026-12-23 the versions with all published fixes are 3.5.2 and 3.2.8. A distribution may have put the fixes into a package with an older number; its security page tells. Until the update, the lists of hosts and a firewall matter most. The fixed versions refuse more, so check four things before the update: `proxy protocol = yes` needs `proxy protocol hosts` with the address of the proxy, otherwise nobody can connect; a command with `%RSYNC_...%` fails if the value has blanks or characters of the shell, also a path with a blank; a name in `hosts deny` that DNS does not know refuses clients; links that belong to other users are no longer followed. An older version does not know `proxy protocol hosts`, so add it together with the update.
5. **`read only`.** A module that receives backups has to be writable. Split it: one writable module for each client, and a read-only one for restoring.
6. **`uid` and `gid`.** A new user needs rights for the folder, and files that root wrote stay with root. A backup that keeps owners needs root or `fake super = yes`; the second one stores owners in another way, so begin a new folder for it and test a restore. Do not change the owner of an existing backup in place.
7. **`use chroot = yes`.** Needs a daemon started by root. Links that lead out of the module no longer work, and owners may be stored as numbers instead of names. If the chroot fails, all transfers fail.
8. **`munge symlinks`.** Switching it changes how links are stored. An existing backup then has links of both kinds. Test a restore before you rely on it.
9. **`refuse options = delete`.** Jobs that use `--delete` fail, and also those that fetch files with `--remove-source-files`. Then old files stay and the disk fills. Clients can still overwrite files, so this does not replace snapshots. For a mirror that has to delete, keep it allowed and take snapshots on the device.
10. **`auth digest`.** Exists since 3.5.0, not in 3.2.8. With SHA-2, clients older than 3.2.0 and the rsync that comes with macOS cannot log in any more. The release notes name 3.2.7 as the first version with SHA-2 for logins, so test every client that is older. The daemon needs OpenSSL for SHA-2.
11. **TLS or ssh.** Set up the new way next to the old one, move the clients, then close the old port. Not the other way round.
12. **`max connections`.** Allow at least as many as jobs run at the same time, plus one for you.

If a step locks a client out, put back the copy of the file; the next connection uses it.

## What stays out of the results

No finding, no `Display` and no `Debug` output has names of modules, paths, users, hosts, passwords or any other text of the input or the policy. Findings have numbers and fixed words. The codes and lines still tell where a device is weak: treat a report like the configuration itself.

## Findings

"Limited" means: `hosts allow` has neither everybody nor a very large range, and `hosts deny`, if it is there, covers everybody; or the daemon listens on a loopback address only and has no `proxy protocol`. With `Reach::Tunnel` a loopback address is not a limit, neither in `address` nor alone in `hosts allow`, because all clients of a tunnel on the same machine have it. "Fixed version" means 3.2.8 and later ones of that line, or 3.5.0 and later. "Public" is a module that the policy names and that clients cannot write. The severities are judgements of this crate.

### Text

| Code | Severity | When |
|---|---|---|
| `RSY-TOO-LARGE` | High | a text is longer than 65536 bytes |
| `RSY-ENCODING` | High | a text has NUL bytes, also UTF-16; it is not judged |
| `RSY-NO-MODULE` | Info | no module. Perhaps the wrong file |
| `RSY-TOO-MANY-MODULES` | High | more than 64 modules |
| `RSY-LIST-TOO-LONG` | High | more than 128 entries in one value |
| `RSY-INCLUDE-NOT-SEEN` | High | `&include` or `&merge` |
| `RSY-LINE-UNCLEAR` | Medium | no documented form: no `=`, a line with `;`, a broken header, hidden characters, a comment that ends in `\` |
| `RSY-SETTING-UNKNOWN` | Medium | name is not in the manual |
| `RSY-SETTING-TOO-NEW` | Medium | this version does not have the setting |
| `RSY-SETTING-MISPLACED` | Medium | setting of the whole daemon in a module |
| `RSY-DEFAULT-LATE` | Medium | default behind a module, which does not get it |
| `RSY-VALUE-UNCLEAR` | Medium | value is empty or not documented, a path is relative or has `..`. The weaker meaning was assumed |
| `RSY-VALUE-VARIABLE` | Medium; Low for paths | value has a `%NAME%`. A list of hosts with one counts as very large |
| `RSY-SETTING-REPEATED` | Medium | setting twice in one part, or a setting of the whole daemon twice anywhere. The last one was judged; the manual does not say which one counts |
| `RSY-MODULE-REPEATED` | Medium | the same module twice. Both were judged |

### Whole daemon

| Code | Severity | When |
|---|---|---|
| `RSY-VERSION-VULNERABLE` | High; Medium for 3.5.0 and 3.5.1 | version without all fixes known on 2026-12-23 |
| `RSY-VERSION-UNKNOWN` | Low | no version in the policy |
| `RSY-PROXY-PROTOCOL` | High; Medium if `proxy protocol hosts` is narrow but the version unknown | clients may state any address, so lists of hosts do not protect |
| `RSY-PROXY-WITHOUT-HOSTS` | Low | fixed version without `proxy protocol hosts`: nobody can connect |
| `RSY-NOT-ENCRYPTED` | Medium; Low for `LocalNetwork`; none for `Tunnel` | reported once, for the first module that is not public. Not for modules that only this machine reaches |
| `RSY-LOGIN-DIGEST` | Medium for MD5 and MD4 or before 3.2.7; Low for SHA-1 or an unknown version, also with SHA-2, since old versions do not have the setting; otherwise Info without `auth digest` | reported once. None for `Tunnel` |
| `RSY-PUBLIC-NAME-UNUSED` | Low | the policy names a module that is not there |

### Access

| Code | Severity | When |
|---|---|---|
| `RSY-MODULE-OFF` | Info | negative `max connections`, all hosts denied, only `:deny` rules, or neither reading nor writing. **The rest of the module is not judged** |
| `RSY-NO-PATH` | Low from 3.0.8 on, otherwise Medium | no `path` |
| `RSY-OPEN-WRITE` | High; Medium if limited | writing without a login |
| `RSY-OPEN-READ` | Medium; Low if limited; Info if public | reading without a login |
| `RSY-PATH-SENSITIVE` | without a login High, or Medium if limited and only readable; with a login Medium, or Low if only readable and not `/` | path is `/`, or holds settings, keys, homes, devices, logs; or programs, if writable |
| `RSY-NO-HOST-LIMIT` | Medium; Low with a login and only readable; none if public | no list of hosts |
| `RSY-HOSTS-DENY-ONLY` | Medium; Info if public | only `hosts deny`, all others get in |
| `RSY-HOSTS-GAP` | Medium; Info if public | hosts in neither list get in |
| `RSY-HOSTS-WIDE` | Medium; Info if public | everybody, or a range larger than /8 (IPv6: /16, or one with all IPv4 addresses in it); a mask that cannot be read, such as `0/0`; a pattern with `*` in its last part, such as `nas*` or `192.168.1.*`, since the owner of an address chooses its name |
| `RSY-HOSTS-BY-NAME` | Low in `hosts allow`, Medium in `hosts deny` | names, patterns of names, netgroups, unless the list covers everybody anyway |

### User, chroot, links

| Code | Severity | When |
|---|---|---|
| `RSY-RUNS-AS-ROOT` | High if writable, otherwise Medium | `uid` is root or 0 |
| `RSY-GROUP-ROOT` | Medium if writable, otherwise Low | `gid` has root or 0, `uid` does not |
| `RSY-CHROOT-OFF` | Medium if writable, otherwise Low | `use chroot = no` |
| `RSY-CHROOT-MAY-FAIL` | Info | not set, and 3.2.7 or later or unknown |
| `RSY-LINKS-NOT-MUNGED` | writable: High, or Medium for a fixed version or without `use chroot`; otherwise Low | `munge symlinks = no` without a plain chroot |
| `RSY-INSECURE-LINKS` | High if writable, otherwise Medium | `insecure links = yes` |

### Login

| Code | Severity | When |
|---|---|---|
| `RSY-LOGIN-WITHOUT-SECRETS` | Low | no `secrets file`: nobody gets in |
| `RSY-USERS-WILDCARD` | Low | rule `*` |
| `RSY-USERS-CAN-WRITE` | Low | `:rw` in a module with `read only = yes` |
| `RSY-USER-RULE-UNREACHED` | Medium | `:deny` or `:ro` behind a rule `*` |
| `RSY-USER-RULE-SPLIT` | Medium | list with a comma at its start and a blank inside of an entry, without a fixed version (CVE-2026-70463). Both ways of reading were judged, the weaker one counts |
| `RSY-SECRETS-NOT-CHECKED` | Medium | `strict modes = no` |
| `RSY-SECRETS-IN-MODULE` | High if that module is writable or runs as root, or with `strict modes = no`; otherwise Medium | secrets file below the path of a module |
| `RSY-SECRETS-IN-OPEN-PLACE` | Medium | secrets file in `/tmp`, `/var/tmp`, `/dev/shm` or a folder for locks |
| `RSY-SECRETS-NOT-SEEN` | Info | text was not given |
| `RSY-SECRETS-UNNAMED` | Low | no module with a login names the given path |
| `RSY-SECRETS-LINE-UNCLEAR` | Low | line without a name and a colon; carriage returns |
| `RSY-SECRET-EXAMPLE` | High | password is empty or one of 28 well-known ones |
| `RSY-SECRET-WEAK` | Medium | shorter than 12, only digits and shorter than 20, fewer than 5 different characters, or with the user name in it |
| `RSY-USER-WITHOUT-SECRET` | Low | users without a line in the given text; `count` tells how many |
| `RSY-SECRET-UNUSED` | Low | no rule lets this name in |

### Commands and options

| Code | Severity | When |
|---|---|---|
| `RSY-COMMAND-REPLACEABLE` | High for the program, Medium for other words | path in `/tmp` or a similar place, or below a module that clients can write |
| `RSY-COMMAND-OPEN` | Medium | command in a writable module without a login; `early exec` in any module without a login |
| `RSY-COMMAND-VARIABLE` | High; Medium for a fixed version | `%RSYNC_...%` in a command, except for values that clients do not influence: number and exit values of the transfer, name of the module, its path if that has no variable, address of the client without `proxy protocol`. Read the variable of the environment inside of the script instead, in quotes |
| `RSY-COMMAND-RUNS` | Info | a command is set |
| `RSY-DELETE-ALLOWED` | Low | writable, and `refuse options` does not refuse deleting |
| `RSY-DEVICES-ALLOWED` | High for `write-devices` in a writable module and `copy-devices` in a readable one that runs as root; otherwise Medium | accepted in `refuse options` with `!` |
| `RSY-FILTER-NOT-PROTECTION` | Low; Info if public | `filter`, `exclude` or `exclude from` in a readable module. Move secret files out of the path |
| `RSY-INCOMING-MODE` | Medium | `incoming chmod` lets everybody on the device write, or sets the set-user or set-group bit |
| `RSY-LISTED` | Info | reported once. `list = no` hides a name, it does not protect the module |
| `RSY-NOT-LOGGED` | Info | reported once, for writable modules |
| `RSY-NO-CONNECTION-LIMIT` | Low | reported once |

## Limitations

- **A result without High or Medium findings does not mean that the daemon is safe.** It covers only the texts you supplied and only what is listed above.
- The rules come from the manual pages, release notes and advisories. The source code was not read and no daemon was tried. The manual does not say what rsync does with unknown names, wrong values, `;` lines, repeated settings and repeated modules, or whether letter case matters in names. The crate reports the first five and ignores letter case.
- Options on the command line can replace settings, for example `--address`, `--port`, `--config` and `--dparam`. inetd and systemd sockets make `address` meaningless.
- The crate assumes that root starts the daemon. Otherwise `uid`, `gid` and a chroot have no effect.
- Router and storage systems often generate the file. Audit the generated one, and make changes where the system keeps its settings.
- `daemon chroot`, `daemon uid`, `fake super`, `temp dir`, `log file`, `lock file`, `reverse lookup`, `ignore errors` and other settings are known but not judged. All of them are in `src/settings.rs`. With `daemon chroot`, paths have another meaning.
- What a path is good for is guessed from common names. Homes and settings in other places, such as `/volume1/homes`, are not recognised, and links are not visible.
- Two modules with overlapping paths are compared only for secrets files and commands. A read-only module can lie in a writable one.
- Without `Reach::Tunnel` and `proxy protocol`, a loopback address counts as "only this machine", also if a proxy on the machine passes everybody on. A list with this and other addresses always counts as limited. Many small ranges that cover everything together are not recognised, and patterns such as `*.com` count as names.
- `RSY-USER-RULE-UNREACHED` knows only the rule `*`. A `:deny` or `:ro` behind the same name or behind a pattern such as `a*` is not noticed.
- Groups in `auth users` are not looked up. With a group rule in front, names in the secrets file count as used.
- A command is judged by the paths in it. A program without a path, what scripts do and quotes inside of words are not judged.
- **Not visible:** permissions and owners of files, the firewall, whether the daemon runs or uses this file.
- Fixes that a distribution put into an older version are not known to the crate.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<32>` | about 1.3 KB (40 bytes each) |
| Other stack | about 4 KB: 1.3 KB for the list of modules, 0.35 KB each for the defaults, a module and the two together, 0.25 KB for things that are reported once |
| Flash | about 7 KB for names and messages, plus code |
| Time | two walks over the configuration and one for each secrets text. Usual files have a few KB |

The worst made-up case, with 64 modules, full lists and two texts of 64 KB, takes in the order of a few billion simple steps: for looking up users in the secrets texts, for comparing the names there with the rules, and for comparing long commands with the paths of all modules. If the texts come from an untrusted image, limit their size first or run the audit without a deadline. The texts have to be in memory as a whole.

## Reused and new

No existing crate was found that judges `rsyncd.conf`. The crates found are clients, copy tools and implementations of protocols; see the specification. Everything here is new. rsync is under GPL-3.0-or-later: only facts from its documentation were used, and no text or code was copied.

## Validation

NOT_RUN. See `docs/validation.md`.
