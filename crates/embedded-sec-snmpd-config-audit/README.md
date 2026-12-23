# embedded-sec-snmpd-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of the net-snmp agent on your own device or gateway. Give it the text of `snmpd.conf`. It reports who may read, who may write, from which addresses, with which protocol version and security level, and which commands the agent runs. It follows `com2sec`, `group`, `access` and `view` lines to each other. Every finding has a stable code, a severity and, where there is one, a line number. It opens no files and no connections, tries no community, and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

The rules are those of net-snmp 5.9.5.2. Other agents, such as `mini_snmpd`, have other files.

## What to know about SNMP access

- **Versions 1 and 2c have no real protection.** The community travels in clear text with every request. Whoever sees one request has it.
- **A source address is a weak restriction.** SNMP normally runs over UDP, where a sender can forge its address. The answer goes to the forged address, but a write needs no answer: one packet with the right community is enough. Restrict sources anyway, and do not rely on it for `rwcommunity`.
- **An IPv4 restriction says nothing about IPv6.** `rocommunity` and `rocommunity6` have separate lists. The other way round, no `rocommunity6` line means no access by community over IPv6.
- **`rocommunity NAME` without a source means everybody**, the same as `default`.
- **`rouser NAME` does not ask for encryption.** Without a level, `auth` is enough. Write `rouser NAME priv`.
- **With no access line at all, the agent answers nobody.** That is a safe state.
- **`none` is not a fixed word.** snmpd uses it as the name of the view for writing in every line that only reads. A line `view none included .1` would let all of them write.

## Before you change a configuration

A mistake here can silence your monitoring, and nobody may notice: snmpd logs a wrong line, skips it and runs on. It does not start if it cannot open an address in `agentaddress`.

1. Have another way to the device than SNMP, and keep a copy of the working file. Find out which systems query the device, also those that ask rarely.
2. Create the SNMPv3 user before you remove anything. Stop snmpd, add the `createUser` line to the persistent file (usually `/var/lib/net-snmp/snmpd.conf`, on some systems `/var/lib/snmp/snmpd.conf`), and start snmpd. It replaces the line by one with keys. If snmpd runs while you edit, it overwrites your change when it stops.
3. Add `rouser NAME priv` with the view that your monitoring needs, and restart. Leave the communities in place.
4. Query the device from the monitoring host with SNMPv3 and `authPriv`. Switch all systems over, and see that they receive values.
5. Only then restrict or remove the community lines. Remove write access first; most monitoring only reads.
6. Look at the log of snmpd for errors, and watch the monitoring for at least one full interval.

Before you narrow a view or change `agentaddress`, check that the addresses and OIDs in use are still covered.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_snmpd_config_audit::{audit, FindingKind, Findings, Input};

let text = b"agentaddress udp:161
com2sec station default example
group writers v2c station
access writers \"\" any noauth exact all all none
view all included .1
rouser monitor
createUser monitor SHA-256 not-a-real-one AES
";
let findings: Findings<32> = audit(text, Input::Config);
assert_eq!(findings.contains(FindingKind::CommunityWrite), Some(true));
```

`examples/audit_config.rs` prints the ten findings of this text. The first five, worked out by hand:

```text
[low] SNMPD-LISTENS-EVERYWHERE: line 1: listens on all addresses
[info] SNMPD-DEFAULT-PORT: line 1: listens on port 161
[high] SNMPD-COMMUNITY-WRITE: line 2: a community can write (see line 4)
[medium] SNMPD-SOURCE-EVERYONE: line 2: the community is accepted from everywhere
[low] SNMPD-WHOLE-TREE: line 2: the whole tree is open (see line 4)
```

## API

- `audit::<N>(text, input)` returns up to `N` findings.
- `Input::Config` is `snmpd.conf`. `Input::Persistent` is the file that the agent writes. There, keys are normal and only an Info finding, and a missing address or access is not reported. Audit both; each is judged alone.
- `Finding`: `severity`, `kind`, `line`, `related` (another line that has part in it), `count`. `FindingKind::code` is the stable code.
- `Findings::highest_severity` includes dropped findings. `contains` returns `None` if the kind is not stored but may be among the dropped ones.

Communities, user names, passphrases, keys, addresses, paths and commands do not appear in findings, `Debug` or `Display`. Findings do tell where the weak lines are, and `SNMPD-COMMUNITY-PUBLISHED` tells that a community is `public` or `private`. Keep them private until that is fixed. The text that you pass in still holds the secrets. The crate does not erase it.

## Findings

The severities are this crate's own. High: access with too little proof, or a part of the input was not evaluated. Medium: clearly weaker than necessary, not effective as written, or not judged. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

"Local" means `127.0.0.0/8` or a part of it, `::1`, or a Unix socket.

### Text

| Code | Severity | When |
|---|---|---|
| `SNMPD-UTF16` | High | UTF-16 byte order mark; nothing was evaluated |
| `SNMPD-BYTE-ORDER-MARK` | Medium | UTF-8 byte order mark; snmpd takes it as part of the first keyword |
| `SNMPD-NUL` | High | NUL byte. snmpd joins the line with the next one; the crate judges them apart |
| `SNMPD-MISLEADING-CHAR` | Medium | control character, line separator or text direction character, also in comments |
| `SNMPD-QUOTE-OPEN` | Medium | a quotation mark is not closed in a line with access, users, sessions or a trap community |
| `SNMPD-LINE-REFUSED` | Medium | snmpd logs an error, or skips the line silently, and runs on |
| `SNMPD-KEYWORD-UNKNOWN` | Medium | not a keyword of 5.9.5.2. Not evaluated |
| `SNMPD-WRONG-SECTION` | Medium | the keyword works only under `[snmp]`, or only outside of it |
| `SNMPD-NOT-JUDGED` | Medium | the line can affect access and is not judged completely: longer than 1024 bytes, words that snmpd shortens or reads twice, names that snmpd makes itself (`comm1`, `grpcomm1`, `viewComm1`, `viewUSM1`), unknown types, `certSecName`, `injectHandler`, `sourceFilterType`, `sourceFilterAddress`, `deliverByNotify`, `targetAddr`, `targetParams`, sessions without version or level or with `-Y` or a long option |
| `SNMPD-INCLUDE` | High | `includeDir`, `includeFile` or `includeSearch`; the files are not evaluated |
| `SNMPD-STORED-ACCESS` | High | `vacmView`, `vacmGroup`, `vacmAccess`, `vacmAuthAccess`: rules that the agent stored after changes over SNMP. Not evaluated |
| `SNMPD-WORK-LIMIT` | High | too many connected lines for the size of the text; some were not evaluated |

### Communities

| Code | Severity | When |
|---|---|---|
| `SNMPD-COMMUNITY-WRITE` | High; Medium if local | a community can write, by its own line or through a chain |
| `SNMPD-COMMUNITY-READ` | Medium; Low if local | a community can read |
| `SNMPD-COMMUNITY-PUBLISHED` | High, also for a host name; Medium for a network or single address; Low if local | the community with access is `public` or `private`, compared exactly as the agent does |
| `SNMPD-SOURCE-EVERYONE` | Medium | no source, `default`, or a mask shorter than 8 bits (IPv6: 16, except private ranges), also behind a name such as `0/0` |
| `SNMPD-SOURCE-HOST-NAME` | Medium | the source is a name, also `localhost`. It is resolved when the agent starts |
| `SNMPD-SOURCE-NOBODY` | Low | `0.0.0.0` or `::` without a mask |
| `SNMPD-SOURCE-DENIED` | Info | a source with `!` |
| `SNMPD-COMMUNITY-REPEATED` | Low | an earlier line has the same community. The first one whose source matches counts |
| `SNMPD-VERSION-DISABLED` | Info | version 1 or 2c is switched off. Findings about communities stay |
| `SNMPD-VERSION3-DISABLED` | Medium | version 3 is switched off |

### Users

| Code | Severity | When |
|---|---|---|
| `SNMPD-USER-WRITE-NOAUTH` | High | a user can write without authentication |
| `SNMPD-USER-READ-NOAUTH` | High | a user can read without authentication |
| `SNMPD-USER-WRITE` | Low | a user can write after authentication |
| `SNMPD-USER-READ` | Info | a user can read after authentication |
| `SNMPD-USER-NO-PRIVACY` | Low | authentication is enough, encryption is not asked for |
| `SNMPD-OTHER-MODEL` | Medium | TLS, SSH or Kerberos (`tsm`, `ksm`); their protection is not judged |
| `SNMPD-CREATED-NO-AUTH`, `SNMPD-CREATED-NO-PRIVACY` | Low | `createUser` or `usmUser` without keys for it |
| `SNMPD-MD5`, `SNMPD-DES` | Medium | also for `default`, which means these two in a normal build |
| `SNMPD-PASSPHRASE-SHARED` | Low | one passphrase for both purposes |
| `SNMPD-SECRET-IN-FILE` | Medium; Info in the persistent file | a passphrase or key, apart from communities |

### Views and connections

| Code | Severity | When |
|---|---|---|
| `SNMPD-WHOLE-TREE` | Low; Info for a local community | the whole tree is open, also the tables about users and access control |
| `SNMPD-VIEW-EXCLUDES` | Info, count | `excluded` lines. What is not listed stays open |
| `SNMPD-VIEW-MASK` | Low | a mask with other bytes than `ff` in an `included` line |
| `SNMPD-VIEW-UNDEFINED` | Low | a view without a line. It gives no access |
| `SNMPD-UNCONNECTED` | Medium for an access line, else Low | nothing in the text completes the line to an access |
| `SNMPD-NO-ACCESS` | Info | no line gives access. Not said if a part of the text was not evaluated |

### Agent

| Code | Severity | When |
|---|---|---|
| `SNMPD-LISTENS-DEFAULT` | Low | no `agentaddress`: UDP port 161 on all IPv4 addresses, unless the command line says something else |
| `SNMPD-LISTENS-EVERYWHERE`, `SNMPD-LISTENS-TCP` | Low, count | addresses in `agentaddress` |
| `SNMPD-DEFAULT-PORT` | Info, count | port 161. Another port is no protection |
| `SNMPD-LISTEN-UNCLEAR` | Medium, count | host name, other transport, or a mistake such as a comment in the line |
| `SNMPD-AGENTX` | Low | `master agentx` |
| `SNMPD-AGENTX-NETWORK` | High; Medium on loopback | AgentX on IP. It has no login |
| `SNMPD-AGENTX-OPEN-SOCKET` | Medium | `agentXPerms` lets every local user write |
| `SNMPD-SMUX` | Medium | `smuxpeer`, `smuxsocket` |
| `SNMPD-COMMAND` | Medium | `extend`, `exec`, `sh` and relatives |
| `SNMPD-COMMAND-ON-WRITE` | Medium | `procfix`, `execfix`, `extendfix` |
| `SNMPD-PASS` | Medium | `pass`, `pass_persist` |
| `SNMPD-CODE` | Medium | `perl`, `perlInitFile`, `dlmod` |
| `SNMPD-PROXY` | Medium | `proxy` |
| `SNMPD-INTERNAL-WRITE` | Medium | `setEvent`, `cron`, `at`, `repeat`, and their stored forms: the agent writes a value itself. The access lines decide whether its internal user may |
| `SNMPD-OVERRIDE` | Low | `override`: a fixed value takes the place of the real answer. An unknown OID or type is not noticed |
| `SNMPD-QUIT` | Medium | `quit yes`: the agent ends right after its start |
| `SNMPD-TRAP-CLEAR-TEXT` | Low | `trapsink`, `trap2sink`, `informsink`, or `trapsess` with version 1 or 2c |
| `SNMPD-TRAP-SHARES-COMMUNITY` | Medium | it sends a community that also stands in an access line. A sink without a community uses `public` |
| `SNMPD-TRAP-NO-PRIVACY` | Low | `trapsess` with version 3 below `authPriv` |

Commands run with the rights of the agent, often root. Check that only root can change the programs.

Typical configurations:

| Configuration | Findings |
|---|---|
| Like a common example file: loopback, `public` with a view, `rouser` without level, trap sink, `extend`, AgentX | 1 High, 4 Medium, 4 Low, 1 Info |
| `com2sec`, `group`, `access`, `view` with one reader and one local writer | 1 High, 2 Medium, 3 Low |
| One address, one user with `priv` and a view, versions 1 and 2c off | 4 Info |

## Resource use (estimates, not measurements)

About 3 KB of stack and 24 bytes per finding, more if the compiler copies the result. No heap, no recursion. The text is read once, and again for each step of a chain. All these walks together read at most 8 MB; then `SNMPD-WORK-LIMIT` appears. A file of 4 KB can use about 1900 walks. On a microcontroller the full limit can take seconds, so do not run the audit in a task with a deadline.

## Limitations

**It judges the text, not the agent.** Not visible to it:

- the command line of snmpd, which can replace the addresses and name other files;
- other files: included ones, `snmpd.local.conf`, `snmp.conf`, the persistent file. An access chain across two files is not found;
- the firewall, name resolution, file permissions, the programs behind `extend` and `pass`, and vulnerabilities of the version;
- patches and build options of a distribution.

**It reports an access if some path of lines opens it**, so it can report too much:

- For repeated communities the first matching line counts. Every line is judged as if it were reached.
- Contexts are ignored. Exclusions are not subtracted from a view.
- Findings about communities stay if versions 1 and 2c are switched off.
- `priv` for a user is judged by the access line. Whether the user exists and has keys is not compared. So `group NAME any SECNAME` also gives findings about an SNMPv3 user `SECNAME`. Write `v2c` instead of `any` if only a community is meant.
- `setaccess`, `authaccess`, and `authuser` or `authgroup` with other types than `read` or `read,write` do not always make a new entry: snmpd may write the view into an earlier one, which can have a lower level. The crate takes the lowest level and the widest model of all earlier entries of the group that fit.

**It can miss:**

- What names that snmpd makes for its own entries open. `com2sec comm1 default NAME` gives `NAME` the access of the first short line, such as `rwcommunity`. The number counts the lines of all files, so the crate says `SNMPD-NOT-JUDGED` and does not follow it. Do not use such names.
- `extend` before net-snmp 5.9: whoever could write could also change commands. Since 5.9 this is off by default. With an older version, take `SNMPD-COMMAND` together with any write access as High.
- An OID by name, such as `mib-2`, counts as a part of the tree without being looked up.
- Mistakes in lines that have no finding of their own, such as `monitor`, `notificationEvent`, `logmatch`, `file`, `agentSecName`, `iquerySecName`, `disk`. They open no access, write no value and run no program. For these only an empty line is noticed.
- Settings under `[snmp]` about certificates and SSH sockets, such as `trustCert` or `sshtosnmpsocketperms`.

SHA-1 gives no finding. As HMAC it is not known to be broken, but prefer SHA-256 or longer if all your systems have it. How good a community or passphrase is, is not judged.

UTF-16 without a byte order mark gives `SNMPD-NUL`, not `SNMPD-UTF16`.

## Reused crates vs. new code

No runtime dependencies. `snmpify`, `snmp-min`, `snmp_rust_agent`, `snmp-parser` and `async-snmp` are codecs, clients or agents, and none of them reads this file. `embedded-sec-snmp-metadata` in this repository judges packets. See `../../specifications/snmpd-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the net-snmp project.
