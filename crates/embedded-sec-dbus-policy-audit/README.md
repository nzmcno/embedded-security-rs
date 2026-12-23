# embedded-sec-dbus-policy-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration files of a [D-Bus](https://dbus.freedesktop.org/) message bus that you own: `system.conf`, `session.conf` and the files in `system.d`. It reports who may take the name of a service, who may call it, who can read messages of others, where the bus listens and how clients prove who they are. Every finding has a stable code, a severity, a file and a line. It opens no files, connects to no bus, sends no messages and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**A configuration without findings does not show that your services are safe.** Most services on a system bus are open to every user on purpose, and check the caller themselves. Whether yours does is not in these files.

**For a whole Linux machine, look at [`lamco-dbus-tools`](https://crates.io/crates/lamco-dbus-tools) first.** It reads the policy from a running system or from a copy of its root directory, and also looks at units and polkit. This crate is for programs that have only the texts, for places without an operating system, and for the settings of the bus itself, which are not in that tool's list of findings.

## Before you change a policy

A mistake can stop the bus, and with it the network, the login or the updates of a device.

1. Try the change on a device that you can reach without D-Bus, for example by a serial console.
2. Put own rules into a file of your own. Packages use `/usr/share/dbus-1/system.d`, administrators `/etc/dbus-1/system.d`. Do not edit `system.conf`; an update may replace it.
3. A usual pattern for a service that checks its callers itself:

```xml
<busconfig>
  <policy user="updater">
    <allow own="com.example.Updater"/>
  </policy>
  <policy context="default">
    <allow send_destination="com.example.Updater"/>
  </policy>
</busconfig>
```

   `updater` is the account that the service runs as. Create it before the bus reads the file: a policy for an unknown account is dropped, and the service cannot take its name.
4. If the service does **not** check its callers, put the second rule into a policy for the one user or group that needs it, instead of `context="default"`. On a usual system bus, programs that run as root then need such a rule as well.
5. Name the destination in every rule about sending. Without one, the rule holds for all services on the bus.
6. Prefer allowing what is needed to forbidding single methods. A deny is easy to get around: see `DBP-DENY-LIFTED` and `DBP-DENY-INTERFACE`.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_dbus_policy_audit::{audit_text, Bus, FindingKind, Findings};

let text = br#"<busconfig>
  <policy context="default">
    <allow own="com.example.Updater"/>
  </policy>
</busconfig>
"#;
let findings: Findings<32> = audit_text(text, Bus::System);
assert!(findings.contains(FindingKind::OwnByAll));
```

`examples/audit_texts.rs` audits a bus and the file of one service. Worked out by hand, it prints:

```text
[info] DBP-DENY-INTERFACE: file 1, line 6: a call may leave out the interface, dbus-broker then does not apply this deny
[medium] DBP-SEND-NO-DESTINATION: file 1, line 8: no destination, holds for every service on the bus
[medium] DBP-DENY-LIFTED: file 1, line 8: allows again what an earlier deny forbids (see file 1, line 6)
[info] DBP-LIMITS-DEFAULT: no limit, the built-in ones apply
review before use
```

## API

- `audit_text::<N>(text, bus)` audits one file, `audit_files::<N>(files, bus)` all files of a bus. Put the main file first and the others in the order in which the bus reads them, directory by directory.
- `ConfigFile::new(name, text)`. The name is the path on the device. It is used only to find out which included files were supplied and which files are in one directory, and never printed.
- `Bus::System` or `Bus::Session`. State `System` if you do not know, or if programs with different rights share the bus.
- `Finding`: `severity`, `kind`, `place`, `related` (another place, such as the deny that is lifted), `count`. `Place` has the index of the file from 0 and the line from 1. `FindingKind::code` is the stable code, `FindingKind::item` the element, attribute or limit for the kinds that name one.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

Names of services, users, paths, addresses, comments and file names do not appear in findings, `Debug` or `Display`. Findings do tell which rules are weak, on which line. Keep them private until that is fixed.

## Findings

The severities are this crate's own. High: every local user, or somebody in the network, may be able to misuse the bus, or a part was not evaluated. Medium: clearly weaker than necessary, not effective as written, or unknown. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

"Everybody" means `context="default"`, `context="mandatory"`, `at_console`, a policy that is unclear, and the accounts `*`, `nobody`, `nogroup`, `users` and their usual numbers 65534 and 100. "One" means any other user or group. Rules for `root` get no finding about what they allow.

### Rules, on a system bus

| Code | Everybody | One | When |
|---|---|---|---|
| `DBP-OWN-ANY` | High | Medium | allow `own="*"` |
| `DBP-OWN-BY-ALL` | High | - | allow `own` or `own_prefix` with a name. Whoever is first gets the name and the calls that are meant for the service |
| `DBP-OWN-PREFIX` | - | Medium | `own_prefix` with fewer than three parts, such as `com.example` |
| `DBP-SEND-ANYWHERE` | High | Medium | allow method calls without a destination, interface, path or member, or with `*` |
| `DBP-SEND-NO-DESTINATION` | Medium; High with only a path or member, or with `org.freedesktop.DBus.Properties` | one step lower | allow method calls without a destination (CVE-2014-8156) |
| `DBP-SEND-PREFIX` | Medium; High for a single part, such as `org`, without interface, path or member | one step lower | `send_destination_prefix` with fewer than three parts |
| `DBP-WHOLE-SERVICE` | Info | - | one destination without interface, path or member. **This is the usual pattern, and it is right if the service checks its callers** |
| `DBP-EAVESDROP` | High | Medium | allow with `eavesdrop="true"` |
| `DBP-UNREQUESTED-REPLY` | Low | Info | allow with `send_requested_reply="false"` or `receive_requested_reply="false"` |

### Rules, on every bus

| Code | Severity | When |
|---|---|---|
| `DBP-DENY-LIFTED` | Medium | an allow that comes later in the order of the bus meets everything that a deny forbids, for the same users or more. An exception for one user is not reported. For sending, method calls without file descriptors are what counts, unless the deny names something else. `at_console` counts as if it could mean any user or group. Looks for one allow that does this alone; several that do it together are missed |
| `DBP-DENY-ORDER` | Low | the same, but the deny comes later only if the files are read in the order in which you supplied them. That is open for files of one directory, for files without a directory in their name, and if the main file was not supplied first |
| `DBP-DENIES-NOT-COMPARED` | Medium, count | more than 32 denies, or one with more than 6 attributes |
| `DBP-DENY-NO-DESTINATION` | Medium | deny with an interface, path or member, but without a destination |
| `DBP-DENY-INTERFACE` | Info | deny with an interface. A method call need not name one |
| `DBP-PREFIX` | Medium; Low for an allow with nothing else | `send_destination_prefix`. A bus that does not know it may apply the rest of the rule to all services |
| `DBP-MEMBER-ALONE` | Medium | a member without interface and path |
| `DBP-RULE-EMPTY`, `DBP-RULE-CONFLICT` | Medium | no useful attribute; attributes that exclude each other, or `user` or `group` in a policy for one user or group. Not evaluated |
| `DBP-POLICY-UNCLEAR` | Medium | not exactly one of `context`, `user`, `group`, `at_console`, or an unknown value |
| `DBP-AT-CONSOLE` | Low | `at_console` |
| `DBP-ORDER` | Low, once per file | a policy behind an include, if several files were supplied |
| `DBP-SESSION-USERS` | High for `*`, else Medium | session bus: allow `user` or `group`, apart from root |
| `DBP-SESSION-OPEN` | Info, once | session bus: allow for any name, any destination or eavesdropping. All programs of one user can usually do this |

### The bus itself

| Code | Severity | When |
|---|---|---|
| `DBP-ANONYMOUS` | High | `allow_anonymous`, and `ANONYMOUS` is a mechanism or no mechanism is named |
| `DBP-ANONYMOUS-PARTIAL` | Medium | only one of the two |
| `DBP-AUTH-MISSING`, `DBP-AUTH-COOKIE` | Low | no `auth`; `DBUS_COOKIE_SHA1` |
| `DBP-AUTH-UNKNOWN` | Medium | another mechanism |
| `DBP-LISTEN-REMOTE` | High | `tcp:` or `nonce-tcp:` with an address that is not surely loopback |
| `DBP-LISTEN-LOOPBACK` | Medium | the same on `127.x.x.x`, `::1` or `localhost` |
| `DBP-LISTEN-ABSTRACT` | Low | `unix:abstract=`, or `unix:tmpdir=` with a directory that is not listed under `DBP-PATH-TEMPORARY`. Before dbus 1.15.2, `tmpdir` gave an abstract socket on Linux |
| `DBP-LISTEN-UNCLEAR` | Medium | another transport, a relative path, escaped or missing values |
| `DBP-PATH-TEMPORARY` | High; for `listen` Medium, on a session bus Low | `include`, `includedir`, `servicedir`, `servicehelper` or `listen` below `/tmp`, `/var/tmp`, `/usr/tmp`, `/dev/shm`, `/run/shm`, `/run/lock` or `/var/lock` |
| `DBP-BUS-AS-ROOT` | Medium | system bus: no `user`, or root |
| `DBP-TYPE` | Medium | `type` is not the kind of bus that was stated |
| `DBP-LIMIT-HIGH` | Low | above 134,217,728 for `max_message_size`, the largest message that D-Bus allows. System bus only: above 536,870,912 for other bytes, 600,000 ms for `auth_timeout` and `pending_fd_timeout`, 100,000 for numbers. These three are this crate's own choice |
| `DBP-LIMIT-ONE-USER` | Low | system bus: `max_connections_per_user` is not lower than `max_completed_connections`, if both are set |
| `DBP-LIMITS-DEFAULT` | Info | system bus: no `limit` |
| `DBP-APPARMOR-DISABLED` | Low | `<apparmor mode="disabled"/>` |

### Files and XML

| Code | Severity | When |
|---|---|---|
| `DBP-NO-FILES`, `DBP-TOO-MANY-FILES` | High | none; more than 128, the rest is not evaluated |
| `DBP-NO-MAIN-FILE` | Info | no file has `type`, `user`, `listen`, `auth` or similar. What is missing there is not reported |
| `DBP-INCLUDE` | Medium; Low with `ignore_missing="yes"` | no supplied file has this path, or lies directly in this directory |
| `DBP-NAME-NOT-READ` | Low | the name of a file does not end with `.conf` |
| `DBP-ENCODING` | High | UTF-16, NUL bytes or invalid UTF-8; not evaluated |
| `DBP-ENCODING-DECLARED` | Medium | the file declares another encoding than UTF-8. Not for US-ASCII and ISO-8859-1 if all characters are ASCII |
| `DBP-SYNTAX` | High | the first error in the XML, a missing end tag or a repeated attribute. What stands before it is judged |
| `DBP-NOT-BUSCONFIG` | High | another outermost element; not evaluated |
| `DBP-ENTITY` | High | an entity that XML does not define |
| `DBP-DECLARATIONS` | Medium | the `DOCTYPE` has declarations inside of the file. They are not evaluated |
| `DBP-TOO-DEEP` | High, once per file | more than 16 levels |
| `DBP-ELEMENT-UNKNOWN`, `DBP-ELEMENT-MISPLACED` | Medium | not evaluated, with all that is inside |
| `DBP-ATTRIBUTE-UNKNOWN` | Medium | also a typing error. **The rest of the rule is judged as if the attribute were not there**, as dbus-broker does it |
| `DBP-ATTRIBUTE-MISPLACED` | Medium | known, but without a meaning in this element, or not next to the others: `eavesdrop`, `min_fds` or `max_fds` in a rule about names or connecting, `send_destination_prefix` next to `send_destination`. **The rest of the rule is judged**, as dbus-broker does it |
| `DBP-VALUE` | Medium | no valid name, path, number or word; empty; or a text of more than 512 bytes. `foo.*` is no pattern |
| `DBP-STRAY-TEXT` | Medium | text where only elements belong |
| `DBP-MISLEADING-CHAR` | Medium, count of lines | control, invisible or text direction characters, also in comments |
| `DBP-COMMENT` | Low, count | a comment has `<deny`, `<auth`, `<limit` or `<user` |
| `DBP-SECRET` | Medium, count of lines | `password=`, `token:` and similar names with a value, a URL with a password, or a private key, also in comments |

Typical texts on a system bus, next to a main file without findings:

| Text | Findings |
|---|---|
| One user owns the name, everybody may call one interface of this destination | none |
| Everybody may call the whole destination | 1 Info |
| Everybody may own every name, call everything and eavesdrop | 3 High |

## Resource use (estimates, not measurements)

About 7 KB of stack on a 32-bit target, half of it for 32 denies, or 11 KB if the compiler copies that table, plus about 32 bytes per finding. No heap, no recursion. Each text is read twice, and each line is searched for secrets once before. Every allow is compared with up to 32 denies, and every include with up to 128 names. The limits keep the work linear in the length of the input.

## Limitations

**It judges the files, not the machine.** Not visible to it:

- what a service does with a call, and whether it asks polkit;
- files that start services (`.service`), systemd units, rules of polkit, SELinux and AppArmor. `<associate>` is not judged;
- which groups a user has, and whether a user or group exists. According to `lamco-dbus-tools`, dbus-daemon drops a policy for an unknown account as a whole, so a deny in it is gone;
- options of the command line, such as `--address`, and which build of the bus runs;
- permissions of the files. Who can write to them can change every rule.

**dbus-daemon and dbus-broker differ, and neither was run for this crate.** The source of dbus-daemon was not opened. Its maintainers call it the only authoritative reference for the policy language. The facts about dbus-broker come from version 37. Known differences that have no finding of their own:

- dbus-broker ignores `listen`, `auth` and `allow_anonymous`. Its socket comes from systemd. It does not support eavesdropping. Those findings then describe settings without effect.
- With dbus-broker, `own="a.b"` also covers `a.b.c`.
- dbus-broker reads `send_error`, `receive_error` and `*_requested_reply`, but does not filter by them, and ignores rules about replies. This crate treats an allow with only `send_error` like one for everything.
- A policy that is unclear and a rule with an invalid value are judged as described above. dbus-daemon may refuse the file instead.
- An unknown element: dbus-broker skips it, dbus-daemon may refuse the file.

**Not judged:**

- Missing general denies, such as `deny own="*"`. They are not needed for safety: what no rule allows is denied. That is so in dbus-broker 37, and in dbus-daemon according to `lamco-dbus-tools`; the manual does not say it.
- What a user may do in the end. Several allows that lift a deny only together are not noticed, nor is one that lifts only a part of it, such as an allow by interface behind a deny by member. The same holds for a deny of a name and an allow for another name of the same service.
- An allow for a group, or for a user, behind a deny for everybody. It counts as an exception, also if the group is `users`.
- Denies about receiving. `receive_interface` misses messages without an interface, like `send_interface`, but has no finding.
- Where a socket of `systemd:` listens. The unit decides that, and it can be TCP.
- Whether a rule makes sense for a certain service, such as one for `org.freedesktop.systemd1`.
- Signals. A rule that lets everybody send or receive signals gets no finding.
- Settings that are missing in files that were not supplied, except for the finding about the include.
- `service_start_timeout` and `reply_timeout`; whether other limits are too low.
- Entries of `if_selinux_enabled` and `selinux_root_relative`: such an include is treated like any other.
- Names of accounts that are shared in another way than those listed above, such as a group that every user of your device has.

**Order.** The files are taken in the order in which you supply them, each as a whole. The main file is the first one with `type`, `user`, `listen`, `auth` or similar. If you do not supply it first, a `DBP-DENY-LIFTED` between it and an earlier file can be wrong. Files of different directories keep your order. Rules that stand behind an include in the main file have the finding `DBP-ORDER`.

## Reused crates vs. new code

The XML is split by [`xmlparser`](https://crates.io/crates/xmlparser) 0.13.6 (MIT OR Apache-2.0, `no_std`, no dependencies). New here: checks of tags, attributes, entities and the end of the text, the names and places of elements, the order of rules, and all judgements. See `../../specifications/dbus-policy-audit.md` for the comparison with other tools.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with freedesktop.org or the projects dbus and dbus-broker.
