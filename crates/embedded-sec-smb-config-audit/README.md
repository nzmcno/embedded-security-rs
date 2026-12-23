# embedded-sec-smb-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of a file server on your own router, storage device or firmware image: `smb.conf` of Samba or `ksmbd.conf` of ksmbd, the file server in the Linux kernel. You supply the text, the program with its version, and the interfaces that lead outside. You get findings with a stable code, a severity, the name of the setting and a line number. The crate opens no files and no network connection.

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
use embedded_sec_smb_config_audit::{audit, FindingKind, Policy, Program, Version};

let config: &[u8] = b"[global]
map to guest = Bad User
[usb]
path = /mnt/usb
guest ok = yes
writable = yes
";
let program = Program::Samba(Some(Version::new(4, 20, 1)));
let policy = Policy::new(program, &["wan0"], &["br-lan"]);

// Room for 48 findings.
let findings = audit::<48>(config, &policy);
assert_eq!(findings.contains(FindingKind::GuestWrite), Some(true));
```

`examples/audit.rs` audits `examples/smb.conf`. Two of the 17 lines, worked out by hand:

```text
[high] SMB-SMB1: line 7: server min protocol: SMB1 is allowed
[high] SMB-GUEST-WRITE: line 15: share at line 13: guest ok: everybody in reach can write without a password
```

## API

- `audit::<FINDINGS>(text, policy)`: one text. Put the content of included files in the place of the `include` line. If the line stays, it still gives a finding.
- `Program::Samba(version)` or `Program::Ksmbd(version)`. For ksmbd it is the version of ksmbd-tools, not of the kernel. With `None`, a missing setting is judged like the worst default that this crate knows.
- `Policy::new(program, outside, inside)`: names of interfaces, perhaps with `*` at the end, or IP addresses of this machine. Outside is every network that you do not control, also a guest network. What is in neither list is reported as unknown. In both lists, it counts as outside.
- `with_firewall`: a firewall refuses SMB and NetBIOS from outside, for IPv4 **and** IPv6. Test this from outside first. Findings about interfaces are Low then. Findings about guests stay, since the inner network can still connect.
- `Finding::line` is the line of the setting, `Finding::share` the header of the share it was judged for. A setting in `[global]` can be reported once for each share.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.

## Samba and ksmbd are different

Many settings have the same name. The rules differ, so a text for one is not safe for the other.

| Question | Samba | ksmbd |
|---|---|---|
| Same setting twice in a section | the last one counts (book "Using Samba") | the first one with a value counts (manual page) |
| `read only` and `writable` | opposite names of one setting, the last one counts | `read only` before `writable` before `writeable` before `write ok`, reliably since 3.5.3 |
| Same section twice | one section (source code), reported | one section |
| Defaults for shares in `[global]` | count only for shares that begin later (source code) | count for all shares. A `read only` there beats a `writable` in the share (source code) |
| Comment behind a value | no, it is part of the value | yes, from `#` or `;` |
| Backslash at the end of a line | joins the next line, also with blanks behind it | joins nothing; reported |
| Names of settings | letter case and blanks do not matter | letter case does not matter, blanks do (source code). `readonly` does nothing; reported |
| Names of shares | letter case does not matter, blanks do | the same |
| `[globals]` | another name for `[global]` | a share with this name; reported |
| Value in quotes, like `"yes"` | wrong for yes and no, numbers and fixed words; reported | the same |
| `hosts allow`, `hosts deny`, `include`, `public`, `admin users` | yes | no, they do nothing. ksmbd-tools before 3.5.0 still used the two lists of hosts and `admin users` |
| A client without a user name | gets into each share with `guest ok` or `guest only`, whatever `map to guest` says (source code) | gets into each share with `guest ok` |
| A client with an unknown name | becomes a guest with `map to guest = bad user` | becomes a guest with `map to guest = bad user` |
| Lists of users and guests | `valid users` counts | no list of users counts for guests (source code) |
| SMB1 | allowed by default before 4.11 | not in the kernel |
| `bind interfaces only` | works | works since 3.5.4 |

The sources are listed in `../../specifications/smb-config-audit.md`. "Source code" means that the reviewer read this there and found nothing, or something else, in the manual page.

## Before you change a file server

1. Keep a copy of the old file, and a way to log in that does not need the file server.
2. For Samba, run `testparm -s` on the new file before the restart. It shows unknown names and the values that count. It does not say whether the setup is safe. One wrong value for yes or no, a number or a fixed word can stop Samba from reading the rest of the file, or from starting. ksmbd refuses a file with a line that it does not understand, and one with a setting before the first section. In Samba, write `[global]` first and only once.
3. **Interfaces:** set `interfaces` and `bind interfaces only = yes` together. In Samba, keep `lo` in the list, or local tools such as `smbpasswd` may fail. Name every network that needs the shares.
4. **SMB1 off** (`server min protocol = SMB2` or higher) locks out very old devices: scanners, media players, Windows XP. Look for them first. If one has to stay, give it a server of its own that holds nothing else.
5. **NTLMv1 off** can lock out the same devices.
6. **Encryption required** (`server smb encrypt = required`, or `smb3 encryption = mandatory` in ksmbd) refuses every client without SMB3. Try each client first. In Samba, do not set it to `off` in `[global]` and `required` in a share: nobody gets into that share.
7. **`hosts allow`** works in Samba only. A list in `[global]` counts for the whole server. A share with a list of its own needs both: a client that is missing in one of them does not get in. Include the address of the computer you work on. If you use `hosts deny`, set it to `ALL`; hosts in neither list may get in otherwise.
8. **Turning off guests:** set `guest ok = no`. In Samba, also remove `guest only`, which opens a share alone. `map to guest = never` is not enough. First create a user with a password for each person, or nobody can connect.
9. `restrict anonymous = 2` can stop old programs from listing shares.
10. A change of the text does nothing until the server reads it. Test from inside **and** from outside.

A setup for the inner network with Samba 4.20. This crate reports `SMB-ENCRYPTION` (Low) for it, by hand:

```ini
[global]
server role = standalone server
interfaces = lo br-lan
bind interfaces only = yes
server min protocol = SMB3
server signing = mandatory
restrict anonymous = 2
disable netbios = yes

[usb]
path = /mnt/usb
valid users = alice
read only = no
```

The same with ksmbd-tools 3.5.7, with encryption required. No finding, by hand:

```ini
[global]
interfaces = br-lan
bind interfaces only = yes
server min protocol = SMB3_11
server signing = mandatory
smb3 encryption = mandatory
restrict anonymous = 1

[usb]
path = /mnt/usb
valid users = alice
read only = no
```

Neither setup was tried with a real server. Add a firewall in both cases.

## What stays out of the results

Names of shares, users, hosts and files, passwords, paths and every other text of the input. Names of settings come from the crate's own tables, so an unknown setting is not named. `Policy` prints only the program and counts. The internal types for values have no `Debug`.

A finding still tells where a server is open. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: open to everybody in reach, or not judged completely. Medium: a protection is missing, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

### Text and names

| Code | Severity | When |
|---|---|---|
| `SMB-UTF16`, `SMB-NUL-BYTE` | High | text not judged; line with a NUL byte |
| `SMB-EMPTY`, `SMB-NO-SHARES` | Low, Info | no settings (the defaults are judged all the same); no share |
| `SMB-BYTE-ORDER-MARK`, `SMB-MISLEADING-CHAR` | Medium | UTF-8 byte order mark; control, invisible or text direction characters |
| `SMB-CARRIAGE-RETURN` | Low | Windows line ends |
| `SMB-LINE-UNCLEAR` | Medium | neither a section nor `name = value` |
| `SMB-LINE-JOINED` | Medium | a line that ends with `\` swallows a setting, a section or a comment; or the `\` joins nothing |
| `SMB-SECTION-UNCLEAR` | High | header without `]`, without a name or with text behind it. ksmbd: blanks inside the brackets at the ends, `[globals]`. Samba stops reading at a header without `]` |
| `SMB-SECTION-REPEATED` | Low; Info for ksmbd | the same section again |
| `SMB-BEFORE-SECTION` | Medium | settings before the first header |
| `SMB-COMMENT-IN-VALUE` | Medium | Samba: ` #` or ` ;` in a value. Not checked for commands |
| `SMB-NAME-UNKNOWN` | Medium | in no table of this crate. A typing error, or newer than Samba 4.25 or ksmbd-tools 3.5.7 |
| `SMB-NAME-SPELLING` | Medium | ksmbd: other blanks than in the manual page. Judged as missing |
| `SMB-NAME-OF-SAMBA` | Medium; Info for settings that this crate does not judge | ksmbd: setting of Samba |
| `SMB-NAME-REMOVED` | Medium; Info if the version still has it | 26 old names of Samba. Never judged |
| `SMB-NAME-TOO-NEW` | Medium | the stated version does not have it. Judged as missing |
| `SMB-NAME-NOT-EVERYWHERE` | Info | no version stated. Judged as if it works |
| `SMB-MODULE-OPTION`, `SMB-MODULES` | Info | names with a colon; `vfs objects`. Not judged |
| `SMB-VALUE-UNCLEAR` | Medium | not a documented value, or one in quotes. Judged as the weaker one. Samba also takes `on` and `off`, and fixed words without their blanks; they are reported all the same |
| `SMB-REPEATED` | Low | another value for the same setting |
| `SMB-READ-WRITE-CONFLICT` | Medium | `read only` and `writable` disagree |
| `SMB-WRONG-SECTION` | Medium | global setting in a share; `smb3 encryption` in a share of ksmbd up to 3.5.7 |
| `SMB-GLOBAL-LATE` | Medium | Samba: a share begins before a default in `[global]` that it does not set itself. Once with the number of shares |
| `SMB-NO-EFFECT` | Low | `bind interfaces only` without `interfaces`; `wide links` with unix extensions |
| `SMB-NOT-SEEN` | High | `include`, `config file`, `copy`, `config backend = registry`, `registry shares` |
| `SMB-INCLUDE-BY-CLIENT` | Medium | the path has a substitution that the client chooses, for example `%m` |
| `SMB-TOO-MANY-SHARES` | High | more than 64 |
| `SMB-SHARE-OFF` | Info | `available = no` or `-valid = no` |

### Server

| Code | Severity | When |
|---|---|---|
| `SMB-SMB1`, `SMB-SMB1-DEFAULT` | High | lowest protocol is NT1 or older; not set and the version is older than 4.11 or not stated |
| `SMB-SMB1-ONLY` | High | highest protocol is NT1 or older, or not set before 4.0 |
| `SMB-NO-SMB3`, `SMB-PROTOCOL-RANGE` | Medium | highest protocol is SMB2; lowest above highest |
| `SMB-CLIENT-SMB1` | Low; Info by default | `client min protocol` |
| `SMB-NTLMV1`, `SMB-NTLMV1-DEFAULT` | Medium | `ntlm auth`; not set and older than 4.5 or not stated |
| `SMB-LANMAN`, `SMB-RAW-NTLMV2` | Medium, Low | `lanman auth`, `raw NTLMv2 auth` |
| `SMB-NULL-PASSWORDS`, `SMB-PLAIN-PASSWORDS` | High | `null passwords = yes`; `encrypt passwords = no` |
| `SMB-CLIENT-LOGIN` | Medium | weak `client ... auth` settings |
| `SMB-SIGNING` | Low | not `mandatory`, and encryption is not required for the whole server |
| `SMB-ENCRYPTION` | Low | shares without required encryption, once with their number |
| `SMB-ENCRYPTION-CONFLICT` | Medium | required in a share, off in `[global]` |
| `SMB-ANONYMOUS` | Info | `restrict anonymous` is not 1 or 2 |
| `SMB-USER-SHARES` | Medium; High with guests or paths of others | `usershare max shares` above 0 |
| `SMB-DOMAIN-CONTROLLER`, `SMB-DOMAIN-MEMBER` | Medium, Info | `server role`, `domain logons`; `security` |
| `SMB-SECURITY-OLD` | Medium | `security = share` or `server`. Guests are assumed to get in |
| `SMB-GUEST-SILENT` | Medium | `map to guest = Bad Password` |
| `SMB-PASSWORD-FILE-OLD`, `SMB-PASSWORD-FILE-PLACE` | Low, High | `passdb backend = smbpasswd`; password file below `/tmp`, `/var/tmp`, `/dev/shm` |
| `SMB-LDAP-PLAIN` | Medium; Low for this machine | `ldap://` and `ldap ssl` is not `start tls` |
| `SMB-SECRETS-LOGGED` | Medium | `passwd chat debug`, `debug encryption` |
| `SMB-LINKS-ALLOWED` | Low | Samba: `allow insecure wide links` |

### Who can connect

| Code | Severity | When |
|---|---|---|
| `SMB-EVERYWHERE` | High if the policy names an outside, else Medium | no working limit to interfaces |
| `SMB-OUTSIDE`, `SMB-INTERFACE-UNKNOWN` | High, Medium | an entry of `interfaces` is outside; is in neither list |
| `SMB-BIND-MISSING`, `SMB-BIND-IGNORED` | Low, Medium | `interfaces` without `bind interfaces only`; ksmbd-tools before 3.5.4 or not stated |
| `SMB-LOOPBACK-MISSING` | Info | Samba: no `lo` or 127.0.0.1 |
| `SMB-PORT`, `SMB-QUIC` | Info, Low | other port than usual; `quic` in `server smb transports` |
| `SMB-NETBIOS`, `SMB-WINS` | Info, Low | `disable netbios` is not `yes`; `wins support = yes` |
| `SMB-HOSTS-WIDE` | Medium | `ALL`, `FAIL`, an address with `*` or `?` in its first part, or a network larger than /8 (IPv4) or /16 (IPv6) in `hosts allow` |
| `SMB-HOSTS-BY-NAME` | Low | host names, domains, netgroups |
| `SMB-HOSTS-DENY-ONLY` | Low | only some hosts are refused |
| `SMB-HOSTS-UNCLEAR` | Medium | both lists, and `hosts deny` is not `ALL` |
| `SMB-HOSTS-IPV4-ONLY` | Medium | `hosts deny = 0.0.0.0/0`. It does not fit IPv6 |
| `SMB-HOSTS-TWICE` | Info | `hosts allow` in a share next to one in `[global]`. A client has to pass both |

The first three are one step lower if `hosts allow` or `hosts deny` in `[global]` is a real limit, and at most Low with `with_firewall`.

### Shares

| Code | Severity | When |
|---|---|---|
| `SMB-GUEST-WRITE`, `SMB-GUEST-READ` | High, Medium | `guest ok` or `guest only` |
| `SMB-GUEST-HOMES`, `SMB-GUEST-PRINT` | High, Low | the same for `[homes]`; for printers |
| `SMB-GUEST-UNMAPPED` | the same as with mapping: High if writable or `[homes]`, Low for printers, else Medium | Samba: `guest ok` or `guest only` without `map to guest`. Only unknown names stay out. A client without a name gets in |
| `SMB-GUEST-RESTRICTED` | Medium if writable, else Low | Samba: `guest ok`, and `valid users` does not have the guest account or one of its usual groups |
| `SMB-GUEST-ROOT` | High | the guest account is root |
| `SMB-ANY-USER` | Info | no `valid users`, once with the number of shares |
| `SMB-USERS-UNLIMITED` | Medium | Samba: `%U`, `%u`, `%G` or `%g` in `valid users` |
| `SMB-HOMES-OPEN` | Low | `[homes]` without `valid users` |
| `SMB-FORCE-ROOT` | Medium; High with guests; Low for the group | `force user`, `force group` |
| `SMB-ADMIN-USERS` | Medium; High with guests | `admin users` |
| `SMB-PATH-SYSTEM` | High | `/`, a path with `..`, or below `/etc`, `/dev`, `/proc`, `/sys`, `/root`, `/boot`, `/overlay`, `/rom` |
| `SMB-PATH-SYSTEM` | Medium | below `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/run`, `/var/lib`, `/var/log`, `/var/run`, `/var/etc`, `/var/cache`; exactly `/var`, `/home`, `/tmp`, `/opt`. Not for printers |
| `SMB-PATH-UNCLEAR`, `SMB-PATH-MISSING` | Medium, Low | does not begin with `/` or begins with a substitution; no path |
| `SMB-PATH-BY-CLIENT` | Low | a part of the path comes from the client, for example `%U` or `%m` |
| `SMB-LINKS-OUTSIDE` | High if writable, else Medium | Samba: `wide links` in effect. ksmbd: `follow symlinks` with `allow insecure wide links`, always Medium, since it opens such files for reading only |
| `SMB-WORLD-WRITABLE`, `SMB-SET-ID` | Low, Medium | bit 002 in one of the four masks; setuid or setgid in `force create mode` |

Findings about guests are one step lower if the hosts are limited for the share.

### Commands

| Code | Severity | When |
|---|---|---|
| `SMB-COMMAND` | Info | runs with the rights of the user or guest |
| `SMB-COMMAND-ROOT` | Medium | runs as root, or the manual does not say with which rights |
| `SMB-COMMAND-INPUT` | Medium; High as root | the command has a substitution whose text the client chooses, or gets a name from the client as an argument |
| `SMB-COMMAND-INPUT` | High; Medium from 4.22.10, 4.23.8 and 4.24.3 on | `check password script` with `%u`, `print command` with `%J` (CVE-2026-4408, CVE-2026-4480). Medium for `%J` with `printing = cups` or `iprint` in `[global]` |
| `SMB-COMMAND-REPLACEABLE` | High | a path below `/tmp`, `/var/tmp`, `/dev/shm`, in the share (`%P`, `%H`), or with `..` |
| `SMB-MAGIC-SCRIPT` | High if writable, else Medium | `magic script` |

What a command does is not judged. A path in it can also be a log file; have a look at the line.

## Limitations

- **A result without High or Medium findings does not mean that the server is safe.** It covers only the text you supplied and only what is listed above.
- The rules are taken from documentation, and some from reading source code of single versions (Samba 4.6, 4.10, 4.25; ksmbd-tools 3.4.7, 3.5.7). Neither program was tried.
- What a program does after a wrong line or value (stop reading, refuse the file, not start) is not worked out. The rest of the text is judged as if it counts.
- Router systems often generate the file from settings of their own. Audit the generated file.
- `copy` is not followed. The share is judged with its own lines only.
- `[global]` settings that Samba reads from the command line are not visible.
- Global settings in a share are reported only if this crate judges them.
- A setting without a value in a share (`valid users =`) removes the one from `[global]` in Samba.
- `invalid users`, `read list`, `username map` and `restrict anonymous` do not make another finding milder.
- Exceptions behind `EXCEPT` are not evaluated. Many small networks in `hosts allow` that together cover everything are not recognised.
- `interfaces` with wildcards is judged by the letters before the first wildcard. It can mean fewer interfaces than reported.
- An unlisted public IPv4 address counts as outside. Every other unlisted address, also each IPv6 address, is unknown.
- A command in a directory that a share makes writable is not recognised, unless it is written with `%P` or `%H`.
- Settings of domain controllers, winbind, Kerberos, TLS certificates, clustering and all module options are not judged. All names that are known and not judged are in `src/settings.rs`.
- **Not visible:** permissions of files, passwords, users, firewall, running services, the shares of users, whether the server uses this file.
- The version is used for defaults and for the two advisories above only. Compare it with the other advisories, for example with `embedded-sec-advisory-match`.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<48>` | about 1.9 KB (40 bytes each) |
| Other stack | about 5 KB: 1.1 KB for the settings of `[global]`, the same for one share and for the defaults that count for it, 0.8 KB for the list of shares |
| Flash | about 15 KB for the tables of names, plus code and messages |
| Time | two walks over the text, and one for each share; two for a share that begins before a default in `[global]` |

The text has to be in memory as a whole.

## Reused and new

No existing crate was found that judges `smb.conf` or `ksmbd.conf`. The crates found are clients, bindings and servers; see the specification. Everything here is new. Samba is under GPL-3.0, ksmbd-tools and the kernel under GPL-2.0: only facts were used, and no text or code was copied. The author read documentation only. The independent reviewer also read source code, to check the facts; `THIRD_PARTY_NOTICES.md` says which.

## Validation

NOT_RUN. See `docs/validation.md`.
