# embedded-sec-lighttpd-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of the lighttpd web server on your own device or in your own firmware image. You supply the text of `lighttpd.conf` and of the files it includes. You get findings with a stable code, a severity, an option name and a line number. The crate opens no files and no network connection.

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
use embedded_sec_lighttpd_config_audit::{audit, File, FindingKind, Policy, Version};

// `mod_auth` is missing in the list, so nobody is asked for a password.
let text = br#"
server.modules = ("mod_access", "mod_status")
auth.require = ("/status" => (
    "method" => "digest", "realm" => "device", "require" => "valid-user"))
status.status-url = "/status"
"#;
let policy = Policy::new(&[], &["192.168.1.1"]).with_version(Version::new(1, 4, 85));

// Room for 48 findings.
let findings = audit::<48>(&[File::new("/etc/lighttpd/lighttpd.conf", text)], &policy);

assert_eq!(findings.contains(FindingKind::ModuleMissing), Some(true));
assert_eq!(findings.contains(FindingKind::StatusOpen), Some(true));
```

`examples/audit.rs` audits `examples/lighttpd.conf`. Worked out by hand:

```text
[info] LTD-HTTP-REDIRECT: file 0, line 10: HTTP without TLS only leads to HTTPS
[info] LTD-AUTH-ATTEMPTS: file 0, line 33: auth.require: lighttpd does not limit the number of login attempts
```

## API

- `audit::<FINDINGS>(files, policy)`. The first file is the main one. The others are read where an `include` names them. File numbers in findings count from 0 in your slice, lines from 1.
- `File::new(name, text)`: `name` is the full path on the device. `include` statements find the text by it.
- `Policy::new(outside, inside)`: IP addresses of this machine. Outside is every network that you do not control, also a guest network. An address in neither list counts as outside if it is a public IPv4 address, otherwise as unknown, which is judged like outside. All addresses (`0.0.0.0`, `::`, the default) always count as outside.
- `with_version`: `lighttpd -v` prints it. Without it, the oldest version is assumed where a default changed.
- `with_firewall`: a firewall refuses the web server from outside, for IPv4 **and** IPv6. Test this from outside first. The severities are those for an inner network then.
- `with_all_files`: the texts include everything that `include` and `include_shell` read.
- `Findings::contains` answers `None` if findings were dropped and it cannot know. `highest_severity` includes dropped findings.

## Before you change a device

A mistake can lock you out of the web interface.

1. Keep a copy of the old files and a second way in, such as a serial console.
2. Check each new file with `lighttpd -tt -f <file>` before the restart. It loads the modules, but does not test what is protected.
3. **Load the module before you rely on its options.** lighttpd does not add `mod_auth` or `mod_access` because their options are used. Name them before modules that answer, such as `mod_status` and `mod_proxy`.
4. **Then try it.** Fetch each protected path without a password, over HTTP and HTTPS and by every address and host name. The answer has to be 401 or 403.
5. **In a condition, `=` replaces the whole outer list.** Use `+=` to add to it.
6. **Close HTTP or let it lead to HTTPS.** A block for port 443 opens a second socket. The first one stays. Name `mod_redirect` before `mod_auth`; otherwise the password is asked for, and sent, before the redirect. Name it before `mod_status`, `mod_proxy` and other modules that answer, too; otherwise they answer over HTTP.
7. **Strict-Transport-Security** makes browsers refuse HTTP and certificates that they do not trust for the given time. Many devices have a certificate that they signed themselves. Set the header only if HTTPS works without a warning, and begin with a short time.
8. **A higher lowest TLS version** locks out old clients, also other devices that use the interface. Try them first.
9. **`server.username`** needs read access to the files, and write access to the directory of the logs and, for WebDAV, to the shared directory. lighttpd 1.4.85 reads the certificates before it gives up its rights, but opens the error log afterwards.
10. **`url.access-deny = ("")` with `$HTTP["remoteip"] != …`** refuses everybody else, but not where `url.access-allow` has entries, also from another condition. Behind a proxy, the address is that of the proxy.

## What stays out of the results

Names, addresses, paths, realms, passwords and every other text of the input. Option names come from the crate's own table, so an unknown option is not named. `File` and `Policy` print only counts. The internal types for values have no `Debug`.

A finding still tells where a device is open. Keep findings private until this is repaired.

## Findings

The severities are this crate's own. High: open to everybody in reach, or not judged completely. Medium: a protection is missing, or the text does not mean what it seems to say. Low: could be better, or a detail is unclear. Info: worth knowing.

"Low inside" means: at most Low if only the inner network can reach it, by the policy or a firewall. What only programs on the device can reach gives no finding there.

### Text and options

| Code | Severity | When |
|---|---|---|
| `LTD-NO-FILE`, `LTD-UTF16` | High | no text; UTF-16 text, not judged |
| `LTD-NUL-BYTE`, `LTD-QUOTE-OPEN` | High | the rest of this text is not judged |
| `LTD-SYNTAX`, `LTD-BLOCK-OPEN` | High | the statement is not judged, the next lines are; braces do not match. Reported once with the number of places |
| `LTD-LIMIT` | High | more than 63 conditions, 192 settings of judged options, 16 blocks or 8 includes inside each other, 64 includes, 64 texts, or 64 rules in a list of passwords |
| `LTD-FILE-EMPTY` | Low | no statements. The defaults are judged all the same |
| `LTD-BYTE-ORDER-MARK`, `LTD-MISLEADING-CHAR` | Medium | UTF-8 byte order mark; control, invisible or text direction characters |
| `LTD-OPTION-UNKNOWN` | Medium | not an option of 1.4.85, or a misspelled one. lighttpd only warns |
| `LTD-OPTION-REMOVED` | Medium for `mod_evasive`, `mod_secdownload`, `mod_trigger_b4_dl` and for every removed module in `server.modules`; else Low | gone since 1.4.64 or 1.4.68 |
| `LTD-OPTION-VERSION` | Medium; Info without a version | the option is newer than the version, which ignores it; `=^` and `=$` before 1.4.65 |
| `LTD-OPTION-REPEATED` | Medium | `=` for an option that this place has already. Known only for judged options |
| `LTD-OPTION-SCOPE` | Medium | server option in a condition, or socket option outside of `$SERVER["socket"] == …` |
| `LTD-VALUE-MALFORMED` | Medium | wrong form, such as a string instead of a list |
| `LTD-VALUE-VARIABLE` | Medium; Low for paths | variable or joined strings |
| `LTD-CONDITION` | Medium | unknown field, or a variable. Protections inside are not trusted |
| `LTD-INCLUDE` | High; Info with `with_all_files` | no text fits the `include` |
| `LTD-INCLUDE-SHELL` | High; Low with `with_all_files` | `include_shell` |
| `LTD-FILE-NOT-INCLUDED` | Medium | a text that no `include` names. It is judged all the same, so its protections count. Leave it out if lighttpd does not read it |
| `LTD-VERSION-OLD` | Low | before 1.4.45 |

### Modules

| Code | Severity | When |
|---|---|---|
| `LTD-MODULE-MISSING` | High for `mod_auth`, `mod_access` and TLS; Medium for `mod_authn_*`, `mod_cgi`, `mod_fastcgi`, `mod_scgi`, `mod_setenv`; else Low | option without its module |
| `LTD-MODULE-ORDER` | High | `mod_status`, `mod_proxy`, `mod_ajp13`, `mod_wstunnel`, `mod_magnet`, or `mod_fastcgi` and `mod_scgi` with `check-local` off, before `mod_auth` or `mod_access` |
| `LTD-MODULE-UNKNOWN` | Low | not a module of 1.4.85 or an earlier release |
| `LTD-TLS-MODULE` | Low | TLS options, but no TLS module. lighttpd adds `mod_openssl` with a warning; a later release will not |

### Sockets and TLS

| Code | Severity | When |
|---|---|---|
| `LTD-LISTEN-OUTSIDE`, `LTD-ADDRESS-UNKNOWN` | Low, Medium | not with a firewall |
| `LTD-SOCKET-CONDITION` | Medium | `$SERVER["socket"]` with another operator than `==` |
| `LTD-SOCKET-ACTIVATION` | Low | `server.systemd-socket-activation`. The sockets of the text are judged |
| `LTD-HTTP-PLAIN` | Medium; Low inside | socket without TLS |
| `LTD-HTTP-REDIRECT` | Info | the same, but every request leads to `https://`, and no module before `mod_redirect` answers. See Limitations |
| `LTD-TLS-UNCLEAR` | Medium | block without its own `ssl.engine` before 1.4.65, or a value that was not judged |
| `LTD-TLS-CERT` | Medium | TLS socket without `ssl.pemfile`, or a socket block with other `ssl.*` options than `ssl.engine` that has only the outer `ssl.pemfile`: lighttpd does not start |
| `LTD-TLS-OLD` | High | SSL 3, TLS 1.0 or 1.1 by `MinProtocol`, `MaxProtocol`, `Protocol` or `ssl.use-sslv2`, `-sslv3` |
| `LTD-TLS-MINIMUM` | Medium | not set before 1.4.56, or not readable |
| `LTD-TLS-PROTOCOL-LIST` | Low | `Protocol` without `MinProtocol` |
| `LTD-TLS-CIPHERS` | High; Medium if only 3DES | RC4, RC2, DES, MD5, `LOW`, `MEDIUM`, `ALL`; in `ssl.cipher-list` also ciphers without encryption, without a certificate or for export, such as `eNULL`, `aNULL`, `EXP`. lighttpd takes these out of `CipherString` only |
| `LTD-TLS-OPTIONS` | Medium | compression, unsafe renegotiation, security level 0 |
| `LTD-TLS-REPLACED` | Medium | `ssl-conf-cmd` in a block lacks the version or ciphers of the outer one |
| `LTD-CLIENT-CERT-OPTIONAL` | Medium | `ssl.verifyclient.enforce` off |
| `LTD-HSTS-MISSING` | High; Medium if a program or proxy could set it; Low inside | TLS socket without the header |
| `LTD-HSTS-SHORT` | Medium; High without a usable `max-age` | less than 365 days |
| `LTD-HSTS-LOST` | Medium | a list of headers in a later condition lacks it |

### Logins and refused paths

| Code | Severity | When |
|---|---|---|
| `LTD-AUTH-NONE` | Info | no `auth.require`. The application may ask itself |
| `LTD-AUTH-REMOVED` | High; Low inside | empty list in a condition |
| `LTD-AUTH-REPLACED` | Medium | list in a condition lacks a path of the outer one |
| `LTD-AUTH-CONDITIONAL` | Low | rules in a condition, once with the number |
| `LTD-CLIENT-CHOSEN` | Medium | rules or refused paths in a condition on host, header, query or method; also on the scheme if every client is trusted as a proxy |
| `LTD-AUTH-ORDER` | Medium | a shorter path stands before |
| `LTD-AUTH-INCOMPLETE` | Medium | `method`, `realm` or `require` missing, unknown field or method. Letter case counts |
| `LTD-AUTH-BACKEND` | Medium | no `auth.backend` anywhere |
| `LTD-BASIC-PLAIN`, `LTD-BASIC-BEFORE-REDIRECT` | High; Medium inside | `basic` on a socket without TLS; the redirect comes too late |
| `LTD-DIGEST-MD5` | Low | `digest` without `algorithm`, or with MD5 in it |
| `LTD-AUTH-EXTERN`, `LTD-AUTH-ATTEMPTS` | Info | `extern`; any rule. Limit attempts with other means, such as a log watcher |
| `LTD-PASSWORDS-PLAIN` | Medium | backend `plain` |
| `LTD-LDAP-PLAIN`, `LTD-LDAP-EMPTY-PASSWORD` | Medium, High | server elsewhere without `ldaps://` or `starttls`; `allow-empty-pw` |
| `LTD-SECRET-IN-TEXT` | Medium | `auth.backend.ldap.bind-pw`, `nonce_secret` |
| `LTD-ACCESS-NONE` | Low | neither `url.access-deny` nor `url.access-allow` |
| `LTD-ACCESS-REPLACED`, `LTD-ACCESS-ALLOW` | Medium | list in a condition lacks an ending of the outer one; both options in one place |
| `LTD-FORWARD-ALL` | High if conditions compare the address, else Medium | `extforward.forwarder` trusts `all`, or a network such as `0.0.0.0/0` |

### What is served

"Low guarded" means: at most Low behind a password rule for this path, a limit to addresses, or a client certificate that every socket demands.

| Code | Severity | When |
|---|---|---|
| `LTD-STATUS-OPEN` | Medium; Low inside; none if guarded | `status.*-url` |
| `LTD-WEBDAV-WRITE` | High; Low inside or guarded | WebDAV without `webdav.is-readonly` |
| `LTD-WEBDAV-READ` | Low; none if guarded | read-only WebDAV |
| `LTD-UPLOAD-RUNS` | High; Medium inside or guarded. One step lower if it is not certain that the programs count for the whole share | writable WebDAV where CGI, FastCGI, SCGI or SSI goes by the name of a file, also in another condition that can apply to the same file |
| `LTD-DIR-LISTING` | Medium; Low inside, guarded, or in a condition for a part of the requests | `dir-listing.activate` or `server.dir-listing` is on. A socket block, a condition on the scheme and one that fits every path or host count as everything |
| `LTD-CGI-ALL` | High; Low for a limited URL, inside or guarded | `cgi.assign` with `""` |
| `LTD-CGI`, `LTD-SSI-EXEC` | Info, Low | programs by file ending; `ssi.extension` without `ssi.exec = "disable"` |
| `LTD-PROGRAM-REPLACEABLE` | High | program below `/tmp`, `/var/tmp`, `/dev/shm`, or a path with `..` |
| `LTD-CHECK-LOCAL` | Medium | `check-local` off for a file ending: the backend has to refuse names that do not exist |
| `LTD-BACKEND-OPEN` | High; Medium for an inside address | host with `bin-path` that is not this machine only |
| `LTD-BACKEND-REMOTE` | Medium | backend elsewhere. lighttpd speaks to it without TLS |
| `LTD-BACKEND-SOCKET` | Medium | Unix socket below `/tmp` and similar |
| `LTD-SENDFILE` | Low | `x-sendfile` without a directory |
| `LTD-USERDIR` | Medium, High for `""`; Low inside or guarded | `userdir.path` |
| `LTD-ROOT-BROAD` | High for `/`, `/etc`, `/root`, `/proc`, `/sys`, `/dev`; Medium for `/var`, `/usr`, `/home` and similar themselves, and for a path with `..` | `server.document-root`, targets of `alias.url` |
| `LTD-ROOT-WRITABLE` | Medium | the same below `/tmp` and similar |
| `LTD-ALIAS-SLASH` | High | before 1.4.50 or without a version |
| `LTD-SECRET-SERVED` | High; Medium for logs | certificate file, key, password file, WebDAV database or log below a served directory |
| `LTD-SYMLINKS` | Info | default |

### The server itself

| Code | Severity | When |
|---|---|---|
| `LTD-RUNS-AS-ROOT` | Medium | no `server.username`. Fine if another program starts lighttpd without root rights |
| `LTD-VERSION-SHOWN` | Low | default |
| `LTD-PARSING-RELAXED` | Medium | `header-strict`, `host-strict`, `url-ctrls-reject` or `url-path-dotseg-remove` off, `method-get-body` on |
| `LTD-URL-NOT-NORMALIZED` | Medium | switched off, or before 1.4.54 if paths are compared somewhere |
| `LTD-REQUEST-SIZE` | Low | default |
| `LTD-DEBUG-LOG` | Medium for headers, else Low | `debug.log-request-header`, `-on-error`, `debug.log-response-header`, `debug.log-request-handling` |
| `LTD-CORE-FILES` | Low | `server.core-files` is on |

## How conditions are judged

- Every list and switch is judged where it stands, with what it takes over from outside. One protected condition never makes another one count as protected.
- A service counts as guarded only if the guard surely holds for its whole path: its own condition, `==`, `=^`, `^/path`, `^/path($|/)`, or a rule outside of all conditions, and if no later condition that could apply replaces it.
- `$HTTP["remoteip"]` counts as a limit for networks from /8 on (IPv6: /32, private ones /7), and not if every client may name its address.
- If `extforward.forwarder` trusts every client, the client can choose the scheme, too. No condition on `$HTTP["scheme"]` counts for a redirect or for passwords then. It still counts for Strict-Transport-Security, since a client that lies about the scheme loses only its own header.
- Two socket blocks for one address are one socket. The first one decides whether it uses TLS. The other options of both count, but those of a block after an `else` do not count as a protection.
- Programs matter for a WebDAV share unless their condition is surely for another path. A condition on the scheme, the method, a header or the client does not separate them, since a file can be written with one request and run with another. Another host name or socket separates them only if the share has a `server.document-root` of its own: a full path that no other host or socket has, neither a part of another one nor around it, and no `alias.url`, `userdir.*`, `evhost.*`, `simple-vhost.*` or `vhostdb.*` in the texts.
- Variables, joined strings and all other regular expressions are not evaluated.

## Limitations

- **A result without High or Medium findings does not mean that the device is safe.** It covers only the texts you supplied and only what is listed above.
- **The programs behind CGI, FastCGI, SCGI and proxies are not judged.** Most web interfaces check the password there.
- `LTD-HTTP-REDIRECT` needs a redirect for all paths and hosts. One with exceptions, such as for certificate renewal, or one in the application, gives `LTD-HTTP-PLAIN`.
- `LTD-AUTH-CONDITIONAL` also appears for a rule in a condition on a path, which can be right.
- `else if` in versions before 1.4.74, a second `=` for an option that is only known, not judged, and `=` in a condition that uses a variable are not reported.
- Whether two different conditions mean the same is not recognised. Letter case of paths is compared as written; on a file system that ignores it, use `server.force-lowercase-filenames`.
- Only the last value of a repeated option is judged together with others.
- `include` patterns with `[` or `{` are not followed. A name that begins with `./` or `../` depends on the directory lighttpd was started in and gives `LTD-INCLUDE`.
- `LTD-UPLOAD-RUNS` compares the paths of URLs. If the share and the programs reach one directory by different paths, for example with `alias.url`, or by a link in the file system, nothing is reported. If the condition of the programs is in doubt, the finding can be one too many, for example for host names whose directories the texts do not show.
- `fastcgi.server` and `scgi.server` with a key such as `"/app"` are not compared with the path of a WebDAV share. If the backend runs files by their path, look at this yourself.
- If every client is trusted as a proxy, `LTD-HTTP-PLAIN` also appears where all honest clients are led to HTTPS. Repair `LTD-FORWARD-ALL` first.
- A socket block after the `else` of another socket block always counts as not surely met, which can give a finding too many.
- `server.use-ipv6` with a value that cannot be read counts as off when two addresses are compared. `LTD-VALUE-VARIABLE` or `LTD-VALUE-MALFORMED` appears then.
- `LTD-DIR-LISTING` is Low in a condition that fits most requests but is not surely met by all, such as `!=` with one path.
- `extforward.headers = ()` in a condition can switch the forwarded scheme off there. This is not followed, so conditions on the scheme are trusted less than they could be.
- `LTD-TLS-CERT` in a socket block sees the judged options only, not for example `ssl.ca-file`, and not the second of two blocks for one address.
- `ssl.disable-client-renegotiation`, `Curves`, `DHParameters` and `Ciphersuites` are not judged. `HIGH` and `ALL:!RC4` can still include 3DES with OpenSSL before 1.1 and, in `ssl.cipher-list`, ciphers without a certificate. Add `!aNULL` there.
- LDAP certificates, `mod_magnet` scripts, rewrites, `simple-vhost.*`, `evhost.*`, `vhostdb.*`, `ajp13.*`, `wstunnel.*` and `sockproxy.*` are not judged. A rewrite can lead around a condition on the path.
- Releases before 1.4.45 were not studied. lighttpd 1.5 and 2 have another configuration.
- **Not visible:** command line, environment, file permissions, contents of certificates and password files, firewall, what a distribution changed, whether the running server uses this file.
- lighttpd has had vulnerabilities. Except for `LTD-ALIAS-SLASH`, the result says nothing about them. Compare the version with the advisories, for example with `embedded-sec-advisory-match`.

`embedded-sec-http-policy` judges the headers that a server really sends, `embedded-sec-tls-policy` real TLS connections, `embedded-sec-openwrt-config-audit` the server `uhttpd`. The severities agree, but this crate has no Critical: SSL 3 and RC4 are High here.

## Resource estimates

Estimates from the source for a 32-bit target, not measured.

| Resource | Estimate |
|---|---|
| Heap | none |
| `Findings<48>` | about 1.9 KB (40 bytes each) |
| Other stack | about 13 KB: 7 KB for 192 settings, 1.8 KB for 64 conditions, 1.4 KB for sockets, 1 KB for modules, 1 KB for open texts, the rest for blocks and calls. Too much for the default main task of many ESP32 projects; give it a task of its own |
| Flash | about 13 KB for names and messages and 4 KB for their tables, plus code |
| Time | linear in the length of the texts for the first pass; an included text is read again for each `include`. Lists of rules are compared entry by entry, up to 64 with 64 for each condition |

The texts have to be in memory as a whole.

## Reused and new

No existing crate was found that reads or judges `lighttpd.conf`. Everything here is new. lighttpd is under the BSD-3-Clause licence. Its source was read to learn the rules; no code and no text was copied. See `THIRD_PARTY_NOTICES.md` and `../../specifications/lighttpd-config-audit.md`.

## Validation

NOT_RUN. See `docs/validation.md`.
