# embedded-sec-sshd-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the OpenSSH server configuration of your own embedded Linux device. Give it the text of `sshd_config`, or the output of `sshd -T`. It works out which values count, including repeated keywords, `Match` blocks and defaults of the OpenSSH version, and reports who can log in with what. Every finding has a stable code, a severity and, where there is one, a line number. It opens no files and no connections, and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

Dropbear, common on small devices, has no such file. It is configured on its command line, which this crate does not read.

## Before you change a configuration

A mistake here can lock you out of a device that has no other access.

1. Have another way in, such as a serial console, and keep a copy of the working file.
2. Make sure that a login with your key works before you switch passwords off. Before you add `AllowUsers` or `AllowGroups`, make sure that your own account is covered. If one of the lists exists, everybody else is refused.
3. Run `sshd -t` with the new file. Restart or reload the service only if it reports nothing. After many findings of severity High, sshd would not start again.
4. Keep your session open. Log in from a second one, and close the first only when that works. If you changed ports, addresses or the firewall, test exactly the new way.
5. Look at the result with `sshd -T`. For `Match` blocks, state a connection: `sshd -T -C user=alice,host=client.example,addr=192.0.2.7`.

`PasswordAuthentication no` alone does not switch passwords off where PAM is used. `KbdInteractiveAuthentication no` is needed as well, and up to OpenSSH 8.6 `ChallengeResponseAuthentication no`. If keyboard-interactive serves a one-time code, do not switch it off; use `AuthenticationMethods publickey,keyboard-interactive`. Do not set `UsePAM no` instead: many distributions use PAM for sessions and account checks.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_sshd_config_audit::{audit, FindingKind, Findings, Input, OpenSshVersion};

let text = b"PermitRootLogin prohibit-password
PasswordAuthentication no
UsePAM yes
X11Forwarding no
PermitRootLogin no

Match Address 192.0.2.0/24
    PermitRootLogin yes
";
let version = Some(OpenSshVersion::new(9, 9));
let findings: Findings<32> = audit(text, Input::File, version);
assert!(findings.contains(FindingKind::RootPassword));
```

`examples/audit_config.rs` prints the findings of this text. The first three, worked out by hand:

```text
[medium] SSHD-VALUE-IGNORED: line 5: PermitRootLogin: ignored, an earlier line has another value (see line 1)
[high] SSHD-ROOT-PASSWORD: line 8: some connections: root can log in with a password alone
[medium] SSHD-KBDINT-PASSWORD: a password alone is enough, through keyboard-interactive and PAM
```

## Which input

| | `Input::File` | `Input::Effective` |
|---|---|---|
| Text | `sshd_config` | output of `sshd -T`, run as root on the device |
| Missing keyword | upstream default, or unknown | unknown |
| `Include`d files | not visible, one finding each | already contained |
| `Match` blocks | each is compared with the global values | not visible, unless a connection was given with `-C` |

If you can, audit both. State the version (`ssh -V`) for a file. Without it, the defaults that depend on it are reported as unknown.

## API

- `audit::<N>(text, input, version)` returns up to `N` findings.
- `Finding`: `severity`, `kind`, `scope`, `line`, `related` (another line, for example the one whose value counts), `count`. `FindingKind::code` is the stable code, `FindingKind::keyword` the keyword for the kinds that name one.
- `Scope::SomeConnections` marks findings about a `Match` block. The crate does not say how many connections that are: `Match User *` covers all.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

User names, addresses, paths and comments do not appear in findings, `Debug` or `Display`. Findings do tell which keywords are weak, on which line. Keep them private until that is fixed.

## Findings

The severities are this crate's own. High: login with too little proof, sshd does not start or lets nobody in, or the input was not evaluated. Medium: clearly weaker than necessary, not effective as written, or unknown. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

"Alone" takes `AuthenticationMethods` into account. A password that is only accepted together with a key is not "alone".

### Text

| Code | Severity | When |
|---|---|---|
| `SSHD-UTF16` | High | UTF-16 byte order mark; nothing was evaluated |
| `SSHD-BYTE-ORDER-MARK` | High | UTF-8 byte order mark; sshd takes it as part of the first line |
| `SSHD-NUL-BYTE` | High | NUL byte. sshd joins that line and the next one, so nothing was evaluated |
| `SSHD-MISLEADING-CHAR` | Medium | control character, line separator or text direction character, also in comments |
| `SSHD-LINE-IGNORED` | Medium | sshd skips the line without a message |
| `SSHD-KEYWORD-UNKNOWN` | Medium; Low in the output of `sshd -T` | not a keyword of OpenSSH 10.6; sshd refuses to start, unless the distribution added it. Not evaluated |
| `SSHD-KEYWORD-TOO-NEW` | High | the stated version does not know it yet |
| `SSHD-KEYWORD-IGNORED` | Info, once | sshd accepts and ignores it |
| `SSHD-QUOTE-OPEN`, `SSHD-ARGUMENT-MISSING`, `SSHD-ARGUMENT-EXTRA`, `SSHD-VALUE-INVALID` | High | sshd refuses to start |
| `SSHD-VALUE-UNCLEAR` | Low | not judged: host name as address, service name as port, time with decimals |
| `SSHD-VALUE-IGNORED` | Medium; Low if the ignored value is weaker | an earlier line has another value and counts |

### `Match`, `Include`, defaults

| Code | Severity | When |
|---|---|---|
| `SSHD-MATCH-INVALID` | High | no, unknown or incomplete conditions; sshd refuses to start |
| `SSHD-NOT-IN-MATCH` | High; Medium under `Match version` | keyword is only allowed globally. Not evaluated |
| `SSHD-MATCH-ALL-OVERRIDES` | Low | a value under `Match all` replaces the global one |
| `SSHD-MATCH-LOOSENS` | Low | a value in a block is weaker than the global one, or a list replaces the global one, and no other finding says so |
| `SSHD-INCLUDE` | Medium before other judged keywords and inside `Match`, else Low | the files are not evaluated. Their values win over those below, and their `Match` blocks over all |
| `SSHD-WRONG-INPUT` | High, once | `Match` or `Include` in a text given as output of `sshd -T` |
| `SSHD-ONE-CONNECTION` | Info | always for the output of `sshd -T` |
| `SSHD-VALUE-UNKNOWN` | Medium | `PermitRootLogin`, `PasswordAuthentication` or `KbdInteractiveAuthentication` is missing, and its value matters and is unknown |
| `SSHD-DEFAULTS-ASSUMED` | Info, count | judged keywords that are missing from a file; upstream defaults are assumed |
| `SSHD-NOT-PRINTED` | Low, count | the same for the output of `sshd -T`; nothing is assumed |
| `SSHD-VERSION-UNCHECKED` | Low | the stated version is not between 6.0 and 10.6 |

### Logins

| Code | Severity | When |
|---|---|---|
| `SSHD-PASSWORD` | Medium | a password alone is enough |
| `SSHD-KBDINT-PASSWORD` | Medium | the same through keyboard-interactive and PAM, although `PasswordAuthentication` is off |
| `SSHD-KBDINT-UNCLEAR` | Medium | the same if `UsePAM` is on, which is unknown |
| `SSHD-KBDINT-OLD-NAME` | Medium; Low without a stated version | keyboard-interactive is switched off in a way that has no effect in OpenSSH 8.6 and older |
| `SSHD-PASSWORD-SECOND` | Info | passwords only together with another method |
| `SSHD-ROOT-PASSWORD` | High | root can log in with a password alone. In 7.0 also with `prohibit-password`, which had no effect there; up to 6.9 with `without-password`, through keyboard-interactive or an empty password |
| `SSHD-ROOT-LOGIN` | Medium | `PermitRootLogin yes`, but it is not certain that a password alone is enough |
| `SSHD-ROOT-OLD-VERSION` | Low | `without-password`, version unknown. Up to 6.9 this still allowed keyboard-interactive, in 7.0 every kind of password |
| `SSHD-EMPTY-PASSWORDS` | High; Low if no password alone is enough | `PermitEmptyPasswords yes` |
| `SSHD-HOSTBASED` | Medium; Low if another method is needed as well | `HostbasedAuthentication yes` |
| `SSHD-RHOSTS` | Medium (`no`) or Low (`shosts-only`); Info if host-based login is off | `IgnoreRhosts` |
| `SSHD-PUBKEY-OFF` | Low | `PubkeyAuthentication no` |
| `SSHD-NO-LOGIN` | High; Low in a `Match` block | no usable method, `MaxAuthTries 0`, or `*` in `DenyUsers` or `DenyGroups` |
| `SSHD-OTHER-SOURCE` | Info | GSSAPI, a command for keys or principals, or a certificate authority. Not evaluated |
| `SSHD-NO-LOGIN-LIST` | Info | neither `AllowUsers` nor `AllowGroups` |
| `SSHD-LOGIN-LIST-OPEN` | Low | a pattern in one of them matches every name |
| `SSHD-PATTERN-NEGATED`, `SSHD-PATTERN-COMMA` | Medium | `!name` and `a,b` do not work in these four lists |
| `SSHD-STRICT-MODES-OFF` | Medium | `StrictModes no` |
| `SSHD-USER-ENVIRONMENT` | Medium; Low for a list without wildcards and `LD_` names | `PermitUserEnvironment` |
| `SSHD-KEYS-FILE-SHARED` | Low | an `AuthorizedKeysFile` outside of home directories without `%u`, `%U` or `%h` |
| `SSHD-KEYS-FILE-NONE` | Low | `AuthorizedKeysFile none` |

### Server and algorithms

| Code | Severity | When |
|---|---|---|
| `SSHD-FORWARDING` | Info, count | TCP, stream or agent forwarding is on. `DisableForwarding` misses the agent up to 9.9 |
| `SSHD-GATEWAY-PORTS` | Medium; Low for `clientspecified` | forwarded ports can be open to the network |
| `SSHD-X11` | Low | not if `DisableForwarding` is on and the stated version is 10.0 or later |
| `SSHD-TUNNEL` | Medium | the same from 10.4 on |
| `SSHD-MANY-TRIES` | Low | `MaxAuthTries` above 6 |
| `SSHD-GRACE-UNLIMITED`, `SSHD-GRACE-LONG` | Medium, Low | `LoginGraceTime` 0, or above 120 seconds |
| `SSHD-LOG-QUIET`, `SSHD-LOG-DEBUG` | Medium, Low | `LogLevel` below `INFO`, or a debug level |
| `SSHD-LISTENS-EVERYWHERE` | Info | no `ListenAddress`, or one for all addresses |
| `SSHD-PORT-IGNORED` | Low | every `ListenAddress` has its own port |
| `SSHD-PROTOCOL-1` | High | `Protocol` allows 1, and the version is older than 7.4 or not stated |
| `SSHD-ALGORITHM-WEAK`, `SSHD-ALGORITHM-LEGACY` | Medium, Low; count | names in a list. Ratings in `docs/design.md` |
| `SSHD-ALGORITHM-UNKNOWN` | Medium; Low in the output of `sshd -T`; count | sshd refuses to start with a name that its version does not have |
| `SSHD-ALGORITHM-LIST` | High | a form that sshd or the stated version does not accept |
| `SSHD-ALGORITHM-GAP` | Low | an empty entry. sshd does not check the names after it |
| `SSHD-DEFAULT-WEAK` | Medium or Low | the default of the stated version has weak or legacy names |
| `SSHD-ALGORITHM-DEFAULTS` | Low, count | lists that are missing or build on the default, version not stated |

Do not shorten algorithm lists without knowing your clients. A list that no client supports locks everybody out. An update of OpenSSH is often the better way.

Typical configurations:

| Configuration | Findings |
|---|---|
| Keys only, `AllowGroups`, no forwarding, version 9.9 | 2 Info |
| The same without a version | 2 Low, 2 Info |
| File in the style of a distribution (`Include`, X11, PAM), 9.2 | 2 Medium, 1 Low, 4 Info |
| `PasswordAuthentication no`, `UsePAM yes`, `PermitRootLogin yes`, 9.9 | 1 High, 1 Medium, 4 Info |
| Output of `sshd -T` for keys only | 2 Info |

## Resource use (estimates, not measurements)

About 5 KB of stack and 24 bytes per finding, more if the compiler copies the result. No heap, no recursion. The text is read twice. Work is linear in its length, with a fixed amount per line and per `Match` block.

## Limitations

**It judges the text, not the server.** Not visible to it:

- the content of `Include`d files;
- options on the command line of sshd (`-o`, `-p`, `-f`), which win over the file, and socket activation;
- PAM. "Accepts passwords" means that PAM may ask for one;
- keys, `authorized_keys`, passwords, file permissions, the firewall, and vulnerabilities of the version;
- changed defaults and keywords of a distribution.

**`Match` blocks:**

- Each block is judged alone against the global values. If two blocks match the same connection, the first value counts, and a combination of both may allow more than each alone.
- Who is covered by a block is not evaluated. User names, address lists and ports in the conditions are not validated.
- Values under `Match version` count as a block for some connections, and global keywords there are not evaluated.
- Lists of files, algorithms and methods are not compared with the global ones as a whole. Only what the block's own line says is judged.

**The rules of OpenSSH 10.6 are used for every version:**

- Up to 8.6, single quotes and escapes had no meaning, and `#` started a comment anywhere.
- Older versions allowed fewer keywords in `Match`, for example no `LogLevel` up to 7.3.
- `SSHD-KEYWORD-TOO-NEW` knows only the judged keywords and `Include`. For other keywords and for newer values of old keywords (`prohibit-password` before 7.0, `shosts-only`) it says nothing.
- `AuthorizedKeysCommand none # comment` is reported as invalid. Up to 8.6 it was accepted.
- In 7.0 `prohibit-password` did not keep passwords away from root. Without a stated version this is said for the older spelling only.

**Not judged:**

- `PermitOpen`, `PermitListen`, `ForceCommand`, `ChrootDirectory`, `X11UseLocalhost`, `RequiredRSASize`, `MaxStartups`, `PerSourcePenalties`, `ClientAliveInterval`, `RekeyLimit`, `AcceptEnv`, `Subsystem`, `HostKey` and the other keywords of sshd_config(5). For these only a missing argument and open quotation marks are noticed, not wrong or repeated values.
- `AllowUsers`, `DenyUsers`, `AllowGroups` and `DenyGroups` together. Root may be excluded by them, and `PermitRootLogin yes` is reported nevertheless. A name that exists nowhere is not noticed.
- **Whether the version has a known algorithm.** Newer versions have dropped some, for example `arcfour`, and refuse to start with them. `sshd -t` shows it.
- Whether a listed algorithm can be used at all, such as `ssh-rsa` without an RSA key, or a MAC if all ciphers bring their own.
- Whether a host-based or GSSAPI login can work.
- Some mistakes with which sshd does not start or lets nobody in: `AuthorizedKeysCommand` or `AuthorizedPrincipalsCommand` without the keyword for its user, an invalid address after `@` in `AllowUsers` or `DenyUsers`, `RefuseConnection yes`. `sshd -t` shows all of them except the last.

**Repeated keywords:** algorithm lists, files and commands are not compared, so a second identical line gives `SSHD-VALUE-IGNORED` as well. `KbdInteractiveAuthentication` and `ChallengeResponseAuthentication` in one file are evaluated together, but the one that has no effect gives no finding of its own.

UTF-16 without a byte order mark gives `SSHD-NUL-BYTE`, not `SSHD-UTF16`.

## Reused crates vs. new code

No runtime dependencies. `sshd-config` parses the file and the output of `sshd -T` and follows `Include`, but needs `std`, does not judge and keeps all values. `sshdlint` and `verifconf` are tools for the desktop. See `../../specifications/sshd-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the OpenSSH project.
