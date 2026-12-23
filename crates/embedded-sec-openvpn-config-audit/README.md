# embedded-sec-openvpn-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of the OpenVPN server or client on your own gateway or device. Give it the text of the file. It reports where the tunnel or the device is less protected than it looks: a client that does not check its server, old ciphers and TLS versions, a management port without a password, programs that OpenVPN runs, keys in the file. Every finding has a stable code, a severity and, where there is one, a line number. It opens no files and no connections, and it never returns text from the file.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

The rules are those of OpenVPN 2.4 to 2.7, checked against the source of 2.4.12, 2.5.11, 2.6.24 and 2.7.10. OpenVPN 3 and OpenVPN Access Server differ. This project is not affiliated with OpenVPN.

## What to know about an OpenVPN configuration

- **A client must check that its peer is the server.** Client and server certificates usually come from the same CA. Without `remote-cert-tls server` or `verify-x509-name`, every client whose certificate is not limited to client use (extended key usage) can pose as the server. `ns-cert-type server` does not help: it also accepts certificates without any stated usage.
- **`remote-cert-tls client` in a client file is wrong.** It silences OpenVPN's warning. A usual server certificate is then refused, and any certificate of the CA for both uses is accepted.
- **Defaults depend on the version.** Without `cipher`, 2.4 can fall back to Blowfish. Without `tls-version-min`, 2.4 and 2.5 leave the TLS version to the library.
- **`setenv opt` hides mistakes.** `setenv opt --remote-cert-tls server` does nothing, because the dashes are not removed there. OpenVPN only logs a warning.
- **A server cannot switch on these checks.** `push "remote-cert-tls server"` has no effect.
- **From `verb 7` on, the keys of the data channel are in the log**, if OpenVPN was built with debug messages.

## Before you change a configuration

A mistake here can cut you off from the device. OpenVPN does not start at all after an unknown option or a wrong value.

1. Have another way to the device than this tunnel, and keep a copy of the working file.
2. Settle which side changes first. These need a change on **both** sides, or the tunnel stops: `tls-auth`, `tls-crypt`, `auth`, `cipher` without negotiation, `secret`, and compression.
3. Before you add `remote-cert-tls server`, look at the server certificate: `openssl x509 -in server.crt -noout -ext extendedKeyUsage,keyUsage`. It must have "TLS Web Server Authentication" and also a Key Usage. If one of them is missing, use `verify-x509-name vpn.example.net name` with the common name of the server certificate, or issue a new certificate first. Without the word `name` at the end, OpenVPN compares the whole subject.
4. Before you raise `tls-version-min` or remove a cipher, check the version of every peer. OpenVPN 2.3 and older do not negotiate the cipher.
5. `crl-verify` needs a CRL file that has not expired. When it expires, the server refuses all clients. Plan the renewal first. The file is read again while the server runs, so the account in `user` must be able to read it.
6. `user` and `group` need `persist-tun`, up to 2.6 also `persist-key`. Scripts run without root rights afterwards. Use an account of its own, and check that a restart of the connection works.
7. `auth-nocache` does not fit `daemon` with a password typed at the console: the next renewal of the keys fails.
8. Change one device, watch it reconnect, and wait for one renewal of the keys (an hour by default) before you change the others.

If a private key was in a file that others could read, replace the key and revoke its certificate. Removing it from the file is not enough.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_openvpn_config_audit::{audit, FindingKind, Findings, Version};

let text = b"client
dev tun
remote vpn.example.net 1194
ca ca.crt
cert client.crt
key client.key
remote-cert-tls client
cipher BF-CBC
management 0.0.0.0 7505
";
let findings: Findings<32> = audit(text, Some(Version::V2_6));
assert_eq!(findings.contains(FindingKind::WrongPeerKind), Some(true));
```

`examples/audit_config.rs` prints the findings for this text. Expected output, worked out by hand:

```text
[high] OVPN-WRONG-PEER-KIND: line 7: asks the peer for the certificate of the own side
[medium] OVPN-SMALL-BLOCKS: line 8: cipher with 64-bit blocks
[high] OVPN-MANAGEMENT-OPEN: line 9: management interface on the network without a password
[low] OVPN-NO-CONTROL-KEY: no tls-crypt or tls-auth; TLS answers everybody
[low] OVPN-KEEPS-PRIVILEGES: user or group missing or root; OpenVPN keeps its rights
review before use
```

## API

- `audit::<N>(text, version) -> Findings<N>`: `version` is `Option<Version>` with `V2_4`, `V2_5`, `V2_6`, `V2_7`.
- **Give the version if you know it** (`openvpn --version`). With `None`, every rule takes the worst version that accepts all options of the text. A file with `data-ciphers`, for example, cannot be for 2.4.
- `Finding`: `severity`, `kind`, `line`, `related`, `count`. `FindingKind::code()` is stable.
- `Findings`: `iter`, `contains`, `len`, `dropped`, `highest_severity`. `contains` returns `None` if the finding may be among the dropped ones. 64 places are enough for most files.

No finding does not mean that the tunnel is safe. The crate sees only this text.

## Findings

Severities are this crate's own judgement.

### Text

| Code | Severity | When |
|---|---|---|
| `OVPN-UTF16` | High | UTF-16; nothing was evaluated |
| `OVPN-BLOCK-OPEN` | High | the end of a block is missing; the rest was not evaluated |
| `OVPN-INCLUDE` | High | `config`: another file is read |
| `OVPN-LINE-BROKEN` | Medium | open quotation mark, wrong backslash, more than 255 bytes |
| `OVPN-MISLEADING-CHAR` | Medium | control, invisible or text direction characters; NUL |
| `OVPN-OPTION-UNKNOWN` | Medium; Low in `push` | not an option of 2.4 to 2.7; neighbouring lines count as one |
| `OVPN-OPTION-VERSION` | Medium | the given version does not accept it |
| `OVPN-OPTION-REFUSED` | Medium | wrong value, number of parameters or place; `peer-fingerprint` without a fingerprint, which OpenVPN accepts and does not use |
| `OVPN-CONFLICT` | Medium | for the other side, does not fit another option, or a needed one is missing |
| `OVPN-ROLE-UNCLEAR` | Medium | server or client is unclear; rules for one side were not used |
| `OVPN-ENDS-AT-ONCE` | Medium | `genkey`, `show-ciphers` and similar; there is no tunnel |
| `OVPN-PUSH-REFUSED` | Medium | `push` of an option that clients do not accept |
| `OVPN-NOT-JUDGED` | Medium | a cipher, digest or number that the crate does not know |
| | Low | an option that this crate does not judge, such as `tls-groups` or `replay-window`; `key-derivation`, `protocol-flags` and `keysize`, also when pushed; other headers for a proxy; a line with more than 16 words; a pushed option with a backslash |
| `OVPN-IGNORES-UNKNOWN` | Low | `ignore-unknown-option`, `setenv FORWARD_COMPATIBLE 1` |
| `OVPN-REPLACED` | Low | a later line replaces this one; both are judged |

### Data channel

| Code | Severity | When |
|---|---|---|
| `OVPN-NO-PROTECTION` | High | neither TLS nor a static key. Up to 2.6 everything goes in clear text. 2.7 does not start, or does the same with `allow-deprecated-insecure-static-crypto` |
| `OVPN-NO-ENCRYPTION` | High | `none` as a cipher, also as one of several |
| `OVPN-NO-AUTHENTICATION` | High | `auth none` |
| `OVPN-SMALL-BLOCKS` | Medium | Blowfish, DES, Triple DES, CAST5, RC2, RC5, IDEA |
| `OVPN-OLD-DEFAULT-CIPHER` | Medium | no `cipher`, and the version can use Blowfish |
| `OVPN-STATIC-KEY` | Medium | `secret` |
| `OVPN-PROTECTION-OFF` | Medium | `no-replay`, `no-iv` |
| `OVPN-COMPRESSION` | Medium | compressed packets are sent: `comp-lzo` or `compress` in 2.4, `allow-compression yes` up to 2.6, or pushed to clients |
| | Low | compressed packets are only received |
| `OVPN-COMPAT-MODE` | Medium; Low from 2.5.0 | `compat-mode`, except `0.0.0`, which is off. Below 2.3.7 it also allows TLS 1.0 |
| `OVPN-WEAK-DIGEST` | Low | `auth` with MD4, MD5 or MDC2 |
| `OVPN-NEGOTIATION-OFF` | Low | `ncp-disable` |

### Control channel

| Code | Severity | When |
|---|---|---|
| `OVPN-OLD-TLS` | Medium | `tls-version-min` or `tls-version-max` is 1.0 or 1.1 |
| `OVPN-WEAK-TLS-CIPHER` | Medium | `tls-cipher` or `tls-ciphersuites` allows ciphers without encryption or authentication, or broken ones |
| `OVPN-WEAK-CERTIFICATES` | Medium | `tls-cert-profile insecure` |
| `OVPN-LEGACY-PROVIDER` | Medium | `providers legacy` |
| `OVPN-TLS-DEFAULT` | Low | no `tls-version-min`, and the version is 2.4 or 2.5 |
| `OVPN-NO-CONTROL-KEY` | Low | none of `tls-crypt`, `tls-crypt-v2`, `tls-auth` |
| `OVPN-NO-KEY-RENEWAL` | Low | `reneg-sec 0`, `reneg-bytes 0` |
| `OVPN-NO-KEY-DIRECTION` | Info | `tls-auth` without a direction |

### Identity

| Code | Severity | When |
|---|---|---|
| `OVPN-SERVER-NOT-VERIFIED` | High | a client without any check of the server |
| `OVPN-WRONG-PEER-KIND` | High | a client asks for a client certificate, and nothing else proves the server |
| | Medium | the same with another check; a server asks for a server certificate |
| `OVPN-SERVER-CHECK-UNCLEAR` | Medium | only `ns-cert-type server`, `tls-verify`, `remote-cert-ku`, `verify-hash` or another usage |
| `OVPN-CLIENT-CERT-OPTIONAL` | Medium | `verify-client-cert none` or `optional`, `client-cert-not-required` |
| `OVPN-PASSWORD-OPTIONAL` | High | `auth-user-pass-optional` without required certificates |
| | Medium | with them |
| `OVPN-PASSWORD-ENV` | Medium | `script-security 3`, `auth-user-pass-verify ... via-env` |
| `OVPN-NAME-PREFIX` | Low | `verify-x509-name ... name-prefix` |
| `OVPN-OLD-PEER-CHECK` | Low | `ns-cert-type`, `verify-hash` |
| `OVPN-DUPLICATE-CN` | Low | `duplicate-cn` |
| `OVPN-NO-CRL` | Low | a server without `crl-verify` |
| `OVPN-TOKEN-NO-EXPIRY` | Low | `auth-gen-token` without a lifetime |
| `OVPN-NAME-FROM-LOGIN` | Info | `username-as-common-name` |

### Network

| Code | Severity | When |
|---|---|---|
| `OVPN-PROXY-CLEAR-TEXT` | Medium | a proxy with a login, except `auto-nct` |
| `OVPN-CLIENT-TO-CLIENT` | Low | `client-to-client`; no effect with data channel offload |
| `OVPN-PORT-SHARE` | Low | `port-share` |
| `OVPN-IPV6-OUTSIDE` | Low | `redirect-gateway` without `ipv6`, and no `block-ipv6`, also when pushed |
| `OVPN-PULL-FILTER` | Info | `pull-filter` |
| `OVPN-FLOAT` | Info | `float` |

### Device

| Code | Severity | When |
|---|---|---|
| `OVPN-MANAGEMENT-OPEN` | High | `management` on a network address or `tunnel`, without a password file |
| `OVPN-MANAGEMENT-NETWORK` | Medium | the same with a password file; it is in clear text |
| `OVPN-MANAGEMENT-LOCAL` | Medium | on loopback or a Unix socket, without a password file and without `management-client-user` or `-group` |
| `OVPN-KEYS-IN-LOG` | Medium | `verb 7` or more, also when pushed |
| `OVPN-CHROOT-ALONE` | Medium | `chroot` without `user` and `group` |
| `OVPN-KEEPS-PRIVILEGES` | Medium | `user` or `group` is `root` |
| | Low | `user` or `group` is missing. A service manager may drop the rights instead |
| `OVPN-TMP-PATH` | Medium | keys, certificates or programs in `/tmp`, `/var/tmp` or `/dev/shm` |
| | Low | logs and similar files there |
| `OVPN-SCRIPT` | Low | a program that OpenVPN runs |
| `OVPN-SCRIPT-BLOCKED` | Low | a program that `script-security` does not allow |
| `OVPN-CODE` | Low | `plugin`, `engine`, `iproute`, `pkcs11-providers`, other `providers` |
| `OVPN-NOT-PERSISTENT` | Low | rights are dropped without `persist-tun`, or up to 2.6 without `persist-key` |
| `OVPN-PASSWORD-FILE` | Low | a login or key password in a file |
| `OVPN-SCRIPTS-ALLOWED` | Info | `script-security 2` without a program |
| `OVPN-SHARED-ACCOUNT` | Info | `user nobody` |
| `OVPN-PASSWORD-CACHED` | Info | a login without `auth-nocache` |

### Secrets in the text

| Code | Severity | When |
|---|---|---|
| `OVPN-PRIVATE-KEY-IN-TEXT` | Medium | a private key that is not encrypted or not recognised, also in a comment |
| `OVPN-PASSWORD-IN-TEXT` | Medium | `<auth-user-pass>`, `<http-proxy-user-pass>`, `auth-token`; a login in a header for the proxy; `setenv` and `setenv-safe` if the name contains `pass`, `secret` or `token` and the value is not `0` or `1` |
| `OVPN-SHARED-KEY-IN-TEXT` | Medium | `<secret>`, `<auth-gen-token-secret>` |
| | Low | `<tls-auth>`, `<tls-crypt>`, `<tls-crypt-v2>` |
| `OVPN-ENCRYPTED-KEY-IN-TEXT` | Info | a private key with a password |

Keys in a client profile are normal. Then the file itself is the secret: only its user should be able to read it.

## Typical configurations

| Configuration | Findings |
|---|---|
| The sample client of 2.7, with `Some(V2_7)` | `NO-CONTROL-KEY` and `KEEPS-PRIVILEGES`, both Low |
| An old profile with `comp-lzo`, a password file and an `up` script, without `remote-cert-tls` and without a version | `SERVER-NOT-VERIFIED` High; `COMPRESSION` and `OLD-DEFAULT-CIPHER` Medium; six more |
| Client or server with every check of this crate, see `tests/common/mod.rs` | none for 2.7 |

## Resource use (estimates, not measurements)

About 2 KB of stack and 24 bytes per finding, more if the compiler copies the result. The table of options takes about 10 KB of flash. No heap, no recursion. The text is read twice. For each line, the crate compares the name with up to 324 options, so the time grows with the size of the text. Limit the size of a file before you read it into memory.

## Limitations

What the crate does not see:

- Files that the configuration names: certificates, keys, CRLs, DH parameters, scripts, `client-config-dir`, and files read by `config`. If `config` occurs, findings about missing options may be wrong.
- The command line, environment, service manager and firewall. Rights of files. Whether a build has debug messages, compression or OpenSSL.
- What the server sends. A client accepts routes, DNS servers and, up to 2.5, compression from it.
- DNS that goes past the tunnel, and whether `redirect-gateway` works with the routes that are set.

What it judges coarsely:

- `auth none` is High even if only ciphers with their own authentication are allowed.
- SHA-1 in `auth` gives no finding. It is the default, and as HMAC it has no known practical weakness.
- `tls-cert-profile` missing or `legacy` gives no finding. It accepts certificates with SHA-1.
- A point-to-point server accepts every certificate of its CA. There is no finding for a missing check there.
- Keys for the control channel in one `<connection>` block count for all.
- `OVPN-IPV6-OUTSIDE` does not know IPv6 routes that are set by hand.
- With `management-client`, OpenVPN connects to the address instead of listening. The finding is the same.
- `setenv` and `setenv-safe` with other names, `echo`, `parameter` and `static-challenge` can hold secrets. They give no finding.
- The number of parameters is checked against all four versions together, not against the given one.
- `secret` with 2.7 starts only with `allow-deprecated-insecure-static-crypto`. Only `OVPN-STATIC-KEY` is reported.
- `user` and `group` have no effect on Windows.

Differences from OpenVPN:

- A line of more than 255 bytes inside `<connection>` is `OVPN-LINE-BROKEN`. OpenVPN cuts it there.
- `ignore-unknown-option` counts for the whole text, not only for the lines after it.
- Inside blocks other than `<connection>`, only headers of private keys are searched. Misleading characters there give no finding. A closing tag in the middle of a line of more than 255 bytes is not seen.
- `NONE` counts as `none`, although OpenVPN does not accept it.
- Several problems that stop OpenVPN are not reported, for example an address that is wrong.

## Reused crates vs. new code

No runtime dependencies. No crate was found that judges an OpenVPN configuration; the comparison is in `specifications/openvpn-config-audit.md` in the repository. OpenVPN (GPL-2.0-only) was read for facts. An independent technical comparison found no copied code or text; it is not legal advice, see `THIRD_PARTY_NOTICES.md`.

## License

MIT OR Apache-2.0
