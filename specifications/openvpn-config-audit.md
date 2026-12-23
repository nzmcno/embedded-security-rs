# Specification: embedded-sec-openvpn-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-72 |

## Problem

The owner of a gateway or device has an OpenVPN configuration and wants to know
where the tunnel or the device is less protected than it looks. Typical cases: a
client that accepts any certificate of its CA as the server, a management port
without a password, a default that depends on the version, an option that a later
line replaces, a key that stands in the file.

Input: the bytes of one configuration, server or client, and the OpenVPN version if
the caller knows it. Output: typed findings with stable codes, severities and line
numbers.

## Non-goals

- Opening files or connections, following `config`, changing a configuration.
- Reading certificates, keys, CRLs or DH parameters.
- Files of `client-config-dir`, the management protocol, options of the command
  line, OpenVPN 3 and OpenVPN Access Server.
- Trying or judging passwords. Known vulnerabilities of a version.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `openvpn`, `openvpn-config`, `ovpn`,
`openvpn audit`, `openvpn parser`, `ovpn parser`, `vpn config audit`; GitHub search.
Licences are those of the crates.io record or the repository page. The archives of
the crates were read in part, not built. The GitHub tools were judged by their
README. Negative search results are not proof of absence.

| Candidate | Version, licence | What it does | Missing |
|---|---|---|---|
| [`corevpn-config`](https://crates.io/crates/corevpn-config) | 0.7.0, MIT OR Apache-2.0 | writes its own server and client configuration | does not judge a given text |
| [`vortix`](https://crates.io/crates/vortix) | 0.7.0, MIT | terminal program; refuses script options in profiles | no report, not a library for this |
| [`pq-doctor`](https://crates.io/crates/pq-doctor) | 0.52.0, MIT | names OpenVPN as unknown | does not read the file |
| [`nm-openvpn-sso`](https://crates.io/crates/nm-openvpn-sso) | 0.4.0, MIT | NetworkManager plugin | the same |
| [`proxy-import-openvpn`](https://crates.io/crates/proxy-import-openvpn) | 1.0.0, MIT | imports client profiles; ignores `remote-cert-tls`, `script-security` | no judgement |
| [`ovpnfile`](https://crates.io/crates/ovpnfile) | 0.1.2, MIT/Apache-2.0, 2017 | parser into typed directives | no judgement |
| [ovpncc](https://github.com/sektioneins/ovpncc) | Apache-2.0 | closest: checks a configuration on the live system | Tcl program, needs the system |
| [OVpnAudit](https://github.com/owlsecx/OVpnAudit) | GPL-3.0-only | audit | Python program |
| [vpn-config-auditor](https://github.com/PrajwalVijaykumar123/vpn-config-auditor) | no licence stated | six OpenVPN checks | Python program |

No `no_std` mark was found in the six crates by text search.

Decision: **CREATE**. The gap is a library without `std` that reads the text as
OpenVPN does, tells the server from the client, takes the version into account, says
what it cannot judge, and repeats nothing from the input.

## Sources

OpenVPN is licensed under GPL-2.0-only. **Its source code was read, for facts only.**
Nothing was copied or translated, and the structure of this crate is its own. reviewer-74
compared both on 2026-12-23 and found only facts and names in common. That is a technical
reading, not legal advice; `THIRD_PARTY_NOTICES.md` of the crate has the details.

| Release | Commit |
|---|---|
| v2.7.10 | `fa51f369c51806271a75be813169e368dc13885d` |
| v2.6.24 | `b2272dc9d957566439d5c534b2ab79bc42c167e4` |
| v2.5.11 | not looked up |
| v2.4.12 | not looked up |

Files read, in whole or in part:

- `src/openvpn/` of all four: `options.c`, `init.c`, `helper.c`, `comp.c`, `comp.h`,
  `ssl.c`, `ssl_openssl.c`, `ssl_verify.c`, `crypto.c`, `errlevel.h`; `ssl_ncp.c` (from
  2.5); `options.h`, `run_command.c` (2.6, 2.7); `options_parse.c`, `crypto_openssl.c`,
  `dco.c`, `manage.c`, `misc.c` (2.7).
- Manual: `doc/man-sections/*.rst` of 2.7.10 and 2.6.24 in part, `doc/openvpn.8` of
  2.4.12 in part.
- `Changes.md` of 2.7.10, `Changes.rst` of 2.4 to 2.6, and the sample `server.conf` and
  `client.conf` of 2.7.10.
- By the reviewer, in part: `ssl_verify_openssl.c` of all four, `proxy.c` of 2.4.12 and
  2.7.10; of OpenSSL 3.0.15 (Apache-2.0) `ssl_cert.c`, `x509_vpm.c`, `v3_purp.c` and
  `x509_vfy.c`.

Rules for 2.4 and 2.5 come mostly from the source, not from the manual.

## Syntax

The code that splits a line is the same in all four versions, apart from its layout.

| Case | OpenVPN | This crate |
|---|---|---|
| Line | at most 255 characters with the line feed | longer: finding, not judged |
| Byte order mark (UTF-8) at the start | ignored | the same |
| UTF-16 | not understood | finding, nothing judged |
| NUL byte | ends the line | the same, and a finding |
| Comment | `#` or `;` where a word would start | the same |
| Quotes | `"` with escapes, `'` without; only at the start of a word; the next word may follow at once | the same |
| Backslash | only before `\`, `"` or white space, otherwise an error | the same |
| Backslash at the end of the line | the line feed becomes part of the word, not a continuation; alone it is ignored; an error inside `<connection>` | the same |
| Open quote | does not start | finding |
| More than 16 words | the rest is dropped without a message | finding |
| `--` before the name | one is removed | the same |
| `setenv opt NAME ...` | runs the option, a mistake is only a warning; `--` is not removed here | the same |
| Unknown option, wrong number of parameters | does not start, unless named in `ignore-unknown-option` | finding in every case |
| `<name>` alone on a line | starts a block, up to a line that begins with `</name>` | the same |
| Block without an end | does not start | finding; the rest is not judged |
| `<connection>` | options inside, only some are allowed | the same |
| `config FILE` | read at this place | finding; not read |
| Repeated option | mostly the last one counts | every line is judged, and a finding on the replaced one |

Names and values are case sensitive. Names of ciphers and digests are not.

## Rules

**Role.** `server`, `server-ipv6`, `server-bridge`, `mode server`: server. `client`,
`pull`: client. `tls-server`, `tls-client` alone: point to point. `secret`: static key.
Several that exclude each other: unclear, and no rule for one side is used. None: up to
2.6 OpenVPN tunnels in clear text. 2.7 does not start, unless
`allow-deprecated-insecure-static-crypto` is set; then it does the same. The same option
is needed there for `secret`.

**Version.** Without one, the range starts as 2.4 to 2.7. Options that only some versions
have make it narrower, because the others would not start. If the text switches off the
error for unknown options, the range stays. Each rule takes the worst version of the
range.

**Defaults that depend on the version**

| Setting | 2.4 | 2.5 | 2.6 | 2.7 |
|---|---|---|---|---|
| No `cipher`, client or server | BF-CBC as fallback | no fallback | no fallback | no fallback |
| No `cipher`, point to point with TLS | BF-CBC | BF-CBC | negotiated | negotiated |
| No `cipher`, static key | BF-CBC | BF-CBC | BF-CBC | BF-CBC |
| No `tls-version-min` | TLS library | TLS library | 1.2 | 1.2 |
| `comp-lzo`, `compress lzo` | sends compressed | receives; sends with `allow-compression yes` | as 2.5 | only receives |
| `no-replay` | works | works | works | does not start |
| `client-cert-not-required` | works | does not start | does not start | does not start |

`compat-mode` brings old defaults back from 2.6 on.

**Server identity.** Without a check, a client accepts certificates of the CA as the
server, also that of another client. OpenSSL refuses only one whose extended key usage
does not include servers; a certificate without that extension passes. Checks that count:
`remote-cert-tls server` (needs the extended and the plain Key Usage), `remote-cert-eku`
for servers, `verify-x509-name`, `peer-fingerprint` with at least one fingerprint.
`ns-cert-type server` is the same check that OpenSSL makes by default, in all four
versions, so it adds nothing and counts as unclear, like `tls-verify`, `remote-cert-ku`
and `verify-hash` alone. OpenVPN's own warning is also silent with `remote-cert-tls
client`; this crate reports it.

**Pushed options.** `push "..."` is read with the same syntax. Compression, `cipher`,
`redirect-gateway`, `auth-token`, `verb` and `setenv-safe` are judged; `key-derivation`,
`protocol-flags` and `keysize` are reported as not judged. An option with security meaning that
clients do not accept from a server is a finding.

**Log.** From `verb 7` on, all four versions print the keys of the data channel.

## Public API (sketch)

```rust,ignore
pub fn audit<const N: usize>(text: &[u8], version: Option<Version>) -> Findings<N>;

enum Version { V2_4, V2_5, V2_6, V2_7 }
struct Finding { severity, kind, line, related, count }
```

There is no public parsed configuration; it would hold keys.

## Finding codes

The README has the table with severities and conditions. It is the reference.

## Invariants

- No panic on any input, no recursion, no allocation.
- Two passes over the text, each reading a line a fixed number of times.
- No output contains text from the input.
- `len + dropped` is the number of findings.
- Options that are unknown, refused, or not judged have a finding.

## Resource limits

See the README. Estimates, not measurements.

## Error model

No error type. Whatever cannot be read is a finding.

## Dependencies / features

None at runtime. `alloc` and `std` exist per repository skeleton and change nothing.
Dev: `proptest = "1"`. Fuzz: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Own code under MIT OR Apache-2.0. Names of options and their numbers of parameters are
facts. Technical comparison done, see Sources.

## Threat model

- Hostile text: bounded work, no panic, nothing of it is echoed.
- Leakage: keys, passwords, names, addresses, paths. What remains visible: which kinds of
  options the file has and on which lines, and whether a key in it is encrypted.
- A wrong "fine": known gaps are listed in the README.

## Acceptance cases

Every finding present and absent; the rows of the syntax table; each default in each
version; both sides and point to point; output searched for values of the input; no panic
on arbitrary bytes.

## Validation status

NOT_RUN.
