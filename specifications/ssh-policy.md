# Specification: embedded-sec-ssh-policy

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-40 |
| Date | 2026-12-23 |

## Problem

An SSH peer sends its identification string and its complete algorithm lists (`SSH_MSG_KEXINIT`) in the clear
before any key exchange. A device or tool that already holds those bytes, from an authorised capture or from
its own connection, can tell which weak, legacy or unknown algorithms are offered and what two given peers
would negotiate. No small, allocation-free Rust crate was found that does this with typed findings.

## Non-goals

- No connection, no probing, no bytes to send. The caller supplies the input.
- No key exchange, decryption, or parsing of anything after the KEXINIT.
- No SSH-1 packets. An SSH-1 identification string is recognised, nothing more.
- No mapping of software versions to vulnerabilities (`embedded-sec-advisory-match`).
- No TCP reassembly. No HASSH or other fingerprints.
- No judgement about what a KEXINIT cannot show; see "What the input cannot show".

## Evidence of gap

Checked 2026-12-23 through the crates.io API (terms `ssh`, `kexinit`, `ssh parser`, `ssh audit`, `ssh no_std`,
`ssh protocol`, `ssh scanner`, `ssh algorithms`, `terrapin`, `hassh`) and the GitHub repository search
(`ssh kexinit`, `ssh audit`, language Rust). A negative search is not proof of absence. "Source" means that the
published crate archive was read; licences and MSRVs are crates.io metadata.

| Crate | Version | What it offers | What is missing here | License, MSRV |
|---|---|---|---|---|
| [sunset](https://crates.io/crates/sunset) | 0.6.0 | `no_std` SSH implementation; public `packets::KexInit` borrows the ten lists (source: `packets.rs`, `namelist.rs`) | Lists are only checked to be ASCII; ciphers and `ed25519-dalek` are mandatory dependencies; no ratings, no policy; negotiation is private to its connection code | 0BSD, 1.95 |
| [zssh](https://crates.io/crates/zssh) | 0.5.0 | `no_std` server; decodes KEXINIT (source: `wire.rs`) | The `wire` module is private | MIT, 1.85 |
| [puressh](https://crates.io/crates/puressh) | 0.2.10 | `no_std` with `alloc`; public `KexInit` (source: `kexinit.rs`) | Owned `Vec<String>` lists, crypto dependency, no findings | MIT, 1.95 |
| [jflib-netpkt](https://crates.io/crates/jflib-netpkt) | 0.2.2 | `no_std` with `alloc`; `KexInit::parse`, `negotiate` (source: `ssh.rs`) | Allocates; no ratings or findings | (MIT OR Apache-2.0) AND MPL-2.0, 1.98 |
| [ssh-protocol](https://crates.io/crates/ssh-protocol), [ssh-encoding](https://crates.io/crates/ssh-encoding), [ssh-key](https://crates.io/crates/ssh-key) | 0.4.0, 0.4.2, 0.7.1 | RustCrypto building blocks, `no_std` | No KEXINIT or name-list type (source) | Apache-2.0 OR MIT, 1.87 |
| [russh](https://crates.io/crates/russh) | 0.67.1 | Client and server | `std`; negotiation module is private (source) | Apache-2.0, 1.89 |
| [makiko](https://crates.io/crates/makiko) | 0.2.5 | Client | No `no_std` attribute; negotiation module is private (source) | Unlicense |
| [oxish-proto](https://crates.io/crates/oxish-proto) | 0.1.0 | Sans-IO transport with KEXINIT types | Uses `std::borrow` and `Vec`; no policy (source) | Apache-2.0 OR MIT, 1.85 |
| [ssh2](https://crates.io/crates/ssh2) | 0.9.7 | libssh2 bindings | C library; no KEXINIT access found in its description | MIT OR Apache-2.0 |
| [ssh-parser](https://crates.io/crates/ssh-parser) | 0.5.0 | nom parser for identification and KEXINIT (docs.rs) | Copyleft, so not usable here; no policy listed; source not read | LGPL-2.1-or-later |
| [ssh-packet](https://crates.io/crates/ssh-packet) | 0.12.0 | binrw packets | Copyleft; source not read | GPL-3.0 |
| [flowscope](https://crates.io/crates/flowscope) | 0.26.0 | Passive KEXINIT decoding and HASSH | No `no_std` attribute; no ratings in its SSH module | MIT OR Apache-2.0, 1.97 |
| [pqc-probe-core](https://crates.io/crates/pqc-probe-core), [clarypt-net](https://crates.io/crates/clarypt-net) | 0.2.0, 0.2.2 | Findings about SSH key exchange, `clarypt-net` also about other lists (source) | Host scanners: they open connections with an async runtime; `std` | MIT OR Apache-2.0; Apache-2.0 |
| [neotales-ssh](https://crates.io/crates/neotales-ssh) | 0.1.0 | Wire codec with an internal "legacy" check | `std`; the check is private and yes/no (source) | MIT, 1.100 |

**Does any of them expose a `no_std` KEXINIT parser with policy output? None was found.** `sunset` comes
closest on the parser side. Wrapping it would bring its cryptography and MSRV 1.95 into a crate with a floor of
1.81, to save about a hundred lines of bounds-checked reading. Decision **CREATE**, without dependencies.

The Python tool `ssh-audit` is the known reference for this task. Neither its database nor its code was opened.

## Sources of the classifications

All read on 2026-12-23.

| Source | Used for |
|---|---|
| [IANA SSH parameters](https://www.iana.org/assignments/ssh-parameters/), last updated 2026-09-08 | Registered names, "OK to Implement" column, HISTORIC notes |
| RFC 9142 section 4, table 12 | Status of key exchange methods |
| RFC 4419, 4432, 4462, 5656, 8268, 8731, 8732, 9941, 10042 | Key exchange methods and what they need from the host key |
| RFC 8332, 6187, 8709 | Host key signature algorithms and their hash |
| RFC 4344, 5647, 8758 | Cipher modes, CBC weakness, AES-GCM, RC4 |
| RFC 6151, 6194, 6668 | HMAC-MD5, HMAC-SHA-1, HMAC-SHA-2 |
| RFC 8308 section 2 | `ext-info-c`, `ext-info-s` |
| draft-ietf-sshm-strict-kex-03 | Strict KEX markers, Terrapin (CVE-2023-48795) preconditions |
| draft-miller-sshm-aes-gcm-01, draft-ietf-sshm-chacha20-poly1305-04 | Negotiation of AEAD ciphers |
| draft-miller-ssh-cert-06, draft-harrison-mlkem-ssh-01, draft-sfluhrer-ssh-mldsa-08, draft-ietf-sshm-composite-sigs-00 | Certificate names; the last three through the IANA registry only |
| OpenSSH `PROTOCOL`, `PROTOCOL.u2f`, `myproposal.h` at commit `81a6355b` | Vendor names |
| [OpenSSH release notes](https://www.openssh.org/releasenotes.html): 5.2, 6.1, 6.2, 6.7, 7.0, 7.2, 7.4, 7.6, 8.2, 8.5, 8.8, 9.6, 9.9, 10.0 | What was disabled or removed, and why |
| Dropbear `CHANGES`, `algo.h` | `kexguess2@matt.ucc.asn.au` |
| NVD entry of CVE-2023-48795 | Affected modes |

Drafts are works in progress. The strict KEX and AES-GCM names without `@openssh.com` may still change.

## Rating rules

| Rating | Rule |
|---|---|
| Weak | A cited RFC says MUST NOT or SHOULD NOT; or IANA marks it HISTORIC; or the signature uses SHA-1 or 1024-bit DSA; or the block size is 64 bits; or the curve gives less than 112 bits; or it is `none` for a cipher or MAC |
| Legacy | Not prohibited, but the cited source discourages it, or OpenSSH disabled or removed it by default |
| Acceptable | Specified in a cited source, and no cited source discourages it |
| Unknown | Not in this crate's tables. **Never treated as fine** |

`Acceptable` is not a recommendation. Consequences worth knowing:

- `diffie-hellman-group14-sha1` is Legacy: RFC 9142 still says MAY, while section 3 calls for SHA-1 to be phased
  out and OpenSSH 8.2 removed it from its defaults.
- `hmac-sha1` is Acceptable: RFC 6194 section 3.3 sees no indication that the SHA-1 attacks extend to HMAC, and
  OpenSSH still offers it. Operators who disagree list it in `SshPolicy::prohibited`.
- Registered names whose hash cannot be told from the name (`pgp-sign-*`, `spki-sign-*`) are Unknown.
- The `gss-*` families do not cover names with `@` (IANA note on key exchange method names). Such names are Unknown.

## Public API (sketch)

```rust,ignore
pub enum Role { Client, Server }

pub struct Identification<'a>;   // parse(input, sender) -> Result<(Self, rest)>, protocol_version(),
                                 // software(), comments(), preamble(), as_bytes(), is_conforming()
pub enum ProtocolVersion { V1, V2, V2WithV1, Unknown }
pub struct Printable<'a>;        // escaping Display and Debug for untrusted bytes

pub struct Packet<'a>;           // parse(input) -> Result<(Self, rest)>, payload(), message_number()
pub struct NameList<'a>;         // parse(bytes), iter(), contains(), first(), len(), as_str()
pub struct Directional<T> { client_to_server, server_to_client }
pub struct KexInit<'a> { … }     // parse(payload)

pub enum Rating { Weak, Legacy, Unknown, Acceptable }
pub fn rate(Category, name) -> Rating;
pub fn classify_key_exchange(name) -> Option<KeyExchangeName>;   // Method(info) or Marker(marker)
pub fn classify_host_key(name) -> Option<HostKeyInfo>;
pub fn classify_cipher(name) -> Option<CipherInfo>;
pub fn classify_mac(name) -> Option<MacInfo>;
pub fn classify_compression(name) -> Option<CompressionInfo>;

pub struct SshPolicy<'p> { min_mac_tag_bits, prohibited, reviewed, require_post_quantum }
pub fn assess_identification(&Identification, sink);
pub fn assess_offer(&KexInit, sender, &SshPolicy, sink);
pub enum Finding<'a> { … }       // code(), severity(), Display

pub fn negotiate(client: &KexInit, server: &KexInit) -> Negotiation;
pub enum Choice<'a> { Algorithm(&'a str), ImplicitMac, Failed(FailureReason) }
```

## Input/output formats

Input is the byte stream of one direction: identification string, then binary packets.

- **Identification** (RFC 4253 section 4.2): `SSH-protoversion-softwareversion [SP comments] [CR] LF`, at most
  255 bytes with the line end. A server may send other lines first; these are limited to 8192 bytes in total
  (own limit, the RFC has none). NUL is an error. A missing CR, or characters the RFC forbids in the two version
  fields, are tolerated and make `is_conforming()` false. `1.99` and `1.x` lines may lack CR (section 5.1).
- **Packet** (section 6): `uint32 packet_length, byte padding_length, payload, padding`, without MAC. The total is
  a multiple of 8, at least 16 and at most 35000 bytes; padding is at least 4 bytes; the payload is not empty.
- **KEXINIT** (section 7.1): byte 20, 16-byte cookie, ten name-lists, boolean, `uint32` reserved. Bytes after the
  reserved field are an error. Any non-zero boolean is true (RFC 4251 section 5).
- **Name-list** (RFC 4251 sections 5 and 6): printable US-ASCII names of 1 to 64 bytes, separated by commas. At
  most 256 names in a list (own limit, bounds the quadratic work). Language tags have no 64-byte limit. The rules
  for the part after `@` are not checked: a malformed vendor name is simply Unknown.

`Error::Truncated` means "more bytes may complete this". A name-list that runs past its packet is
`Error::FieldOverrun`, which more bytes cannot repair.

## Findings

"Offered" never means "used". `[C]` marks findings that depend on the policy.

| Code | Severity | Condition |
|---|---|---|
| SSH-ID-V1 | High | protoversion `1.x` other than `1.99` |
| SSH-ID-V1-COMPAT | Medium | protoversion `1.99`: SSH-1 accepted next to SSH-2 |
| SSH-ID-VERSION-UNKNOWN | Low | any other protoversion |
| SSH-ID-NONCONFORMING | Info | line violates RFC 4253 section 4.2 |
| SSH-ALG-PROHIBITED | High | name is in `prohibited` `[C]` |
| SSH-ALG-WEAK | Medium | a Weak name is offered |
| SSH-ALG-LEGACY | Low | a Legacy name is offered |
| SSH-ALG-UNKNOWN | Low | name is not in the tables and not in `reviewed` `[C]` |
| SSH-ALG-NONE-ACCEPTABLE | High, Medium, Low | no name of the list is Acceptable; the best one is Weak, Legacy, Unknown |
| SSH-LIST-EMPTY | Low | an algorithm list names no algorithm |
| SSH-HOSTKEY-SHA1 | Medium | host key algorithm signs with SHA-1 (reported instead of SSH-ALG-WEAK) |
| SSH-CIPHER-NONE | High | cipher `none` is offered |
| SSH-MAC-NONE | High | MAC `none` is offered |
| SSH-MAC-SHORT | Low | MAC tag shorter than `min_mac_tag_bits` (default 128) `[C]` |
| SSH-CBC-ENCRYPT-AND-MAC | Medium | a CBC cipher and an encrypt-and-MAC MAC are offered for the same direction |
| SSH-NO-STRICT-KEX | Medium | ChaCha20-Poly1305, or CBC with an EtM MAC in the same direction, is offered without the sender's strict KEX marker |
| SSH-NO-PQ-KEX | Info, Medium | no known post-quantum key exchange is offered; Medium if the policy requires one `[C]` |
| SSH-MARKER-ROLE | Low | a marker of the other role is offered (RFC 8308 section 2.2) |
| SSH-RESERVED-SET | Info | the reserved field is not zero |

Rules for reporting:

- A name repeated in one list is reported once. If the lists of both directions are equal, one finding covers both.
- MAC names are rated only if the direction offers a cipher that needs a separate MAC, or an unknown cipher.
  `prohibited` applies always.
- Encrypt-then-MAC with CTR is not reported: the draft says it cannot practically be exploited (section 2.2).
- A KEXINIT shows one side. Strict KEX takes effect only if both sides send matching markers.

## Negotiation

`negotiate` follows RFC 4253 section 7.1:

1. **Key exchange.** If the first names of both lists are equal, that method is chosen without further conditions.
   Otherwise the first client method is chosen that the server also lists *and* for which both sides share a
   suitable host key algorithm.
2. **What a method needs.** A signature-capable host key for Diffie-Hellman, ECDH, RSA (RFC 4432) and hybrid methods.
   An ECDSA key for `ecmqv-sha2` (RFC 5656 section 5). Nothing for `gss-*` (RFC 4462 section 2). No registered
   method needs an encryption-capable host key, so that condition of the RFC has no case here.
3. **Host key.** The first client algorithm the server also lists and that meets the need. `null` signs nothing
   (RFC 4462 section 5).
4. **Cipher, MAC, compression**, per direction: the first client name the server also lists.
5. **AEAD.** For `aes128-gcm`, `aes256-gcm`, `chacha20-poly1305` and their `@openssh.com` names the MAC lists are
   ignored (draft-miller-sshm-aes-gcm-01 section 2, draft-ietf-sshm-chacha20-poly1305-04 section 5). For
   `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` cipher and MAC are negotiated separately and must come out equal,
   else negotiation fails (RFC 5647 section 5.1).
6. **Markers.** If a marker would be chosen as the method, the parties must disconnect (RFC 8308 section 2.2 for
   `ext-info-*`; applied to the other markers by analogy).
7. **Strict KEX** is active if both sides send the standard names, or both send the `-v00@openssh.com` names
   (draft section 3.1). Valid for the first KEXINIT of a connection only.

Unknown names: an unknown method or host key algorithm is assumed to work with signatures, an unknown cipher to
need a MAC. The result then has `relies_on_unknown_names` set.

Unknown MAC names do not set it. `is_terrapin_exposed` returns `None` if strict KEX is not active and an unknown cipher,
an unknown MAC next to CBC, or a failed choice leaves the answer open.

Known deviations of implementations:

- OpenSSH takes the first common method without looking at the host key lists (`choose_kex` in `kex.c`). The
  outcomes differ only if the first common method has no suitable common host key.
- OpenSSH compares only the first 40 names of a server list (`MAX_PROP` in `match.c`). Dropbear ends the connection
  if a list has more than 50 names (`MAX_PROPOSED_ALGO`). This crate accepts 256.
- OpenSSH and Dropbear know only the `-v00@openssh.com` strict KEX markers.
- RFC 4253 section 7 calls a guess wrong if the preferred host key algorithms differ, section 7.1 speaks of the
  methods only. This crate follows section 7.1. That matters only without a suitable common host key.

## What the input cannot show

Key sizes (RSA modulus, Diffie-Hellman group chosen by group exchange); the host key itself, its age or reuse;
authentication methods and passwords; the signature algorithms accepted for user keys (`server-sig-algs`); which
offer a given peer ends up with, unless both KEXINITs are known; whether an implementation is patched.

## Invariants

- No panic for any input. No allocation, no recursion. Work is linear in the input, plus at most 256 x 256 name
  comparisons per list (three times for host keys in `negotiate`).
- Parsed values borrow from the input. Names in a `NameList` are printable ASCII without commas.
- `Printable` never writes a control character or a byte above 0x7E.
- Every name in a KEXINIT is either rated, a known marker, or reported as unknown (unless `reviewed`), except MAC
  names no offered cipher can use.

## Resource limits

Estimates, not measurements. `KexInit` holds ten string slices plus a few words, about 100 bytes on 32-bit targets.
The tables hold about 155 entries, roughly 10 KiB of flash with names and references. A packet needs a caller buffer of
up to 35000 bytes; common KEXINITs are 1 to 2 KiB.

## Error model

`Error`: `Copy`, `#[non_exhaustive]`, `Display`, `core::error::Error`. Assessment and negotiation cannot fail; a
negotiation without result is a `Choice::Failed` value.

## Dependencies / features

None at run time. `alloc` and `std` are reserved. Dev: `proptest = "1"`. Fuzz only: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently authored, `MIT OR Apache-2.0`. Names, code points and status words are facts taken from the cited
documents. OpenSSH and Dropbear sources were read for names and behaviour; no code was copied. `ssh-audit` was
not consulted. GPL and LGPL crates were not opened.

## Threat model

- Hostile peer bytes: bounded parsing as above.
- Terminal or log injection through the software text or preceding lines: `Printable` escapes.
- False reassurance: unknown names are never silent; `Acceptable` and an empty result are documented as "nothing
  known against it"; the limits of the input are stated.
- False alarm: findings say "offered", MAC findings are dropped where no cipher can use them.
- A capture may have been altered by an on-path attacker; the KEXINIT is authenticated only by the later exchange.

## Synthetic examples

`SSH-2.0-Example_1.0 synthetic` and hand-built KEXINIT packets. No real capture.

## Acceptance cases

1. A stream of identification and KEXINIT is `Truncated` at every shorter length and parses in full.
2. 255-byte identification accepted, 256 refused. 8192 bytes of preceding lines accepted, 8193 refused.
3. Packets of 16 and 35000 bytes accepted; unaligned, shorter or longer ones refused; padding 3 refused, 4 accepted.
4. Name of 64 bytes accepted, 65 refused; 256 names accepted, 257 refused; empty names refused.
5. Every finding has a test that triggers it and one that does not.
6. Negotiation: same first guess; client preference; host key dependency that skips a method; `ecmqv-sha2`; `gss-*`
   with `null`; implicit MAC with disjoint MAC lists; RFC 5647 mismatch; markers in both lists; strict KEX pairs.
7. Arbitrary bytes never panic; assessment and negotiation of parsed lists never panic.

## Validation status

NOT_RUN.
