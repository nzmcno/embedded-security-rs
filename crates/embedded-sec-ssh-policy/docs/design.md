# Design

The full specification is `../../specifications/ssh-policy.md` in the source repository.

## Problem

An SSH peer announces its algorithms in the clear. A small device or tool that has those bytes should be able to
say which of them are outdated, and what a given pair of peers would use.

## Non-goals

Connecting, probing, key exchange, decryption, SSH-1 packets, fingerprinting, vulnerability lookup by version.

## Evidence of gap (links, date checked)

2026-12-23, crates.io: `sunset` 0.6.0, `zssh` 0.5.0, `puressh` 0.2.10, `jflib-netpkt` 0.2.2, `russh` 0.67.1,
`makiko` 0.2.5, `ssh-protocol` 0.4.0 and others; see the specification. `no_std` KEXINIT parsers exist, but none
was found that rates the algorithms. A negative search is not proof of absence.

## Public API

`Identification`, `Packet`, `NameList`, `KexInit`; `classify_*` and `rate`; `SshPolicy`,
`assess_identification`, `assess_offer`, `Finding`, `Severity`; `negotiate`, `Negotiation`, `Choice`; `Printable`;
`Error`.

## Rating rules

| Rating | Rule |
|---|---|
| Weak | an RFC says MUST NOT or SHOULD NOT; IANA says HISTORIC; SHA-1 signature or 1024-bit DSA; 64-bit block; curve below 112 bits; `none` as cipher or MAC |
| Legacy | not prohibited, but the source discourages it, or OpenSSH disabled or removed it by default |
| Acceptable | specified, and no cited source discourages it |
| Unknown | not in the tables |

`Rating` is ordered from worst to best with Unknown above Legacy: an unknown name may be fine, a legacy one is
known not to be. Only the summary finding `NoneAcceptable` depends on this order.

## Design choices

- **Unknown is a result, not an error.** `classify_*` returns `None`, `rate` returns `Rating::Unknown`, and the
  assessment reports it.
- **Findings go to a closure.** There is no output buffer to size and no truncation to report.
- **Specific findings replace general ones.** `ssh-rsa` yields the SHA-1 finding and not a second "weak" one.
- **MAC names nobody can use are not rated.** Servers that offer only AEAD ciphers often still list MACs.
- **Tolerant where peers are sloppy, strict where bounds matter.** A missing CR or a minus sign in the software
  name is reported as non-conforming. Lengths, NUL bytes, empty names and overlong names are errors.
- **Truncation is distinguishable.** Only `Error::Truncated` can be cured by more bytes, so a caller can feed a
  growing buffer.
- **Markers are not algorithms.** `ext-info-*`, `kex-strict-*` and `kexguess2@matt.ucc.asn.au` never count as a
  method. A list of markers alone is reported as empty.
- **Host key needs are explicit.** RFC 4253 speaks of signature-capable and encryption-capable keys. No
  registered method needs the latter: RSA key exchange (RFC 4432) uses a transient key and a signature. Instead,
  `ecmqv-sha2` needs an elliptic curve key and `gss-*` needs none.
- **Assumptions are flagged.** If an unknown name influences a negotiation, `relies_on_unknown_names` is set.
- **`Role` and `Direction` are exhaustive enums**; ratings, findings, modes and errors are `#[non_exhaustive]`.

## Invariants

No panics on input; names are printable ASCII without commas; peer text is escaped in `Display` and `Debug`; every
name offered is rated, a known marker, or reported as unknown, except MAC names no offered cipher can use.

## Resource limits (estimates)

At most 256 names per list, 35 000 bytes per packet, 255 bytes per identification string, 8192 bytes before it.
`assess_offer` compares names within one list to skip repetitions, `negotiate` compares the lists of both sides,
the host key lists three times: with maximum lists up to about 10 x 65 536 comparisons of short strings.

## Error model

One `Error` enum for parsing. Assessment cannot fail. A negotiation without result is a `Choice::Failed`.

## Dependencies and features

None. `alloc` and `std` are reserved.

## Threat model

Hostile peers: bounds checks, no recursion, limits above. Escape sequences in peer text: `Printable`. Changes by
an on-path attacker cannot be detected here, because the KEXINIT is authenticated only by the later exchange. The
crate is not a security boundary.

## Open questions

- Internet-Draft names (`kex-strict-*`, `aes*-gcm`, `chacha20-poly1305`, `*-cert`, ML-DSA) need a check when the
  RFCs are published.
- `first_kex_packet_follows` could be evaluated to tell whether the guessed packet is ignored. Dropbear's
  `kexguess2` changes that rule.
