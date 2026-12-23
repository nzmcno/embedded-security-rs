# Specification: embedded-sec-radius-observation

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review only) |
| Validation | NOT_RUN |
| Owner | agent-46 |
| Date | 2026-12-23 |

## Problem

RADIUS decides who gets onto an enterprise Wi-Fi or wired 802.1X network, and mostly still runs over plain UDP. Its
own protection is built on MD5. Blast-RADIUS (CVE-2024-3596) lets somebody on the path turn a rejection into an
acceptance if packets lack a Message-Authenticator. Whether a network is open to that, which password methods it
uses, and which identities it shows can be read from its packets, without any secret. The operator who may see this
traffic should get typed findings, and no copy of a name, address, password or key.

## Non-goals

- No verification of authenticators, no recovery of passwords or keys, no shared secret as input.
- Nothing is built or sent. No capture, no IP or UDP parsing, no TCP or TLS record handling, no TLS decryption.
- No matching of requests and responses, no state between packets.
- No look into EAP. That belongs to the capability `eap-policy`.
- No dictionary: attributes are numbers, except those that matter for a finding.

## Evidence of gap

Checked 2026-12-23 through the crates.io API (terms `radius`, `radius parser`, `radius protocol`, `radius no_std`,
`radius audit`, `radius accounting`, `radius dissector`, `radsec`, `netpkt`, `eap radius`, `802.1x`,
`message-authenticator`, `blast-radius`, `packet-dissector`). A negative search is not proof of absence. The published archives of all crates below were
read in part, the last three mostly by text search; licences and MSRVs are crates.io metadata.

| Crate | Version | What it offers | What is missing here | License, MSRV |
|---|---|---|---|---|
| [radius-parser](https://crates.io/crates/radius-parser) | 0.5.0 (2021) | nom parser for header and attributes | Uses `std` and `Vec`; knows 16 attributes, not Message-Authenticator, EAP-Message or Proxy-State; derived `Debug` prints passwords and names; no findings | MIT/Apache-2.0 |
| [abol-parser](https://crates.io/crates/abol-parser) | 0.1.0 | Parser for *dictionary files*, not for packets | Everything needed here | MIT OR Apache-2.0, 1.87 |
| [abol-core](https://crates.io/crates/abol-core) | 0.1.0 | Packet type | Needs the shared secret to parse; `std`; no findings | MIT OR Apache-2.0, 1.87 |
| [radius-tokio](https://crates.io/crates/radius-tokio) | 0.1.0 | Server with codec, Message-Authenticator checks and a text dissector | `std`, tokio and cryptography; the dissector prints User-Name; no findings about somebody else's traffic | BSD-2-Clause, 1.83 |
| [packet-dissector-radius](https://crates.io/crates/packet-dissector-radius) | 0.6.3 | Broad decoder with RFC 6929 and Microsoft attributes | No `no_std` attribute; returns all values; stops silently at a malformed attribute; no findings | MIT OR Apache-2.0, 1.85 |
| [jflib-netpkt](https://crates.io/crates/jflib-netpkt) | 0.2.2 | `no_std` RADIUS module: strict framing, attribute names, dissector | Needs `alloc`; the dissector prints User-Name; `Debug` of the view prints all bytes; also builds packets and recovers passwords with the secret; no extended types; reports a wrong length of Message-Authenticator, but not its absence or position | (MIT OR Apache-2.0) AND MPL-2.0, 1.98 |
| [paccel](https://crates.io/crates/paccel) | 0.4.1 | Packet parsing engine with a RADIUS message type | `Vec`, no `no_std` attribute; derived `Debug` prints values; stops silently at a malformed attribute; no findings | Apache-2.0, 1.88 |
| [radius](https://crates.io/crates/radius) | 0.4.0 | Client and server | `std`, tokio; no findings | MIT |
| [radius-rust](https://crates.io/crates/radius-rust) | 0.4.4 | Client and server | No `no_std` attribute; no findings | MIT |
| [radius-server](https://crates.io/crates/radius-server) | 0.2.3 | Server framework | No `no_std` attribute; no findings | MIT OR Apache-2.0 |

So a `no_std` RADIUS parser exists (`jflib-netpkt`), but none that works without allocation, and no crate was found that
reports weak configurations of observed packets. The framing takes about a hundred lines. Wrapping one of these crates
would bring allocation, a type that prints secrets, and here also functions that recover passwords. Decision
**CREATE**, without dependencies.

## What is required by whom

All documents were read on 2026-12-23. The IETF text on this subject is **not an RFC yet**:
`draft-ietf-radext-deprecating-radius-10` of 2026-07-03 (called "the draft" below) is a working group document that
expires on 2027-01-04. Its requirements may change.

| Subject | Published RFC | The draft |
|---|---|---|
| Message-Authenticator in Access-Request | RFC 3579 section 3.2: MAY, and MUST with EAP-Message. RFC 5080 section 2.2.2: clients SHOULD always send it | Section 4.2: clients MUST send it, SHOULD put it first |
| In Access-Accept, Access-Reject, Access-Challenge | RFC 3579 section 3.2: MUST with EAP-Message, otherwise optional | Section 4.5: servers MUST send it as the first attribute, also in Protocol-Error. Section 4.7: also in answers to Status-Server |
| Position at the receiver | RFC 2865 section 5: no dependency on the order of different types | Sections 4.3, 4.6 and 5.1: receivers MUST NOT discard a packet because of the position |
| Receiver checks presence | RFC 5080 section 2.2.2: may be configurable | Section 4.1: MUST be configurable, default SHOULD be off. Sections 4.3 and 4.6: how it is used |
| Proxy-State without Message-Authenticator | none | Section 4.4: MUST be discarded if the flag "limit Proxy-State" is set. A NAS never sends Proxy-State |
| Status-Server | RFC 5997 section 3: MUST contain Message-Authenticator | Section 4.7: unchanged |
| CoA and Disconnect | RFC 5176 section 3.4: Message-Authenticator MAY be used. Section 6.3: requests SHOULD contain Event-Timestamp if IPsec does not protect against replay | unchanged |
| More than one Message-Authenticator | RFC 2869 section 5.19 and RFC 3579 section 3.3: at most one | none |
| UDP and TCP without TLS | UDP: none. TCP: RFC 6613 section 1 (experimental), MUST NOT be used without TLS, IPsec or another secure upper layer | Section 3.1: MUST NOT be used outside secure networks, NOT RECOMMENDED inside |
| MS-CHAP | none | Section 3.3: MUST NOT be sent over UDP or TCP. One sentence there excepts IPsec, the next does not |
| CHAP | none | Section 7.4: RECOMMENDED to prefer PAP |
| Key attributes | RFC 2868 section 3.5, RFC 2548 sections 2.4.1 to 2.4.3: only in Access-Accept. RFC 5176 section 3.6 allows Tunnel-Password in CoA-Request | Section 5.3.2: only in Access-Accept and CoA-Request |
| Outer identity | RFC 7542 section 2.4: leaving out the user part is RECOMMENDED, `anonymous` is permitted | Section 7.9: identities should be anonymised where possible |

The draft says in section 4 that its Message-Authenticator rules MUST NOT be applied to RADIUS over TLS or DTLS.

RADIUS/1.1 (RFC 9765, experimental) runs inside TLS or DTLS after an ALPN negotiation. Section 5.2: the
Message-Authenticator MUST NOT be sent, and is ignored if received. Identifier and authenticator are replaced by
reserved bytes and a token. User-Password and Tunnel-Password are not obfuscated there, so they are plain text in the
bytes the caller supplies.

**Own judgement of this crate:**

- all severities;
- applying the draft before it is an RFC;
- treating an unknown transport like UDP;
- lowering the severity, but not dropping the finding, if the caller states a protected tunnel. The draft makes no
  such exception for its Message-Authenticator rules;
- treating a Message-Authenticator whose length is not 18 as absent, as hostapd rejects it;
- reporting responses with Proxy-State and no Message-Authenticator. The forged Access-Accept of the Blast-RADIUS
  paper (section 7.8) contains Proxy-State that the client did not send, but could use another attribute instead. A
  proxy sees it legitimately;
- reporting CoA and Disconnect requests without Message-Authenticator, which RFC 5176 allows;
- reporting User-Password, ARAP, Digest and key attributes on an unprotected transport. PKM-Auth-Key is encrypted for
  the subscriber station (RFC 5904 section 3.7), so there the risk is replacement (section 6), not reading.

The position matters because of the attack described in section 7.1 of the paper. A receiver that does not insist on
the attribute can be shown a response in which an attacker has hidden it inside another attribute, unless it comes
first. A receiver that requires and verifies the attribute is safe with any position.

## Public API (sketch)

```rust,ignore
pub struct Packet<'a>;      // parse(payload) -> Result<Self, Error>; code(), identifier(), packet_len(), trailing_len(), attributes()
pub enum Code { AccessRequest, .., ProtocolError, Other(u8) }
pub struct Attribute;       // id(), value_len(), offset(): never the value
pub struct AttributeId;     // Display "80" or "241.26"

pub struct Context { transport, protection, direction, ports }   // exposure() -> Exposure
pub enum Transport { Unknown, Udp, Tcp, Tls, Dtls, RadiusV11 }
pub enum Protection { Unknown, None, Tunnel }
pub enum Direction { Unknown, ClientToServer, ServerToClient }
pub enum Exposure { Open, Unknown, Tunnel, Tls }
pub struct Ports { source, destination }

pub struct Summary { message_authenticator, methods, keys, identity, identifiers, proxy_states, .. }   // Summary::of(&Packet)
pub enum Identity { Absent, Anonymised, NotAnonymised, Unknown }

pub fn assess(payload: &[u8], &Context, sink: impl FnMut(Finding));     // cannot fail: errors become a finding
pub fn evaluate(&Packet, &Context, sink: impl FnMut(Finding));          // at most 40 calls
pub enum Finding { .. }     // code(), severity(), basis(), Display
pub struct Basis { rfc: Option<&'static str>, draft: Option<&'static str> }   // both None: own judgement
```

"Client" is the side that sends Access-Request (NAS or proxy), also for CoA, where the roles of requester and
responder are swapped. Protocol-Error answers any request (RFC 7930 section 4), so it has no direction of its own.

## Input/output formats

- **Header** (RFC 2865 section 3): code, identifier, 16-bit length, 16-byte authenticator. The length covers the
  header and the attributes. Below 20 is an error; more than the input is an error. More than 4096 is accepted and
  reported, because hostapd accepts it and RFC 7930 allows it on TCP and TLS.
- **Bytes after the length** are ignored, as RFC 2865 section 3 requires, and reported.
- **Attributes** (section 5): type, length including both bytes, value. Lengths 0 and 1, a value beyond the end and a
  single left-over byte are errors for the whole packet. hostapd rejects such packets too.
- **Vendor-Specific** (RFC 2865 section 5.26, RFC 8044 section 3.14): four-byte vendor number and at least one byte.
  For Microsoft (311) all sub-attributes are walked; other vendors are counted as not assessed.
- **Extended types** (RFC 6929 section 2.1): types 241 to 244, at least two bytes of value. **Long extended types**
  (section 2.2): 245 and 246, at least three bytes. The More flag needs length 255, and the next attribute of the same
  type must have the same extended type. Fragments mixed with other types are accepted, as section 2.2 asks of
  receivers. Later fragments of a vendor attribute carry no vendor number and are not read for one.
- **Extended vendor types** (section 2.4): extended type 26 in any of them, at least vendor number, type and one byte.
- An attribute whose own format is wrong ("invalid attribute", RFC 6929 section 2.8) does not make the packet
  malformed. It is counted. Its presence still counts for methods, keys and identifiers. Checked are types 1, 3, 26, 55
  and 241 to 246; an Event-Timestamp of the wrong length counts as missing.

Output is a sequence of `Finding` values. They contain numbers of codes, types, vendors, ports and lengths, and flags.

## Findings

"Plain" means: transport unknown, UDP or TCP. "Exposed" means: plain, and no `Protection::Tunnel` stated. Where two
severities are separated by a slash, the second applies if the packet is not exposed. Severities are this crate's own.
"MA" is Message-Authenticator with a length of 18.

| Code | Severity | Condition |
|---|---|---|
| RADIUS-MALFORMED | Low | framing error; nothing else of this packet is assessed |
| RADIUS-TRAILING-BYTES | Info | bytes after the length field's end |
| RADIUS-OVERSIZE | Low | length above 4096 |
| RADIUS-CODE-NOT-ASSESSED | Low | code this crate has no rules for |
| RADIUS-DIRECTION | Low | the code does not belong to the stated direction; never for Protocol-Error |
| RADIUS-PORT | Info | the server port belongs to another RADIUS service |
| RADIUS-PLAIN-TRANSPORT | Medium, Low, Info | plain; protection stated as none, unknown, tunnel |
| RADIUS-REQUEST-NO-MA | High / Low | plain; Access-Request without MA and without EAP-Message |
| RADIUS-RESPONSE-NO-MA | High / Low | plain; Access-Accept, -Reject, -Challenge or Protocol-Error without MA and without EAP-Message |
| RADIUS-RESPONSE-MA-NOT-FIRST | Medium / Low | plain; such a response has it, but not as the first attribute |
| RADIUS-REQUEST-MA-NOT-FIRST | Info | plain; Access-Request has it, but not first |
| RADIUS-EAP-NO-MA | High / Low | EAP-Message without MA in any packet type but Status-Server and Accounting-Request, on any transport but RADIUS/1.1; replaces the NO-MA findings for requests, responses and CoA |
| RADIUS-MA-REPEATED | Medium | more than one |
| RADIUS-MA-LENGTH | Medium | one with a length other than 18 |
| RADIUS-MA-NOT-ALLOWED | Info | present in RADIUS/1.1 |
| RADIUS-PROXY-STATE-NO-MA | High / Low; Medium / Low | plain; Proxy-State without MA in an Access-Request; in a response to one |
| RADIUS-STATUS-NO-MA | Medium | Status-Server without MA, on any transport but RADIUS/1.1 |
| RADIUS-COA-NO-MA | Low | plain; CoA-Request or Disconnect-Request without it |
| RADIUS-COA-NO-TIMESTAMP | Low | exposed; such a request without Event-Timestamp |
| RADIUS-METHOD-PASSWORD, -CHAP, -ARAP, -DIGEST | Medium | exposed; method present |
| RADIUS-METHOD-MSCHAP | High / Low | MS-CHAP present, on any transport |
| RADIUS-METHOD-MIXED | Low | Access-Request with more than one of User-Password, CHAP-Password, ARAP-Password, EAP-Message |
| RADIUS-METHOD-NONE | Info | Access-Request without a method known here |
| RADIUS-KEY-EXPOSED | Medium | exposed; Tunnel-Password, Microsoft MPPE keys, Digest-HA1 or PKM-Auth-Key present |
| RADIUS-MISPLACED | Medium | password, key, EAP-Message or User-Name in a packet type that forbids it |
| RADIUS-IDENTITY-VISIBLE | Low | exposed; User-Name not anonymised, or not known to be |
| RADIUS-IDENTIFIERS | Info | exposed; other attributes that identify devices, access points, addresses or places |
| RADIUS-ATTRIBUTE-REPEATED | Low | more than one User-Name, User-Password or CHAP-Password |
| RADIUS-ATTRIBUTE-INVALID | Low | attributes with a wrong format, with count |
| RADIUS-ATTRIBUTE-UNKNOWN | Info | types that IANA has not assigned, with count |
| RADIUS-VENDOR-NOT-ASSESSED | Info | vendor attributes this crate has no table for, with count |

RADIUS-MISPLACED covers: User-Password or CHAP-Password outside Access-Request (RFC 2865 sections 5.2 and 5.3);
Tunnel-Password and MPPE keys outside Access-Accept and CoA-Request; EAP-Message in Accounting-Request (RFC 3579
section 3.3); EAP-Message and User-Name in Status-Server (RFC 5997 section 3). It is not applied to codes without rules.

MS-CHAP counts as present with any Microsoft attribute of type 1 to 6, 10, 11, 25, 26 or 27, in any packet type.

Not reported on purpose: Accounting-Request, Accounting-Response, CoA-ACK, CoA-NAK, Disconnect-ACK and Disconnect-NAK
without Message-Authenticator (the authenticator of the requests depends on the secret, no RFC read here asks for the
attribute, section 4 of the draft leaves these packets unchanged, and section 3.5 of the paper calls an attack on the
requests theoretical and harder); a
Message-Authenticator in Accounting-Request, which the table in RFC 3579 section 3.3 does not allow; missing NAS
attributes; order of EAP-Message fragments; User-Password inside TLS; the MUST of RFC 5090 section 8.2 for Digest
attributes over TLS.

## Anonymised identity

A statement about the *form* of User-Name only.

| Result | Condition |
|---|---|
| Anonymised | every User-Name is `@realm` with a realm that follows RFC 7542 section 2.2 (at least two labels), or the user part `anonymous` in any letter case, alone or with such a realm |
| NotAnonymised | another form together with User-Password, CHAP, MS-CHAP, ARAP or Digest: there is no inner identity, so this is the login name |
| Unknown | everything else, above all another form with EAP: it can be a real name or a pseudonym |
| Absent | no User-Name |

The realm itself is not judged; it can contain a name. If User-Name occurs twice, one that is not anonymised decides.
`Unknown` leads to the same finding as `NotAnonymised`.

## Invariants

- No panic, no allocation, no recursion. Work is linear: the attributes are walked twice.
- No value of an attribute, and no authenticator, is reachable through the API, `Debug`, `Display` or a finding.
- `assess` yields at least one finding for every payload that cannot be parsed, for every code without rules, and for
  every plain transport.
- **Limit of the redaction:** it relies on the framing. If a length byte is damaged and the packet still parses, bytes
  of a value can be taken for a type or a vendor number and appear as such: one byte in `AttributeId` (two for an
  extended type), four in a vendor number, and this for each attribute that is split wrongly. The same happens with
  senders that use types 241 to 246 or 26 in a form of their own, and with extended vendor fragments out of order.
  Lengths of values are visible, in RADIUS/1.1 also the length of a password. A malformed packet reports offsets and
  the header length only.

## Resource limits

Estimates by hand, for a 32-bit target: `Packet` 16 bytes, `Summary` below 100, `Finding` about 16 to 24. The largest
packet has 65535 bytes and at most 32757 attributes. At most 31 findings per packet by hand count (Status-Server, `tests/context.rs`);
documented as 40.

## Error model

`Error` is `Copy`, `#[non_exhaustive]`, `Display`, `core::error::Error`, without packet bytes. `assess` turns it into
`Finding::Malformed`. A capture cut by a snap length ends as `Error::LengthExceedsInput`.

## Dependencies / features

None at run time. `alloc` and `std` are reserved. Dev: `proptest = "1"`. Fuzz only: `libfuzzer-sys = "0.4"`.

## Licensing rationale

Independently authored, `MIT OR Apache-2.0`, from RFCs, the draft and the published paper. No GPL source was opened
(FreeRADIUS, Wireshark). hostapd (BSD) was read for receiver behaviour; nothing was copied.

## Threat model

- Hostile bytes: bounded parsing as above.
- Leaks through logs: values cannot be reached; see the limit above.
- False reassurance: an attribute 80 of the wrong length does not count; unknown codes, types and vendors are
  reported; unknown transport is treated like UDP. No finding does not mean that a server *requires* the attribute.
  One packet cannot show that, and an attacker can remove the attribute from a request.
- False alarm: a finding is no evidence of an attack. It shows a configuration that allows one.
- The caller's statements are trusted. A wrong `Transport::Tls` hides the findings for plain transports.

## Synthetic examples

Hand-built packets, and the example packets printed in RFC 2865 section 7, RFC 5997 section 6 and RFC 6929 section 9.

## Acceptance cases

1. Payloads of 0, 19 and 20 bytes; length 19, 20, equal to, below and above the input; 4096 and 4097.
2. Attribute lengths 0, 1, 2, 255; one left-over byte; a value beyond the end.
3. The RFC example packets give the attribute counts and findings derived by hand in the tests.
4. Every finding has a test that triggers it and one that does not.
5. Message-Authenticator first, second, last, twice, of lengths 2, 17, 18, 19, and hidden in another attribute.
6. The same packet over UDP, TCP, TLS, DTLS, RADIUS/1.1 and an unknown transport.
7. Identity forms, including `@`, `@realm` without a dot, two `@`, a trailing NUL, invalid UTF-8.
8. Extended types: fragments complete, interrupted, missing, with the wrong length.
9. No name, address, password or key in any `Debug` or `Display` output; the limit with a damaged length is shown.
10. Arbitrary bytes never panic. Every parsed plain response without attribute 80 of length 18 is reported.

## Validation status

NOT_RUN.
