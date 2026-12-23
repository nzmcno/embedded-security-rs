# Specification: embedded-sec-eap-policy

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-49 |
| Date | 2026-12-23 |

## Problem

In an 802.1X network (wired, or WPA-Enterprise) the EAP exchange before the link is protected shows which
authentication methods the server offers, which the client refuses, and which one both use. The operator of such a
network, or the developer of a device that joins it, wants to check this against a policy: for example with their own
test device at their own access point. No small, allocation-free Rust crate was found that does it.

## Non-goals

- No sending, no EAP peer or server, no function that builds a packet outside of test code.
- No challenge, response, hash, nonce, key or MIC is stored, returned or printed. The parsers return owned metadata
  without references into the input.
- No reassembly of fragmented TLS messages. No certificate evaluation (`embedded-sec-certificate-summary`) and no cipher
  suite evaluation (`embedded-sec-tls-policy`).
- No RADIUS, no Ethernet or 802.11 header parsing. The input starts at the EAPOL or EAP header.
- No evaluation of EAPOL-Key, MKA, announcements, or EAP re-authentication (RFC 6696). EAPOL-Key frames are counted and
  re-authentication is reported as not evaluated. MKA, announcements and ASF alerts are skipped without a finding.

## Evidence of gap

Checked 2026-12-23 through the crates.io API (terms `eap`, `eapol`, `802.1x`, `8021x`, `dot1x`, `radius-eap`, `peap`,
`eap-tls`, `eap authentication`, `wpa-supplicant`, `supplicant`, `wifi enterprise`, `radius parser`, `nai rfc7542`). A
negative search is not proof of absence. "Source" means that files of the repository were read at the named commit or
branch; other rows rest on metadata.

| Crate | Version | What it offers | What is missing here | License, MSRV |
|---|---|---|---|---|
| [packet-dissector-eap](https://crates.io/crates/packet-dissector-eap) | 0.6.3 | EAPOL and EAP dissector: header, identity, Nak list, expanded types, TLS flags, SIM/AKA attributes (source, commit `4b316eb6`) | Returns identity, challenge and response bytes as fields; no session state, no TLS hello, no rating; its core crate uses `Vec` and has no `no_std` attribute | MIT OR Apache-2.0, 1.85 |
| [jflib-eapm](https://crates.io/crates/jflib-eapm), [jflib-netpkt](https://crates.io/crates/jflib-netpkt) | 0.2.2 | EAP-MD5 and EAP-pwd state machines; `netpkt::eap::Packet` is `no_std` with `alloc` (source, commit `67790e62`) | Copies the type data into a `Vec`; no TLS-based methods, no policy | MIT OR Apache-2.0; `jflib-netpkt` also MPL-2.0; 1.98 |
| [supplicant-rs](https://crates.io/crates/supplicant-rs) | 0.1.0 | Announces a WPA supplicant | `src/eapol.rs` holds a comment only (source, branch `main`) | Apache-2.0, 1.75 |
| [radius-tokio](https://crates.io/crates/radius-tokio), [radius-tokio-eap](https://crates.io/crates/radius-tokio-eap) | 0.1.0 | RADIUS server with an EAP header view and EAP server methods (source, commit `53b6d14d`) | Server role, `std` and `tokio`; no observer, no rating | BSD-2-Clause, 1.83 |
| [shuli-wired](https://crates.io/crates/shuli-wired) and its core | 0.5.0 | Wired 802.1X client (source, branch `main`) | Peer role, `std`, `Vec` | Apache-2.0, 1.96 |
| [packet_parser](https://crates.io/crates/packet_parser), [crafter](https://crates.io/crates/crafter), [wiry-core](https://crates.io/crates/wiry-core) | 13.5.0, 0.3.5, 0.1.0 | General packet libraries with EAPOL parts (file lists only) | Not read; no method policy in their descriptions | MIT |
| [wpa_core](https://crates.io/crates/wpa_core) | 33.0.0 | `no_std` supplicant for WPA-Personal and OWE | No 802.1X by its description | BSD-2-Clause, 1.89 |

`packet-dissector-eap` comes closest on the parser side. It hands out exactly the bytes this package must not hand out,
and it needs an allocator. Decision **CREATE**, without dependencies.

## Sources

All read on 2026-12-23.

| Source | Used for |
|---|---|
| RFC 3748 | Packet format, identifiers, Nak, expanded types, notification, Success and Failure, MD5, OTP, GTC |
| [IANA EAP registry](https://www.iana.org/assignments/eap-numbers/), last updated 2026-12-03 | Method numbers and names, packet codes, provisioning identifiers |
| RFC 5216, RFC 9190 | EAP-TLS framing; client certificate readable below TLS 1.3 |
| RFC 5281, RFC 4851, RFC 9930 | TTLS, FAST and TEAP framing. **RFC 9930 (February 2026) obsoletes RFC 7170** for TEAP |
| RFC 9427 | TLS 1.3 for the other TLS-based methods; anonymous outer identities |
| RFC 4186, RFC 4187, RFC 9048 | EAP-SIM, EAP-AKA, EAP-AKA': attributes, IMSI-based usernames |
| RFC 5931, RFC 9140, RFC 9965 | EAP-pwd ID message; EAP-NOOB; `eap.arpa` provisioning identities |
| RFC 7542 | NAI syntax and username privacy |
| RFC 9846 (July 2026, obsoletes RFC 8446) section 4.3.1; RFC 8996 | `supported_versions`; TLS 1.0 and 1.1 must not be used |
| hostapd/wpa_supplicant (BSD), commit `6ab70d2c` | How real peers and servers read the packets; packet types of EAPOL; SIM identity prefixes; `wpa_supplicant.conf` |
| ESP-IDF, commit `910013c2` | `esp_eap_client.c`, `eap.c`, `tls_mbedtls.c`: identity and CA certificate settings |
| CVE-2003-1096; CVE-2019-9495, -9497, -9498, -9499; CVE-2023-52160 | LEAP; EAP-pwd implementations; PEAP without certificate check |
| [Microsoft Security Advisory 2743314](https://learn.microsoft.com/en-us/security-updates/securityadvisories/2012/2743314) | MS-CHAPv2 outside a tunnel. It names PPTP only; the step to EAP is a conclusion of this package |

IEEE 802.1X itself is not freely available and **was not read**. The EAPOL header, versions and packet types 0 to 5 come
from hostapd; types 6 to 8 come from the comments of `packet-dissector-eap`, which cite IEEE 802.1X-2020, 11.3.2. PEAP has
no RFC; the framing follows hostapd and draft-josefsson-pppext-eap-tls-eap. LEAP has no public specification.

## Public API (sketch)

```rust
pub fn parse_eapol(frame: &[u8]) -> Result<EapolInfo, Error>;
pub fn parse_eap(packet: &[u8]) -> Result<EapInfo, Error>;

pub struct Exchange { /* fixed size, Copy */ }
impl Exchange {
    pub fn new() -> Self;
    pub fn observe_eapol(&mut self, frame: &[u8]) -> Result<EapolInfo, Error>;
    pub fn observe_eap(&mut self, packet: &[u8]) -> Result<EapInfo, Error>;
    // accessors: offered, requested, selected, succeeded, identities, tls versions, counters
}

pub struct EapPolicy<'p> { min_rating, allowed, min_tls, allow_visible_identity }
pub fn assess(exchange: &Exchange, policy: &EapPolicy<'_>, sink: impl FnMut(Finding));
```

## Input and output formats

Input: one EAPOL frame from its version byte, or one EAP packet from its code byte, per call, in the order they were
sent. Bytes after the length field are padding and ignored (RFC 3748 section 4). One `Exchange` holds one client; the
caller separates clients. Output: metadata and findings. Everything returned is owned, `Copy`, and has no lifetime.

## Method ratings

**The ratings are the judgement of this package**, derived from the cited statements. No standard ranks EAP methods.

| Method (type) | Rating | Reason | Reference |
|---|---|---|---|
| MD5-Challenge (4) | Weak | no server authentication, no keys, password open to offline guessing | RFC 3748 5.4 |
| OTP (5) | Weak | no server authentication, no keys | RFC 3748 5.5 |
| GTC (6) | Weak | credential readable outside a tunnel | RFC 3748 5.6 |
| LEAP (17) | Weak | password open to offline guessing | CVE-2003-1096 |
| EAP-MSCHAPv2 (26, 29) | Weak | without a tunnel, a recorded login can reveal the credentials | Microsoft advisory 2743314 (about PPTP) |
| EAP-SIM (18) | Legacy | key strength can fall to the level of GSM | RFC 4186 13 |
| EAP-FAST (43) | Legacy | tunnel may be set up without server authentication; TEAP is the successor on the standards track | RFC 4851 3.2, RFC 9930 |
| TTLS (21), PEAP (25), TEAP (55) | Conditional | as good as the certificate check of the client and the inner method, both not visible | RFC 5281 14.1; CVE-2023-52160; RFC 9930 3.11.3 |
| EAP-pwd (52) | Conditional | no offline guessing by design, but implementations needed fixes in 2019 | RFC 5931 7; CVE-2019-9497 to 9499 |
| EAP-NOOB (56) | Conditional | rests on an out-of-band step by the user | RFC 9140 6.1 |
| EAP-TLS (13) | Acceptable | certificates on both sides, no password | RFC 5216, RFC 9190 |
| EAP-AKA (23), EAP-AKA' (50) | Acceptable | mutual authentication with a 128-bit key | RFC 4187 13, RFC 9048 7 |
| all others | Unrated | not evaluated by this package | |

MD5, OTP, GTC and MSCHAPv2 are rated as **outer** methods. Inside a tunnel they are not visible.

Order from worst to best: Weak, Legacy, Unrated, Conditional, Acceptable. An unrated method may be fine; a legacy one is
known not to be.

An expanded type with vendor 0 and a type below 256 is the same method as the one-byte type (RFC 3748 section 5.7).

## TLS version

- Only a message that starts in the packet at hand is read: the record header, the handshake header, and the hello up to
  `supported_versions`. If the extension or the end of the extension list is not in the first fragment or in the first
  record, the version is unknown.
- ClientHello with the extension: all listed versions; GREASE values are ignored, other unknown values are flagged.
  A list of nothing but GREASE leaves the version unknown.
  Without it: the legacy field is the highest version, at most TLS 1.2.
- ServerHello with the extension: only `0x0304` is accepted. Without it: the legacy field, which must be below 1.3. A
  legacy field `0x0303` with a TLS 1.3 extension is therefore TLS 1.3.
- A packet with the start flag from the server carries no TLS data (FAST and TTLS may put other data there).

## Identity classes

| Class | Rule | anonymised / user part / permanent SIM identity |
|---|---|---|
| Anonymous | empty; `@realm`; `anonymous`, with or without realm, any letter case | yes / no / no |
| UserPart | any other user part, including `host/...`, `DOMAIN\user`, and encrypted names | no / yes / no |
| SimPermanent | only digits: at least 6 with a 3GPP realm or in a SIM/AKA attribute; otherwise 14 or 15 digits, or 16 with a leading 0, 1 or 6 | no / yes / yes |
| SimTemporary | with a 3GPP realm or in a SIM/AKA attribute: leading 2, 3, 4, 5, 7 or 8 and not only digits | no / no / no |
| Provisioning | registered name in `eap.arpa`, or in `eap-noob.arpa` | no / no / no |
| Unknown | not UTF-8, control characters, a decorated name with an empty or anonymous rest, or an anonymous name with an invalid realm | unknown |

The realm starts after the last `@`. The digit rules and their limits are choices of this package. The prefixes for
temporary identities are examples in the RFCs and constants in hostapd.

## Invariants

- No panic on any input. No allocation. No recursion. Work is linear in the packet length.
- No returned type holds a slice, a string or an array of input bytes.
- Every method seen is accepted by the policy or leads to a finding. A method that does not fit the fixed storage leads to
  `EAP-LIMIT`.
- A selected TLS-based method leads to `EAP-SERVER-CHECK-UNSEEN`, whatever the policy.
- A selected TLS-based method without a known version on either side leads to `EAP-TLS-UNKNOWN`.
- An exchange without any method leads to `EAP-NO-METHOD`.

## Resource limits (estimates, not measured)

`Exchange` about 700 bytes and `EapInfo` about 110 bytes on a 32-bit target. At most 4 vendor-specific methods per set
and 8 different method changes. Counters saturate at 65 535.

## Error model

`Error` says why a packet cannot be read. If the type of the packet was readable but its content was not, the parser
returns the metadata with `defect` set, so that the method is still counted. `assess` cannot fail.

## Dependencies and features

None. `alloc` and `std` are reserved. Dev: `proptest`. Fuzzing: `libfuzzer-sys`.

## Licensing rationale

Own work from public specifications, MIT OR Apache-2.0. hostapd (BSD) and the crates above were read for behaviour,
nothing was copied. No Wireshark or FreeRADIUS source was opened.

## Threat model

- Hostile frames: bounds checks, fixed storage, no recursion.
- Theft of authentication material from the results: they do not contain any while the framing is intact. If the caller
  passes misaligned data, several payload bytes can be read as type or version numbers; see `SECURITY.md`.
- Anyone within reach can forge EAP packets, which are not authenticated. Findings describe the supplied bytes.
- Not visible: whether the client checks the server certificate, and the inner method.

## Synthetic examples

All fixtures are written by hand with invented names (`example.org`, IMSI `001011234567890` in the test network 001-01).

## Acceptance cases

Offered, refused, selected; the same with expanded types; downgrade by Nak; retransmission; every identity class;
`supported_versions` in both directions; missing in the fragment; start flag; Success after nothing, after a Nak, after
a method, after a gap; late copies of Responses; two sessions; truncation at every byte; no payload bytes in `Debug` output; capacity limits.

## Validation status

NOT_RUN.
