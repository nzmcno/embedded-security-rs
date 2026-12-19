# Specification: embedded-sec-snmp-metadata

| Field | Value |
|---|---|
| Priority | P1 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | SPECIFIED (later STATIC_REVIEWED, see `reports/agent-20.md`) |
| Validation | NOT_RUN |
| Owner | agent-20 |

## Problem

Defensive sensors and diagnostic firmware on small devices (ESP32-S3 class, no heap
assumed) are sometimes handed SNMP messages: captured by an authorized sensor,
replayed from a sanitized fixture, or produced by the device's own agent. The
operator needs two answers without allocating and without ever retaining the
SNMPv1/v2c community string (which is a cleartext shared secret):

1. Is the message well-formed BER for SNMP, and if not, exactly why (indefinite
   length, over-long length, truncation, non-minimal INTEGER, OID arc overflow,
   trailing data, nesting too deep, too many variable bindings)?
2. Which security-relevant metadata does it carry: version, community length and
   whether the community equals one of a caller-supplied list of known default
   strings (compared in constant time), PDU type, request-id, error-status /
   error-index, GetBulk parameters, requested OIDs, SNMPv3 msgFlags
   (auth/priv/reportable), security model, USM user-name length, authoritative
   engine ID length and format octet. A policy layer turns this into typed
   findings, and a tally accumulates distributions (e.g. error-status counts).

## Non-goals

- Sending, answering or relaying SNMP; acting as manager or agent.
- Authenticating or decrypting SNMPv3 (no HMAC verification, no key
  localisation, no privacy decryption). Encrypted scoped PDUs are reported by
  length only.
- Guessing, brute-forcing or recovering community strings or USM credentials.
  The library never stores community bytes, user names, authentication or
  privacy parameters; only lengths and a constant-time equality *boolean*
  against strings the caller already knows.
- MIB resolution (OID → name), SMI type checking against a MIB, value rendering.
- SNMP over TCP/TLS/DTLS (RFC 3430, RFC 6353) framing; the input is a single
  BER-encoded message as carried in one UDP datagram.
- Encoding/building SNMP messages.

## Evidence of gap

Checked 2026-12-19 via the crates.io API (`/api/v1/crates?q=...`,
`/api/v1/crates/<name>/<version>`, `/dependencies`) and the docs.rs source view
of `src/lib.rs`. Nothing was compiled or executed.

| Crate | Version | URL | License | no_std evidence | What is missing |
|---|---|---|---|---|---|
| `snmp-parser` (rusticata) | 0.11.0 | https://crates.io/crates/snmp-parser | MIT/Apache-2.0 | no `no_std` attribute in `src/lib.rs`; depends on `nom` 7, `asn1-rs` 0.7, `thiserror`; `SnmpGenericPdu.var: Vec<SnmpVariable>` | Requires std + heap; community kept as a borrowed `&str` with derived `Debug` (leaks it); no policy/findings |
| `snmp` | 0.2.2 | https://crates.io/crates/snmp | MIT/Apache-2.0 | `use std::...` and `UdpSocket` in `src/lib.rs` | Synchronous client; std networking |
| `snmp-min` | 0.1.0 | https://crates.io/crates/snmp-min | MIT | no `no_std` attribute; `Vec<` used in `src/lib.rs` | v1/v2c codec only, heap; no v3 metadata |
| `packet-dissector-snmp` | 0.6.3 | https://crates.io/crates/packet-dissector-snmp | MIT OR Apache-2.0 | no `no_std` attribute; `Vec<` used | Dissector-tree output, heap; no findings |
| `rasn-snmp` | 0.30.0 | https://crates.io/crates/rasn-snmp | MIT OR Apache-2.0 | `rasn` is `no_std` but uses `extern crate alloc` | Decodes into owned heap types; large derive-based framework; no findings |
| `csnmp` | 0.6.0 | https://crates.io/crates/csnmp | CC0-1.0 | depends on `tokio` | Async client |
| `snmpify` | 0.2.0 | https://crates.io/crates/snmpify | MIT | default feature `client` pulls `tokio` | Client/trap receiver; heap |
| `async-snmp`, `snmp2`, `trishul-snmp` | various | crates.io | various | async/std clients | Not passive analyzers |

General BER crates (`der-parser` 10.0.0, `asn1-rs` 0.8.0-beta.2, `rasn` 0.30.0,
`berkit` 0.1.0) were noted; `der-parser`/`asn1-rs` are nom-based and default to
std; `rasn` requires `alloc`. A ~300-line bounded reader for the SNMP subset of
X.690 is smaller than any bridge and keeps the core dependency-free apart from
`subtle`.

Negative/partial search results are not proof that no suitable crate exists.

Decision: **CREATE** a zero-allocation bounded BER subset reader, an SNMP
metadata extractor, and a policy/tally layer. Dependency: `subtle` 2.6 (RustCrypto
ecosystem, BSD-3-Clause) for constant-time comparison of the community string.

## Public API (sketch)

```rust,ignore
pub mod ber { pub fn read_tlv(&[u8]) -> Result<(Tlv, &[u8]), Error>; pub fn decode_i64(&[u8]) -> Result<i64, Error>; pub fn decode_u64(..); pub fn decode_u32(..); pub const MAX_DEPTH: u8; }
pub struct Limits { pub max_message_len: usize, pub max_varbinds: usize, pub max_oid_arcs: usize }
pub struct ParseOptions<'k> { pub limits: Limits, pub known_default_communities: &'k [&'k [u8]] }
pub struct Message<'a>;   // Message::parse(bytes, &ParseOptions) -> Result<Message, Error>
impl Message<'_> { fn version(); fn community() -> Option<CommunityInfo>; fn v3() -> Option<&V3Info>; fn pdu() -> Option<&Pdu> }
pub struct CommunityInfo;  // len(), matches_known_default()  -- never the bytes
pub struct V3Info<'a>;      // msg_id, max_size, flags: MsgFlags, security_model, usm: Option<UsmInfo>, scoped_pdu: ScopedPduInfo
pub struct EngineId<'a>;    // redacting Debug; len(), format(), enterprise(), as_bytes()
pub struct Pdu<'a>;         // pdu_type(), fields() -> PduFields, varbinds() -> VarBindList
pub struct VarBindList<'a>; // len(), iter() -> VarBinds (lazy, bounded, Result items)
pub struct Oid<'a>;         // arcs(), write_dotted(&mut [u8]) -> Result<usize, Error>, Display
pub enum Value<'a> { Integer(i64), OctetString{len}, Null, ObjectIdentifier(Oid), IpAddress, Counter32(u32), Gauge32(u32), TimeTicks(u32), Opaque{len}, Counter64(u64), NoSuchObject, NoSuchInstance, EndOfMibView, Unknown{tag,len} }
pub struct Policy { pub max_bulk_repetitions: i64, pub report_error_status: bool }
pub enum Finding { Malformed(Error), UnknownVersion(i64), CommunityAuthentication(Version), KnownDefaultCommunity, PduNotValidForVersion{..}, SetRequest, ErrorStatus{..}, BulkRepetitionsAboveLimit{..}, V3NoAuthNoPriv{discovery}, V3AuthNoPriv, V3PrivWithoutAuth, V3PrivacyMismatch{..} }
pub fn evaluate(&Message, &Policy) -> Findings;
pub fn assess(&[u8], &ParseOptions, &Policy) -> Findings;
pub struct Tally;           // observe(&Message), observe_malformed(Error), error_status_count(ErrorStatus)
```

## Input/output formats

Input: one SNMP message, BER as restricted by RFC 3417 §8 (paraphrase: only the
definite length form; primitive encodings for simple types). Supported
structures (paraphrased from the cited RFCs):

- RFC 1157 §4 (v1) and RFC 1901 §3 (v2c): `SEQUENCE { version INTEGER, community OCTET STRING, data PDU }`, version 0 = v1, 1 = v2c.
- RFC 3416 §3: PDUs with context tags `[0]` GetRequest (A0), `[1]` GetNextRequest
  (A1), `[2]` Response (A2), `[3]` SetRequest (A3), `[5]` GetBulkRequest (A5),
  `[6]` InformRequest (A6), `[7]` SNMPv2-Trap (A7), `[8]` Report (A8); common
  body `request-id, error-status (or non-repeaters), error-index (or
  max-repetitions), variable-bindings`.
- RFC 1157 §4.1.6: `[4]` Trap-PDU (A4) `enterprise, agent-addr, generic-trap, specific-trap, time-stamp, variable-bindings`.
- RFC 3412 §6: v3 `SEQUENCE { msgVersion 3, msgGlobalData SEQUENCE { msgID, msgMaxSize, msgFlags OCTET STRING (SIZE(1)), msgSecurityModel }, msgSecurityParameters OCTET STRING, msgData CHOICE { plaintext ScopedPDU, encryptedPDU OCTET STRING } }`.
- RFC 3414 §2.4: `UsmSecurityParameters ::= SEQUENCE { msgAuthoritativeEngineID, msgAuthoritativeEngineBoots, msgAuthoritativeEngineTime, msgUserName, msgAuthenticationParameters, msgPrivacyParameters }`.
- RFC 3411 §5 `SnmpEngineID` textual convention: format octet interpretation.
- Application types (RFC 2578 §7.1 / RFC 3416 §3): IpAddress `[APPLICATION 0]` (0x40), Counter32 (0x41), Gauge32/Unsigned32 (0x42), TimeTicks (0x43), Opaque (0x44), Counter64 (0x46); exceptions noSuchObject (0x80), noSuchInstance (0x81), endOfMibView (0x82).

Output: borrowed views plus small `Copy` values; findings in a fixed-capacity
`Findings` (8 entries); OID dotted text written into a caller buffer.

## Invariants

- Never stores or exposes community bytes; `CommunityInfo` holds only `len` and
  `matches_known_default`. The match is computed at parse time with
  `subtle::ConstantTimeEq` over every candidate (no early exit). `subtle`
  short-circuits on *length* mismatch; the community length is exposed anyway.
- USM user name, authentication and privacy parameters: lengths only.
- Engine IDs are identifiers: `EngineId` `Debug` prints only length and format.
- No `unsafe`, no panics, no allocation, no recursion. All loops are bounded by
  input length, `Limits`, or `ber::MAX_DEPTH` (8).
- A successfully parsed `Message` has had every variable binding validated;
  `VarBinds` still yields `Result` and fuses after the first error.

## Resource limits

`Limits::DEFAULT`: `max_message_len` 65 507 (max UDP/IPv4 payload),
`max_varbinds` 128, `max_oid_arcs` 128 (RFC 2578 §3.5 limit on sub-identifiers).
Long-form length: at most 4 length octets. Nesting depth: 8. INTEGER: ≤ 8
content octets (i64); unsigned application types ≤ 9 (leading 0x00).
`Message` is a few hundred bytes on the stack (estimate, not measured); work is
O(input length).

## Error model

`Error` (`#[non_exhaustive]`, `Copy`, `Display`, `core::error::Error`):
`Truncated`, `IndefiniteLength`, `LengthTooLong`, `HighTagNumber`,
`UnexpectedTag{expected,found}`, `TrailingData`, `DepthExceeded`,
`InvalidInteger`, `NonMinimalInteger`, `IntegerOverflow`, `ValueOutOfRange`,
`InvalidNull`, `InvalidOid`, `OidArcOverflow`, `TooManyOidArcs`,
`TooManyVarBinds`, `MessageTooLarge`, `InvalidIpAddress`, `InvalidMsgFlags`,
`BufferTooSmall`. Unknown versions, PDU tags, error-status, generic-trap,
security models and value tags map to `Unknown(..)` variants instead of failing
where the structure allows.

## Dependencies / features

| Dependency | Version req | Optional | Why |
|---|---|---|---|
| `subtle` | `2.6`, `default-features = false` | no | constant-time community comparison |
| `proptest` | `1` (dev) | dev only | never-panic and round-trip properties |

Features `alloc`/`std`: reserved, currently no effect.

## Licensing rationale

Independently authored from RFC 1157, 1901, 3411, 3412, 3414, 3416, 3417, 2578
and ITU-T X.690 (cited and paraphrased, no text copied). No code copied from
net-snmp, Wireshark or rusticata. `subtle` is BSD-3-Clause (permissive).

## Threat model

Adversarial bytes from the network: deep nesting, huge declared lengths,
indefinite lengths, 9+ byte integers, OID sub-identifier overflow, thousands of
varbinds, trailing garbage. Each is bounded and returns a typed error. Secret
leakage: community strings must not reach logs via `Debug`/`Display` — the
library has nowhere to store them. Timing: community comparison is constant
time with respect to content for each candidate of equal length. Out of scope:
side channels of the caller's own handling of the input buffer (callers should
zeroize their receive buffers if required).

## Synthetic examples

- v2c GetRequest, community `public`, request-id 1, varbind `1.3.6.1.2.1.1.1.0 = NULL` (40 bytes, hand-derived in `tests/messages.rs`).
- v1 SetRequest, v1 Trap, v2c GetBulk with max-repetitions 1000, v2c Response with error-status `noSuchName`.
- v3 noAuthNoPriv discovery (empty engine ID and user), v3 authNoPriv, v3 authPriv with encrypted PDU, v3 privacy flag without auth.
- Engine IDs use IANA PEN 32473 (reserved for documentation, RFC 5612).

## Acceptance cases

1. The 40-byte v2c vector parses: version v2c, community len 6, PDU GetRequest, request-id 1, one varbind with name `1.3.6.1.2.1.1.1.0` and value `Null`.
2. With `known_default_communities = ["public"]` the community matches; with `["private"]` it does not; `Debug` of the message never contains `public`.
3. Indefinite length (0x80) → `IndefiniteLength`; 0x85 length → `LengthTooLong`; every truncation of the vector → error, never panic.
4. INTEGER `00 01` → `NonMinimalInteger`; 9-byte INTEGER → `IntegerOverflow`.
5. OID sub-identifier > u32 → `OidArcOverflow`; leading `0x80` → `InvalidOid`.
6. `max_varbinds + 1` varbinds → `TooManyVarBinds`.
7. Findings: v1/v2c → `CommunityAuthentication`; default community → `KnownDefaultCommunity`; A3 → `SetRequest`; v3 flags 0 → `V3NoAuthNoPriv`; flags 1 → `V3AuthNoPriv`; flags 2 → `V3PrivWithoutAuth`; GetBulk max-repetitions above policy → `BulkRepetitionsAboveLimit`; malformed → `Malformed`.
8. Tally counts error-status per code.
9. Property: arbitrary bytes never panic; INTEGER and OID encode/decode round trips.

## Validation status

NOT_RUN.
