# Specification: embedded-sec-mud-policy

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-41 |

Written on 2026-12-23 before the code; revised after the self-review.

## Problem

With a Manufacturer Usage Description (MUD, RFC 8520) a manufacturer publishes which network communication a
device ("Thing") needs. A gateway, a test bench or an offline tool that already has flow metadata wants to
know whether an observed flow is covered by that description, and whether the description itself is sound.
Much of a MUD file cannot be decided from the file alone: `my-controller`, `local-networks` or a DNS name only
mean something in one deployment. An evaluator that quietly skips what it cannot resolve gives wrong answers.

## Non-goals

- **No signature verification.** The signature is a detached CMS file (RFC 8520 section 13). The caller verifies
  it and says so; otherwise every result carries a caveat.
- No enforcement, no download of MUD files, no discovery of MUD URLs (DHCP, LLDP, X.509).
- No JSON parser (see "Input").
- No DNS resolution, no class registration, no clock.
- No evaluation of MUD extensions. RFC 9761 (`ietf-mud-tls`, (D)TLS profiles) and RFC 9472 (`transparency`) are
  recognised only as declared extensions.
- No shadowing or redundancy analysis of entries; `embedded-sec-flow-acl` does that for local rules.

## Evidence of gap

Checked 2026-12-23. crates.io API, terms `mud`, `rfc8520`, `manufacturer usage description`, `mud file`,
`mud manager`, `ietf-mud`, `mud-url`, `mud profile`, `yang acl`, `rfc8519`, `iot network policy`, `yang`,
`access control list`, `acl`, `firewall policy no_std`; GitHub repository search `rfc8520`, `manufacturer usage
description` and `ietf-mud` with language Rust (0 results each); one general web search. All `mud` crates found
concern multi-user dungeon games. A negative search is not proof of absence.

| Candidate | Version | URL | What it does | What is missing | License |
|---|---|---|---|---|---|
| yang2 | 0.18.1 | https://crates.io/crates/yang2 | Rust bindings for the C library libyang2 | Host only; could validate a MUD file against the YANG modules but has no MUD semantics or flow evaluation | MIT |
| firewall-objects | 0.1.3 | https://crates.io/crates/firewall-objects | Network and service object types (from its description) | No MUD, no evaluation described | MIT |
| osMUD | `master` | https://github.com/osmud/osmud | MUD manager in C for OpenWRT, drives dnsmasq and the firewall | Not Rust, enforces, host daemon | Apache-2.0 |
| NIST-MUD | `master` | https://github.com/usnistgov/nist-mud | MUD implementation on the OpenDaylight SDN controller (Java) | Not Rust, SDN enforcement | NIST public domain statement |
| Cisco MUD-Manager | `master` | https://github.com/CiscoDevNet/MUD-Manager | MUD manager in C that returns RADIUS attributes | Not Rust, enforces | BSD-3-Clause |

The three reference implementations were read for behaviour only (READMEs; for osMUD also a keyword search in
`src/mudparser.c`). No code was copied. One observation shaped the design: the Cisco README says that
`my-controller` statements are *ignored* if no mapping is configured. For an observer that hides the reason why
a flow was not matched, so this crate returns a separate outcome instead.

In this repository, `embedded-sec-flow-acl` evaluates operator-written rules with literal addresses. It has no
abstractions, no external resolution, no RFC 8519 port operators and no initiator. Sharing code would couple two
small packages; only the masking arithmetic is similar.

Decision **CREATE**, no runtime dependencies.

## Normative sources

| Topic | Source |
|---|---|
| Root container, field rules | RFC 8520 sections 1.5, 2, 3.1-3.9, 7 |
| Abstractions | RFC 8520 sections 1.7, 4.1-4.8 |
| **Defaults** | RFC 8520 **section 5 and Appendix A** |
| DNS names | RFC 8520 section 8, in particular 8.2; erratum 9222 |
| Signature | RFC 8520 section 13 |
| Extensions | RFC 8520 sections 3.9 and 14; IANA MUD registry |
| ACL model, first match, empty matches | RFC 8519 sections 3, 4.1; port operators section 4.2 |
| List order | RFC 7950 section 7.7.7 |
| `date-and-time`, prefixes | RFC 6991 |
| JSON names of identities | RFC 7951 section 6.8 |

The task pointed to sections 3 and 8 for the implicit rules; they are in section 5 and Appendix A.

## Input/output formats

**Input: borrowed records, no JSON.** The caller parses the JSON with a parser of its choice and fills
`MudFile`, `Acl` and `Ace`. Reasons: a host tool has a JSON parser already; a bounded reader for nested YANG JSON
with caller-provided storage would be larger than the rest of the crate; and records can be `const` tables in
firmware. The mapping is written down in `docs/design.md` and shown in `examples/check_light_bulb.rs`.

One rule makes the mapping safe: **a match node or value that the records cannot express must be passed to
`Ace::with_unsupported_match`.** Dropping it would widen the entry. This includes misspelled or unprefixed names,
unknown operators, incomplete port ranges, a second container of the same choice and empty containers.

**Output:** `Evaluation` (outcome plus signature status) and `Finding` values given to a closure.

## Public API (sketch)

```rust,ignore
pub struct MudFile<'a>;  // new(version, mud_url, last_update, is_supported), with_*; evaluate, analyze
pub struct Acl<'a>;      // new(name, type, aces)
pub struct Ace<'a>;      // new(name, action), with_mud, with_ip, with_l4, with_unsupported_match
pub struct MudMatch<'a>; pub struct IpMatch<'a>; pub enum L4Match; pub enum PortMatch;
pub enum AclType<'a>; pub enum Action<'a>; pub enum Direction { FromDevice, ToDevice }
pub struct Network;      // new, parse, contains

pub struct Flow;         // new(thing, remote, transport)?, with_direction, with_initiator
pub enum Transport { Unknown, Protocol(u8), Tcp{..}, Udp{..}, Icmp{..} }

pub trait Resolver { fn lookup(&self, class: Class<'_>, remote: IpAddr) -> Membership; }
pub enum Membership { Member, NotMember, Unknown }
pub enum Class<'a>;      // Manufacturer, SameManufacturer, Model, LocalNetworks, Controller, MyController, DnsName
pub struct ClassTable<'a>; // a Resolver over a slice

pub enum SignatureStatus { NotVerified, VerifiedByCaller }
pub struct Evaluation<'a>; // outcome(), signature(), caveat()
pub enum Outcome<'a> { PermittedByFile(Basis), NotPermittedByFile(Basis), Undetermined { reason, entry } }
pub enum Reason<'a>;     // names what was missing
pub enum Finding<'a>;    // code(), severity()
```

## Semantics

1. The direction of the flow selects `from-device-policy` or `to-device-policy`. One call judges one direction;
   a conversation needs two.
2. Entries of the referenced lists are tried in order; the first match decides (RFC 8519 section 3). Criteria in
   one entry are ANDed (RFC 8520 section 2.1). An entry without criteria matches everything (RFC 8519 section 4.1).
3. Then the defaults (section 5, Appendix A), "AFTER all other explicit rules": **UDP** with remote port 53 to or
   from `controller urn:ietf:params:mud:dns`, and UDP with remote port 123 to or from
   `urn:ietf:params:mud:ntp`. DNS over TCP is not in Appendix A and is not permitted by default.
4. Everything else is not permitted (section 5).
5. `reject` counts as `drop` (section 2: MAY).
6. A list of type `ipv4-acl-type` or `ipv6-acl-type` applies only to that family, also for entries without an
   `ipv4`/`ipv6` container.
7. Abstractions and DNS names describe the remote side, that is, the destination in `from-device-policy` and the
   source in `to-device-policy` (section 2: the other side is implicit).
8. `direction-initiated` is a match criterion for TCP (section 4.8). If it does not match, evaluation goes on; a
   later entry can still permit the packet.

Three of these are readings of unclear text, not quotations:

- Rule 6. RFC 8519 calls the type the "primary intended type of match criteria" and says that an entry without
  matches matches "any packet". Taken literally, such an entry in an IPv4 list would also match IPv6. The separate
  IPv4 and IPv6 lists in RFC 8520 Appendix A suggest the reading used here.
- Rule 8. Section 4.8 says both that the node "matches packets when the flow was initiated in the corresponding
  direction" and that other packets towards the Thing "MUST be dropped". The second sentence could be read as a
  drop that no later entry can undo. The first describes a match, like every other node in `matches`.
- An L4 or IP record without criteria restricts the entry to that protocol or IP version. An *empty container in the
  file* has no meaning in YANG (RFC 7950 section 7.5.1; RFC 8519 section 4.1: "any packet will match that
  container"), so the mapping sends it to `with_unsupported_match` unless both readings agree.

### What cannot be decided

Every criterion yields yes, no or unknown. "No" wins over "unknown". An entry that might match is remembered and
evaluation continues. The final result is returned only if **no** remembered entry could have changed it;
otherwise the outcome is `Undetermined` with the reason and the entry. So a permitted or not-permitted outcome
holds for every possible value of what is unknown. The reverse does not hold: each entry is treated as if its
unknowns were independent of the others.

Reasons: direction, initiator, protocol, ports or ICMP type of the flow not known; class not resolved (names the
class); `same-manufacturer` with an unusable MUD URL; list missing or ambiguous; unsupported match, action, list
type or MUD version; an unusable match (below); a size limit.

An unknown direction always gives `Undetermined`, even if both policies would agree.

Deliberate deviations from the RFC, all towards "undetermined":

- Section 2 says a manager SHOULD ignore actions other than accept, drop and reject. Here a matching entry with
  such an action makes the outcome undetermined.
- Sections 3.9 and 14 say unknown nodes MUST be ignored and SHOULD raise an exception for the administrator.
  Ignoring a *match* node would widen the entry, so the entry's match is unknown; that is the exception.
- Section 8.2 forbids a DNS name for the Thing's own side but does not say what to do about it. Erratum 9222
  (status "Held for Document Update", so not normative) asks to reject the file, because dropping only the name
  would widen the entry. Here the entry is unusable, and the finding is an error.

### Unusable matches

`FamilyConflict` (IPv4 container in an IPv6 list, or a prefix of the other family), `ProtocolConflict` (`protocol`
17 with a `tcp` container), `InvertedPortRange` (RFC 8519: lower must not exceed upper), `ThingSideDnsName`,
`EmptyName`. They do not count as "does not match": a drop entry that silently never applies would be a hole.

## Findings

| Code | Finding | Severity | Source |
|---|---|---|---|
| MUD-001 | UnsupportedVersion | Error | 3.1 |
| MUD-002 | MudUrlNotHttps | Error | 1.5 MUST |
| MUD-003 | MudUrlInvalid | Error | RFC 3986 characters and authority; user information and percent-encoded hosts refused |
| MUD-004 | InvalidLastUpdate | Warning | 3.4, RFC 6991 |
| MUD-005 | CacheValidityOutOfRange | Error | 3.5, section 7 range 1..168 |
| MUD-006 | CacheValidityShort | Info | 3.5 RECOMMENDED at least 24 |
| MUD-007 | NotSupported | Warning | 3.6 |
| MUD-008 | SystemInfoTooLong | Info | 3.7 SHOULD NOT exceed 60 |
| MUD-009 | SignatureMissing | Warning | 13.1, 13.2 |
| MUD-010 | SignatureNotHttps | Warning | this crate |
| MUD-011 | SignatureOtherAuthority | Info | this crate |
| MUD-012 | ExtensionNotEvaluated | Warning | 3.9, 14 |
| MUD-013 | LimitExceeded | Error | this crate |
| MUD-014 | EmptyPolicy | Warning | 3.3, 5 |
| MUD-015 | MissingAcl | Error | section 7 leafref |
| MUD-016 | RepeatedReference | Info | section 7 list key |
| MUD-017 | OrderUnspecified | Warning | RFC 7950 section 7.7.7 |
| MUD-018 | DuplicateAclName | Error | RFC 8519 list key |
| MUD-019 | UnreferencedAcl | Warning | this crate |
| MUD-020 | UnsupportedAclType | Error | section 2 |
| MUD-021 | UnusableEntry | Error | see above |
| MUD-022 | ThingSideDnsName | Error | 8.2 MUST NOT |
| MUD-023 | ThingSideNetwork | Warning | section 2 |
| MUD-024 | UnsupportedMatch | Warning | section 2 |
| MUD-025 | UnsupportedAction | Warning | section 2 |
| MUD-026 | RejectAction | Info | section 2 |
| MUD-027 | IpAddressUsed | Warning | section 2 SHOULD |
| MUD-028 | CombinedAbstractions | Info | 2.1 |
| MUD-029 | BroadAccept | Warning | this crate |
| MUD-030 | AnyRemoteAccept | Info | this crate |

Notes:

- The YANG leaf `mud-signature` is optional and the RFC's own example omits it, while section 13 requires signing
  and retrieval through that leaf. Hence a warning, not an error.
- The RFC requires neither `https` nor the same authority for the signature; MUD-010 and MUD-011 are hints.
- MUD-014: the policy refers to no access list, or only to lists without entries. Section 3.3 wants both directions
  described; section 5 denies what is not permitted, except local DNS and NTP.
- MUD-017: `access-list` has no `ordered-by user`, so its order has no defined meaning. It is reported if a later
  list has the opposite effect of an earlier one for a common IP family. Whether the entries overlap is not examined.
  Evaluation uses the given order.
- MUD-027: also for an address in place of a DNS name or manufacturer, because `inet:host` allows both.
- MUD-029: accept, no restriction on the remote side, and neither ports nor a protocol other than TCP/UDP.
  MUD-030: the same, but limited to ports, ICMP or another protocol. The RFC's printer (section 1.7) is a legitimate
  case, hence only informational. `direction-initiated` is not considered.
- Thresholds of MUD-029 and MUD-030, so that a slightly different spelling makes no difference: a remote prefix of at
  most 3 bits is no restriction (two /1 prefixes, or 2000::/3, are the whole Internet), and a port criterion that more
  than 32768 ports satisfy is no limit (1 to 65535, `neq`, `gte` 1024). Entries split further are not recognised.

## Invariants

- `PermittedByFile` is never returned if an unknown fact could lead to a different result.
- Deterministic for a given file, flow and resolver.
- The resolver is asked only about the remote address, and only if the criteria on the packet itself do not
  exclude the entry.
- No panics, no recursion, no allocation.

## Resource limits

At most 64 lists, 64 references per direction and 256 entries per list; larger files are not evaluated
(`Reason::LimitExceeded`, MUD-013). These are this crate's limits; RFC 8520 section 16 only expects files and entry
counts to be small. `evaluate` needs at most 64 x (64 name comparisons + 256 entry tests) plus resolver calls.
Records live in the caller's memory. Sizes are not measured.

## Error model

`NetworkError` and `FlowError` for construction. Evaluation and analysis cannot fail. A flow with an IPv4-mapped
IPv6 address is refused (`FlowError::Ipv4Mapped`): IPv4 entries would not match it, so the caller has to decide
what it stands for.

## Dependencies / features

No runtime dependencies. `alloc` and `std` are reserved. Dev: `proptest = "1"`.

## Licensing rationale

Independently authored from the RFC text, `MIT OR Apache-2.0`. YANG node names are used as identifiers. No RFC code
component and no code of the reference implementations was copied.

## Threat model

- **Hostile MUD file** (RFC 8520 section 16 names this): bounded work, no panics, strings escaped in `Display`.
- **Forged or altered file:** not detected here. Results say so unless the caller states that the signature was
  verified.
- **Lying device:** a device may emit the MUD URL of another product (section 16). The caller has to bind URL and
  device; the crate cannot see that.
- **Wrong resolution:** stale DNS data or a wrong class assignment gives wrong results. Resolvers should answer
  `Unknown` when in doubt.
- **Over-trust:** "permitted by the file" means that the publisher described such a flow. It says nothing about
  what the flow carries.
- **Privacy:** `Debug` of `Flow` omits addresses. A MUD URL reveals the product.

## Synthetic examples

`https://lighting.example.com/bulb-a` with TCP 443 to `cloud.example.com`; addresses from RFC 5737 and RFC 3849.

## Acceptance cases

- A file with the structure of RFC 8520 section 9; both directions; `direction-initiated` in both directions.
- Each abstraction with member, non-member and unknown.
- An unknown that matters is named; an unknown that cannot matter does not disturb the result.
- Defaults: DNS and NTP, overridden by drop, unresolved, DNS over TCP not included.
- Every finding, every defect, every port operator at its boundaries, every limit at max and max + 1.
- Properties: agreement with an independent reference model; determined outcomes hold for every completion of the
  unknowns; no panics on arbitrary strings.

## Validation status

NOT_RUN. Nothing has been compiled or executed.
