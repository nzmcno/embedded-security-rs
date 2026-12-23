# embedded-sec-mud-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

With a Manufacturer Usage Description (MUD, [RFC 8520](https://www.rfc-editor.org/rfc/rfc8520)) a manufacturer
publishes which network communication a device needs. This crate models such a file, reports problems in it, and
checks observed flows against it. For authorized, defensive use in gateways, test benches and offline tools that
already have flow metadata.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

What it does not do:

- **It does not verify the signature of the file.** The signature is a detached CMS file. Every result says so
  unless you pass `SignatureStatus::VerifiedByCaller`.
- It enforces nothing, downloads nothing and resolves no names.
- It has no JSON parser. You fill the records from your own; see "From JSON to records".

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |

## Example

```rust,ignore
use embedded_sec_mud_policy::{
    Class, ClassEntry, ClassTable, Direction, Flow, Network, Outcome, SignatureStatus, Transport,
};

file.analyze(|finding| println!("{finding}"));

let cloud: [Network; 1] = ["198.51.100.0/28".parse()?];
let entries = [ClassEntry::new(Class::DnsName("cloud.example.com"), &cloud)];
let resolver = ClassTable::new(&entries);

let flow = Flow::new(
    "192.0.2.10".parse()?,   // the device
    "198.51.100.5".parse()?, // its peer
    Transport::Tcp { thing_port: 50_000, remote_port: 443 },
)?
.with_direction(Direction::FromDevice)
.with_initiator(Direction::FromDevice);

match file.evaluate(&flow, &resolver, SignatureStatus::NotVerified).outcome() {
    Outcome::PermittedByFile(basis) => println!("described by the manufacturer: {basis}"),
    Outcome::NotPermittedByFile(basis) => println!("not described: {basis}"),
    Outcome::Undetermined { reason, .. } => println!("cannot tell: {reason}"),
}
```

`examples/check_light_bulb.rs` shows a complete file with its JSON text.

## Reading the outcomes

| Outcome | Meaning | Not |
|---|---|---|
| `PermittedByFile` | the publisher of the file described such a flow | proof of good behaviour, or that the file is genuine or belongs to this device |
| `NotPermittedByFile` | an entry drops it, or nothing lists it | proof of an attack; the description may be incomplete |
| `Undetermined` | something is missing that could change the result; `reason` names it | either of the other two |

The first two hold whatever the value of anything that is still unknown.

One call judges one direction. For a conversation, evaluate the flow with both directions.

### What you have to supply

A MUD file mostly names groups of hosts, not addresses. Answer through the `Resolver` trait, or with a
`ClassTable`:

| In the file | `Class` | Who knows it |
|---|---|---|
| `my-controller` | `MyController` | administrator |
| `controller` | `Controller` | administrator; `urn:ietf:params:mud:dns` and `...:ntp` are the local DNS and NTP servers |
| `local-networks` | `LocalNetworks` | administrator; the RFC suggests the local subnet |
| `manufacturer`, `same-manufacturer`, `model` | `Manufacturer`, `SameManufacturer`, `Model` | inventory of the MUD URLs of other devices |
| `src-dnsname`, `dst-dnsname` | `DnsName` | DNS answers that the device received |

Answer `Unknown` when in doubt. "Not configured" is not "not a member". An entry of a `ClassTable` has to be complete for
IPv4 and IPv6: whatever is not in it is not a member.

The direction of the flow, who opened a TCP connection, ports hidden by fragmentation and so on also stay unknown
until you set them. Never use placeholders such as port 0.

### Defaults

After all entries, RFC 8520 section 5 and Appendix A permit UDP port 53 to and from the local DNS servers and UDP
port 123 to and from the local NTP servers. DNS over TCP is not included. Everything else is denied. A `drop` entry
overrides the defaults.

## From JSON to records

`docs/design.md` has the complete table. The important rule: **a match node without a field in the records, or with a
value that does not fit, must go to `Ace::with_unsupported_match`.** If you drop it, the entry matches more than the
manufacturer wrote. This includes unknown operators, a second transport container and empty containers.

## Findings

| Code | Finding | Severity |
|---|---|---|
| MUD-001 | `UnsupportedVersion` | Error |
| MUD-002 | `MudUrlNotHttps` | Error |
| MUD-003 | `MudUrlInvalid` | Error |
| MUD-004 | `InvalidLastUpdate` | Warning |
| MUD-005 | `CacheValidityOutOfRange` (1 to 168 hours) | Error |
| MUD-006 | `CacheValidityShort` (below 24 hours) | Info |
| MUD-007 | `NotSupported` | Warning |
| MUD-008 | `SystemInfoTooLong` (over 60 characters) | Info |
| MUD-009 | `SignatureMissing` | Warning |
| MUD-010 | `SignatureNotHttps` | Warning |
| MUD-011 | `SignatureOtherAuthority` | Info |
| MUD-012 | `ExtensionNotEvaluated` | Warning |
| MUD-013 | `LimitExceeded` | Error |
| MUD-014 | `EmptyPolicy` | Warning |
| MUD-015 | `MissingAcl` | Error |
| MUD-016 | `RepeatedReference` | Info |
| MUD-017 | `OrderUnspecified` | Warning |
| MUD-018 | `DuplicateAclName` | Error |
| MUD-019 | `UnreferencedAcl` | Warning |
| MUD-020 | `UnsupportedAclType` | Error |
| MUD-021 | `UnusableEntry` | Error |
| MUD-022 | `ThingSideDnsName` | Error |
| MUD-023 | `ThingSideNetwork` | Warning |
| MUD-024 | `UnsupportedMatch` | Warning |
| MUD-025 | `UnsupportedAction` | Warning |
| MUD-026 | `RejectAction` | Info |
| MUD-027 | `IpAddressUsed` | Warning |
| MUD-028 | `CombinedAbstractions` | Info |
| MUD-029 | `BroadAccept` | Warning |
| MUD-030 | `AnyRemoteAccept` | Info |

The specification lists the RFC section behind each one. MUD-009 also applies to the RFC's own example: the node is
optional in the data model, while section 13 requires a signature.

## Resource use (estimates, not measurements)

- No heap, no recursion. The records are borrowed and can be `const` tables in flash.
- `evaluate`: linear in the number of entries of the lists the policy refers to, plus a name search per reference
  and calls to your resolver.
- Limits: 64 access lists, 64 references per direction, 256 entries per list. A larger file is reported and not
  evaluated.

## Limitations and unsupported cases

- Compare the MUD URL that the device announced with the one in the file, and decide how far you trust the
  announcement. A device can claim to be another product (RFC 8520 section 16). The crate sees neither.
- `last-update` is checked for its form only; the crate has no clock. Cache expiry is up to you.
- The order of several access lists in one policy has no defined meaning in YANG. Evaluation uses the order you give;
  MUD-017 reports lists that may contradict each other. It does not examine whether their entries overlap.
- Where RFC 8520 tells a manager to ignore an unknown node or action, an entry that contains one makes the outcome
  `Undetermined` instead. Ignoring it could widen the entry.
- `Undetermined` names one reason. There may be more. It can also appear although every possible answer leads to the same
  result, for example if two entries depend on the same unresolved class.
- MUD-029 and MUD-030 look at one entry at a time. "Any peer" is a prefix of at most 3 bits, "any port" more than half of
  all ports. An entry split into several with longer prefixes or smaller port ranges avoids MUD-029; every prefix is still
  reported as MUD-027. A limit on the Thing's own port counts, even if it only covers ephemeral ports.
- MUD-014 does not notice a policy whose lists have no entries. Names are checked only for being empty, not for the syntax
  of host names or URIs. Duplicate entry names within a list are not reported.
- Extensions are not evaluated, in particular (D)TLS profiles (RFC 9761).
- Not modelled as criteria: Ethernet, DSCP, ECN, length, TTL, TCP flags, fragments, interfaces.
- `mfg-name`, `model-name`, `firmware-rev`, `software-rev` and `documentation` are not modelled.
- Authorities are compared as written, apart from ASCII case and a trailing dot. `host` and `host:443` differ.
  A MUD URL that parsers read differently (user information, percent encoding in the host) is reported as MUD-003, and
  `same-manufacturer` stays undetermined.
- Flows with IPv4-mapped IPv6 addresses are refused; see `FlowError::Ipv4Mapped`.
- Entries that can never apply because of earlier ones are not reported.

## Reused crates vs. new code

All code is new and has no runtime dependencies. No Rust crate for MUD files was found (searched 2026-12-23; that is
not proof of absence).

## License

Licensed under either of MIT or Apache-2.0 at your option.
