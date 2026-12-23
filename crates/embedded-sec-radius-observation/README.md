# embedded-sec-radius-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Reads one RADIUS packet from bytes you already have and reports weak configurations of an enterprise Wi-Fi or wired
802.1X network: packets open to Blast-RADIUS (CVE-2024-3596), password methods, readable identities and keys.

It sends nothing, takes no shared secret, verifies no authenticator and recovers no password. Use it only on traffic
you are authorised to see.

## Usage

```rust
use embedded_sec_radius_observation::{assess, Context, Protection, Transport};

fn audit(udp_payload: &[u8]) {
    let context = Context::new()
        .with_transport(Transport::Udp)
        .with_protection(Protection::None);
    assess(udp_payload, &context, |finding| {
        println!("{:?} {}: {finding}", finding.severity(), finding.code());
    });
}
```

`Context::new()` alone works too: what is not known is judged like the bad case. `evaluate` does the same for a parsed
`Packet`, and `Summary::of` gives the facts without findings. `examples/audit_packet.rs` is a complete program.

## What it reports

| Subject | Codes |
|---|---|
| Message-Authenticator missing, not first, repeated, wrong length | `RADIUS-REQUEST-NO-MA`, `RADIUS-RESPONSE-NO-MA`, `RADIUS-EAP-NO-MA`, `RADIUS-STATUS-NO-MA`, `RADIUS-COA-NO-MA`, `RADIUS-RESPONSE-MA-NOT-FIRST`, `RADIUS-REQUEST-MA-NOT-FIRST`, `RADIUS-MA-REPEATED`, `RADIUS-MA-LENGTH`, `RADIUS-MA-NOT-ALLOWED` |
| Proxy-State without it | `RADIUS-PROXY-STATE-NO-MA` |
| Transport, direction, port | `RADIUS-PLAIN-TRANSPORT`, `RADIUS-DIRECTION`, `RADIUS-PORT` |
| Methods | `RADIUS-METHOD-PASSWORD`, `-CHAP`, `-MSCHAP`, `-ARAP`, `-DIGEST`, `-MIXED`, `-NONE` |
| Keys, and attributes in the wrong packet | `RADIUS-KEY-EXPOSED`, `RADIUS-MISPLACED` |
| Replay of CoA and Disconnect | `RADIUS-COA-NO-TIMESTAMP` |
| Privacy | `RADIUS-IDENTITY-VISIBLE`, `RADIUS-IDENTIFIERS` |
| Damage and gaps | `RADIUS-MALFORMED`, `RADIUS-TRAILING-BYTES`, `RADIUS-OVERSIZE`, `RADIUS-CODE-NOT-ASSESSED`, `RADIUS-ATTRIBUTE-INVALID`, `RADIUS-ATTRIBUTE-REPEATED`, `RADIUS-ATTRIBUTE-UNKNOWN`, `RADIUS-VENDOR-NOT-ASSESSED` |

Conditions and severities are in `../../specifications/radius-observation.md`.

### Requirement or opinion

`Finding::basis()` tells what is behind a finding:

- `rfc`: a published RFC;
- `draft`: `draft-ietf-radext-deprecating-radius-10`. It is a work in progress of the IETF, **not an RFC**, and may
  change. The rule that responses must *start* with Message-Authenticator exists only there;
- neither: this crate's own judgement. Examples are key attributes on a plain transport, CoA-Request without
  Message-Authenticator (which RFC 5176 allows), and Proxy-State in a response.

All severities are this crate's own.

## How to read the result

- **A finding is not an attack.** It shows a configuration that allows one.
- **A present Message-Authenticator is not enforcement.** A packet does not show whether the receiver requires and
  checks it. If the server does not, an attacker can remove it from a request. Check that clients and servers are set
  to *require* it.
- **No Message-Authenticator can also mean "removed on the way".** A packet does not tell a weak sender from an attacker.
- **`RADIUS-VENDOR-NOT-ASSESSED` can hide anything**, for example a pre-shared key in a vendor attribute. Only the
  attributes of Microsoft (311) in the classic format are known.
- **`RADIUS-IDENTITY-VISIBLE` with `Identity::Unknown`** says that the name has none of the anonymous forms. It can
  still be a pseudonym.

## Privacy

No name, address, password, key or authenticator can be read through this crate, printed or not. It returns presence,
counts, lengths, offsets, and numbers of types, vendors and ports.

The limit: this relies on the framing. If a length byte is damaged and the packet can still be split, a byte of a value
can be taken for an attribute type and shown as its number (two bytes for an extended type), and four bytes for a
vendor number. `tests/privacy.rs` shows such a case. Treat findings about damaged captures as sensitive.

## Differences from real receivers

- hostapd rejects a packet with several Message-Authenticators or one of the wrong length when it verifies it. Here
  such a packet is still assessed: one attribute of the right length counts as present, and `RADIUS-MA-REPEATED` or
  `RADIUS-MA-LENGTH` is added.
- A packet with a broken attribute is not assessed at all. hostapd rejects it too. Other receivers may stop at the
  damage and use what came before.
- If User-Name occurs twice, the one that is not anonymised decides. Receivers differ in which one they use.
- Fragments of long extended attributes are checked for completeness, not joined.

## Limitations

- One packet at a time. Requests are not matched with responses, so a response is judged without knowing its request.
- EAP is reported as present; the EAP method is not looked at.
- The caller must cut one packet out of a TCP or TLS stream, and must know if a session is RADIUS/1.1. RADIUS/1.1
  packets that are declared as anything else are judged by the wrong rules.
- A wrong `Transport` or `Protection` hides findings.
- RFC errata were not checked. No comparison with real traffic was made.

## Features and resources

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved |
| `std` | no | implies `alloc`; reserved |

No runtime dependencies, no allocation, no recursion, no `unsafe`. Estimates, not measurements: `Summary` below 100
bytes, `Finding` 16 to 24 bytes on a 32-bit target, two passes over the packet, at most 40 findings. Rust 1.81.

## Reused and new

Everything is new code. The specification lists the crates that were compared. One of them, `jflib-netpkt`, parses
RADIUS in `no_std` with allocation. All that parse packets hand out attribute values, and none was found that reports weak
configurations of observed packets.

## License

MIT OR Apache-2.0.
