# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo fmt --check
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo run --example audit_packet
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cd fuzz && cargo +nightly fuzz run assess_packet -- -max_total_time=300
```

`proptest` 1.12.0 declares `rust-version = 1.88`, so running the tests needs a newer toolchain than the library's floor
of 1.81, or an older `proptest` in the lock file.

## Comparison with real implementations

Not done. With authorization, record the traffic of a local test client and server in a container, with and without
Message-Authenticator, and compare the attribute lists. Do not commit captures.

## Hardware validation plan

Pure computation, no peripherals. On ESP32-S3 measure the flash size, `size_of::<Summary>()`, `size_of::<Finding>()`,
the stack use of `assess`, and its time for a typical packet and for one of 4096 bytes with attributes of length 2.

## Authored tests

- `src/`: packet types; framing iterator; exposure; realm and name forms; assigned types; tallies; severities, bases and
  texts.
- `tests/framing.rs`: header and length limits (19/20, 4096/4097, 65535), attribute lengths (0, 1, 2, 255), trailing
  bytes, truncation at every byte.
- `tests/rfc_packets.rs`: example packets of RFC 2865 and RFC 5997 with their attributes and findings.
- `tests/message_authenticator.rs`: presence, position, number, length, hidden in another attribute; Proxy-State; EAP;
  Status-Server; CoA; all transports.
- `tests/attributes.rs`: methods, Microsoft types, keys, misplaced and repeated attributes, examples of RFC 6929,
  fragments, unknown types and vendors.
- `tests/privacy.rs`: identity forms; no value in any output; the documented limits with a damaged length and with a
  private use of type 241.
- `tests/context.rs`: direction, ports, all 256 packet types, a packet with the largest number of findings.
- `tests/properties.rs`: no panics; framing round trip; no plain response without the attribute passes in silence;
  password bytes have no influence; cut packets.
- `fuzz/fuzz_targets/assess_packet.rs`: framing and assessment in all contexts.

## Static review (independent)

- Reviewer: reviewer-48. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains
  **NOT_RUN**.
- Checked: every file of the crate and the specification. Every cited section was opened in the RFCs and in
  draft-ietf-radext-deprecating-radius-10, which the IETF datatracker lists as the current revision. Attribute types
  and packet codes were compared with the IANA registry of 2026-10-09, Microsoft types with RFC 2548, receiver
  behaviour with hostapd `radius.c`, the attack with sections 3.5, 7.1 and 7.8 of the Blast-RADIUS paper. The example
  packets were compared with the RFC texts byte by byte.
- Definite compile errors found: none. No panic path found.
- Fixed (behaviour):
  - Protocol-Error from the client gave `RADIUS-DIRECTION`, although RFC 7930 section 4 allows it as an answer to
    CoA-Request and Disconnect-Request.
  - Wrong or incomplete bases: misplaced User-Password and CHAP-Password (the cited table does not cover accounting
    and CoA), repeated attributes, Event-Timestamp of a wrong length, EAP in packets other than Access-*.
- Fixed (documentation): packet types without Message-Authenticator that are not reported; Protocol-Error; three more
  limits of the redaction; PKM-Auth-Key is encrypted for the station; the attack does not need Proxy-State in the
  response; RFC 6613 on TCP without TLS; the largest number of findings is 31, not 34; limits for RADIUS/1.1,
  misplaced attributes and identifiers.
- Tests added: direction of Protocol-Error, a packet with 31 findings, private use of type 241, one more basis.
- Open: see `../../../reports/reviewer-48.md`.

## Change after the review (coordinator, 2026-12-23)

Open point 1 of the review: an Accounting-Request with EAP-Message no longer gives `RADIUS-EAP-NO-MA`, because RFC 3579
section 3.3 forbids Message-Authenticator there. It still gives `RADIUS-MISPLACED`. One test added. This change is not
compiled or run. It was reviewed later, see below.

### Review of this change (reviewer-58, 2026-12-23)

Reading only; nothing was compiled or executed. Only this change was reviewed. Result: correct, no edit needed.

- RFC 3579 section 3.3 does not allow EAP-Message or Message-Authenticator in an Accounting-Request, and RFC 2869
  section 5.19 agrees. The general rule that EAP-Message needs Message-Authenticator does not apply there.
- The packet still gives `RADIUS-MISPLACED` with the basis "RFC 3579 section 3.3". The findings on transport, length and
  number of Message-Authenticator, methods, keys and identities do not depend on the changed condition.
- Consequence: the highest severity for such a packet over TLS falls from High to Medium.
- A Message-Authenticator of correct form in an Accounting-Request gives no finding. That is documented.
- `eap_in_accounting_is_misplaced_and_nothing_else` was traced by hand for UDP and TLS. Both expectations match the code.
