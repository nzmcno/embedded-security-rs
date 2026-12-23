# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo test --doc
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example assess_endpoints
cd fuzz && cargo +nightly fuzz run endpoint_list -- -max_total_time=300
```

## Comparison with real servers

Only with the operator's own servers, first of all a test server:

1. Take the endpoint list of an open62541 and a UA-.NETStandard server with known configuration. Compare mode, policy,
   tokens and transport with the configuration.
2. Feed the same list typed and encoded. The findings have to be equal.
3. Measure `size_of::<Finding>()`, `size_of::<EndpointDescription>()` and the stack use of `assess` on
   `xtensa-esp32s3-none-elf`; correct the README.
4. Do not commit recorded lists. They hold host names and certificates.

## Authored tests

- `src/wire.rs`: byte order, null and empty, other negative lengths, failed reads, count against element size.
- `src/security_policy.rs`: 28 names with status, PubSub, similar URIs, key kinds.
- `src/transport.rs`: 11 profile names, URL schemes, missing URL, contradictions.
- `src/endpoint.rs`, `src/list.rs`: numbers, defaults, token order, smallest endpoint, one octet less and more, budget.
- `src/protection.rs`: message protection by mode, policy and transport; tokens along Table 189 of Part 4.
- `src/finding.rs`, `src/policy.rs`, `src/assess.rs`, `src/error.rs`: messages, order, capacity, defaults, grades.
- `tests/assess.rs`: the rules through the public API, with complete finding lists for the main cases.
- `tests/decode.rs`: field order, null against empty, every truncation, trailing octet, huge counts, limits, reserved
  bits, undefined numbers, invalid UTF-8. The encoder in `tests/common` was written separately from the decoder.
- `tests/redaction.rs`: a mark in every text field; no output may contain it, as text or as decimal octets.
- `tests/properties.rs`: arbitrary octets, one damaged octet, no silent endpoint without full protection.
- `fuzz/fuzz_targets/endpoint_list.rs`: decode, iterate, assess, compare counts.

## Static review (independent)

- Reviewer: reviewer-60. Date: 2026-12-23. Reading only; nothing was compiled or executed. Validation remains
  **NOT_RUN**.
- Checked: every file of the crate and the specification. Field order and sizes against `Opc.Ua.Types.bsd` and OPC
  10000-6, 5.2.2; meaning of the fields against OPC 10000-4, 5.5.1, 5.5.4, 7.14, 7.20, 7.40.2, 7.40.4, 7.40.5, 7.41,
  7.42 and OPC 10000-6, 6.8.2, 7.4.1, 7.5; all 30 policy URIs with their status against the profile page (group 171);
  both CVE bulletins; endpoint choice and token lists in open62541 v1.5.11. The statements on async-opcua and
  UA-.NETStandard were not checked again.
- Definite compile errors found: none.
- Fixed:
  - An inherited policy counted as encryption for a password even if it was not known whether the transport has a secure
    channel (unknown or contradictory transport, WebSocket without profile). Now `Unknown`.
  - An ECC or RSA-DH token policy counted as encryption with mode Sign and policy None, or with an invalid mode. Now
    `NotAllowed` and `Unknown`.
  - The type DiscoveryServer lowered `OPCUA-NO-PROTECTION` and `OPCUA-ANONYMOUS` to Low even if the endpoint listed
    passwords or certificates. Now only if it lists nothing but anonymous policies.
  - `OPCUA-NO-STRONG-ENDPOINT` was Low for an ordinary server whose only endpoints listed no token policy. Such a
    server needs an endpoint for sessions. Now Medium.
  - A discovery endpoint with a higher security level than a strong endpoint gave no `OPCUA-LEVEL-ORDER`.
  - README: `securityPolicyNoneDiscoveryOnly` was recommended without its condition; clients that choose by level can
    move, and fail, when an endpoint is added or a level changes; new passwords and token policies can lock clients out.
- Tests added: 4 functions, and cases in `password_on_tcp`, `discovery_hints` and
  `discovery_is_a_hint_and_keeps_a_finding`. One expectation changed (Low to Medium, see above).
- `Unknown(i32)` stays. An endpoint list holds names and URLs, but no password or key; no finding prints the number; and
  typed input has no offset to give instead.
- Open issues:
  - With an unknown or SOAP profile, mode None and an `opc.tcp` or `http` URL, the result is `Unknown` (Medium), although
    nothing can protect the messages. High would be possible.
  - A WebSocket without TLS shares the comparison of security levels with TCP.
  - The draft entry for `Basic128Rsa15` says that clients should trust the certificate of such a server only if they
    need this server. A strong endpoint with the same certificate may suffer too. No finding says so.
