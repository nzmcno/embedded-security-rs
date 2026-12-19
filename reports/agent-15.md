# Report agent-15

Capabilities: `mqtt-policy`, `coap-policy` (P1). Date: 2026-12-19.
Phase: authoring only. Nothing was compiled, run or tested. Validation: NOT_RUN.

## Research summary

Crate sources downloaded from static.crates.io into a scratch directory and read
(Cargo.toml, lib.rs, relevant modules); no build or execution.

MQTT: mqttrs 0.4.1 (Apache-2.0, no_std w/o defaults, `Connect` derives Debug over
`password: Option<&[u8]>`, no MQTT 5, 2021), minimq 0.13.6 (MIT, client, decoder
private), mqtt-format 0.4.0 (MPL-2.0, std/nom), mqttbytes 0.6.0 (alloc + bytes),
gmqtt 0.1.1 (v5 only, Debug over password), embedded-mqtt 0.1.0 (2020). → CREATE.

CoAP: coap-lite 0.13.3 (needs alloc), coap-message 0.3.7 (traits), coap-message-utils
0.3.12 (helpers), coap-numbers 0.2.11 (constants), minicoap 0.3.0 (no_std zero-copy,
single error, num_enum proc macro), coap-zero 0.3.0 (OLFL-1.3). → CREATE; minicoap
bridge considered and declined (documented as open question).

## Static self-review (every file re-read as reviewer/compiler)

Findings fixed during review:

1. `coap-policy/src/option.rs`: `Options` iterator derived `Debug`, which would
   print raw option bytes (paths, OSCORE values). Replaced with a manual
   length-only `Debug`.
2. `mqtt-policy/tests/packets.rs`: first draft of the hand-encoded MQTT 5 CONNECT
   declared a wrong Remaining Length (20 vs 19). Rewritten with an explicit byte
   count derivation; the over-long variant is now a separate trailing-bytes case.
3. `mqtt-policy/src/packet.rs`: removed a redundant `let _ = self;` in a `const fn`
   builder; corrected a test comment ("XQTT").
4. Test helpers switched from `&[u8]` tuple literals to `&str`/`opt()` builder calls
   to avoid relying on coercion of byte-string literals nested inside tuples/arrays.
5. `coap-policy` tests: corrected two hand-derivation comments (extended delta
   2037 → 1768; overflow sum 65 785).

Checks performed (by reading, not by tooling):

- No `unwrap`/`expect`/`panic!`/indexing on input-derived offsets in library code
  (scripted grep outside `#[cfg(test)]` modules); only `as` casts are widening or
  masked (`len as usize` from `u8`, `(v & 7) as u8`).
- All slicing via `split_first`, `split_first_chunk` (1.77), `split_at_checked`
  (1.80), `first_chunk`, `get`; MSRV 1.81 features only (let-else, `core::error::Error`).
- Every public item, field and variant has a doc comment (scripted heuristic).
- Imports cross-checked against `lib.rs` re-exports; borrow patterns (disjoint
  field borrows in monitors, closures capturing `&mut Findings`) checked by hand.
- Integer derivations of every hand-encoded packet re-counted.
- README/examples/tests use only names that exist in the public API.

## Remaining risks / assumptions

- Code has never been compiled; type inference of some test literals
  (e.g. `assert_eq!(slice, &[..])`) is believed correct but unverified.
- Severity defaults and default limits (keep alive 3600 s, QoS 2 storm 100/s,
  block size 1024, 8 Observe registrations) are judgement calls, not RFC/OASIS values.
- MQTT 3.1 rules (client id 1..=23) are from the 2010 IBM/Eurotech specification,
  not an OASIS document.
- OSCORE option C/U classification derived from the §5.4.6 number rule
  (critical, safe-to-forward), consistent with RFC 8613 §2 as recalled; recheck.
- libfuzzer-sys license taken from crates.io API metadata; license file not inspected.
