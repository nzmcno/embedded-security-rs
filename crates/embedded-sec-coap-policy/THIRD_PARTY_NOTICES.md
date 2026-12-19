# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | `1` (`default-features = false`, `std`) | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19, from local registry copy of 1.12.0 `Cargo.toml` |
| libfuzzer-sys | fuzz package only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-19, crates.io API metadata for 0.4.13 (license file not inspected) |

No runtime dependencies. No code was copied from any crate.

Specifications consulted (cited by section, paraphrased, not copied):

- RFC 7252, *The Constrained Application Protocol (CoAP)* — https://www.rfc-editor.org/rfc/rfc7252
- RFC 7641, *Observing Resources in CoAP* — https://www.rfc-editor.org/rfc/rfc7641
- RFC 7959, *Block-Wise Transfers in CoAP* — https://www.rfc-editor.org/rfc/rfc7959
- RFC 8613, *Object Security for Constrained RESTful Environments (OSCORE)* — https://www.rfc-editor.org/rfc/rfc8613
- RFC 8132, *PATCH and FETCH Methods for CoAP* — https://www.rfc-editor.org/rfc/rfc8132

Crates reviewed but not used (see `docs/design.md`): coap-lite 0.13.3, coap-message
0.3.7, coap-message-utils 0.3.12, coap-numbers 0.2.11, minicoap 0.3.0 (all
MIT OR Apache-2.0), coap-zero 0.3.0 (OLFL-1.3).
