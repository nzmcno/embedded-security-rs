# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |

No runtime dependencies.

Specifications consulted (cited, not copied; YANG node and identity names are used as identifiers):

- RFC 8520, Manufacturer Usage Description Specification, with its errata as of 2026-12-23.
- RFC 8519, YANG Data Model for Network Access Control Lists, with its errata as of 2026-12-23.
- RFC 7950 sections 7.5.1 (empty containers) and 7.7.7 (list order), RFC 7951 sections 4 (names) and 6.8 (identities in
  JSON), RFC 6991 (`date-and-time`, prefixes, `host`), RFC 3339 section 5.6, RFC 3986, RFC 7230 section 2.7.1 (user
  information in URLs).
- WHATWG URL Standard, https://url.spec.whatwg.org/, section 3.5 (how browsers read hosts).
- RFC 9761 (TLS profiles for MUD) and the IANA MUD registry, for the names of extensions only.
- RFC 4942 section 2.2 (IPv4-mapped addresses on the wire).
- RFC 5737, RFC 3849, RFC 2606 (documentation addresses and names).

The test file follows the structure of the example in RFC 8520 section 9 with other names and values.

Other implementations, looked at for behaviour only on 2026-12-23. **No code was copied or translated.**

- osMUD, https://github.com/osmud/osmud, Apache-2.0: README, and a keyword search in `src/mudparser.c`.
- NIST-MUD, https://github.com/usnistgov/nist-mud, NIST public domain statement: README.
- Cisco MUD-Manager, https://github.com/CiscoDevNet/MUD-Manager, BSD-3-Clause: README.
