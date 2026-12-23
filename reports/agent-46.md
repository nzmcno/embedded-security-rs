# Report agent-46 — radius-observation

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written in the repository.

## Decision

| Capability | Decision | Output |
|---|---|---|
| radius-observation (P2) | CREATE `embedded-sec-radius-observation` | crate, `specifications/radius-observation.md`, `tasks/radius-observation.md` |

Ten crates were compared; parts of their archives were read, `radius`, `radius-rust` and `radius-server` mostly by text
search. `jflib-netpkt` parses RADIUS in `no_std` with `alloc`. No crate was found that reports weak configurations of
observed packets.

## Requirement or own judgement

- The rule that responses must start with Message-Authenticator is only in
  `draft-ietf-radext-deprecating-radius-10` (2026-07-03, expires 2027-01-04). It is not an RFC. RFC 3579 requires the
  attribute with EAP only; RFC 5080 says that clients SHOULD always send it; RFC 5997 requires it in Status-Server;
  RFC 9765 forbids it in RADIUS/1.1.
- `Finding::basis()` carries this into the API. The table is in the specification.
- Own judgement: all severities; unknown transport judged like UDP; findings kept with severity Low in a tunnel;
  CoA without Message-Authenticator; Proxy-State in responses; password methods other than CHAP and MS-CHAP and key
  attributes on a plain transport.
- Section 3.3 of the draft contradicts itself on MS-CHAP inside IPsec. Such a finding is Low and marked as own
  judgement.

## Static self-review

Read as compiler and reviewer: borrows in `Scan::attribute`, exhaustive matches over all findings, const functions,
MSRV of library calls, and the expected result of every test, derived by hand. The six packets in
`tests/rfc_packets.rs` were compared with the RFC texts by a small text comparison outside the repository; they match,
and their length fields agree.

Fixed during the review:

1. Specification: the Blast-RADIUS paper was said to call unexpected Proxy-State a sign of the attack. It only says
   that the forged packet contains it. Corrected.
2. Specification: MS-CHAP in a response with EAP was to be left out silently, on an unproven assumption. Now it is
   always reported.
3. Gap evidence: an earlier search missed the RADIUS module of `jflib-netpkt` because of a wrong path. It was read and
   added, as was `paccel`. The decision did not change.
4. Tests: a comparison of a `Vec` with `[]`, and byte arrays without a clear element type.

## Unresolved issues / assumptions

- Nothing compiled. Highest-risk constructs: a `&mut self.summary` held across match arms that call `&mut self` methods
  (`src/summary.rs`), `&mut impl FnMut` passed through the rule functions (`src/assess.rs`), nested `prop_oneof!`.
- Formatting was not checked with rustfmt.
- RFC errata could not be read; the errata service returned nothing usable.
- The draft can change. Section numbers in `src/finding.rs` belong to revision 10.
- No comparison with real traffic or a real server. Receiver behaviour was read in hostapd only.
- Licences of proptest and libfuzzer-sys are taken from earlier packages of this repository; licences of the compared
  crates are package metadata.
- Vendor attributes other than those of Microsoft are only counted. They can carry passwords and keys.
- Redaction relies on the framing: with a damaged length byte, up to two bytes of a value can appear as an attribute
  number and four as a vendor number. Documented, and one case is shown by a test.

## Registry record

```json
{
  "id": "radius-observation",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://crates.io/crates/jflib-netpkt",
    "https://crates.io/crates/radius-parser",
    "https://crates.io/crates/packet-dissector-radius",
    "https://crates.io/crates/radius-tokio",
    "https://crates.io/crates/abol-core",
    "https://crates.io/crates/paccel",
    "https://datatracker.ietf.org/doc/draft-ietf-radext-deprecating-radius/",
    "https://www.blastradius.fail"
  ],
  "gap": "No crate found that reports weak RADIUS configurations of observed packets; the parsers found need allocation or std and hand out attribute values.",
  "target": "PORTABLE_NO_STD",
  "license_review": "DONE",
  "owner": "agent-46",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-radius-observation",
  "dependencies": [
    { "name": "proptest", "version": "1 (dev)", "license": "MIT OR Apache-2.0", "optional": false },
    { "name": "libfuzzer-sys", "version": "0.4 (fuzz package only)", "license": "(MIT OR Apache-2.0) AND NCSA", "optional": false }
  ],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 31,
  "tests": "16 unit, 65 integration (6 of them proptest), 2 doc tests, 1 fuzz target; authored, not run"
}
```
