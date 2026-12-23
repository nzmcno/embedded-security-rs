# Report reviewer-48 — independent static review of radius-observation

Date: 2026-12-23. Package: `crates/embedded-sec-radius-observation`, `specifications/radius-observation.md`. Author:
agent-46.

**Nothing was compiled, run or tested.** No state-changing git command. Files were changed only in the package, its
specification and this report. A small text comparison outside the repository checked the example packets against the RFCs.

## Result

- Compile errors found: **0**. Panic paths on input: none found.
- Behaviour errors fixed: **2** (a wrong direction finding; wrong or incomplete bases of four findings).
- Confidence that it compiles: **high** (estimate, not a compilation result).

## Fixed

| Place | Issue | Fix |
|---|---|---|
| `src/packet.rs`, `Code::direction` | Protocol-Error was server to client only. RFC 7930 section 4: it answers any request, also CoA-Request and Disconnect-Request, which the client answers. Gave a false `RADIUS-DIRECTION` | `None`. Unit test adapted, new test |
| `src/finding.rs`, `basis`, `Misplaced` | User-Password and CHAP-Password cited RFC 2865 section 5.44. That table covers Access-* only, not accounting, CoA or Protocol-Error | Sections 5.2 and 5.3 ("only used in Access-Request packets"). Tests |
| same, `Repeated` | Same table, also for accounting and CoA | RFC 2866 section 5.13 and RFC 5176 section 3.6 added |
| same, `InvalidAttributes` | Event-Timestamp is not in RFC 2865 | RFC 2869 section 5.3 added |
| same, `EapWithoutMessageAuthenticator` | Section 3.2 of RFC 3579 names the Access-* packets; "any packet type" is in 3.3 | Both cited |
| `src/finding.rs`, `KeyExposed` | Text said that only the obfuscation of RADIUS protects the key. PKM-Auth-Key is RSA-encrypted (RFC 5904 section 3.7); the risk is replacement | Text, specification |
| same, `ProxyStateWithoutMessageAuthenticator` | "The known attack needs Proxy-State" is true for the request, not for the forged response (paper, section 7.8) | Text, specification |
| README | Silence for accounting and for CoA/Disconnect ACK and NAK without Message-Authenticator was not stated | Stated, with reasons |
| README, specification, `src/lib.rs` | The limit of the redaction was incomplete: several numbers per packet; senders that use types 241 to 246 or 26 in their own form; fragments out of order; lengths of names, and of passwords in RADIUS/1.1 | Documented. Test for type 241 |
| README | Not stated: Protocol-Error is judged as an answer to Access-Request; unchecked RADIUS/1.1 rules; scope of `RADIUS-MISPLACED` and `RADIUS-IDENTIFIERS` | Documented |
| specification | 34 findings at most; `len()`; flags and defaults cited to 4.3 and 4.6; no published rule on TCP without TLS | 31; `packet_len()`; section 4.1; RFC 6613 section 1 |

New tests: `protocol_error_travels_in_both_directions`, `the_most_findings_of_one_packet` (31),
`a_private_use_of_an_extended_type_shows_its_first_byte`, one more assertion on bases.

## Checked and found correct

- **Draft.** Revision 10 is current (datatracker, 2026-07-03, expires 2027-01-04). Sections 3.1, 3.2, 3.3, 4.2, 4.4,
  4.5, 5.3.1, 5.3.2, 7.4 and 7.9 say what the code cites. Section 3.3 does contradict itself on IPsec.
- **Blast-RADIUS.** Requests and Access-Accept, -Reject, -Challenge and Protocol-Error, EAP, Proxy-State, Status-Server and
  the first position. The draft exempts TLS and DTLS. EAP over TLS keeps its finding under RFC 3579.
- **Not reported.** Accounting, CoA-ACK/NAK and Disconnect-ACK/NAK: no document read requires the attribute. The paper
  (section 3.5) describes a theoretical attack on the *requests*; CoA and Disconnect requests are reported as Low.
- **Tables.** `is_assigned` equals the IANA registry of 2026-10-09 (17, 21, 54, 93, 191 unassigned; 241.1 to 241.12,
  245.1 to 245.4, 26 in all six). Every type in `mark_identifier` has the stated meaning. All Microsoft types match RFC 2548
  section 3, 32 is undefined there.
- **Ports** 1812/1813/3799 and 1645/1646; Status-Server on both. **RADIUS/1.1:** RFC 9765 section 5.2.
- **hostapd** `radius.c`: rejects repeated and wrongly sized Message-Authenticators and broken attributes, ignores
  trailing bytes, has no limit of 4096 on input.
- **Tests.** The six RFC packets and the four extended attributes match byte by byte. All expected results were derived
  again by hand. The bound: Status-Server 31, others at most 30, so 40 holds.

## Open

1. An Accounting-Request with EAP-Message gives `RADIUS-EAP-NO-MA` (High) and `RADIUS-MISPLACED`. RFC 3579 section 3.3 forbids
   both attributes there, so the advice "add Message-Authenticator" is wrong. Suggestion: only `RADIUS-MISPLACED`.
2. A Protocol-Error could be judged by its port (1813, 3799) or by Original-Packet-Code (241.4). Now it is always the
   strict case.
3. `RADIUS-PLAIN-TRANSPORT` could cite RFC 6613 section 1 for TCP. The finding does not hold the transport.
4. `Item::PkmAuthKey` as "exposed" with severity Medium is debatable, since the key is encrypted.
5. More identifiers could be added (90, 147 to 162).
6. RFC 5997 section 3 forbids credentials in Status-Server on the authentication port; the crate reports them on every port.
7. `tasks/radius-observation.md` counts 65 integration tests; there are 68 now. Not owned by this review.
8. RFC errata were not checked. rustfmt was not run.
