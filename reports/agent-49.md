# Report agent-49 — eap-policy

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| eap-policy (P2) | CREATE `embedded-sec-eap-policy` | crate, `specifications/eap-policy.md`, `tasks/eap-policy.md` |

`packet-dissector-eap` 0.6.3 comes closest, but it allocates, returns identities and challenges, and has no session state,
ratings or policy. No other crate found observes and rates an exchange. The comparison is in the specification.

## Sources read

- RFC 3748, 4186, 4187, 4851, 5216, 5281, 5931, 7542, 8996, 9048, 9140, 9190, 9427, 9846, 9930, 9965: the sections on
  formats, identities and security, not every page. IANA EAP registry of 2026-12-03.
- **TEAP: RFC 7170 is obsolete.** RFC 9930 (February 2026) replaces it. RFC 9846 (July 2026) replaces RFC 8446.
- hostapd/wpa_supplicant, commit `6ab70d2c`, and ESP-IDF, commit `910013c2`: the files listed in
  `THIRD_PARTY_NOTICES.md`. No GPL source was opened.
- Sources of the compared crates where the specification says so; the others by metadata only.

Not read:

- IEEE 802.1X (not freely available). EAPOL facts come from hostapd and the comments of `packet-dissector-eap`.
- 3GPP TS 23.003. The rules for IMSI-based names come from the RFCs and hostapd.
- Microsoft Security Advisory 2743314, the source for the MSCHAPv2 rating: known from search results only.
- RFC 6696 and RFC 8701, cited for re-authentication and GREASE.
- `.agents/skills/rust-best-practices`, the single rule files of `rust-skills`, and the `tls-policy` crate, which the task
  named as a model. `ssh-policy` was read as a whole, `ble-pairing-audit` in part.

## Decisions the task left open

- Results are owned `Copy` values without any byte field. This enforces the ban on authentication values by type.
- EAP-FAST is Legacy, not Conditional, because its tunnel may be set up without server authentication and TEAP has replaced
  it on the standards track. EAP-SIM is Legacy because of the GSM key strength.
- Unrated methods are always reported unless the policy lists them.
- A Success without a method is High only if the input shows no gap. Otherwise a separate Low finding.
- An extra finding for a Success in a TLS-based method before the ServerHello.
- The two things that cannot be seen (certificate check, inner method) are findings of severity Info, not only README text.
- EAP-AKA and EAP-SIM identity attributes and the EAP-pwd identity are classified like the outer identity.

## Static self-review

Every source file was checked after writing for imports, borrows, exhaustive matches, integer types and MSRV 1.81. Lengths in fixtures and
expected findings were derived by hand.

Changed on the way:

1. A capture that cuts long packets, or misses some, would have led to a High "success without method". Unreadable packets
   and a jump of the identifier now lead to the Low finding.
2. `Side` lacked `Hash`, which `Finding` derives.
3. Concatenations of arrays and slices in the tests started with an array reference, which does not coerce.
4. Two property tests claimed that there is always a finding. That is wrong for an accepted method without TLS.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: type inference around `Reader::array`, and closures in
  `Result::inspect_err` that borrow the observer mutably. Formatting was not checked with rustfmt.
- `EAP-SUCCESS-WITHOUT-METHOD` can still be wrong if packets are missing without a gap in the identifiers.
- Misaligned input or wrong lengths from a sender can turn single payload bytes into a returned number. Documented in
  `SECURITY.md`; `tests/redaction.rs` covers cut packets and wrong EAP lengths only.
- Identity classes are guesses from the text.
- No comparison with a real session was made.
- EAP-GPSK, PSK, SAKE, EKE, IKEv2 and EDHOC have no rating yet.
- Size figures are estimates.

## Registry record

```json
{
  "id": "eap-policy",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://crates.io/crates/packet-dissector-eap",
    "https://crates.io/crates/jflib-eapm",
    "https://crates.io/crates/jflib-netpkt",
    "https://crates.io/crates/supplicant-rs",
    "https://crates.io/crates/radius-tokio-eap",
    "https://crates.io/crates/shuli-wired",
    "https://www.iana.org/assignments/eap-numbers/",
    "https://www.rfc-editor.org/rfc/rfc3748",
    "https://www.rfc-editor.org/rfc/rfc9930"
  ],
  "gap": "No no_std crate found that observes an EAP exchange, rates the methods and withholds authentication values",
  "target": "PORTABLE_NO_STD",
  "license_review": "No runtime dependencies; dev: proptest (MIT OR Apache-2.0), fuzz: libfuzzer-sys ((MIT OR Apache-2.0) AND NCSA)",
  "owner": "agent-49",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-eap-policy",
  "dependencies": [],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 30,
  "tests": "26 unit, 45 integration, 4 property, 1 doc example, 1 fuzz target (authored, not run)"
}
```
