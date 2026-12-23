# Report agent-47 — stp-observation

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| stp-observation (P2) | CREATE `embedded-sec-stp-observation` | crate, `specifications/stp-observation.md`, `tasks/stp-observation.md` |

BPDU decoders exist (`packet-dissector-stp` 0.6.3, `jflib-netpkt` 0.2.2), but none found fits `no_std` at Rust 1.81,
and none was found that keeps state or reports changes. The comparison is in the specification.

## Sources read

- IEEE 802.1 public contribution "merged BPDU encoding" (P802.1aq/D1.5++, May 2009), clause 14.
- UNH-IOL test suites for RSTP and MSTP, RFC 4188, RFC 4318.
- Cisco 24063, 24062, 19120; two Extreme SLX-OS pages.
- About two thirds of `packet-dissector-stp` 0.6.3 `lib.rs`; other crates by crate page or item list only.

The published IEEE 802.1D-2004 and 802.1Q were not available. No GPL source was opened.

## Decisions the task left open

- Input is accepted as an MST bridge accepts it. Irregular but accepted BPDUs carry deviations and still count.
- Root selection follows a bridge port: better, same sender and port, or expired after three hello times.
- `RootChanged` is never held back. Lasting conditions repeat once per hour.
- Edge ports take the bridge address of their own switch, because switches send BPDUs there too.
- Live table entries are never evicted; a full table is a finding.

An ordinary root failover seen from an access port causes 2 findings per tree if the near switch becomes root and 3 if
another one does. The README has the table for other events and for baseline lists.

## Static self-review

Every file was read for types, imports, borrows, matches and MSRV 1.81. Monitor tests were traced by hand.

Changed on the way:

1. RST and MST BPDUs from root, alternate or backup ports were first used as root information. A real bridge does not
   do that. They now give `ConflictingRoot` at most (`Bpdu::is_designated`, two tests).
2. The bound of findings per frame went from 13 to 12, because `OlderProtocol` and `MstiNotTracked` exclude each other.
3. Size estimates in the specification were recomputed.

## Unresolved issues and assumptions

- Nothing compiled. Most likely trouble spots: simultaneous borrows of several fields in `StpMonitor::evaluate` and
  `evaluate_notification`, and constants as patterns in tests. Formatting was not checked with rustfmt.
- The offset of the PVST+ VLAN record (36) is an inference from vendor pages. PVST+ topology change notifications have no
  public description that was found.
- Order of priority vectors, the same-sender rule, ageing details and "only designated ports carry root information" are
  partly from memory; `docs/design.md` marks them.
- Event counts rest on assumed BPDU sequences, not on captures of real switches.
- Thresholds and severities are own choices without field data.
- A sender that copies the identifier, cost and timers of a known switch is not noticed. Changes inside MST instances
  are not tracked.
- That the ESP32-S3 has no Ethernet MAC is general knowledge, not checked in the data sheet. No controller was checked for
  its multicast filter.
- The licence of `libfuzzer-sys` includes NCSA, whose text the crate does not ship (coordinator's check).

## Registry record

```json
{
  "id": "stp-observation",
  "priority": "P2",
  "decision": "CREATE",
  "evidence": [
    "https://docs.rs/packet-dissector-stp/0.6.3",
    "https://docs.rs/crate/jflib-netpkt/0.2.2",
    "https://docs.rs/crate/uast-net/0.1.5",
    "https://docs.rs/etherparse/0.21.1",
    "https://docs.rs/smoltcp/0.14.0",
    "https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-bpdu-encoding-0509.pdf"
  ],
  "gap": "BPDU decoders exist, but no no_std crate was found that tracks root, bridges and topology changes of a segment and reports deviations from a baseline.",
  "target": "PORTABLE_NO_STD",
  "license_review": "DONE",
  "owner": "agent-47",
  "repo": "https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-stp-observation",
  "dependencies": [],
  "status": "STATIC_REVIEWED",
  "validation": "NOT_RUN",
  "files": 34,
  "tests": "29 unit, 39 integration, 3 property tests, 1 fuzz target; none run"
}
```

`files` counts 31 package files plus specification, task and this report. Dev and fuzz dependencies: `proptest` "1"
(MIT OR Apache-2.0) and `libfuzzer-sys` "0.4" ((MIT OR Apache-2.0) AND NCSA).
