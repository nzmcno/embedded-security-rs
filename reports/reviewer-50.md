# reviewer-50 — independent review of embedded-sec-stp-observation

Date: 2026-12-23. Method: reading and calculation by hand. No cargo, rustc, rustfmt, tests, examples or scripts of the
repository were run; no state-changing git commands. Every compile statement is an **estimate**.

| Package | Compile errors | Logic errors fixed | Tests added | Compiles (estimate) |
|---|---|---|---|---|
| stp-observation | 0 found | 2 | 3 | high |

## Fixed

Line numbers are those after the change.

- `src/monitor.rs:780` (`track_root`): after a clock step backwards, `now - refreshed` saturated to 0. The stored root
  stayed fresh until the clock had caught up, so a real change to a worse root was only a `ConflictingRoot`. The lifetime
  now starts again. `docs/design.md` had claimed that clock steps end every waiting period.
- `src/monitor.rs:241` (`poll`): the same error delayed `BpduSilence`. The wait now starts again.
- `README.md`, `specifications/stp-observation.md`: the event table counted `TopologyChange` on edge ports. RSTP and MSTP
  switches announce no topology change there (2009 draft, figure 13-28), so the count is one less, and the topology
  findings cannot appear at all.
- `README.md`: added the case of a better switch plugged into the monitored segment (3 to 4 findings), the missing upper
  limit for findings over time, `tc_gap_ms` against the hello time (false bursts from 5 s on), what hides `BpduSilence`,
  and that bridges judge hops instead of message age inside an MST region.
- `docs/design.md`: the three rules "from memory" now have a source (below).
- `tests/properties.rs`, `fuzz_targets/observe_stp.rs`: `expected_variant` was never set, so `OlderProtocol` was not covered.

Tests added in `tests/monitor.rs`: the maximum of 12 findings, a better switch on the segment, clock steps for ageing and
silence.

## Checked

- **Compiling.** Disjoint field borrows in `evaluate` and `evaluate_notification`, `as_deref_mut` on `Option<&mut _>`,
  reborrows of `reporter.out`, inference of `E` in `find_slot`, constants as patterns (derived `PartialEq` and `Eq` down to
  `MacAddr`), const functions, the `findings!` macro, slice comparisons in tests, E0716. No API newer than Rust 1.81 found.
- **Expected values.** All unit and integration tests were traced; none is wrong.
- **Layout.** Offsets, flags, MSTI record, lengths 35/36/102, version 3 length and timer unit agree with clause 14 of the
  draft P802.1aq/D1.5++ (May 2009). The draft itself overlaps at 102 octets (14.5 d says "less than 103", e says "102 or
  more"); the code reads 102 as an MST BPDU, which fits the length of the format.
- **Root selection.** Vector order and same-sender rule (13.10), designated ports and configuration BPDUs (13.29.13),
  three hello times and message age + 1 s, rounded (13.29.32) agree with
  https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-spanning-tree-protocols-0509.pdf. The UNH-IOL RSTP
  suite says the same about message age, and expects exactly 2 RST BPDUs with the topology change flag.
- **Event counts** by hand: failover 2 or 3, return of the old root 2, reboot of the near switch 3 to 4, better switch on
  the segment 3 to 4. Edge ports: one less.
- **Maximum per frame.** 1 bridge + 7 lasting conditions + 2 root + 2 topology = 12, reachable. With stale information it
  is 11, without room for the tree 10. With an MST BPDU `MstiNotTracked` replaces `OlderProtocol`, again 12.
- **Full tables, suppression.** A full table is reported once per hour and never evicts live entries. Changing content
  defeats the suppression, but only towards more findings. `poll` reports a silence once, however long it lasts.
- Size estimates: tree 248, bridge 72, `StpMonitor<1, 8>` 1000, `StpMonitor<16, 64>` 8752, `Findings<12>` 592 octets.
- Timer ranges against RFC 4188. Licence files equal the root files.

## Open

1. PVST+: the VLAN record offset 36 fits the length 0x32 in Cisco 24063, but no public layout or capture confirms it. The
   format of a topology change notification in PVST+ is unknown. The Extreme page could not be fetched and was not checked.
2. `InconsistentVector` is held back for `repeat_ms` even if the kind of contradiction changes while root, type and timers
   stay the same. The same holds for the deviations of notifications from one source.
3. Port number 0 is not allowed by the draft (14.2.7) and gives no finding.
4. After a clock step backwards, silent table entries keep their future time and are reused later than configured. A full
   table is reported.
5. The published IEEE standards were not available; the drafts are unapproved.
6. That the ESP32-S3 has no Ethernet MAC is supported only indirectly by documentation; the data sheet was not checked.
