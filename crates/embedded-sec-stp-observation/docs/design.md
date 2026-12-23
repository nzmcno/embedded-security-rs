# Design

The specification `../../../specifications/stp-observation.md` has the problem, the evidence of the gap, the wire
layout, the sources and the threat model. This file explains the decisions.

## Layers

| Module | Task |
|---|---|
| `bpdu`, `deviation`, `id` | BPDU from the protocol identifier; departures that bridges tolerate |
| `frame` | Ethernet, tags, LLC, SNAP; decides the tree |
| `check` | stateless checks of timers and of root, sender and cost |
| `policy` | what the caller expects |
| `state` | table lookup, repeat suppression, priority vector, topology change episodes |
| `monitor`, `finding` | evaluation per BPDU, output |

## Decisions

- **Accept what a bridge accepts.** A reader stricter than the switch would call a BPDU malformed that in fact changes
  the root. So departures become `FormatDeviation` and the BPDU still counts.
- **Three frame results.** Damage in frames to a BPDU address is an error. A BPDU header to another address is an error
  too, because bridges forward such a frame as data. Everything else is `NotBpdu` and only counted.
- **Root selection like a port.** Better vector, same sender and port, or expired information. RST and MST BPDUs from
  root, alternate or backup ports do not count; port role 0 counts, as the 2009 draft (14.2.9, note) identifies such a
  BPDU as a configuration BPDU.
- **A worse root is not a change.** During reconvergence a bridge may name a worse root while the better information is
  fresh. `ConflictingRoot` (low) shows it without a flip in the stored root.
- **Lifetime clamp 3 to 30 s.** Otherwise a hello time of 0 would expire everything at once and 255 s would keep a
  forged root for almost 13 minutes.
- **Suppression by content.** The memory of reported conditions is cleared when type, version, root, timers or
  deviations of a sender change, and after `repeat_ms`. A bit is set only after the finding was stored. Changing the
  content on purpose gives more findings, not fewer. `Malformed` compares error and source with the last one only.
- **Topology changes as episodes.** The flag is sent with every BPDU for a while. Announcements up to 5 s apart belong to
  one change. Somebody who spaces them wider produces a burst, closer together a persistent change.
- **No eviction of live entries.** With eviction, a flood of invented bridges would push out the real ones without a
  trace.
- **Clock steps backwards** end the repeat intervals, so a finding is repeated instead of missed. The lifetime of root
  information and the wait for `BpduSilence` start again at the new time. Table entries keep their old time until their
  next BPDU, so silent ones can be reused only later; a full table is reported.

## Why 12 findings per frame are enough

1 for the bridge (new, changed or no room) + 7 lasting conditions (`RootNotInBaseline`, `UnexpectedBridge`,
`BpduOnEdgePort`, `FormatDeviation`, `OlderProtocol`, `InconsistentVector`, `TimerProblem`) + 2 for the root
(`RootChanged`, `PriorityZeroRoot`) + 2 for the topology change = 12.

- `StaleInformation` excludes the two root findings.
- `MstiNotTracked` needs an MST BPDU, which excludes `OlderProtocol`.
- Without room for the tree there is 1 `CapacityExceeded` more, but nothing about root, topology or MST instances.

The test `one_frame_can_cause_the_documented_maximum` reaches 12. The property test and the fuzz target assert the
bound. None of them was run.

## Clause numbers and their origin

| Statement | Clause | Origin |
|---|---|---|
| BPDU layout, encoding, validation | 802.1Q 14 | read in the 2009 draft P802.1aq/D1.5++ |
| Discard configuration BPDUs with message age >= max age | 802.1D-2004 9.3.4 | test suite |
| Timer relations | 802.1D-2004 17.14 | test suite |
| Timer ranges 6 to 40, 1 to 10, 4 to 30 s | RFC 4188 | read |
| Order of priority vectors, same-sender rule | 802.1Q 13.10 (802.1D-2004 17.6) | read in the 2009 draft of clause 13 |
| Three hello times; message age + 1 s, rounded, against max age | 802.1Q 13.29.32 (802.1D-2004 17.21.23) | read in the 2009 draft of clause 13 |
| Root information only from designated ports; configuration BPDUs count as designated | 802.1Q 13.29.13 (802.1D-2004 17.21.8) | read in the 2009 draft of clause 13 |
| No topology change announcement on edge ports | 802.1Q figure 13-28 | read in the 2009 draft of clause 13 |

The draft of clause 13 is the public contribution P802.1aq/D1.5++ of May 2009, read by the independent reviewer. The
802.1D-2004 numbers come from the test suites. The published editions were not available.

## Open questions

- Confirm the PVST+ VLAN record offset, and look at a PVST+ topology change notification, with a capture from own
  equipment.
- Root tracking per MST instance, if somebody needs it.
- A common MAC address type for the observation packages.
