# Specification: embedded-sec-stp-observation

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE (dependency-free BPDU reader + bounded observation layer) |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (self-review; independent review by reviewer-50) |
| Validation | NOT_RUN |
| Owner | agent-47 |

## Problem

Switches trust the spanning tree messages (BPDUs) they receive. A device that sends a better bridge identifier
becomes the root and can pull traffic through itself; a forgotten switch on a desk socket does the same by accident.
Repeated topology changes flush the address tables and make a network slow. The owner of a small network rarely looks
at the switch logs. A microcontroller with an Ethernet port can listen on one segment and point out changes.

## Non-goals

- Nothing is sent. No function builds a BPDU; builders exist only in `tests/` and in `#[cfg(test)]` modules.
- No spanning tree state machine, no port roles of its own, no BPDU guard, root guard or other countermeasure.
- No per-MSTI root tracking, no comparison of MST regions, no decoding of the SPT (802.1aq) part.
- No proprietary encapsulation except the Cisco one described below.
- No attribution. A finding is a hint, not proof of an attack.

## Evidence of gap

Checked 2026-12-23 with the crates.io API: `bpdu`, `stp`, `rstp`, `mstp`, `spanning tree`, `bridge protocol`, `pvst`,
`802.1D`, `llc snap`, and one web search. A negative search is not proof of absence.

| Crate | Version | License | What it does | What is missing | Read |
|---|---|---|---|---|---|
| [packet-dissector-stp](https://docs.rs/packet-dissector-stp/0.6.3) | 0.6.3 | MIT OR Apache-2.0 | dissects STP, RSTP, MSTP BPDUs into display fields | needs its framework crate, which has no `no_std` attribute; edition 2024, Rust 1.85; no PVST+ VLAN field, no state, no findings | first two thirds of `lib.rs`; attributes of the core crate |
| [jflib-netpkt](https://docs.rs/crate/jflib-netpkt/0.2.2) | 0.2.2 | (MIT OR Apache-2.0) AND MPL-2.0 | codecs for many protocols, STP and RSTP BPDUs among them | Rust 1.98; the page names no MSTP; also builds packets; MPL part needs review; no monitor described | crate page only |
| [uast-net](https://docs.rs/crate/uast-net/0.1.5) | 0.1.5 | MIT | capture files to syntax trees, STP included | no monitor, no findings described; examples use `std` | crate page only |
| [sks3200](https://docs.rs/crate/sks3200/0.1.23) | 0.1.23 | Apache-2.0 | manages one switch model, shows and sets its STP state | not a BPDU reader | crate page only |
| [etherparse](https://docs.rs/etherparse/0.21.1), [smoltcp](https://docs.rs/smoltcp/0.14.0), [pnet_packet](https://docs.rs/pnet_packet/0.35.0) | 0.21.1, 0.14.0, 0.35.0 | MIT OR Apache-2.0, 0BSD, MIT OR Apache-2.0 | general packet libraries | no BPDU item seen in the item lists | item lists only |

`stp` 0.0.0 is an empty placeholder by its description. The `mstp` hits are BACnet MS/TP, a different protocol.

Decision: **CREATE**. Decoders exist, but none fits `no_std` at Rust 1.81, and none keeps state or reports changes.
The fixed layout is small, so a bridge to `packet-dissector-stp` would cost more than the reader.

## Public API (sketch)

```rust,ignore
pub fn parse_frame(frame: &[u8]) -> Result<BpduFrame<'_>, Error>;  // from the destination address
pub fn parse_bpdu(bpdu: &[u8]) -> Result<Bpdu<'_>, Error>;         // from the protocol identifier

pub struct StpPolicy<'a> {
    pub segment: SegmentKind,                              // Bridged | Edge { switch }
    pub expected_roots: Option<&'a [ExpectedBridge]>,      // None: not checked; Some(&[]): nothing expected
    pub expected_bridges: Option<&'a [ExpectedBridge]>,
    pub expected_variant: Option<ProtocolVariant>,         // Stp < Rstp < Mstp
}
pub struct StpMonitor<const T: usize, const B: usize>;     // T trees, B bridge entries, one segment
impl StpMonitor { fn new(StpMonitorConfig); fn observe_frame(..) -> Outcome; fn observe_bpdu(..) -> Outcome;
                  fn poll(now_ms, ..); fn trees(); fn bridges(); fn stats(); }
pub enum Finding { .. }                                    // Finding::severity(), Finding::kind()
```

## Input/output formats

Octet offsets from 0, after 802.1Q clause 14.4 and figures 14-1 to 14-3:

```text
0 protocol id (2) = 0 | 2 version | 3 type          0x00 configuration, 0x80 TCN (ends here), 0x02 RST/MST
4 flags | 5 root id (8) | 13 root path cost (4) | 17 bridge or regional root id (8) | 25 port id (2)
27 message age | 29 max age | 31 hello time | 33 forward delay   (2 each, unit 1/256 s; configuration ends at 35)
35 version 1 length = 0                                          (RST ends at 36)
36 version 3 length (2) = 64 + 16 n, n = 0..=64
38 format selector | 39 name (32) | 71 revision (2) | 73 digest (16)
89 internal root path cost (4) | 93 CIST bridge id (8) | 101 remaining hops | 102 n MSTI records of 16
```

Encapsulations:

| Destination | Framing | Tree |
|---|---|---|
| 01:80:C2:00:00:00 | 802.3 length, LLC 42 42 03 | `Common` |
| 01:80:C2:00:00:08 | 802.3 length, LLC 42 42 03 | `Provider` |
| 01:00:0C:CC:CC:CD | 802.3 length, LLC AA AA 03, SNAP 00 00 0C 01 0B | `Vlan(n)`, or `VlanUnknown` |

At most two VLAN tags (TPID 8100 or 88A8) are read. The VLAN of a PVST+ BPDU comes from the record at BPDU offset 36:
type 0000, length 0002, VLAN (2). **This offset is an inference** from public vendor pages: Cisco document 24063 shows
length field 0x0032 = 50 and the values T:0000 L:0002 D:0001. 50 - 8 (LLC and SNAP) - 35 (configuration BPDU) - 6
(record) = 1 octet of padding, and the Extreme page lists a pad field. An RST BPDU has its version 1 length octet there.

### Which BPDUs are accepted

The rules of 802.1Q clause 14.5 for an MST bridge, because that is the receiver with the widest acceptance:

- Type 0x00 with 35 or more octets and type 0x80 with 4 or more are accepted with **any** version number.
- Type 0x02 needs version 2 and 36 octets, or version 3 and above. From version 3 on it is an MST BPDU if it has 102
  octets, version 1 length 0 and a valid version 3 length; otherwise it is read as an RST BPDU from 35 octets on.
- Extra octets are ignored by a bridge. All these departures are accepted and reported as `FormatDeviation`.
- A configuration BPDU with message age at or above max age is discarded by a bridge (802.1D-2004 clause 9.3.4), and
  RST information of that age is dropped at once. The monitor reports it and does not use it for the root.

## Invariants

- No panic, no allocation, no recursion. Loops are bounded by the input, T, B, 64 MSTI records or 8 stored times.
- Every frame ends in exactly one of: not a BPDU (counted), malformed (finding or counted repeat), observed.
- A finding that repeats is suppressed only after it was stored in the output buffer. A dropped one is tried again.
- A full table gives `CapacityExceeded`. Live entries are never evicted for new ones.

## State and root selection

One monitor per segment. Per tree it stores the best priority vector heard, as a bridge port does (802.1D-2004
clauses 17.5 and 17.6; 802.1Q clause 13): root, external cost, regional root, internal cost, sender, port. A BPDU
replaces it if it is better, if it comes from the same bridge address and port number, or if the stored one is older
than three hello times (own clamp: 3 to 30 s). Only configuration BPDUs and RST or MST BPDUs with port role designated
or 0 count; root, alternate and backup ports only answer. Another root in a BPDU that is not accepted is
`ConflictingRoot`, not a change.

## Findings of one ordinary event

Hand-traced for one tree; the README has the table. An ordinary root failover seen from an access port gives
**2 findings** if the switch next to the monitor becomes root, **3** if another switch does, and one less if the switch
treats the port as an edge port, because it announces no topology change there. Each PVST+ VLAN is its own
tree, and VLAN 1 appears in `Common` as well, so multiply by the number of trees.

## Resource limits

Estimates, not measurements, for 64-bit alignment: tree entry about 250 octets, bridge entry about 72,
`StpMonitor<1, 8>` about 1 KiB, `StpMonitor<16, 64>` about 8.5 KiB, `Findings<12>` about 0.6 KiB. Work per frame:
O(length + T + B).

## Error model

`Error` (Copy, `#[non_exhaustive]`) for input that a bridge would not accept as a BPDU, plus `NotBpdu` for other
traffic and `InvalidPriority` for a wrong baseline entry. Accepted but irregular input carries `Deviations`.

## Dependencies / features

None at runtime. Features `alloc` (reserved) and `std`. Dev: `proptest`. Fuzz: `libfuzzer-sys` in `fuzz/`.

## Licensing rationale

MIT OR Apache-2.0. Written from the sources below; clause numbers are cited, text and tables are not reproduced. No GPL
source (Wireshark, tcpdump forks, Linux bridge, mstpd, Yersinia, Oryx) was opened. Summaries of a
web search quoted one sentence each from a Linux bridge mailing list post and from Oryx comments, both restating clause
9.3.4; those pages were not opened.

- IEEE 802.1 public contribution "merged BPDU encoding" (P802.1aq/D1.5++, May 2009), clause 14:
  https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-bpdu-encoding-0509.pdf
- IEEE 802.1 public contribution "merged spanning tree protocols" (P802.1aq/D1.5++, May 2009), clause 13, read by the
  independent reviewer: https://www.ieee802.org/1/files/public/docs2009/aq-seaman-merged-spanning-tree-protocols-0509.pdf
- UNH-IOL RSTP and MSTP test suites, for clauses 9.3.4, 17.14, 17.21, 17.27 and table 17-1 of 802.1D-2004 and clause 14
  of 802.1Q-2011: https://www.iol.unh.edu/sites/default/files/testsuites/bfc/rstp_D.op.test.suite.pdf and
  https://www.iol.unh.edu/sites/default/files/testsuites/bfc/MSTP_conformance.pdf
- RFC 4188 (timer ranges), RFC 4318 (version values).
- Cisco 24063 (PVST+ addresses, tagging, debug output), Cisco 24062 (flags, ageing, topology change duration), Cisco
  19120 (timer ranges), Extreme SLX-OS pages on PVST+ BPDUs.

**The published standards themselves were not available.** Clause numbers of 802.1D-2004 come from the test suites.
Clause numbers in published 802.1Q editions differ from the 2009 draft: the test suite cites 802.1Q-2011 validation as
clause 14.4, the draft as 14.5. This package uses the draft's numbers.

## Threat model

Someone on the segment controls every octet, the source address and the timing. Handled: irregular lengths and versions,
truncated records, tables filled on purpose (loud, no eviction), steady or spaced topology change flags. Not handled:
a sender that copies the identifier of a known bridge without changing root, cost or timers; changes inside an MSTI;
BPDUs that the switch or the Ethernet controller filters before the monitor sees them.

## Synthetic examples

MAC addresses 02:00:00:00:00:xx. Default timers 20 s, 2 s, 15 s = 0x1400, 0x0200, 0x0F00.

## Acceptance cases

Each BPDU kind; every truncated length; lengths 34/35/36, 101/102/103; version 3 length 63/64/65/80/1088/1104; 64
records; each encapsulation and each wrong variant of it; each finding on and off; suppression and its end; both tables
full; dropped findings tried again; clock going backwards; the event counts above; no panic on arbitrary input.

## Validation status

NOT_RUN.
