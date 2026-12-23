# embedded-sec-stp-observation

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Listens to the spanning tree messages (BPDUs) on one Ethernet segment that you own, and reports changes: a new root,
an unknown bridge, a BPDU on a port for end devices, bursts of topology changes, wrong timers, damaged BPDUs. It reads
STP, RSTP, MSTP and PVST+ BPDUs from bytes that you supply. It sends nothing and has no function that builds a BPDU.

**A finding is a hint, not proof of an attack.** Switch reboots, failover and planned changes cause most findings; the
table below shows how many.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API uses allocation |
| `std` | no | implies `alloc` |

## Example

```rust,ignore
let roots = [
    ExpectedBridge::new(CORE_SWITCH).with_priority(4096)?,
    ExpectedBridge::new(BACKUP_SWITCH).with_priority(8192)?,
];
let policy = StpPolicy {
    segment: SegmentKind::Edge { switch: Some(ACCESS_SWITCH) },
    expected_roots: Some(&roots),
    ..StpPolicy::DEFAULT
};
let mut monitor: StpMonitor<1, 8> = StpMonitor::new(StpMonitorConfig::DEFAULT);
let mut findings: Findings<MAX_FINDINGS_PER_FRAME> = Findings::new();

monitor.observe_frame(&policy, ethernet_frame, now_ms, &mut findings);
monitor.poll(now_ms, &mut findings);     // every few seconds; reports missing BPDUs
for f in findings.iter() { /* f.kind(), f.severity(), evidence */ }
findings.clear();
```

See `examples/watch_segment.rs`. If your driver strips the Ethernet header, use `observe_bpdu` and name the tree
yourself. Use one monitor per segment.

## Findings

Severities are this package's own judgement. "Repeats" are held back for one hour (`repeat_ms`) and counted.

| Finding | Severity | When |
|---|---|---|
| `RootLearned`, `NewBridge` | info | first root of a tree; first BPDU of a bridge in a tree |
| `RootChanged` | medium | another root was accepted; every change, never held back |
| `PriorityZeroRoot` | high, low at the first BPDU | the accepted root has priority 0 and is not in `expected_roots` |
| `RootNotInBaseline` | high | a BPDU names a root that is not in `expected_roots` |
| `UnexpectedBridge` | high | the sender is not in `expected_bridges` |
| `BpduOnEdgePort` | high | on an edge port, not from its own switch, or a topology change notification |
| `ConflictingRoot` | low | another root is named, but a bridge would not accept it |
| `DesignatedBridgeChanged` | low | same root, but another bridge leads to it on this segment |
| `BridgeIdChanged` | medium | a known bridge address uses another priority |
| `InconsistentVector` | medium | root, sender and cost contradict each other |
| `TimerProblem` | low | timer out of range, or not `2 x (forward delay - 1) >= max age >= 2 x (hello + 1)` |
| `StaleInformation` | low | message age at or above max age; not used for the root |
| `OlderProtocol` | low | older variant than `expected_variant`, for example STP where RSTP is expected |
| `TopologyChange` | info | a topology change started (announcements up to 5 s apart count as one) |
| `TopologyChangeBurst` | medium | 5 topology changes started within 10 minutes; once per window |
| `TopologyChangePersistent` | medium | one topology change is announced for 75 s or longer |
| `BpduSilence` | low | no BPDU of a tree for 30 s; needs `poll` |
| `FormatDeviation` | low | accepted by bridges, but not as the standard describes it |
| `Malformed` | medium | a bridge would not accept it: truncated, unknown type or version, wrong address or header |
| `MstiNotTracked` | info | the BPDU has records of MST instances, which this package does not follow |
| `CapacityExceeded` | medium | a table is full |

The thresholds are own choices too; change them in `StpMonitorConfig`.

### How many findings does a normal event cause?

Traced by hand for **one tree**, with RSTP, default settings, no baseline lists, on an access port of one switch:

| Event | Findings | Number |
|---|---|---|
| Monitor starts | `NewBridge`, `RootLearned` | 2 |
| Root fails, the switch next to the monitor becomes root | `RootChanged`, `TopologyChange` (*) | 2 |
| Root fails, another switch becomes root | `RootChanged` twice (the near switch claims the root for a moment), `TopologyChange` (*) | 3 |
| Old root comes back, or a planned root change to a better root | `RootChanged`, `TopologyChange` (*) | 2 |
| The near switch reboots | `BpduSilence` if it takes 30 s or more, `RootChanged` twice, `TopologyChange` (*) | 3 to 4 |
| A new switch with a better priority is plugged into the monitored segment itself | `NewBridge`, `RootChanged`, `TopologyChange`; `ConflictingRoot` if the old switch still sends one BPDU with the old root | 3 to 4 |

- (*) **One less on an edge port.** RSTP and MSTP switches do not announce topology changes on a port that they treat
  as an edge port (PortFast and similar). There you see root changes, but no `TopologyChange` finding of any kind.
- In a network with loops, old root information can circulate for a moment. Each switch back and forth is one more
  `RootChanged`. This was not counted.
- **Multiply by the number of trees.** Every PVST+ VLAN is a tree. VLAN 1 counts twice, because such switches send it
  both ways (`Common` and `Vlan(1)`).
- With `expected_roots`, add 1 `RootNotInBaseline` (high) whenever the near switch claims the root for a moment and is
  not listed.
- Add 1 `PriorityZeroRoot` for each change to a root with priority 0 that is not listed.
- The second `RootChanged` is missing if the near switch never sends its own claim. On trunks and mirror ports several
  bridges talk, which adds `NewBridge` and `ConflictingRoot`. These cases were not counted.

A single `RootChanged` followed by a listed root is normal. Look closer if the new root is not one of your switches.

## Setting it up

1. Run it without lists first, and read `trees()` and `bridges()`. Compare them with the switch configuration, not only
   with what the monitor saw: an intruder that is already there would end up in your baseline.
2. Put the root **and the backup root** into `expected_roots`. If you gave your root priority 0, list it; otherwise you
   get `PriorityZeroRoot`.
3. On an access port set `Edge { switch: Some(address) }`. Switches send BPDUs on edge ports as well, so `None` reports
   your own switch once per hour. Use `None` only if the port filters its BPDUs. The address is the **bridge address**
   from `bridges()`, not the source address of the frame.
4. Some switches use a different bridge address per VLAN. Then use `Bridged` with `expected_bridges` instead.
5. For planned work, expect the numbers above, or do not call the monitor during that time.

Root guard and BPDU guard on the switch prevent these problems. This package only notices them.

## When the tables are full

`T` counts trees, `B` counts bridges per tree. A new tree or bridge that does not fit gives `CapacityExceeded` (once per
hour and table) and `stats().untracked` counts each such BPDU. Its content is still compared with the policy, then
without holding back repeats. Entries in use are never replaced. An entry that was silent for 24 hours can be reused.
Somebody who fills the table is therefore noticed, but new real bridges are not tracked until then.

**The number of findings has no upper limit over time.** Repeats are held back only while a sender's BPDUs stay the
same. Somebody who changes the root or the timers with every BPDU, uses a new bridge address each time, or alternates
between two kinds of damage gets new findings each time, up to 12 per frame. Nothing is hidden by this, but limit the
rate where you store or send the findings.

If the `Findings` buffer is full, `dropped()` counts the loss. Lasting conditions are reported with the next BPDU
instead. One-time events (`NewBridge`, `RootChanged`, `TopologyChange`) are lost, so use `MAX_FINDINGS_PER_FRAME` (12)
and empty the buffer after every call. `poll` adds up to `T` findings.

## Differences from a real bridge

- Version numbers and lengths are judged like an MST bridge does. An STP or RSTP bridge may read the same BPDU
  differently; the difference shows up as `FormatDeviation`.
- The loopback check (a bridge ignores its own BPDUs) is not possible here, because the monitor has no bridge identity.
- Ageing is simplified: root information lives for three hello times, limited to 3 to 30 s, for all variants. Classic
  STP waits for max age. So with STP, `Expired` can come earlier than on the switch.
- RSTP adds 1 s to the message age, rounds to whole seconds, and drops the information if the result exceeds max age.
  Values in the last half second below max age are therefore not flagged here, although an RSTP bridge drops them.
- Inside an MST region a bridge looks at the remaining hops instead of the message age, and drops information that
  arrives with 0 or 1 hop. The monitor does not know the region: it uses the message age for all BPDUs and does not
  evaluate the hops. Changes of an MST region or inside an MST instance are not reported, only
  their topology change flags.
- An RST BPDU sent by an MST bridge names the regional root as its sender. That is how it is transmitted.
- A standard BPDU with a VLAN tag still counts for `Common`, with the deviation `VlanTag`. A switch may drop it or
  forward it.

## Limitations

- **BPDUs are not authenticated.** Somebody who copies the identifier, cost and timers of your switch is not noticed.
- Topology changes are not announced on edge ports (see the table above). To watch them, use a port that the switch does
  not treat as an edge port, or a mirror of an uplink.
- `tc_gap_ms` (5 s) must be longer than the hello time. With a hello time above 5 s, one topology change is counted
  several times and can look like a burst.
- `BpduSilence` and `last_bpdu_ms` count every BPDU of the tree. If your switch falls silent while another device still
  sends BPDUs, there is no `BpduSilence`.
- The monitor sees one segment. A root change elsewhere appears only if it reaches this segment.
- PVST+: the position of the VLAN number is derived from vendor documents and not confirmed with a capture. For PVST+
  topology change notifications no description was found; the VLAN tag is used, else the tree is `VlanUnknown`.
- The Extreme/Brocade variant of PVST+ to 03:04:08:00:07:00 is reported as `Malformed`, not decoded.
- EtherType frames to the BPDU addresses are ignored and only counted. LLDP may use such an address.
- Hello times from 1 to 10 s are accepted, although 802.1D-2004 fixes 2 s.
- **Hardware:** the ESP32-S3 has no built-in Ethernet MAC (the page of the `espp/ethernet` component lists only ESP32
  and ESP32-P4 with one; data sheet not checked), so you need an external controller. It must pass the multicast
  addresses above to your code; many filter them by default. A Wi-Fi station normally does not see BPDUs. A switch
  with BPDU filter on the port sends none.
- Findings contain MAC addresses. Redact them before you export them. `Debug` hides the MST configuration name.

## Resource use (estimates, not measurements)

Tree entry about 250 octets, bridge entry about 72. `StpMonitor<1, 8>` about 1 KiB, `StpMonitor<16, 64>` about 8.5 KiB,
`Findings<12>` about 0.6 KiB (rounded). Work per frame is proportional to its length plus `T + B`. No allocation, no
recursion.

## Reused crates and new code

No runtime dependency. `packet-dissector-stp` 0.6.3 and `jflib-netpkt` 0.2.2 also decode BPDUs, but do not fit `no_std`
at Rust 1.81 and keep no state (see `../../specifications/stp-observation.md`). The reader and the monitor are new. The
MAC address type is a copy from `embedded-sec-ndp-observation`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
