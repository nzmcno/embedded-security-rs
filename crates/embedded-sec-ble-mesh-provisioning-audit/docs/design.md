# Design

See `../../../specifications/ble-mesh-provisioning-audit.md` for the problem, the PDU table, the verdict table and the
comparison of existing crates. This file explains the choices.

## Modules

| Module | Content |
|---|---|
| `value` | field values, bit fields, `EntropyEstimate` |
| `beacon` | unprovisioned device beacon and PB-GATT service data |
| `pdu` | `parse_pdu`, `Capabilities`, `Start` |
| `session` | order of steps, anomalies, comparisons, counters, `Summary` |
| `protection` | the verdict |
| `policy`, `assess` | caller settings, findings |

## Rules and sources

Sections of Mesh Protocol v1.1 unless stated otherwise.

| Rule | Source |
|---|---|
| Lengths and field values | 3.10.2, 5.4.1, Tables 5.17 to 5.46, 5.52 |
| PDU type values | Assigned Numbers according to Table 5.17; not opened. Compared with ESP-IDF (`prov_common.h:44-57`) and the sample data in 8.7 and 8.13 |
| Key in a certificate counts as out of band | 5.4.2.3 |
| Order of the steps | 5.4.2.1 to 5.4.2.5 |
| Records only before Invite | 5.4.2.6 |
| Old algorithm forbidden if another is offered; only-OOB flag | 5.4.1.2, 5.4.2.3 |
| Equal public keys fail | 5.4.2.3 |
| Equal confirmations fail | 5.4.2.4.2 |
| Equal randoms are suspicious | SIG notice on CVE-2020-26560; not a step in v1.1 |
| Number of possible OOB values | 5.4.2.4.3, 5.4.2.4.4 |
| Verdict | Mesh Security Overview v1.0, Tables 3.1 and 3.2 |

Two conflicts in Capabilities (a size without a known action) are the crate's own plausibility check.

## Decisions

- **The session reads octets, not decoded PDUs.** A decoded `Pdu` no longer has the withheld values, so a session fed
  with `Pdu` could not compare them.
- **Withheld values are held in a private type** without accessor, `Debug` or `PartialEq`. Confirmations and randoms are
  overwritten as soon as they were compared or the attempt ends. Public keys stay, to notice reuse in the next attempt.
- **The comparison is not constant-time.** All values are in the same recording the caller already has; nobody can
  measure it to learn something new.
- **A bad choice beats an incomplete recording.** No later PDU can repair "no OOB and key in band". The reverse does not
  hold: a good choice needs the complete, regular exchange before a "depends" verdict.
- **A closed set of verdicts without "secure".** The strongest ones name what the owner must check.
- **Reserved values are decoded, not rejected.** The device must fail on them, the provisioner ignores some, and Zephyr
  uses sizes above 8. An audit should show them.
- **Failed is accepted from both sides.** The text on the timer in 5.4.4 has the provisioner send it on a timeout.
- **An earlier unprotected attempt is counted.** The verdict covers the latest attempt, but a completed weak one may have
  given the keys away. Its verdict is taken when the next Invite arrives.
- **With an OOB public key, a poor OOB value is Low**, like no OOB value at all: the overview knows no weakness for any
  method then.
- **Anomalies of records before Invite** count for the session, not for the attempt that follows.

## Invariants

- Each `feed_bytes` call raises `pdus` by one (saturating).
- `emitted == recorded + dropped`; the verdict is always emitted first.
- `DependsOn...` implies: Complete seen, no step missing, no anomaly in the attempt, no identical values.
- Every index is a pattern, `get`, or an array of matching size; shifts stay below 16.

## Open questions

- Whether v1.1.1 changes any value used here.
- Whether erratum 16350, which according to the Zephyr documentation calls blinking, pushing and numeric values
  insecure, deserves its own finding. The default of 40 bits already reports all of them.
