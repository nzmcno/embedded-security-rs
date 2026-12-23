# embedded-sec-ble-mesh-provisioning-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Tells the owner of Bluetooth Mesh devices how well a provisioning exchange was protected against an active attacker.
Input is supplied data: the unprovisioned device beacon and the provisioning PDUs with their direction, for example from
the log of the owner's own provisioner. Output is a typed description, a verdict and findings with stable codes.

The crate has no radio and sends nothing. It calculates no keys, confirmations or AuthValues, and no function takes a
candidate OOB value. Public Key, Confirmation, Random, Data and record contents are never returned or printed.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_ble_mesh_provisioning_audit::{
    assess, Direction, Findings, Policy, ProvisioningSession,
};

let mut session = ProvisioningSession::new();
// Synthetic: Invite; Capabilities with both algorithms and static OOB; Start
// with the old algorithm, public key in band and static OOB.
let _ = session.feed_bytes(Direction::ProvisionerToDevice, &[0x00, 0]);
let _ = session.feed_bytes(
    Direction::DeviceToProvisioner,
    &[0x01, 1, 0x00, 0x03, 0, 0x01, 0, 0, 0, 0, 0, 0],
);
let _ = session.feed_bytes(Direction::ProvisionerToDevice, &[0x02, 0, 0, 1, 0, 0]);

let mut findings = Findings::<32>::new();
let result = assess(&session.summary(), &Policy::new(), &mut findings);
assert_eq!(
    result.protection.to_string(),
    "not protected: public key in band with the old CMAC algorithm"
);
assert!(findings.find_code("MESH-NEW-ALGORITHM-NOT-USED").is_some());
```

See also `examples/assess_provisioning.rs`.

## How to feed it

- Reassembled provisioning PDUs, starting at the type octet, in the order in which they were sent, without
  retransmissions. PB-ADV segments, PB-GATT proxy PDUs and Remote Provisioning messages must be unpacked first.
- One session per device. A new Invite starts a new attempt.
- Call `assess` before each new Invite if you want findings on every attempt. A later call covers the choices of the
  latest attempt only and says so with `MESH-EARLIER-ATTEMPTS`. `MESH-EARLIER-NOT-PROTECTED` counts earlier attempts
  with the verdict `NotProtected`.
- Call `link_closed()` if the log shows that the link was closed.
- An error of `feed_bytes` can be ignored: the malformed PDU also shows up as an anomaly.

## Verdict

`Summary::protection` follows Tables 3.1 and 3.2 of the Bluetooth SIG's Mesh Security Overview v1.0.

| Verdict | Meaning |
|---|---|
| `NotProtected` | Key in band without OOB; key in band with the old algorithm; or both sides sent an identical value. Reported for incomplete recordings too |
| `Unknown` | The recording does not show enough. The reason is given |
| `DependsOnOobValue` | New algorithm, key in band, OOB method. As good as the OOB value is random and secret |
| `DependsOnKeySource` | The provisioner says it had the device's public key from another source |

There is no verdict "secure".

## Entropy estimate

Upper bound: log2 of the number of possible values, rounded down. Digits give 10^n values; blinking, beeping, vibrating,
pushing and twisting give 10^n - 1; alphanumeric values give 36^n.

| Size n | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 |
|---|---|---|---|---|---|---|---|---|
| digits and counts | 3 | 6 | 9 | 13 | 16 | 19 | 23 | 26 |
| alphanumeric | 5 | 10 | 15 | 20 | 25 | 31 | 36 | 41 |

It assumes that every value is equally likely. Zephyr v4.5.1 shifts random octets into range (`prov.c:184-209`), which
makes small values more likely, so its real numbers are lower.

The default minimum of 40 bits is **this crate's own number**, not one of the SIG. The default threshold of 3 failed
attempts is its own number too.

## Findings

The severities are this crate's own, not the SIG's.

| Code | Severity | When |
|---|---|---|
| `MESH-NOT-PROTECTED` | High | verdict `NotProtected` |
| `MESH-PROTECTION-UNKNOWN` | Medium | verdict `Unknown` |
| `MESH-DEPENDS-ON-OOB-VALUE` | Info | verdict `DependsOnOobValue` |
| `MESH-DEPENDS-ON-KEY-SOURCE` | Info | verdict `DependsOnKeySource` |
| `MESH-IDENTICAL-VALUES` | High | public key, confirmation or random of both sides equal, in any attempt |
| `MESH-NO-OOB-AUTH` | High; Low with an OOB public key | method "no OOB" |
| `MESH-PUBLIC-KEY-IN-BAND` | Low; Medium if the device offers an OOB key | device key sent in band |
| `MESH-OLD-ALGORITHM` | High; Medium with an OOB public key | CMAC-AES128 chosen |
| `MESH-NEW-ALGORITHM-NOT-USED` | Medium | CMAC-AES128 chosen, HMAC-SHA256 on offer |
| `MESH-DEVICE-LACKS-NEW-ALGORITHM` | Medium | device does not offer HMAC-SHA256 |
| `MESH-STATIC-OOB` | Medium; Low with an OOB public key; Info if `static_oob_vouched` | static OOB chosen |
| `MESH-SHORT-OOB` | Medium; Low with an OOB public key | estimate below `min_oob_bits` |
| `MESH-OOB-STRENGTH-UNKNOWN` | Medium; Low with an OOB public key | size above 8 or reserved action |
| `MESH-WEAKER-OOB-VALUE` | Low | device offers an input or output value with more whole bits |
| `MESH-ONLY-OOB-VIOLATED` | High | device accepts only OOB authentication, Start chose otherwise |
| `MESH-NOT-OFFERED` | Medium | Start chose something the Capabilities do not offer; not for an OOB public key if a certificate is announced |
| `MESH-CAPABILITIES-CONFLICT` | Low | Capabilities contradict themselves |
| `MESH-CERTIFICATE-NOT-USED` | Low | certificate announced, key in band |
| `MESH-BEACON-CONFLICT` | Low | certificate support announced without record support |
| `MESH-PUBLIC-KEY-REPEATED` | Medium | a side used its last public key again |
| `MESH-PROHIBITED-VALUE` | Medium | prohibited field value |
| `MESH-RESERVED-VALUE` | Low | reserved value or bits |
| `MESH-FAILED` | Info; Low for confirmation or decryption failed | latest attempt ended with Failed |
| `MESH-REPEATED-CONFIRMATION-FAILURE` | Medium | `repeat_threshold` or more attempts stopped at the confirmation |
| `MESH-REPEATED-FAILURE` | Low | `repeat_threshold` or more attempts did not complete |
| `MESH-EARLIER-ATTEMPTS` | Info; Low if one completed | earlier attempts not covered |
| `MESH-EARLIER-NOT-PROTECTED` | High if one completed; else Low | earlier attempts with verdict `NotProtected` |
| `MESH-STEP-MISSING` | Low | step not in the recording |
| `MESH-SEQUENCE` | Low | anomaly anywhere in the session |

## What to do about it

- `NotProtected` and completed, now or in an earlier attempt (`MESH-EARLIER-NOT-PROTECTED`): an attacker who took an
  active part in the exchange may know the network key and the device key. The device key also opens the messages that
  later brought application keys to the device. A mere listener learns none of this that way. If you cannot rule out
  such an attacker, refresh the network keys **and** the application keys the device had, without this device. A refresh
  leaves every application key unchanged that gets no new value (section 3.11.4). Then reset the device and provision
  it again.
- **Replace a static OOB value that was used with the old algorithm and the key in band**, also if the attempt failed.
  An active attacker can compute it from the exchange, whatever its length (CVE-2020-26559), and use it against the new
  algorithm later. If it cannot be replaced, use an OOB public key.
- Best choice where the device allows it: OOB public key and new algorithm, with a random OOB value on top. Without an
  OOB public key, everything rests on the OOB value.
- Static value: the SIG recommends the full 256 bits. Set `static_oob_vouched` only if you know that the value is
  random, at least 128 bits long, different for each device, and was never used as described above.
- Input or output value: of all defined ones, only eight alphanumeric characters reach the default minimum of 40 bits.
  Many devices have no display or keypad for that. Then prefer an OOB public key or a static value, for example from a
  printed code. If only digits or counts are possible, choose the largest size, use a new value for each attempt, stop
  after a failed attempt instead of repeating it, and provision where no stranger is in radio range. Lower
  `min_oob_bits` only as a deliberate decision; it changes the finding, not the protection.
- The device offers neither the new algorithm nor an OOB public key: no choice in Start protects the exchange against an
  attacker in the middle. Look for a firmware update, or provision out of the radio range of strangers.
- The four CVEs of 2020 (CVE-2020-26556, -26557, -26559, -26560) affect Mesh Profile 1.0 and 1.0.1. The new algorithm
  of v1.1 needs support on both sides.

## Differences to real implementations

Compared with Zephyr v4.5.1 (`subsys/bluetooth/mesh/`) and ESP-IDF v5.5.7 (`components/bt/esp_ble_mesh/core/`), by
reading.

| Topic | This crate | Zephyr | ESP-IDF |
|---|---|---|---|
| Reserved values | decoded and reported | sizes up to 32 allowed (`prov.h:71-75`) | provisioner rejects sizes above 8 (`prov_pvnr.c:1268`, `:1294`) |
| Record PDUs | parsed | unknown type (`prov.c:434`) | parsed if built with certificate support |
| Static OOB not offered | `MESH-NOT-OFFERED` | provisioner accepts any non-zero OOB Type (`provisioner.c:150-154`) | not compared |
| Confirmation length | must fit the algorithm | same (`prov.c:449-458`) | 16 or 32 accepted by the length check (`prov_common.c:104-137`) |
| Identical public key | reported | provisioner rejects (`provisioner.c:430`), device only with an OOB key (`provisionee.c:375-387`) | no comparison found |
| Identical confirmation | reported | provisioner rejects (`provisioner.c:678`), device does not compare | both reject (`prov_pvnr.c:1986`, `prov_node.c:543`) |
| Identical random | reported | both reject (`provisioner.c:639`, `provisionee.c:427`) | provisioner rejects (`prov_pvnr.c:2221`), no comparison found in the device |
| Choice of the output action | stronger offer reported | made by the application | lowest offered bit, so blinking before digits (`prov_pvnr.c:1286`) |

## Resource use (estimates, not measurements)

- `ProvisioningSession`: about 500 octets, of which about 400 are held values. `Summary`: about 100 octets.
- `Finding`: about 16 octets; `Findings<32>`: about 520 octets.
- No heap, no recursion. Work per PDU is linear in its length.

## Limitations and unsupported cases

- The verdict concerns the attacker in the middle during provisioning, nothing else. It does not cover the network
  afterwards or the implementation's random numbers.
- Capabilities are shown as recorded. An attacker may have changed them on the way. Compare them with what the product
  is known to support.
- An OOB public key is only the provisioner's statement. Its source and any certificate check are not visible.
- For static OOB, length, randomness and reuse in other devices are not visible.
- Public keys are not checked for being valid curve points. A provisioner that rejects an invalid key only closes the
  link.
- A provisioner closes the link on errors without a PDU, so the reason of an attempt that just stops is not visible.
- Repeated keys are searched only between an attempt and the last earlier one with a key. Repeated randoms and
  confirmations of one side are not searched.
- Capabilities and Start keep the first value if they are repeated. The verdict is then `Unknown`, or `NotProtected` if
  the first Start already decides that.
- The session does not check that beacon and PDUs belong to the same device, or that all PDUs belong to the same
  exchange. If pieces of two recordings fit together without a gap, for example the first three PDUs of one device and
  the rest of another, or if a new attempt lost exactly its first PDUs, the verdict can be too good. Interleaved,
  repeated or reordered PDUs give anomalies.
- `MESH-NOT-OFFERED` for an OOB public key can be a false alarm if the provisioner had the key from a certificate, but
  neither beacon nor Records List was fed. Section 5.4.2.3 counts such a key as available out of band; no rule was found
  that the device must also set the bit in Capabilities.
- Withheld means withheld by type. If the caller cuts the PDUs in the wrong place, key material can end up in what is
  shown. `Error`, `Pdu::Unknown` and the beacon error show the first octet. A piece of 8 or more octets that starts with
  0x0B is read as a Record Response and shows 7 octets; one of odd length that starts with 0x0D is read as a Records
  List and shows 2. The other known types have strict lengths, which makes it unlikely there, but does not rule it out.
- Confirmations and randoms are overwritten when no longer needed. Public keys stay for the life of the session. The
  compiler may drop the writes, moving a session leaves a copy behind, and dropping it does not clear memory.
- Written against v1.1. A later v1.1.1 exists according to a secondary source; it was not read.

## Reused crates vs. new code

No runtime dependencies. `bluetooth-mesh-stack`, `amaran-mesh`, `ble-mesh` and `bluetooth_mesh` were checked; the
specification lists why none of them fits.

## License

Licensed under either of MIT or Apache-2.0 at your option.
