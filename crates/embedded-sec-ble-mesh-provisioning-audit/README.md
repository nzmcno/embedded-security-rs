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
  latest attempt only and says so with `MESH-EARLIER-ATTEMPTS`.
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
| `MESH-STATIC-OOB` | Medium; Info if `static_oob_vouched` | static OOB chosen |
| `MESH-SHORT-OOB` | Medium | estimate below `min_oob_bits` |
| `MESH-OOB-STRENGTH-UNKNOWN` | Medium | size above 8 or reserved action |
| `MESH-WEAKER-OOB-VALUE` | Low | device offers an input or output value with more whole bits |
| `MESH-ONLY-OOB-VIOLATED` | High | device accepts only OOB authentication, Start chose otherwise |
| `MESH-NOT-OFFERED` | Medium | Start chose something the Capabilities do not offer |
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
| `MESH-STEP-MISSING` | Low | step not in the recording |
| `MESH-SEQUENCE` | Low | anomaly anywhere in the session |

## What to do about it

- `NotProtected` and completed: an attacker who took an active part in the exchange may know the network key and the
  device key. A mere listener does not learn them this way. If you cannot rule out such an attacker, refresh the
  network keys without this device, reset it, and provision it again with the new algorithm and an OOB method.
- Best choice where the device allows it: OOB public key, new algorithm, and a random OOB value. The SIG recommends 256
  bits for static values. Set `static_oob_vouched` only if you know that the value is random, at least 128 bits long
  and different for each device.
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
| Identical public key | reported | rejected (`provisioner.c:430`, `provisionee.c:382-387`) | no comparison found |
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
- The session does not check that beacon and PDUs belong to the same device.
- Withheld means withheld by type. If the caller cuts the PDUs in the wrong place, key material can end up in fields
  that are shown, such as Capabilities. The strict lengths make that unlikely, but do not rule it out.
- Held values are overwritten when no longer needed, except public keys. The compiler may drop such writes, and dropping
  the session does not clear memory.
- Written against v1.1. A later v1.1.1 exists according to a secondary source; it was not read.

## Reused crates vs. new code

No runtime dependencies. `bluetooth-mesh-stack`, `amaran-mesh`, `ble-mesh` and `bluetooth_mesh` were checked; the
specification lists why none of them fits.

## License

Licensed under either of MIT or Apache-2.0 at your option.
