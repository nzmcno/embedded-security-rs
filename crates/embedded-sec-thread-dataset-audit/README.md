# embedded-sec-thread-dataset-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the operational dataset of your own Thread network for configuration problems. Give it the bytes, or the hexadecimal text that `ot-ctl dataset active -x` prints, and it reports example keys copied from documentation, default identifiers, weak or mistaken security policy bits, missing elements and values that OpenThread refuses. Every finding has a stable code and a severity. It performs no network I/O, does not commission or join, and derives and decrypts nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## The secrets stay out

A dataset contains two secrets, the network key and the PSKc. The parser reads each of them once and keeps only a `SecretStatus`: `Missing`, `AllZero`, `DocumentedExample` or `Set`. The decoded `Dataset` does not contain them. No function returns or hashes them or compares them with a value you supply. For a dataset with intact framing, `Debug`, `Display`, errors and findings do not show them.

> **Damaged datasets can show secrets.** If a type or length byte is wrong or a byte is missing, by accident or by intent, bytes of a secret can be read as any other element: a TLV type or length, a PAN ID, a timestamp, even the whole network name. They are then returned and printed like that element. Treat the output for a dataset that may be damaged or altered as if it contained the secrets, and do not offer the audit as a service on datasets that others can modify.

What remains your responsibility:

- **The input still contains both secrets.** Do not log it next to the findings, and do not pass it on a command line.
- `TDA-KEY-EXAMPLE`, `TDA-KEY-ZERO` and their PSKc counterparts tell a reader that the secret is one of a few public values. Replace it.
- The decoded dataset identifies the network: PAN ID, extended PAN ID, name and prefix are in it and in its `Debug` output.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_thread_dataset_audit::{
    audit_dataset_hex, FindingKind, Policy, Severity, MAX_FINDINGS,
};

// Only a network key, a published OpenThread and ESP-IDF example.
let text = "051000112233445566778899aabbccddeeff";
let findings = audit_dataset_hex::<MAX_FINDINGS>(text, &Policy::active());

assert_eq!(findings.highest_severity(), Some(Severity::High));
assert!(findings.contains(FindingKind::NetworkKeyExample));
for finding in findings.iter() {
    // "[high] TDA-KEY-EXAMPLE: network key is a published example"
    let _ = finding;
}
```

`examples/audit_dataset.rs` audits an active and a pending dataset from the OpenThread documentation.

## API

- `audit_dataset_bytes`, `audit_dataset_hex`: decode and audit in one step. A decoding error becomes a finding.
- `parse_dataset`, `parse_dataset_hex`: decode to `Dataset`, which has a getter for every element.
- `audit_dataset`: audit a decoded dataset.
- `Policy::active()` and `Policy::pending()` say which of its two datasets the network returned. The bytes do not. `with_max_rotation_hours` changes the longest accepted key rotation time.
- `SecurityPolicy`: getters that say what is **enabled**. Four of the bits are inverted, that is, enabled when 0; the getters take care of that.
- `Findings<N>`: at most `N` findings, plus a count of dropped ones. `MAX_FINDINGS` (26) is always enough.
- `NetworkName`: `Display` and `Debug` escape control and invisible characters. `as_str` and `as_bytes` do not.

## Findings

| Code | Severity | When |
|---|---|---|
| `TDA-KEY-ZERO`, `TDA-PSKC-ZERO` | High | all bytes are 0 |
| `TDA-KEY-EXAMPLE`, `TDA-PSKC-EXAMPLE` | High | a value published in OpenThread or ESP-IDF documentation or defaults |
| `TDA-MISSING-KEY` | High | no network key |
| `TDA-MISSING-PSKC` | Medium | no PSKc; a device keeps the one it had. An OpenThread border agent that never had one uses 16 zero bytes, which anyone can guess |
| `TDA-MISSING-PENDING-TS`, `TDA-MISSING-DELAY` | Medium | a pending dataset without them; without the delay timer it never takes effect |
| `TDA-MISSING-ACTIVE-TS`, `-CHANNEL`, `-MASK`, `-PAN`, `-XPAN`, `-NAME`, `-PREFIX`, `-POLICY` | Low | incomplete dataset. `TDA-MISSING-ACTIVE-TS` is Medium for a pending dataset, which OpenThread then drops when the delay expires |
| `TDA-PAN-BROADCAST` | Medium | PAN ID 0xFFFF |
| `TDA-PAN-DEFAULT` | Low | PAN ID 0x1234 or 0xABCD |
| `TDA-XPAN-INVALID` | Medium | extended PAN ID all zeros or all ones |
| `TDA-XPAN-DEFAULT` | Low | a default or published example |
| `TDA-NAME-INVALID` | Medium | name empty, not UTF-8, or with a control character |
| `TDA-NAME-DEFAULT` | Low | `OpenThread`, `OpenThread-ESP`, `OpenThreadDemo`, `OpenThreadGuide`, `ot_zephyr` |
| `TDA-PREFIX-INVALID` | Medium | mesh-local prefix not in fd00::/8 |
| `TDA-PREFIX-DEFAULT` | Low | the default prefix of OpenThread or ESP-IDF |
| `TDA-CHANNEL-RANGE` | Medium | not one of 11 to 26 |
| `TDA-CHANNEL-PAGE` | Low | not on page 0 (2.4 GHz); not evaluated |
| `TDA-CHANNEL-NOT-IN-MASK` | Low | channel mask does not contain the channel |
| `TDA-MASK-EMPTY` | Medium | channel mask has no usable channel |
| `TDA-WAKE-UP-CHANNEL` | Info | former, experimental element present |
| `TDA-ACTIVE-TS-INVALID`, `TDA-PENDING-TS-INVALID` | Medium | timestamp has all bits set, which means "none" |
| `TDA-DELAY-SHORT` | Low | pending, delay below 30 s |
| `TDA-DELAY-LONG` | Low | pending, delay above 72 h |
| `TDA-ACTIVE-HAS-PENDING` | Low | active dataset with a pending timestamp or delay timer |
| `TDA-SP-OBTAIN-KEY` | Low | commissioners may read the network key |
| `TDA-SP-NATIVE`, `TDA-SP-EXTERNAL`, `TDA-SP-LEGACY-ROUTERS` | Info | native or external commissioning, Thread 1.0/1.1 routers allowed |
| `TDA-SP-COMMERCIAL`, `TDA-SP-ENROLLMENT`, `TDA-SP-PROVISIONING` | Low | enabled, often by mistake because the bits are inverted |
| `TDA-SP-NON-CCM-ROUTERS` | Medium; Info without commercial commissioning | routers without CCM allowed |
| `TDA-SP-THRESHOLD-UNUSED` | Info | version threshold without effect |
| `TDA-SP-RESERVED` | Low | a reserved policy bit is 0 |
| `TDA-SP-EXTRA-FLAGS` | Info | more flags than known |
| `TDA-SP-ROTATION-SHORT` | Medium | key rotation below 2 h; OpenThread raises it |
| `TDA-SP-ROTATION-LONG` | Low | above the policy limit, 672 h by default |
| `TDA-EXTENDED-LENGTH` | Medium | extended length form, which OpenThread refuses |
| `TDA-UNKNOWN-TLV` | Info | a TLV that is not a dataset element |
| `TDA-E-…` | High | the dataset could not be decoded, e.g. `TDA-E-TRUNCATED`, `TDA-E-LENGTH`, `TDA-E-DUPLICATE` |

A dataset fresh from `dataset init new` is not free of findings. OpenThread's default policy yields `TDA-SP-OBTAIN-KEY` and three Info findings.

`TDA-DELAY-SHORT` is normal for a dataset read from a running network, which contains the time that is left.

## Resource use (estimates, not measurements)

On a 32-bit target: `Dataset` about 270 bytes, `Findings<26>` about 430 bytes. No heap, no recursion, no copy of the input. Work is linear in the input length, which is limited to 254 bytes.

## Limitations and unsupported cases

- **The Thread specification was not read.** It is distributed through a registration form. Format and rules come from OpenThread v2026.12.0 and its documentation; other implementations may differ.
- `Set` does not mean strong. A guessable key or a PSKc from a short passphrase is not recognised.
- The list of published examples is not complete.
- An active and a pending dataset are not compared, so a pending dataset that changes the network key too quickly (OpenThread requires 300 s) is not reported.
- Timestamps are not compared with a clock or with each other.
- Channels on pages other than 0 are not evaluated.
- Duplicate TLVs and wrong lengths end the decoding, with one finding.
- The verdict differs from OpenThread v2026.12.0 in these cases:
  - Values longer than expected: `TDA-E-LENGTH` here. OpenThread accepts them and ignores the excess, except for the network name.
  - Names with overlong UTF-8 forms, surrogates or values above U+10FFFF: `TDA-NAME-INVALID` here, accepted by OpenThread. A build option of OpenThread allows the empty name.
  - A channel mask with entries for other pages only: at most `TDA-CHANNEL-NOT-IN-MASK` here. OpenThread built for 2.4 GHz refuses it. Mask entries for other pages may have any length here.
  - Channels are judged as by a 2.4 GHz build. A build for both bands accepts channels 1 to 26 on page 0 and on page 2.
  - An empty input: `TDA-E-EMPTY` here. For OpenThread it is valid and deletes the stored dataset.
- A version threshold that is too high for every current router is not reported.
- The ToBLE bit and the former beacon bit are decoded or ignored but never reported.

## Reused crates vs. new code

No runtime dependencies. `rs-thread-meshcop` parses datasets and redacts its `Debug` output, but returns both secrets through getters, needs Rust 1.95 and the rest of its network stack, and reports no findings. `openthread` binds the C library and prints the secrets in `Debug`. See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
