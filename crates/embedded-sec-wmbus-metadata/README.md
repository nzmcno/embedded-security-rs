# embedded-sec-wmbus-metadata

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Water, heat, gas and electricity meters often send their readings by Wireless M-Bus, and anybody nearby
can receive them. This crate tells how well one received telegram is protected: which security mode it
uses, how much of it is encrypted, and whether an authentication code is present. It is for operators of
meters and for people who check their own meter. It needs no key and does not decode readings.

It is passive. The caller's radio receives and decodes the frame; the crate only looks at the bytes. The
ESP32-S3 has no 868 MHz radio, so an external receiver is needed.

**Read only your own meters, or meters whose operator and residents agreed.** Telegrams are personal data of
the household that sent them, also when they are not encrypted. A receiver also gets the neighbours' telegrams;
see [Privacy](#privacy) for how to drop them. Receiving or storing them can be forbidden where you live.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `pseudonymize` | no | keyed HMAC-SHA256 tokens instead of meter addresses (`hmac`, `sha2`, `zeroize`) |
| `alloc` | no | reserved, no effect today |
| `std` | no | implies `alloc`, reserved |

## Example

```rust,ignore
use embedded_sec_wmbus_metadata::{analyze, Framing, Tracker};

let mut tracker = Tracker::<16>::default();

let report = analyze(&frame, Framing::FormatA); // state what your radio delivers
for finding in report.findings.iter() {
    log(finding.severity(), finding.code.description());
}
for finding in tracker.observe(&report).findings.iter() {
    log(finding.severity(), finding.code.description());
}
```

`examples/check_meter.rs` is a complete program with synthetic frames.

## State the framing

| Your radio delivers | Use |
|---|---|
| all bytes of frame format A | `Framing::FormatA` |
| all bytes of frame format B | `Framing::FormatB` |
| bytes without CRCs, and a length byte that counts the bytes after it | `Framing::CrcRemoved` |
| you do not know | `probe_framing`, which finds A or B by their CRCs |

Some receivers remove the CRCs of format B and leave the length byte as it was on air. Such a frame gives
`FrameMalformed` (too short). Correct the length byte first. With `CrcRemoved`, this crate cannot see
whether the frame was received without errors.

## Reading the result

| `Protection` | Meaning |
|---|---|
| `NoApplicationData` | nothing in it that needs protection |
| `ClearServiceData` | an error, alarm, selection or similar in clear. OMS Table 42 requires that for application errors with a header (6E, 6F) and allows it for alarms (74, 75), but not for time settings and most selections |
| `Clear` | application data in clear |
| `Partial` | clear data behind the encrypted part |
| `Obsolete` | mode 2, 3 or 4 |
| `EncryptedOnly` | encrypted, and changes to the data would not be noticed (mode 5) |
| `EncryptedAuthenticationNotVisible` | encrypted; authentication cannot be seen in this frame |
| `EncryptedWithAuthentication` | encrypted, and a code is present (modes 7 and 10, TLS) |
| `Unknown(reason)` | cannot be judged. Not a good sign and not a bad one |

- **The code is never checked.** "Present" does not mean "correct". Only the receiver with the key can
  tell.
- **Mode 5** is allowed by OMS (security profile A). OMS Vol. 2 issue 5.0.1 says in Table 43 that profile A
  will be deprecated. The finding `NoMessageAuthentication` is this crate's view, not an OMS violation.
- **Clear data** is not always a fault. OMS lets some data points be sent in clear (Table 42, Annex B). This
  crate does not read the data, so it cannot tell a serial number from a reading. Look at the frame with a
  decoder before you complain to anybody.
- **Germany:** BSI TR-03109-1 version 1.1 §3.3.4 lets a Smart Meter Gateway accept only readings that were
  received confidential, intact and authentic. OMS Vol. 2 Annex E names profile B for one-way and profile C
  for two-way radio meters there. This crate does not check conformity with either.
- **Tampering:** there is no standard status bit for it. `MeterReportsAlarm` and
  `MeterReportsManufacturerStatus` can mean it. Ask the manufacturer. The status byte is always in clear.

Severities, the order of protection levels and the limit of 16 frames are this crate's own choices.

## Over time

`Tracker<N>` remembers N meters.

- `add_known(address, expected)` adds your meters. After that, others give `UnknownMeter`. This is normal:
  you also receive the neighbours. A tracked meter gives it once, a meter without a place in every frame.
- Behind a radio adapter, the address of the meter is visible only in frames with a long header. Other frames,
  such as later fragments, count for the address of the adapter.
- Without `expected`, the first frames of a meter set the level. If it was already badly protected then, no
  `ProtectionWeakened` follows. The findings of the single frame still say it.
- If a meter was reconfigured on purpose, use `remove(slot)` and start again.
- A full tracker returns `Outcome::TrackerFull` and drops nobody. `forget_unknown()` makes room.
- The access number has 8 bits and may start anywhere, so a lower number gives no finding. Frames that say
  they are not synchronous may repeat it.
- A copy, a second receiver and a replay look the same. A single repeated frame gives no finding; 16 in a
  row do.
- Message counters are compared per key number, for two keys per meter. A further key takes the place of the
  first one, without a finding. A new key starts again at 0 and gives `MessageCounterDecreased` once.

What an ordinary home gives in one day, as far as the rules of OMS tell (not measured):

| Source | Findings |
|---|---|
| meter with mode 5 | `NoMessageAuthentication` in every frame, so report each code once per meter |
| meter with mode 7 or 10 | none, if all data is encrypted |
| heat cost allocator behind an adapter | `DataFromAnotherDevice`, and `PartlyEncrypted` if it sends its location in clear |
| neighbours | `UnknownMeter`, and the findings of their frames unless you drop them |
| battery change of a meter | none for the access number; possibly `SessionNumberDecreased` once |

Frames can be forged by anybody with a transmitter. A forged frame can raise findings for your meter or
make its real frames look weaker. A finding is a reason to look, not a proof.

## Privacy

A meter address belongs to a household, and so do its counters, its status and the times at which it sends.

- Drop the frames of other people first: compare `report.meter_address()` with your own addresses and do not
  log, store or pass to `Tracker::observe` what does not match. The tracker keeps the address and the last
  numbers of every meter that it sees, in RAM, until `remove` or `forget_unknown`.
- `Debug` hides addresses, session numbers and message counters. Reports hold no data bytes.
- `Debug` shows the access number and the status. With the time of the log they can still link frames
  of a meter in a short log.
- The tracker returns a `MeterSlot`. It has no meaning outside this tracker.
- To link logs of several devices, use `Pseudonymizer`. A token is still personal data: it is the same for
  every frame of a meter. Make the key with a random generator, keep it apart from the logs, and use a new key
  for logs that need not be linked. Whoever has the key can try all numbers.
- `MeterAddress::identification()` and `to_link_bytes()` return the real address. Treat it as personal data.
- With wrong framing, bytes could be read as other fields. Frames of format A or B that are stated as
  `CrcRemoved` are recognised by their CRCs and give nothing. This does not work for bytes that were
  damaged or shifted before they reached the crate.

## Resource use (estimates for 32-bit targets, not measurements)

- `Report`: below 512 bytes, mostly the list of 20 findings.
- `Tracker<N>`: about 112 bytes per meter.
- No heap. Work is linear in the frame length (at most 290 bytes) and in N.

## Limitations and unsupported cases

- Several layouts are not in the free OMS text: format B, the extended link layer with session number (CI 8D,
  8F), and CI 69 to 6B, 73, 78, 79, 7B. They come from other sources; see the specification.
- Modes 1, 6, 8, 9, 11, 12, 14, 15 and above are not judged. Mode 10 only in the variant that OMS requires.
- DLMS, SML and security transfer (CI 60, 61, 64, 65, 7C to 7F, C3 to C6) can protect their data themselves.
  If the transport layer does not encrypt them, they are not judged. If it does, only the transport layer
  is judged, and `NoMessageAuthentication` can miss a code inside the protocol.
- Manufacturer-specific CI fields (A0 to B7) and unknown ones, such as 86, are not judged.
- A later fragment does not repeat the security mode. Fragments are not put together.
- Mode 5 or 7 data that is not a whole number of blocks gives `Unknown(Contradiction)`.
- Mode 5 or 7 data that starts with `2F 2F` is reported as clear text with a false claim. By chance, this
  hits one good frame in 65536.
- The payload CRC of the extended link layer is not checked.
- Frame format C (OMS LPWAN), wired M-Bus and telegrams over LoRaWAN are not supported.
- TLS: only the record headers are looked at (type, major version, length). The cipher suite is not visible in
  a data record.
- For the obsolete modes 2 and 3 the encrypted part is not known. `Obsolete` can hide data in clear there.
- A weak, shared or published key cannot be seen.

## Reused crates vs. new code

Own parser, no runtime dependency by default. `mbus-kit` 0.5.0 (MIT OR Apache-2.0) decodes the same layers
and also decrypts with a key. It is the better tool for reading your own meter, but it does not judge the
protection. `m-bus-oms-rules` 0.9.0 checks conformity with OMS. The comparison is in
`../../specifications/wmbus-metadata.md`. The GPL projects `wmbusmeters` and `rtl-wmbus` were not used.

## License

Licensed under either of MIT or Apache-2.0 at your option.
