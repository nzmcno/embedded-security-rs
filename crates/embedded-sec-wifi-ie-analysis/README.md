# embedded-sec-wifi-ie-analysis

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Bounded, allocation-free walking and structural validation of IEEE 802.11 information-element (IE) regions taken from Beacon and Probe Response frame bodies that the caller already holds (for example from a promiscuous-mode receive callback or an offline capture). It reports truncated elements, duplicate singleton elements, advisory ordering deviations, over-long SSIDs, invalid DSSS channels, length violations, extension elements without an extension ID, missing mandatory elements and element-budget exhaustion as typed findings. It is meant for authorized, receive-only, defensive diagnostics; it does not build or transmit frames.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (declared, unverified) |
| Dependencies | none |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved; no API depends on it yet |
| `std` | no | implies `alloc`; links `std` (tests always do) |

## Example

```rust,ignore
use embedded_sec_wifi_ie_analysis::{validate, Elements, ElementId, FindingKind, ValidationConfig};

// IE region = frame body after Timestamp, Beacon Interval, Capability Information.
let ies: &[u8] = &[0x00, 0x03, b'l', b'a', b'b', 0x01, 0x01, 0x82, 0x03, 0x01, 0x0f];

// 1. Lazy, bounded iteration (fused after the first framing error).
for element in Elements::new(ies) {
    let element = element?;
    if let Some(oui) = element.vendor_oui() { /* vendor element */ let _ = oui; }
}

// 2. Structural validation into a fixed-capacity report.
let report = validate::<8>(ies, &ValidationConfig::new());
assert!(report.contains(FindingKind::InvalidDsChannel { channel: 15 }));

// 3. Or stream findings into your own sink without any buffer.
let summary = embedded_sec_wifi_ie_analysis::validate_with(ies, &ValidationConfig::new(), |f| {
    let _ = f; // forward to a log, counter, queue...
});
```

## API summary

- `Elements::new` / `Elements::with_limit` → `Iterator<Item = Result<Element, Error>>`.
- `Element`: `offset`, `id` (`ElementId`), `raw_id`, `body`, `body_len`, `ext_id` (`ExtElementId`), `ext_body`, `vendor_oui` (`Oui`), `vendor_type`.
- `validate::<N>` → `Report<N>` (`summary`, `findings`, `dropped`, `is_clean`, `contains`, `has_severity_at_least`).
- `validate_with(ies, &config, sink)` → `Summary`.
- `ValidationConfig { max_elements, ds_channel_min, ds_channel_max, check_order, report_hidden_ssid, require_ssid, require_supported_rates }`.

## Resource use (estimates, not measurements)

- No heap. No recursion. Work is linear in the input length and capped by `max_elements` (default 256).
- `validate_with` state: two 32-byte ID sets plus a few counters (≈ 100 bytes of stack, estimate).
- `Report<N>`: about `N × 24` bytes on 32-bit targets plus ≈ 40 bytes of summary (estimate; `size_of` not measured).

## Limitations and unsupported cases

- Takes the IE region only; does not parse MAC headers, fixed fields or radiotap.
- Only a subset of element IDs is named; others are preserved as `ElementId::Unknown(u8)` and not checked.
- Element-order checking covers a paraphrased subset of the Beacon frame body order (clause 9.3.3) and is advisory only. Vendor Specific and extension elements are not order-checked.
- Length rules are checked for a fixed set of elements (see `ElementId::length_rule`); Country, SSID (dedicated check) and unknown elements are not.
- DMG, S1G and mesh-specific mandatory-element rules are not modelled; disable `require_*` for such frames.
- Findings describe structure only; spoofed beacons can be structurally perfect.
- Element ID and extension ID values were taken from the IEEE 802.11-2020 element ID table and should be re-verified against the standard during validation.

## Reused crates vs. new code

All code is new and dependency-free. `ieee80211` 0.5.9 (MIT OR Apache-2.0) already parses elements but offers no validation findings and requires Rust 1.87 / edition 2024, so no bridge feature is provided; callers using it can pass the same IE slice here. See `docs/design.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.
