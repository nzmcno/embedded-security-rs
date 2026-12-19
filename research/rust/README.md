# Rust ecosystem research

Date: 2026-12-19. Status: preliminary.

## Name availability

crates.io search for `embedded-sec` returned no crates (API query `crates?q=embedded-sec`, 2026-12-19); spot checks of `embedded-sec-wifi-security-profile`, `-ble-ad-analysis`, `-partition-inspect`, `-audit-findings`, `-dns-observation` returned HTTP 404 (not registered). Availability can change; re-check before any release.

## Per-capability evidence

Each package's `specifications/<capability>.md` §"Evidence of gap" holds the candidate comparison, URLs and decision. This directory collects cross-cutting notes.

## Plan-level REUSE candidates (not yet pinned)

| Crate | Plan evidence | Use here |
|---|---|---|
| esp-hal | https://github.com/esp-rs/esp-hal | Future ESP32_ADAPTER packages only |
| embassy-net / smoltcp | https://docs.rs/embassy-net | Transport in private firmware; not a dependency of portable crates |
| edge-net | https://crates.io/crates/edge-net | Transport/protocol in firmware |
| etherparse | https://docs.rs/etherparse | Optional bridge features in network packages |
| mbus-core | https://docs.rs/mbus-core | Candidate for modbus-observation (P1) |
| der / x509-cert | https://docs.rs/der | certificate-summary |
