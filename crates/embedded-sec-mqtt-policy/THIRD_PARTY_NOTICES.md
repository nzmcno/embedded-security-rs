# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | `1` (`default-features = false`, `std`) | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No code was copied from any crate.

Specifications consulted (cited by section, paraphrased, not copied):

- OASIS, *MQTT Version 3.1.1*, OASIS Standard, 29 October 2014 —
  http://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html
- OASIS, *MQTT Version 5.0*, OASIS Standard, 7 March 2019 —
  https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html
- IBM / Eurotech, *MQ Telemetry Transport (MQTT) V3.1 Protocol Specification*, 2010
  (only for the `MQIsdp` protocol name, level 3 and the 23-character client id limit).

Crates reviewed but not used (see `docs/design.md`): mqttrs 0.4.1 (Apache-2.0),
minimq 0.13.6 (MIT), mqtt-format 0.4.0 (MPL-2.0), mqttbytes 0.6.0 (Apache-2.0),
gmqtt 0.1.1 (MIT/Apache-2.0), embedded-mqtt 0.1.0 (MIT).
