# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies.

Specifications consulted (cited, not copied):

- Mesh Protocol v1.1 (2023-09-12), Bluetooth SIG. PDF via https://www.bluetooth.com/specifications/specs/mesh-protocol/, retrieved 2026-12-23.
- Mesh Security Overview v1.0 (2025-04-28), Bluetooth SIG. https://www.bluetooth.com/wp-content/uploads/2025/04/MeshSecurityOverview_INFO_v1.0-1.pdf, retrieved 2026-12-23.
- CERT/CC VU#799380, https://kb.cert.org/vuls/id/799380, and the CVE records CVE-2020-26556, -26557, -26559 and -26560.

Source code read to compare behaviour, not copied:

- Zephyr v4.5.1, `subsys/bluetooth/mesh/`, Apache-2.0.
- ESP-IDF v5.5.7, `components/bt/esp_ble_mesh/core/`, Apache-2.0.

No code from GPL dissectors (for example Wireshark) was consulted or used.
