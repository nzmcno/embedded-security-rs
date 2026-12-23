# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency (host tests only) | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz package only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

The library itself has no dependencies.

Specifications consulted (cited, not copied):

- Modbus Organization, *MODBUS Application Protocol Specification V1.1b3* (2012): §4.1 PDU size,
  §5.1 function code categories, §6 function definitions and ranges, §7 exception codes.
- Modbus Organization, *MODBUS over Serial Line Specification and Implementation Guide V1.02*
  (2006): §2.2 addressing, §2.5.1 RTU framing, §6.2.2 CRC generation.
- Modbus Organization, *MODBUS Messaging on TCP/IP Implementation Guide V1.0b* (2006): §3.1.3 MBAP header.
- CRC RevEng catalogue entry `CRC-16/MODBUS` (check 0x4B37, residue 0x0000), also present in
  `crc-catalog` 2.5.0 (`CRC_16_MODBUS`). Only the parameters and the check value are used.

Not used, recorded for provenance: `mbus-core` 0.16.0 is GPL-3.0 or commercial. Its code was
not consulted.
