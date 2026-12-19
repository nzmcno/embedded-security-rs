# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency only | `1` | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-19: `license` field and LICENSE-MIT/LICENSE-APACHE present in local registry copy of 1.12.0 |
| libfuzzer-sys | fuzz harness only (`fuzz/`, not part of the library) | `0.4` | (MIT OR Apache-2.0) AND NCSA (bundles LLVM libFuzzer) | https://crates.io/crates/libfuzzer-sys | crates.io metadata for 0.4.13 checked 2026-12-19; license files UNVERIFIED |

The library itself has no non-dev dependencies.

Specifications and documents consulted (cited by title, paraphrased, not copied):

- ISO/IEC 14443-3, "Identification cards — Contactless integrated circuit
  cards — Proximity cards — Part 3: Initialization and anticollision"
  (ATQA, SAK, UID sizes, cascade tag, BCC, single-size UID first-byte classes).
- ISO/IEC 14443-4, "… Part 4: Transmission protocol" (ATS, FSCI/FSC, TA1, TB1,
  TC1, default values).
- NXP Semiconductors, application note AN10833 "MIFARE type identification
  procedure" (public; SAK-based family decision procedure, paraphrased as
  heuristic hints).

Crates reviewed but not used (no code copied): `iso14443` 0.3.1
(GPL-3.0-or-later; module list only), `nfctap-core` 0.2.2, `mfrc522` 0.8.0,
`esp-hal-mfrc522` 0.4.1, `st25r3916` 0.1.0. See `docs/design.md`.

Trademarks: MIFARE, MIFARE Classic, MIFARE Plus, MIFARE Ultralight, NTAG and
SmartMX are trademarks of NXP B.V.; they are used here only to name product
families in advisory hints.
