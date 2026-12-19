# Licensing and provenance standard

- Independently authored packages: `license = "MIT OR Apache-2.0"`, with full `LICENSE-MIT` and `LICENSE-APACHE` texts in each package. Copyright: "The embedded-security-rs contributors". This is a proposed policy, not legal clearance.
- Every dependency is recorded in the package's `THIRD_PARTY_NOTICES.md` with SPDX expression, source URL, version requirement and the date the license was checked. Mark `UNVERIFIED` when the license file at the exact version was not inspected.
- Only permissive dependencies (MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0) without review. Copyleft (GPL/LGPL/MPL/AGPL) → `BLOCKED_LICENSE` pending human review.
- Never copy code from GPL tools (Wireshark, Nmap, Kismet, arpwatch, tcpdump dissectors, Binwalk, etc.). Implement independently from public specifications (IEEE, Bluetooth SIG Core/Assigned Numbers, IETF RFCs, Espressif public docs) and cite the section used. A translation is a derivative work.
- Do not reproduce restricted standards text. Cite clause numbers and paraphrase.
- Fixtures: synthetic, or redistributable with recorded source and license.
- `libfuzzer-sys` (fuzz harnesses only) is `(MIT OR Apache-2.0) AND NCSA`. NCSA (University of Illinois/NCSA Open Source License) is a permissive BSD-style license; it is accepted for fuzz-only packages that are never linked into a library. Confirm the license file at the exact version during the validation phase.
- `0BSD` (zero-clause BSD) imposes no conditions and is accepted like MIT; transitive dependencies still need their own check (e.g. the optional `ieee802154` bridge in zigbee-metadata pulls `ccm`, `cipher`, `hash32`, recorded as PENDING).
