# Task zigbee-metadata

- Capability: zigbee-metadata (P1)
- Owner (agent id): agent-19
- Decision: CREATE (self-contained, zero runtime deps). `ieee802154` 0.6.1 (0BSD, no_std) is
  WRAPPED only as an optional differential cross-check (feature `ieee802154-bridge`, plus `byte` 0.2).
  Target PORTABLE_NO_STD; acquisition is EXTERNAL_HARDWARE (ESP32-S3 has no 802.15.4 radio).
- Package path: crates/embedded-sec-zigbee-metadata/
- Files authored: 30 in the package (Cargo.toml, 12 src modules incl. the bridge, 3 integration test
  files, 1 example, fuzz/Cargo.toml + 1 fuzz target, README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG,
  THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/design.md, docs/validation.md, .gitignore),
  plus specifications/zigbee-metadata.md.
- Tests authored: ~41 unit tests (+2 behind `ieee802154-bridge`), 25 integration tests, 4 proptest
  properties. Coverage: CRC-16/KERMIT catalogue check 0x2189 + hand-derived 0x1189 + residue 0;
  2003/2006 PAN ID rules and 2015 Table 7-2; frame type/version/addressing reserved values; aux
  security header per key id mode and MIC lengths; MIC/FCS truncation; header IE skip limits and
  termination; every-prefix truncation for MAC/NWK/APS; beacon GTS/pending lists and Zigbee beacon
  payload; NWK IEEE/multicast/source route/aux header; APS unicast/group/command/ack formats/extended
  header; counter repeat/decrease/eviction/zero capacity; every finding code end to end.
- Static review findings: see reports/agent-19.md.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: compile/test per crates/embedded-sec-zigbee-metadata/docs/validation.md (also with
  `--features ieee802154-bridge`); human acknowledgement of the 0BSD optional dependency; re-confirm
  Zigbee 05-3474 section numbers and beacon payload bit layout against the revision in use.
