# Task wifi-security-profile

- Capability: wifi-security-profile (P0) — interpret advertised security configuration, flag deprecated settings
- Owner (agent id): agent-01
- Decision: CREATE (dependency-free parser + classifier + policy findings; existing crates lack bounded, policy-driven findings)
- Package path: crates/embedded-sec-wifi-security-profile/
- Files authored: Cargo.toml, src/{lib,error,suite,wire,rsn,wpa,profile,policy,assess}.rs, tests/{vectors,properties}.rs, examples/assess_beacon.rs, fuzz/{Cargo.toml,fuzz_targets/parse_rsne.rs,fuzz_targets/assess_ies.rs}, README.md, AGENTS.md, SECURITY.md, CONTRIBUTING.md, CHANGELOG.md, LICENSE-MIT, LICENSE-APACHE, THIRD_PARTY_NOTICES.md, docs/{design,validation}.md, .gitignore; specifications/wifi-security-profile.md
- Tests authored: hand-derived RSNE vectors with octet-by-octet comments (WPA2-PSK, WPA3-SAE, WPA3 transition, WPA3-Enterprise 192-bit, OWE, WPA/WPA2 mixed, enterprise transition, unknown AKM, 9-suite overflow, empty lists, PMKID list + trailing octets) and WPA TKIP/PSK vector; truncation at every offset; version 0/2/256; selector mapping for all 256 suite types; every profile rule; every finding kind incl. policy suppression/override; proptest (no panic, counters, encode→parse round trip, SAE-only profile); two fuzz targets.
- Static review findings: see reports/agent-01.md.
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator registry update; later phase runs docs/validation.md commands; verify AKM selectors 19–25, OWE transition OUI type and WPA3 transition wording against current standards.
