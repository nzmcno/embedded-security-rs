---
name: license-provenance
description: Record licenses and provenance for packages, dependencies, fixtures and copied assets. Use whenever adding a dependency, fixture or third-party text.
---

# License and provenance

## Inputs
- `standards/licensing.md`; candidate dependency or asset.

## Procedure
1. Read the dependency's `Cargo.toml` `license` field and LICENSE files at the exact version (docs.rs source view or local registry source). Record SPDX, URL, version requirement and date checked in `THIRD_PARTY_NOTICES.md`; mark UNVERIFIED if not inspected.
2. Accept MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, Unicode-3.0 without escalation. Copyleft → BLOCKED_LICENSE pending human review.
3. Never copy or translate code from GPL tools (Wireshark, Nmap, Kismet, tcpdump, arpwatch, Binwalk). Implement from public specifications; cite clause/section and paraphrase.
4. Fixtures: synthetic (preferred) or redistributable with source and license recorded.
5. Each package ships `LICENSE-MIT`, `LICENSE-APACHE` and `license = "MIT OR Apache-2.0"`.

## Outputs
- Updated notices; registry `license_review` = DONE or PENDING.

## Stop conditions
- Unknown or missing license on a candidate → do not use it.
