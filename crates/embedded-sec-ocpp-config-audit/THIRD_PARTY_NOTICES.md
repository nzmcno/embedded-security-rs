# Third-party notices

No runtime dependencies.

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23: as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23: as recorded in `tasks/AGENT_BRIEF.md`; not checked again for this package |

## Read, not copied

Read or searched for single topics on 2026-12-23. The documents of the Open Charge Alliance are at https://openchargealliance.org/my-oca/ocpp/, open without an account. **No source code of an OCPP implementation was opened.**

| Text | License | Used for |
|---|---|---|
| OCPP 1.6 edition 2 and OCPP-J 1.6, with errata sheets | CC BY-ND 4.0 | keys, defaults, behaviour while offline |
| Improved security for OCPP 1.6-J, edition 4 (2026-02-05) | CC BY-ND 4.0 | security profiles, keys of the security extension |
| Using ISO 15118 Plug & Charge with OCPP 1.6, v1.0 | CC BY-ND 4.0 | its keys |
| OCPP 2.0.1 edition 4 (2025-12-03), with appendices v1.5 and errata 2026-11 | CC BY-ND 4.0 | components, variables, change of connection profiles |
| OCPP 2.1 edition 2 (2025-12-03), with appendices v2.1 and errata 2026-11 | CC BY-ND 4.0 | `NetworkConfiguration`, new names |
| OCA Security Operations Guide (2026) | all rights reserved | advice for operators |
| NIST IR 8473 | public domain | signed firmware as a known problem of stations |
| Entries of crates.io and item lists of docs.rs, among them `ocpp-charge-point` 0.1.0 and `ocpp-kit` 0.13.0 (both MIT OR Apache-2.0) | - | search for existing crates |

No text, table or example was copied from any of them. Names of keys, components and variables, their types, defaults and limits are quoted as facts. The example stations in this package were made up for it.

OCPP is a protocol of the Open Charge Alliance. This package is not affiliated with it.
