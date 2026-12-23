# Specification: embedded-sec-ocpp-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED (by the author only) |
| Validation | NOT_RUN |
| Owner | agent-101 |

## Problem

A charging station for electric vehicles gets its settings from a central system over
OCPP. The settings decide whether somebody in the network can read and change the
messages, whether a station falls back to a weaker connection, and whether somebody
with an unknown card charges at the cost of others. Many weak settings are a missing
key, not a wrong one.

Input: the settings of the owner's or operator's own station: the keys of OCPP 1.6 as
in the answer to `GetConfiguration`, the variables of OCPP 2.0.1 and 2.1 as in a report
of the device model, the network connection profiles, and some facts that no setting
shows. Output: typed findings with stable codes (`OCPP-`), severity and index.

## Non-goals

- A connection to a station or a central system, OCPP messages, a JSON reader.
- The central system, the vehicle, payment terminals, the TLS library.
- Current limits and electrical safety. They have to hold in hardware, whatever the
  settings say.
- Explaining how to charge at the cost of others.

## Evidence of gap

Checked on 2026-12-23. Negative search results are not proof of absence.

In this repository, a search for `ocpp` found only the entry in the registry and lines
of the roadmap. `mqtt-policy`, `coap-policy`, `opcua-endpoint-policy`, `tls-policy` and
`http-policy` judge other protocols; `config-audit` is a rule engine without knowledge
of OCPP.

crates.io API, queries `ocpp`, `ocpp-policy`, `ocpp-audit`, `ev-charging`, `evse`:

| Candidate | Version, licence | What it does | Missing here |
|---|---|---|---|
| [`ocpp-charge-point`](https://crates.io/crates/ocpp-charge-point) | 0.1.0, MIT OR Apache-2.0 | a station; its module `security_profile` checks the length of a password, the TLS version and whether one change of the profile is allowed | does not judge a set of settings, gives no findings |
| [`ocpp-kit`](https://crates.io/crates/ocpp-kit) | 0.13.0, MIT OR Apache-2.0 | messages, transport, catalogues of components and variables | names, no judgement |
| [`rust-ocpp`](https://crates.io/crates/rust-ocpp), [`ocpp-types`](https://crates.io/crates/ocpp-types), [`ocpp-client`](https://crates.io/crates/ocpp-client), [`codetics-ocpp16`](https://crates.io/crates/codetics-ocpp16), [`mobilityhub-ocpp-messages`](https://crates.io/crates/mobilityhub-ocpp-messages) and others | 4.0.1, 0.3.0, 0.6.0, 1.0.0, 1.1.0 | messages, clients, servers | the same |

They were judged by descriptions and the item lists of docs.rs. Their source was not
opened.

**Decision: CREATE.** No dependency: the crate needs names and numbers, no messages.

## Sources

Read on 2026-12-23, mostly searched for single topics. The documents of the Open Charge
Alliance are at <https://openchargealliance.org/my-oca/ocpp/>, open without an account.

| Text | Licence | Used for |
|---|---|---|
| OCPP 1.6 edition 2 with errata sheets, OCPP-J 1.6 with errata sheet | CC BY-ND 4.0 | keys, defaults, offline behaviour |
| Improved security for OCPP 1.6-J, edition 4 (2026-02-05) | CC BY-ND 4.0 | profiles, keys of the security extension |
| Using ISO 15118 Plug & Charge with OCPP 1.6, v1.0 | CC BY-ND 4.0 | its keys |
| OCPP 2.0.1 edition 4 (2025-12-03), appendices v1.5, errata 2026-11 | CC BY-ND 4.0 | components, variables, use cases A00, A05, B09, B10, C07, C10 to C15, E05, L01, L02 |
| OCPP 2.1 edition 2 (2025-12-03), appendices v2.1, errata 2026-11 | CC BY-ND 4.0 | `NetworkConfiguration`, new names |
| OCA Security Operations Guide (2026) | all rights reserved | advice for operators; names the requirements EV-211 and EV-311 of ENCS and ElaadNL, which were not read |
| [NIST IR 8473](https://nvlpubs.nist.gov/nistpubs/ir/2023/NIST.IR.8473.pdf), searched | public domain | signed firmware as a known problem of stations |

Facts, names and numbers only. No text, table or example was copied.

## Facts

### Names

Names of keys (1.6) and of components and variables (2.x) are compared without regard
to case, and have at most 50 characters. Booleans are `true` and `false`. Integers of 2.x
have no plus sign and no leading zeros.

In 1.6, an optional boolean key that is not in the answer means that the station does not
have the function.

### Security profiles

| Profile | Meaning |
|---|---|
| 0 | nothing; only in 1.6, where it is the default of `SecurityProfile` |
| 1 | password over plain WebSocket; only for trusted networks such as a VPN |
| 2 | TLS, the station proves itself with a password |
| 3 | TLS, the station proves itself with a certificate |

- 1.6: `SecurityProfile` is optional and writable. 2.x: `SecurityCtrlr.SecurityProfile` is
  required and read-only. It changes through connection profiles. OCPP 2.x without security
  is not valid.
- `AllowSecurityProfileDowngrade` is in edition 4 of the whitepaper, in 2.0.1 and in 2.1.
  With `true`, a station may go from 3 to 2. OCPP never allows a way back to 1.
- `AllowCentralSystemTLSWildcards` (1.6), `SecurityCtrlr.AllowCSMSTLSWildcards` (2.x) allow
  certificates with wildcards, which the specification forbids otherwise.
- TLS 1.2 or newer. RSA keys of 2048 bits, elliptic curves of 224 bits. No setting of 1.6 or
  2.0.1 shows them.

### Passwords

- 1.6, `AuthorizationKey`: at least 16 bytes, written as hexadecimal digits, at most 40 of
  them. So 32 to 40 digits. Write-only. OCPP-J 1.6 lets a station leave it out of its answer or
  give another value instead.
- 2.x, `BasicAuthPassword`: 16 to 40 characters, up to 64 if the station allows it; letters,
  digits and `*-_=:+|@.`. Write-only.
- A password of its own for each station, random.

### Charging

| Setting | Meaning |
|---|---|
| `AllowOfflineTxForUnknownId`, `OfflineTxForUnknownIdEnabled` | offline, every unknown card may charge |
| `LocalAuthorizeOffline` | offline, cards of the cache and the local list may charge |
| `StopTransactionOnInvalidId`, `StopTxOnInvalidId` | a refused card ends the transaction; else only the energy stops, or continues up to `MaxEnergyOnInvalidId` |
| `StopTransactionOnEVSideDisconnect`, `StopTxOnEVSideDisconnect` | with `false`, another car can charge in the same transaction |
| `AuthCtrlr.Enabled` | with `false`, nobody is asked for a card |
| `AuthCacheCtrlr.LifeTime` | seconds since the last use after which a card leaves the cache; optional |

### Files

`SupportedFileTransferProtocols` (errata of 1.6) and `FileTransferProtocols` list what the
station supports. The central system chooses with each address. Whether firmware is checked
for a signature is in no setting: 1.6 with the whitepaper and 2.x have a message for signed
firmware and one for unsigned firmware (L01, L02).

## Public API (sketch)

```text
Key::new(name, value, read_only), Key::unknown(name)
Variable::new(component, variable, value).with_...
ConnectionProfile::new(slot, url, security_profile).with_vpn(kind)
Setup::new().with_...
audit_keys::<N>(&[Key], &Setup) -> Findings<N>
audit_variables::<N>(&[Variable], &[ConnectionProfile], &Setup) -> Findings<N>
audit_both::<N>(&[Key], &[Variable], &[ConnectionProfile], &Setup) -> Findings<N>
Finding { severity, kind, place, related, count }
```

## Invariants

- No text and no value of the input in findings, `Debug` or `Display`.
- A value that cannot be read gives a finding and is judged as the weaker one.
- A missing security profile is judged like the lowest.
- Entries that occur twice are all judged.
- Results do not depend on the capacity `N`, except for what is stored.

## Resource limits

4096 keys, 4096 variables, 16 connection profiles, 2500 bytes for a value, 50 for a name.
Beyond that, a finding: High for entries and values that were not evaluated. Work is linear
in the number of entries. No heap, no recursion.

## Error model

No `Result`. Problems with the input are findings.

## Dependencies / features

None. `alloc` and `std` are reserved by the skeleton. `proptest` for tests, `libfuzzer-sys`
for the fuzz package.

## Licensing rationale

CC BY-ND 4.0 does not allow changed copies, so nothing is copied. No source of an OCPP
implementation was opened. Package: MIT OR Apache-2.0.

## Threat model

Three attackers: somebody in the network between station and central system, somebody at the
station with a card, somebody who controls the central system. The input itself is hostile as
well: any text, any number of entries. Goals: no panic, bounded work, no leak of values, no
silent "fine" for something that could not be judged.

## Synthetic examples

```text
SecurityProfile=1, ws://csms.example.test             High: readable and changeable
SecurityProfile=2, wss://csms.example.test            nothing about the connection
no SecurityProfile                                    High: means 0 in OCPP 1.6
AllowOfflineTxForUnknownId=true                       Medium
```

## Acceptance cases

- A usual station with profile 1 has one High, for the profile; with profile 2 it has none.
- A missing or unreadable profile is never better than profile 0.
- Known customers who charge while offline give no finding by themselves.
- A password that equals the identity is found in both spellings of 1.6.
- A fallback from TLS to a plain connection is High.
- Advice names an order that keeps the station reachable.
- Nothing of synthetic private values appears in any output.

## Validation status

NOT_RUN.
