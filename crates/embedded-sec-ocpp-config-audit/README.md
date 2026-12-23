# embedded-sec-ocpp-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Judges the settings of a charging station for electric vehicles that you own or operate: the keys of OCPP 1.6, the variables of OCPP 2.0.1 and 2.1, and the network connection profiles. It reports who can read or change the messages between station and central system, who can charge at the cost of others, and what is missing or cannot be read. Every finding has a stable code, a severity and the index of the entry. It opens no connection, sends no OCPP message and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**Settings without findings do not show that a station is safe.** They say nothing about its firmware, its service interface, the TLS library, or the central system. **Limits for current are not judged at all.** They have to hold in hardware, whatever a setting says.

## Before you change the connection

A security profile or an address that does not work can leave a station unreachable, and somebody has to drive there. Try every change on one station that you can reach before you roll it out.

1. Prepare the central system first: TLS with a certificate for its name, and the new password or the certificate authority for this station.
2. On the station, install the root certificate of the central system. For profile 3 also let the station get a certificate of its own.
3. Give the station a new random password of its own. Do this over TLS, or on site: over profile 0 or 1, everybody on the way can read it. So if the first password with TLS was set over profile 1, change it again once TLS works.
4. Check the clock of the station. With a wrong one, valid certificates are refused.

Then, with **OCPP 2.0.1 or 2.1**:

5. Write the new connection profile into a free slot. Do not overwrite the one in use.
6. Put the new slot first in `NetworkConfigurationPriority` and keep the working one second.
7. Let the station finish its transactions, then reset it when idle.
8. Check `ActiveNetworkProfile` and `SecurityProfile`. After a connection with a higher profile, the station has to remove the lower ones by itself. Check that too; take out of the order what is left.

Between steps 6 and 8 this crate reports `OCPP-FALLBACK`. That is right, and it should not stay so.

With **OCPP 1.6**, set `SecurityProfile` last. A station that follows the whitepaper refuses a profile without the password or certificate for it, and *should* go back to the old profile if it cannot connect. Do not rely on that word. The standard has no key for the address, so ask the manufacturer how it changes from `ws://` to `wss://`.

What can break:

| Change | Effect |
|---|---|
| Higher security profile | It cannot be taken back over OCPP, except from 3 to 2 if `AllowSecurityProfileDowngrade` is on |
| `AllowCentralSystemTLSWildcards`, `AllowCSMSTLSWildcards` off | The station is cut off if the central system uses a certificate with a wildcard |
| `AdditionalRootCertificateCheck` on (in OCPP 1.6 read-only, so a matter for the manufacturer) | Only one root certificate for the central system then remains, with the old one as fallback. A new root has to be signed by the old one |
| `AllowOfflineTxForUnknownId` off | New customers cannot charge while the station is offline |
| `LocalAuthorizeOffline` off | Nobody can charge while the station is offline. This crate does not ask for that |
| `StopTransactionOnInvalidId` on | A customer whose card is refused late has to start again |
| Protocols for files | Firmware updates stop if the central system still uses addresses with FTP. Change those first |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_ocpp_config_audit::{audit_keys, FindingKind, Findings, Key, Setup};

let keys = [Key::new("SecurityProfile", Some("1"), false)];
let setup = Setup::new().with_central_system("ws://csms.example.test/ocpp");
let findings: Findings<32> = audit_keys(&keys, &setup);
assert!(findings.contains(FindingKind::ProfileBasic));
```

`examples/audit_station.rs` audits a made-up station whose password is its identity filled up with zeros. Worked out by hand, it prints:

```text
[info] OCPP-VENDOR: key 9: settings outside of the standard, not judged
[medium] OCPP-UNKNOWN-OFFLINE: key 2: every unknown card can charge while the station is offline
[low] OCPP-PLAIN-TRANSFER: key 8: FTP or HTTP is possible for firmware and logs; use addresses with HTTPS
[high] OCPP-ADDRESS-PLAIN: setup: the address has no TLS, but the security profile needs it
[high] OCPP-PASSWORD-IDENTITY: key 1: the password is the identity of the station or little more
[info] OCPP-UNSTATED: setup: security events: no setting shows this and the caller did not state it; not judged
review before use
```

## API

- `audit_keys::<N>(keys, setup)` for OCPP 1.6, `audit_variables::<N>(variables, profiles, setup)` for 2.0.1 and 2.1, `audit_both::<N>` for a station that speaks both. Supply all settings together, also if the station sends them in several messages.
- `Key::new(name, value, read_only)` is an entry of `configurationKey`; `Key::unknown(name)` is one of `unknownKey`. An unknown key counts as not supplied. A known key without a value counts as one that cannot be read, except for passwords and names.
- `Variable::new(component, variable, value)`, with `with_component_instance`, `with_evse`, `with_connector`, `with_variable_instance`, `with_attribute`, `with_mutability`. Only `Actual` values are judged.
- `ConnectionProfile::new(slot, address, security_profile)`, with `with_vpn(kind)`. **OCPP 2.0.1 has no way to read these back**, so supply them as they were set. With 2.1, `NetworkConfiguration` can show them in the report; then an empty list is enough.
- `Setup` holds what no setting shows: `with_identity`, `with_authorization_key` (hexadecimal digits), `with_basic_auth_password`, `without_password`, `with_central_system`, `with_station_certificate`, `with_signed_firmware`, `with_security_events`, and two that lower severities: `with_private_network` and `with_free_charging`. State those two only if you have checked them.
- `Finding`: `severity`, `kind`, `place`, `related` (another place), `count`. An index counts from 0 in your slice. `FindingKind::code` is the stable code, `FindingKind::item` the setting for the kinds that name one.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

Names, values, passwords, identities and addresses of the input do not appear in findings, `Debug` or `Display`. Findings do tell what is weak at which station. Keep them private until it is fixed.

**Comparing passwords.** The password is compared with the identity and with what the station gives out. The comparison looks at all bytes and never tells where they differ, but it is not guaranteed to be constant in time, and the test for simple patterns is not at all. That does not matter here: the values come from the owner of the station, nobody else can choose one of them and measure the audit, and a finding tells that they are equal anyway. Do not use this crate to check a login.

## What a missing security profile means

| Version | Meaning | Here |
|---|---|---|
| 1.6 | `SecurityProfile` is optional, and its default is 0. Many stations do not know the key at all | `OCPP-PROFILE-MISSING`, High; Medium if the address has `wss://` |
| 2.0.1, 2.1 | The variable is required, and 0 is not allowed. If it is missing, the report is not complete | Low `OCPP-MISSING` if connection profiles were supplied, which are judged instead; else the same as for 1.6 |

A profile that is there but cannot be read, or has another number than 0 to 3, is always High.

## Usual stations

Worked out by hand and used in `tests/typical.rs`. In both, known customers can charge while the station is offline, unknown ones cannot, firmware is signed, security events are reported, the password is good, and files can go by FTP, HTTP and HTTPS.

| Station | Findings |
|---|---|
| 1.6, profile 1, `ws://` | High `OCPP-PROFILE-1`, Low `OCPP-PLAIN-TRANSFER` |
| 1.6, profile 1, `ws://`, in a VPN of the operator (`with_private_network`) | Medium `OCPP-PROFILE-1`, Low `OCPP-PLAIN-TRANSFER` |
| 1.6, profile 2, `wss://` | Low `OCPP-PLAIN-TRANSFER` |
| 2.x, profile 1, `ws://`, clock from the central system, cache without `LifeTime` | High `OCPP-PROFILE-1`, Low `OCPP-PLAIN-TRANSFER`, Low `OCPP-CACHE-LIFETIME` |
| 2.x, profile 2, `wss://`, the same otherwise | Low `OCPP-PLAIN-TRANSFER`, Low `OCPP-CLOCK`, Low `OCPP-CACHE-LIFETIME` |

## Findings

The severities are this crate's own. They follow from who can do something: somebody in the network between station and central system, somebody at the station with a card, or somebody at the central system. High: the first can act as one of the sides, everybody charges without a card, firmware can be replaced, or a part was not evaluated. Medium: clearly weaker than necessary, or not clear. Low: a little weaker. Info: worth knowing.

"Money" marks findings about charging at the cost of others. With `with_free_charging` they are Info.

### Connection

| Code | Severity | When |
|---|---|---|
| `OCPP-PROFILE-0` | High; Medium with `wss://` | profile 0. A private network does not change this: whoever is in it can act as the station |
| `OCPP-PROFILE-1` | High; Medium with `wss://`, a private network or an encrypted VPN of the connection profile | profile 1 |
| `OCPP-PROFILE-MISSING` | High; Medium with `wss://` | see above |
| `OCPP-PROFILE-UNCLEAR` | High | see above |
| `OCPP-PROFILE-CONTRADICTION` | Medium | `SecurityProfile` is not the one of the active connection profile, or, if that is not known, of none in use |
| `OCPP-DOWNGRADE` | Low | `AllowSecurityProfileDowngrade` is on |
| `OCPP-FALLBACK` | High from TLS to profile 1, 0 or an unclear one; else Low | a connection profile in use is weaker than another one in use |
| `OCPP-NO-CONNECTION-PROFILES` | Low | 2.x, none supplied. `with_central_system` is used instead, if stated |
| `OCPP-SLOT-MISSING` | Medium | `NetworkConfigurationPriority` names slots that were not supplied |
| `OCPP-SLOT-SPARE` | Info | a slot that the order does not name. Not judged. If the order is missing or cannot be read, every slot is judged |
| `OCPP-ADDRESS-MISSING` | Info | no address |
| `OCPP-ADDRESS-UNCLEAR` | Medium | neither `ws://` nor `wss://` |
| `OCPP-ADDRESS-PLAIN` | High | `ws://` with profile 2 or 3 |
| `OCPP-ADDRESS-TLS` | Medium | `wss://` with profile 0 or 1 |
| `OCPP-ADDRESS-LOGIN` | Medium | a login in the address |
| `OCPP-VPN-WEAK` | Medium; Low with profile 2 or 3 | PPTP or L2TP |

### Passwords

Judged if a profile in use needs a password (1, 2, missing or unclear).

| Code | Severity | When |
|---|---|---|
| `OCPP-PASSWORD-MISSING` | High | none, or an empty one |
| `OCPP-PASSWORD-SHORT` | High | less than 16 bytes. In 1.6 this means less than 32 hexadecimal digits: 16 digits are only 8 bytes |
| `OCPP-PASSWORD-FORMAT` | Medium | 1.6: no pairs of hexadecimal digits, or more than 40 digits. 2.x: more than 64 characters, or others than letters, digits and `*-_=:+\|@.`. A 2.x station has to allow only 40 characters |
| `OCPP-PASSWORD-SIMPLE` | High | fewer than 5 different characters, a repeated part, or mostly steps of one such as `12345678` |
| `OCPP-PASSWORD-IDENTITY` | High | the identity of the station, or contains it with fewer than 16 bytes besides it. In both spellings of 1.6 |
| `OCPP-SECRET-READABLE` | Medium; High if it is the stated password | the station gives out a password, key or PIN, or says that it can be read. Values of stars only do not count. OCPP-J 1.6 allows a placeholder, which gives Medium here |
| `OCPP-PASSWORD-FIXED` | Low | the station says that the password is read-only |

No finding does not mean that a password is random. This crate cannot see whether several stations share one.

### Certificates and clock

| Code | Severity | When |
|---|---|---|
| `OCPP-NO-CERTIFICATE` | Medium | profile 3 and `with_station_certificate(false)` |
| `OCPP-NO-ROOT` | Medium | 2.x with TLS, `CertificateEntries` is 0 |
| `OCPP-ORGANIZATION` | Low | profile 3 without `CpoName` or `OrganizationName` |
| `OCPP-WILDCARD` | Medium; Info without TLS | certificates with wildcards are accepted |
| `OCPP-ROOT-CHECK` | Info | with TLS, `AdditionalRootCertificateCheck` is `false`. This is the usual case |
| `OCPP-CLOCK` | Low | 2.x with TLS, `TimeSource` names only `Heartbeat`. NTP counts as another source, though it is not protected either |

### Charging

| Code | Severity | When |
|---|---|---|
| `OCPP-AUTH-OFF` | High, money | `AuthCtrlr.Enabled` is `false` |
| `OCPP-UNKNOWN-OFFLINE` | Medium, money | unknown cards may charge while offline. Somebody at the station may be able to cause that state |
| `OCPP-INVALID-ENERGY` | Medium above 10,000 Wh, else Low, money; Info if refused cards stop the transaction | `MaxEnergyOnInvalidId` is not 0 |
| `OCPP-UNPLUGGED` | Medium, money | a transaction continues without the car |
| `OCPP-CACHE-LIFETIME` | Low, money | 2.x, the cache is used, and `LifeTime` is missing, cannot be read, or is more than 30 days |
| `OCPP-ONLY-LOCAL` | Low, money | `DisableRemoteAuthorization` is on |
| `OCPP-BEFORE-ACCEPTED` | Low, money | `TxBeforeAcceptedEnabled` is on |
| `OCPP-NO-REPEATS` | Low, money | no attempts to send messages about transactions again |
| `OCPP-CONTRACT-OFFLINE` | Low, money; Info if nothing says that plug and charge is on | `ContractValidationOffline` is on. No finding if plug and charge is off |
| `OCPP-REMOTE-START` | Info | remote starts are not checked again. Whoever can act as the central system would also answer that check, so it protects little |
| `OCPP-MASTER-PASS` | Info | there is a group of cards that can stop every transaction |

**Known customers who charge while offline** (`LocalAuthorizeOffline`, `LocalPreAuthorize`, the cache) are the usual choice and give no finding by themselves. The cost is that a card that was blocked lately still works.

### Firmware, files and events

| Code | Severity | When |
|---|---|---|
| `OCPP-FIRMWARE-UNSIGNED` | High | `with_signed_firmware(false)` |
| `OCPP-PLAIN-TRANSFER` | Medium; Low if FTPS, HTTPS or SFTP is possible as well | FTP or HTTP is possible, or the list cannot be read. The central system chooses with each address |
| `OCPP-NO-EVENTS` | Low | `with_security_events(false)` |
| `OCPP-MONITORING-OFF` | Info | `MonitoringCtrlr.Enabled` is `false` |
| `OCPP-PING-OFF` | Info | `WebSocketPingInterval` is 0 |

### Input

| Code | Severity | When |
|---|---|---|
| `OCPP-NO-SETTINGS` | High | nothing supplied |
| `OCPP-TOO-MANY-SETTINGS`, `OCPP-TOO-MANY-PROFILES` | High | more than 4096 keys, 4096 variables, or 16 connection profiles. The rest is not evaluated |
| `OCPP-VALUE-TOO-LONG` | High | more than 2500 bytes. Judged as the weaker value. Readable passwords have `OCPP-SECRET-READABLE` instead |
| `OCPP-VALUE` | Medium | missing, or not of the right form, such as `yes` for a switch. Judged as the weaker value |
| `OCPP-MISSING` | Low; Info for `SupportedFileTransferProtocols` of 1.6 | a setting that a complete answer has, see below |
| `OCPP-UNSTATED` | Info | password, certificate of the station, signed firmware or security events were not stated in `Setup` |
| `OCPP-REPEATED` | Medium | the same setting again, compared with the first one. Both are judged, and the weaker one counts |
| `OCPP-NOT-ACTUAL` | Info | another attribute than `Actual`. Only passwords in it are judged |
| `OCPP-NAME-INVALID` | Medium | empty, more than 50 bytes, or not printable ASCII |
| `OCPP-NAME-SIMILAR` | Medium | one letter away from a judged setting, or written with `_`, `-`, `.` or blanks. Not judged, so the real one may be missing |
| `OCPP-VENDOR`, `OCPP-VENDOR-ON` | Info, once with count | outside of the standard; those with `true`, `on`, `yes` or `enabled`, and `CustomImplementationEnabled` |
| `OCPP-VENDOR-SECRET` | Medium | a name with, for example, `password` or `secret`, and a readable value of 4 bytes or more |
| `OCPP-VERSIONS-DIFFER` | Medium for the security profile, else Low | `audit_both`: the two versions are set differently |

`OCPP-MISSING` is about `LocalAuthorizeOffline`, `LocalPreAuthorize`, `AuthorizeRemoteTxRequests`, `StopTransactionOnInvalidId`, `TransactionMessageAttempts` and `SupportedFileTransferProtocols` in 1.6. In 2.x: `SecurityProfile`, `CertificateEntries`, `LocalAuthorizeOffline`, `LocalPreAuthorize`, `AuthorizeRemoteStart`, `StopTxOnInvalidId`, `StopTxOnEVSideDisconnect`, `FileTransferProtocols`, `MessageAttempts`, `NetworkConfigurationPriority` and `TimeSource`. Optional switches that are missing give no finding: a station without `AllowOfflineTxForUnknownId` does not have the function.

Names are compared without regard to case in all versions.

## Resource use (estimates, not measurements)

About 3 KB of stack on a 32-bit target, more if the compiler copies the tables, plus about 36 bytes per finding. No heap, no recursion. Each list is read a few times, and each name is compared with about 200 known ones.

## Limitations

- **Settings only.** Not visible: whether the station follows them, how it stores the password, its web page or service port, the versions and ciphers of TLS (the standard asks for TLS 1.2 or newer; no setting of 1.6 or 2.0.1 shows it), whether the root certificate is the right one, and the central system.
- **Whether firmware is checked** for a signature and whether security events are sent is in no setting. The caller has to know it.
- **Limits for current and power** are not judged, nor are charging profiles.
- A connection profile is judged by profile, address and VPN. Access point, interface, server of the VPN and OCPP version are not. A private access point of a mobile network is no VPN.
- There is one password in `Setup`. If slots have different ones, audit each password by itself.
- Repeated entries are compared with the first one only. A setting for one charging point is judged like one for the whole station.
- The limits of 30 days and 10,000 Wh are rules of thumb.
- Names of vendors are not known. Read these settings yourself: some of them open a service interface.
- This crate was not compared with a real station.

## Reused crates vs. new code

No dependency. The OCPP crates on crates.io implement messages, stations and servers. `ocpp-charge-point` checks a single change of the profile and the length of a password, but judges no set of settings. See `../../specifications/ocpp-config-audit.md`. For TLS itself, see `embedded-sec-tls-policy`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the Open Charge Alliance.
