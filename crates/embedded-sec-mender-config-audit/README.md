# embedded-sec-mender-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of the [Mender](https://mender.io) update client on your own embedded Linux device. Give it the text of `/etc/mender/mender.conf` and of its fallback file `/var/lib/mender/mender.conf`, or the same two files of `mender-connect`. It reports whether the connection to the server is protected, whether updates need a signature, and what the server can do through the remote terminal, file transfer and port forwarding. Every finding has a stable code, a severity and, where there is one, a file and a line. It opens no files and no connections, and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**A configuration without findings does not show that your updates are safe.** The signing keys may be stolen, the server may be badly protected, or others may be able to write the files on the device. This crate sees none of that.

## Before you change a configuration

A mistake can leave devices in the field that accept no further update.

1. Try the change on a device that you can reach. Install an update, start it, and then install **one more** from there. Only the second update uses the new configuration.
2. Keep both files in mind. A setting that you remove from the main file may still stand in the fallback file.
3. Change one thing at a time:

| Change | What can go wrong |
|---|---|
| add `ArtifactVerifyKey` | from then on, every artifact without a valid signature is refused. Sign all of them first, also those that a server or a script makes for you |
| replace a key for signatures | use `ArtifactVerifyKeys` with the old and the new key (3.5.0 or newer), and remove the old one only when no artifact needs it any more |
| `https://` instead of `http://`, `SkipVerify` off | the server needs a certificate that the device trusts, and the device needs a correct clock. Install the certificate of your authority first |
| remove the certificate of an authority | devices that have not received the new one can no longer connect |
| `SkipVerify` moved into a section | it has no effect there. It belongs to the outermost level |
| a new version | from 4.0 on, the client accepts fewer forms of server addresses and of `DaemonLogLevel` |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_mender_config_audit::{audit_client, FindingKind, Findings, Source, Version};

let main = br#"{
    "ServerURL": "https://updates.fleet.internal",
    "HttpsClient": { "SkipVerify": false },
    "ArtifactVerifyKey": "/etc/mender/verify.pem",
    "UpdatePollIntervalSeconds": 5
}"#;
let fallback = br#"{
    "skipverify": true,
    "TenantToken": "eyJh.eyJz.c2ln"
}"#;
let version = Some(Version::new(5, 0, 2));
let findings: Findings<32> = audit_client(Source::Text(main), Source::Text(fallback), version);
// `SkipVerify` stands in the wrong place, so the fallback file decides.
assert!(findings.contains(FindingKind::CertNotChecked));
```

`examples/audit_config.rs` prints the findings of these texts, worked out by hand:

```text
[medium] MENDER-KEY-MISPLACED: main file, line 3: known name in the wrong place, the program ignores it without a message
[medium] MENDER-SIGNATURE-BYPASS: CVE-2025-67903 in the check of signatures, update to 5.0.4 or newer
[high] MENDER-CERT-NOT-CHECKED: fallback file, line 2: SkipVerify is on, anybody on the way can act as the server
[info] MENDER-TENANT-TOKEN: fallback file, line 3: token of the tenant, keep this text secret
[low] MENDER-POLL-TOO-OFTEN: main file, line 5: UpdatePollIntervalSeconds: less than a minute or no pause, set a longer time
[low] MENDER-POLL-TOO-OFTEN: RetryPollIntervalSeconds: less than a minute or no pause, set a longer time
```

### Files and versions

| `Source` | Meaning |
|---|---|
| `Text` | the content of the file |
| `Absent` | the device does not have the file |
| `NotSupplied` | you do not know. Missing settings are then not judged, and a finding says so |

The version is that of the program: `mender-update --version`, `mender --version` before 4.0, or `mender-connect version`. The version of the package is another one: package 6.1 contains `mender-update` 5.2. Without a version, each finding assumes the worst one.

## Findings

The severities are this crate's own. High: whoever controls the network or the server may get control of the device, the program does not work, or a part was not evaluated. Medium: clearly weaker than necessary, not effective as written, or unknown. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

"Go" means the update client up to 3.5 and every `mender-connect`. "C++" means the update client from 4.0 on. Without a version, the higher severity counts.

### Both programs

| Code | Severity | When |
|---|---|---|
| `MENDER-FORMAT` | High | NUL byte, UTF-16, or JSON that is not an object; nothing was evaluated |
| `MENDER-BYTE-ORDER-MARK` | High; Low for C++ | UTF-8 byte order mark; Go refuses it. The text is evaluated |
| `MENDER-SYNTAX` | High | not valid JSON, often a comment, or a comma too many. Go does not start, C++ goes on without the file. The part before the error is judged |
| `MENDER-TOO-DEEP` | High | more than 16 levels; the rest is not evaluated |
| `MENDER-TOO-LONG` | High | more than 256 KiB; nothing is evaluated |
| `MENDER-OTHER-FILE` | High | no known name in the text |
| `MENDER-FILE-NOT-SUPPLIED` | Medium | `Source::NotSupplied` |
| `MENDER-VERSION-UNCHECKED` | Low | the version is not between 2.6.1 and 5.2.1, or 1.0.0 and 3.1.1 for `mender-connect` |
| `MENDER-KEY-UNKNOWN` | Medium, count | the programs ignore unknown names without a message. It may be a typing error in a protection |
| `MENDER-KEY-MISPLACED` | Medium, count | a known name in another section or in the wrong file, such as `HttpsClient.SkipVerify` |
| `MENDER-KEY-LOOKALIKE` | Medium, count | `U+017F` or `U+212A` in a name. Go takes them for `s` and `k`, C++ does not |
| `MENDER-KEY-REPEATED` | Medium | the same name twice in one file, also in another letter case. The last value is judged |
| `MENDER-VALUE-TYPE` | High; Medium for C++ | wrong type or out of range. Go refuses the file, C++ ignores the setting. A list with a wrong type is empty |
| `MENDER-VALUE-UNKNOWN` | `DaemonLogLevel`: High, Low for Go. `DeviceTier`: High. `RetryDownloadCount`: Medium | a value that the program does not accept. With the first two, C++ does not start; with a wrong `DeviceTier`, 5.1.0 skips the rest of the file instead. `DeviceTier` is checked in both files |
| `MENDER-SETTING-IGNORED` | Medium for `ArtifactVerifyKeys`, `Limits`, `FileTransfer`, `PortForward` and `Terminal.Disable`; else Low | the stated version does not read the setting; it is judged like a missing one |
| `MENDER-SETTING-VERSION` | the same | no version is stated, and only some read the setting |
| `MENDER-FALLBACK-REPLACED` | Info, count | the main file has another value for a setting of the fallback file |
| `MENDER-MISLEADING-CHAR` | Medium, count | control character or text direction character in a string |
| `MENDER-PRIVATE-KEY-IN-TEXT` | High, count | header of a private key in PEM form |
| `MENDER-PIN-IN-TEXT` | Medium, count | `pin-value=` of a PKCS#11 URI |
| `MENDER-PASSWORD-IN-URL` | Medium, count | URL with a user name and a password |
| `MENDER-EXAMPLE-VALUE` | Medium | a server name that is reserved for examples or stands in the documentation of Mender, or a certificate `demo.crt` |
| `MENDER-PATH-TEMPORARY` | High for keys, `ServerCertificate` and `ShellCommand`; Medium for `HttpsClient.Certificate` and `DeviceTypeFile`; Low for `UpdateLogPath` and `Chroot` | in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and their other names |
| `MENDER-PATH-UNCLEAR` | Medium; High for `ArtifactVerifyKey` and `ArtifactVerifyKeys` without a `/` at the start | not an absolute path, or one with `..`. Also a key that stands in the text instead of its path, and `pkcs11:` in a setting that takes only files. Only `HttpsClient.Key` and `Security.AuthPrivateKey` take a key in a token |
| `MENDER-PATH-SHARED` | Low | key, `ServerCertificate` or `ShellCommand` in `/home`, `/media`, `/mnt`, `/srv`, `/boot`, `/usr/share`, `/var/www`. Check who can read and write there |

### `mender.conf`: signatures

| Code | Severity | When |
|---|---|---|
| `MENDER-UNSIGNED` | High | no key. The client then installs artifacts with and without a signature. Whoever controls the server controls the device |
| `MENDER-VERIFY-KEY-EMPTY` | High | an empty path. For Go it is as if there were no key, for C++ no artifact is accepted |
| `MENDER-VERIFY-KEYS-CONFLICT` | High; Medium for a single key in both files without a version | `ArtifactVerifyKey` and `ArtifactVerifyKeys` in one file, or the list in the fallback file and the single key in the main file. Go refuses this, C++ skips a part of the settings. Version 3.5 also refuses the single key in both files |
| `MENDER-SIGNATURE-BYPASS` | Medium | a key is given, and the version is 4.0.0 to 5.0.3 or not stated: [CVE-2025-67903](https://nvd.nist.gov/vuln/detail/CVE-2025-67903). For 4.x, the vendor only assumes that it is affected |

### `mender.conf`: servers

`mender-connect` 1.x has some of these settings, too. Later versions ignore them.

| Code | Severity | When |
|---|---|---|
| `MENDER-PLAIN-HTTP` | High, count | `http://` in any letter case, except to the device itself. A signature protects artifacts, but not tokens and the answers of the server |
| `MENDER-CERT-NOT-CHECKED` | High | `SkipVerify` is `true` in the file that counts |
| `MENDER-ADDRESS-UNUSABLE` | High, count | the client cannot connect: another scheme, `HTTPS://`, a space. For C++ also no scheme, a user name, an IPv6 address, or a port that is no number |
| `MENDER-SERVER-MISSING` | Medium | no server, an empty address, or an entry without one. Fine for devices that get their updates in another way |
| `MENDER-SERVERS-CONFLICT` | High | `ServerURL` and `Servers`. Go refuses this, C++ skips a part of the settings. For C++, a list in the main file may replace an address in the fallback file |
| `MENDER-ADDRESS-ON-DEVICE` | Info, count | `localhost`, `127.0.0.0/8`, `::1` |
| `MENDER-SERVER-CERT-ADDED` | Info | `ServerCertificate`. The certificates of the system are still trusted |
| `MENDER-TENANT-TOKEN` | Info, count | a token in the text. It is the same on all devices of the tenant. Keep it out of repositories and reports |
| `MENDER-TOKEN-UNCLEAR` | Low, count | it does not consist of three parts like a JSON Web Token, perhaps a placeholder |

### `mender.conf`: the rest

| Code | Severity | When |
|---|---|---|
| `MENDER-CLIENT-CERT-INCOMPLETE` | Medium | only one of `HttpsClient.Certificate` and `HttpsClient.Key` |
| `MENDER-POLL-TOO-OFTEN` | Low; Medium for 0 and less, except for retries, which stop after a few times | less than 60 seconds between two questions for updates, reports or retries. For Go, 0 is the default. Also a missing `RetryPollIntervalSeconds` with 5.0.0 to 5.0.4, 5.1.0 or no stated version: these retry without a pause. Set it to 300 |
| `MENDER-POLL-RARE` | Low; Medium for more than a week | more than a day between two questions for updates or retries |
| `MENDER-TIMEOUT-ZERO` | Medium | `ModuleTimeoutSeconds` or `StateScriptTimeoutSeconds` is 0 or less. C++ stops the program at once, so updates fail |
| `MENDER-LOG-VERBOSE` | Low | `DaemonLogLevel` is `debug` or `trace` |
| `MENDER-SAME-PARTITIONS` | High | `RootfsPartA` and `RootfsPartB` are equal |

### `mender-connect.conf`

Everything is on unless the text turns it off.

| Code | Severity | When |
|---|---|---|
| `MENDER-TERMINAL-ROOT` | High | `User` is `root`, and the terminal is not off. Whoever controls the server gets around the signature of updates |
| `MENDER-TERMINAL-ON` | Info | the terminal is on for another user |
| `MENDER-USER-MISSING` | Medium | no `User`. The program does not start, also if the terminal is off |
| `MENDER-SESSION-NO-LIMIT` | Medium | `Sessions.StopExpired` is `false`. Before 3.0.0 or without a version also if it is missing, or `true` without `ExpireAfter` and `ExpireAfterIdle`: these versions have no default for the limit |
| `MENDER-SESSION-LONG` | Low | `ExpireAfterIdle` of more than an hour, or `ExpireAfter` of more than a day |
| `MENDER-SESSION-IDLE-ONLY` | Low | both are given, then `ExpireAfter` has no effect |
| `MENDER-FILES-NO-LIMITS` | High | file transfer is on without `Limits.Enabled`. The program runs as root, so the server can read and write every file. All other limits have no effect then |
| `MENDER-FILES-ROOT-OPEN` | High | the limits are on, but `Chroot` is missing, empty or `/` |
| `MENDER-FILES-SYSTEM-PLACE` | Medium | `Chroot` is in `/etc`, `/usr`, `/bin`, `/lib*`, `/opt`, `/root`, `/run`, `/dev`, `/proc` or `/sys`, or it is `/var` |
| `MENDER-CHROOT-CHECK-OLD` | Medium | `Chroot` is used, and the version is older than 3.1.1 or not stated. Update `mender-connect` |
| `MENDER-FILES-OVERWRITE`, `MENDER-FILES-LINKS` | Low | `AllowOverwrite`, `FollowSymLinks` |
| `MENDER-FILES-SUID` | Medium | `AllowSuid` |
| `MENDER-FILES-NO-SIZE-LIMIT` | Low | `MaxFileSize` is missing or 0 |
| `MENDER-SETTING-NO-EFFECT` | Low | `PreserveMode` or `PreserveOwner` is `false`; the program always uses `true` |
| `MENDER-PORT-FORWARD-ON` | Medium | the server can connect to every address that the device can reach. There is no limit but `Disable` |

Typical configurations, worked out by hand:

| Configuration | Findings |
|---|---|
| Server and tenant token only, 5.2.1 | 1 High, 1 Info |
| `https`, two keys for signatures, own certificate, key in a token, 5.2.1 | 2 Info |
| Demonstration server with short intervals, 5.2.1 | 1 High, 2 Medium, 4 Low, 1 Info |
| `mender-connect` 3.1.1 with `User` `root` and nothing else | 2 High, 1 Medium |
| `mender-connect` 3.1.1, terminal for another user, the rest off | 1 Info |

## Resource use (estimates, not measurements)

About 8 KB of stack on a 32-bit target, up to 16 KB if the compiler copies the tables, plus 24 bytes per finding. No heap, no recursion. Each text is read once, its lists twice. Work is linear in the length, with a comparison of each name with the 79 known ones. That is too much for a small task stack on an ESP32; choose a larger one.

## Limitations

**It judges the text, not the device.** Not visible to it:

- options and environment of the programs, which win over the files: `--skipverify`, `--trusted-certs`, `--config`, `--data`, `MENDER_CONF_DIR`, `MENDER_DATASTORE_DIR`, proxies. Look at the service files, too;
- the content of keys and certificates, whether the files exist, who can read or write them, symbolic links;
- who may use the server, its audit logs, and what `mender-configure`, `mender-monitor` and update modules do;
- whether a changed file is active. The programs read it when they start;
- patches of a distribution.

**Not judged:**

- `SSLEngine`, `StateScriptRetry*`, `RetryPollCount`, `UpdateControlMap*`, `Connectivity`, `DBus`, `BootUtilities*`, `ReconnectIntervalSeconds`, `ShellArguments`, `ClientProtocol`, `Terminal.Width` and `Height`, `Sessions.MaxPerUser`, `Umask`, `Counters`, `RegularFilesOnly`, `MenderClient.Disable`, and the owners and groups in `Limits`: only their names, types and versions are checked.
- Whether only one of `RootfsPartA` and `RootfsPartB` is given. The update module that uses them compares letter case, unlike the client.
- Whether `User` has the rights of root under another name, for example through `sudo`.
- Whether the server exists and belongs to you, and whether a token is valid.
- `Chroot` in a directory with data of Mender, such as `/var/lib/mender`.

**Known inaccuracies:**

- Go replaces invalid UTF-8 and half of a surrogate pair. This crate calls both a syntax error.
- With a syntax error, the settings before it are judged as if they counted. A password in a URL after the error is not reported.
- Go accepts an empty list together with a single key; this crate reports a conflict. The same holds for an empty single key in the main file of 3.5 if the fallback file has one.
- After a conflict or a refused `DeviceTier` in the main file, C++ does not read the later settings of that file, so those of the fallback file count. This crate judges those of the main file.
- Go accepts `null` inside a list of texts and takes it for an empty one. This crate reports a wrong type.
- Whole numbers above 9223372036854775807 are reported as out of range.
- The rules were compared with the versions that the specification lists. When a setting came between two of them, the change log or the source of the version in between was used.

`MENDER-KEY-UNKNOWN` also appears for `UpdateControlMapPollIntervalSeconds` and `PreserveGroup`. Both are in the documentation, but not in the sources that were read.

## Reused crates vs. new code

No runtime dependencies. The JSON readers without `std` that were found need a newer Rust than 1.81, declare none, or do not give what this crate needs: lines, repeated names, and the text up to an error. `mender_artifact` reads artifacts, not the configuration. See `../../specifications/mender-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with Northern.tech or the Mender project.
