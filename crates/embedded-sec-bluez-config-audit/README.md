# embedded-sec-bluez-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of BlueZ (`bluetoothd`) from your own embedded Linux device. Give it the text of `main.conf`, `input.conf` or `network.conf` and the BlueZ version. It reports where the device is easier to pair with, to find or to control than you may think, and which lines have no effect. Every finding has a stable code, a severity and, where there is one, a line number. It uses no radio and no D-Bus and opens no files.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

Keys and defaults were compared for all releases from 5.22 to 5.88.

## What to know about these files

- **A line with `#` in front is a default, not a setting.** `#ClassicBondedOnly=true` does nothing. The published files show most keys that way, some with another value than the default.
- **A comment behind a value destroys the value.** `ClassicBondedOnly=true # safe` is refused, and the default counts. The same goes for `yes`, `True` and, for most keys, a blank at the end.
- **One malformed line switches the whole file off.** Examples are a comment with `;`, text behind `[General]`, or a setting before the first section. BlueZ writes a log line, starts, and uses its defaults.
- **Letter case matters**, for sections, keys and values.
- **A key in the wrong section has no effect.** `AutoEnable` belongs to `[Policy]`, `KeySize` to `[GATT]`.
- **Sections with the same name are merged. The last of two equal keys counts**, also if BlueZ refuses its value.
- **Defaults change.** `AutoEnable` is on since 5.65, `ClassicBondedOnly` since 5.71. Up to 5.50, others can pair after each start even if no program for pairing runs. `PairableTimeout` ends that after its time; nothing else in these files does. Since 5.51 it is off unless `AlwaysPairable=true`.
- **Some releases refuse good numbers.** 5.69 refuses every `PairableTimeout` and `DiscoverableTimeout`, so pairing has no time limit there. 5.67 and 5.68 refuse a `KeySize` from 7 to 15; 16 works.

## CVE-2023-45866

Up to 5.70, BlueZ by default accepts Classic input devices, such as keyboards, that are not bonded. Set `ClassicBondedOnly=true` below `[General]` in `input.conf`. The setting exists since 5.54.

Distributions fixed this in older versions by changing the default: Debian in packages of 5.50, 5.55 and 5.66, Ubuntu in packages of 5.37 to 5.70. The version number does not show it. For a missing line before 5.71 the crate therefore reports `BLUEZ-UNBONDED-INPUT-BY-DEFAULT`, which can be wrong for such a package. From 5.54 on, write the line out, and there is no doubt. Before 5.54 only a package of a distribution can know the key. The crate then reports `BLUEZ-KEY-NOT-IN-VERSION` and judges the default; ask the documentation of the package.

If Bluetooth Classic is off (`ControllerMode=le` in `main.conf`), Classic input devices cannot connect. The crate looks at one file at a time and does not take this into account.

## Before you change a setting

Change one thing at a time, with a second way into the device. `bluetoothd` reads the files at its start, so restart it, look at its log, and test with your own devices.

| Setting | What it can break |
|---|---|
| `ClassicBondedOnly=true` | Devices that do not pair or encrypt: some older mice (`input.conf`), PlayStation 3 controllers (BlueZ issues 688 and 1165), other game controllers (673; there it helped some users to pair the controller with `bluetoothctl`), and in one report earbuds (2034). Setting it to `false` for them opens the device to everybody nearby. |
| `SecureConnections=only` | Devices without Secure Connections can no longer pair. For Classic that is everything before Bluetooth 4.1, for LE before 4.2, and newer devices without this feature. Whether your controller can do it is not visible here. |
| `ControllerMode=le` | Everything that uses Bluetooth Classic, such as most audio devices and many keyboards. |
| `Privacy=network` | Devices that do not use private addresses themselves (`main.conf`). `Privacy=device` accepts them. In 2021 the developers kept privacy off by default because the kernel was not yet stable enough for it; test it with your kernel. |
| `KeySize=16` | Devices with shorter keys cannot use protected characteristics. |
| `LEAutoSecurity=false` | LE input devices have to be paired before they connect. A program that only connects no longer works. |
| `AlwaysPairable=false` | Pairing needs a program that registers an agent. This is the default since 5.51. Before, the line has no effect. |
| `PairableTimeout`, `DiscoverableTimeout` | When the time is over, a program or the user has to switch pairing or visibility on again. Make sure that there is a way to do that. |
| `AutoEnable=false` | Bluetooth stays off until a program switches it on. |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_bluez_config_audit::{audit, BluezVersion, ConfigFile, FindingKind, Findings};

let text = b"[General]
DiscoverableTimeout = 0
JustWorksRepairing = always
SecureConnections = only # no old devices
";
let version = Some(BluezVersion::new(5, 72));
let findings: Findings<32> = audit(ConfigFile::Main, text, version);
assert_eq!(findings.contains(FindingKind::RepairingWithoutQuestion), Some(true));
```

`examples/audit_main_conf.rs` has the same text. The first four of its nine findings, worked out by hand:

```text
[medium] BLUEZ-DISCOVERABLE-UNLIMITED: line 2: [General] DiscoverableTimeout: once discoverable, the device stays so for a day or longer
[low] BLUEZ-PAIRABLE-UNLIMITED: default: [General] PairableTimeout: others can pair at any time while a program for pairing is registered
[high] BLUEZ-REPAIRING-WITHOUT-QUESTION: line 3: [General] JustWorksRepairing: who poses as a paired device can pair anew without a question
[medium] BLUEZ-VALUE-REFUSED: line 4: [General] SecureConnections: BlueZ does not accept the value and uses the default; letter case, and blanks and comments behind the value, matter
```

## API

- `audit::<N>(file, text, version)` returns up to `N` findings. Pass an empty text for a file that does not exist: its defaults count too. Audit all three files.
- `ConfigFile`: `Main`, `Input`, `Network`.
- `BluezVersion::new(5, 66)`, or `None`. Without a version, defaults are the worst of all compared releases.
- `Finding`: `severity`, `kind`, `line` (`None` if a default is the reason), `related` (the earlier line of a repeated key). `FindingKind::code` is the stable code, `FindingKind::key` the setting.
- `Findings::highest_severity` includes dropped findings. `contains` returns `None` if the kind is not stored but may be among the dropped ones.

Findings, `Debug` and `Display` contain no text from the file. `SIRK` in `[CSIS]` can be a secret key. The text that you pass in still holds it, and the crate does not erase it.

## Findings

The severities and the limits of an hour and a day are this crate's own. High: somebody nearby can control the device or gain its trust without anybody agreeing, a protection is missing completely, or BlueZ does not use the file. Medium: clearly weaker than necessary, or not effective as written. Low: a little weaker, check that it is intended. Info: worth knowing, often the default.

### Lines that do not do what they seem to do

| Code | Severity | When |
|---|---|---|
| `BLUEZ-FILE-REFUSED` | High | the first malformed line, or `Encoding` in the first section with another value than UTF-8; only defaults were judged |
| `BLUEZ-VALUE-REFUSED` | Medium | BlueZ does not accept the value; the default was judged |
| `BLUEZ-KEY-MISPLACED` | Medium | a judged key in another section or file |
| `BLUEZ-KEY-MISSPELLED` | Medium | a judged key in the wrong letter case |
| `BLUEZ-KEY-NOT-IN-VERSION` | Medium | the stated release does not use the key |
| `BLUEZ-KEY-REPEATED` | Medium; Low if the value is the same | the last one was judged |
| `BLUEZ-KEY-WITH-LANGUAGE` | Medium | `Key[de]`; not judged. With GLib 2.84 or later, `Key[C]` is the key itself |
| `BLUEZ-SECTION-UNKNOWN` | Medium | nothing in it has an effect |
| `BLUEZ-KEY-UNKNOWN` | Low | not known in this section up to 5.88 |
| `BLUEZ-MISLEADING-CHAR` | Medium | control, invisible or text direction characters, unusual blanks, or no valid UTF-8, also in comments |
| `BLUEZ-VERSION-UNCHECKED` | Low | before 5.22 or after 5.88; judged like the nearest release |
| `BLUEZ-VALUE-NEEDS-VERSION` | Medium; Info for a `PairableTimeout` that only 5.69 refuses | no version stated, and releases read the value differently; judged like 5.88 |
| `BLUEZ-KEY-NEEDS-VERSION` | Medium for `ClassicBondedOnly` and `AlwaysPairable`, else Info | no version stated, and older releases ignore this protection; judged as effective |

### `main.conf`

| Code | Severity | When | Default |
|---|---|---|---|
| `BLUEZ-PAIRABLE-WITHOUT-AGENT` | High | `AlwaysPairable=true`; every release before 5.51; no version stated and no accepted `AlwaysPairable` | up to 5.50 |
| `BLUEZ-REPAIRING-WITHOUT-QUESTION` | High | `JustWorksRepairing=always` | |
| `BLUEZ-GATT-PERMISSIONS-OFF` | High | `Security=low` in `[GATT]` together with `Testing=true` | |
| `BLUEZ-DISCOVERABLE-UNLIMITED` | Medium | `DiscoverableTimeout` 0, negative, or a day or longer | |
| `BLUEZ-SECURE-CONNECTIONS-OFF` | Medium | `SecureConnections=off` | |
| `BLUEZ-DEBUG-KEYS-KEPT` | Medium | `DebugKeys=true` | |
| `BLUEZ-TESTING-ON` | Medium | `Testing=true` | |
| `BLUEZ-GATT-SECURITY-IGNORED` | Medium | `Security` in `[GATT]` other than `auto` without `Testing=true` | |
| `BLUEZ-DISCOVERABLE-LONG` | Low | `DiscoverableTimeout` above an hour | |
| `BLUEZ-PAIRABLE-UNLIMITED` | Low | `PairableTimeout` 0, negative, or a day or longer | yes |
| `BLUEZ-REPAIRING-ASKS` | Low | `JustWorksRepairing=confirm`. The answer depends on the program for pairing | |
| `BLUEZ-EXPERIMENTAL-ON`, `BLUEZ-KERNEL-EXPERIMENTAL-ON` | Low | switched on; for the kernel also a list with a UUID. From 5.62 to 5.64, every value of `Experimental` but `false` and `off` switches it on, also `0` | |
| `BLUEZ-SERVICES-WRITABLE` | Low | `ExportClaimedServices=read-write` | |
| `BLUEZ-SET-KEY-READABLE` | Low | `Encryption=false` in `[CSIS]`; as a default only if `SIRK` is set | 5.67 to 5.70, although documented otherwise |
| `BLUEZ-PRIVACY-NOT-FOR-MODE` | Low | `Privacy=limited-...` without `ControllerMode=dual` | |
| `BLUEZ-FIXED-ADDRESS` | Info | `Privacy=off` | yes |
| `BLUEZ-SECURE-CONNECTIONS-OPTIONAL` | Info | `SecureConnections=on` | yes |
| `BLUEZ-BOTH-TRANSPORTS` | Info | `ControllerMode=dual` | yes |
| `BLUEZ-SHORT-KEYS-ALLOWED` | Info | `KeySize` below 16 | yes |
| `BLUEZ-POWERED-AT-START` | Info | `AutoEnable=true` | since 5.65 |

### `input.conf` and `network.conf`

| Code | Severity | When | Default |
|---|---|---|---|
| `BLUEZ-UNBONDED-INPUT` | High | `ClassicBondedOnly=false` | |
| `BLUEZ-UNBONDED-INPUT-BY-DEFAULT` | High | no accepted `ClassicBondedOnly` before 5.71, or without a stated version | up to 5.70 |
| `BLUEZ-AUTOMATIC-INPUT-PAIRING` | Info | `LEAutoSecurity=true` | since 5.55 |
| `BLUEZ-NETWORK-UNENCRYPTED` | High | `DisableSecurity=true` | |

Typical files, from `tests/typical.rs`:

| File | Findings |
|---|---|
| `main.conf` of 5.88 with defaults only | 1 Low, 5 Info |
| `input.conf` of 5.66 with defaults only | 1 High, 1 Info |
| Speaker that anybody may use | 2 High, 1 Medium, 1 Low, 5 Info |
| Sensor, LE only, with protections | 1 Info |

## Resource use (estimates, not measurements)

Less than 1 KB of stack besides the result, and 20 bytes per finding. About 10 KB of code and texts in flash on a 32-bit target. No heap, no recursion. The text is read at most twice, and each setting is compared with the known names.

## Limitations

**It judges the text, not the running device.** Not visible to it:

- Programs change discoverable, pairable and both timeouts over D-Bus while `bluetoothd` runs.
- `bluetoothd` stores visibility and timeouts for each adapter in `/var/lib/bluetooth/<address>/settings` and reads them at its start. They can differ from `main.conf`. That folder also lists which devices are paired.
- The input and output abilities that the agent states decide whether anybody has to compare or enter a number. An agent that agrees to everything makes pairing open, whatever these files say.
- Options of the command line: `--configfile`, `--experimental`, `--testing`, `--kernel`, `--plugin`, `--noplugin`. The plugin `input` is for Classic input devices, `hog` for LE input devices, `network` for network connections. Without the plugin, the settings for it do not matter.
- The systemd variable for the configuration directory, which can lead to another `main.conf`.
- The kernel, the controller and its firmware have their own limits and settings.
- Changes by the distribution, see above.

**It can report too much:**

- Defaults changed by a distribution.
- UUIDs of `KernelExperimental` count as switched on, also those that the release does not know.
- A negative or very large timeout counts as no limit. 5.67 to 5.69 refuse a negative one, and since 5.70 a 64-bit build refuses both. Then the default counts.
- `KernelExperimental` in 5.65 and 5.66 is on only if `*` is a whole item; a value that starts with `*` counts as on.
- `AutoEnable` missing in 5.65 to 5.76 counts as on. If BlueZ has no usable `main.conf` at all, it is off there.
- Without a version, High for pairing without an agent, although this is so only up to 5.50. State the version. Up to 5.50 the finding also stays when `PairableTimeout` limits the time.

**It can miss:**

- Values of keys without a judgement. They are not checked: `Name`, `Class`, `DeviceID`, `ReverseServiceDiscovery`, `NameResolving`, `FilterDiscoverable`, `FastConnectable`, `TemporaryTimeout`, `Cache`, `Client`, `Channels`, `SIRK`, `IdleTimeout`, `UserspaceHID`, and the audio, radio and reconnection settings. `Name` contains the BlueZ version by default.
- What a value with a backslash means. It is reported as refused, but BlueZ replaces escapes in words and numbers: since 5.67, `DiscoverableTimeout=\s0` is 0, no limit.
- Numbers such as `0b0`, which newer C libraries may accept. They are reported as refused.
- A few malformed lines: a language in brackets with unusual characters, and a section line with a NUL byte before the bracket. GLib may refuse the file.
- That 5.67 and 5.68 accept a `KeySize` above 16. No key is long enough then.
- Whether the stated release knows a key without a judgement.
- How LE input devices were paired before 5.55, and what happened before 5.54 when a paired device paired anew. The settings for both did not exist yet.
- Keys that came after 5.88. They are reported as unknown.
- A combination of files, such as `ControllerMode=le` with an open `input.conf`.
- Malformed lines after the first one. Correct it and run the audit again.

An empty result does not mean that nobody can pair.

## Reused crates vs. new code

No runtime dependencies. The crates found for BlueZ are clients of the running service, and none of the INI readers states that it follows GLib. See `../../specifications/bluez-config-audit.md`, also for the licence comparison with BlueZ.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with BlueZ, GLib or the Bluetooth SIG.
