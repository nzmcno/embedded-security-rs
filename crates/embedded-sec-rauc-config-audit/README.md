# embedded-sec-rauc-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of the update tool [RAUC](https://rauc.io) on your own embedded Linux device. Give it the text of `system.conf`, or of a bundle manifest (`manifest.raucm`). It reports who can sign updates, which formats and versions are accepted, whether there is a way back after a failed update, and which programs run as root. Every finding has a stable code, a severity and, where there is one, a line number. It opens no files and no connections, and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**A configuration without findings does not show that your updates are safe.** The signing keys may be stolen, the certificates may be weak, or the boot loader may start anything. This crate sees none of that.

## Before you change a configuration

`system.conf` is usually part of the system image. A mistake can leave devices in the field that accept no further update.

1. Try the new image on a device that you can reach. Install it, start it, and then install **one more** update from there. Only the second update uses the new configuration.
2. Update RAUC before you use a new key. A version that does not know a key refuses the whole file. The devices need the new RAUC and the new file in the same image.
3. Change one thing at a time:

| Change | What can go wrong |
|---|---|
| `bundle-formats=-plain` | needs RAUC 1.5. From then on, all bundles must be `verity` or `crypt` |
| `check-crl=true` | every bundle is rejected if a list is missing or expired, or if the clock of the device is wrong. Plan how new lists reach devices that are rarely online |
| `check-purpose=codesign` | your signing certificate needs the extended key usage `codeSigning`. Check it first |
| `allowed-signer-cns` | needs RAUC 1.15. Add the name of the next certificate before you change it |
| `min-bundle-version` | needs RAUC 1.12, and a semantic version in each bundle. You can no longer go back to an older version by an update |
| `use-bundle-signing-time=false` | devices without a correct clock may reject valid certificates |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_rauc_config_audit::{audit_config, FindingKind, Findings, RaucVersion};

let text = b"[system]
compatible=example-board
bootloader=uboot
bundle-formats=+verity
min-bundle-version=2.0

[keyring]
path=/etc/rauc/ca.cert.pem
check-crl=true
check-crl=false

[slot.rootfs.0]
device=/dev/mmcblk0p2
type=ext4
bootname=A

[slot.bootloader.0]
device=/dev/mmcblk0p1
";
let version = Some(RaucVersion::new(1, 14, 0));
let findings: Findings<32> = audit_config(text, version);
// `+verity` adds to the default, which has `plain`.
assert!(findings.contains(FindingKind::PlainAllowed));
```

`examples/audit_config.rs` prints the findings of this text. Three of the eight, worked out by hand:

```text
[high] RAUC-KEY-REPEATED: line 10: [keyring] check-crl: appears again, RAUC refuses the file or takes the last value (see line 9)
[high] RAUC-PLAIN-ALLOWED: line 4: plain bundles are accepted, use verity or crypt
[medium] RAUC-ONE-BOOT-SLOT: line 12: only this slot can be started, no way back after a failed update
```

## API

- `audit_config::<N>(text, version)` and `audit_manifest::<N>(text, version)` return up to `N` findings.
- `version` is the RAUC version on the device (`rauc --version`). For a manifest, state the oldest one that has to install the bundle. Without it, each finding assumes the worst version.
- `Finding`: `severity`, `kind`, `line`, `related` (another line, for example the first of two equal keys), `count`. `FindingKind::code` is the stable code, `FindingKind::key` the key for the kinds that name one.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

Paths, names, PINs, addresses and comments do not appear in findings, `Debug` or `Display`. Findings do tell which settings are weak, on which line. Keep them private until that is fixed.

## Findings

The severities are this crate's own. High: signature checks can be bypassed, RAUC refuses the file or every bundle, an update can damage the running system, or the input was not evaluated. Medium: clearly weaker than necessary, not effective as written, or unknown. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

### Text

| Code | Severity | When |
|---|---|---|
| `RAUC-UTF16` | High | UTF-16 byte order mark; nothing was evaluated |
| `RAUC-BYTE-ORDER-MARK` | High | UTF-8 byte order mark; RAUC refuses the file |
| `RAUC-MISLEADING-CHAR` | Medium | control character, line separator or text direction character, also in comments |
| `RAUC-SYNTAX` | High | not a group, key or comment, or a key before the first group, also `key[de]`; RAUC refuses the file. `;` does not start a comment |
| `RAUC-PIN-IN-TEXT` | Medium | `pin-value=` of a PKCS#11 URI, also in comments |
| `RAUC-PASSWORD-IN-URL` | Medium | URL with a user name and a password, also in comments |
| `RAUC-GROUP-UNKNOWN`, `RAUC-KEY-UNKNOWN` | High; Medium without a version or above 1.15.2 | RAUC refuses the file. Not evaluated |
| `RAUC-GROUP-NAME` | High | such as `[slot.rootfs]` without a number. Not evaluated |
| `RAUC-GROUP-TOO-NEW`, `RAUC-KEY-TOO-NEW` | High | the stated version does not know it yet and refuses the file |
| `RAUC-GROUP-REPEATED` | Low | RAUC joins the contents |
| `RAUC-KEY-REPEATED` | High | RAUC refuses the file, also if the values are equal. The other findings judge the last value |
| `RAUC-KEY-LOCALIZED` | Medium | `key[de]`; RAUC ignores it or refuses the file |
| `RAUC-KEY-EMPTY` | Low | counts like a missing key |
| `RAUC-KEY-MISSING` | High | RAUC refuses the file, for example without `compatible` |
| `RAUC-KEY-NOT-ALLOWED` | High | does not fit the boot loader, slot type or bundle format |
| `RAUC-VALUE-INVALID` | High | such as `yes` for `true`. Not judged any further |
| `RAUC-TOO-MANY-GROUPS` | High, once | more than 24 groups of the kinds `slot.*`, `artifacts.*`, `log.*` and `image.*` |
| `RAUC-VERSION-UNCHECKED` | Low | the stated version is not between 1.0.0 and 1.15.2 |

Up to 1.4, RAUC did not notice unknown, too new and repeated keys of a slot without a parent; the last value counted. For these versions they are Medium in every slot, and a repeated key is reported only if the values differ. With a parent, those versions refuse the file as well.

### Signers and versions

| Code | Severity | When |
|---|---|---|
| `RAUC-KEYRING-MISSING` | High | neither `path` nor `directory`; bundles cannot be verified unless `--keyring` is given |
| `RAUC-KEYRING-DIRECTORY` | Info | every certificate in the directory is trusted |
| `RAUC-SIGNERS-NOT-LIMITED` | Low | no `allowed-signer-cns`, and `check-purpose` is missing or `smimesign`. Fine if the certificate authority exists only for updates |
| `RAUC-PURPOSE-UNSUITABLE` | Medium | `check-purpose` for TLS, encryption and similar, or `any`, which checks less than a missing key |
| `RAUC-PURPOSE-UNKNOWN` | High | every bundle is rejected |
| `RAUC-SIGNER-LIST-EMPTY` | High | `allowed-signer-cns` has no names; every bundle is rejected |
| `RAUC-SIGNER-ENTRY` | Medium, count | a name is empty, has a space at an edge or a `*`. RAUC compares exactly |
| `RAUC-NO-REVOCATION-CHECK` | Medium | `check-crl` is off, which is the default |
| `RAUC-REVOCATION-LIST-NEEDED` | Info | `check-crl` is on. Without current lists, no update works |
| `RAUC-SIGNING-TIME` | Medium | `use-bundle-signing-time`: the signer states the time for which certificates are checked. With `check-crl`, this holds for the lists too: an expired list can pass, and one that is newer than the signature is rejected |
| `RAUC-PARTIAL-CHAIN` | Low | `allow-partial-chain`. With `check-crl`, keep the root certificate in the keyring if it signs a list |
| `RAUC-OLDER-BUNDLES` | Medium | no `min-bundle-version`, or `0`. Whether another value is high enough is not judged |

### Formats, keys, streaming

| Code | Severity | When |
|---|---|---|
| `RAUC-PLAIN-ALLOWED` | High; Medium from 1.15.2 on | `plain` is accepted, which is the default. Its signature check could be bypassed before 1.5 (CVE-2020-25860) and before 1.15.2 (CVE-2026-34155, bundles above 2 GiB) |
| `RAUC-DECRYPTION-KEY` | Info | who can read this key can read encrypted bundles |
| `RAUC-DECRYPTION-KEY-MISSING` | High | only `crypt` is accepted, but no key is named |
| `RAUC-STREAMING` | Info | from 1.7, unless only `plain` is accepted. RAUC also accepts `http://`. The signature of the bundle protects it, TLS only hides it and proves the server |
| `RAUC-SANDBOX-ROOT` | Medium | `sandbox-user=root` |
| `RAUC-CLIENT-CERTIFICATE` | Low | only one of `tls-cert` and `tls-key` |
| `RAUC-HEADERS-IDENTIFY` | Low | `machine-id` or `serial` in `send-headers` |

### Fallback

| Code | Severity | When |
|---|---|---|
| `RAUC-BOOTLOADER-NOOP` | Medium | RAUC does not switch slots |
| `RAUC-BOOTLOADER-CUSTOM` | Low | your own program decides |
| `RAUC-BOOTNEXT-OFF` | Low | `efi-use-bootnext=false` |
| `RAUC-ACTIVATION-MANUAL` | Info | `activate-installed=false` |
| `RAUC-NO-LATE-FALLBACK` | Info | `prevent-late-fallback=true` |
| `RAUC-VARIANT-CONFLICT` | High | more than one of the `variant-*` keys |
| `RAUC-STATUS-PER-SLOT` | Low | no central status, which is the default |
| `RAUC-STATUS-CONFLICT` | High | `statusfile=per-slot` with `data-directory` |
| `RAUC-NO-SLOTS` | Low | |
| `RAUC-NO-BOOTNAME` | Medium | no slot has a boot name; not for `noop` |
| `RAUC-ONE-BOOT-SLOT` | Medium | only one has; not for `noop` |
| `RAUC-ONE-SLOT-IN-CLASS` | Info; Medium if the class has other slots without a boot name | no other slot of the class can be started. Info: one class for the system and one for repairs, for example. Medium: RAUC can write an update to the slot that is never started |
| `RAUC-WRITTEN-IN-PLACE` | Medium | a slot without boot name and parent is alone in its class, and is neither `readonly` nor of a type that keeps a second copy (`boot-*`) |
| `RAUC-CHILD-MISSING` | Medium | `appfs` belongs to `rootfs.0`, but nothing like it to `rootfs.1` |
| `RAUC-CHILD-AMBIGUOUS` | Medium | two slots of one class with the same parent |
| `RAUC-DEVICE-REPEATED` | High | two slots with the same device |
| `RAUC-BOOTNAME-REPEATED`, `RAUC-PARENT-MISSING`, `RAUC-PARENT-LOOP`, `RAUC-CHILD-BOOTNAME` | High | RAUC refuses the file |
| `RAUC-MOUNTED-WRITE` | Low | `allow-mounted=true` |
| `RAUC-SAME-IMAGE-SKIPPED` | Info | `install-same=false`, also under its older names |

### Programs, paths, artifacts

| Code | Severity | When |
|---|---|---|
| `RAUC-HANDLER` | Info | each program under `[handlers]`. The service that RAUC ships runs as root |
| `RAUC-AUTOINSTALL` | Low | `[autoinstall]` |
| `RAUC-PATH-TEMPORARY` | High for certificates and handlers, else Medium | in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and their other names |
| `RAUC-PATH-UNUSUAL` | Low | certificates or handlers outside of `/usr`, `/etc`, `/opt`, `/bin`, `/sbin`, `/lib*` |
| `RAUC-PATH-UNCLEAR` | Low | path with `..` |
| `RAUC-ARTIFACTS-SHARED` | Info, count | `[artifacts.*]`; fallback to another slot does not bring back older artifacts |
| `RAUC-ARTIFACTS-NAME` | High | a slot class has this name |

### Manifest

| Code | Severity | When |
|---|---|---|
| `RAUC-PLAIN-BUNDLE` | High; Medium from 1.15.2 on | `format=plain`, or no format |
| `RAUC-CRYPT-KEY-IN-TEXT` | Medium | `crypt-key`; keep the text secret |
| `RAUC-BUNDLE-HANDLER` | Low | a program from the bundle replaces the installation |
| `RAUC-INSTALL-CHECK-HOOK` | Low | a program from the bundle replaces the check of `compatible` |
| `RAUC-SLOT-HOOKS` | Info, count | images with hooks |
| `RAUC-BUNDLE-VERSION-MISSING`, `RAUC-BUNDLE-VERSION-INVALID` | Low | devices with `min-bundle-version` reject the bundle |
| `RAUC-IMAGE-NEEDS-VERITY` | High | artifact or `convert` in a `plain` bundle |

Typical configurations:

| Configuration | Findings |
|---|---|
| Only the required keys and two slots, 1.15.2 | 3 Medium, 2 Low, 1 Info |
| The same without a version | 1 High, 2 Medium, 2 Low, 1 Info |
| `verity` only, `check-crl`, `check-purpose=codesign`, `min-bundle-version`, `data-directory`, two slots | 2 Info |
| The same with one system and a `readonly` rescue system | 3 Info |
| `crypt` only, key in a token, PIN in the URI | 1 Medium, 3 Info |
| Manifest with a handler and without a format, 1.15.2 | 1 Medium, 1 Low |

## Resource use (estimates, not measurements)

About 8 KB of stack on a 32-bit target, up to 14 KB if the compiler copies the tables, plus 24 bytes per finding. No heap, no recursion. The text is read once. Work is linear in its length, with a fixed amount per line and for at most 24 groups. That is too much for a small task stack on an ESP32; choose a larger one.

## Limitations

**It judges the text, not the device.** Not visible to it:

- how the signing keys are kept, what the certificates and revocation lists contain, and the strength of the signature;
- options of the `rauc` command and of its D-Bus interface, which win over the file: another configuration (`--conf`, `--confopt`), another keyring, `--ignore-compatible`, `--ignore-version-limit`, `--tls-no-verify`. Who may use the D-Bus interface is set elsewhere;
- which of the files in `/etc/rauc`, `/run/rauc` and `/usr/lib/rauc` is used. From 1.13 on, the first one found counts;
- whether a changed file is active. The service reads it when it starts;
- the boot loader, its attempt counter and its scripts, and whether a watchdog restarts a system that hangs. `boot-attempts` is checked for its form only;
- the content of handlers and hooks, file permissions, symbolic links, and two names for one device;
- patches of a distribution and options chosen when RAUC was built, for example without streaming, `composefs` or JSON.

**The rules of RAUC 1.15.2 and GLib 2.86 are used for every version**, apart from the version of each key and group, the known formats and the cases named above. Older versions check less: slot types from 1.6 on, for example. Up to 1.1, slots with the same image were skipped by default, which gives no finding.

**Keys of newer versions** are unknown, for example the group `polling` of the coming 1.16.

**Not judged:**

- `[casync]`, `barebox-*`, `extra-mount-opts`, `extra-mkfs-opts`, `resize`, `perform-pre-check`, size limits, `mountprefix` except for temporary directories, and `events` and `max-size` of `[log.*]`: only their form is checked.
- `jffs2` as slot type is in the documentation, but not in the type list of the 1.15.2 source. It is reported as invalid.
- `install-check` hooks and handlers can weaken more than their finding says.
- Names under `[meta.*]` and `[rollout]`, image types, and `sha256` and `size` of an image.
- Several slots of one class without a parent, if none of them has a boot name (`data.0` and `data.1`), or if at least two have one and others do not. RAUC may write to any that is not in use.
- Slots after the 24th group. With `RAUC-TOO-MANY-GROUPS`, findings about missing parents, boot names and copies may be wrong.
- The group `[keyring]` of a manifest, which RAUC accepted up to 1.5. It is reported as unknown.
- Whether the bundle fits a device: `compatible`, slot classes, `min-rauc-version` against the stated version.
- A line `Encoding=` in the first group of a manifest. GLib refuses other values than UTF-8.
- A password in a URL that contains an unescaped `/`.

A file with a `RAUC-SYNTAX` finding is refused as a whole. The other findings describe the file without that line.

## Reused crates vs. new code

No runtime dependencies. The crate `rauc` talks to the RAUC service and does not read its configuration. `caterpillar` and `edgehog-device-runtime` start updates through RAUC. See `../../specifications/rauc-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the RAUC project.
