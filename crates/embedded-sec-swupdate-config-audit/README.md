# embedded-sec-swupdate-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the two texts of an [SWUpdate](https://sbabic.github.io/swupdate/) setup that you own: `swupdate.cfg` from the device, and the `sw-description` of an image. It reports who can sign images, whether every file of an image has a hash, whether older images are accepted, how servers and the web server are protected, whether there is a way back after a failed update, and which programs run. Every finding has a stable code, a severity and, where there is one, a line number. It opens no files and no connections, checks no signature, and changes nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

**A text without findings does not show that your updates are safe.** The signing keys may be stolen, a script may do anything, and the program itself may have errors. This crate sees none of that.

**You have to say whether the program requires signatures.** SWUpdate decides this when it is built (`CONFIG_SIGNED_IMAGES`), and neither text shows it. A `public-key-file` alone proves nothing. State `Signatures::Unknown` if you do not know; it is judged like "not required".

## Before you change a configuration

A mistake can leave devices in the field that accept no further update.

1. Try the new software on a device that you can reach. Install it, start it, and then install **one more** update from there. Only the second update uses the new configuration.
2. The program that is on the device now installs the next image. An image can use only what the old program knows.
3. Update SWUpdate itself. Versions before 2026.05.2 have known errors in the check of signatures. This crate reports three of them, and only for setups that they concern. If you use GnuPG with `gpgme-protocol = "cms"`, prepare the device first: the repaired versions accept a signature only if the root certificate is imported and listed in `trustlist.txt` in the GnuPG directory. Without that entry, no update works any more.
4. Change one thing at a time:

| Change | What can go wrong |
|---|---|
| require signatures (a new build) | from then on, unsigned images are refused, also those for repairs. Have the key on the device and a signed image at hand |
| `sha256` for each file | nothing for devices; a tool should insert the hashes when it builds the image |
| `crl-path` | needs 2026.12. Updates stop if a list is missing or expired, or if the clock of the device is wrong. Plan how new lists reach devices that are rarely online |
| `cert-purpose = "codeSigning"` | your signing certificate needs this extended key usage. Check it first |
| `forced-signer-name` | the next certificate needs the same name. Set it only with 2026.05.2 or newer: in older versions an image without a valid signature can then crash SWUpdate, or perhaps do more |
| `no-downgrading` | each image needs a version that can be compared. You can no longer go back to an older one by an update |
| `userid`, `groupid` for a process | it may no longer be able to read its keys and tokens. Check who owns the files |
| `https` and `cafile` | needs a correct clock, and the new authority on the device before the server changes |
| a second copy of the system | changes the layout of the storage. Usually only possible for new devices |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_swupdate_config_audit::{
    audit_description, FindingKind, Findings, Setup, Signatures, SwupdateVersion,
};

let text = br#"software = {
    version = "2.1.0";
    hardware-compatibility: [ "1.0" ];
    images: ( {
        filename = "rootfs.ext4";
        type = "raw";
        device = "/dev/mmcblk0p2";
    } );
};
"#;
let setup = Setup::new(Signatures::Cms).with_version(SwupdateVersion::new(2026, 12, 1));
let findings: Findings<32> = audit_description(text, setup);
assert!(findings.contains(FindingKind::HashMissing));
```

`examples/audit_texts.rs` prints the findings of this text and of a configuration. Worked out by hand, for this text:

```text
[high] SWU-HASH-MISSING: line 4: no sha256; with signatures SWUpdate refuses the image, else changes go unnoticed
[medium] SWU-ONE-COPY: line 4: one set of images, running software may be written over
```

## API

- `audit_config::<N>(text, setup)` and `audit_description::<N>(text, setup)` return up to `N` findings.
- `Setup::new(signatures)` says how the program was built. `with_version` adds its version, which `swupdate` prints when it starts. For an image, state the setup of the weakest device that has to install it. Without a version, each finding assumes the worst one.
- `Finding`: `severity`, `kind`, `line`, `related` (another line, for example the first of two equal names), `count`. `FindingKind::code` is the stable code, `FindingKind::setting` the setting for the kinds that name one.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

Paths, addresses, names, tokens, keys, passwords and comments do not appear in findings, `Debug` or `Display`. Findings do tell which settings are weak, on which line. Keep them private until that is fixed.

## Findings

The severities are this crate's own. High: anybody may be able to install software, SWUpdate refuses the text or the image, or a part was not evaluated. Medium: clearly weaker than necessary, not effective as written, or unknown. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

"Signed" below means that the caller stated `Required`, `Rsa`, `Cms` or `Gpg`.

### Both texts

| Code | Severity | When |
|---|---|---|
| `SWU-SIGNATURES-NOT-STATED`, `SWU-SIGNATURES-NOT-REQUIRED` | High | the setup is `Unknown` or `NotRequired` |
| `SWU-VERSION-UNCHECKED` | Low | the stated version is not between 2019.11.0 and 2026.12.1 |
| `SWU-FORMAT` | High | NUL byte (encrypted or binary data), UTF-16 or XML; nothing was evaluated |
| `SWU-BYTE-ORDER-MARK` | High | UTF-8 byte order mark; the text is evaluated |
| `SWU-SYNTAX` | High, once | the first syntax error. The rest is read as well as possible |
| `SWU-NAME-REPEATED` | High | a group has the same name twice; libconfig refuses the text. Of two values the last one is judged, of two groups both |
| `SWU-MISLEADING-CHAR` | Medium | control character, line separator or text direction character, also in comments |
| `SWU-PIN-IN-TEXT` | Medium | `pin-value=` of a PKCS#11 URI, also in comments |
| `SWU-PASSWORD-IN-URL` | Medium | URL with a user name and a password, also in comments |
| `SWU-NAME-UNKNOWN` | Medium | not evaluated. It may be a typing error in a protection |
| `SWU-NAME-WITH-DOT` | Medium | libconfig allows no dot in names, though examples of SWUpdate have one |
| `SWU-SECTION-UNKNOWN` | Medium | group or list with an unknown name or the wrong form. Files in a list with an unknown name still need a hash |
| `SWU-ESCAPE-UNKNOWN` | Medium | a backslash sequence that the format does not define |
| `SWU-INCLUDE` | Medium; High in `sw-description`, which must not have one | `@include`; the other file is not read |
| `SWU-PLACEHOLDER` | Medium, count | `@@NAME@@` or `$swupdate_...`; audit the text after the build |
| `SWU-TOO-DEEP` | High, once | more than 16 levels; the parts below are not evaluated |
| `SWU-TOO-MANY-NAMES` | Medium, once | more than 128 names in open groups; repeated ones may go unnoticed |
| `SWU-VALUE-INVALID` | High for `public-key-file`, `gpg-home-dir`, `gpgme-protocol`; Low for the version of `software`; else Medium | wrong type or form, not judged any further |
| `SWU-VALUE-UNKNOWN` | Medium | such as another `bootloader`, `cert-purpose` or URL scheme |
| `SWU-SETTING-EMPTY` | Low | judged like a missing setting |
| `SWU-SETTING-TOO-NEW` | Medium | the stated version does not know it; judged like a missing setting |

### `swupdate.cfg`: signers and versions

| Code | Severity | When |
|---|---|---|
| `SWU-SETTING-MISSING` | High | no key for the stated kind of signature: `public-key-file`, or `gpg-home-dir` and `gpgme-protocol` |
| `SWU-KEY-UNUSED` | Medium | a key is named, but signatures are not required |
| `SWU-ANY-CERTIFICATE` | High | `gpgme-protocol = "cms"` with 2023.12 to 2026.05.1, or without a version (GHSA-p837-xh6v-hmff) |
| `SWU-SETTING-UNUSED` | Medium | `cert-purpose`, `forced-signer-name`, `crl-path` or `crl-check-all` with `Rsa` or `Gpg`. They are for CMS only |
| `SWU-SIGNER-NAME-BYPASS` | High | `forced-signer-name` before 2026.05.2, or without a version. Another signer of the authority can get past the name (GHSA-9r86-v62q-p96r), and an image without a valid signature can crash SWUpdate or perhaps do more (GHSA-68fx-rv4m-vh4r). Update SWUpdate. Removing the setting avoids both errors, but then every signer of the authority is accepted |
| `SWU-SIGNERS-NOT-LIMITED` | Low | certificates, no `forced-signer-name`, and `cert-purpose` is missing or `emailProtection`. Fine if the authority exists only for updates |
| `SWU-NO-REVOCATION-CHECK` | Medium | certificates, no `crl-path` |
| `SWU-REVOCATION-PARTIAL` | Low | `crl-path` without `crl-check-all` |
| `SWU-REVOCATION-LIST-NEEDED` | Info | `crl-path` is set. Without current lists, no update works |
| `SWU-OLDER-IMAGES` | Medium | no `no-downgrading`, or `0`, or an entry of `update-types` that sets it to `0`. Whether another value is high enough is not judged |
| `SWU-UPDATE-TYPE-OPTIONAL` | Low | `update-types` without `update-type-required` |
| `SWU-DECRYPTION-KEY` | Info | `aes-key-file` or `decryption-key`. **Encryption does not prove where an image comes from** |

### `swupdate.cfg`: servers and web server

| Code | Severity | When |
|---|---|---|
| `SWU-PLAIN-HTTP` | High; Medium if signed | `http://` or no scheme, except to the device itself. A signature protects the image, but not tokens, messages and the choice of an old image |
| `SWU-CERT-NOT-CHECKED` | High; Medium if signed | `nocheckcert = true` |
| `SWU-SHARED-TOKEN` | Medium | `gatewaytoken` |
| `SWU-SECRET-IN-TEXT` | Low | `targettoken`, `tenant_token`, `api_key`, `authentication`, `sslkeypassword` |
| `SWU-CLIENT-CERTIFICATE` | Low | only one of `sslcert` and `sslkey` |
| `SWU-CIPHERS-WEAK` | Medium | `ciphers` names NULL, export, RC4, DES, MD5, anonymous or LOW ciphers, or `SECLEVEL=0` |
| `SWU-CIPHERS-SET` | Info | another list |
| `SWU-WEB-NO-AUTH` | High; Medium if signed | `webserver` without `global-auth-file` and `auth-domain` |
| `SWU-WEB-AUTH-INCOMPLETE` | High; Medium if signed | only one of them |
| `SWU-WEB-NO-TLS` | Medium; Low if signed | no setting whose name starts with `ssl` |
| `SWU-WEB-TLS-UNCHECKED` | Medium; Low if signed; count | such a setting. The documentation names only options for it |
| `SWU-WEB-ANY-ORIGIN` | Medium | `allowed-origin = "*"`, or a version before 2026.12, or no version |
| `SWU-WEB-NO-TIMEOUT` | Low | `timeout` missing or 0 |
| `SWU-RUNS-AS-ROOT` | Medium, count | `suricatta`, `download` or `webserver` without `userid`, or with 0, and none in `globals` |

### `swupdate.cfg`: programs, paths, boot loader

| Code | Severity | When |
|---|---|---|
| `SWU-COMMAND` | Info | `preupdatecmd`, `postupdatecmd`, `identity_script`, `inventory_script` |
| `SWU-PROCESSES` | Info | `processes` |
| `SWU-PATH-TEMPORARY` | High for keys, certificates and programs, else Medium | in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and their other names. For programs, any path in the command counts |
| `SWU-PATH-UNUSUAL` | Low | trusted certificates or programs outside of `/usr`, `/etc`, `/opt`, `/bin`, `/sbin`, `/lib*` |
| `SWU-PATH-UNCLEAR` | Low | path with `..` |
| `SWU-TRACE-LOG` | Low | `loglevel` 5 or higher |
| `SWU-BOOTLOADER-NONE` | Medium | `bootloader = "none"` |

### `sw-description`: files and handlers

| Code | Severity | When |
|---|---|---|
| `SWU-SOFTWARE-MISSING` | High | no group `software` |
| `SWU-NO-PARTS` | Low | |
| `SWU-HASH-MISSING` | High; Medium for `NotRequired`, where a hash only finds accidents | an entry with a `filename` and without `sha256`. One inside of `properties` does not count |
| `SWU-HASH-INVALID` | the same | not 64 hexadecimal digits |
| `SWU-FILE-MISSING` | Medium | no `filename`, and the handler is not known to work without one |
| `SWU-TYPE-MISSING`, `SWU-HANDLER-UNKNOWN` | Low, count | |
| `SWU-LINK` | Medium, count | `ref`; what it brings is not looked up |
| `SWU-EMBEDDED-SCRIPT` | Low | Lua code that can change everything judged here |
| `SWU-HOOKS` | Low, count | entries of any list with `hook`, `preinstall` or `postinstall` |
| `SWU-SCRIPTS` | Info, count | Lua scripts, also an entry of `scripts` without a type |
| `SWU-SHELL-SCRIPTS`, `SWU-EXECUTOR` | Low, count | |
| `SWU-REMOTE` | Info, count | another program installs the part |
| `SWU-FORWARDED` | Low, count | the part goes to another device, which has to check it again |
| `SWU-DELTA` | Info, count | content is downloaded and checked against hashes in the header |
| `SWU-COPIED` | Info, count | content from the device itself, without a hash |
| `SWU-PARTITIONS` | Low, count | the layout of the storage changes. Not for handlers that only write into a partition or check it |
| `SWU-STREAMED` | Info, count | `installed-directly`: written before the hash is known to be right |
| `SWU-KEY-IN-TEXT` | Medium | `aes-key` |
| `SWU-IV-MISSING` | Low, count | encrypted without its own `ivt` |

### `sw-description`: versions, hardware, fallback

| Code | Severity | When |
|---|---|---|
| `SWU-VERSION-MISSING` | Low | no `version` for the image |
| `SWU-VERSION-CHECK-INCOMPLETE` | Medium | `install-if-higher` or `install-if-different` without `name` or `version`, and no `hook` |
| `SWU-HARDWARE-NOT-LIMITED` | Medium | a part is not covered by any `hardware-compatibility`, or by an empty one |
| `SWU-HARDWARE-PATTERN` | Medium if it has `.*` or `.+` or is empty; Low without `^` and `$` | entries that start with `#RE:` |
| `SWU-ONE-COPY` | Medium, count | images directly in `software` or a board, or a collection with only one mode that has images. Not with a handler that switches |
| `SWU-SAME-TARGET` | Medium | two modes of a collection write to the same places |
| `SWU-NO-SWITCH` | Low, count | a mode with images, but no boot loader variables, script or switching handler, also not in `software` or a board |
| `SWU-MARKED-GOOD` | Medium | `ustate` other than 1, or `upgrade_available` or `bootlimit` empty or 0: the new software counts as working before it ran |
| `SWU-MARKER-OFF` | Low | `bootloader_transaction_marker` or `bootloader_state_marker` is `false` |

Typical texts, for `Signatures::Cms` and 2026.12.1 unless stated:

| Text | Findings |
|---|---|
| Configuration with only `public-key-file` | 2 Medium, 1 Low |
| The same, not known whether signatures are required | 1 High, 2 Medium, 1 Low |
| With `forced-signer-name`, `crl-path`, `crl-check-all`, `no-downgrading` | 1 Info |
| The same with a `suricatta` section: own user, `https`, a token for the device | 1 Low, 1 Info |
| The same with a `webserver` section that sets only directory and port | 2 Medium, 2 Low, 1 Info |
| Description with two modes, hashes, hardware and boot loader variables | none |
| Description with one image and no hash | 1 High, 1 Medium |

## Resource use (estimates, not measurements)

About 8 KB of stack for a description and 6 KB for a configuration on a 32-bit target, up to 15 KB if the compiler copies the tables, plus 24 bytes per finding. No heap, no recursion. The text is read once from front to back, and each line is searched once before. Work is linear in its length, with a fixed limit of 128 comparisons per name. That is too much for a small task stack on an ESP32; choose a larger one.

## Limitations

**The list of names in `swupdate.cfg` is not complete.** SWUpdate's documentation refers to an example file in the source tree. This crate was written without opening the source, which is GPL. Some names come from command line options of the same name; the specification lists them. So `SWU-NAME-UNKNOWN` can appear for a correct name. Compare it with the example file of your version.

**It judges the text, not the device.** Not visible to it:

- options of the command line, and files in `conf.d` that build them. They can replace the file, for example `-k` for the key and `-N` for the lowest version. They can also start the web server or a client for which the file has no section;
- how the signing keys are kept, and what certificates and revocation lists contain;
- errors of the program, other than the three above. For example, versions before 2026.05.2 could run a `postfailure` script that was not verified. Use 2026.12.1 or newer, and follow the advisories of the project;
- who can write to the files that are named, and who can reach the sockets of SWUpdate. The directory for temporary files comes from the environment (`TMPDIR`). It must belong to SWUpdate alone. In `/tmp`, which is used if nothing better is there, another local user may change files after the signature was checked;
- the content of scripts, hooks, handlers and programs. Each can undo what was judged;
- the boot loader, its attempt counter and a watchdog. `recovery_status` and other variables are not judged.

**All boards and modes of a description are judged.** A device uses one of them. Which one, and whether it is the copy that is not running, depends on how SWUpdate is started.

**Not judged:**

- `max-version`, `no-reinstalling`, `reboot`, `identify`, `output`, sizes and offsets: only their form, or nothing.
- Names inside of `properties`, `identify`, `versions`, `processes` and `logcolors`.
- Whether two parts share an `ivt`, and whether `size` or `offset` overlap.
- Two modes that share only some of their targets, and more than four different modes in one collection.
- Two names for one device, such as a link in `/dev/disk`.
- Whether one set of images is safe for another reason: a link that always leads to the copy that is not running, or a UBI volume that replaces another one at the end. `SWU-ONE-COPY` appears all the same.
- Which mode a switch belongs to: boot loader variables in one board or in `software` count for all, so `SWU-NO-SWITCH` can be missing for another board.
- The user of the process that downloads for `delta`.
- Addresses and names inside of `properties`, such as the `url` of a `delta` part.
- `rdiff` handlers: `sha256` covers the difference, not the result.
- Revocation with GnuPG.
- Regular expressions beyond what the table says.
- Ciphers other than the names in the table.
- Descriptions for an own parser, such as XML.

**Differences to the real parsers.** After the first syntax error, more are not reported. Arrays with mixed types, which libconfig refuses, are accepted. A comment or a last comma in JSON is reported, though the library that SWUpdate uses may accept it. A number with leading zeros is read as decimal.

A text with `SWU-SYNTAX` or `SWU-NAME-REPEATED` is refused as a whole by libconfig. The other findings describe it as if it were not.

## Reused crates vs. new code

No runtime dependencies. The libconfig readers on crates.io (`libconfig-rs`, `serde-libconfigasaurus`, `serde_libconfig`, `libconfig`) use `std` and return a tree with all values, including keys and tokens. None of them judges the settings. See `../../specifications/swupdate-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the SWUpdate project.
