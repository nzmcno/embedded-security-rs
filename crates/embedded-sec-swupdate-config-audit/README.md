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
| from `public-key-file` to `ca-path`, or back | both fill the same place, and `ca-path` wins. Keep only one, and make sure that its file holds the key or authority of your next images |
| `crl-path` | needs 2026.12; older versions ignore it. Updates stop if a list is missing or expired, or if the clock of the device is wrong. Plan how new lists reach devices that are rarely online |
| `cert-purpose = "codeSigning"` | your signing certificate needs this extended key usage. Check it first. With an unknown value, SWUpdate does not start |
| `forced-signer-name` | the next certificate needs the same name. Set it only with 2026.05.2 or newer: in older versions an image without a valid signature can then crash SWUpdate, or perhaps do more |
| `no-downgrading` | each image needs a version that can be compared. You can no longer go back to an older one by an update |
| `update-type-required` | needs 2025.12. From then on, an image without `update-type` is refused. Give your images a type that stands in `update-types` before you turn it on |
| `decryption-key` or `aes-key-file` to `decryption-key-file` | needs 2025.12; older versions know only `aes-key-file`. Test it with an encrypted image |
| `userid`, `groupid` for a process | set both. If the sockets are closed, `groupid` has to be the group of the sockets, see below. The process may no longer be able to read its keys, tokens and the file with passwords, or to write into its folders. Check who owns them. Moving them from `globals`, where they do nothing, to `suricatta`, `download` or `webserver` has this effect for the first time |
| `user`, `group` for a process | need 2026.12. The names must exist in the **new** system. An unknown one is ignored without a message, and the process stays root: look at the running process. Numbers do not have this problem |
| `ctrl-socket-mode`, `progress-socket-mode` | need 2026.12. `"0660"` with `ctrl-socket-group` and `progress-socket-group` locks out everybody who is not in the group: your own programs, `swupdate-client`, and the processes of `suricatta` and `webserver` if they have a user of their own. Give these the same group with `groupid`. If the group does not exist in the new system, or the mode is a text that is not octal, SWUpdate does not start, and no update works any more. If systemd opens the sockets, these settings do nothing; set `SocketMode=` and `SocketGroup=` in its unit |
| `progress-max-clients` | SWUpdate itself needs places: for the web server, for some update servers, and one for each update with `swupdate-client`. Leave room, and close the socket to other users first, or they take all places |
| `global-auth-file` and `auth-domain` | set both, and test the login. Since 2026.12, half of them, or a file that cannot be opened, locks out everybody. Before, it lets everybody in |
| `document-root`, `port` to `document_root`, `listening_ports` | the web server moves to the port of the file, and shows other pages than before. Check the firewall and your upload tools |
| no `allowed-origin = "*"`, or the update to 2026.12 | a browser can then upload only if the origin fits the `Host` header. Behind a reverse proxy that changes this header, set `allowed-origin` to the address that the browser shows |
| `timeout` for the web server | an upload that pauses longer is aborted. Allow for slow connections |
| TLS for the web server | start it with the option `-s` and name certificate and key. This needs a build with TLS. Upload tools that use `http://` stop working |
| `nocheckcert` off, `strictssl` on | the same as the next line |
| `https` and `cafile` | needs a correct clock, and the new authority on the device before the server changes |
| `usetokentodwl = false` | only if the images are on another server that does not ask for the token. hawkBit itself checks it, so a device that loads images from hawkBit gets no update any more |
| no `confirm` and `pstate` | something else then has to tell whether the new system works, usually a test of your own that sets the variables of the boot loader. Try it with an update that fails, too |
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
- `Setup::new(signatures)` says how the program was built. `with_version` adds its version, which `swupdate` prints when it starts. For an image, state the setup of the weakest device that has to install it. Without a version, each finding assumes the worst one, and nothing that came with a certain version counts as a protection.
- `with_web_tls` says that the web server is started with the option for TLS (`-s` in the options of `-w`). **Certificates in `swupdate.cfg` do not turn TLS on**, so without this statement `SWU-WEB-NO-TLS` always appears. State it only if you have seen the option in the command that starts SWUpdate.
- `with_server` says what reads the group `suricatta`: `Hawkbit` for the client that is part of the program, `Lua` for Mender, wfx and own modules. The two read different names. Without it, a dangerous value counts whichever server reads it, and names that only the other one reads have no finding.
- `Finding`: `severity`, `kind`, `line`, `related` (another line, for example the first of two equal names), `count`. `FindingKind::code` is the stable code, `FindingKind::setting` the setting for the kinds that name one.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.

Paths, addresses, names, tokens, keys, passwords and comments do not appear in findings, `Debug` or `Display`. Findings do tell which settings are weak, on which line. Keep them private until that is fixed.

## Findings

The severities are this crate's own. High: anybody may be able to install software, SWUpdate does not start, refuses the text or the image or installs nothing, or a part was not evaluated. Medium: clearly weaker than necessary, not effective as written, or unknown. Low: unusual or a little weaker, check that it is intended. Info: worth knowing.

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
| `SWU-VALUE-INVALID` | High for `public-key-file`, `ca-path`, `gpg-home-dir`, `gpgme-protocol`, `selinux-context` and a socket mode that is not octal; Low for the version of `software`, `retrywait` and `connection-timeout`; else Medium | wrong type or form. In `swupdate.cfg`, SWUpdate ignores a value of the wrong type and keeps its default, so it is judged like a missing setting: a `userid` in quotes also gives `SWU-RUNS-AS-ROOT`, a socket mode without quotes also gives `SWU-CONTROL-SOCKET-OPEN` |
| `SWU-VALUE-UNKNOWN` | Medium; High for `cert-purpose`, with which SWUpdate does not start | such as another `bootloader`, `reboot`, `confirm`, `package` or URL scheme |
| `SWU-SETTING-EMPTY` | Low | judged like a missing setting |
| `SWU-SETTING-TOO-NEW` | Medium | the stated version does not know it; judged like a missing setting. A group that is too new is judged all the same, since it can hold secrets; the lists in `update-types` are not |
| `SWU-SETTING-NO-EFFECT` | Medium; Low where nothing gets weaker, such as `loglevel`, `api`, `url`, `namespace` and waiting times | a known name in a place where SWUpdate does not read it. See the next table |

Names that do nothing, and what SWUpdate reads instead:

| Name | Where it does nothing | Instead |
|---|---|---|
| `userid`, `groupid`, `user`, `group` | `globals`, `delta`, `hawkbit`, `wfx`, `gservice`, `thingsboard` | the same names in `suricatta`, `download` and `webserver`. The process for `delta` takes those of `download` |
| `enable`, `server` | `hawkbit`, `wfx` | the same names in `suricatta` |
| `selinux-context` | everywhere but in `suricatta`, `download` and `webserver` | the same name there |
| `decryption-key` | `globals` | `decryption-key-file` |
| `document-root`, `port` | `webserver` | `document_root`, `listening_ports` |
| `api` | `webserver` | nothing |
| `loglevel` | everywhere but in `globals` | `loglevel` in `globals` |
| `retries` | `delta`, `gservice`, `thingsboard`, `hawkbit` | `retry` |
| `url` | `delta` | the address in `sw-description` |
| `nocheckcert`, `api_key`, `api_key_header`, `connection-timeout`, `interface`, `max-download-speed`, `retry`, `retrywait` | `wfx`, and `suricatta` for servers written in Lua | `strictssl`, `connection_timeout`, `iface`, `max_download_speed`, `retries`, `retry_sleep` |
| `strictssl` | `hawkbit`, `gservice`, `thingsboard`, `download`, `delta` | `nocheckcert` |
| `namespace` | all lists of `sw-description` but `bootenv` and `uboot` | nothing |

### `swupdate.cfg`: signers and versions

| Code | Severity | When |
|---|---|---|
| `SWU-GLOBALS-MISSING` | High | no group `globals`; SWUpdate stops with an error |
| `SWU-SETTING-MISSING` | High | no key for the stated kind of signature: neither `public-key-file` nor `ca-path`, or not both of `gpg-home-dir` and `gpgme-protocol`. For `Required` and `Unknown`, `digest-provider` or the GnuPG settings decide which of the two is needed |
| `SWU-SETTING-OVERRIDDEN` | Medium for `public-key-file`; else Low | another setting wins: `ca-path` over `public-key-file`, `decryption-key-file` over `aes-key-file`, a number other than 0 in `userid` or `groupid` over `user` or `group` |
| `SWU-VALUE-TOO-LONG` | Medium | more than 255 bytes in `globals`, 127 in the other groups, 255 for some names in `download` and `thingsboard`. SWUpdate cuts the text, with a warning in the log. A few settings may have another limit |
| `SWU-KEY-UNUSED` | Medium | a key is named, but signatures are not required |
| `SWU-ANY-CERTIFICATE` | High | `gpgme-protocol = "cms"` with 2023.12 to 2026.05.1, or without a version (GHSA-p837-xh6v-hmff) |
| `SWU-SETTING-UNUSED` | Medium | `cert-purpose`, `forced-signer-name`, `crl-path` or `crl-check-all` with `Rsa` or `Gpg`, or with a `digest-provider` for RSA or GnuPG, whatever was stated. They are for CMS only |
| `SWU-SIGNER-NAME-BYPASS` | High | `forced-signer-name` before 2026.05.2, or without a version. Another signer of the authority can get past the name (GHSA-9r86-v62q-p96r), and an image without a valid signature can crash SWUpdate or perhaps do more (GHSA-68fx-rv4m-vh4r). Update SWUpdate. Removing the setting avoids both errors, but then every signer of the authority is accepted |
| `SWU-SIGNERS-NOT-LIMITED` | Low | certificates, no `forced-signer-name`, and `cert-purpose` is missing or `emailProtection`. Fine if the authority exists only for updates |
| `SWU-NO-REVOCATION-CHECK` | Medium | certificates, and no `crl-path` or no stated version: versions before 2026.12 do not read it |
| `SWU-REVOCATION-PARTIAL` | Low | `crl-path` without `crl-check-all` |
| `SWU-REVOCATION-LIST-NEEDED` | Info | `crl-path` is set. Without current lists, no update works |
| `SWU-OLDER-IMAGES` | Medium | no `no-downgrading`, or `0`, or an entry of `update-types` that sets it to `0`. Whether another value is high enough is not judged |
| `SWU-UPDATE-TYPE-OPTIONAL` | Low | `update-types` without `update-type-required`, or without a stated version: versions before 2025.12 do not read it |
| `SWU-DECRYPTION-KEY` | Info | `aes-key-file` or `decryption-key-file`. **Encryption does not prove where an image comes from** |
| `SWU-SELECTION-FIXED` | Low | `select`. If the choice names the copy that is running, an update writes over it. Usually an option chooses at each start |

### `swupdate.cfg`: servers and web server

| Code | Severity | When |
|---|---|---|
| `SWU-PLAIN-HTTP` | High; Medium if signed | `http://` or no scheme, except to the device itself. A signature protects the image, but not tokens, messages and the choice of an old image |
| `SWU-CERT-NOT-CHECKED` | High; Medium if signed | `nocheckcert = true`, or `strictssl = false` for servers written in Lua |
| `SWU-SHARED-TOKEN` | Medium | `gatewaytoken` in `suricatta`, `hawkbit` or `delta` |
| `SWU-SECRET-IN-TEXT` | Low | `targettoken`, `tenant_token`, `api_key`, `authentication`, `sslkeypassword`, `auth`, `auth_token` in each group that knows the name, also if SWUpdate ignores the value. ThingsBoard puts the token into addresses, so it is in logs, too |
| `SWU-HTTP-HEADERS` | Low, count | entries of `custom-http-headers` with a value. This crate cannot tell which value is a secret |
| `SWU-TOKEN-WITH-DOWNLOAD` | Info | a token for hawkBit, and `usetokentodwl` is not `false`. Matters only if the images are on another server. Leave it on if hawkBit delivers them, since it asks for the token |
| `SWU-GROUPS-OVERLAP` | Low, count | names that stand in `suricatta` and in `hawkbit` or `wfx`. The second group is read later, and its values win. Each group is judged by itself |
| `SWU-RESULT-FIXED` | Medium | `confirm = "ok"` or `"failed"` (Mender), `pstate` (wfx): the server hears this result after every update. With `ok`, a new system counts as working without a test |
| `SWU-DRY-RUN` | High | `dry_run = true`: nothing is installed |
| `SWU-CLIENT-CERTIFICATE` | Low | only one of `sslcert` and `sslkey` |
| `SWU-CIPHERS-WEAK` | Medium | `ciphers` names NULL, export, RC4, DES, MD5, anonymous or LOW ciphers, or `SECLEVEL=0` |
| `SWU-CIPHERS-SET` | Info | another list |
| `SWU-WEB-NO-AUTH` | High; Medium if signed | `webserver` without `global-auth-file` and `auth-domain` |
| `SWU-WEB-AUTH-INCOMPLETE` | before 2026.12 and without a stated version: High, Medium if signed. Since 2026.12: Medium | only one of them. Older versions then let everybody in, newer ones nobody |
| `SWU-WEB-SERVER-KIND` | Low | one of `global-auth-file`, `auth-domain`, `allowed-origin` with 2026.12 or newer, or without a stated version. A build with libwebsockets ignores them, see "Limitations" |
| `SWU-WEB-NO-TLS` | Medium; Low if signed | the caller did not state TLS with `with_web_tls`. `ssl_certificate` and `ssl_certificate_key` change nothing about that |
| `SWU-WEB-TLS-FILES` | Low | TLS was stated, but one of these two is missing. Options can name them as well |
| `SWU-WEB-ANY-ORIGIN` | Medium | `allowed-origin = "*"`, or a version before 2026.12, or no version |
| `SWU-WEB-NO-TIMEOUT` | Low | `timeout` missing or 0 |
| `SWU-WEB-NO-ROOT` | Medium | no `document_root`. The web server can then show the directory in which SWUpdate was started |
| `SWU-WEB-LISTING` | Low | `enable_directory_listing = true` |

### `swupdate.cfg`: users and sockets

| Code | Severity | When |
|---|---|---|
| `SWU-RUNS-AS-ROOT` | Medium, count | `suricatta`, `download` or `webserver` without a user of its own, or with 0. `delta` counts by the user of `download`. `hawkbit`, `wfx`, `gservice` and `thingsboard` count if there is no group `suricatta`. A `user` counts only with a stated version of 2026.12 or newer, and `root` or a number in quotes does not count |
| `SWU-ROOT-GROUP` | Low, count | a user, but no group |
| `SWU-USER-BY-NAME` | Low | `user` or `group`. If the system does not know the name, SWUpdate ignores it without a message, and the process stays root |
| `SWU-PROCESS-AS-ROOT` | Low, count | an entry of `processes` without a group of the same name that sets a user |
| `SWU-CONTROL-SOCKET-OPEN` | High; Medium if signed | any local user can hand over images and commands: a version before 2026.12 or no stated version, no `ctrl-socket-mode`, or one that lets others write. A group alone changes nothing |
| `SWU-PROGRESS-SOCKET-OPEN` | Low | the same for `progress-socket-mode`. This socket gives out information, but others can use up its connections |
| `SWU-SOCKET-GROUP` | Medium | a closed socket, and a process with a user of its own that cannot get in: the mode does not let a group in, or only one of the two, socket and process, has a group other than root. Whether two groups are the same is not checked |
| `SWU-PROGRESS-LIMIT` | Low if the progress socket is open; else Info | `progress-max-clients` is above 0 |

### `swupdate.cfg`: programs, paths, boot loader

| Code | Severity | When |
|---|---|---|
| `SWU-COMMAND` | Info | `preupdatecmd`, `postupdatecmd`, `identity_script`, `inventory_script` |
| `SWU-PROCESSES` | Info | `processes` |
| `SWU-PATH-TEMPORARY` | High for keys, certificates, passwords and programs; `cached_file` High, Medium if signed; else Medium | in `/tmp`, `/var/tmp`, `/dev/shm`, `/run/lock` and their other names. For programs, any path in the command counts |
| `SWU-PATH-UNUSUAL` | Low | trusted certificates or programs outside of `/usr`, `/etc`, `/opt`, `/bin`, `/sbin`, `/lib*` |
| `SWU-PATH-UNCLEAR` | Low | path with `..` |
| `SWU-TRACE-LOG` | Low | `loglevel` 4 or higher, `verbose = true` (which replaces `loglevel`), `debug = true` for servers written in Lua. Addresses are logged from 4 on, headers from 5 on |
| `SWU-RESTART-OFF` | Low | `reboot = "disabled"`, or `run-postupdate = false` in `webserver`. Fine if something else restarts the device |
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
| Configuration with only `public-key-file` | 3 Medium, 2 Low |
| The same, not known whether signatures are required | 2 High, 2 Medium, 2 Low |
| With `forced-signer-name`, `crl-path`, `crl-check-all`, `no-downgrading`, and both sockets with mode `"0660"` and a group | 1 Info |
| The same with a `suricatta` section: own user and group, `https`, a token for the device, `usetokentodwl = false` | 1 Low, 1 Info |
| The same with a `webserver` section that sets only `document_root` and `listening_ports` | 2 Medium, 2 Low, 1 Info |
| The same with `document-root` and `port` | 5 Medium, 2 Low, 1 Info |
| Description with two modes, hashes, hardware and boot loader variables | none |
| Description with one image and no hash | 1 High, 1 Medium |

## Resource use (estimates, not measurements)

About 9 KB of stack for a description and 8 KB for a configuration on a 32-bit target, up to 18 KB if the compiler copies the tables, plus 24 bytes per finding. No heap, no recursion. The text is read once from front to back, and each line is searched once before. Work is linear in its length, with a fixed limit of 128 comparisons per name, and at the end 16 programs of `processes` with 16 groups. That is too much for a small task stack on an ESP32; choose a larger one.

## Limitations

**The list of names in `swupdate.cfg` comes from a report**, not from tests: another agent (an AI model) read the source of the releases 2022.12 to 2026.12.1 and wrote down names, forms and effects (`reports/agent-86.md` in the repository). Point releases in between, older releases and changed versions of SWUpdate were not read. Everything in the tables above about what SWUpdate does with a setting rests on this report and on the documentation. A second independent review compared this part of the crate with the report, by reading only.

**Unknown names in `suricatta` and `wfx` are Medium for every server.** An own module written in Lua gets all values of the group and can have settings of its own, so `SWU-NAME-UNKNOWN` can appear for a correct name. The text does not show the difference between such a name and a protection with a wrong letter, such as `strictsl`, so the finding stays. Compare the name with your module.

**Before 2026.12 there is one web server, since then there are two**, and the file does not show which one was built in. The one with libwebsockets has no login and does not check the origin: `global-auth-file`, `auth-domain`, `allowed-origin` and `enable_directory_listing` do nothing there. If you use it, judge the web server as open to everybody who can reach it, whatever the findings say.

**What the crate cannot know about the server for updates:**

- Whether `suricatta` is read by hawkBit or by a module written in Lua, unless you state it. The setting `server` is not evaluated, because an option can replace it.
- With `hawkbit` next to `suricatta`: since 2024.12, the check of the certificate is on if `nocheckcert` is not in `hawkbit`, even if `suricatta` turns it off. `SWU-CERT-NOT-CHECKED` for `suricatta` appears all the same.
- `usessl` turns TLS neither on nor off. Only the address decides.
- A `package` that SWUpdate does not know: the rest of `thingsboard` is then not read, but it is judged here.

**It judges the text, not the device.** Not visible to it:

- options of the command line, and files in `conf.d` that build them. They can replace the file, for example `-k` for the key and `-N` for the lowest version. They can also start the web server or a client for which the file has no section;
- how the signing keys are kept, and what certificates and revocation lists contain;
- errors of the program, other than the three above. For example, versions before 2026.05.2 could run a `postfailure` script that was not verified. Use 2026.12.1 or newer, and follow the advisories of the project;
- who opens the sockets. If systemd does, its unit decides about their rights, and what this crate says about modes and groups is not true for them;
- which users and groups the device has, and whether the file with the passwords of the web server can be opened. Before 2026.12, everybody gets in if it cannot;
- who can write to the files that are named. The directory for temporary files comes from the environment (`TMPDIR`). It must belong to SWUpdate alone. In `/tmp`, which is used if nothing better is there, another local user may change files after the signature was checked;
- the content of scripts, hooks, handlers and programs. Each can undo what was judged;
- the boot loader, its attempt counter and a watchdog. `recovery_status` and other variables are not judged.

**All boards and modes of a description are judged.** A device uses one of them. Which one, and whether it is the copy that is not running, depends on how SWUpdate is started.

**Not judged:**

- `max-version`, `no-reinstalling`, `reboot` in `sw-description`, `identify`, `output`, `sw-description-max-size`, sizes and offsets: only their form, or nothing.
- Names inside of `properties`, `identify`, `versions`, `processes`, `logevent` and `logcolors`. More than 16 programs in `processes`, or 16 groups with an unknown name, are not compared; the rest counts as root and as unknown.
- Whether the address in `listening_ports` limits who can reach the web server. Findings are not weaker for an address of the device itself.
- Two entries of `update-types` with the same name. SWUpdate ignores the second one.
- Whether the libraries in `digest-provider`, `hash-provider` and `decrypt-provider` are part of the program. With an unknown name in the last two, SWUpdate does not start. If `digest-provider` does not fit a stated `Rsa`, `Cms` or `Gpg`, your statement decides which keys are needed, and only settings for certificates that a library for RSA or GnuPG ignores are reported.
- A missing token for ThingsBoard, or other settings without which a server does not work.
- Whether two parts share an `ivt`, and whether `size` or `offset` overlap.
- Two modes that share only some of their targets, and more than four different modes in one collection.
- Two names for one device, such as a link in `/dev/disk`.
- Whether one set of images is safe for another reason: a link that always leads to the copy that is not running, or a UBI volume that replaces another one at the end. `SWU-ONE-COPY` appears all the same.
- Which mode a switch belongs to: boot loader variables in one board or in `software` count for all, so `SWU-NO-SWITCH` can be missing for another board.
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
