# embedded-sec-package-source-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks from where your own embedded Linux device gets its packages, and whether it checks them. Give it the text of the files of opkg (OpenWrt, Yocto), apt (Debian, Ubuntu, Yocto) or apk (Alpine, OpenWrt since 25.12). It reports signature checks that are off, for all sources or for one, and settings that weaken them. Every finding has a stable code, a severity, the file and the line. It opens no files and connects to nothing.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

Facts are from manuals, change logs and commit messages. No source code of apt, opkg or apk-tools was opened. What is not documented is marked as such below.

## What to know

- **A signature proves the package, https only the server.** With checked signatures, plain http lets others see what is fetched and hold back updates, but not change a package. Without them, everybody who can write to the server can run programs as root on the device, also with https.
- **A signed list protects the packages too**, because it holds their checksums. That needs `force_checksum` to be off.
- **opkg checks nothing by default.** `check_signature` has to be switched on, in OpenWrt and in Yocto.
- **The two variants of opkg read switches differently.** In OpenWrt a switch counts if it is present: `option check_signature 0` leaves the check on, and `option force_checksum 0` switches the checksum off, so it is judged like `option force_checksum`. Remove the line instead. In Yocto the value counts: write `1`.
- **apt ignores options it does not know, without a message.** `signedby=` instead of `signed-by=` does nothing: every key of the shared keyring may sign the source then.
- **`trusted=yes` switches off the check for one source.** A key is a better answer: `signed-by=/etc/apt/keyrings/own.gpg`.
- **`/etc/apt/apt.conf` is read after the files in `apt.conf.d`**, so it wins. A setting below `Binary::apt::` counts for `apt` whatever the others say.
- **apk always checks signatures, unless `allow-untrusted` is set.** Since apk-tools 3 this can stand in `/etc/apk/config`, and then it counts for every call.

## Repair

| Instead of | Write |
|---|---|
| opkg without a check, OpenWrt | put the key of every feed into `/etc/opkg/keys` with `opkg-key add FILE`, then `option check_signature` |
| opkg without a check, Yocto | in the build `INHERIT += "sign_package_feed"`, `PACKAGE_FEED_GPG_NAME` and `PACKAGE_FEED_GPG_PASSPHRASE_FILE`. On the device install the key with `opkg-key add FILE`, then `option check_signature 1` and `option signature_type gpg-asc` (with `PACKAGE_FEED_GPG_SIGNATURE_TYPE = "BIN"`: `gpg`). opkg has to be built with GPG |
| `[trusted=yes]`, apt | sign the repository, install its key, `[signed-by=/etc/apt/keyrings/own.gpg]`. The key file has to be readable for everybody, because apt reads it as the user `_apt` |
| `AllowUnauthenticated`, `AllowInsecureRepositories` | remove them, after every source has a key |
| `allow-untrusted`, apk | sign the index and the packages, put the public key into `/etc/apk/keys`, then remove the line. For packages of apk 2 the name of the file has to be that of the key |
| `Verify-Peer "false"` | `Acquire::https::CAInfo` with the certificate of your own authority |
| `ssl_dont_verify_peer`, opkg of Yocto with curl | `option ssl_ca_file` with that certificate |
| `no-check-certificate` of apk | that certificate in `/etc/apk/ca.pem`. This file is then used instead of the store of the system, so it needs the authorities of all your servers |
| a password in an address | apt: `/etc/apt/auth.conf.d/own.conf`, readable only for root. For plain http the entry needs the scheme, `machine http://example.org`, but then the password is sent without encryption |

**Order matters.** Install the key and the signed lists first, switch the check on afterwards. In the other order updates stop. Change one thing at a time, on a device that you can reach in another way, and try an update after each step.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_package_source_audit::{
    audit, ConfigFile, Coverage, FindingKind, Findings, Format, OpkgVariant, Setup,
};

let files = [
    ConfigFile::new(Format::OpkgConf, "/etc/opkg.conf", b"dest root /\n"),
    ConfigFile::new(
        Format::OpkgConf,
        "/etc/opkg/feeds.conf",
        b"src/gz own https://example.org/packages\n",
    ),
];
let setup = Setup::new(Coverage::AllFiles, OpkgVariant::OpenWrt);
let findings: Findings<64> = audit(&files, setup);
assert_eq!(findings.contains(FindingKind::NoSignatureCheck), Some(true));
```

`examples/audit_sources.rs` has a longer version. Its output, worked out by hand:

```text
[low] PKG-PLAIN-TRANSPORT: file 0, line 1: fetched without encryption
[high] PKG-SOURCE-TRUSTED: file 0, line 2: source is trusted without a check
[high] PKG-CERTIFICATE: file 1, line 1: the certificate of the server is not checked
review before use
```

## API

- `audit::<N>(files, setup)` judges all files together and stores up to `N` findings.
- `ConfigFile::new(format, name, text)`: the caller names the `Format`. The crate does not guess it, but reports a text that begins like another one. `name` is best the whole path; it decides the order of the files and whether they are read. An empty name is not checked.
- `Setup::new(coverage, opkg)`: say `Coverage::AllFiles` only if you gave every file of each package manager in the slice. Defaults and missing sources are judged as certain only then. With `OpkgVariant::Unknown` each switch is judged as in the worse variant.
- `Finding`: `severity`, `kind`, `place` (`file` is the position in your slice), `related` (another place that belongs to it).
- `Findings::highest_severity` includes dropped findings. `contains` returns `None` if the kind is not stored but may be among the dropped ones.

Findings, `Debug` and `Display` contain no text from the input, also not from file names.

## Findings

The severities are this crate's own. High: others can put a package on the device without a signature, or a text was not judged. Medium: clearly weaker than necessary, or not effective as written. Low: a little weaker, check that it is intended. Info: worth knowing.

**Exposure.** How serious a missing check is depends on the source: High from the network or an unknown list of mirrors; for a local directory Low, on media or below `/home` Medium, where every user can write High; discs Medium. A setting for all sources gets the exposure of the worst one. Without any source it is High, or Low if all files were given. Other settings of apt that weaken the check are at most as serious as the exposure.

### Signatures

| Code | Severity | When |
|---|---|---|
| `PKG-NO-SIGNATURE-CHECK` | exposure | opkg: the check of lists is off or missing. apk: `allow-untrusted` |
| `PKG-SIGNATURE-NOT-SEEN` | Medium, at most the exposure | opkg: no check in the files, and not all files were given |
| `PKG-LIST-NOT-CHECKED` | Medium; Low if not all files were given | opkg of Yocto: only `check_pkg_signature` is on |
| `PKG-SOURCE-TRUSTED` | exposure. opkg: at most Medium with `check_pkg_signature`, Low if the check is off for all sources anyway | `trusted=yes` and the like, `src/gz/trusted` |
| `PKG-UNAUTHENTICATED` | exposure | apt: `APT::Get::AllowUnauthenticated`, `APT::Get::Force-Yes`, `Aptitude::CmdLine::Ignore-Trust-Violations`, the arguments `--allow-unauthenticated` and `--force-yes` in `DSelect::Options` and `UpdateOptions` |
| `PKG-INSECURE-ALLOWED` | Medium, since apt still asks; High together with the one above. opkg: High | apt: `AllowInsecureRepositories`, `allow-insecure`. opkg, except that of Yocto: `force_signature` |
| `PKG-WEAK-ALLOWED`, `PKG-DOWNGRADE-ALLOWED` | Medium | apt: `AllowWeakRepositories`, `AllowDowngradeToInsecureRepositories` and the options of a source |
| `PKG-WEAK-HASH` | Medium | apt: `Acquire::ForceHash` with MD5 or SHA-1, `APT::Hashes::...::Untrusted "no"` for them |
| `PKG-CHECKSUM-IGNORED` | High | opkg: `force_checksum` |
| `PKG-VERIFIER-CHANGED` | Medium; Low for `Assert-Pubkey-Algo` | apt: `Acquire::gpgv::Options`, `APT::Key::gpgvcommand`, `Dir::Bin::gpg` and similar, `Dir::Bin::Methods`, `APT::Key::Assert-Pubkey-Algo`. opkg: an unknown option with `verif` in its name |
| `PKG-SIGNATURE-TYPE` | Medium | opkg: `signature_type openssl`, removed after 0.4.5 |
| `PKG-ANY-TRUST-LEVEL` | Low | opkg: `gpg_trust_level TrustAny` |
| `PKG-DISC-TRUSTED` | Low; Medium if a source is a disc | apt: `APT::Authentication::TrustCDROM` |
| `PKG-PACKAGE-SIGNATURE` | Low; Info for `--no-debsig`, which is usual | apt: `--force-bad-verify` in `DPkg::Options` |
| `PKG-SHARED-KEYRING` | Info, once for each file | apt: no `signed-by` |
| `PKG-FINGERPRINT` | Low | apt: `signed-by` with a fingerprint; the manual of apt 3.3.9 names only paths and keys |
| `PKG-CONTRADICTION` | Medium | the same source with and without a check. For apt, address and suite have to be the same |
| `PKG-EXPIRY` | Low | apt: `Check-Valid-Until` or `Check-Date` is off |

### Transport and sources

| Code | Severity | When |
|---|---|---|
| `PKG-PLAIN-TRANSPORT` | Low, once for each file | http, ftp, rsh. Not for `.onion` |
| `PKG-CERTIFICATE` | Low; exposure if signatures or, for opkg, checksums are not checked either | `Verify-Peer`, `Verify-Host`, `ssl_dont_verify_peer`, `no_check_certificate` (not for Yocto), `no-check-certificate`, `check-certificate=no` |
| `PKG-CREDENTIALS` | Medium; Low for a name without a password, which can be a token; High for a private key | in addresses and proxies, `http_auth`, `proxy_passwd`, `ssl_key_passwd` |
| `PKG-MIRROR-LIST`, `PKG-LOCAL-SOURCE` | Info | `mirror:`, `mirror+...`; `file:`, `copy:`, `cdrom:`, a path |
| `PKG-SOURCE-DISABLED` | Info | `Enabled: no`. Not judged, apart from passwords |
| `PKG-TAGGED-SOURCE` | Info | apk: `@tag` |
| `PKG-MIXED-BRANCHES` | Low | apk: `edge` or `snapshots` next to a stable branch, both without a tag |
| `PKG-RELEASE-CHANGE` | Low | apt: `AllowReleaseInfoChange` |
| `PKG-ANY-ORIGIN` | Low | `Unattended-Upgrade` with `origin=*` or `*:*` |
| `PKG-NO-SOURCE` | Low | all files were given and none has a source in use |

### Places and programs

| Code | Severity | When |
|---|---|---|
| `PKG-WRITABLE-PLACE` | High for keys, programs, sources and settings; Medium for certificates and for `Dir::State` and `Dir::Cache`; Low for `dest`, `lists_dir`, caches and similar, where `/tmp` is usual | below `/tmp`, `/var/tmp`, `/usr/tmp`, `/dev/shm`, `/dev/mqueue`, `/run/lock`, `/run/shm`, `/var/lock` |
| `PKG-USER-PLACE` | one step less | below `/home`, `/media`, `/mnt`, `/run/user`, `/run/media` |
| `PKG-HOOK` | Info | `DPkg::Pre-Invoke`, `Post-Invoke`, `Pre-Install-Pkgs`, the hooks of `APT::Update`, `Proxy-Auto-Detect`, `uvol-manager`. **What the program does was not checked** |
| `PKG-FORCE` | Info or Low; Medium for `--force-all` | other `force` options. `--force-confold` and similar are usual and give nothing |
| `PKG-DOWNLOAD-AS-ROOT` | Low | `APT::Sandbox::User "root"` |
| `PKG-PLACES-CHANGED` | Low | `RootDir`, `Dir`, `Dir::Etc`, `keys-dir`, `repositories-file`, `repository-config`, `root` |

### Text that may not do what it seems to do

| Code | Severity | When |
|---|---|---|
| `PKG-LINE-BROKEN` | Medium | a line, stanza or statement that cannot be read, or lacks a part |
| `PKG-VALUE-UNCLEAR` | Medium; High for a value such as `yes` for `check_signature`; Low for `Enabled` | not a documented value, the value `no` for `allow-untrusted`, an unknown scheme, or a key in the text without content or end. It does not count as protection |
| `PKG-OPTION-MISSPELT` | Medium; Low in `apt.conf` | resembles an option that is judged |
| `PKG-OPTION-UNKNOWN` | Low | not in the manual. Not reported for `apt.conf`, which has hundreds |
| `PKG-SWITCH-VALUE` | Low if it leaves a protection on, at most Medium if it lowers one | opkg, except that of Yocto: a switch with a value that has no effect, such as `0`. What the switch does is reported as well |
| `PKG-SETTING-REPLACED` | Info | `apt.conf`: a weak setting that a later one replaces or clears |
| `PKG-INCLUDE` | Medium | `#include`; the other file is not known |

### Files and limits

| Code | Severity | When |
|---|---|---|
| `PKG-NO-FILES`, `PKG-TOO-MANY-FILES` | High | none, or more than 128; nothing was judged |
| `PKG-FILE-TOO-LARGE` | High | more than 256 KiB; not judged |
| `PKG-WRONG-FORMAT` | High | the first line or the name belongs to another format; not judged |
| `PKG-UTF16` | High | not judged |
| `PKG-NUL` | High | what follows was judged as a new line |
| `PKG-LIMIT` | High | `apt.conf`: a name with more than 16 parts, or more than 16 open scopes; the option or the rest was not judged |
| `PKG-CR` | Medium | the first carriage return |
| `PKG-MISLEADING-CHAR` | Medium; Low in comments | control, invisible or text direction characters, unusual blanks, a byte order mark, or no valid UTF-8 |
| `PKG-TOO-MANY-SOURCES` | Info | more than 64 to compare, or 16 addresses or suites in a stanza. They were judged one by one |
| `PKG-FILE-NOT-READ` | Info | the package manager does not read a file of this name; not judged |
| `PKG-FILE-REPLACED` | Info | apk: a file in `/etc/apk` replaces the one in `/lib/apk`; not judged |
| `PKG-FILE-REPEATED` | Low | the same name twice; both were judged |
| `PKG-NOT-ALL-FILES` | Info | `Coverage::Partial` |

Typical files, from `tests/typical.rs`:

| Files | Findings |
|---|---|
| Debian with `sources.list` and options | 1 Low, 2 Info |
| Debian with a `.sources` file | 1 Low |
| OpenWrt with opkg | 1 Low |
| OpenWrt with apk | none |
| Yocto with signed feeds | 1 Low |
| Alpine | 1 Low |
| Own server, made to work quickly | 4 High, 1 Medium, 1 Low, 1 Info |

## Resource use (estimates, not measurements)

About 4 KB of stack besides the result. About 40 bytes per finding. About 30 KB of code and tables in flash on a 32-bit target. No heap, no recursion. Work grows with the length of the texts; for sorting, with the square of the number of files.

## Limitations

**It judges the text, not the device.** Not visible to it:

- Which keys are installed, whom they belong to and who can write to them.
- Whether a release still gets updates, and whether a server exists.
- Arguments on the command line, environment variables such as `APT_CONFIG` and `APK_CONFIG`, and options that the build set.
- `apt_preferences`, `auth.conf`, `dpkg.cfg`, `/etc/apk/world` and the commit hooks of apk.
- The version. An old `apt-get` (Debian 9 and before) only warns about unsigned sources. apk-tools 2 does not read `/etc/apk/config`.

**Not documented, so assumed:**

- apt: which words mean yes and no, and whether case and quotation marks in a source count. `Yes` and `"yes"` count where they lower a protection, but not where they would keep one. So `"False"` and `Enabled: No` give `PKG-VALUE-UNCLEAR`, although apt probably understands them. Write them in lower case.
- opkg: which of two equal options counts, and the order of files. Every one is judged.
- opkg of OpenWrt: `[trusted=yes]` is only documented for Yocto. `src/gz/trusted` was proposed in 2020, but no commit up to the end of 2025 adds it. Both are judged as if they worked.
- opkg of OpenWrt: messages of commits describe arguments that switch off the check of signatures (2015) and of certificates (`--no-check-certificate`, 2017). Whether `force_signature` and `no_check_certificate` work in the file is not documented. They are judged as if they did. For Yocto they are unknown options, because its manuals have neither.
- opkg of OpenWrt can take another script for the check (2020). The message of the commit does not name the option, so every unknown option with `verif` in its name is reported.
- apk: what `allow-untrusted` does with a value. Only `no` is taken as a try to switch it off.
- That `#` and `//` begin a comment also behind a statement in `apt.conf`.
- What the programs do with NUL bytes, carriage returns and byte order marks.

**It can report too much:**

- Hooks, proxies, places and origins in `apt.conf` are judged where they stand, also if `#clear` or a later value removes them. So are settings below `Binary::` and for one host.
- A place below `/tmp` counts as writable for every user, although your device may have no other users.
- Identifiers of download targets as option names, such as `Contents-deb=no`, are unknown options.

**It can miss:**

- A password behind `?` in an address, or a token in its path. In a `*.list` file, everything behind `#`.
- opkg has no date after which a list is refused. There is no finding for this.
- In an apk file, variables such as `${mirror}` are not replaced. A line that begins with one counts as a source from the network.
- What a hook does, and programs behind quotes within a word, redirections, variables, or programs that start others and are not known here, such as `flock` or `chroot`.
- Paths in `Acquire::gpgv::Options`, and whether a value of `Assert-Pubkey-Algo` is weaker than usual.
- Lists in the text, such as `#clear` for a hook that you need.
- A weak switch whose name you wrote in another scope of `apt.conf`: it gives only `PKG-OPTION-MISSPELT`.
- A wrong format, if the first line does not show it. The lines then give `PKG-LINE-BROKEN` or unknown options.

An empty result does not mean that packages are safe.

## Reused crates vs. new code

No runtime dependencies. `apt-sources` and `oma-apt-sources-lists` read sources of apt, but need `std` and do not judge. `reforge-lintian-apt` and `reforge-apt-signed-by` check single points and are GPL. Nothing was found for opkg or apk. See `../../specifications/package-source-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with Debian, OpenWrt, the Yocto Project or Alpine Linux.
