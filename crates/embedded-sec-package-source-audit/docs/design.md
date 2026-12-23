# Design

## Structure

| Module | Task |
|---|---|
| `input` | formats, files, order, form of a text |
| `text` | lines, words, encodings |
| `names` | names that resemble known ones, yes and no |
| `address` | addresses, exposure, sources compared with each other |
| `place` | places where others can write |
| `command` | programs in hooks |
| `opkg` | options and sources of opkg |
| `apt/conf` | reads `apt.conf`: scopes, lists, directives |
| `apt/settings` | judges its options |
| `apt/entry` | one source of apt, with its options |
| `apt/list`, `apt/stanza` | the two forms of sources |
| `apk` | repositories and configuration of apk |
| `finding` | results |

## Decisions

- **The caller names the format.** Guessing would fail silently: a line of apk is a plain address, and `arch x` is valid for opkg and for apk. Instead, the first line with content is compared with the signs of the other formats, and a contradiction is High.
- **The caller says whether all files were given.** opkg checks nothing by default, so a missing line is the most important finding. It is only certain if no file is missing. A file that could not be judged has the same effect as a missing one.
- **Exposure.** A missing check is as serious as the place the packages come from. This is one value, used for every setting that removes the check, so the severities agree with each other.
- **One finding for one cause.** A setting for all sources is reported where it stands, with the exposure of the worst source. Plain http and the shared keyring are reported once for each file.
- **https without signatures stays High.** The server, everybody who can write to it, and every certificate authority are then trusted fully.
- **http with signatures is Low, not Medium.** It is the usual form of large distributions. What is left is that others see what is fetched, and that they can hold back updates.
- **`AllowInsecureRepositories` alone is Medium.** apt still asks before it installs such a package. With `AllowUnauthenticated` nothing asks.
- **Two variants of opkg.** A commit message of OpenWrt says that `check_signature` is a switch without an argument, and that `0` does not switch it off. The same line means the opposite in Yocto. The other switches are read in the same way, so `force_checksum 0` is as serious as `force_checksum 1` in OpenWrt. If the variant is unknown, the worse one counts.
- **`force_signature` and `no_check_certificate` stay, but not for Yocto.** Messages of commits show that the opkg of OpenWrt has an argument for each: `--no-check-certificate` since 2017, and since 2015 one that switches off the check of signatures, without its name. Options in the file have mostly the same names as arguments. A finding too many is better here than a check that is silently off. The two manuals of the Yocto variant were made complete in 0.4.4 and have neither.
- **An accepted wrong checksum counts like a missing signature** when the certificate of the server is judged, because the signature of the list no longer covers the packages.
- **Settings for one program or host** are judged in a second pass, after the sources, so that they are as serious as the same setting for all.
- **All values of opkg are kept, only the last one of apt.** For apt the manual gives the order. For opkg nothing was found, so a good value does not hide a bad one.
- **A replaced weak setting is Info.** It does no harm now, but it does as soon as the later file is removed.
- **Unclear values are findings of their own** and never count as protection. In capital letters or quotation marks only the weak answer counts, because the manuals do not say whether these matter.
- **Similar names.** apt does not report a misspelt option, so the crate does. Names are compared without case, `-` and `_`, and with one different, missing, additional or exchanged letter.
- **`apt.conf` is read without recursion**, with the parts of the open names in an array of 16. Damaged statements are reported and judged as far as they can be read.
- **Sources are compared by hashes**, so that no text has to be kept. A collision only adds a finding.
- **Hooks are Info.** Debian installs some itself. Only the places of their programs are judged.
- **Branches in development** are found by their usual names. `edge` alone gives nothing.

## Severities, and the same subject in sibling packages

| Subject | Here | Sibling |
|---|---|---|
| program where every user can write | High | udev, systemd: High |
| program below `/home`, `/media`, `/mnt` | Medium | udev: Medium |
| script or program that was not judged | Info | udev, systemd: Info |
| update over http, signed | Low | `SWU-PLAIN-HTTP` Medium. There an image replaces the whole system; http is not its usual form |
| packages or bundles without a signature check | High | `RAUC-KEYRING-MISSING` High |
| secret in a file | Medium | udev, systemd: Medium |
| UTF-16, NUL, size limits | High | High |
| carriage return, broken line | Medium | Medium |

## Taken from sibling packages

The structure of findings, the sorting of files without a heap, and the list of writable places follow `embedded-sec-udev-rules-audit`. The code was written again for this crate.
