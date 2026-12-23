# Report agent-86: names of settings in `swupdate.cfg`

Date: 2026-12-23. Research only. Nothing was compiled, run or tested, no repository script was run, no state-changing
git command was used. Edited in the repository: only this file.

**Purpose.** The table in `crates/embedded-sec-swupdate-config-audit/src/setting.rs` was written without the source of
SWUpdate. This report passes on the missing facts, so that whoever changes the code does not have to open that source.
It contains names, groups, forms and effects in my own words. No comment, example value or code was copied.

**Reading the tables**

- *Form*: text (string in quotes), number (integer), switch (`true`/`false`), list, group.
- *First*: the oldest of the opened releases in which the program reads the name. `<= 2022.12` means that it is in
  2022.12, the oldest one opened; it may be older. Opened: 2022.12, 2023.05, 2023.12, 2024.05, 2024.12, 2025.05,
  2025.12, 2026.05, 2026.05.2, 2026.12, 2026.12.1. The point releases 2023.12.1, 2024.05.2, 2024.12.1 and 2026.05.1
  were not opened. The release notes name almost none of these settings.
- *From*: D = public documentation, E = example configuration, S = source.
- "No matter" = no effect on security that I can see.

## 1. The most important points

1. **`userid` in `globals` is read by no opened release.** The crate takes it as protection for all processes and then
   leaves out `SWU-RUNS-AS-ROOT`. That is a wrong "fine".
2. **`decryption-key` is not a name in the file.** The file needs `decryption-key-file`. `decryption-key` is the option
   of the command line; one page of the documentation names it for the file, too, but no opened release reads it there.
3. **`ca-path` alone is enough.** `public-key-file` and `ca-path` fill the same place, and `ca-path` wins if both are
   there. The crate reports a missing `public-key-file` (High) for a right file that has only `ca-path`.
4. **TLS of the web server cannot be switched on in the file.** The certificate settings only name files. Without the
   option for TLS on the command line, the server speaks plain HTTP. The crate leaves out `SWU-WEB-NO-TLS` as soon as a
   name starts with `ssl`.
5. **`strictssl = false` in `suricatta` or `wfx` turns off the check of the server certificate** for servers written in
   Lua (Mender, wfx, own modules). There, `nocheckcert` in the file has no effect.
6. **The control socket is open to all local users by default.** Since 2026.12, two settings can change this.
7. **A value in the wrong form is ignored with a warning** and the default stays. See section 5.

## 2. Missing names

51 entries: `delta` 2, `download` 2, `globals` 13, `suricatta` 22 (17 of them only for servers written in Lua),
`thingsboard` 3, `webserver` 8, `sw-description` 1. A name in two groups counts twice. Three names of `webserver` are
known in part: `document_root` as another spelling, the two for certificates by their start `ssl`.

### `delta`

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `gatewaytoken` | text | 2026.05 | S | Secret that is valid for all devices of a tenant. Sent when parts are downloaded. |
| `targettoken` | text | 2026.05 | S | Secret of this device. Sent when parts are downloaded. |

### `download`

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `group` | text | 2026.12 | E, S | Name of the group of the process. Used only if `groupid` is missing or 0. An unknown name is ignored without a message, so the group stays as it was. |
| `user` | text | 2026.12 | E, S | Name of the user of the process, as an alternative to `userid`. Used only if `userid` is missing or 0. An unknown name is ignored without a message, so the process stays root. |

### `globals`

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `ctrl-socket-group` | text, name or number of a group | 2026.12 | E, S | Group that owns the control socket. Useful only together with a mode that locks out others. |
| `ctrl-socket-mode` | text with octal digits | 2026.12 | E, S | Rights of the control socket, through which local programs hand over images and commands. Default: everybody may write. A last digit with the write bit weakens. |
| `decrypt-provider` | text | 2025.12 | E, S; D only as an option | Chooses the library for decryption. No matter; an unknown name stops the start. |
| `decryption-key-file` | text, path | 2025.12 | E, S | Names the file with the key for decryption. Same place as `aes-key-file`; this one wins if both are there. Judge like `aes-key-file`. |
| `gen-swversions` | text, path | 2024.05 | E, S | File that the program writes with the versions installed. A path in a directory open to all is a risk. |
| `hash-provider` | text | 2025.12 | E, S; D only as an option | Chooses the library for hashes. No matter; an unknown name stops the start. |
| `mtd-blacklist` | text with numbers and blanks | <= 2022.12 | E, S | Flash partitions that are not searched for UBI. No matter. The comment in the example speaks of a list, but only text is read. |
| `progress-max-clients` | number | 2026.12 | E, S | Limit for connections to the progress socket. Missing or 0: no limit, so a local user can use up file descriptors. Too small a limit can stop updates. |
| `progress-socket-group` | text, name or number of a group | 2026.12 | E, S | Group that owns the progress socket. |
| `progress-socket-mode` | text with octal digits | 2026.12 | E, S | Rights of the progress socket. Default: everybody. Less serious than the control socket, because it gives out information. |
| `reboot` | text, `enabled` or `disabled` | 2025.12 | S; D describes it for `update-types` | Whether a restart follows an update. `disabled` can leave the old software running. |
| `select` | text, set and mode with a comma between | <= 2022.12; the release notes of 2021.04 mention selections in the file | E, S; D only as an option | Fixed choice of the parts of `sw-description`. If it names the copy that is running, an update can overwrite it. A wrong format is ignored with an error message. |
| `sw-description-max-size` | number | 2024.12 | S only | Upper limit for the size of `sw-description`. Missing or 0: no limit from this setting. |

The four socket settings do nothing if systemd opens the sockets; then the unit file decides. Before 2026.12 the
rights of both sockets were fixed, open to everybody. A mode or group that is text but not valid stops the start.

### `suricatta`, read by the program itself (hawkBit)

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `connection-timeout` | number | <= 2022.12 | E, S; D only as an option | Seconds for connecting. No matter. |
| `group` | text | 2026.12 | E, S | As in `download`. |
| `initial-report-resend-period` | number | <= 2022.12 | E, S; D only as an option | Seconds between attempts to report the first state. No matter. |
| `user` | text | 2026.12 | E, S | As in `download`. |
| `usetokentodwl` | switch | <= 2022.12 | E, S; D only as an option | Whether the token is also sent when an image is downloaded. Default: yes. If images lie on another server, that server sees the token; `false` prevents it. |

### `suricatta`, read only by servers written in Lua (Mender, wfx, own modules)

All values of the group go to the module under their own names. These modules use names of the inner options for
connections, with `_` in place of `-`. The documentation lists these options in the interface for Lua modules, but does
not say that they can stand in the file. "Options" in the column *From* means this list.

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `auth` | text | <= 2022.12 | options, S | Secret: user and password for the server. |
| `auth_token` | text | <= 2022.12 | options, S | Secret: a complete header line with a token. |
| `cached_file` | text, path | <= 2022.12 | options, S | File from which a broken download goes on. In a directory open to all, others can put content there; only the signature protects then. |
| `confirm` | text, `ok` or `failed` | 2026.12 | S; Mender only | Fixes the result of the last update. A constant `ok` confirms every new system without a test, so there is no way back. |
| `connection_timeout` | number | <= 2022.12 | options, S | As `connection-timeout`. No matter. |
| `debug` | switch | <= 2022.12 | options, S | Detailed output of the connection. It can contain headers with tokens. |
| `dry_run` | switch | <= 2022.12 | options, S | Images are not really installed. Left on by mistake, the device gets no updates. |
| `iface` | text | <= 2022.12 | options, S | As `interface`. No matter. |
| `low_speed_timeout` | number | <= 2022.12 | options, S | Seconds until a silent connection ends. No matter. |
| `max_download_speed` | text; a number may be needed for wfx, see section 7 | <= 2022.12 | options, S | As `max-download-speed`. No matter. |
| `nocheckanswer` | switch | <= 2022.12 | options, S | Replies are not read or logged. No matter for the origin of the image. |
| `nofollow` | switch | <= 2022.12 | options, S | Redirections are not followed. `true` is the stricter value. |
| `pstate` | number | 2023.12 | S; wfx only | Fixes the state of the last update, with the same risk as `confirm`. |
| `retry_sleep` | number | <= 2022.12 | options, S | As `retrywait`. No matter. |
| `strictssl` | switch | <= 2022.12 | options, S | **`false` turns off the check of the server certificate.** Judge like `nocheckcert = true`. |
| `usessl` | switch | <= 2022.12 | options, S | Only for a checksum of what was loaded. It does **not** turn TLS on or off, although the name sounds like it. |
| `yieldtime` | number | 2025.05 | S; wfx only | Waiting time between steps of a job. No matter. |

The options `content_type`, `format`, `info`, `method` and `request_body` get through in the same way. They are meant
for single requests and have no use in a file; I would leave them unknown.

### `thingsboard` (group exists since 2026.12)

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `connection-timeout` | **text** with a number | 2026.12 | E, S | No matter. The example calls it an integer, but an integer is ignored. |
| `package` | text, `firmware` or `software` | 2026.12 | E, S | Which kind of package is watched. Another value gives an error message, and the rest of the group is not read, also `cafile`, `sslkey` and `nocheckcert`; the defaults stay, so the certificate is checked. |
| `targettoken` | text | 2026.12 | E, S; D only as an option | Secret: access token of the device. It must be there. It is part of the address, so it is also in logs. |

### `webserver`

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `document_root` | text, path | <= 2022.12 | E, S | Directory of the web pages. This is the only right spelling, see section 4. If it is missing, Mongoose serves its working directory. |
| `enable_directory_listing` | switch | <= 2022.12 | E, S | `true` shows the content of directories. Default: off. Mongoose only. |
| `group` | text | 2026.12 | E, S | As in `download`. |
| `listening_ports` | text for Mongoose, number for libwebsockets | <= 2022.12 | E, S | Port; for Mongoose also a whole address. An address of the device itself limits access; a port alone means all interfaces. |
| `run-postupdate` | switch | <= 2022.12 | E, S | Whether the command after the update runs by itself. Default: yes. `false` can leave the old software running. |
| `ssl_certificate` | text, path | <= 2022.12 | E, S | Certificate of the server. It does not turn TLS on. |
| `ssl_certificate_key` | text, path | <= 2022.12 | E, S | Names the file with the private key. It does not turn TLS on. |
| `user` | text | 2026.12 | E, S | As in `download`. |

`gservice` and `update-types`: no missing name found.

### `sw-description`, level of `software`

| Name | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `namespace-for-vars` | text | 2023.12 | S only | The image chooses where SWUpdate keeps its variables, in place of `namespace-vars` of the device. No direct weakness. |

`sw-description` was not the task. I only compared the names that the parser reads with the table; this is the only
difference in the names that I found. The properties of single handlers were not compared.

## 3. Missing groups

The crate reports these as `SWU-SECTION-UNKNOWN`.

| Group | Form | First | From | Meaning for security |
|---|---|---|---|---|
| `custom-http-headers` | list of groups with `name` and `value`, both text | <= 2022.12 for hawkBit, 2025.05 for Lua modules | S; D only as an option | Headers for each request. A value can be a secret, for example a header for a login. |
| `hawkbit` | group | <= 2022.12 | S only | Same names as `suricatta` for hawkBit, without `enable`, `server`, `user`, `userid`, `group`, `groupid`, `selinux-context`. It is read after `suricatta`, and its values win. |
| `wfx` | group | 2025.05 | S only | Same names as `suricatta` for Lua modules. It is read after `suricatta`, its values win, and every Lua module gets it, not only wfx. |
| name of an entry in `processes` | group | <= 2022.12 | S only | Holds `userid` and `groupid`, since 2026.12 also `user` and `group`. Without it, the program runs with the rights of SWUpdate, usually root. |

About `hawkbit`: since 2024.12, a second group without `nocheckcert` sets the check of the certificate back to "on",
even if `suricatta` turned it off. The last group that is read decides.

Entries of `processes` have `name` and `exec`, both text; an entry without one of them is skipped. Entries of
`logevent` have `event` and `format`, both text.

## 4. Names that the crate knows, but in the wrong place or spelling

No name of the table was found nowhere at all. These were not found **as settings that the program reads there**:

| Name | Group in the crate | Fact |
|---|---|---|
| `api` | `webserver` | In the example of every opened release, but no opened release reads it. No effect. |
| `decryption-key` | `globals` | Option only, see section 1. In the file it has no effect: an encrypted image cannot be read. Replace it with `decryption-key-file`. |
| `document-root` | `webserver` | Option only. The file needs `document_root`. The crate has it the other way round and accepts both. |
| `groupid`, `userid` | `globals` | Not read in any opened release. |
| `groupid`, `userid` | `delta` | Not read. The process that loads the parts takes `userid`, `groupid`, `user`, `group` and `selinux-context` from **`download`**, also if nothing else of `download` is used. This answers point 2 under "Open" in reviewer-80. A file with `delta` but without a user in `download` runs this process with the rights of SWUpdate. |
| `loglevel` | `download`, `suricatta`, `webserver` | Read only in `globals`. The example shows it in `suricatta`, too, where it has no effect. |
| `namespace` | all lists of parts | Read only in `bootenv` (and its old name `uboot`), and in `suricatta` for Mender. |
| `port` | `webserver` | Option only. The file needs `listening_ports`. |
| `retries` | `delta`, `gservice`, `thingsboard` | Not read. The name there is `retry`. In `suricatta`, only Lua modules read `retries`. In `download`, both work, and `retry` wins. |
| `url` | `delta` | Not read. The address comes from `sw-description`. |

For servers written in Lua, these names in `suricatta` have no effect: `api_key`, `api_key_header`,
`connection-timeout`, `interface`, `max-download-speed`, `nocheckcert`, `retry`, `retrywait`. The documentation says
for Mender that the settings for connections apply as for the others; this is only true for names that are the same in
both lists: `cafile`, `ciphers`, `proxy`, `retries`, `sslcert`, `sslkey`, `sslkeypassword`, `tls_group`.

First releases that the table does not have yet (now `None`):

| Name | First |
|---|---|
| `api_key`, `api_key_header` | 2025.05 |
| `delta` (group) | 2023.12 |
| `digest-provider` | 2025.12 |
| `fwenv-config-location`, `gpg-home-dir`, `gpgme-protocol`, `namespace-vars` | 2023.12 |
| `nocheckcert` in the file | 2024.12. The example shows it since 2022.12 at the latest, but it was only an option before. |
| `reboot` in `update-types` | 2025.12 |
| `server` | 2023.05 |
| `sslkeypassword` | 2024.12 |
| `thingsboard` (group), and the names that only Mender uses | 2026.12 |
| in `download`: names for connections apart from `authentication`, `retries`, `timeout`, `url` | 2024.05; `retrywait` 2023.05 |

## 5. Values in another form

**General rule.** For most settings a value of the wrong type gives a warning and is ignored; the default stays. An
integer is not taken as a switch. Consequences that matter:

| Written | Effect |
|---|---|
| `userid` as text | ignored, the process keeps the rights of SWUpdate |
| a socket mode as a number | ignored, the socket stays open to everybody |
| `crl-check-all` or `update-type-required` as a number | ignored, the protection is off |
| `nocheckcert` as a number | ignored, the certificate is still checked |

Exceptions: `selinux-context` that is not text stops the start. wfx stops if a value for an option of a connection has
another type than its default.

Different from the crate:

| Name | Crate | SWUpdate |
|---|---|---|
| `abort_check_interval`, `inventory_interval`, and `polldelay` for Mender | number | number, or text with a number |
| `id` | any | text for hawkBit and wfx; a number is not accepted. Mender takes both. |
| `reboot` in `update-types` | any | text only. A switch is ignored there. In `sw-description`, text and switch are both right. |
| `retrywait` | number | **text** with a number, in every group. The example and the documentation show an integer, which is ignored, so the default waiting time stays. Only `download` read a number, in 2023.05 and 2023.12. The crate gives a finding for the form that works and none for the one that does not. It should accept both; a hint of low severity would be right for a number. |
| `verbose` | switch | switch; 2024.05 reads it as a number, so there a switch has no effect. |

**`loglevel`.** The numbers mean: 0 nothing, 1 errors, 2 warnings, 3 information, 4 trace, 5 debug. Addresses are
logged from **4** on, and with ThingsBoard the token is part of the address. From 5 on, the connections also give
detailed output that can contain headers. The crate starts at 5. **`verbose = true`** sets the highest level and
replaces `loglevel`; the crate does not judge it.

**Length.** Texts that are too long are cut with a warning. In the groups for connections and for Mongoose, 127
characters are kept (`download`: 255 for `authentication` and `url`; `thingsboard`: 255 for its own names). In
`globals`, common sizes are 255. An address or token that is cut does not work or means something else.

## 6. Behaviour that changes the judgement of known settings

- **Only one of `global-auth-file` and `auth-domain`** (open in agent-79): before 2026.12, everybody gets in without a
  password. The same happens there if the password file cannot be opened. Since 2026.12, everybody is refused in both
  cases. So High is right for older and unknown versions; since 2026.12 it is a failure, not a weakness.
- **There are two web servers since 2026.12.** The one built on libwebsockets reads only `document_root`,
  `listening_ports`, `run-postupdate`, `ssl_certificate`, `ssl_certificate_key` and `timeout`. It has no login and no
  check of the origin, so `global-auth-file`, `auth-domain` and `allowed-origin` do nothing there. The file does not
  show which one was built in. The README should say so.
- **`cert-purpose`** with an unknown value stops the start.
- **`digest-provider`** also decides which key is needed: with GnuPG chosen, `gpg-home-dir` and `gpgme-protocol`;
  with any other, `public-key-file` or `ca-path`. GnuPG settings alone do not choose GnuPG if several are built in.
- **`globals` must be there.** Without this group, the program stops with an error.
- **Two entries of `update-types` with the same name:** the second one is ignored with a warning.

Suggested changes, in this order: remove `userid` and `groupid` from `globals` and `delta`, and judge the user of
`delta` by `download`; accept `ca-path` in place of `public-key-file`; rename `decryption-key`; do not take certificate
settings as proof of TLS; judge `strictssl`; add `user` and `group` (as a protection of its own, with the remark about
unknown names); judge the control socket; treat `targettoken` in `thingsboard` and `delta`, `gatewaytoken` in `delta`,
`auth`, `auth_token` and the values of `custom-http-headers` as secrets; then the names without effect on security.

## 7. Not found out

- When names marked `<= 2022.12` appeared, and whether a name marked with a release came with a point release before it.
- For `max_download_speed` in the file with wfx: the check of types seems to want a number, the later use a text.
- How older releases than 2022.12 behave.
- Settings of own Lua modules and of changed versions of SWUpdate (integrators). An unknown name in `suricatta` can be
  right for such a module.
- Everything here comes from reading. No SWUpdate was built or run.

## 8. Sources and licences, for the notices

**Public documentation, read first:** https://sbabic.github.io/swupdate/, version 2026.12.1: command line, suricatta,
`sw-description`, signed images, symmetric and asymmetric encryption, delta update, boot loader interface, best
practice, mongoose. Release notes 2016.07 to 2026.12.1, from the copy that agent-79 had saved. The headers of two source
files of this documentation (`doc/source/swupdate.rst`, `suricatta.rst`, release 2026.12.1) say GPL-2.0-only. The
notices of the crate say that this licence was not looked up.

**Example configuration:** `examples/configuration/swupdate.cfg`, read completely in 2026.12.1; in the ten other
releases only searched for names. **Its header says CC0-1.0 in all of them, not GPL.** Nothing was copied from it
anyway.

**Source code of SWUpdate**, from the archives of the tags on https://github.com/sbabic/swupdate. The project is
GPL-2.0-only; the headers of `suricatta/server_wfx.lua` and `suricatta/suricatta.lua` say GPL-2.0-or-later. The header
of each other file was not checked one by one. Purpose in all cases: name, form, group and effect of settings.

| Files (2026.12.1) | Read for |
|---|---|
| `core/swupdate.c` | `globals`, `update-types`, `processes`, start of the processes and their users |
| `corelib/swupdate_settings.c`, `corelib/parsing_library_libconfig.c`, `core/parsing_library.c`, `include/parselib.h` | how values are read, wrong types, users |
| `corelib/server_utils.c`, `corelib/downloader.c`, `corelib/channel_curl.c`, `include/channel_curl.h`, `handlers/delta_downloader.c` | connections, `download`, `delta` |
| `mongoose/mongoose_interface.c`, `lws/lws_interface.c` | `webserver`, login, TLS |
| `suricatta/suricatta.c`, `server_hawkbit.c`, `server_general.c`, `server_thingsboard.c`, `server_lua.c`, `server_mender.lua`, `server_wfx.lua`, `suricatta.lua` | `suricatta`, `hawkbit`, `wfx`, `gservice`, `thingsboard` |
| `parser/parser.c` | names in `sw-description` |
| `core/network_utils.c`, `core/pctl.c`, `core/stream_interface.c`, `core/crypto.c`, `include/util.h`, `include/globals.h` | sockets, change of the user, size limit, providers, log levels, lengths |

In the ten other releases, the same files were searched for the names of settings, and `suricatta/common.c` in 2022.12
and 2023.05; a few lines around the matches were read in `mongoose_interface.c` (login) and `include/util.h`. Searches
over the whole tree also showed single lines of other files (`core/network_thread.c`, `core/progress_thread.c`,
`core/installer.c`, `handlers/`, `crypto/`, `test/`).

**Method.** Requests used the client name `crate-research/1.0` and contained nothing about this project. The archives,
the documentation and two small search scripts of my own are in the scratch folder `agent-86`; nothing of them is in the
repository. Whoever changes the crate should work from this report and not open that folder.
