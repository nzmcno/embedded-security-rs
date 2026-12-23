# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of SWUpdate's `swupdate.cfg` and of a `sw-description` in libconfig or JSON, following the documentation of 2026.12.1: signatures, hashes, older images, revocation, servers, web server, handlers, scripts, encryption, hardware, fallback, secrets in the text; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review (reviewer-80): `SWU-SIGNER-NAME-BYPASS` is High and covers GHSA-68fx-rv4m-vh4r; new `SWU-SETTING-UNUSED`; hooks are reported in every list; `gptpart` needs a file and changes no layout; `uniqueuuid` changes none either; a later empty value replaces an earlier one; a bracket after `@include` is not lost; files in a list next to a link need a hash; `/var/run` counts as `/run`; stricter loopback addresses; `;` separates ciphers; `digest-provider` is known; names in quotes are not compared in libconfig. README: `trustlist.txt` with GnuPG and CMS, and `forced-signer-name` only with 2026.05.2 or newer.
- Names, places, forms and first versions of `swupdate.cfg` after `reports/agent-86.md` (agent-89, after the first review):
  - Protections that were believed and do not work: `userid` and `groupid` in `globals` and `delta` no longer count, the process for `delta` is judged by `download`, certificates no longer count as TLS of the web server. `Setup::with_web_tls` states TLS.
  - `ca-path` alone is enough as a key and wins over `public-key-file`.
  - Names in a place where SWUpdate does not read them: `SWU-SETTING-NO-EFFECT`. Others that lose or are cut: `SWU-SETTING-OVERRIDDEN`, `SWU-VALUE-TOO-LONG`, `SWU-GROUPS-OVERLAP`. `SWU-GLOBALS-MISSING`.
  - Users and sockets: `user`, `group`, groups for programs, modes of the sockets. `SWU-CONTROL-SOCKET-OPEN`, `SWU-PROGRESS-SOCKET-OPEN`, `SWU-SOCKET-GROUP`, `SWU-PROGRESS-LIMIT`, `SWU-ROOT-GROUP`, `SWU-USER-BY-NAME`, `SWU-PROCESS-AS-ROOT`.
  - Servers: names of modules written in Lua, groups `hawkbit`, `wfx` and `custom-http-headers`, `Setup::with_server` and `UpdateServer`. `strictssl = false` gives `SWU-CERT-NOT-CHECKED`. `SWU-HTTP-HEADERS`, `SWU-TOKEN-WITH-DOWNLOAD`, `SWU-RESULT-FIXED`, `SWU-DRY-RUN`. More tokens in `SWU-SECRET-IN-TEXT` and `SWU-SHARED-TOKEN`.
  - Web server: `SWU-WEB-SERVER-KIND`, `SWU-WEB-TLS-FILES`, `SWU-WEB-NO-ROOT`, `SWU-WEB-LISTING`; `SWU-WEB-AUTH-INCOMPLETE` depends on the version.
  - Others: `SWU-SELECTION-FIXED`, `SWU-RESTART-OFF`, `cached_file` and `gen-swversions` in temporary places, `SWU-TRACE-LOG` from 4 on and for `verbose` and `debug`, High for an unknown `cert-purpose`.
  - A value of the wrong type counts as missing, since SWUpdate ignores it.
  - Removed: `SWU-WEB-TLS-UNCHECKED`. Changed: `FindingKind::CertificateNotChecked` and `FindingKind::TraceLog` name the setting.
  - Many texts have more findings than before, above all `SWU-CONTROL-SOCKET-OPEN` for each configuration without modes for the sockets.
- Independent static review of these changes (reviewer-87): `SWU-SOCKET-GROUP` also for a process without a group next to a socket with one, and for a socket with the group `root`; open sockets and processes of root are reported for values that are not clear if no version is stated; `SWU-SETTING-UNUSED` also if `digest-provider` names a library without certificates; an unknown `cert-purpose` is High for every kind of signature. README: more changes that can stop updates, above all `usetokentodwl = false` and `update-type-required`.
