# Report agent-89: swupdate-config-audit after the facts of agent-86

Date: 2026-12-23. Phase: authoring only. **Nothing was compiled, run or tested.** No repository script and no
state-changing git command was used. Written: `crates/embedded-sec-swupdate-config-audit/`,
`specifications/swupdate-config-audit.md`, this file. The shell was used for reading, for text searches and for small
read-only checks of tables. Files were changed with the write and edit tools only.

**These changes came after the review by reviewer-80. Nobody has reviewed them independently.**

## Sources and licences

- `reports/agent-86.md`, read completely. It holds facts about settings from the GPL-2.0-only source.
- Public documentation of SWUpdate 2026.12.1. By the headers that agent-86 names, it is GPL-2.0-only. Facts only.
- `examples/configuration/swupdate.cfg` from the tag 2026.12.1. Its header says CC0-1.0. Nothing was copied.
- Not opened: the source of SWUpdate, and the scratch folder of agent-86.
- Requests used the client name `crate-research/1.0` and contained nothing about this project.

## The eight points

| Point | Result |
|---|---|
| 1. False protection | `userid`, `groupid` (and `user`, `group`) in `globals` and `delta` count for nothing and give `SWU-SETTING-NO-EFFECT`. The process for `delta` is judged by `download`. Certificates of the web server no longer hide `SWU-WEB-NO-TLS`. An owner who starts the server with the option for TLS states it with `Setup::with_web_tls`; the default is "no TLS". Then only missing files give `SWU-WEB-TLS-FILES` |
| 2. Wrong names | The table has a second list of places for each name: where it does nothing. All names of section 4 of the report are in it. Medium, or Low if nothing gets weaker |
| 3. Keys | `ca-path` alone is enough. With both, `public-key-file` gives `SWU-SETTING-OVERRIDDEN` (Medium). Both missing: still High |
| 4. New dangers | `strictssl = false`, sockets, more tokens, `custom-http-headers`, `confirm`, `pstate`, `dry_run`, `usetokentodwl`, `cached_file`, `gen-swversions`, `select`, directory listing. `sw-description-max-size` is known and has no finding |
| 5. Users | `user` and `group` count with a stated version from 2026.12 on, always with a remark that an unknown name leaves the process root. Groups for programs are matched at the end, in any order. `hawkbit`, `wfx` and `custom-http-headers` are read. Names in `suricatta` and in a later group: `SWU-GROUPS-OVERLAP` |
| 6. Forms | A value of the wrong type counts as missing, so the finding for the missing protection appears as well. `retrywait` as a number is Low. `loglevel` from 4 on, `verbose = true` |
| 7. Versions | First releases as listed, by group where they differ. Half of the password settings: High (Medium if signed) before 2026.12, Medium since. Two web servers: `SWU-WEB-SERVER-KIND` and a README section |
| 8. Other names | All names of the report are in the table (154 rows, before 108). Unknown names in groups for Lua modules stay Medium, because they look the same as a protection with a wrong letter. The README explains it |

## Codes

| Severity | New |
|---|---|
| High | `SWU-GLOBALS-MISSING`, `SWU-DRY-RUN` |
| High, Medium if signed | `SWU-CONTROL-SOCKET-OPEN` |
| Medium | `SWU-SOCKET-GROUP`, `SWU-VALUE-TOO-LONG`, `SWU-RESULT-FIXED`, `SWU-WEB-NO-ROOT` |
| Medium or Low | `SWU-SETTING-NO-EFFECT`, `SWU-SETTING-OVERRIDDEN` |
| Low | `SWU-GROUPS-OVERLAP`, `SWU-PROGRESS-SOCKET-OPEN`, `SWU-ROOT-GROUP`, `SWU-USER-BY-NAME`, `SWU-PROCESS-AS-ROOT`, `SWU-SELECTION-FIXED`, `SWU-RESTART-OFF`, `SWU-WEB-SERVER-KIND`, `SWU-WEB-TLS-FILES`, `SWU-WEB-LISTING`, `SWU-HTTP-HEADERS` |
| Low or Info | `SWU-PROGRESS-LIMIT` |
| Info | `SWU-TOKEN-WITH-DOWNLOAD` |

Changed: `SWU-WEB-AUTH-INCOMPLETE` by version; `SWU-VALUE-UNKNOWN` is High for `cert-purpose`; `SWU-VALUE-INVALID` is
High for `ca-path`, `selinux-context` and a socket mode that is not octal, Low for `retrywait` and
`connection-timeout`; `SWU-TRACE-LOG`, `SWU-SECRET-IN-TEXT`, `SWU-SHARED-TOKEN`, `SWU-CERT-NOT-CHECKED` cover more names.
Without a stated version, `crl-path` no longer hides `SWU-NO-REVOCATION-CHECK`, and `update-type-required` does not count.
Removed: `SWU-WEB-TLS-UNCHECKED`.

API: `Setup::with_server`, `Setup::with_web_tls`, `UpdateServer`. `FindingKind::CertificateNotChecked` and
`FindingKind::TraceLog` now name their setting.

## Advice in the README

Each row was compared with the new facts. New or changed rows warn about these ways to lose updates: socket modes with a
group that does not exist, or that a process or `swupdate-client` is not in; sockets opened by systemd; a limit of
connections that is too small; users that cannot read their keys; `ca-path` winning over `public-key-file`; an unknown
`cert-purpose`; half of the password settings since 2026.12; ports that change when `port` becomes `listening_ports`.

## Tests, counted by `#[test]`, not run

39 unit, 80 integration, 4 property, 1 doc, 1 fuzz target. Before: 34, 59, 4, 1, 1. New file: `tests/rights.rs`. The
base text in `tests/common/mod.rs` now closes both sockets; its line numbers are the same. Expected results were traced
by hand, also those of older tests that use this text. All 106 codes are in the README, and each new one is in a test
(text search).

## Self-review

Found and fixed on the way: an unused function in `src/setting.rs`; `selinux-context` in `globals` was reported as an
unknown name instead of one without effect; the README named only `bootenv`, not its old name `uboot`, for `namespace`.

## Not checked, and open

- No fact was tried on a running SWUpdate. `docs/validation.md` lists the comparisons to make.
- Names of own Lua modules, changed versions of SWUpdate, releases before 2022.12, point releases that agent-86 did not
  open.
- Which values `server` accepts; the crate does not use it. Whether `max_download_speed` for wfx is a number or a text;
  both are accepted. Whether every text in `globals` is cut at 255.
- Names of providers beyond the example file. An unknown one does not decide which key is needed.
- `nocheckcert = true` in `suricatta` is reported although a later `hawkbit` group turns the check on again (since
  2024.12). This is a possible false alarm, on purpose.
- Whether the group of a socket and the group of a process are the same is not compared.
- Stack sizes in the README are estimates from the size of the tables.

Compile confidence: about 80 percent. This is an estimate from reading, not a result. The most likely places for errors
are the macro for settings with its optional second list, and expected strings in the tests.
