# Report reviewer-79: lighttpd-config-audit

Date: 2026-12-23. Independent static review of `crates/embedded-sec-lighttpd-config-audit` and `specifications/lighttpd-config-audit.md`, written by agent-75. Nothing was compiled, run or tested. No state-changing git commands. Files of the repository were changed with the edit and write tools only.

**Method.** Reading, against the source and `NEWS` of lighttpd 1.4.85, downloaded with the client name `crate-research/1.0`. `network.c` and `mod_openssl.c` of 1.4.64, .65, .69 and .70 were read for the change in `ssl.engine`. For the wiki, the copies of agent-75 were used. The expected results of new tests and of those near a change were traced by hand; the others were only read.

## Compile errors

None found in the code of agent-75. One mistake of my own (a method that does not exist) was found on rereading and corrected. This is an estimate from reading.

## Fixed

All places are in the crate. Each row has a test.

| Place | Error | Fix |
|---|---|---|
| `src/tls.rs:223`, `ciphers` | silent: `ssl.cipher-list = "eNULL"`, `aNULL`, `EXP`. The crate and the specification said that lighttpd always takes these out. It does so in `CipherString` only (`mod_openssl.c`) | High in `ssl.cipher-list`; specification corrected |
| `src/condition.rs:86`, `src/config.rs:92` | false protection: a condition after an `else` and again on its own is one block in lighttpd, not used if the first condition holds. The crate made two, and a password rule in the second counted for all requests | one block, which keeps the restriction |
| `src/access.rs:102`, `limits_address` | false protection: `$HTTP["remoteip"] != … { url.access-deny = ("") }` counted although `url.access-allow` from another condition switches it off | does not count then |
| `src/listen.rs:265` | too weak: `LTD-HTTP-REDIRECT` (Info) although `mod_status`, `mod_proxy` and others answer over HTTP if they stand before `mod_redirect` | `LTD-HTTP-PLAIN`; README advice 6 extended |
| `src/listen.rs:126` | silent: `server.bind = "/dev/stdin"` counted as local. It is a socket that another program opened | `LTD-ADDRESS-UNKNOWN` |
| `src/listen.rs:60` and `:117` | `*` with `server.use-ipv6` was read as `::`; `server.port = 0` as port 0 | IPv4; the default port |
| `src/text.rs:255`, `comment` | silent: a NUL byte in a comment. lighttpd reads nothing after it, the crate judged the rest, with its protections | `LTD-NUL-BYTE` |
| `src/condition.rs:271` | `\Q…\E`, `(?#…)` and similar groups could hide a `\|`, so that a condition seemed to be for another path | nothing is assumed then |
| `src/include.rs:119` | `*` and `?` fitted hidden files. lighttpd calls `glob` without `GLOB_PERIOD` | only a written dot fits |
| `src/options.rs`, `KNOWN` | silent: `ssl.session-cache`. It is a key of `server.feature-flags`, not an option | `LTD-OPTION-UNKNOWN` |
| `src/reader.rs:49` | `LTD-FILE-NOT-INCLUDED` was Low, although protections in such a text count in the other findings | Medium; the README says why |

README, specification, changelog, notices and `docs/validation.md` were changed with them.

## Checked without an error

- **Facts:** lowest TLS version (1.4.56, 1.4.77), `ssl.engine` for sockets (1.4.65), removed modules and options (1.4.64, 1.4.68), URL normalisation (1.4.54), `alias.url` (1.4.50), `=^` and `=$` (1.4.65), `else if` (1.4.74), scopes of the `ssl.*` options, order in which modules answer.
- **Names:** all other names in `KNOWN` occur in the source.
- **Merging:** `=`, `:=`, `+=`, order of conditions, `else`, limits and their findings.
- **Bounds:** no recursion, no arithmetic that can overflow, a text that includes itself ends at the limit.
- **Output:** findings hold names from tables, numbers and places, no text of the input.
- **Severities:** agree with the packages for `uhttpd` and snmpd. RC4 and SSL 3 are Critical in tls-policy; the specification explained that already. smb-config-audit has High for a server that listens outside, this crate Low; the specification now says why.
- **Provenance:** the tables of names are in alphabetical order, not in that of lighttpd. No copied sentence or code was seen.
- **Recommended setup:** `examples/lighttpd.conf` has the right order of modules and is covered by `tests/typical.rs`.

## Open

1. `LTD-UPLOAD-RUNS` does not look for programs in other conditions than that of the WebDAV share and those around it. This can be silent.
2. `LTD-DIR-LISTING` is Low in every condition, also in one that always holds or in a socket block.
3. If every client is trusted as a proxy, the scheme may come from the client, too. `LTD-FORWARD-ALL` appears, but conditions on the scheme are still trusted.
4. A socket block with its own `ssl.*` settings and only an outer `ssl.pemfile` can keep lighttpd from starting. No finding says so.
5. With `ssl.acme-tls-1`, a client that offers `acme-tls/1` is not asked for a certificate. The crate still counts client certificates as a guard.
6. Two blocks for one address are judged apart; lighttpd uses the TLS setting of the first.
7. `HIGH` in `ssl.cipher-list` without `!aNULL` gives nothing. What it means depends on the TLS library. The README says so.
8. The address limit is not counted if any `url.access-allow` can apply, also if the refusing block empties it. A finding too many.
9. The sizes for stack and flash in the README are estimates and were not calculated again.

## Tests, counted by `#[test]`, not run

35 unit tests (one new), 48 integration tests (two new), 4 of them property tests; 1 documentation test, 1 fuzz target. Several older tests have new rows.

Compile confidence: about 90 percent, an estimate from reading.
