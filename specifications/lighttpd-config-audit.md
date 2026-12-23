# Specification: embedded-sec-lighttpd-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-75 |

## Problem

lighttpd serves the web interface of many routers, cameras and other devices. Its
configuration has several traps. A setting whose module is not loaded is ignored
with a warning, so a password rule can protect nothing. A list inside a condition
replaces the outer list instead of adding to it. A socket for HTTPS does not close
the one for HTTP. The owner supplies the text of `lighttpd.conf` and of the included
files, says which addresses lead outside and which version runs, and gets typed
findings with stable codes, severities, a file index and line numbers.

## Non-goals

- Network or file access. Files, certificates and programs that the text names are
  not opened. `include_shell` is not run.
- A complete evaluator for the language. Variables, joined strings and most regular
  expressions are reported as not followed.
- Deciding which requests an arbitrary set of conditions matches.
- Judging the programs behind CGI, FastCGI, SCGI or a proxy.
- Returning names, addresses, paths, realms, passwords or other text of the input.
- Checking whether lighttpd accepts every value.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `lighttpd`, `lighttpd config`, `lighttpd
audit`, `web server config audit`, `nginx config audit`, `http server config lint`;
GitHub repository search `lighttpd config audit`, `lighttpd language:rust`, `lighttpd
config parser`, `lighttpd lint`. Judged by descriptions; nothing was built. Negative
search results are not proof of absence.

| Project | What it does | Missing |
|---|---|---|
| [`immunant/lighttpd-rust`](https://github.com/immunant/lighttpd-rust), BSD-3-Clause | the C program translated to Rust | a whole server, no audit, not a library for a text |
| [`vivyir/lighttpd-cgi-example`](https://github.com/vivyir/lighttpd-cgi-example) | example of a CGI program | unrelated |
| [`dirlisting`](https://crates.io/crates/dirlisting) 0.1.0 | reads directory listings that a server sends | does not read the configuration |

No crate was found that reads or judges `lighttpd.conf`. In this repository,
`http-policy` judges response headers, `tls-policy` observed TLS parameters and
`openwrt-config-audit` the settings of `uhttpd`.

Decision: **CREATE**.

## Sources

lighttpd is under the BSD-3-Clause licence. Its source was read to learn the rules.
No code and no text was copied.

- **[SRC]** <https://github.com/lighttpd/lighttpd1.4>, tag `lighttpd-1.4.85` of
  2026-07-08: `configfile.c`, `configparser.y`, `configfile-glue.c`, `network.c`,
  `server.c`, `plugin.c`, `gw_backend.c` and the modules. Single files of 1.4.45,
  1.4.49, 1.4.50, 1.4.54, 1.4.55, 1.4.56, 1.4.59, 1.4.63, 1.4.64, 1.4.65, 1.4.67,
  1.4.68, 1.4.69, 1.4.70, 1.4.77 and 1.4.84 for comparison, `mod_extforward.c`
  of 1.4.45 and 1.4.46, and `network.c` of 1.4.46.
- **[NEWS]** the `NEWS` file of that tag, and the announcement of
  [1.4.68](https://www.lighttpd.net/2023/1/3/1.4.68/).
- **[WIKI]** <https://redmine.lighttpd.net/projects/lighttpd/wiki>, read on
  2026-12-23: `Docs_Configuration`, `Docs_ConfigurationOptions`, `Docs_SSL`,
  `Docs_ModAuth`, `Docs_ModAccess`, `Docs_ModCGI`, `Docs_ModFastCGI`, `Docs_ModProxy`,
  `Docs_ModWebDAV`, `Docs_ModStatus`, `Docs_ModUserDir`, `Docs_ModSSI`,
  `Docs_ModStaticFile`, `Docs_ModSetEnv`, `Docs_ModRedirect`, `Docs_ModEvasive`,
  `Docs_ModExtForward`, `Docs_ModDirlisting`, the pages on `server.bind`,
  `server.modules`, `server.use-ipv6` and `server.http-parseopts`, and
  `HowToRedirectHttpToHttps`.
- **[CONF]** the configuration files in `doc/config` of the same tag.
- RFC 1918, RFC 6598, RFC 6797 (HSTS), RFC 7616 (digest), RFC 7617 (basic), RFC 8996
  (TLS 1.0 and 1.1 are obsolete).

## How lighttpd reads the text

| Case | Rule | Source | This crate |
|---|---|---|---|
| Blanks | space, tab, and U+00A0 between words | [SRC] | the same |
| Line ends | `\n`, `\r`, `\r\n`. They end nothing inside parentheses | [SRC] | the same |
| Comment | `#` outside a string, to the end of the line or a NUL byte | [SRC] | the same |
| String | `"…"`, may span lines. Only `\"` is an escape | [SRC] | the same |
| String without end | error, lighttpd does not start | [SRC] | finding; the rest of this text is not judged |
| NUL byte | reading ends there | [SRC] | the same, and a finding |
| Byte order mark | not a valid character | [SRC] | finding, then skipped |
| Statement | does not need a line of its own; commas outside parentheses are ignored | [SRC] | the same |
| Name | letters, digits, `.`, `_`, `-`; compared without regard to letter case; without a dot it is a variable `var.name` | [SRC] | the same |
| `=` | twice in the same place is an error | [SRC] | finding, the last one is judged |
| `:=` | replaces, since 1.4.46 | [SRC], [WIKI] | the same |
| `+=` | adds to the value of the same place; if there is none, to **a copy of the outer value as set up to here** | [SRC]; the wiki says that it does not reach across conditions | as in the source |
| Unknown name | warning, ignored | [SRC] | finding |
| Name of a module that is not loaded | the same warning, ignored | [SRC], [WIKI] | finding |
| Switch | `enable`, `enabled`, `true`, `1` or the opposite, any letter case, or a number | [SRC] | the same; anything else: finding |
| Condition | `$HTTP["…"]`, `$REQUEST_HEADER["…"]`, `$SERVER["socket"]` with `==`, `!=`, `=~`, `!~`, and since 1.4.65 `=^`, `=$` | [SRC] | the same |
| Same condition twice in the same place | one block, at the position of the first. If an `else` stands before one of them, it restricts the whole block | [SRC] | the same, if the text is a plain string |
| Several matching conditions | the last one in the text that sets the option wins, with its whole value | [WIKI], [SRC] | each value is judged on its own |
| `else` | opposite of the condition before | [SRC] | the same |
| `include` | name or pattern, relative to the directory of the main file; also inside a condition | [SRC] | the caller names the texts. See below |
| `include_shell` | the output of the program is read as configuration | [SRC] | finding |
| Options for the whole server in a condition | ignored with a warning | [SRC] | finding |
| Options for a socket in another condition than `$SERVER["socket"] ==` | ignored | [SRC] | finding |

### Included files

Each text has a name. An `include` with a plain string or a pattern is matched with
these names: equal, or, for a relative name, equal to the end of the name after a
`/`. `*` and `?` are followed, in the order of the names; as in lighttpd, they do not
fit the dot of a hidden file. A variable in the name
matches any text. A pattern with `[` or `{` is not followed. An include without a
text is a High finding unless the caller states that all files are given. A text that
no include names is judged after the others, with a Medium finding, since its
protections count although lighttpd may not read it.

### Facts that decide the findings

| Topic | Fact | Source |
|---|---|---|
| Modules | `mod_indexfile`, `mod_dirlisting`, `mod_staticfile` load by themselves; `mod_openssl` too if `ssl.engine` is used, which a future release will stop doing. `mod_auth` is added only if a `mod_authn_…` is in the list without it, `mod_vhostdb` likewise, `mod_access` never. `server.compat-module-load` switches all this off | [SRC], [WIKI] |
| Order | `mod_auth`, `mod_access`, `mod_redirect`, `mod_status`, `mod_proxy`, `mod_fastcgi`, `mod_scgi` answer in the order of `server.modules`. One that comes before `mod_auth` is not covered by it if it answers by URL | [SRC], [CONF] |
| Sockets | default is all IPv4 addresses, port 80. `$SERVER["socket"] == "…"` opens **another** socket, the first one stays | [SRC], [WIKI] |
| TLS | `ssl.engine` of the global part holds for sockets since 1.4.65. Up to 1.4.69, such a socket speaks TLS but its handshakes fail, by reading the source | [NEWS], [WIKI], [SRC] |
| Same address twice | the first block opens the socket and sets TLS, before `server.bind`. The conditions of both blocks are met, unless one follows an `else`. 1.4.45 compared the strings only | [SRC] `network.c` |
| Certificate of a block | a socket block with TLS that has other `ssl.*` options than `ssl.engine` needs its own `ssl.pemfile`. Otherwise lighttpd does not start (1.4.50 to 1.4.85, eight releases read). `ssl.use-sslv2` and `ssl.use-sslv3` count up to 1.4.67 | [SRC] `mod_openssl.c` |
| Forwarded scheme | a trusted proxy can set it: `X-Forwarded-Proto` next to a header with addresses, `proto` in `Forwarded`, and TLS in version 2 of the PROXY protocol. If `extforward.forwarder` trusts everybody, the client chooses it | [SRC] `mod_extforward.c` |
| `cgi.assign` | the key is the end of the path of a file on the device, also if it begins with `/`. In `fastcgi.server` and `scgi.server`, such a key is the start of a URL | [SRC] `mod_cgi.c`, `gw_backend.c` |
| Host names and sockets | all serve the same `server.document-root` unless a condition sets another one | [SRC], [WIKI] |
| Lowest TLS version | up to 1.4.55 whatever the TLS library allows; 1.4.56: TLS 1.2; 1.4.77: TLS 1.3 | [WIKI], [SRC] |
| Ciphers | `CipherString` in `ssl.openssl.ssl-conf-cmd` gets an addition that takes out ciphers without encryption, without a certificate and for export. `ssl.cipher-list` goes to the TLS library as it stands | [SRC] `mod_openssl.c` |
| Removed | in 1.4.64: `mod_authn_mysql`, `mod_cml`, `mod_flv_streaming`, `mod_geoip`, `mod_mysql_vhost`, `mod_trigger_b4_dl`; in 1.4.68: `mod_evasive`, `mod_secdownload`, `mod_uploadprogress`, `mod_usertrack`, `ssl.use-sslv2`, `ssl.use-sslv3`, `ssl.honor-cipher-order`, `ssl.dh-file`, `ssl.ec-curve`, `ssl.empty-fragments` | [SRC], [NEWS] |
| Login | the first path in `auth.require` that fits counts; the digest algorithm is MD5 unless set; there is no limit of attempts | [SRC], [WIKI] |
| `url.access-deny` | endings of the path; `""` refuses everything. Ignored where `url.access-allow` has entries. The two lists are replaced one by one, so an empty `url.access-allow` in a later condition switches an earlier one off | [SRC] |
| WebDAV | writable unless `webdav.is-readonly` is on | [WIKI] |
| Rights | without `server.username` the server keeps the rights it was started with. It refuses to change to root | [SRC] |
| URL normalisation | on since 1.4.54 | [SRC] |
| `alias.url` | up to 1.4.49, a name without a closing slash for a directory with one leads out of the directory | [NEWS] |
| `server.max-request-size` | no limit unless set | [SRC] |

## Public API (sketch)

```rust,ignore
pub fn audit<const FINDINGS: usize>(files: &[File<'_>], policy: &Policy<'_>) -> Findings<FINDINGS>;

File::new(name: &str, text: &[u8])               // the first one is lighttpd.conf
Policy::new(outside: &[&str], inside: &[&str])   // addresses of this machine
    .with_version(Version::new(1, 4, 85))
    .with_firewall()            // a firewall refuses the web server from outside
    .with_all_files()           // files holds everything that is included

struct Finding { severity, kind, option: Option<&'static str>, place: Option<Place>,
                 related: Option<Place>, count }
struct Place { file: usize, line: u32 }
```

## Input/output formats

Input: named texts as bytes. Output: `Findings` with `iter`, `contains` (`None` if
findings were dropped and it is not known), `dropped`, `highest_severity`. `Display`
gives one line per finding.

An address in neither list: public IPv4 counts as outside, all others as unknown.
"All addresses" always counts as outside. Loopback and Unix sockets are local.

## Severities

This crate's own, with the same steps as the sibling audits. High: open to everybody
in reach, or not judged completely. Medium: a protection is missing, or the text does
not mean what it seems to say. Low: could be better, or a detail is unclear. Info:
worth knowing. The codes and conditions are in the package's `README.md`.

Agreement with other packages:

- `tls-policy`: SSL 3 is Critical there, TLS 1.0 and 1.1 High. This crate has no
  Critical; all are High. RC4 Critical there, High here. 3DES is Medium in both.
- `http-policy`: a response without HSTS is High, a short time Medium, a shown version
  Low. Here a missing HSTS is High if lighttpd itself sends all responses, and Medium if
  a program behind it could set the header, since the text does not show that.
- `openwrt-config-audit`: HTTP only is Medium, all addresses Low. The same here.
- `snmpd-config-audit`: all addresses Low, an unclear address Medium. The same here.
- `smb-config-audit`: a server for files that listens outside is High there. Here it is
  Low, since a web server may be meant for everybody; what it serves is judged apart.
- `mosquitto-config-audit`: a connection to another machine without TLS is Medium. The
  same here.

## Invariants

- No text of the input in a result, `Debug`, `Display` or panic message.
- No panic on any input.
- What cannot be judged gives a finding: unknown option, malformed value, value or
  condition with variables, unseen file, unknown address, a limit reached.
- Nothing counts as protected because of a condition that does not cover it, or
  because of a module that is not loaded.
- Nothing counts as protected because of an address or a scheme that every client can
  choose.
- A danger that is not certain is reported with a lower severity, not left out.
- An unknown version is judged like the oldest one.

## Resource limits

`FINDINGS` findings. At most 64 conditions, 192 settings that are judged, 16 blocks
inside each other, 8 includes inside each other, 64 includes in total, 64 texts. If one
is reached, a High finding says so. No heap, no recursion.

## Error model

No errors. Everything is a finding.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` in the fuzz package. Features
`alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0. Option names, defaults and rules are facts of lighttpd's interface.
The implementation is new. No code or text of lighttpd (BSD-3-Clause) is used. No
copyleft source was opened.

## Threat model

The input is the owner's own file and may be damaged or prepared to hide something. The
crate must not panic, run long or print content, and must not stay silent about what it
did not understand.

## Synthetic examples

```text
server.modules = ("mod_access", "mod_status")
auth.require = ("/server-status" => ("method" => "basic", "realm" => "x", "require" => "valid-user"))
status.status-url = "/server-status"
```

`mod_auth` is not loaded: `LTD-MODULE-MISSING` at line 2, and the status page is open:
`LTD-STATUS-OPEN` at line 3.

## Acceptance cases

1. Every code occurs in the expected result of a test.
2. An empty text gives the defaults (plain HTTP on all addresses, root), not a clean
   result.
3. A list in a condition that replaces a protection is reported; one that adds to it
   with `+=` is not.
4. A password rule without `mod_auth`, or after the module that answers, does not count
   as protection.
5. A socket for HTTPS does not hide the one for HTTP.
6. No text of the input occurs in the output, also for truncated and damaged texts.
7. Arbitrary bytes do not panic, and a small capacity loses no severity.

## Validation status

NOT_RUN. reviewer-79 reviewed the package by reading. The changes for the open points
of that review were written later. reviewer-84 reviewed those changes by reading and
corrected them; nobody else has read these corrections.
