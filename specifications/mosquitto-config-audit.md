# Specification: embedded-sec-mosquitto-config-audit

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-59 |

## Problem

An MQTT broker on a gateway is often the one place that all devices of a site
trust. Its configuration is a short text with many defaults, and these changed
between versions. The owner supplies the text of `mosquitto.conf`, optionally the
text of the ACL file, and says which version of Eclipse Mosquitto reads them. The
result is a list of typed findings with stable codes, severities and line
numbers.

## Non-goals

- Network or file access. Files that `include_dir`, `password_file`, `psk_file`,
  `certfile` and so on name are not read.
- The password file. It is not part of this version.
- What a plugin decides, including the dynamic security plugin.
- Rewriting a configuration, or a parsed configuration in the API.
- Testing a running broker, or guessing passwords.

## Evidence of gap

Checked 2026-12-23: crates.io API queries `mosquitto`, `mosquitto conf`,
`mosquitto config`, `mosquitto acl`, `mercuriod`, `mqtt acl`, `mqtt broker
config`, `mqtt audit`; GitHub repository search `mosquitto config audit` and
`mosquitto.conf parser`; then crate pages. Nothing was built. Negative search
results are not proof of absence.

| Crate | Version, licence (crates.io) | What it does | Missing |
|---|---|---|---|
| [`mercurio-server`](https://docs.rs/mercurio-server/0.7.2) | 0.7.2, MIT OR Apache-2.0, Rust 1.89 | Closest: a broker whose `AclFile::parse` reads Mosquitto's ACL format | needs `std`, stops at the first error, grants or denies but does not judge; no `mosquitto.conf` |
| [`mercuriod`](https://crates.io/crates/mercuriod) | 0.5.3, MIT OR Apache-2.0 | Broker program; can check its own TOML configuration and import a Mosquitto dynamic security file | no `mosquitto.conf`, by its README |
| [`kestrel-mqtt`](https://crates.io/crates/kestrel-mqtt) | 0.2.0, Apache-2.0 | Broker with a configuration of its own | the same |
| [`mosquitto_dynsec_types`](https://docs.rs/mosquitto_dynsec_types/0.0.1) | 0.0.1, MIT | `serde` types for the dynamic security plugin | another file format; no audit |
| [`mosquitto-plugin`](https://crates.io/crates/mosquitto-plugin) | 2.1.3, MIT | Writing plugins, needs the C headers | no configuration file |
| `mosquitto-rs`, `mosquitto-client`, `mosquitto-sys`, `mosquitto-io`, `mosquitto-auth`, `mosquitto-jwt-auth`, `rmqtt-plugins`, `modio-mqttd` | — | Clients, bindings, plugins, brokers | judged by their crates.io descriptions only |

On GitHub, `connectmq/mosquitto-migration-skills` (Python, MIT) describes a
"config audit" as a step of a migration to another product. Its content was not
read.

In this repository, `mqtt-policy` judges packets, not configurations.

Decision: **CREATE**. The gap is the audit.

## Sources

Eclipse Mosquitto, `EPL-2.0 OR BSD-3-Clause` unless noted. Read for facts, nothing copied or
translated.

- **[2.1]** version 2.1.4 of 2026-11-17, the newest release on 2026-12-23, commit
  `d69b6b757d05857fc54fd3c12628f22cf4b1540d`: `src/conf.c`, `src/listeners.c`,
  `src/net.c`, `src/plugin_basic_auth.c`, `src/handle_connect.c`,
  `src/handle_publish.c`, `src/control.c`, `src/http_api.c`, `src/bridge.c`, the
  ACL reader and check, `src/proxy_v2.c`, `libcommon/topic_common.c`,
  `libcommon/utf8_common.c`.
- **[2.0]** version 2.0.23, commit `4a757270c88123d2ea24614e6aea49ed993cca84`:
  `src/conf.c`, `src/mosquitto.c`, `src/net.c`, `src/security.c`,
  `src/security_default.c`.
- **[1.6]** version 1.6.15, commit `147f7c86c3a8854f83bd304c37ab9a660c45b59e`,
  Eclipse Public License 1.0 or Eclipse Distribution License 1.0: `src/conf.c`,
  `src/mosquitto.c`, `src/net.c`, `src/security.c`, `src/security_default.c`,
  `src/handle_connect.c`.
- The manual pages mosquitto.conf(5), mosquitto(8) and mosquitto_passwd(1), the
  project's pages on authentication, on migrating to 2.0 and on
  `per_listener_settings`, and the ChangeLog, all from [2.1].

Versions before 1.6 and patch releases other than these were not read, except for
their ChangeLog entries.

## How the broker reads mosquitto.conf

| Case | Broker | This crate |
|---|---|---|
| Line end | line feed; carriage returns before it are removed | the same |
| Comment | `#` as the very first byte of a line | the same. After spaces, `#` starts an unknown option: own finding |
| Separator | spaces only. A tab is part of the word | the same; own finding for a tab |
| Unknown option | the broker does not start | finding, not evaluated |
| Letter case | exact | the same |
| Truth value | `true`, `1`, `false`, `0`, exact. The rest of the line is ignored | the same; anything else is malformed |
| Number | 2.1: whole word, also hexadecimal and octal. Older: leading digits, otherwise 0 | plain decimal numbers; every other form is malformed, since versions differ |
| Text | rest of the line, trimmed, so a trailing `# comment` belongs to it. Empty, longer than 65535 bytes, invalid UTF-8 or control characters: error | the same |
| Repeated option | numbers and truth values: last one. Texts: error, except for some since 2.1, where the last one counts | finding, Medium if a version in question refuses it, otherwise Low; the last one counts |
| NUL byte | the rest of the file is lost, with differences between versions | High finding, nothing after it is evaluated |
| Byte order mark | belongs to the first word | finding, read on |
| `include_dir` | reads `*.conf` there, at this place in the order | High finding: the content is unknown |

A line that the broker refuses is evaluated as if it were absent, except for
`listener` and `port` with a bad number, which still count as a listener.

### Which listener an option belongs to

- `listener` starts a new one; listener options belong to the last one. Without an
  address it accepts connections on all interfaces. Port 0 with a path is a Unix
  socket.
- Listener options **before the first `listener`** belong to a default listener.
  With 2.x this one is opened on port 1883, on all interfaces, in addition to the
  others. Some options are an error there since 2.1 (`cafile`, `tls_version`,
  `http_dir`, `max_topic_alias` and options new in 2.1). `mount_point` is an error
  there in every version, before 2.1 also after `port`.
- No `listener`, `port` or `bind_address`: 1.x opens port 1883 on all interfaces.
  2.x listens on 127.0.0.1 and ::1 only, allows anonymous clients unless
  `allow_anonymous` is false, and ignores the options of the default listener.
- `per_listener_settings true` makes `acl_file`, `allow_anonymous`,
  `password_file`, `psk_file`, `plugin`, `allow_zero_length_clientid` and
  `auto_id_prefix` options of a listener. It has to come before all of them. Up to
  2.0 a later `false` switches it off again, and what was set for the listeners has
  no effect; 2.1 ignores that line. It is deprecated since 2.1 and to be removed in
  3.0.

### Who may log in

`allow_anonymous`, if it is not set (with `listener_allow_anonymous` of 2.1 taking
priority; with `per_listener_settings` both set the same value, and the last one
counts):

| Version | Clients without a name |
|---|---|
| 1.6 | allowed, unless there is a `password_file` or `psk_file` |
| 2.0, 2.1 with a listener | refused |
| 2.0, 2.1 without a listener | allowed (this machine only) |
| 1.6, 2.0 with `per_listener_settings`, on the default listener | allowed, also with a `password_file` or `psk_file` |

The last row: these versions add the default listener after they have filled in
the defaults of the others, and an unset value counts as `true`. 2.1 creates it
while reading.

A plugin does not change the default in 1.6. The code provides for that, but the
defaults are set before the plugins are loaded, and a client without name and
password is accepted without asking a plugin.

Without `password_file` and without a plugin, names are not checked. 1.6 then
accepts every name, also with `allow_anonymous false`. 2.x accepts every name with
`allow_anonymous true` and refuses everybody with `false`.

With TLS, `require_certificate` and `use_identity_as_username` or
`use_subject_as_username`, the certificate decides instead.

### TLS of a listener

- 2.x: `certfile` and `keyfile` together. Only one of them, or `cafile` or
  `capath` without them, is an error.
- 1.6: `certfile`, `keyfile` and `cafile` or `capath`. **If one is missing, the
  listener starts without TLS and without an error.**
- `psk_hint` for a preshared key. `psk_file` alone does nothing.
- `require_certificate` defaults to false. `cafile` alone does not request client
  certificates.
- `tls_version`: `tlsv1.3`, `tlsv1.2`, `tlsv1.1`. Not set: at least 1.2 in 2.x, at
  least 1.1 in 1.6.

### Bridges

`connection` starts one. It needs an address and a `topic`. TLS is in use only
with `bridge_cafile`, `bridge_capath`, `bridge_tls_use_os_certs` (2.1) or
`bridge_psk`. `topic` without a direction means `out`. The ACL does not apply to
bridges.

## How the broker reads the ACL file

- Whitespace at the end is removed. `#` as the first byte starts a comment. Spaces
  separate words. Anything but `topic`, `pattern` and `user` is an error, and the
  broker does not start.
- `topic [read|write|readwrite|deny] FILTER`, the same for `pattern`. Without the
  access word: read and write. A single word is always the filter, so `topic deny`
  opens a topic called `deny`. `deny` exists since 2.0.
- Rules before the first `user` are for clients without a name only.
- `pattern` rules are for **everybody**, in addition to the `user` rules and
  wherever they stand. `%c` is the client id, which the client chooses, `%u` the
  user name. In 2.1 both count only as a whole topic level, in 2.0 and 1.6
  anywhere.
- `deny` is checked first, but `user` rules come before `pattern` rules: an own
  rule of a user wins against `pattern deny`.
- What no rule allows is refused, also with an empty file.
- `#` and `+` do not match topics that begin with `$`. Clients cannot write to
  `$SYS`, except for `$SYS/broker/connection/+/state`. `$CONTROL` is decided by
  the ACL.
- Without `acl_file` and plugin, every client that is logged in may read and write
  everything.

## Public API (sketch)

```rust,ignore
pub fn audit<const LISTENERS: usize, const FINDINGS: usize>(
    config: &[u8], acl: Option<&[u8]>, version: Version) -> Findings<FINDINGS>;

enum Version { Unknown, V1_6, V2_0, V2_1 }
struct Finding { severity, kind, location, option: Option<&'static str>, related, count }
```

## Input/output formats

Input: the two texts as bytes. Output: `Findings`, with `iter`, `contains`,
`dropped`, `highest_severity`. `Display` gives one line per finding.

## Finding codes

High: somebody may get in without a login, or the input was not evaluated
completely. Medium: a protection is missing or does not work, or a broker of the
version in question refuses the line. Low: narrower or less likely; check it.
Info: worth knowing. The severities are this crate's own. "Remote" means every
listener except loopback addresses, `localhost` and Unix sockets.

| Code | Severity | Condition |
|---|---|---|
| `MOSQ-NUL-BYTE` | High | NUL byte; the rest of this text is not evaluated |
| `MOSQ-BYTE-ORDER-MARK` | Medium | byte order mark |
| `MOSQ-COMMENT-INDENTED` | Medium | spaces before `#` |
| `MOSQ-TAB` | Medium | a tab in the first word |
| `MOSQ-OPTION-UNKNOWN` | Medium | unknown option |
| `MOSQ-OPTION-VERSION` | Medium; Info if the version is unknown | option or `deny` that not every version in question has |
| `MOSQ-OPTION-DEPRECATED` | Info | deprecated in 2.1; for 2.1 and unknown |
| `MOSQ-OPTION-MISPLACED` | Medium | before the `listener`, `connection` or plugin it needs; `per_listener_settings true` after an option that depends on it |
| `MOSQ-OPTION-REPEATED` | Medium or Low | see above |
| `MOSQ-OPTION-NO-LISTENER` | Medium | belongs to a default listener that is not opened |
| `MOSQ-VALUE-MISSING`, `MOSQ-VALUE-MALFORMED` | Medium | no value; a value that the broker refuses or reads differently |
| `MOSQ-INCLUDE` | High | `include_dir` |
| `MOSQ-TOO-MANY-LISTENERS` | High | capacity exceeded |
| `MOSQ-LISTENER-MISSING` | Medium | no listener, 1.6 or unknown version |
| `MOSQ-LOCAL-ONLY` | Info | no listener, 2.x |
| `MOSQ-LISTENER-IMPLICIT` | Medium | port 1883 is opened because of an option before the first `listener` |
| `MOSQ-LISTENER-PLAIN` | Medium | remote listener without TLS |
| `MOSQ-TLS-INCOMPLETE` | Medium | TLS options that do not fit together in a version in question. An unknown version is judged like 1.6 |
| `MOSQ-TLS-VERSION` | Medium; Low for the default of 1.6, also if the version is unknown | TLS 1.1 is allowed |
| `MOSQ-PSK-INCOMPLETE` | Medium | `psk_hint` without `psk_file` or plugin, or the reverse |
| `MOSQ-CERT-NO-TLS` | Medium | certificate options on a listener without TLS |
| `MOSQ-CERT-NOT-REQUESTED` | Medium | name from the certificate, but no `require_certificate`: nobody gets in |
| `MOSQ-CERT-NO-CA` | Medium | `require_certificate` without `cafile` and `capath`: nobody gets in |
| `MOSQ-CA-UNUSED` | Low | `cafile` or `capath` without `require_certificate`; not for 1.6 |
| `MOSQ-CERT-NOT-LINKED` | Info | certificate required, but the user name does not come from it |
| `MOSQ-WEBSOCKETS-ORIGIN` | Low | websockets without `websockets_origin` |
| `MOSQ-HTTP-API` | Medium; Info if not remote | `protocol http_api`: status pages without a login |
| `MOSQ-ANONYMOUS` | High; Low if not remote or if clients need a certificate or a preshared key | clients without a name are accepted |
| `MOSQ-NAMES-UNCHECKED` | the same | any user name is accepted without a password |
| `MOSQ-LOGIN-UNCLEAR` | High; Medium if not remote or if clients need a certificate or a preshared key; Low for 2.0 without a listener | who gets in depends on the version; also `per_listener_settings` switched off again, if the version is unknown |
| `MOSQ-LOGIN-NOBODY` | Medium | nobody can log in |
| `MOSQ-PLUGIN` | Medium; Low with both `password_file` and `acl_file` on all listeners | a plugin is loaded; its decisions are unknown |
| `MOSQ-ACL-NONE` | Medium; Low if no such listener is remote | no ACL and no plugin |
| `MOSQ-ACL-NOT-SUPPLIED` | Medium | `acl_file` is set, its text was not given; or several files and one text |
| `MOSQ-ACL-UNUSED` | Medium | text given, but no `acl_file` |
| `MOSQ-CONTROL-API` | Medium without an ACL, otherwise Info | `enable_control_api true` |
| `MOSQ-LIMIT-CONNECTIONS`, `MOSQ-LIMIT-MESSAGE` | Info | no limit; the second not for 2.1, which has a default |
| `MOSQ-BRIDGE-INCOMPLETE` | Medium | no address or topic, half a preshared key, or a preshared key next to certificates |
| `MOSQ-BRIDGE-PLAIN` | Medium | bridge without TLS to another machine |
| `MOSQ-BRIDGE-INSECURE` | Medium | `bridge_insecure true` with TLS |
| `MOSQ-BRIDGE-SECRET` | Low | password or preshared key in the file |
| `MOSQ-BRIDGE-TOPIC` | Medium for `in` and `both`, Low for `out` | all topics |
| `MOSQ-BRIDGE-CONTROL` | Medium | `$CONTROL` topics from the other broker |
| `MOSQ-ACL-LINE` | Medium | line that the broker refuses |
| `MOSQ-ACL-EMPTY` | Medium | no rule: everything is refused |
| `MOSQ-ACL-ACCESS-WORD` | Medium | `topic deny` and the like |
| `MOSQ-ACL-BROAD` | write Medium, read Low; for one user Low and Info | only wildcards |
| `MOSQ-ACL-CONTROL` | Medium; Low for one user | write access to `$CONTROL` |
| `MOSQ-ACL-SYS` | Info | write access to `$SYS` has no effect |
| `MOSQ-ACL-ANONYMOUS` | write Low, read Info | rule for clients without a name |
| `MOSQ-ACL-ANONYMOUS-UNUSED` | Info | the same, but no such client gets in |
| `MOSQ-ACL-PATTERN-FIXED` | write Low, read Info | `pattern` without `%c` and `%u` |
| `MOSQ-ACL-PLACEHOLDER` | Medium | placeholder inside a level, for 2.1 and unknown |
| `MOSQ-ACL-CLIENT-ID` | Low | `pattern` with `%c` but not `%u`, unless `use_username_as_clientid` is set on all listeners |
| `MOSQ-ACL-PATTERN-DENY` | Low | `pattern deny` does not bind users with an own rule |

A broad rule and a missing ACL have the same severity, since their effect is the
same. The same holds for a bridge without TLS and one that does not check the
name of the server.

## Invariants

- No text from the input in a result, `Debug`, `Display` or panic message.
  Findings carry codes, line numbers, counts and option names from the crate's own
  table.
- No panic on any input. Every line that is neither empty nor a comment is
  evaluated, reported, or known to be irrelevant for the audit.
- Unknown is a finding, never silence: unknown version, `include_dir`, plugin, ACL
  text not supplied, NUL byte, capacity.

## Resource limits

`LISTENERS` listeners and `FINDINGS` findings are kept. Bridges and ACL rules are
judged one by one and not kept. Work is linear in the text, times the length of
the option table.

## Error model

No errors. Everything is a finding.

## Dependencies / features

None at run time. `proptest` for tests, `libfuzzer-sys` in the fuzz package.
Features `alloc` and `std` are reserved.

## Licensing rationale

MIT OR Apache-2.0. Mosquitto's source was read for its behaviour. Option names,
values and defaults are facts of its interface; no code or documentation text is
taken over.

## Threat model

The input is the owner's own file and may be damaged or prepared to hide
something. The crate must not panic, must not run long, must not print secrets,
and must not stay silent about what it did not understand.

## Synthetic examples

```text
listener 1883
allow_anonymous true
```

With `V2_1` and no ACL text: `MOSQ-LISTENER-PLAIN`, `MOSQ-ANONYMOUS` and
`MOSQ-NAMES-UNCHECKED` at line 1, `MOSQ-ACL-NONE`, `MOSQ-LIMIT-CONNECTIONS`.

## Acceptance cases

1. Every code occurs in the expected result of a test.
2. The same text with different versions gives the differences in the tables above.
3. Options before the first `listener`, after a `connection`, and with
   `per_listener_settings` reach the right listener.
4. Other spellings of "everything" in topic filters are recognised: `+/#`, `+`,
   `+/+/#`, `/#`.
5. Nothing of the sensitive values occurs in the output, also for truncated and
   damaged texts.
6. Arbitrary bytes do not panic, and a small capacity loses no severity.

## Validation status

NOT_RUN.
