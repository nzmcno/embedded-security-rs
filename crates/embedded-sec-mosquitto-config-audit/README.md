# embedded-sec-mosquitto-config-audit

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Checks the configuration of your own Eclipse Mosquitto MQTT broker for weaknesses and mistakes. Give it the text of `mosquitto.conf`, optionally the text of the ACL file, and the version of the broker. It reports open logins, listeners and bridges without TLS, options that have no effect where they stand, topic rules that open too much, and lines that the broker refuses or that this crate does not understand. Every finding has a stable code, a severity and a line number. It reads no files, performs no network I/O and does not write configurations.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## State the version

`mosquitto -h` prints it. Defaults changed between versions:

| Not in the file | 1.6 | 2.0 and 2.1 |
|---|---|---|
| `listener`, `port`, `bind_address` | port 1883, open to the network | port 1883, this machine only |
| `allow_anonymous`, with a listener | clients without a name get in, unless there is a `password_file` or `psk_file`. A plugin alone does not stop them | nobody gets in without a name |
| `allow_anonymous`, with `per_listener_settings true`, for a listener opened by `port`, `bind_address` or options before the first `listener` | clients without a name get in, **also with a `password_file`** | 2.0: as in 1.6. 2.1: nobody gets in without a name |

With `Version::Unknown` such cases give findings such as `MOSQ-LOGIN-UNCLEAR` instead of a guess. They are as severe as in the worst of the three versions. The rules come from 1.6.15, 2.0.23 and 2.1.4. Earlier and later versions were not studied.

## No text from the input comes out

Findings carry codes, line numbers, counts and option names from a table of this crate. Passwords, keys, user names, client ids, host names, topics and paths are never returned or printed, not by `Debug` either. **The input still contains them.** Do not log it next to the findings. The crate does not erase it.

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_mosquitto_config_audit::{audit, FindingKind, Version};

let config = b"listener 1883
allow_anonymous true
";
// Up to 4 listeners and 32 findings.
let findings = audit::<4, 32>(config, None, Version::V2_1);

assert!(findings.contains(FindingKind::AnonymousAllowed));
```

All findings for this text, worked out by hand:

```text
[medium] MOSQ-LISTENER-PLAIN: line 1: listener has no TLS
[high] MOSQ-ANONYMOUS: line 1: clients without a user name are accepted (see line 2)
[high] MOSQ-NAMES-UNCHECKED: line 1: any user name is accepted without a check (see line 2)
[medium] MOSQ-ACL-NONE: line 1: no ACL, clients may read and write all topics
[info] MOSQ-LIMIT-CONNECTIONS: line 1: no limit for connections
```

`examples/audit.rs` prints this and the findings for `examples/mosquitto.conf` with `examples/acl.txt`.

## API

- `audit::<LISTENERS, FINDINGS>(config, acl, version)` returns `Findings`. Pass `None` for the ACL if you do not have its text; a configured but missing ACL text gives `MOSQ-ACL-NOT-SUPPLIED`.
- Too few `LISTENERS` give `MOSQ-TOO-MANY-LISTENERS` (High). Findings that do not fit are counted in `Findings::dropped`.
- `Findings::highest_severity` includes dropped findings. **`contains` looks at stored findings only**, so check `dropped` as well.
- For a listener or a bridge, the line is the one that starts it. `related` names a second line, for example the one with `allow_anonymous`.

## Closing an open broker

If you switch off anonymous access first, all devices are locked out at once. This order avoids that. Keep the old files, and make sure that you can reach the machine without MQTT.

1. **Create the password file** with `mosquitto_passwd`, one name per device. (`-c` creates the file and overwrites an existing one; use it for the first name only.) The user that runs the broker must be able to read it, others should not. Devices that already send a name also need an entry with exactly the name and password they send now, or step 2 locks them out. The log shows the names at the end of the lines `New client connected`.
2. **Write down what holds now, then add `password_file` and a second listener with TLS.** All in one restart:
   - If the file has neither `listener` nor `port`, put `listener 1883` in the first line. Otherwise the new listener closes port 1883 and locks out every device. With 2.x such a broker was open to its own machine only: write `listener 1883 127.0.0.1` there.
   - If clients without a name get in today and the file has no `allow_anonymous`, add `allow_anonymous true`. Otherwise 1.6 refuses them because of the new `password_file`, and 2.x because of the new listener. `password_file` does not stop clients without a name as long as `allow_anonymous true` is there.
   - Add the new listener, for example `listener 8883`, at the end, and its options after it: `certfile`, `keyfile` and, **with 1.6, also `cafile`. Without that, 1.6 starts it without TLS and without an error**, and the passwords of step 3 travel in plain text.
   - With `per_listener_settings true`, `password_file` and `allow_anonymous` have to stand after each `listener`.
   - Restart the broker. A reload (SIGHUP) does not add listeners. Then check from another machine that the new port speaks TLS, for example with `openssl s_client -connect HOST:8883`.
3. **Move the devices to the new port one by one**, each with your CA certificate, its name and its password. This way the new passwords never travel in plain text. A password that a device has already sent over the old port may be known: give the device a new name and password for the new port, and delete the old entry afterwards. Do not forget bridges and programs on the broker's own machine.
4. **Set `allow_anonymous false`** when the log shows a name for every client. Wait long enough for devices that connect rarely.
5. **Add the ACL.** What no rule allows is refused, without an error message for most clients, so list the topics of every device first. Try the rules on a second broker or with one device. `log_type debug` shows refused messages.
6. **Remove the old listener** when the log shows no more lines `New connection` for port 1883, over the same long time. Until then, whoever still uses it sends name and password in plain text.

From version 2.1 on, `mosquitto -c FILE --test-config` checks the configuration before a restart. It does not read the ACL and password files.

The findings on the way, with version 2.1 (`tests/typical.rs`):

| State | Findings |
|---|---|
| Open broker as above | 2 High, 2 Medium, 1 Info |
| After step 2 | 2 High, 2 Medium, 2 Info |
| After step 4 | 2 Medium, 2 Info |
| After step 6, with a limit for connections (`examples/mosquitto.conf`) | 2 Info; none with version 2.0 |

The two Info findings at the end say that `password_file` and `acl_file` are deprecated in 2.1. They still work there; the project recommends its plugins instead.

## Findings

The severities are this crate's own. High: somebody may get in without a login, or the input was not evaluated completely. Medium: a protection is missing or does not work, or a broker of the version in question refuses the line. Low: narrower or less likely, check it. Info: worth knowing. "Remote" means every listener except loopback addresses, `localhost` and Unix sockets.

Reading the configuration:

| Code | Severity | When |
|---|---|---|
| `MOSQ-NUL-BYTE` | High | NUL byte; the rest of this text is not evaluated |
| `MOSQ-BYTE-ORDER-MARK` | Medium | UTF-8 byte order mark |
| `MOSQ-COMMENT-INDENTED` | Medium | spaces before `#`; the broker does not take this as a comment |
| `MOSQ-TAB` | Medium | tab in the first word; only spaces separate words |
| `MOSQ-OPTION-UNKNOWN` | Medium | unknown option |
| `MOSQ-OPTION-VERSION` | Medium; Info if the version is unknown | option, or `deny` in the ACL, that not every version in question has |
| `MOSQ-OPTION-DEPRECATED` | Info | deprecated in 2.1; for 2.1 and unknown |
| `MOSQ-OPTION-MISPLACED` | Medium | before the `listener`, `connection` or plugin it needs; `per_listener_settings true` after an option that depends on it |
| `MOSQ-OPTION-REPEATED` | Medium if a version in question refuses it; otherwise Low, the last one counts | the same option again |
| `MOSQ-OPTION-NO-LISTENER` | Medium | belongs to a default listener that is not opened, so it has no effect |
| `MOSQ-VALUE-MISSING`, `MOSQ-VALUE-MALFORMED` | Medium | no value; a value that is refused, or that versions read differently |
| `MOSQ-INCLUDE` | High | `include_dir`; those files can change every other result |
| `MOSQ-TOO-MANY-LISTENERS` | High | capacity exceeded |

Listeners:

| Code | Severity | When |
|---|---|---|
| `MOSQ-LISTENER-MISSING` | Medium | no listener, with 1.6 or an unknown version |
| `MOSQ-LOCAL-ONLY` | Info | no listener, with 2.x |
| `MOSQ-LISTENER-IMPLICIT` | Medium | an option before the first `listener` also opens port 1883 |
| `MOSQ-LISTENER-PLAIN` | Medium | remote listener without TLS |
| `MOSQ-TLS-INCOMPLETE` | Medium | TLS options that do not fit together. **1.6 needs `cafile` or `capath` too, and otherwise starts the listener without TLS and without an error**. An unknown version is judged like 1.6 |
| `MOSQ-TLS-VERSION` | Medium; Low for the default of 1.6, also if the version is unknown | TLS 1.1 is allowed |
| `MOSQ-PSK-INCOMPLETE` | Medium | `psk_hint` without `psk_file` or plugin, or the reverse |
| `MOSQ-CERT-NO-TLS` | Medium | certificate options on a listener without TLS |
| `MOSQ-CERT-NOT-REQUESTED` | Medium | the name is to come from the certificate, but there is no `require_certificate`: nobody gets in |
| `MOSQ-CERT-NO-CA` | Medium | `require_certificate` without `cafile` and `capath`: nobody gets in |
| `MOSQ-CA-UNUSED` | Low | `cafile` or `capath` without `require_certificate`: client certificates are not checked. Not for 1.6 |
| `MOSQ-CERT-NOT-LINKED` | Info | certificate required, but the user name does not come from it |
| `MOSQ-WEBSOCKETS-ORIGIN` | Low | websockets without `websockets_origin` (which 2.1 introduced) |
| `MOSQ-HTTP-API` | Medium; Info if not remote | `protocol http_api`: status pages without a login |
| `MOSQ-LIMIT-CONNECTIONS` | Info, once | remote listener without a limit |
| `MOSQ-LIMIT-MESSAGE` | Info | no limit for messages; not for 2.1, which has a default |

Logins and access:

| Code | Severity | When |
|---|---|---|
| `MOSQ-ANONYMOUS` | High; Low if not remote, or if clients need a certificate or a preshared key | clients without a name are accepted |
| `MOSQ-NAMES-UNCHECKED` | the same | any user name is accepted without a password. In 1.6 also with `allow_anonymous false` |
| `MOSQ-LOGIN-UNCLEAR` | High; Medium if not remote, or if clients need a certificate or a preshared key; Low for 2.0 without a listener, since 2.0.20 and earlier ignored `allow_anonymous false` there | who gets in depends on the version; also `per_listener_settings` switched off again, if the version is unknown |
| `MOSQ-LOGIN-NOBODY` | Medium | nobody can log in |
| `MOSQ-PLUGIN` | Medium; Low with both `password_file` and `acl_file` on all listeners | a plugin is loaded; its decisions are unknown |
| `MOSQ-ACL-NONE` | Medium; Low if no such listener is remote. Once | no ACL and no plugin: clients may read and write everything |
| `MOSQ-ACL-NOT-SUPPLIED` | Medium | `acl_file` is set but its text was not given; or several files and one text |
| `MOSQ-ACL-UNUSED` | Medium | text given, but the configuration has no `acl_file` |
| `MOSQ-CONTROL-API` | Medium without an ACL, otherwise Info | `enable_control_api true` |

Bridges:

| Code | Severity | When |
|---|---|---|
| `MOSQ-BRIDGE-INCOMPLETE` | Medium | no address or topic, half a preshared key, or a preshared key next to certificates |
| `MOSQ-BRIDGE-PLAIN` | Medium | bridge to another machine without TLS. `bridge_certfile` alone does not switch it on |
| `MOSQ-BRIDGE-INSECURE` | Medium | `bridge_insecure true`: the name of the other broker is not checked |
| `MOSQ-BRIDGE-SECRET` | Low | password or preshared key in the file; restrict who can read it |
| `MOSQ-BRIDGE-TOPIC` | Medium for `in` and `both`, Low for `out` | all topics. The ACL does not apply to bridges |
| `MOSQ-BRIDGE-CONTROL` | Medium | the other broker can write `$CONTROL` topics |

ACL file. "Everybody" means a `pattern` rule, or a rule for clients without a name:

| Code | Severity | When |
|---|---|---|
| `MOSQ-ACL-LINE` | Medium | the broker refuses the line and does not start |
| `MOSQ-ACL-EMPTY` | Medium | no rule: everything is refused |
| `MOSQ-ACL-ACCESS-WORD` | Medium | an access word alone, as in `topic deny`. It opens a topic with this name |
| `MOSQ-ACL-BROAD` | write Medium, read Low; for one user Low and Info | only wildcards, such as `#`, `+` or `+/#` |
| `MOSQ-ACL-CONTROL` | Medium; Low for one user | write access to `$CONTROL` |
| `MOSQ-ACL-SYS` | Info | write access to `$SYS`, which the broker refuses anyway |
| `MOSQ-ACL-ANONYMOUS` | write Low, read Info | rule before the first `user`: for clients without a name only |
| `MOSQ-ACL-ANONYMOUS-UNUSED` | Info, once | the same, but no such client gets in |
| `MOSQ-ACL-PATTERN-FIXED` | write Low, read Info | `pattern` without `%c` and `%u`: the same topics for everybody, also for users with rules of their own |
| `MOSQ-ACL-PLACEHOLDER` | Medium | `%c` or `%u` inside a level, as in `dev-%u`. Since 2.1 it is taken literally. For 2.1 and unknown |
| `MOSQ-ACL-CLIENT-ID` | Low | `pattern` with `%c` but not `%u`. A client chooses its id, unless `use_username_as_clientid` is set on all listeners |
| `MOSQ-ACL-PATTERN-DENY` | Low | `pattern deny` does not bind a user who has a rule of his own for the topic |

## Resource use (estimates, not measurements)

On a 32-bit target about 100 bytes per listener, 32 per finding, and about 500 besides. `audit::<4, 32>` therefore needs about 2 KB of stack, more if the compiler copies the result. The option table takes about 6 KB of flash. No heap, no recursion. Bridges and ACL rules are not stored, so their number is not limited. Work is linear in the text, times the 139 entries of the option table.

## Limitations

Not seen or not checked:

- **Other files:** what `include_dir` adds, the password and PSK files, certificates and keys, file permissions.
- **Plugins:** what they decide, including the dynamic security plugin. If a plugin has an option that ends in `_opt_acl_file`, `MOSQ-ACL-UNUSED` is not reported.
- **Command-line options** such as `-p`, and whether the running broker uses this file at all.
- `user root`, logging, persistence, `ciphers`, `crlfile`, `mount_point`, `bind_interface`, `tls_engine`.
- **`enable_proxy_protocol` (2.1).** The broker then takes the address of a client, and with version 2 of the protocol, `require_certificate` and `use_identity_as_username` its user name too, from what the other side sends first. Only the proxy may reach such a listener.
- `disable_client_cert_date_checks true` (2.1), which accepts expired client certificates.
- An ACL file that has only `deny` rules: it refuses everything, but gives no `MOSQ-ACL-EMPTY`.
- Two bridges with the same name or client id, `psk_file` on a listener with certificates, and other combinations that a broker refuses.
- Ranges of numbers, except for `port`, `listener`, `max_qos`, `max_packet_size` and `message_size_limit`.
- Several narrow ACL rules that together open everything, and rules that contradict each other.
- Read access to `$SYS`, which tells about the broker and its clients.
- A client that uses `$CONTROL` as its client id with a `pattern` that begins with `%c`.

Known differences and simplifications:

- A line that the broker refuses is evaluated as if it were absent. An exception is a `listener` or `port` with a bad number, which still counts as a listener.
- Numbers in other than plain decimal form (`0x10`, `010`, `10s`) give a finding, although some versions accept them.
- `max_qos` and `maximum_qos` count as different options when repetition is checked.
- Host names other than `localhost`, and loopback addresses in unusual spelling (`127.1`, `::ffff:127.0.0.1`), count as remote.
- Topic filters of bridges are not checked for validity.
- With `per_listener_settings` and several `acl_file` lines, `MOSQ-ACL-NOT-SUPPLIED` is also reported if all of them name the same file.
- With `Version::Unknown` a file that suits all versions still gives findings, for example `MOSQ-TLS-INCOMPLETE` and `MOSQ-LISTENER-PLAIN` without a `cafile`, because 1.6 needs one, and `MOSQ-CA-UNUSED` with it.
- Patch releases differ. Update to the newest one of your series; this crate knows no list of vulnerabilities.

## Reused crates vs. new code

No runtime dependencies. `mercurio-server` reads ACL files in Mosquitto's format, but needs `std`, stops at the first error and does not judge the rules. No crate was found that audits `mosquitto.conf`. See `../../specifications/mosquitto-config-audit.md`.

## License

Licensed under either of MIT or Apache-2.0 at your option.

This package is not affiliated with the Eclipse Foundation or the Mosquitto project.
