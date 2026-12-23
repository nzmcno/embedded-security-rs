# Validation

Validation: **NOT_RUN**. Nothing in this package has been compiled or executed.

## Commands for a later validation phase

```bash
cargo test --all-features
cargo test --no-default-features
cargo clippy --all-features --all-targets -- -D warnings
cargo build --no-default-features --target thumbv7em-none-eabihf
cargo build --no-default-features --target riscv32imc-unknown-none-elf
cargo +esp build --no-default-features --target xtensa-esp32s3-none-elf -Zbuild-std=core
cargo run --example audit
cd fuzz && cargo +nightly fuzz run audit -- -max_total_time=300
```

## Comparison with the real program

On a test machine of your own without a connection to other networks, with lighttpd 1.4.85 and an older version:

1. Run `lighttpd -tt -f <file>` with the texts of `tests/syntax.rs`. Note which ones are accepted, and with which warnings.
2. Run `lighttpd -p -f <file>` with the lists of `tests/access.rs` and `tests/transport.rs`. It prints the values in each condition. Compare `=`, `:=` and `+=` with `Config::parts`.
3. Start the texts of `tests/services.rs` with synthetic files. Fetch each path without a password, from an address inside and outside of the limits.
4. Above all: the order of `mod_auth`, `mod_redirect` and `mod_status`; an `else` after `=^`; a socket block with the same address as `server.bind`; `ssl.engine` that a block takes over, in 1.4.64 and 1.4.65.
5. Look at the lowest TLS version that is really offered without `MinProtocol`, in 1.4.55, 1.4.56 and 1.4.77.
6. Start a socket block that has `ssl.engine` and `ssl.verifyclient.activate`, with only an outer `ssl.pemfile`. lighttpd should refuse to start.
7. Write a file with WebDAV for one host and fetch it by another host with `cgi.assign`, with one `server.document-root` for both and with two. Try the key `/run.cgi`, too.
8. Measure type sizes and stack use on `xtensa-esp32s3-none-elf` and update the README estimates.

## Authored tests

- `src/text.rs`: tokens, strings, characters, numbers, addresses, encodings.
- `src/value.rs`: single values, lists, variables, end of an expression.
- `src/condition.rs`: simple expressions, starts and coverage of URLs, conditions that exclude each other or fit everything, networks, schemes.
- `src/options.rs`: unique names, options, modules.
- `src/include.rs`: names and patterns, equal names.
- `src/policy.rs`: reach of addresses, versions, `Debug` without values.
- `src/listen.rs`: addresses of sockets. `src/tls.rs`: ciphers, protocol lists, ages. `src/access.rs`: LDAP servers. `src/handlers.rs`: paths, directories, programs. `src/server.rs`: tags.
- `src/finding.rs`: messages, codes, full list.
- `tests/syntax.rs`: statements, characters, blocks, limits, conditions, names, values, versions, included texts, modules.
- `tests/transport.rs`: addresses, sockets, blocks with one address, redirects, TLS, certificate of a block, Strict-Transport-Security.
- `tests/access.rs`: password rules, backends, refused paths, forwarded addresses and schemes.
- `tests/services.rs`: status pages, guards, WebDAV, programs in other conditions, hosts and sockets, directories, programs, backends, the server itself.
- `tests/typical.rs`: the example, an empty text, TLS alone, common mistakes.
- `tests/redaction.rs`: output for intact, truncated and damaged texts, searched for every run of eight characters of the sensitive values.
- `tests/properties.rs`: no panic on arbitrary bytes and statements, consistent counts, output independent of names, a rule needs its module.
- `fuzz/fuzz_targets/audit.rs`: places and counts.

37 unit tests, 57 integration tests (4 of them property tests), 1 documentation test, 1 fuzz target. Every finding code occurs in the expected results. All expected results were worked out by hand.

## Static review (independent)

Reviewer: reviewer-79. Date: 2026-12-23. By reading. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** all source and test files for compile errors under Rust 1.81; defaults, versions, option names, scopes, merging of conditions, order of modules, sockets and TLS against the source and `NEWS` of lighttpd 1.4.85, with `network.c` and `mod_openssl.c` of 1.4.64, .65, .69 and .70; limits, work and output without input text; severities against the packages for `uhttpd`, snmpd, Samba and TLS; order of the tables against lighttpd. The expected results of the new tests and of those near a change were traced by hand, the others only read.

**Fixed:**

- `ssl.cipher-list = "eNULL"` or `aNULL` gave nothing. lighttpd takes such ciphers out of `CipherString` only.
- A condition that stands after an `else` and again on its own is one block in lighttpd. The crate made two, and a rule in the second one counted for all requests.
- `$HTTP["remoteip"] != … { url.access-deny = ("") }` counted although `url.access-allow` from another condition switches it off.
- `LTD-HTTP-REDIRECT` came although `mod_status`, `mod_proxy` or another module before `mod_redirect` answers over HTTP.
- `server.bind = "/dev/stdin"` counted as local. `*` with `server.use-ipv6` is IPv4. `server.port = 0` is the default port.
- A NUL byte in a comment gave no finding, and the text after it was judged. lighttpd does not read it.
- `\Q…\E`, `(?#…)` and similar groups could hide a `|`, so that a condition seemed to be for another path.
- `*` and `?` in an `include` fitted hidden files, which lighttpd does not read.
- `ssl.session-cache` counted as an option. It is a key of `server.feature-flags`.
- `LTD-FILE-NOT-INCLUDED` was Low, although protections in such a text count. Now Medium.

The review left nine points open. The next section says what became of them.

## Changes after the review (agent-85)

Date: 2026-12-23. The author read this part again. reviewer-84 reviewed it, see the next section, which corrects some of it. Nothing was compiled or executed.

| Point | Result |
|---|---|
| Programs in other conditions than that of a WebDAV share | corrected: `LTD-UPLOAD-RUNS`, one severity lower if in doubt |
| `LTD-DIR-LISTING` Low in every condition | corrected: Medium for a socket block, a scheme and a condition that everything fits |
| Scheme from the client | corrected: with every client trusted, no condition on the scheme counts |
| Socket block with only an outer `ssl.pemfile` | corrected: `LTD-TLS-CERT` |
| `ssl.acme-tls-1` and client certificates | still open, not part of these changes |
| Two blocks for one address | corrected: one socket, TLS from the first. Guards and programs in one block count for the other |
| `HIGH` in `ssl.cipher-list` without `!aNULL` | left. What it means depends on the TLS library and its version, so a finding would be a guess. The README says so |
| Empty `url.access-allow` in the refusing block | corrected: it counts |
| Sizes for stack and flash | calculated again by hand, still estimates |

**Checked by hand:** the expected results of all new tests, and of older ones near a change. One older test changed: `commands_of_a_block_replace_the_outer_ones` now expects `LTD-TLS-CERT`, too.

**Open:**

- The limitations in the README, above all: one directory under two paths, `extforward.headers = ()` in a condition, options in a socket block that are not judged.
- `HIGH` in `ssl.cipher-list`, see above.
- With `ssl.acme-tls-1`, a client that offers `acme-tls/1` is not asked for a certificate.

## Static review (independent), of the changes by agent-85

Reviewer: reviewer-84. Date: 2026-12-23. By reading. Nothing was compiled or executed; validation stays **NOT_RUN**.

**Checked:** the changed source and tests, and older code where they touch it, for compile errors under Rust 1.81 and for wrong expected results; sockets, access lists, forwarded schemes, certificates of blocks and `cgi.assign` against lighttpd 1.4.85 and older releases, named in `THIRD_PARTY_NOTICES.md`; numbers of tests and codes; severities. The rest of the package was not reviewed.

**Fixed:**

- A WebDAV share for one host or socket and programs for another gave nothing, although both serve the same files by default. Now `LTD-UPLOAD-RUNS`, one severity lower, unless the share has a directory of its own.
- An empty list of programs for one host, one socket or after an `else` hid the programs that other requests get. The same finding now.
- `cgi.assign = ("/run.cgi" => …)` counted as a path of a URL. It is the end of a file name, so an uploaded file can run.
- A second block for an address counted as surely met although it follows an `else`: for passwords, a redirect and Strict-Transport-Security.
- With every client trusted as a proxy, `LTD-HSTS-MISSING` (High) and `LTD-HSTS-LOST` came for right configurations.
- A malformed port such as `:443x` counted as the main port, so that the block could hide the main socket.

Five expected results in three tests of agent-85 were wrong for the same reasons and were corrected. Two tests and several cases are new. Their expected results were traced by hand.

**Open:**

- The new limitations in the README: `fastcgi.server` with a path as key, `LTD-HTTP-PLAIN` with every client trusted, a block after the `else` of another socket block, `server.use-ipv6` that cannot be read.
- A share and programs with one directory under two paths, as before.
- Strict-Transport-Security that stands in the block that opens the socket counts for all requests on it, also if this block follows an `else`.
- A condition on `remoteip` with `0.0.0.0/0` counts as a part of the requests for `LTD-DIR-LISTING`, so the finding is Low.
