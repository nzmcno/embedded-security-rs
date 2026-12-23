# reviewer-84 — lighttpd-config-audit, change of agent-85

Date: 2026-12-23. Independent review of commit `ff5977d` in `crates/embedded-sec-lighttpd-config-audit`. Method: reading and tracing by hand. **Nothing was compiled or run**: no cargo, rustc, tests, examples or scripts of the repository, no state-changing git. The rest of the package was read only where the change touches it.

| | Result |
|---|---|
| Compile errors in the change | 0 found |
| Wrong expected results in the change | 5, in 3 tests |
| Definite errors in behaviour | 6, all fixed |
| Compiles (estimate from reading) | about 90 percent |

Tests now, counted by text search: 37 unit, 57 integration (4 of these property tests), 1 documentation test, 1 fuzz target. Before: 37 and 55. 92 finding codes, all in the README.

## Fixed

| Place | Error | Fix |
|---|---|---|
| `src/handlers.rs` `runner`, `src/access.rs` | **silent:** a WebDAV share for one host or socket and programs for another gave nothing. By default both serve the same `server.document-root`, so a file is written by one and run by the other | only another path separates for certain. A host or socket does so only if the share has a directory of its own (`own_root`). Else `LTD-UPLOAD-RUNS`, one step lower |
| `src/handlers.rs` `runner` | **silent:** an empty list in a block for a host or socket, or after an `else`, switched the outer programs off for all requests | off only if the condition looks at the path alone, is always met, or belongs to the directory of the share |
| `src/handlers.rs` `runner` | **silent:** `cgi.assign` keys that begin with `/` were left out as URLs. `mod_cgi` compares them with the end of the file path, so `/run.cgi` can be an uploaded file | left out only if the key ends with `/`. FastCGI and SCGI as before |
| `src/access.rs` `covers`, `src/listen.rs` `redirects`, `src/tls.rs` `has_strict_header` | **false protection:** a second block for an address counted as surely met, also after an `else` | not after an `else` |
| `src/tls.rs` | **wrong High and Medium:** `LTD-HSTS-MISSING`, `LTD-HSTS-LOST` if every client is trusted as a proxy. Only a client that lies about the scheme misses the header | the condition on the scheme counts here. Redirects and passwords stay as agent-85 made them |
| `src/listen.rs` `split` | a malformed port (`:443x`) became the main port, so the block could take the place of the main socket and hide it | the address is not known then |

The first two contradict `docs/design.md`, which said that writing and running a file share the host and the socket. README, design, validation, CHANGELOG, notices and specification were corrected.

Tests changed: `programs_in_other_conditions`, `programs_on_other_sockets`, `forwarded_schemes`. New: `a_share_with_a_directory_of_its_own`, `programs_that_are_switched_off_for_some_requests`. New cases in `webdav`, `a_rule_in_a_second_block_for_the_address`, `a_block_with_the_same_address_is_one_socket`, `plain_http`, `certificate_of_a_block`, `strict_transport_security`, and in the unit test `addresses`.

## Checked, no error found

- **Leftovers** of the part that was taken out: no unused function or import, no reference to a missing code, counts and numbering agree.
- **`url.access-deny` and `url.access-allow`:** lists are replaced one by one, entries in the second hide the first, as in `mod_access.c`.
- **Sockets:** first block per address, comparison in binary form, `*` as IPv4, `[]`, no port, blocks inside other conditions: as in `network.c` (1.4.46 to 1.4.85).
- **Certificate of a block:** right in the eight releases read. `ssl.use-sslv2` and `ssl.use-sslv3` count up to 1.4.67 only. The code does this already, since the reader does not keep them for newer versions. A test case was added.
- **Forwarded scheme:** the three ways that are named do change the scheme.
- **Conditions:** `is_apart_from` and `is_for_everything` with their tests.
- **Severities:** agree with the README. Samba and dnsmasq have no finding of the same kind, only the meaning of the steps could be compared; it agrees.
- **Provenance:** facts only. No text or order of a list from lighttpd was found in the change.

## Open

- `fastcgi.server` and `scgi.server` with a URL as key are not compared with the path of a share. In the README.
- One directory under two paths (`alias.url`, links): nothing is reported, as before.
- `LTD-UPLOAD-RUNS` can come once too often: host names whose directories the text does not show, or any `alias.url` in the text.
- With every client trusted as a proxy, `LTD-HTTP-PLAIN` appears although honest clients are led to HTTPS. A judgement of agent-85, kept.
- A socket block after the `else` of another socket block is always met, but does not count as such.
- Strict-Transport-Security in the block that opens the socket counts for all requests, also after an `else`.
- `server.use-ipv6` that cannot be read counts as off when addresses are compared.
- `LTD-DIR-LISTING` is Low for `$HTTP["remoteip"] == "0.0.0.0/0"`.
- `ssl.*` options that are not judged, and the second block of an address, in `LTD-TLS-CERT`. In the README.

## Not checked

- Anything with a running lighttpd. `docs/validation.md` has a new step for the first and third error.
- Formatting and lints. Sizes on a target.
- My own corrections have not been read by anybody else. The registry needs the new test counts.
