# Report reviewer-74: openvpn-config-audit

Date: 2026-12-23. Independent static review of `crates/embedded-sec-openvpn-config-audit` and `specifications/openvpn-config-audit.md`. Nothing was compiled, run or tested. No state-changing git commands.

**Method.** The saved sources of OpenVPN 2.4.12, 2.5.11, 2.6.24 and 2.7.10 were read next to the crate. Read online in part, with a generic client name: `ssl_verify_openssl.c`, `proxy.c`, and OpenSSL 3.0.15 for the default checks of a certificate. Own Python scripts in the scratchpad compared the option table and searched for equal runs of words. No project code was run. One space in `src/option.rs` was changed with `sed`, all other changes with the edit tools.

## Compile errors

None found by reading, before or after the changes. Looked at on purpose: borrows and closures in `src/report.rs`, lifetimes of `pushed`, `Seen::directive` and `Directive::block`, `split_inclusive`, coercions in the tables of the tests, Rust 1.81. `rustfmt` will probably lay out some lines differently.

## Fixed

| Place | Error | Fix |
|---|---|---|
| `src/seen.rs:152`, `:157` | `ns-cert-type server` alone counted as proof of the server, with only a Low finding. In all four versions it accepts a certificate without a stated usage, and OpenSSL makes the same check anyway | also `SERVER-CHECK-UNCLEAR` (Medium) |
| `src/option.rs:627`, `src/seen.rs:114` | `peer-fingerprint` with an empty or commented list counted as a check. OpenVPN starts and checks nothing | `OPTION-REFUSED`, and `SERVER-NOT-VERIFIED` (High) stays |
| `src/option.rs`, row `peer-fingerprint` | two parameters were allowed; after `setenv opt` OpenVPN skips such a line | exactly one |
| `src/option.rs:664` | `setenv opt crl-verify FILE file` counted as active; OpenVPN skips it | only `dir` may follow |
| `src/text.rs:270` | `cipher none \` gave `LINE-BROKEN`, not `NO-ENCRYPTION`. OpenVPN ignores that backslash | the line feed is read as OpenVPN reads it, also inside `<connection>` |
| `src/report.rs:322` | `push "verb 7"`, `push "key-derivation ..."` and `push "setenv-safe ..."` were reported as refused by clients, which accept them | judged |
| `src/value.rs:103` | `compat-mode 2.3.6-x` was refused and the old defaults were not judged; `0.0.0` counted as old, but is off | read like OpenVPN |
| `src/value.rs:76` | `tls-ciphersuites TLS_SHA256_SHA256` (no encryption) and `COMPLEMENTOFDEFAULT` were not weak | added |
| `src/report.rs:614` | a password in `http-proxy-option CUSTOM-HEADER Proxy-Authorization ...` had no finding | `PASSWORD-IN-TEXT` |
| `src/report.rs:346` | `setenv API_TOKEN ...` had no finding | `PASSWORD-IN-TEXT` by the name of the variable |
| `src/report.rs:470` | `tls-version-min 1.4 or-highest` was refused; OpenVPN takes the newest version | nothing |
| `src/option.rs:594` | `<crl-verify>` was refused for 2.4 | accepted |
| `README.md`, "What to know" | "any client can pose as the server": OpenSSL refuses certificates limited to clients. "Other clients are accepted" with `remote-cert-tls client`: only certificates for both uses | corrected |
| `README.md`, "Before you change a configuration" | `verify-x509-name` without `name` compares the whole subject and cuts the client off; `remote-cert-tls` also needs a Key Usage; the account in `user` must be able to read the CRL | added |
| Specification | the same points; 2.7 without TLS starts with `allow-deprecated-insecure-static-crypto` | corrected |

Every code fix has a test. One expected result was changed on purpose: `ns-cert-type server`.

## Confirmed against the source

- All 324 option names, the ranges of parameters and versions, the 34 options of `<connection>`, and which options clients accept by push. The ranges are the union over the four versions.
- Role, defaults by version, block options, `verb 7`, and the text after `setenv opt`.
- The expected results of all tables in `tests/`, of the README example and of the unit tests were traced by hand. They agree with the code as it is now.

## Provenance

Runs of 5, 6 and 8 equal words between the 115 saved OpenVPN files and the crate with its specification: 75, 40 and 18. They are option names, names of TLS ciphers and usages, example file names, and a few everyday phrases. The longest are alphabetical lists of option names. `src/text.rs` finds words by slices, while OpenVPN's function is a state machine over single characters; names, order of checks and messages differ. No part had to be written anew. My own fixes were written after reading the original.

**In my technical reading, the licence review can be marked as done.** This is not legal advice. The files that only I read were not part of the word search. `registry/` still says PENDING; it is not mine to change.

## Open

See "Open" in `docs/validation.md`. The most important ones:

- `secret` with 2.7 without `allow-deprecated-insecure-static-crypto` does not start; only `STATIC-KEY` is reported.
- `username-as-common-name` or `auth-user-pass-optional` without a login method stops a server; no `CONFLICT`.
- `ignore-unknown-option` counts for the whole text, and parameter counts are not checked for the given version.
- `setenv` with other names, `echo`, `parameter` and `static-challenge` can hold secrets without a finding.
- First check on a running system: a client without any check, and one with an empty `<peer-fingerprint>`, against a server with a client certificate without extended key usage.

## Tests

22 unit, 33 integration, 4 property, 1 doc test, 1 fuzz target. Not executed. Confidence that the package compiles: medium. This is an estimate.
