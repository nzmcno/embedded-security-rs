# Report agent-72 — openvpn-config-audit

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| openvpn-config-audit (P2) | CREATE `embedded-sec-openvpn-config-audit` | crate, `specifications/openvpn-config-audit.md`, `tasks/openvpn-config-audit.md` |

No crate was found that judges an OpenVPN configuration. The comparison is in the specification. The crates were read in
part, the tools on GitHub were judged by their README.

## Sources

Source code of OpenVPN 2.4.12, 2.5.11, 2.6.24 and 2.7.10, and parts of the manuals. OpenVPN is GPL-2.0-only, so the
**licence review is PENDING**. The 324 option names were compared by text search with those in the four sources: none
missing, none extra. The version ranges differ on purpose for `client-cert-not-required`, `compat-names`,
`no-name-remapping` and `no-replay`: later versions still know the names, but refuse them.

## Decisions the task left open

- **Role.** Contradictions make it unclear, and then no rule for one side is used. A finding says so.
- **Version.** Without one, the options in the text narrow the range, and each rule takes the worst version left.
- **Neither TLS nor a static key** is High. Up to 2.6 OpenVPN then sends clear text.
- **`remote-cert-tls client` on a client** is as serious as no check. OpenVPN's own warning is silent there.
- **SHA-1 in `auth`, CBC ciphers, a missing `tls-cert-profile`** give no finding. Stated in the README.
- **Replaced lines** are judged as well, next to `OVPN-REPLACED`.
- Severities are the crate's own, and labelled so.

## Static self-review

All source, test, example and fuzz files were read for imports, types, borrows, exhaustive matches and Rust 1.81.
Expected values of the tests were derived by hand. By text search: each of the 71 codes is used in the source, listed
in the README and expected in a test; brackets are balanced; the licences equal the root copies; no complete header of
a private key is in the package.

Changed on the way:

1. A password or key block was not reported as a secret if the version does not accept the block. Now it is, with a
   test for 2.5.
2. An unused variant of `Opt` was removed.
3. The type of a closure parameter in `ciphers` was left to inference. It is written out now.
4. A condition with braces stood inside `prop_assert!`, which can read it as a format string. Moved out.
5. Two expected lengths in the tests of `text.rs` were wrong.
6. `connect-freq-initial` counted as an option for servers only. The source does not refuse it elsewhere.

## Unresolved issues and assumptions

- Nothing compiled, formatted or run. Most likely trouble spots: lifetimes of `Seen::directive` and `pushed`, the
  closures in `report.rs`, and the layout rustfmt wants.
- The numbers of parameters in the table were read from the source, not tried with OpenVPN.
- Rules for 2.4 and 2.5 come mostly from the source, not from the manual. The commits of these two tags were not
  looked up.
- Certificates, keys, CRLs, scripts and included files are not read. With `config`, findings about missing options may
  be wrong.
- `setenv`, `setenv-safe`, `echo` and `static-challenge` can hold secrets and give no finding. Stated in the README.
- Stack, flash and type sizes are estimates.
- Licences of proptest and libfuzzer-sys were taken from the repository's earlier check, not read again.

## Registry record

```json
{"id":"openvpn-config-audit","priority":"P2","decision":"CREATE","evidence":["https://crates.io/crates/corevpn-config","https://crates.io/crates/vortix","https://crates.io/crates/pq-doctor","https://crates.io/crates/nm-openvpn-sso","https://crates.io/crates/ovpnfile","https://github.com/sektioneins/ovpncc","https://github.com/OpenVPN/openvpn"],"gap":"No library without std found that judges the text of an OpenVPN configuration by side and version","target":"PORTABLE_NO_STD","license_review":"PENDING","owner":"agent-72","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-openvpn-config-audit","dependencies":[{"name":"proptest","version":"1 (dev)","license":"MIT OR Apache-2.0","optional":false},{"name":"libfuzzer-sys","version":"0.4 (fuzz only)","license":"(MIT OR Apache-2.0) AND NCSA","optional":false}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":30,"tests":"20 unit, 34 integration (4 of them proptest), 1 doc test, 1 fuzz target; not executed"}
```
