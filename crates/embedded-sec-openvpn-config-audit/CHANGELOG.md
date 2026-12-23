# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of server and client configurations of OpenVPN 2.4 to 2.7, with defaults by version, server identity, ciphers, TLS versions, pushed options, management interface, programs, and secrets in the text, fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- After independent review: `ns-cert-type server` alone no longer counts as proof of the server; an empty `peer-fingerprint` is reported and does not count; a backslash at the end of a line is read as OpenVPN does; `crl-verify FILE` with another word than `dir` is refused, and `<crl-verify>` is accepted for 2.4; pushed `verb`, `setenv-safe`, `key-derivation`, `protocol-flags` and `keysize` are judged; passwords in proxy headers and in `setenv` with a telling name are reported; more weak TLS cipher lists; `compat-mode` and `tls-version-min ... or-highest` read as OpenVPN does; corrected advice in the README.
