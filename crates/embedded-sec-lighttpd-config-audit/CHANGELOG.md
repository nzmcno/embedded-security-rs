# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the text of `lighttpd.conf` and of included files, with a policy for addresses, version and firewall; table of the options and modules of lighttpd 1.4.85; 92 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: ciphers without encryption or certificate in `ssl.cipher-list`; a condition that also follows an `else`; `url.access-allow` from another condition; modules that answer before `mod_redirect`; `server.bind = "/dev/stdin"`, `*` with `server.use-ipv6`, `server.port = 0`; a NUL byte in a comment; `\Q` and special groups in regular expressions; hidden files and `include`; `ssl.session-cache` is not an option. `LTD-FILE-NOT-INCLUDED` is Medium instead of Low.
