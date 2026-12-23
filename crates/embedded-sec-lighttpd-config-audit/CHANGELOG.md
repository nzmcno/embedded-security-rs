# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the text of `lighttpd.conf` and of included files, with a policy for addresses, version and firewall; table of the options and modules of lighttpd 1.4.85; 92 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review: ciphers without encryption or certificate in `ssl.cipher-list`; a condition that also follows an `else`; `url.access-allow` from another condition; modules that answer before `mod_redirect`; `server.bind = "/dev/stdin"`, `*` with `server.use-ipv6`, `server.port = 0`; a NUL byte in a comment; `\Q` and special groups in regular expressions; hidden files and `include`; `ssl.session-cache` is not an option. `LTD-FILE-NOT-INCLUDED` is Medium instead of Low.
- After the review:
  - `LTD-UPLOAD-RUNS` also sees programs in other conditions, one severity lower if in doubt.
  - `LTD-DIR-LISTING` is Medium instead of Low in a socket block, a condition on the scheme and a condition that everything fits.
  - If every client is trusted as a proxy, conditions on the scheme do not count. `LTD-CLIENT-CHOSEN` covers them.
  - `LTD-TLS-CERT` also for a socket block with TLS options of its own and only an outer `ssl.pemfile`.
  - Two socket blocks for one address are one socket with the TLS setting of the first.
  - An empty `url.access-allow` in the condition that refuses everybody else switches earlier lists off. One that cannot be read counts as if it had entries.
- Second independent static review, of these changes:
  - `LTD-UPLOAD-RUNS`: another host name or socket separates a share from programs only if the share has a directory of its own, and an empty list for one host does not switch the programs off for the others. A `cgi.assign` key such as `/run.cgi` counts as the end of a file name.
  - A second socket block for an address does not count as surely met after an `else`.
  - A trusted proxy for every client no longer gives `LTD-HSTS-MISSING` and `LTD-HSTS-LOST`.
  - A port that cannot be read is not the main port.
