# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of `/etc/exports`, `/etc/exports.d/*.exports` and `nfs.conf`, one or several together: clients, rights, root squashing, flavours, TLS, directories, shares inside of others, versions, protocols, addresses, and texts that the manuals leave open; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent static review. More severe: `ro` behind `sec` and `rw` in the defaults, `anonuid` and `anongid` that are no number, unclear clients that may be everybody, large public networks, patterns such as `*.co.uk`. Less severe: patterns and large networks if the clients are proven. New: more directories of the system, homes and keys, patterns that hide later ones, `[nfsdcld]`, versions that do not read `rootdir`, `nfs.conf` or `/usr/etc`, `vers4=n` with 2.8.1 and 2.8.2. `rootdir` is limited to 256 bytes. No new codes; some messages changed.
