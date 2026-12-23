# Changelog

## 0.1.0 — unreleased

- Initial experimental source: audit of the text of `dnsmasq.conf` and of further files, with a policy for interfaces, version and firewall; table of the 193 options of dnsmasq 2.93; 80 finding codes; fuzz target. Not compiled, tests not run, hardware compatibility unverified.
- Independent review: empty limits next to `local-service`, empty `user` and `group`, `listen-address` without an address, root anchors with an unknown key tag or missing next to other anchors, `dhcp-relay` with `*`, large `leasequery` ranges and odd paths to `/tmp` are reported now. No more false alarm for `local-service=host` without outside interfaces, and for an empty proxy setting in `dhcp-option`.
