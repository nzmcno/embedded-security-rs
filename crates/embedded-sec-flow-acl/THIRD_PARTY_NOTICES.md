# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev-dependency | `1` | MIT OR Apache-2.0 | https://github.com/proptest-rs/proptest | 2026-12-23: Cargo.toml, LICENSE-MIT and LICENSE-APACHE of 1.12.0 read (local copy) |
| libfuzzer-sys | fuzz harness only (`fuzz/`) | `0.4` | (MIT OR Apache-2.0) AND NCSA | https://github.com/rust-fuzz/libfuzzer | 2026-12-23: read in the 0.4.13 archive (Cargo.toml, LICENSE-MIT, LICENSE-APACHE; no NCSA text file) |

No runtime dependencies. No code was copied from any dependency or tool; no firewall source code
(iptables, nftables, Firewall Builder or other) was consulted.

Publications consulted (cited, not copied):

- E. Al-Shaer, H. Hamed, R. Boutaba, M. Hasan, "Conflict Classification and Analysis of Distributed
  Firewall Policies", IEEE JSAC 23(10), 2005, pp. 2069-2084, doi:10.1109/JSAC.2005.854119. The rule
  relations and anomaly definitions are reimplemented from the text. The structure of the example policy
  in figure 1 is used as a test case, with all addresses replaced by documentation ranges.
- RFC 4632 (IPv4 CIDR), RFC 4291 sections 2.3 and 2.5.5.2 (IPv6 prefixes, IPv4-mapped addresses).
- RFC 4942 section 2.2 (security problems of IPv4-mapped addresses on the wire).
- RFC 791 section 3.2, RFC 8200 section 4.5, RFC 1858, RFC 7112 section 4 (fragments and packet filters).
- RFC 5737, RFC 3849 (documentation address ranges).
