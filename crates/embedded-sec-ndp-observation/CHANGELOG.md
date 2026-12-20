# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Dependency-free `parse_ndp` (RFC 4861 RS/RA/NS/NA/Redirect) with option framing checks and typed option decoding (SLLA, TLLA, Prefix Information, Redirected Header, MTU, Route Information, RDNSS, DNSSL with bounded label decoding, Captive Portal, PREF64, unknown).
- In-house ICMPv6 checksum (`icmpv6_checksum`, `verify_icmpv6_checksum`) with hand-derived known answers.
- `validate` with the RFC 4861 §6.1.1/§6.1.2/§7.1.1/§7.1.2/§8.1 and RFC 6980 rules.
- `NdpMonitor<N, R, P, D>` with typed, severity-ranked findings (rogue RA, router deprecation, configuration changes, prefix lifecycle, allowlists, MTU < 1280, NA mapping changes and flip-flops, DAD conflicts, Redirects), deterministic expiry and counted eviction. Bounded `Findings<M>` output.
- Fuzz target `observe_ndp`; proptest no-panic properties.
- Static review (reviewer-29): Router Advertisement SLLA now learned as a neighbour binding (`LearnSource::RouterAdvertisement`) as documented; `Violation` implements `core::error::Error`; test temporary-lifetime fix in `tests/parse.rs`.
