# Task tls-policy

- Capability: tls-policy (P0): evaluate negotiated TLS parameters and certificate facts against an explicit policy
- Owner (agent id): agent-07
- Decision: CREATE (no runtime dependencies; crate-local `CertificateFacts`, documented mapping from `embedded-sec-certificate-summary`)
- Package path: `crates/embedded-sec-tls-policy/`
- Specification: `specifications/tls-policy.md`
- Files authored: 27 (Cargo.toml; src/{lib,error,protocol,cipher,group,sigscheme,hostname,facts,finding,policy,evaluate}.rs; tests/{session,certificate,never_panics}.rs; examples/assess_session.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md). No fuzz target, because the crate has no byte parser.
- Tests authored: 24 unit tests (table sortedness and lookups, Unknown fallbacks, protocol ranks, hostname validation and RFC 6125 wildcard rules, finding capacity); 29 integration tests (deprecated protocols, weak/CBC/no-FS/non-recommended suites, groups, signature schemes, RSA/EC/DH sizes, SHA-1/MD5, expiry/not-yet-valid with skew boundaries, validity length, SAN missing/truncated, hostname mismatch, self-signed, CA on leaf); proptest never-panics
- Static review findings: see `reports/agent-07.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review and commit; verify the default maximum leaf validity against the current CA/Browser Forum Baseline Requirements; add IP-address SAN matching if needed
