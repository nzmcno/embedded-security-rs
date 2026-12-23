# Task crl-inspect

- Capability: crl-inspect (P2) - offline inspection of a supplied DER X.509 CRL and lookup of a certificate in it; no signature verification
- Owner (agent id): agent-34 (continues the work of a stopped worker)
- Decision: CREATE (`x509-cert` 0.3.x and `x509kit` exceed the 1.81 MSRV floor, `x509-cert` 0.2.x needs `alloc`, `rustls-webpki` rejects the CRLs an inspection tool must describe)
- Package path: crates/embedded-sec-crl-inspect/
- Files authored (33 in the crate): Cargo.toml; src/{lib,error,der,integer,oid,time,name,extension,entry,crl,lookup,finding,assess}.rs; tests/{common/mod,parse,lookup,assess,never_panics}.rs; examples/inspect_crl.rs; fuzz/{Cargo.toml,fuzz_targets/parse_and_lookup.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE (identical to root), docs/{design,validation}.md, .gitignore; plus specifications/crl-inspect.md and reports/agent-34.md
- Tests authored: 50 unit + 70 integration + 5 proptest properties + 1 fuzz target. Byte-commented 184-octet CRL; truncation at every offset; every finding and caveat on and off; 2049/2050 boundary; indirect CRL attribution
- Static review findings: see reports/agent-34.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: independent static review, then compile and test at MSRV 1.81 and compare with `openssl crl -text` on locally generated test CRLs (docs/validation.md)
