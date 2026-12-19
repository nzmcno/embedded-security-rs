# Task http-policy

- Capability: http-policy (P0): analyse supplied HTTP response headers and Set-Cookie attributes against an explicit policy
- Owner (agent id): agent-07
- Decision: CREATE analyzer; WRAP `httparse` 1.10.1 behind the optional `httparse` feature for raw HTTP/1.x response heads
- Package path: `crates/embedded-sec-http-policy/`
- Specification: `specifications/http-policy.md`
- Files authored: 30 (Cargo.toml; src/{lib,error,bytes,header,hsts,csp,cookie,finding,policy,analyze,raw}.rs; tests/{headers,raw_response,never_panics}.rs; examples/audit_headers.rs; fuzz/Cargo.toml + fuzz_targets/{header_values,raw_response}.rs; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, .gitignore, docs/design.md, docs/validation.md)
- Tests authored: 28 unit tests (byte helpers, header names, HSTS, CSP tokenizer and limits, Set-Cookie parsing and limits, findings, referrer tokens, duplicate slots, raw parsing); 19 header/cookie integration tests (HSTS, CSP, XCTO, XFO/frame-ancestors, Referrer-Policy, version disclosure, CORS, cookie attributes, Domain scope, prefixes, duplicates, header-count and value-length boundaries, no cookie value in output); 2 raw-head tests (feature `httparse`); 2 proptests; 2 fuzz targets
- Static review findings: see `reports/agent-07.md`
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: coordinator review and commit; later phase runs the `docs/validation.md` commands; consider policy presets for HTML pages vs. APIs and a bounded public-suffix subset
