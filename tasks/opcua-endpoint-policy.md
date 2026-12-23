# Task opcua-endpoint-policy

- Capability: opcua-endpoint-policy (P2) - which endpoints of the operator's own OPC UA server are weak, judged from the endpoint descriptions it returns
- Owner (agent id): agent-61
- Decision: CREATE (`async-opcua`, `opcua`, `opcua-kit`, `zerodds-opcua-server` decode or fetch the list, but none was found that judges it)
- Package path: crates/embedded-sec-opcua-endpoint-policy/
- Scope: both inputs of v1 are done, typed and OPC UA Binary
- Files authored: Cargo.toml; src/{lib,assess,endpoint,error,finding,list,policy,protection,security_policy,transport,wire}.rs; tests/{common/mod,assess,decode,properties,redaction}.rs; examples/assess_endpoints.rs; fuzz/{Cargo.toml,fuzz_targets/endpoint_list.rs}; README, AGENTS, SECURITY, CONTRIBUTING, CHANGELOG, THIRD_PARTY_NOTICES, LICENSE-MIT, LICENSE-APACHE, docs/{design,validation}.md, .gitignore; plus specifications/opcua-endpoint-policy.md and reports/agent-61.md
- Tests authored: see crates/embedded-sec-opcua-endpoint-policy/docs/validation.md
- Static review findings: see reports/agent-61.md; independent review: reports/reviewer-60.md
- Validation: NOT_RUN
- Commit SHA: none (coordinator commits)
- Next action: compile and test at MSRV 1.81; compare with the lists of an open62541 and a UA-.NETStandard test server
