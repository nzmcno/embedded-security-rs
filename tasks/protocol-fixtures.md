# Task protocol-fixtures

- Capability: protocol-fixtures (P2)
- Owner (agent id): agent-23
- Decision: RESEARCH → not yet justified (YAGNI); no package
- Package path: none
- Files authored: `specifications/protocol-fixtures.md`
- Tests authored: none
- Static review findings: fixture builders found in dns-observation, certificate-summary, network-flow-summary, wifi-ie-analysis, modbus-observation are all protocol-specific; no shared-protocol duplication yet; a shared dev-dependency would break per-package splittability.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: revisit when ≥ 3 packages duplicate builders for the same protocol (likely Ethernet/IPv4/UDP or DER TLV).
