---
name: defensive-protocol-analysis
description: Design receive-only, policy-driven protocol analysis that produces typed findings. Use for any parser + analysis package (Wi-Fi, BLE, DNS, DHCP, ARP, TLS, HTTP, industrial).
---

# Defensive protocol analysis

## Inputs
- Public protocol specification; capability scope; `standards/security.md`.

## Procedure
1. Separate layers: (a) bounded parser producing borrowed views, (b) policy struct supplied by the caller with documented defaults, (c) evaluator producing typed findings into a bounded sink.
2. Findings carry: stable code, severity, short static description, and evidence (field values, offsets) — never secrets or full payloads.
3. Distinguish "malformed" (violates spec), "deprecated/weak" (legal but risky), and "heuristic/advisory" (may be benign). Label heuristics as such.
4. Never generate traffic, never transmit, never attempt authentication or decryption. Analysis is on supplied data only.
5. Unknown code points are preserved and reported, not guessed.
6. Treat identifiers as personal data; provide masking hooks.

## Outputs
- Parser, policy, evaluator, finding types, tests for each finding.

## Stop conditions
- If a requested check requires active probing, transmission or key material, record it as out of scope.
