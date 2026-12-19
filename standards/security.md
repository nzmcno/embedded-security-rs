# Security standard

## Scope

Packages support **authorized** assessment, defensive diagnostics, interoperability and offline analysis of data the operator is permitted to process. Excluded from the backlog and from code: credential theft or cracking, covert interception, exploit delivery, payload generation, persistence, evasion, destructive or flooding traffic, unauthorized access, credential/tag cloning, deauthentication or jamming. Receive-only, metadata-level analysis is the default.

## Rules

- Never implement cryptographic primitives. Use RustCrypto (`sha2`, `hmac`, `digest`, `subtle`, `zeroize`) or other established crates.
- Never log, `Debug`-print or `Display` secrets, keys, passwords, PSKs or full payloads. Use redacting `Debug` impls.
- Identifiers (MAC, BD_ADDR, IP, serial numbers) are treated as personal data: offer truncation or keyed pseudonymisation before export.
- Treat every input as adversarial: bounds-checked parsing, no panics, bounded work.
- `#![forbid(unsafe_code)]` in portable crates. Adapters needing `unsafe` isolate it in one module with `// SAFETY:` invariants.
- Fixtures are synthetic or explicitly redistributable. No real captures, device identifiers, customer data, private URLs or credentials anywhere in the repository.
- Findings describe observed configuration and its risk; they do not include exploitation steps.
