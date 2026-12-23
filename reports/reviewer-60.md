# reviewer-60 — opcua-endpoint-policy

Date: 2026-12-23. Method: reading and tracing by hand. No cargo, rustc, rustfmt, tests, examples or repository scripts were
run; no state-changing git commands. Text edits were made with inline Python replacements that ran no repository code. The
compile statement is an **estimate**.

| Package | Scope | Compile errors | Logic errors fixed | README errors fixed | Compiles (estimate) |
|---|---|---|---|---|---|
| embedded-sec-opcua-endpoint-policy | all | 0 found | 5 | 4 | high |

## Fixed in the code

1. `src/protection.rs`, `token_algorithm`: an inherited policy gave `Encrypted` for a password although the transport was
   unknown, contradictory, or a WebSocket without profile. With JSON inside, the crate's own rule says that it is not
   encrypted. Now `Unknown`, with `OPCUA-TOKEN-PROTECTION-UNKNOWN`.
2. Same function: an ECC or RSA-DH token policy with mode Sign and policy None gave `Encrypted`, although policy None
   leaves no secure channel. Now `NotAllowed`; `Unknown` with an invalid mode or an unknown endpoint policy.
3. `src/protection.rs`, `hints_at_discovery_only`: a server that called itself DiscoveryServer got Low for an unprotected
   endpoint, also with password or certificate policies in the list. Now the hint needs an empty list or nothing but
   anonymous policies. The OPC Foundation's UA-LDS returns exactly one anonymous policy, so it keeps the hint.
4. `src/assess.rs`, `Overview::add`: `OPCUA-NO-STRONG-ENDPOINT` was Low if every endpoint had an empty token list. A server
   that is no discovery server needs an endpoint for sessions, so the hint contradicts itself there. Now Medium.
5. `src/assess.rs`, `compare`: the level of a discovery endpoint was never compared. A mode None endpoint ranked above a
   strong one gave nothing but the Low hint. Now `OPCUA-LEVEL-ORDER`.

## Fixed in README, specification and design notes

6. `securityPolicyNoneDiscoveryOnly`: the header of open62541 v1.5.11 allows it only if no endpoint with policy None is in
   the list. The README recommended it for exactly such an endpoint.
7. Adding a strong endpoint, or correcting levels, can move clients that choose by level to an endpoint whose certificate
   they do not trust yet. They then lose the server. Now in step 2 and in the advice on levels.
8. Changing passwords (step 5) and giving a token policy a real security policy can lock clients out. Now stated.
9. The promise that no text reaches any output now names its exception (`Unknown(i32)` in a damaged input).

Also: how often token policies are read, the open62541 entry for a null token list, UA-LDS in `THIRD_PARTY_NOTICES.md`.

Tests: 4 functions added, 3 extended. One expectation changed from Low to Medium (item 4).

## Checked without a finding

- Compile points named by the author: the closure for `token_findings`, lifetimes in `decode` and both iterators, strategy
  types, `const fn` at 1.81, variants called `None`, exhaustive matches.
- Field order of EndpointDescription, ApplicationDescription and UserTokenPolicy; smallest sizes 50, 25 and 20; null and
  empty; counts against the input; budget; trailing octets; type ID `01 00 AF 01` and a header of 24 octets.
- Profile page, group 171: 30 policy URIs, status and dates as in the specification. `ECC_curve25519` and `ECC_curve448`
  carry the note that no application shall support them; the other six deprecated ECC policies carry no such note.
- Both bulletins, version 1.5.374.158, and the BSI statement on mode Sign.
- `highest: None` only without any finding. 32 codes. At most 8 findings per endpoint and 4 per token policy.
- Both licence files are identical to those in the repository root.

## Decision on `Unknown(i32)`

Kept. An endpoint list holds names and URLs, no password or key. No finding prints the number, and typed input has no offset.

## Open

- Unknown or SOAP profile, mode None, `opc.tcp` or `http` URL: `Unknown` (Medium) where High would be possible.
- A WebSocket without TLS shares the comparison of levels with TCP.
- `Basic128Rsa15` may also endanger strong endpoints that use the same certificate; the draft profile entry points that
  way. No finding says so.
- Statements on async-opcua 0.20.1 and UA-.NETStandard 2.0.4 were not checked again.
- The layout that rustfmt wants was not checked by a tool.
