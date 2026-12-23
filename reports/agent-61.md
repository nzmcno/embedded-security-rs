# Report agent-61 — opcua-endpoint-policy

Date: 2026-12-23. Phase: authoring only. Nothing was compiled, run or tested. No state-changing git commands. Only
owned paths were written; downloads went to the session scratchpad.

## Decision

| Capability | Decision | Output |
|---|---|---|
| opcua-endpoint-policy (P2) | CREATE `embedded-sec-opcua-endpoint-policy` | crate, `specifications/opcua-endpoint-policy.md`, `tasks/opcua-endpoint-policy.md` |

No crate was found that judges endpoint descriptions. The comparison is in the specification. Both inputs of the task
are done: typed descriptions, and the binary array of a GetEndpoints response.

## Sources

Parts 4 and 6 (v1.05), the type dictionary of UA-Nodeset, the profile page (group "UACore 1.05", through its public JSON
interface), the BSI analysis v1.2, and the bulletins on CVE-2024-42512 and -42513. All read on 2026-12-23. Client
behaviour comes from reading open62541 v1.5.11, async-opcua 0.20.1 and UA-.NETStandard 2.0.4.

What the profile page showed: besides `Basic128Rsa15` and `Basic256`, all eight ECC policies of the first generation are
deprecated. For two of them the page says that no application shall support them; for six it names no weakness.

## Decisions the task left open

- **Discovery endpoint.** A description cannot show that sessions are refused. An empty token list or the application
  type DiscoveryServer lowers the finding to `OPCUA-DISCOVERY-LIKELY` (Low); a finding always stays.
- **HTTPS and WebSocket.** Mode None there is "TLS only" (Low), not "no protection". With an `http` or `ws` URL it is
  no protection. Without a URL it is unknown.
- **Inherited token policy on HTTPS** counts as not encrypted by itself. Parts 4 and 6 can be read differently here.
- **Reverse connect** does not show in a description. Stated as a limitation.
- **Null and empty** are the same; lengths below -1 are an error, unlike in open62541 and UA-.NETStandard.
- **Deprecated without a stated weakness** is Low (`Superseded`), so that a plant does not replace a sound policy in a
  hurry.
- Severities, limits and the order used for comparisons are the crate's own, and labelled so.

## Static self-review

Checked by reading: all source, test, example and fuzz files, for imports, types, borrows, const functions, exhaustive matches,
Rust 1.81, and README against the code. Expected values of the tests were derived by hand. The 32 codes were compared
with README, tests and documents by text search.

Changed on the way:

1. An anonymous session, or a certificate without proof, was graded lower whenever the client application has to
   authenticate, even with a deprecated policy. Now only with one that is not `Deprecated`. With a test for the
   anonymous session.
2. The token loop held two mutable borrows of the run state. Rewritten with small methods.
3. An integer literal in a test array had no type that fits; it is typed now.
4. README: the text on CVE-2024-42512 spoke of servers in general. The bulletin covers UA-.NETStandard. It also says
   that the update closes channels if it detects an attack; this is now in the advice.
5. `hints_at_discovery_only` returns a `bool`; its documentation now says what `false` means.

## Unresolved issues and assumptions

- Nothing compiled, formatted or run. Most likely trouble spots: the closure passed to `token_findings`, lifetimes in
  `EndpointList::decode`, strategy types in `tests/properties.rs`, and the layout rustfmt wants.
- The release status of the policies will age. The date is in code, README and specification.
- `Unknown(i32)` prints an undefined number. In a damaged input it can be four octets of some text. Documented.
- The response header is not decoded; README gives its usual size and tells the caller to check it.
- Table 189 of Part 4 was applied to issued tokens as well as to passwords.
- Whether a server with `Basic128Rsa15` is open to CVE-2024-42512 depends on its implementation. The policy is High
  anyway.
- `opcua` 0.12.0 and the two red team tools were not opened. The BSI analysis was read from a mirror of the OPC
  Foundation.
- Licences of proptest and libfuzzer-sys were taken from the repository's earlier check, not read again.

## Registry record

```json
{"id":"opcua-endpoint-policy","priority":"P2","decision":"CREATE","evidence":["https://reference.opcfoundation.org/Core/Part4/v105/docs/7.14","https://reference.opcfoundation.org/Core/Part6/v105/docs/7.4.1","https://profiles.opcfoundation.org/","https://crates.io/crates/async-opcua","https://crates.io/crates/opcua-kit","https://crates.io/crates/zerodds-opcua-server"],"gap":"No crate found that turns the endpoint descriptions of an OPC UA server into findings","target":"PORTABLE_NO_STD","license_review":"DONE","owner":"agent-61","repo":"https://github.com/nzmcno/embedded-security-rs/tree/main/crates/embedded-sec-opcua-endpoint-policy","dependencies":[{"name":"proptest","version":"1 (dev)","license":"MIT OR Apache-2.0","optional":false},{"name":"libfuzzer-sys","version":"0.4 (fuzz only)","license":"(MIT OR Apache-2.0) AND NCSA","optional":false}],"status":"STATIC_REVIEWED","validation":"NOT_RUN","files":31,"tests":"36 unit, 36 integration (3 of them proptest), 1 fuzz target; not executed"}
```
