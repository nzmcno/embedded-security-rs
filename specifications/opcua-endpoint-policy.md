# Specification: embedded-sec-opcua-endpoint-policy

| Field | Value |
|---|---|
| Priority | P2 |
| Decision | CREATE |
| Target | PORTABLE_NO_STD |
| Status | STATIC_REVIEWED |
| Validation | NOT_RUN |
| Owner | agent-61 |
| Date | 2026-12-23 |

## Problem

An OPC UA server tells every client, before any login, how it can be reached: security mode, security policy, accepted
user tokens and transport of each endpoint. An operator wants to know from that list which ways into their own server
are weak: endpoints without protection, withdrawn policies, passwords in clear text, and weak endpoints next to strong
ones.

The crate judges a list that the operator already has. It opens no connection and sends nothing.

## Non-goals

- No GetEndpoints request, no network access, no login.
- No parsing or checking of the server certificate. Only "is there one".
- No judgement of TLS itself (version, certificate, proxies).
- No PubSub, no Global Discovery Server, no FindServers.
- No statement about what the server really accepts. The input is what the server says about itself.

## Evidence of gap

Checked on 2026-12-23 through the crates.io API (`opcua`, `opc-ua`, `opcua security`, `opcua endpoint`, `opcua-types`)
and a GitHub repository search (Rust, "opcua security"). A negative search is not proof of absence. Sources were read,
nothing was built.

| Crate | Licence | `no_std` | Endpoint descriptions | Judges them |
|---|---|---|---|---|
| `async-opcua` 0.20.1, `async-opcua-types` 0.20.1 | MPL-2.0 | no attribute found in `lib.rs` | client, server and all types, with allocation | no; the client refuses some combinations when it connects |
| `opcua` 0.12.0, `opcua-types` 0.9.1 | MPL-2.0 | not checked | the older code base that `async-opcua` continues | not checked |
| `opcua-kit` 0.2.0 | MIT OR Apache-2.0 | only its `pubsub` codec | fetches and decodes the list, with `std` | no |
| `zerodds-opcua-server` 1.0.0-rc.7 | Apache-2.0 | yes, with `alloc`; Rust 1.88 | decodes `GetEndpointsResponse` into `Vec` | not seen |
| `nanoua` 0.1.0 | GPL-3.0-or-later | yes | a server, not an auditor (README only) | not seen |
| `tpt-protocol-opcua` 0.1.0 | MIT OR Apache-2.0 | yes, with `alloc` | none, message frames only | no |
| `scadaver` 1.8.0, `casket` 0.1.4 | non-standard | not checked | red team tools, not opened | not applicable |

Why CREATE: no crate was found that turns endpoint descriptions into findings. MPL-2.0 and GPL-3.0 are not on the list
of licences this repository accepts without review, so there is no bridge to those crates. A caller who already uses
one of them fills the typed input.

## Sources

All read on 2026-12-23.

| Source | Used for |
|---|---|
| OPC 10000-4 v1.05, 5.5.1, 5.5.4, 5.7.2, 5.7.3, 7.2, 7.4, 7.14, 7.20, 7.33, 7.40.2, 7.40.4 (Table 189), 7.40.5, 7.41, 7.42 | meaning of the fields, rules for tokens, discovery |
| OPC 10000-6 v1.05, 5.2.2.4, 5.2.2.7, 5.2.2.14, 5.2.4, 5.2.5, 5.2.6, 7.1.3, 7.2, 7.4.1, 7.5 | binary encoding, transports, reverse connect |
| `Opc.Ua.Types.bsd` and `NodeIds.csv` of OPCFoundation/UA-Nodeset, branch `latest` | order of the fields, encoding IDs |
| profiles.opcfoundation.org, profile group "UACore 1.05" (ID 171), read through its public JSON interface | URIs and release status |
| BSI, OPC UA Security Analysis, version 1.2 of 01/06/2022, 5.3.2 to 5.4 | what modes None and Sign protect against |
| OPC Foundation bulletins CVE-2024-42512 and CVE-2024-42513, both of 9 February 2025 | Basic128Rsa15; HTTPS endpoints |

### Security policies on the profile page

URIs start with `http://opcfoundation.org/UA/SecurityPolicy#`. "Date" is the page's date of last change of the entry,
which need not be the date of deprecation.

| Status on the page | Names (date) |
|---|---|
| released | `None` (2021-12-10), `Basic256Sha256`, `Aes128_Sha256_RsaOaep`, `Aes256_Sha256_RsaPss` (2024-01-09), `RSA_DH_AesGcm`, `RSA_DH_ChaChaPoly` (2026-05-15), and `ECC_x_AesGcm`, `ECC_x_ChaChaPoly` for x = `nistP256`, `nistP384`, `brainpoolP256r1`, `brainpoolP384r1`, `curve25519`, `curve448` (2026-05-15 to 2026-08-05) |
| deprecated, note names SHA-1 | `Basic128Rsa15` (2026-12-15), `Basic256` (2024-01-09) |
| deprecated, note says no application shall support it | `ECC_curve25519`, `ECC_curve448` (2024-03-12) |
| deprecated, no weakness named | `ECC_nistP256`, `ECC_nistP384`, `ECC_brainpoolP256r1`, `ECC_brainpoolP384r1`, `ECC_curve25519_ChaCha20Poly1305`, `ECC_curve448_ChaCha20Poly1305` (2026-05-15) |
| released, for PubSub | `PubSub-Aes128-CTR`, `PubSub-Aes256-CTR` (2022-03-10) |

So the first generation of ECC policies is deprecated too. A second, draft entry for `Basic128Rsa15` of 2026-12-15
speaks of known vulnerabilities.

### Transport profiles

URIs start with `http://opcfoundation.org/UA-Profile/Transport/`.

| Names | Status |
|---|---|
| `uatcp-uasc-uabinary`, `https-uabinary`, `https-uasoapxml`, `https-uajson`, `wss-uasc-uabinary`, `wss-uajson` | released |
| `https-uajson-openapi`, `wss-uajson-openapi` | release candidate |
| `soaphttp-wssc-uaxml`, `soaphttp-wssc-uabinary`, `soaphttp-wssc-uaxml-uabinary` | deprecated (in the groups 1.03 and 1.04; not in 1.05) |

## Public API (sketch)

```rust,ignore
EndpointDescription::new(SecurityMode, policy_uri: &str)
    .with_endpoint_url(&str).with_transport_profile_uri(&str).with_tokens(&[UserToken])
    .with_server_certificate(CertificatePresence).with_security_level(u8)
    .with_application_type(ApplicationType)
UserToken::new(TokenType).with_security_policy_uri(&str)
EndpointList::new(&[EndpointDescription])
EndpointList::decode(&[u8], &DecodeLimits) -> Result<EndpointList, DecodeError>
assess::<N>(&EndpointList, &Policy, &mut Findings<N>) -> Assessment
```

Strings are turned into enums in the constructors, so the typed input holds no text.

## Input/output formats

Binary input: the field `Endpoints` of a `GetEndpointsResponse` in OPC UA Binary: Int32 count, then the elements, all
little-endian. The response header in front of it is not decoded.

| Structure | Fields in order | Smallest size in octets |
|---|---|---|
| EndpointDescription | EndpointUrl, Server, ServerCertificate, SecurityMode (Int32), SecurityPolicyUri, UserIdentityTokens[], TransportProfileUri, SecurityLevel (Byte) | 4+25+4+4+4+4+4+1 = 50 |
| ApplicationDescription | ApplicationUri, ProductUri, ApplicationName, ApplicationType (Int32), GatewayServerUri, DiscoveryProfileUri, DiscoveryUrls[] | 4+4+1+4+4+4+4 = 25 |
| UserTokenPolicy | PolicyId, TokenType (Int32), IssuedTokenType, IssuerEndpointUrl, SecurityPolicyUri | 5 x 4 = 20 |

String, ByteString and array: Int32 length; -1 is null, 0 is empty. Other negative lengths are an error here.
LocalizedText: mask octet, bit 0 locale, bit 1 text.

Output: `Findings<N>` with stable codes, severity and the index of endpoint and token; `Assessment` with counts.

## Rules

### What protects the messages

| Transport | TLS | OPC UA security applies to messages |
|---|---|---|
| `opc.tcp` | no | yes |
| HTTPS, all encodings | yes; no if the URL is plain `http` | no (Part 6, 7.4.1) |
| WebSocket with UA-SC | yes; no if the URL is plain `ws` | yes |
| WebSocket with JSON | yes; no if the URL is plain `ws` | no (Part 6, 7.5.1) |
| SOAP/HTTP, unknown, contradiction between profile and URL | unknown | unknown |

Mode None gives nothing. Policy None gives nothing, whatever the mode says. Mode Sign or SignAndEncrypt with an unknown
policy is unknown.

### User tokens

The token's own policy counts; null or empty means the one of the endpoint (Part 4, 7.41).

| Token | Algorithm in effect | Result |
|---|---|---|
| user name, issued token | a real one | encrypted |
| | None | clear text, unless the messages are encrypted; then it depends on the channel only |
| | inherited on HTTPS | counted as None: Part 6, 7.4.1 wants it stated explicitly |
| certificate | a real one | signed |
| | None | no proof of possession asked for |
| user name, issued token | inherited, and not known whether there is a secure channel | unknown |
| any but anonymous | ECC or RSA-DH with mode None (Part 4, 7.41) or policy None (this crate) | not allowed |
| any but anonymous | unknown, or inherited from a contradictory endpoint | unknown |

### Across the list

- Weak next to strong: an endpoint without protection, or with a policy whose deprecation has a stated reason, while
  another endpoint has a current one.
- `SecurityLevel` of a weaker endpoint equal to or above that of a stronger one on the same transport. Clients such as
  open62541 v1.5.11 choose by this number.

### Discovery

GetEndpoints itself must work without message security (Part 4, 5.5.1). The endpoint that offers it may, or may not,
also accept sessions, and a description does not say which. Two hints are used: an empty list of user token policies,
and the application type DiscoveryServer together with nothing but anonymous policies. The second is what the OPC
Foundation's own discovery server (UA-LDS, `getendpoints.c`) returns. They lower the finding to `OPCUA-DISCOVERY-LIKELY`
(Low); they do not remove it, because at least one client library (async-opcua 0.20.1) reads a null list as "anonymous".
`OPCUA-NO-STRONG-ENDPOINT` is lowered only if every endpoint belongs to a discovery server. Security levels are compared
for these endpoints too.

### Reverse connect

Only the direction of the connection changes (Part 6, 7.1.3). The descriptions look the same, so it cannot be seen.

## Invariants

- No panic, no allocation, no recursion, no unsafe code.
- No URL, name, URI, certificate or policy ID in a result, `Debug`, `Display` or error.
- Every endpoint whose messages are not both signed and encrypted by OPC UA gives a finding.
- What cannot be judged gives a finding of its own.
- `EndpointList::decode` reads the whole input once; later iteration decodes the same octets with the same function.

## Resource limits

Defaults of `DecodeLimits`: 64 endpoints, 16 tokens per endpoint, 1024 array elements in total. A declared count is
compared with the rest of the input divided by the smallest element size before the loop starts.

## Error model

`DecodeError { kind, offset, endpoint }`. Kinds: truncated, negative length, length beyond the input, too many
endpoints, too many tokens, work budget, reserved bits, trailing data. `assess` cannot fail.

## Dependencies / features

None. `alloc` and `std` are reserved. Dev: proptest. Fuzz: libfuzzer-sys.

## Licensing rationale

Written from the freely readable specification pages. Rules are paraphrased. open62541 v1.5.11 (MPL-2.0), async-opcua
0.20.1 (MPL-2.0) and UA-.NETStandard 2.0.4 (MIT header in the files read) were read to compare behaviour; no code was
taken.

## Threat model

The input can be hostile: a list fetched without security can be altered on the way. Risks: panic, excessive work,
wrong "fine", leaking names or URLs into logs. Measures: bounded decoder, unknown stays unknown, no text in results.
An altered list can still look better than the server is; the README says how to get a trustworthy one.

## Synthetic examples

Host names under `.test`, application URIs `urn:example:...`, certificates of a few made-up octets.

## Acceptance cases

1. `opc.tcp`, mode None, policy None, user name token without policy: no protection (High), clear text (High).
2. Same with token policy `Basic256Sha256`: token encrypted; no clear text finding.
3. HTTPS, mode None, user name: TLS only (Low), token depends on the channel (Low).
4. HTTPS profile with an `http` URL: as case 1.
5. SignAndEncrypt with `Aes256_Sha256_RsaPss`, user name, certificate: no finding.
6. `Basic128Rsa15` next to case 5: deprecated (High), weak next to strong.
7. Mode Sign with policy None, and mode None with a real policy: contradiction; the first counts as unprotected.
8. Misspelled policy URI: unknown, never "current".
9. Mode None without token policies: `OPCUA-DISCOVERY-LIKELY`.
10. Array count 0x7FFFFFFF in a short input: error, no loop.
11. Null and empty strings and arrays decode alike.
12. Every truncation of a valid list is an error.

## Validation status
NOT_RUN.
