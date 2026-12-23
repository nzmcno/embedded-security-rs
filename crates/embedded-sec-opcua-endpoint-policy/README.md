# embedded-sec-opcua-endpoint-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Tells the operator of an OPC UA server which of its endpoints are weak. Input is the list of endpoint descriptions that
the operator's own server returns, typed or in OPC UA Binary. Output is typed findings with stable codes and a severity.

The crate opens no connection and sends nothing. URLs, names, URIs, policy IDs and certificates never reach a result, a
debug output or an error; findings refer to endpoints and tokens by index. The one exception, four octets of a damaged
input, is described under Limitations.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no API change today |
| `std` | no | Implies `alloc`; reserved |

## Example

```rust
use embedded_sec_opcua_endpoint_policy::{
    assess, EndpointDescription, EndpointList, Findings, Policy, SecurityMode, TokenType, UserToken,
};

let tokens = [UserToken::new(TokenType::UserName)];
let endpoints = [EndpointDescription::new(
    SecurityMode::None,
    "http://opcfoundation.org/UA/SecurityPolicy#None",
)
.with_endpoint_url("opc.tcp://plant.example.test:4840")
.with_tokens(&tokens)];

let mut findings = Findings::<32>::new();
let result = assess(&EndpointList::new(&endpoints), &Policy::new(), &mut findings);

assert_eq!(findings.dropped(), 0); // otherwise the result is incomplete
assert_eq!(result.clear_text_tokens, 1);
assert!(findings.find_code("OPCUA-NO-PROTECTION").is_some());
```

See also `examples/assess_endpoints.rs`.

## How to feed it

**Typed.** Set everything the server returned. What is not set gives a finding, not a default. Pass an empty string for a
null string.

**Binary.** `EndpointList::decode` takes the field `Endpoints` of a GetEndpoints response: from the Int32 count to the
last security level, nothing before and nothing after. In front of it are the type ID and the response header. If the
type ID has its usual 4 octets (`01 00 AF 01`) and the header has no diagnostics, no string table and no additional
header, they take 4 + 24 octets. Check that; do not assume it.

**Get a list you can trust.** Clients fetch the list without protection, so someone in the network can change it. Take it
from the server's configuration tool, or on the server itself. For a list from the network, compare it with the one in
the CreateSession response of a protected session (Part 4, 5.5.1).

Ask every server and every port. One list covers one server.

## What protects the messages

| Transport | Mode None or policy None | Mode Sign | Mode SignAndEncrypt |
|---|---|---|---|
| `opc.tcp` | nothing | signed, readable | signed and encrypted |
| HTTPS, WebSocket with JSON | TLS only | TLS only | TLS only |
| WebSocket with secure channel | TLS only | signed, encrypted by TLS | signed and encrypted |
| the last two with an `http` or `ws` URL | nothing | nothing; with secure channel: signed | nothing; with secure channel: signed and encrypted |

Unknown or missing policies with mode Sign or SignAndEncrypt, invalid modes, unknown transports and contradictions
between transport profile and URL give `Unknown`. `EndpointDescription::message_protection` and `token_protection` return
these values for one endpoint.

A token uses its own security policy; if that is null or empty, the one of the endpoint. So a password on an endpoint
with mode None and policy None, without a policy of its own, is sent in clear text. If it is not known whether the
transport has a secure channel, an inherited policy for a password or issued token gives `Unknown`.

## Security policies

Status on the OPC Foundation's profile page on **2026-12-23**, group "UACore 1.05". Look there again before you rely on
it: https://profiles.opcfoundation.org/

| Status here | Policies |
|---|---|
| `Current` | `Basic256Sha256`, `Aes128_Sha256_RsaOaep`, `Aes256_Sha256_RsaPss`, `RSA_DH_AesGcm`, `RSA_DH_ChaChaPoly`, and the ECC policies ending in `_AesGcm` or `_ChaChaPoly` |
| `Superseded`: deprecated, no weakness named | `ECC_nistP256`, `ECC_nistP384`, `ECC_brainpoolP256r1`, `ECC_brainpoolP384r1`, `ECC_curve25519_ChaCha20Poly1305`, `ECC_curve448_ChaCha20Poly1305` |
| `Deprecated`: for a reason, or not to be supported | `Basic128Rsa15`, `Basic256`, `ECC_curve25519`, `ECC_curve448` |

The split into `Superseded` and `Deprecated` is this crate's; the page calls all of them deprecated.

## Findings

The severities are this crate's own judgement, not the OPC Foundation's or the BSI's.

| Code | Severity | When |
|---|---|---|
| `OPCUA-NO-ENDPOINTS` | Medium | empty list |
| `OPCUA-NO-STRONG-ENDPOINT` | Medium; Low if all belong to a discovery server and hint at discovery only | no endpoint is protected by OPC UA or TLS without a `Deprecated` policy |
| `OPCUA-NO-PROTECTION` | High | messages neither signed nor encrypted |
| `OPCUA-DISCOVERY-LIKELY` | Low | the same, but no token policy is listed, or it is a discovery server that lists only anonymous ones |
| `OPCUA-SIGN-ONLY` | Medium; Info if accepted | messages signed, but readable |
| `OPCUA-TLS-ONLY` | Low; Info if OPC UA signs | encryption rests on TLS |
| `OPCUA-PROTECTION-UNKNOWN` | Medium | cannot tell |
| `OPCUA-MODE-INVALID` | Medium | mode 0 or undefined |
| `OPCUA-MODE-POLICY-CONFLICT` | Medium | mode None with a real policy, or a signing mode with policy None |
| `OPCUA-POLICY-DEPRECATED` | High for `Basic128Rsa15`; Medium for other `Deprecated`; Low for `Superseded` | policy of the endpoint |
| `OPCUA-POLICY-UNKNOWN` | Medium | missing, unknown, or a PubSub policy |
| `OPCUA-TRANSPORT-CONFLICT` | Medium | profile and URL scheme contradict each other |
| `OPCUA-TRANSPORT-UNKNOWN` | Medium | unknown profile, or no URL where TLS depends on it |
| `OPCUA-TRANSPORT-NOT-GIVEN` | Info | no profile; the URL was used |
| `OPCUA-TRANSPORT-DEPRECATED` | Medium | SOAP over HTTP |
| `OPCUA-CERTIFICATE-MISSING` | Medium | clients need the server certificate |
| `OPCUA-CERTIFICATE-NOT-SUPPLIED` | Info | the same, but the caller did not say whether it is there |
| `OPCUA-TOKENS-NOT-SUPPLIED` | Low | the caller did not supply the token policies |
| `OPCUA-NO-TOKENS` | Low | the server lists none |
| `OPCUA-ANONYMOUS` | High on an unprotected endpoint (Low with `OPCUA-DISCOVERY-LIKELY`); Low if the client application has to authenticate* (Info if accepted); else Medium | sessions without a user |
| `OPCUA-TOKEN-CLEAR-TEXT` | High | password or issued token readable |
| `OPCUA-TOKEN-CHANNEL-ONLY` | Low | password or issued token protected by the channel only |
| `OPCUA-TOKEN-NO-PROOF` | High; Medium if the client application has to authenticate* | user certificate without signature |
| `OPCUA-TOKEN-NOT-ALLOWED` | Medium | ECC or RSA-DH policy for a token, with mode None or policy None |
| `OPCUA-TOKEN-POLICY-DEPRECATED` | as for the endpoint | the token's own policy |
| `OPCUA-TOKEN-PROTECTION-UNKNOWN` | Medium | cannot tell |
| `OPCUA-TOKEN-TYPE-UNKNOWN` | Medium | undefined type |
| `OPCUA-TOKEN-POLICY-DIFFERS` | Info; Low if the kind of key differs | password or issued token with another policy than the endpoint |
| `OPCUA-TOKEN-POLICY-NOT-STATED` | Info | mode Sign, password, no policy of its own |
| `OPCUA-TOKEN-REPEATED` | Low | more than one password policy in one endpoint |
| `OPCUA-WEAK-BESIDE-STRONG` | Medium | unprotected or `Deprecated` endpoint next to a better one |
| `OPCUA-LEVEL-ORDER` | Medium; Low if equal | security level not below that of a better endpoint on the same transport |

\* With a policy that is not `Deprecated`.

No finding does not mean "secure". It means that these rules found nothing in what the server says about itself.

`Policy::with_sign_only_accepted` and `with_anonymous_accepted` record a decision of the operator. The BSI analysis
(v1.2, 5.3.2 to 5.4) considers Sign sufficient where confidentiality does not matter. Check that no values, recipes or
passwords in the messages are confidential before you accept it. Neither setting touches passwords in clear text or
endpoints without protection.

## What to do about it

A plant that runs must keep running. A client that loses its endpoint stops reading and writing, and some reconnect
only when somebody restarts them. Plan every step with the people who run the plant, in a maintenance window, with a
saved configuration to go back to.

1. **List the clients** of the server: HMI, historian, MES, gateways, scripts, service laptops. The endpoint list does
   not show who uses which endpoint. Look at the server's sessions or log for long enough to see rare clients too, such
   as monthly reports.
2. **Add the strong endpoint first**, next to the old one. Check that the server's clock is right; certificates depend
   on it. Clients that choose by security level can switch to the new endpoint by themselves at the next connect, and
   fail if the certificates are not trusted yet. Set such clients to a fixed endpoint first, or exchange the
   certificates before the new endpoint is switched on. Find out before whether the server has to restart for this.
3. **Change one client at a time.** Exchange and trust the certificates in both directions, by comparing fingerprints
   and not by "accept all". Move the client, check that reading, writing and alarms work, and that it reconnects after
   a restart. Only then take the next one.
4. **Remove the weak endpoint last**, when no session has used it for long enough. Keep the way back for a while.
5. **Then change the passwords** that went over the network in clear text. Before step 4 the new ones would leak too.
   Change one account at a time, on the server and in every client that uses it; otherwise those clients are locked out.

More specific:

- `OPCUA-TOKEN-CLEAR-TEXT`: giving the token policy a real security policy protects the password even on a mode None
  endpoint, if the client checks the server certificate. The values stay unprotected. The change affects all clients of
  that endpoint at once: test first that each of them can encrypt the password with this policy.
- `OPCUA-ANONYMOUS`: before you turn it off, find the clients that rely on it. Until then, restrict what the anonymous
  user may write.
- `OPCUA-DISCOVERY-LIKELY`: do not switch it off blindly. Many clients need GetEndpoints without security before they
  can connect. Check that the server refuses CreateSession on this endpoint. open62541 has the option
  `securityPolicyNoneDiscoveryOnly`. Its documentation allows it only if no endpoint with policy None is in the list, so
  this finding has to be gone first: remove the endpoint, keep the policy None, and check that no client used it for
  sessions.
- `Basic128Rsa15`: plan this one first. For UA-.NETStandard before 1.5.374.158, the OPC Foundation bulletin on
  CVE-2024-42512 says that application authentication could be bypassed while this policy was enabled. The updated
  server closes all channels with this policy if it detects an attack, so clients that still use it can lose their
  connection. The lasting remedy is to move them, one at a time, and then to disable the policy.
- HTTPS endpoints: read the bulletin on CVE-2024-42513 if the server uses UA-.NETStandard before 1.5.374.158.
- `OPCUA-LEVEL-ORDER`: correct the levels before you add clients that choose by themselves. Clients that already do so
  can move to another endpoint when the levels change; prepare them as in step 2.
- If the device cannot do better: ask for a firmware update, or put it into a network segment of its own behind a
  gateway that speaks a strong policy. The part behind the gateway stays unprotected.

## Differences to real clients

By reading, not by testing.

| Topic | This crate | open62541 v1.5.11 | async-opcua 0.20.1 | UA-.NETStandard 2.0.4 |
|---|---|---|---|---|
| Length below -1 | error | read as null | error | read as null (strings) |
| Invalid UTF-8 | not checked | not compared | error | not compared |
| Undefined bits in a localized text | error | ignored | not compared | not compared |
| No transport profile | URL is used, Info | taken as TCP | not compared | not compared |
| Choice of the endpoint | judges all | highest security level, the later one if equal | made by the application | own ranking of policies; HTTPS also with mode None |
| Null token list | `OPCUA-NO-TOKENS` | endpoint not used for a session | anonymous accepted | not compared |
| Several policies for one token type | judges all | not compared | the first one | not compared |

So a list that this crate rejects may still be read by a client. A rejected list is a reason to look at the server, not a
sign that it is safe.

## Resource use (estimates, not measurements)

For 32-bit targets:

- `Finding`: about 28 octets; `Findings<32>`: about 900 octets.
- At most 1 finding for the list, 8 per endpoint and 4 per token policy. Typical lists need far fewer. If `dropped()`
  is not 0, use a larger `N`; counts and `highest` are right anyway.
- An encoded list is borrowed and decoded three times in all; token policies are read up to six times more. No heap, no
  recursion.
- Default limits: 64 endpoints, 16 token policies per endpoint, 1024 array elements in total. This crate's own numbers.

## Limitations and unsupported cases

- The input is what the server says about itself. Whether it really refuses other modes, tokens or certificates is not
  visible. Neither is whether it trusts every client certificate.
- The server certificate is not read: no name, date, key length or issuer. `Present` means "at least one octet".
- TLS is not judged: version, certificate, and proxies that end TLS in front of the server.
- Reverse connect does not show in a description. Servers behind a gateway, and the way between them, are not visible.
- Unique policy IDs, issuers of tokens and the certificates of several servers in one list are not checked.
- URIs are compared exactly. A policy newer than 2026-12-23 is reported as unknown.
- If the encoded input was cut or damaged in the wrong place, one field can be read as another. Even then only enum
  values, undefined numbers of four octets (`Unknown(i32)`), the security level, lengths and positions can be printed.
  An `Unknown` number can then be four octets of some text.
- Not covered: PubSub, Global Discovery Server, FindServers, user rights.

## Reused crates vs. new code

No runtime dependencies. `async-opcua`, `opcua`, `opcua-kit`, `zerodds-opcua-server`, `nanoua` and
`tpt-protocol-opcua` were checked; none judges endpoint descriptions. The specification has the comparison. If you use
one of them already, fill the typed input from its types.

## License

Licensed under either of MIT or Apache-2.0 at your option.
