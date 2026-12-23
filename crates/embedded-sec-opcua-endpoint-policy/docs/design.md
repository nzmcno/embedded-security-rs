# Design

See `../../../specifications/opcua-endpoint-policy.md` for the problem, sources, encoding and the comparison of existing
crates. This file explains the choices.

## Modules

| Module | Content |
|---|---|
| `security_policy` | policy URIs, release status, key kind |
| `transport` | transport profile, URL scheme, and what both together mean (`Carrier`) |
| `endpoint` | typed endpoint and token policy |
| `wire`, `list` | reader for OPC UA Binary, bounded list decoder |
| `protection` | what protects messages and tokens |
| `finding`, `policy`, `assess` | codes, caller settings, rules |

## Decisions

- **Text becomes an enum at the door.** Both inputs use the same constructors for policy, profile and scheme. The typed
  form holds no text at all. An encoded list borrows the input, and its `Debug` prints the decoded enum values.
- **One decoder function.** `EndpointList::decode` runs `decode_endpoint` over the whole input; iteration runs it again
  over the same octets. So iteration cannot fail where the check passed. The price is decoding three times: check,
  overview, findings. Rules that look at tokens read those again.
- **An error is an error.** No partial list: missing endpoints could be the weak ones.
- **Exact URIs.** Letter case and spaces matter, as in the clients that were read. A misspelled strong policy is unknown.
- **The transport decides whether mode and policy count.** On HTTPS and WebSocket with JSON, OPC UA does not protect
  the messages (Part 6, 7.4.1 and 7.5.1), so SignAndEncrypt there still rests on TLS.
- **An inherited token policy on HTTPS does not count as encryption.** Part 4, 7.41 lets a token inherit the policy of
  the endpoint; Part 6, 7.4.1 wants encryption on HTTPS stated explicitly. The less favourable reading was taken.
  Where it is not known whether there is a secure channel, the result is unknown.
- **Discovery is a hint.** Nothing in a description says that sessions are refused. The finding is lowered, not removed.
  A discovery server that lists passwords or certificates gives no hint. The list-level finding is lowered only for
  discovery servers: any other server needs an endpoint for sessions. Security levels are compared in any case.
- **TLS is "not judged", not "good".** It gives a Low finding, because version, certificate and end point are invisible.
- **`Standing`.** Order for comparisons: open, deprecated for a reason, signed, encrypted. TLS-only endpoints have no
  place in the order, but count as an alternative to a weak endpoint.
- **Levels are compared per transport**, because the numbers of a server mix transports and clients usually filter by
  transport first.
- **Counts and `highest` are complete even if findings did not fit**, so a small buffer cannot hide a High.

## Grading

Own judgement of this crate.

| Grade | Idea |
|---|---|
| High | someone in the network can read, change or log in, or a policy with published attacks |
| Medium | weakness that needs more, or no judgement possible |
| Low | small weakness alone, or a likely harmless case that needs a look |
| Info | accepted by the caller, or missing input without effect on the judgement |

## Invariants

- An endpoint gives no finding only if OPC UA signs and encrypts its messages.
- A URI outside the list never counts as protection.
- Every loop is bounded by a count that was compared with the remaining input or the caller's slice.

## Open questions

- Whether a server that offers `Basic128Rsa15` is affected by CVE-2024-42512 depends on its implementation. The crate
  cannot see it and grades the policy itself.
- Whether first-generation ECC policies deserve more than Low. The profile page names no weakness for six of them.
