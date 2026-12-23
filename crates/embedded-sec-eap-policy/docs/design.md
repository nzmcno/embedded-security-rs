# Design

The full specification is `../../specifications/eap-policy.md` in the source repository.

## Problem

The operator of an 802.1X network, or the developer of a device that joins one, wants to know which EAP methods are
really offered and used in a session, without keeping the material an offline attack needs.

## Structure

| Module | Task |
|---|---|
| `reader` | bounds-checked reading |
| `packet` | EAPOL and EAP to metadata, method framing |
| `tls` | version in the first hello message |
| `identity` | identity to class |
| `method` | method numbers, names, ratings, `MethodSet` |
| `exchange` | state over the packets of one client |
| `finding` | policy and assessment |

## Design choices

- **Results own no input.** The public types are `Copy` and have no lifetime. A `Debug` of any of them is safe to log while
  the framing is intact.
- **A readable type survives an unreadable content.** `EapInfo::defect` reports the error, and the method still counts.
  Otherwise a broken length field would hide a weak method.
- **One number space.** An expanded type with vendor 0 is the same `Method` as the one-byte type, so the longer spelling
  cannot avoid a rating.
- **Unrated ranks between Legacy and Conditional** and is reported whatever `min_rating` says.
- **Sets collect everything, the conversation decides.** A Response that fits no Request still adds its method to
  `selected` and is reported as an anomaly. It does not count as an authentication before a Success.
- **Success is judged in two levels.** If the start was seen, every packet was readable, the last Request was answered
  and the identifier follows it, a Success without a method is certain. Otherwise only `EAP-SUCCESS-UNEXPLAINED` is given,
  so that a one-sided or cut capture does not lead to a High finding.
- **Fragments.** The packet alone does not tell a first fragment from a later one. `Exchange` tracks the "more fragments"
  flag per side and reads a hello only at the start of a message.
- **A start packet of the server is never read as TLS**, because EAP-FAST, TTLS and TEAP may put other data there. The start
  flag in a Response is ignored, so that a client cannot hide its hello behind it.
- **Limits of the observation are findings.** The server certificate check and the inner method are named each time.
- **A repetition has the same identifier and type.** The content is not compared, because that would need a stored digest
  of authentication data.

## Conversation

A new conversation begins with EAPOL-Start, EAPOL-Logoff, an Identity Request that is not a repetition, Success or
Failure. The sets, versions and counters go on; the state of the current method does not. LEAP lets the client send a
Request after the first Success. This needs no special case, because it falls into a new conversation.

## Invariants, limits, errors, threat model

See the specification.

## Open questions

- EAP-EDHOC (type 57) and EAP-GPSK, EAP-PSK, EAP-SAKE, EAP-EKE and EAP-IKEv2 have no rating. Rating them needs a review of
  their security sections and of their use.
- EAP-FAST with an anonymous cipher suite could be recognised in the ServerHello.
- The rules for all-digit identities are a guess. 3GPP TS 23.003 was not read.
