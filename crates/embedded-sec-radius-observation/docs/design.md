# Design

## Layers

1. `packet`: framing. `Packet::parse` walks all attributes once, so later walks cannot fail.
2. `summary` and `identity`: one walk that keeps presence, counts and the form of User-Name.
3. `context`: what the caller knows from outside the packet.
4. `assess`: rules, from summary and context to findings.
5. `finding`: codes, severities, texts and the document behind each finding.

## Decisions

- **No values.** The type that holds a value (`Raw`) is private and has no `Debug`. `Attribute` has number, offset and
  length. So a caller cannot log a password by accident.
- **Closure as sink.** No output buffer to size and no truncation to report.
- **Unknown context is the bad case.** Nobody should get a clean result because they forgot to set the transport.
- **`Basis` next to every finding.** The most important rule, the first position in responses, is in a draft only. A
  reader must be able to tell that from a requirement of an RFC.
- **Findings inside a tunnel stay, with severity Low.** The draft applies its Message-Authenticator rules to all UDP and
  TCP. In a tunnel the attack needs access to one end.
- **MS-CHAP is reported on every transport.** The draft says to treat it as a password in the clear. TLS protects one
  hop; each proxy and the server see it. Section 3.3 of the draft contradicts itself: one sentence allows MS-CHAP over
  UDP inside IPsec, the next forbids it over UDP without exception. So the finding cites the draft only for exposed
  packets.
- **A Message-Authenticator with another length than 18 counts as missing.** Otherwise two bytes `80, 2` would silence
  the most important finding.
- **EAP without Message-Authenticator is one finding, not two.** It breaks an RFC, so it replaces the finding that rests
  on the draft. It is kept over TLS, because RFC 3579 has no exception and RFC 9765 removes the attribute only for
  RADIUS/1.1.
- **A broken attribute stops everything.** Damage makes the presence and the absence of later attributes unknowable.
- **More than 4096 bytes** is a finding, not an error, because RFC 7930 allows it over TCP and TLS.
- **Vendor attributes** are read for Microsoft only, since MS-CHAP and the 802.1X session keys are there. All others are
  counted and reported.

## Open questions

- Matching requests with responses would allow better findings, for example a response with Proxy-State the client did
  not send. It needs state and was left out.
- The draft will change. `DRAFT` and the section numbers must be checked against each revision.
- A table for passwords and keys of other vendors would need a permissively licensed source.
