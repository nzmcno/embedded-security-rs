# Security policy

This package is experimental, uncompiled and untested. Do not deploy it in production.

Report vulnerabilities privately through GitHub Security Advisories on https://github.com/nzmcno/embedded-security-rs (Security tab → "Report a vulnerability"). Do not open public issues for undisclosed vulnerabilities.

## What the package never gives out

No challenge, response, hash, nonce, MIC, key or other authentication value is stored, returned or printed. This covers
the values of MD5-Challenge, LEAP, MSCHAPv2, GTC, OTP, EAP-SIM and EAP-AKA, the token of EAP-pwd, the TLS random values,
and the content of EAPOL-Key frames. These are what an offline guessing tool needs. While parsing they are skipped by
length, or reduced to "data present".

The identity is reduced to a class (`IdentityClass`) and not returned either. Notification texts are dropped.

The result types hold no slices, strings or byte arrays, so there is no field through which such bytes could leave.

Limits of this:

- Numbers from the framing are returned: codes, identifiers, lengths, method numbers, TLS and method versions. If the
  caller passes misaligned data, or a sender puts wrong lengths or a wrong type in front of its data, payload bytes can be
  read as such numbers. This is not limited to a single byte: an expanded type takes 7 bytes, a `MethodSet` can hold 4 of
  them, and a payload that is read as a Nak shows which byte values occur in it, without their order. These numbers also
  appear in `Debug` output and in the text of findings. Pass only frames whose start is certain, and never the content of an
  EAPOL-Key frame or of a tunnel.
- An `Exchange` shows which methods and which class of identity a client uses. Treat it as data about that client.
- The caller still holds the original frames. Delete them after the check, and do not commit captures.

## Scope

Parsing robustness (panics, unbounded work, out-of-bounds reads), any payload byte that reaches a result, and incorrect
findings, above all a weak method or an obsolete TLS version that is not reported. This package is for authorized defensive
analysis only; requests for offensive features are out of scope.
