# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- `EndpointDescription` and `UserToken` (typed input), `EndpointList::decode` (OPC UA Binary), `MessageProtection`, `TokenProtection`, `Policy`, and `assess` with 32 finding codes.
- Independent review: inherited token policies on unclear transports, ECC and RSA-DH tokens with policy None, and the
  discovery hint are judged more strictly; README advice corrected.
