# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Parsers for the identification string, unencrypted packets, name-lists and KEXINIT.
- Rating tables with a source per entry.
- Findings with stable `SSH-*` codes and an adjustable policy.
- Negotiation according to RFC 4253 section 7.1, with AEAD ciphers and strict KEX.
- Independent static review: `gss-*` names with `@` are unknown; the `-v00@openssh.com` certificate names are weak;
  corrected source for UMAC-128; more differences from OpenSSH and Dropbear documented.
- `Negotiation::is_terrapin_exposed` returns `Option<bool>`; `None` if unknown names or a failed choice leave it open.
