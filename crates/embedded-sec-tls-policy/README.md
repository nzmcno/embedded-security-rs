# embedded-sec-tls-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Evaluate an **observed** (D)TLS session — negotiated protocol version, cipher
suite, key-exchange group, handshake signature scheme, ALPN, SNI — and
certificate metadata against an explicit `TlsPolicy`, producing typed,
severity-ranked findings in a fixed-capacity list. Intended for authorized
defensive assessment and diagnostics on embedded devices and in offline tools.
It performs no network I/O, no probing and no cryptography; time is supplied
by the caller.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |
| MSRV | 1.81 (library) |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | Reserved; no allocating API |
| `std` | no | Implies `alloc`; reserved |

No runtime dependencies.

## What is reported

| Area | Findings (default severity) |
|---|---|
| Protocol | `DeprecatedProtocol` SSL2/3 Critical, TLS1.0/1.1/DTLS1.0 High (RFC 6176/7568/8996); `BelowMinimumProtocol` Medium; `UnknownProtocol` Info |
| Cipher suite | `NullCipher`, `ExportCipher`, `Rc4Cipher` (RFC 7465), `AnonymousKeyExchange` Critical; `DesCipher`, `ObsoleteCipher`, `Md5Mac`, `ProtocolCipherMismatch`, `SignalingCipherSuite` High; `TripleDesCipher` Medium; `CbcWithSha1`, `NoForwardSecrecy` Low (policy flags); `NotRecommendedCipherSuite`, `UnknownCipherSuite` Info |
| Group / scheme | `WeakNamedGroup`, `WeakSignatureScheme` (RFC 9155) High; `DiscouragedNamedGroup` Medium; unknown → Info |
| ALPN / SNI | `MalformedAlpn`, `AlpnMissing`, `SniMissing` Low |
| Certificate | `Expired`, `NotYetValid` (with skew), `InvalidValidityPeriod`, `ShortRsaKey`, `WeakEcKey`, `WeakSignatureHash` (MD2/MD5 Critical, SHA-1 High), `HostnameMismatch`, `SelfIssuedLeaf` High; `ValidityTooLong`, `MissingSubjectAltName`, `CaCertificateAsLeaf` Medium; `HostnameCheckInconclusive` Low; `InvalidReferenceHostname`, `IpIdentityNotChecked`, `SignatureHashNotEvaluated` (RSASSA-PSS), unknown key/signature Info |

## Example

```rust,ignore
use embedded_sec_tls_policy::*;

let policy = TlsPolicy::recommended();
let mut findings = Findings::<16>::new();

evaluate_session(
    &NegotiatedParams::new(0x0303, 0x002F).with_named_group(23).with_sni(true),
    &policy,
    &mut findings,
);

let names = ["device.example.test"];
let cert = CertificateFacts::new(not_before, not_after,
        SignatureAlgorithm::Sha256WithRsa, PublicKeyInfo::Rsa { bits: 2048 })
    .with_dns_names(&names);
let ctx = CertificateContext::new(now_unix, ChainPosition::Leaf, Some("device.example.test"));
evaluate_certificate(&cert, &ctx, &policy, &mut findings);

for f in findings.iter() { /* f.kind, f.severity, f.to_string() */ }
```

See `examples/assess_session.rs`. Mapping from
`embedded-sec-certificate-summary::CertificateSummary` to `CertificateFacts`
is documented in `src/facts.rs` (skip truncated DNS names and set
`dns_names_complete = false` when the summary's list was truncated).

## Resource use (estimates, not measurements)

- `Findings<N>`: ≈ 32 bytes × N + 16 bytes. No other state; no heap.
- Tables in flash: ≈ 90 suites, 46 groups, 32 schemes (≈ 6 KiB including
  names, estimate). Lookups are binary searches.
- Hostname matching: linear in name length, at most `MAX_DNS_NAMES_CHECKED`
  (256) presented names.

## Limitations and unsupported cases

- Evaluates what the caller observed; it cannot tell which suites a server
  *supports* (no probing by design).
- Cipher-suite table is a subset of the IANA registry (common and known-weak
  suites); others yield `UnknownCipherSuite` (Info) — including real suites
  such as static `DH_*`/`ECDH_RSA_*`, ARIA, Camellia.
- RSASSA-PSS hash parameters are not evaluated (`SignatureHashNotEvaluated`).
- Hostname checks: ASCII DNS-IDs only (convert IDNs to A-labels first); no
  IP-ID matching; no public-suffix awareness beyond "wildcard needs ≥ 2
  further labels".
- No chain validation, revocation, CT or name constraints.
- Default `max_leaf_validity_secs` is 398 days; CA/Browser Forum Baseline
  Requirements schedule shorter maxima — configure for your environment.

## Reused crates vs. new code

All new code. No existing `no_std` crate providing TLS observation policy
findings was found (see `../../specifications/tls-policy.md`). IANA registry
facts were transcribed with a check date.

## License

Licensed under either of MIT or Apache-2.0 at your option.
