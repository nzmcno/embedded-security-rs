# embedded-sec-ssh-policy

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Reads the unencrypted start of an SSH connection (identification string and `SSH_MSG_KEXINIT`), reports weak,
legacy and unknown algorithms on offer, and computes what two peers would negotiate. For authorized, defensive
use: auditing your own devices and servers, or captures you may analyse.

**It opens no connection and sends nothing.** The caller supplies the bytes.

| Property | Value |
|---|---|
| Target class | PORTABLE_NO_STD |
| Compatibility | DESIGNED_NOT_VERIFIED |
| Validation | NOT_RUN |
| License | MIT OR Apache-2.0 |

## Features

| Feature | Default | Effect |
|---|---|---|
| `alloc` | no | reserved, no effect yet |
| `std` | no | implies `alloc`; no effect yet |

## Example

```rust,ignore
use embedded_sec_ssh_policy::{
    assess_identification, assess_offer, negotiate, Identification, KexInit, Packet, Role, SshPolicy,
};

// `stream` is what the server sent, from the first byte.
let (identification, rest) = Identification::parse(stream, Role::Server)?;
let (packet, _) = Packet::parse(rest)?;
let server = KexInit::parse(packet.payload())?;

assess_identification(&identification, |finding| println!("{finding}"));
assess_offer(&server, Role::Server, &SshPolicy::new(), |finding| {
    println!("{:?} {finding}", finding.severity());
});

// With the KEXINIT of a client as well:
let result = negotiate(&client, &server);
println!("{:?}", result.key_exchange);
```

`Error::Truncated` means that more bytes may complete the input. See `examples/audit_offer.rs`.

## Reading the results

- **Offered is not used.** A weak algorithm on offer is used only with a peer that agrees to it. The findings
  say "offered"; `negotiate` tells what two given offers lead to.
- **Unknown is not fine.** A name missing from the tables is reported as `SSH-ALG-UNKNOWN`. After checking it,
  list it in `SshPolicy::reviewed`.
- **Acceptable is not a recommendation.** It means that the cited sources say nothing against the name.

| Code | Severity | Meaning |
|---|---|---|
| SSH-ID-V1 | High | speaks SSH-1 only |
| SSH-ID-V1-COMPAT | Medium | version `1.99`: accepts SSH-1 next to SSH-2 |
| SSH-ID-VERSION-UNKNOWN | Low | other protocol version |
| SSH-ID-NONCONFORMING | Info | line violates RFC 4253 section 4.2 |
| SSH-ALG-PROHIBITED | High | name is in `SshPolicy::prohibited` |
| SSH-ALG-WEAK | Medium | weak algorithm offered |
| SSH-ALG-LEGACY | Low | legacy algorithm offered |
| SSH-ALG-UNKNOWN | Low | name not known to this crate |
| SSH-ALG-NONE-ACCEPTABLE | High, Medium, Low | nothing acceptable in the list; the best is weak, legacy, unknown |
| SSH-LIST-EMPTY | Low | list names no algorithm |
| SSH-HOSTKEY-SHA1 | Medium | host key algorithm signs with SHA-1 (`ssh-rsa`, `ssh-dss`, their certificates) |
| SSH-CIPHER-NONE | High | cipher `none` offered |
| SSH-MAC-NONE | High | MAC `none` offered |
| SSH-MAC-SHORT | Low | tag shorter than `SshPolicy::min_mac_tag_bits` (128) |
| SSH-CBC-ENCRYPT-AND-MAC | Medium | CBC cipher and encrypt-and-MAC mode offered for one direction |
| SSH-NO-STRICT-KEX | Medium | mode affected by Terrapin (CVE-2023-48795) offered without strict KEX marker |
| SSH-NO-PQ-KEX | Info, Medium | no known post-quantum key exchange; Medium if the policy requires it |
| SSH-MARKER-ROLE | Low | extension marker of the other role |
| SSH-RESERVED-SET | Info | reserved field is not zero |

MAC names are rated only if a cipher offered for the same direction may need a MAC.

Each rating carries its source (`reference`): RFC 9142 for key exchange, RFC 8332 for RSA signatures, RFC 8758
for RC4, OpenSSH release notes and others. The rules are in `docs/design.md`.

## Negotiation

`negotiate` follows RFC 4253 section 7.1, including the dependency of the key exchange method on a usable host
key algorithm. AES-GCM and ChaCha20-Poly1305 make the MAC implicit (`Choice::ImplicitMac`); the older
`AEAD_AES_*_GCM` names must be chosen as cipher and as MAC (RFC 5647 section 5.1). OpenSSH ignores the host key
lists when it chooses the method, so its result differs if the first common method has no usable host key. It also
ignores server names after the 40th; Dropbear refuses lists of more than 50 names. Neither knows the strict KEX
markers without `-v00@openssh.com`.

## Resource use (estimates, not measurements)

- No heap, no recursion. Parsed values borrow from the input.
- `KexInit` is about 100 bytes on a 32-bit target; the tables take roughly 10 KiB of flash.
- The caller buffers one packet: up to 35 000 bytes by the RFC, usually 1 to 2 KiB.
- Work is quadratic in the number of names per list, which is limited to 256.

## Limitations and unsupported cases

- **A KEXINIT does not show** the size of an RSA key, the Diffie-Hellman groups behind group exchange, the host
  key or its quality, authentication methods, signature algorithms for user keys, or whether software is patched.
- One KEXINIT shows one side. Strict KEX protects only if both sides support it.
- The input is not authenticated. Somebody on the path may have changed it.
- The software name is what the peer claims. It is not mapped to vulnerabilities; see
  `embedded-sec-advisory-match`.
- Strict KEX markers count only in the first KEXINIT of a connection. Later ones are encrypted anyway.
- The ratings are a snapshot of 2026-12-23. New names are unknown until the tables are updated, and names from
  Internet-Drafts may change.
- `hmac-sha1` is rated acceptable, following RFC 6194 section 3.3. Prohibit it in the policy if yours differs.
- `pgp-sign-*` and `spki-sign-*` are unknown, because the name does not tell the hash.
- `is_terrapin_exposed` returns `None` if the names do not tell, for example for CBC with an unknown MAC.
- No TCP reassembly, no SSH-1 packets, no language negotiation; a guessed key exchange packet is not evaluated.
- Own limits: 8192 bytes before the identification string, 256 names per list.

## Reused crates vs. new code

All code is new and has no runtime dependencies. `sunset` has a public `no_std` KEXINIT parser, but brings
mandatory cryptography and rates nothing; `jflib-netpkt` and `puressh` need `alloc` and rate nothing. The
comparison is in the specification.

## License

Licensed under either of MIT or Apache-2.0 at your option.
