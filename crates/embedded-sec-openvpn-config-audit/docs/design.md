# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, words and blocks, split as OpenVPN does it |
| `option` | the options of 2.4 to 2.7: versions, numbers of parameters, meaning here |
| `value` | judges single values: ciphers, digests, TLS versions, addresses, paths, headers of keys |
| `seen` | first pass: role, versions that fit, last line of each option |
| `report` | second pass: findings for each line, then for the whole text |
| `finding` | results |

## Two passes

Many rules need to know the whole text: whether this is a client, whether a later line replaces this one, whether scripts are allowed. The first pass collects that in a structure of fixed size. The second one judges. No list of lines is kept, so the text can have any number of them.

`<connection>` blocks are read as lines by a second reader inside the first, not by recursion, since they cannot be nested.

## Decisions

- **Role first.** The same option means different things on both sides. If the text contradicts itself, no rule for one side is used, and `OVPN-ROLE-UNCLEAR` says so.
- **A range of versions.** Without a version, options that only some versions know narrow the range. An older version would not start with them, so its defaults do not matter. If the text allows unknown options, this does not hold, and the range stays complete.
- **Every line is judged, also a replaced one.** This can report too much. `OVPN-REPLACED` stands next to it.
- **All options in a table.** So a typing error is a finding, and an option without a rule is a decision: `Plain` or `Other`.
- **Neighbouring unknown lines are one finding.** A block with a damaged first line would otherwise give one finding for each line of the key.
- **Secrets are reported even if OpenVPN would not accept the block.** They are in the file all the same.
- **A check counts only if it proves the server for every certificate.** `ns-cert-type server` also accepts certificates that do not state a usage, so alone it is unclear.
- **Pushed options go through the same rules** as far as clients accept them. The version of a client is unknown, so the severity is the higher one.

## Severities compared

- No protection of the data, no check of the server, an open management port, and parts that were not evaluated are High.
- A weak cipher or an old TLS version is Medium: better than none. A static key is Medium as well; it protects until somebody gets it.
- `remote-cert-tls client` on a client is as serious as no check, if no other one is there.
- A missing layer (`tls-crypt`, `crl-verify`, `user`) is Low.
- Programs are Low. They are common, and the crate cannot see what they do.
- `embedded-sec-wireguard-config-audit` and `embedded-sec-hostapd-config-audit` have codes of their own. This crate does not depend on them.

## Alternatives not chosen

- A parsed configuration in the API: it would hold every secret of the file.
- Running `openvpn` to test the file: not possible on a small device, and it would open the tunnel.
