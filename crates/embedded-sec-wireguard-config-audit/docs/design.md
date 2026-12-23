# Design

## Structure

| Module | Task |
|---|---|
| `text` | lines, sections, keys; one `Reader` for the whole text |
| `value` | numbers, prefixes, endpoints, DNS entries |
| `key` | status of a key, list of published keys |
| `field` | the 17 keys of the file format |
| `settings` | typed settings |
| `model` | what is kept for the final checks, checks of a single peer |
| `checks` | comparison of prefixes and peers, routes |
| `prefix` | prefixes, covered part of the address space |
| `finding` | results |

Text and typed settings fill the same `Model` through the same functions, so a value gets the same finding from both.

## Decisions

- **No parsed configuration in the API.** It would have to hold or omit the secrets, and either invites misuse. The caller gets findings.
- **Keys are classified digit by digit** from the caller's text. There is no decoded copy to erase. All published keys are compared in one pass.
- **One list of published keys** for all three kinds of key. A published public key in the place of a private key is just as public.
- **A tolerant reading for bad keys.** A published key without its `=` is reported as published, not as malformed.
- **Every value is checked, also if its key is repeated.** For checks between lines the last value counts. The manual pages do not say which one `wg` uses.
- **Unreadable is not missing.** A value that was reported as empty or malformed does not cause a second finding that says it is missing. An unreadable prefix also prevents `WGA-BYPASS`, which claims that something is absent.
- **Peers only, for `wg`:** the interface is configured elsewhere, so its key and port are unknown, not missing. One Low finding says so. This does not apply if a line was skipped that may belong to the interface.
- **Findings that would repeat for each peer are reported once** with a count: endpoint names, keepalive, random port, capacity, hooks.

## Precedence

Entries are sorted by family, address, length and place. In this order

- identical prefixes are neighbours, and the last one is the one that WireGuard keeps;
- all prefixes inside a prefix follow it directly.

For each entry that is kept, one pass over the entries inside it adds up the addresses that other peers take. Prefixes are nested or disjoint, so an entry that starts before the end of the last counted one adds nothing. If the sum reaches the size of the entry, it is never used (`WGA-PREFIX-SHADOWED`).

`tests/properties.rs` compares this with a search over single addresses.

The same sum decides what a default route is. For IPv6 only 2000::/3 counts, since a route for it carries all global traffic.

## Alternatives not chosen

- Extending `rusty_wires_conf`: it needs `std` and stops at the first mistake, and its types hold both secrets.
- A trie for prefixes: more memory and code, no benefit for a few dozen entries.
- Curve25519 as an optional dependency, to compare private and public key: excluded by the task.
