# Third-party notices

| Dependency | Kind | Version req | SPDX | Source | License checked |
|---|---|---|---|---|---|
| proptest | dev | 1 | MIT OR Apache-2.0 | https://crates.io/crates/proptest | 2026-12-23, recorded in this repository for 1.12.0 (Cargo.toml and both licence texts); not read again for this package |
| libfuzzer-sys | fuzz package only | 0.4 | (MIT OR Apache-2.0) AND NCSA | https://crates.io/crates/libfuzzer-sys | 2026-12-23, recorded in this repository for 0.4.13 (no NCSA text file in the archive); not read again for this package |

No runtime dependencies.

Documents consulted (cited, not copied), all retrieved 2026-12-23:

- OPC 10000-4 and OPC 10000-6, v1.05, OPC Foundation, https://reference.opcfoundation.org/
- `Opc.Ua.Types.bsd` and `NodeIds.csv`, https://github.com/OPCFoundation/UA-Nodeset
- Profile group "UACore 1.05", https://profiles.opcfoundation.org/
- BSI, OPC UA Security Analysis v1.2, https://newwebsite.opcfoundation.org/wp-content/uploads/2023/11/BSI-OPCUA-2022-EN.pdf (the copy on bsi.bund.de could not be fetched)
- OPC Foundation security bulletins for CVE-2024-42512 and CVE-2024-42513

URIs and names of policies and transports are used as identifiers.

Source code read to compare behaviour, not copied:

- open62541 v1.5.11, MPL-2.0
- async-opcua 0.20.1, MPL-2.0
- UA-.NETStandard 2.0.4, MIT header in the files read
- UA-LDS, branch `master` on 2026-12-23, `getendpoints.c`, MIT header (read by reviewer-60)
