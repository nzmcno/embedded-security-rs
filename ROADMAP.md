# Roadmap

Experimental. Nothing compiled, no tests run, hardware unverified. `registry/capabilities.json` is the authoritative queue; this file is a human summary.

## Waves

| Wave | Content | State |
|---|---|---|
| 1 | Control plane: plan, standards, skills, templates, registry | AUTHORED |
| 2 | P0 research + packages (23 capabilities, 9 parallel workers) | IN PROGRESS |
| 3 | P1 research + packages (agents 10–22, started in parallel with wave 2) | IN PROGRESS |
| 4 | P2 research + report-export / resource-budget (agent-23) | IN PROGRESS |
| 5 | Validation phase (compile matrix, tests, fuzz, hardware) — not in this phase | NOT STARTED |

## P0 assignments (wave 2)

| Worker | Capabilities |
|---|---|
| agent-01 | wifi-ie-analysis, wifi-security-profile |
| agent-02 | wifi-channel-metrics, wifi-inventory |
| agent-03 | ble-ad-analysis, ble-inventory, ble-gatt-audit |
| agent-04 | capture-records, capture-redaction |
| agent-05 | network-flow-summary, network-baseline, arp-observation |
| agent-06 | dns-observation, dhcp-observation |
| agent-07 | certificate-summary, tls-policy, http-policy |
| agent-08 | audit-findings, audit-records, scope-policy |
| agent-09 | firmware-metadata, partition-inspect, artifact-digest |

## P1/P2 assignments

| Worker | Capabilities |
|---|---|
| agent-10 | pcapng-stream |
| agent-11 | usb-descriptor-audit, hid-descriptor-inspect |
| agent-12 | mdns-inventory, ssdp-observation, ntp-observation |
| agent-13 | modbus-observation, can-observation |
| agent-14 | entropy-estimate, signal-statistics, file-signatures |
| agent-15 | mqtt-policy, coap-policy |
| agent-16 | ndef-inspect, rfid-format-inspect |
| agent-17 | ir-timing-analysis, serial-records |
| agent-18 | binary-regions, evidence-manifest, signature-match |
| agent-19 | zigbee-metadata, lora-metadata |
| agent-20 | snmp-metadata, protocol-identify |
| agent-21 | service-inventory, i2c-inventory |
| agent-22 | log-normalize, config-audit, dependency-manifest |
| agent-23 | P2: storage-records, firmware-verification-adapter, radio-observation-adapter, protocol-fixtures (research); report-export, resource-budget |
| coordinator | pcap-stream (decision depends on capture-records) |

## Reused (not re-implemented)

Recorded per package in `THIRD_PARTY_NOTICES.md` and centrally in `registry/dependencies.json`. Plan-level REUSE candidates (esp-hal, embassy-net, edge-net, etherparse, mbus-core, der) remain candidates until a package pins them.

## Next actions

1. Collect worker reports, static-review each package, commit and push per package.
2. Update registry with decisions, evidence, SHA.
3. Start P1 wave with workers freed from P0.
