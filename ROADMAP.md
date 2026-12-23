# Roadmap

Experimental. Nothing compiled, no tests run, hardware unverified. `registry/capabilities.json` is the authoritative queue; this file is a human summary.

## Waves

| Wave | Content | State |
|---|---|---|
| 1 | Control plane: plan, standards, skills, templates, registry | AUTHORED |
| 2 | P0 research + packages (23 capabilities, 9 parallel workers) | PUSHED_UNVERIFIED |
| 3 | P1 research + packages (agents 10–22, started in parallel with wave 2) | PUSHED_UNVERIFIED |
| 4 | P2 research + report-export / resource-budget / secure-boot-block (agent-23) | PUSHED_UNVERIFIED (3 packages); storage-records REUSE, radio-observation-adapter HARDWARE_REQUIRED, protocol-fixtures not justified |
| 5 | Independent static review (reviewer-01..22), one reviewer per worker batch | RECORDED per package in `docs/validation.md`, `reports/reviewer-NN.md`, registry `independent_review` |
| 6 | Follow-up fixes for reviewer open items (followup-01/02 + coordinator) | IN PROGRESS |
| 6b | Wave 2 gaps from the tool-family map (agents 24–30): nvs-inspect, efuse-posture, secure-boot-verify, ble-pairing-audit, wifi-mgmt-anomaly, ndp-observation, ble-tracker-detect; followup-03 | PUSHED_UNVERIFIED; independent static reviews 23–29 recorded |
| 6c | Wave 3 gaps (agents 31–38): otadata-inspect, advisory-match, elf-hardening, crl-inspect, matter-onboarding-audit, flow-acl, boot-log-posture, sbom-export | PUSHED_UNVERIFIED; independent static reviews 30–37 recorded |
| 6d | Wave 4 gaps (agents 39–44): rng-health, ssh-policy, mud-policy, thread-dataset-audit, coredump-inspect, auth-throttle | PUSHED_UNVERIFIED; independent static reviews 40–45 recorded |
| 6e | Wave 5 gaps (agents 45–50): mcuboot-inspect, radius-observation, stp-observation, account-file-audit, eap-policy, wireguard-config-audit | PUSHED_UNVERIFIED; independent static reviews 47–52 done |
| 6f | Wave 6 gaps (agents 51–56): fit-image-inspect, suit-manifest-inspect, uboot-env-audit, ble-mesh-provisioning-audit, wmbus-metadata, espnow-observation | DONE (PUSHED_UNVERIFIED); independent static reviews 53–58 done |
| 6g | Wave 7 gaps (agents 57–62): hostapd-config-audit, sshd-config-audit, mosquitto-config-audit, firewall-ruleset-audit, opcua-endpoint-policy, init-service-audit | PUSHED_UNVERIFIED, reviews 59–64 done |
| 6h | Wave 8 gaps (agents 63–64): avb-vbmeta-inspect, openwrt-config-audit | PUSHED_UNVERIFIED, reviews 65 and 66 done |
| 6i | Wave 9 gaps (agents 65–69): device-tree-audit, kernel-config-audit, snmpd-config-audit, rauc-config-audit, systemd-unit-audit | PUSHED_UNVERIFIED, reviews 67–71 done |
| 6j | Wave 10 gaps (agents 70–71): dnsmasq-config-audit, sysctl-config-audit | PUSHED_UNVERIFIED, reviews 72 and 73 done |
| 6k | Wave 11 gaps (agents 72–73): openvpn-config-audit, fstab-audit | PUSHED_UNVERIFIED, reviews 74 and 75 done |
| 6l | Wave 12 gap (agent 75): lighttpd-config-audit | PUSHED_UNVERIFIED, review 79 done |
| 6m | Wave 13 gaps (agents 78–79): smb-config-audit, swupdate-config-audit | PUSHED_UNVERIFIED, reviews 78 and 80 done |
| 6n | Wave 14 gap (agent 80): bluez-config-audit | PUSHED_UNVERIFIED, review 81 done |
| 6o | Wave 15 gap (agent 81): time-sync-config-audit | PUSHED_UNVERIFIED, review 82 done |
| 6p | Wave 16 gaps (agents 82–83): dbus-policy-audit (review 85 done), udev-rules-audit (review 86 done) | PUSHED_UNVERIFIED |
| 6q | More kernel arguments in uboot-env-audit, device-tree-audit and kernel-config-audit (agent 84) | PUSHED_UNVERIFIED, review 83 done |
| 6r | Open points of review 79 in lighttpd-config-audit (agent 85) | PUSHED_UNVERIFIED, review 84 done |
| 6t | swupdate-config-audit: names and effects of settings (agent 86, report only, done), corrections from that report (agent 89) | PUSHED_UNVERIFIED, review 87 done |
| 6s | Wave 17 gaps (agents 87–88): sudoers-audit (pushed, review 89 done), pam-config-audit (pushed, review 88 done) | PUSHED_UNVERIFIED |
| 6u | Wave 18 gaps (agents 90–92): wpa-supplicant-config-audit (no new package: extension of hostapd-config-audit pushed, review 90 done), ipsec-config-audit (pushed, review 91 done) | PUSHED_UNVERIFIED |
| 6v | Wave 19 gaps (agents 93–94): mender-config-audit (pushed, review 92 done), package-source-audit (pushed, review 93 done) | PUSHED_UNVERIFIED |
| 6w | Wave 20 gaps (agents 95–96): miniupnpd-config-audit (pushed, review 94 done), nfs-exports-audit (pushed, review 95 done) | PUSHED_UNVERIFIED |
| 6x | Wave 21 gaps (agents 97–98): rsyncd-config-audit (pushed, review 96 done), crontab-audit (pushed, review 97 running) | IN PROGRESS |
| 6y | Wave 22 gaps (agents 99–101): esphome-config-audit, bootloader-config-audit, ocpp-config-audit (pushed, review 98 running) | IN PROGRESS |
| 6z | Wave 23 gaps (agents 102–103): bacnet-observation, knx-observation | IN PROGRESS |
| 6za | Wave 24 gap (agent 104): dnp3-observation | IN PROGRESS |
| 6zb | Wave 25 gaps (agents 105–106): stunnel-config-audit, crypttab-audit | IN PROGRESS |
| 7 | Validation phase (compile matrix, tests, fuzz, hardware) — not in this phase | NOT STARTED |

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

Everything below belongs to the later validation phase (MASTER_PLAN §13) and was **not** done here.

1. Resolve dependencies and compile each crate on host at its MSRV (1.81) and on a current stable toolchain; then the Xtensa (ESP32-S3) and RISC-V (ESP32-C3/C6) `no_std` feature matrices. Expect compile fixes: nothing has been compiled.
2. Run unit, integration, property and fuzz tests; replace any expected value that turns out wrong only after re-deriving it from the cited specification.
3. Run `cargo tree`/`cargo deny` to confirm the transitive license set and MSRV pins recorded in `standards/embedded.md` and each `THIRD_PARTY_NOTICES.md` (human review still needed for NCSA `libfuzzer-sys` and 0BSD `ieee802154`).
4. Measure RAM/flash with `size_of` and target builds; replace the unmeasured README estimates.
5. Hardware validation per `research/hardware/esp32-s3.md` (radio coexistence, USB role, power and recovery); `radio-observation-adapter` needs real hardware before any code.
6. Only after the above: CI, release gates, crates.io names, semver releases.
