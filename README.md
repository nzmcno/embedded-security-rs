# embedded-security-rs

> **Experimental source.** Code and tests authored but not compiled or executed. ESP32 compatibility is a design target, not a verified claim. Not ready for production use.

Independently reusable, open-source Rust libraries for **authorized** embedded security assessment, defensive diagnostics, protocol interoperability and offline analysis. ESP32-S3 (`xtensa-esp32s3-none-elf`) is the first target, not the only one: most packages are portable `#![no_std]`, allocation-free and target-neutral.

This repository is also the control plane (roadmap, standards, registry, specifications) described in [MASTER_PLAN.md](MASTER_PLAN.md).

## Repository model

The authorized namespace for this work is this single repository. The master plan's "one repository per package" model is realised as one **self-contained** package directory per approved gap under [`crates/`](crates/). Each package has its own `Cargo.toml` (no workspace inheritance), licenses, notices, docs and tests, and depends on no other package here unless documented, so it can be split into its own repository unchanged.

## Packages

See [`registry/packages.json`](registry/packages.json) (authoritative) and [ROADMAP.md](ROADMAP.md). Every package is version `0.1.0`, `publish = false`, status `PUSHED_UNVERIFIED`, validation `NOT_RUN`.

<!-- BEGIN GENERATED PACKAGES -->
122 packages authored with 8852 test functions; validation NOT_RUN for all.

| Package | Priority | Decision | Target | Status | Independent review |
| --- | --- | --- | --- | --- | --- |
| [`embedded-sec-arp-observation`](crates/embedded-sec-arp-observation/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-03 |
| [`embedded-sec-artifact-digest`](crates/embedded-sec-artifact-digest/) | P0 | WRAP | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-09 |
| [`embedded-sec-audit-findings`](crates/embedded-sec-audit-findings/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-12 |
| [`embedded-sec-audit-records`](crates/embedded-sec-audit-records/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-12 |
| [`embedded-sec-ble-ad-analysis`](crates/embedded-sec-ble-ad-analysis/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-02 |
| [`embedded-sec-ble-gatt-audit`](crates/embedded-sec-ble-gatt-audit/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-02 |
| [`embedded-sec-ble-inventory`](crates/embedded-sec-ble-inventory/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-02 |
| [`embedded-sec-capture-records`](crates/embedded-sec-capture-records/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-07 |
| [`embedded-sec-capture-redaction`](crates/embedded-sec-capture-redaction/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-07 |
| [`embedded-sec-certificate-summary`](crates/embedded-sec-certificate-summary/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-17 |
| [`embedded-sec-dhcp-observation`](crates/embedded-sec-dhcp-observation/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-05 |
| [`embedded-sec-dns-observation`](crates/embedded-sec-dns-observation/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-05 |
| [`embedded-sec-firmware-metadata`](crates/embedded-sec-firmware-metadata/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-09 |
| [`embedded-sec-http-policy`](crates/embedded-sec-http-policy/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-17 |
| [`embedded-sec-network-baseline`](crates/embedded-sec-network-baseline/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-03 |
| [`embedded-sec-network-flow-summary`](crates/embedded-sec-network-flow-summary/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-03 |
| [`embedded-sec-partition-inspect`](crates/embedded-sec-partition-inspect/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-09 |
| [`embedded-sec-scope-policy`](crates/embedded-sec-scope-policy/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-12 |
| [`embedded-sec-tls-policy`](crates/embedded-sec-tls-policy/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-17 |
| [`embedded-sec-wifi-channel-metrics`](crates/embedded-sec-wifi-channel-metrics/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-01 |
| [`embedded-sec-wifi-ie-analysis`](crates/embedded-sec-wifi-ie-analysis/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-04 |
| [`embedded-sec-wifi-inventory`](crates/embedded-sec-wifi-inventory/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-01 |
| [`embedded-sec-wifi-security-profile`](crates/embedded-sec-wifi-security-profile/) | P0 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-04 |
| [`embedded-sec-binary-regions`](crates/embedded-sec-binary-regions/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-13 |
| [`embedded-sec-can-observation`](crates/embedded-sec-can-observation/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-08 |
| [`embedded-sec-coap-policy`](crates/embedded-sec-coap-policy/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-14 |
| [`embedded-sec-config-audit`](crates/embedded-sec-config-audit/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-22 |
| [`embedded-sec-dependency-manifest`](crates/embedded-sec-dependency-manifest/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-22 |
| [`embedded-sec-entropy-estimate`](crates/embedded-sec-entropy-estimate/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-10 |
| [`embedded-sec-evidence-manifest`](crates/embedded-sec-evidence-manifest/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-13 |
| [`embedded-sec-file-signatures`](crates/embedded-sec-file-signatures/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-10 |
| [`embedded-sec-hid-descriptor-inspect`](crates/embedded-sec-hid-descriptor-inspect/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-20 |
| [`embedded-sec-i2c-inventory`](crates/embedded-sec-i2c-inventory/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-06 |
| [`embedded-sec-ir-timing-analysis`](crates/embedded-sec-ir-timing-analysis/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-16 |
| [`embedded-sec-log-normalize`](crates/embedded-sec-log-normalize/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-22 |
| [`embedded-sec-lora-metadata`](crates/embedded-sec-lora-metadata/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-18 |
| [`embedded-sec-mdns-inventory`](crates/embedded-sec-mdns-inventory/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-21 |
| [`embedded-sec-modbus-observation`](crates/embedded-sec-modbus-observation/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-08 |
| [`embedded-sec-mqtt-policy`](crates/embedded-sec-mqtt-policy/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-14 |
| [`embedded-sec-ndef-inspect`](crates/embedded-sec-ndef-inspect/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-11 |
| [`embedded-sec-ntp-observation`](crates/embedded-sec-ntp-observation/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-21 |
| [`embedded-sec-pcapng-stream`](crates/embedded-sec-pcapng-stream/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-01 |
| [`embedded-sec-protocol-identify`](crates/embedded-sec-protocol-identify/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-19 |
| [`embedded-sec-rfid-format-inspect`](crates/embedded-sec-rfid-format-inspect/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-11 |
| [`embedded-sec-serial-records`](crates/embedded-sec-serial-records/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-16 |
| [`embedded-sec-service-inventory`](crates/embedded-sec-service-inventory/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-06 |
| [`embedded-sec-signal-statistics`](crates/embedded-sec-signal-statistics/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-10 |
| [`embedded-sec-signature-match`](crates/embedded-sec-signature-match/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-13 |
| [`embedded-sec-snmp-metadata`](crates/embedded-sec-snmp-metadata/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-19 |
| [`embedded-sec-ssdp-observation`](crates/embedded-sec-ssdp-observation/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-21 |
| [`embedded-sec-usb-descriptor-audit`](crates/embedded-sec-usb-descriptor-audit/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-20 |
| [`embedded-sec-zigbee-metadata`](crates/embedded-sec-zigbee-metadata/) | P1 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-18 |
| [`embedded-sec-account-file-audit`](crates/embedded-sec-account-file-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-47 |
| [`embedded-sec-advisory-match`](crates/embedded-sec-advisory-match/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-30 |
| [`embedded-sec-auth-throttle`](crates/embedded-sec-auth-throttle/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-41 |
| [`embedded-sec-avb-vbmeta-inspect`](crates/embedded-sec-avb-vbmeta-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-65 |
| [`embedded-sec-ble-mesh-provisioning-audit`](crates/embedded-sec-ble-mesh-provisioning-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-55 |
| [`embedded-sec-ble-pairing-audit`](crates/embedded-sec-ble-pairing-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-23 |
| [`embedded-sec-ble-tracker-detect`](crates/embedded-sec-ble-tracker-detect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-26 |
| [`embedded-sec-bluez-config-audit`](crates/embedded-sec-bluez-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-81 |
| [`embedded-sec-boot-log-posture`](crates/embedded-sec-boot-log-posture/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-36 |
| [`embedded-sec-coredump-inspect`](crates/embedded-sec-coredump-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-45 |
| [`embedded-sec-crl-inspect`](crates/embedded-sec-crl-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-37 |
| [`embedded-sec-crontab-audit`](crates/embedded-sec-crontab-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | pending |
| [`embedded-sec-dbus-policy-audit`](crates/embedded-sec-dbus-policy-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-85 |
| [`embedded-sec-device-tree-audit`](crates/embedded-sec-device-tree-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-67 |
| [`embedded-sec-dnsmasq-config-audit`](crates/embedded-sec-dnsmasq-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-72 |
| [`embedded-sec-eap-policy`](crates/embedded-sec-eap-policy/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-51 |
| [`embedded-sec-efuse-posture`](crates/embedded-sec-efuse-posture/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-25 |
| [`embedded-sec-elf-hardening`](crates/embedded-sec-elf-hardening/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-35 |
| [`embedded-sec-espnow-observation`](crates/embedded-sec-espnow-observation/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-53 |
| [`embedded-sec-firewall-ruleset-audit`](crates/embedded-sec-firewall-ruleset-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-63 |
| [`embedded-sec-fit-image-inspect`](crates/embedded-sec-fit-image-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-54 |
| [`embedded-sec-flow-acl`](crates/embedded-sec-flow-acl/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-33 |
| [`embedded-sec-fstab-audit`](crates/embedded-sec-fstab-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-75 |
| [`embedded-sec-hostapd-config-audit`](crates/embedded-sec-hostapd-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-59 |
| [`embedded-sec-init-service-audit`](crates/embedded-sec-init-service-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-61 |
| [`embedded-sec-ipsec-config-audit`](crates/embedded-sec-ipsec-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-91 |
| [`embedded-sec-kernel-config-audit`](crates/embedded-sec-kernel-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-71 |
| [`embedded-sec-lighttpd-config-audit`](crates/embedded-sec-lighttpd-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-79 |
| [`embedded-sec-matter-onboarding-audit`](crates/embedded-sec-matter-onboarding-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-32 |
| [`embedded-sec-mcuboot-inspect`](crates/embedded-sec-mcuboot-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-49 |
| [`embedded-sec-mender-config-audit`](crates/embedded-sec-mender-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-92 |
| [`embedded-sec-miniupnpd-config-audit`](crates/embedded-sec-miniupnpd-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-94 |
| [`embedded-sec-mosquitto-config-audit`](crates/embedded-sec-mosquitto-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-62 |
| [`embedded-sec-mud-policy`](crates/embedded-sec-mud-policy/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-42 |
| [`embedded-sec-ndp-observation`](crates/embedded-sec-ndp-observation/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-29 |
| [`embedded-sec-nfs-exports-audit`](crates/embedded-sec-nfs-exports-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-95 |
| [`embedded-sec-nvs-inspect`](crates/embedded-sec-nvs-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-27 |
| [`embedded-sec-ocpp-config-audit`](crates/embedded-sec-ocpp-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | pending |
| [`embedded-sec-opcua-endpoint-policy`](crates/embedded-sec-opcua-endpoint-policy/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-60 |
| [`embedded-sec-openvpn-config-audit`](crates/embedded-sec-openvpn-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-74 |
| [`embedded-sec-openwrt-config-audit`](crates/embedded-sec-openwrt-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-66 |
| [`embedded-sec-otadata-inspect`](crates/embedded-sec-otadata-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-31 |
| [`embedded-sec-package-source-audit`](crates/embedded-sec-package-source-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-93 |
| [`embedded-sec-pam-config-audit`](crates/embedded-sec-pam-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-88 |
| [`embedded-sec-radius-observation`](crates/embedded-sec-radius-observation/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-48 |
| [`embedded-sec-rauc-config-audit`](crates/embedded-sec-rauc-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-69 |
| [`embedded-sec-report-export`](crates/embedded-sec-report-export/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-15 |
| [`embedded-sec-resource-budget`](crates/embedded-sec-resource-budget/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-15 |
| [`embedded-sec-rng-health`](crates/embedded-sec-rng-health/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-40 |
| [`embedded-sec-rsyncd-config-audit`](crates/embedded-sec-rsyncd-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-96 |
| [`embedded-sec-sbom-export`](crates/embedded-sec-sbom-export/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-34 |
| [`embedded-sec-secure-boot-block`](crates/embedded-sec-secure-boot-block/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-15 |
| [`embedded-sec-secure-boot-verify`](crates/embedded-sec-secure-boot-verify/) | P2 | WRAP | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-24 |
| [`embedded-sec-smb-config-audit`](crates/embedded-sec-smb-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-78 |
| [`embedded-sec-snmpd-config-audit`](crates/embedded-sec-snmpd-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-68 |
| [`embedded-sec-ssh-policy`](crates/embedded-sec-ssh-policy/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-44 |
| [`embedded-sec-sshd-config-audit`](crates/embedded-sec-sshd-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-64 |
| [`embedded-sec-stp-observation`](crates/embedded-sec-stp-observation/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-50 |
| [`embedded-sec-sudoers-audit`](crates/embedded-sec-sudoers-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-89 |
| [`embedded-sec-suit-manifest-inspect`](crates/embedded-sec-suit-manifest-inspect/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-57 |
| [`embedded-sec-swupdate-config-audit`](crates/embedded-sec-swupdate-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-80 |
| [`embedded-sec-sysctl-config-audit`](crates/embedded-sec-sysctl-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-73 |
| [`embedded-sec-systemd-unit-audit`](crates/embedded-sec-systemd-unit-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-70 |
| [`embedded-sec-thread-dataset-audit`](crates/embedded-sec-thread-dataset-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-43 |
| [`embedded-sec-time-sync-config-audit`](crates/embedded-sec-time-sync-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-82 |
| [`embedded-sec-uboot-env-audit`](crates/embedded-sec-uboot-env-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-58 |
| [`embedded-sec-udev-rules-audit`](crates/embedded-sec-udev-rules-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-86 |
| [`embedded-sec-wifi-mgmt-anomaly`](crates/embedded-sec-wifi-mgmt-anomaly/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-28 |
| [`embedded-sec-wireguard-config-audit`](crates/embedded-sec-wireguard-config-audit/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-52 |
| [`embedded-sec-wmbus-metadata`](crates/embedded-sec-wmbus-metadata/) | P2 | CREATE | PORTABLE_NO_STD | PUSHED_UNVERIFIED | reviewer-56 |

### Capabilities without a package (yet)

| Capability | Priority | Decision | Status | Note |
| --- | --- | --- | --- | --- |
| pcap-stream | P1 | REUSE | SPECIFIED | Covered by embedded-sec-capture-records (this repository); no separate package. |
| bacnet-observation | P2 | RESEARCH | CLAIMED |  |
| bootloader-config-audit | P2 | RESEARCH | CLAIMED |  |
| crypttab-audit | P2 | RESEARCH | CLAIMED |  |
| dnp3-observation | P2 | RESEARCH | CLAIMED |  |
| esphome-config-audit | P2 | RESEARCH | CLAIMED |  |
| knx-observation | P2 | RESEARCH | CLAIMED |  |
| protocol-fixtures | P2 | RESEARCH | SPECIFIED | Not justified yet (YAGNI): fixture builders are protocol-specific; revisit when 3+ packages duplicate one prot |
| radio-observation-adapter | P2 | HARDWARE_REQUIRED | SPECIFIED | Receive-only adapter contract specified; esp-radio 1.0.0-rc.0 needs Rust 1.100, sniffer/BLE APIs unstable, bt- |
| storage-records | P2 | REUSE | SPECIFIED | None in software: sequential-storage 8.0.2 provides power-fail-safe CRC-protected wear-levelled queue/map over |
| stunnel-config-audit | P2 | RESEARCH | CLAIMED |  |
| wpa-supplicant-config-audit | P2 | EXTEND | PUSHED_UNVERIFIED | audit_wpa_supplicant judged networks and the certificate check; options of phase1 and phase2, unusable ca_cert |
<!-- END GENERATED PACKAGES -->

## Layout

| Path | Purpose |
|---|---|
| `crates/embedded-sec-*/` | Packages (one per capability gap) |
| `standards/` | Architecture, API, embedded, security, testing, licensing, delivery standards |
| `specifications/` | Per-capability specifications written before code |
| `registry/` | Capability queue, packages, reused dependencies (JSON) |
| `tools/` | `update_registry.py`: refreshes the package tables above and the counts in the registry |
| `research/` | Evidence notes (Rust crates, tool families, hardware) |
| `templates/` | Crate, specification, task and research templates |
| `tasks/`, `reports/` | Per-task records and per-agent reports |
| `.agents/skills/` | Reviewed upstream Rust skills (pinned in `skills-lock.json`) and local skills |

## Scope and exclusions

In scope: receive-only observation, parsing and validation of supplied data, policy evaluation, inventory, evidence handling and reporting. Out of scope and never implemented: credential theft or cracking, covert interception, exploit delivery, payloads, persistence, evasion, destructive or flooding traffic, deauthentication or jamming, unauthorized access, credential or tag cloning, custom cryptographic primitives.

## Status of claims

- Nothing has been compiled (`cargo build/check/test` were deliberately not run in this phase).
- No tests have been executed; no coverage or timing figures exist.
- No hardware has been used. Board, flash, PSRAM and pinout are unknown.
- No crates.io releases. Dependency research is preliminary; see each package's `THIRD_PARTY_NOTICES.md`.

## License

Independently authored code is licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option. Third-party material is listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). This licensing policy is a proposal, not legal clearance.
