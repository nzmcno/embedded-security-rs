# Tool-family capability map (Kali reference)

Source index: https://www.kali.org/tools/ (consulted as a capability catalogue only). No code from these tools is used; many are GPL-licensed and must not be translated.

| Family | Capability reused as idea | Package(s) | Excluded parts |
|---|---|---|---|
| Wireshark / tcpdump / Scapy | Header decoding, capture formats, metadata summaries | capture-records, capture-redaction, network-flow-summary | Live capture, injection |
| Nmap / arpwatch | Inventory and observed-configuration reporting, ARP mapping changes | network-baseline, arp-observation, scope-policy | Scanning engines, stealth, exploits |
| Kismet / aircrack-ng (observation parts only) | Receive-only AP inventory, security profile | wifi-inventory, wifi-security-profile, wifi-ie-analysis, wifi-channel-metrics | Cracking, deauthentication, injection |
| SSLyze / openssl x509 | Certificate and TLS configuration findings | certificate-summary, tls-policy | Active handshakes |
| dnsutils / dnspython | DNS message validation | dns-observation | Zone transfers against third parties |
| Binwalk / file / YARA | Artifact metadata, signatures | firmware-metadata, partition-inspect, artifact-digest, file-signatures (P1) | Extraction engines, full YARA |
