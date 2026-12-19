# Task radio-observation-adapter

- Capability: radio-observation-adapter (P2)
- Owner (agent id): agent-23
- Decision: HARDWARE_REQUIRED (design note; no crate)
- Package path: none
- Files authored: `specifications/radio-observation-adapter.md`
- Tests authored: none
- Static review findings: esp-radio 1.0.0-rc.0 (2026-12-10, MSRV 1.100) / 0.18.0 (MSRV 1.88) sniffer API verified from source (`WifiController::sniffer`, `Sniffer::set_promiscuous_mode`, `Sniffer::set_receive_cb(fn(PromiscuousPkt))`, all `#[instability::unstable]`, feature `sniffer`); BLE `BleConnector` implements bt-hci Transport; trouble-host 0.8.0 `EventHandler::on_adv_reports(LeAdvReportsIter)`. Version skew: esp-radio rc.0 uses bt-hci 0.9, trouble-host 0.8 uses bt-hci 0.10. `Sniffer::send_raw_frame` exists upstream and is excluded by contract.
- Validation: NOT_RUN
- Commit SHA: (coordinator)
- Next action: on hardware, work through the 10-item verification checklist in the spec, then author an ESP32_ADAPTER crate with pure conversion functions.
