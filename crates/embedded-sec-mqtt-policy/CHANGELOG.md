# Changelog

## 0.1.0 — unreleased

- Initial experimental source. Not compiled, tests not run, hardware compatibility unverified.
- Bounded decoder: fixed header, Variable Byte Integer, CONNECT, CONNACK, PUBLISH,
  SUBSCRIBE, UNSUBSCRIBE, packet identifiers of acknowledgement packets; MQTT 5.0
  property blocks length-checked and skipped.
- Protocol validation (`validate_frame`), policy assessment (`assess_frame`) and
  `SessionMonitor` with counters and a QoS 2 rate window.
