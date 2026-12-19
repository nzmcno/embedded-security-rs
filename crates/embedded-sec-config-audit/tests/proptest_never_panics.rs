//! Property tests. Authored, not executed.

use embedded_sec_config_audit::{
    evaluate, parse_sdkconfig, parse_sdkconfig_line, Check, ConfigEntry, ConfigTable, ConfigValue,
    FindingBuffer, Rule, SdkconfigOptions, SecretPolicy, Severity,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn sdkconfig_never_panics(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
        for line in data.split(|&b| b == b'\n') {
            let _ = parse_sdkconfig_line(line);
        }
        let mut scratch = [0u8; 64];
        let mut table: ConfigTable<'_, 16> = ConfigTable::new();
        let _ = parse_sdkconfig(&data, &mut scratch, &SdkconfigOptions::new(&[]), &mut table);
        prop_assert!(table.len() <= 16);
    }

    #[test]
    fn integer_lines_round_trip(v in any::<i64>()) {
        let text = format!("CONFIG_N={v}\n");
        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 1> = ConfigTable::new();
        parse_sdkconfig(text.as_bytes(), &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap();
        prop_assert_eq!(table.get(b"CONFIG_N").map(|e| e.value()), Some(ConfigValue::Int(v)));
    }

    #[test]
    fn hex_lines_round_trip(v in any::<u64>()) {
        let text = format!("CONFIG_H=0x{v:x}");
        let mut scratch = [0u8; 0];
        let mut table: ConfigTable<'_, 1> = ConfigTable::new();
        parse_sdkconfig(text.as_bytes(), &mut scratch, &SdkconfigOptions::new(&[]), &mut table).unwrap();
        prop_assert_eq!(table.get(b"CONFIG_H").map(|e| e.value()), Some(ConfigValue::UInt(v)));
    }

    #[test]
    fn int_range_matches_reference(v in any::<i64>(), a in any::<i64>(), b in any::<i64>()) {
        let (min, max) = if a <= b { (a, b) } else { (b, a) };
        let cfg = [ConfigEntry::new(b"K", ConfigValue::Int(v)).unwrap()];
        let rules = [Rule::new("R", Severity::Low, b"K", Check::IntRange { min, max }, "")];
        let mut sink: FindingBuffer<'_, 1> = FindingBuffer::new();
        let s = evaluate(&cfg, &rules, &mut sink);
        prop_assert_eq!(s.passed == 1, v >= min && v <= max);
    }

    #[test]
    fn secret_default_detection_matches_reference(
        secret in proptest::collection::vec(any::<u8>(), 0..16),
        defaults in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..16), 0..4),
    ) {
        let default_refs: Vec<&[u8]> = defaults.iter().map(Vec::as_slice).collect();
        let cfg = [ConfigEntry::new(b"S", ConfigValue::Bytes(&secret)).unwrap()];
        let rules = [Rule::new("S", Severity::High, b"S", Check::Secret(SecretPolicy::new(0, &default_refs)), "")];
        let mut sink: FindingBuffer<'_, 1> = FindingBuffer::new();
        evaluate(&cfg, &rules, &mut sink);
        let is_default = !secret.is_empty() && defaults.iter().any(|d| *d == secret);
        let reported = sink.as_slice().first().map(|f| f.kind)
            == Some(embedded_sec_config_audit::FindingKind::SecretKnownDefault);
        prop_assert_eq!(reported, is_default);
    }
}
