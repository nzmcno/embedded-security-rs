//! JSON export of findings and entries through `core::fmt::Write`.

use core::fmt::{self, Write};

use crate::{ConfigEntry, ConfigValue, Finding};

/// Writes `{"rule":..,"severity":..,"key":..,"kind":..}` (no trailing newline).
///
/// Findings contain no configuration values, so nothing is redacted here.
///
/// # Errors
///
/// Propagates `core::fmt::Error` from `out`.
pub fn write_finding_json<W: Write + ?Sized>(finding: &Finding<'_>, out: &mut W) -> fmt::Result {
    out.write_str("{\"rule\":")?;
    write_json_str(out, finding.rule_id.as_bytes())?;
    out.write_str(",\"severity\":\"")?;
    out.write_str(finding.severity.as_str())?;
    out.write_str("\",\"key\":")?;
    write_json_str(out, finding.key)?;
    out.write_str(",\"kind\":\"")?;
    out.write_str(finding.kind.as_str())?;
    out.write_str("\"}")
}

/// Writes `{"key":..,"type":..,"value":..}` (no trailing newline).
///
/// Sensitive entries are written as `"value":"[REDACTED]"`. `Str` and `Unquoted`
/// values are JSON-escaped (invalid UTF-8 → `\ufffd`, controls → `\uXXXX`); `Bytes`
/// values are lowercase hex strings.
///
/// # Errors
///
/// Propagates `core::fmt::Error` from `out`.
pub fn write_entry_json<W: Write + ?Sized>(entry: &ConfigEntry<'_>, out: &mut W) -> fmt::Result {
    out.write_str("{\"key\":")?;
    write_json_str(out, entry.key())?;
    out.write_str(",\"type\":\"")?;
    out.write_str(entry.value().type_name())?;
    out.write_str("\",\"value\":")?;
    if entry.is_sensitive() {
        out.write_str("\"[REDACTED]\"")?;
    } else {
        match entry.value() {
            ConfigValue::Bool(b) => out.write_str(if b { "true" } else { "false" })?,
            ConfigValue::Int(i) => write!(out, "{i}")?,
            ConfigValue::UInt(u) => write!(out, "{u}")?,
            ConfigValue::Str(s) | ConfigValue::Unquoted(s) => write_json_str(out, s)?,
            ConfigValue::Bytes(b) => {
                out.write_char('"')?;
                for byte in b {
                    write!(out, "{byte:02x}")?;
                }
                out.write_char('"')?;
            }
        }
    }
    out.write_char('}')
}

fn write_json_str<W: Write + ?Sized>(out: &mut W, bytes: &[u8]) -> fmt::Result {
    out.write_char('"')?;
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '"' => out.write_str("\\\"")?,
                '\\' => out.write_str("\\\\")?,
                '\n' => out.write_str("\\n")?,
                '\r' => out.write_str("\\r")?,
                '\t' => out.write_str("\\t")?,
                c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                    write!(out, "\\u{:04x}", u32::from(c))?;
                }
                c => out.write_char(c)?,
            }
        }
        if !chunk.invalid().is_empty() {
            out.write_str("\\ufffd")?;
        }
    }
    out.write_char('"')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FindingKind, Severity};
    use std::string::String;

    #[test]
    fn finding_json() {
        let f = Finding::new("ESP-1", Severity::High, b"CONFIG_X", FindingKind::BoolMismatch);
        let mut s = String::new();
        write_finding_json(&f, &mut s).unwrap();
        assert_eq!(
            s,
            "{\"rule\":\"ESP-1\",\"severity\":\"high\",\"key\":\"CONFIG_X\",\"kind\":\"bool_mismatch\"}"
        );
    }

    #[test]
    fn entry_json_redacts_sensitive() {
        let e = ConfigEntry::new(b"PASS", ConfigValue::Str(b"hunter2")).unwrap().sensitive();
        let mut s = String::new();
        write_entry_json(&e, &mut s).unwrap();
        assert_eq!(s, "{\"key\":\"PASS\",\"type\":\"str\",\"value\":\"[REDACTED]\"}");
    }

    #[test]
    fn entry_json_values() {
        let cases: &[(ConfigValue<'static>, &str)] = &[
            (ConfigValue::Bool(true), "true"),
            (ConfigValue::Int(-3), "-3"),
            (ConfigValue::UInt(u64::MAX), "18446744073709551615"),
            (ConfigValue::Str(b"a\"\x1b\xff"), "\"a\\\"\\u001b\\ufffd\""),
            (ConfigValue::Bytes(&[0x00, 0xab]), "\"00ab\""),
            (ConfigValue::Unquoted(b"1.5"), "\"1.5\""),
        ];
        for (value, expected) in cases {
            let e = ConfigEntry::new(b"K", *value).unwrap();
            let mut s = String::new();
            write_entry_json(&e, &mut s).unwrap();
            assert!(s.ends_with(&std::format!("\"value\":{expected}}}")), "{s}");
        }
    }
}
