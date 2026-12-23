//! Reads the text of a configuration.

use crate::field::{Field, Section};
use crate::finding::{FindingKind, Findings, Location, Severity};
use crate::key::{KeyStatus, PublicKey};
use crate::model::{Model, Port, Routing};
use crate::prefix::Family;
use crate::settings::check_preshared_key;
use crate::value::{self, DnsEntry, ValueError};
use crate::Consumer;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Before the first section.
    Outside,
    Interface,
    Peer,
    /// In a section that was reported as unknown.
    Unknown,
}

struct Reader<'m, const P: usize, const A: usize, const F: usize> {
    model: &'m mut Model<P, A>,
    findings: &'m mut Findings<F>,
    consumer: Consumer,
    place: Place,
    /// The current line, and the current peer if any.
    location: Location,
    has_interface: bool,
    /// Keys used so far, one bit each. The first set is for all `[Interface]`
    /// sections, the second for the current `[Peer]`.
    interface_keys: u32,
    peer_keys: u32,
    /// Number of the current peer, 0 for none.
    peer: u32,
    case_reported: bool,
    outside_reported: bool,
    /// A line or section was not evaluated that may belong to the interface.
    interface_skipped: bool,
}

/// Reads all lines. Returns `false` if the text cannot be evaluated at all.
pub(crate) fn read<const P: usize, const A: usize, const F: usize>(
    text: &[u8],
    consumer: Consumer,
    model: &mut Model<P, A>,
    findings: &mut Findings<F>,
) -> bool {
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        findings.report(Severity::High, FindingKind::Utf16, Location::NONE);
        return false;
    }
    let text = match text.strip_prefix(b"\xEF\xBB\xBF") {
        Some(text) => {
            let first_line = Location::new(1, 0);
            findings.report(Severity::Medium, FindingKind::ByteOrderMark, first_line);
            text
        }
        None => text,
    };
    if consumer == Consumer::WgQuick {
        model.interface.routing = Routing::Automatic;
        model.interface.needs_address = true;
    }
    let mut reader = Reader {
        model,
        findings,
        consumer,
        place: Place::Outside,
        location: Location::NONE,
        has_interface: false,
        interface_keys: 0,
        peer_keys: 0,
        peer: 0,
        case_reported: false,
        outside_reported: false,
        interface_skipped: false,
    };
    let mut number = 0u32;
    for line in text.split(|byte| *byte == b'\n') {
        number = number.saturating_add(1);
        reader.location = Location::new(number, reader.peer);
        reader.read_line(line);
    }
    if consumer == Consumer::Wg && !reader.has_interface && !reader.interface_skipped {
        reader.model.interface.is_elsewhere = true;
    }
    true
}

impl<const P: usize, const A: usize, const F: usize> Reader<'_, P, A, F> {
    fn report(&mut self, severity: Severity, kind: FindingKind) {
        self.findings.report(severity, kind, self.location);
    }

    fn read_line(&mut self, line: &[u8]) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if has_misleading_character(line) {
            self.report(Severity::Medium, FindingKind::MisleadingCharacter);
        }
        let hash = line.iter().position(|byte| *byte == b'#');
        let code = line.get(..hash.unwrap_or(line.len())).unwrap_or(line);
        let code = code.trim_ascii();
        if code.is_empty() {
            return;
        }
        if code.starts_with(b"[") {
            self.open_section(code);
            return;
        }
        let section = match self.place {
            Place::Interface => Section::Interface,
            Place::Peer => Section::Peer,
            Place::Unknown => return,
            Place::Outside => {
                if !self.outside_reported {
                    self.outside_reported = true;
                    self.interface_skipped = true;
                    self.report(Severity::Medium, FindingKind::LineOutsideSection);
                }
                return;
            }
        };
        let equals = code.iter().position(|byte| *byte == b'=');
        let Some((name, value)) = equals.and_then(|index| code.split_at_checked(index)) else {
            self.report(Severity::Medium, FindingKind::LineMalformed);
            return;
        };
        let name = name.trim_ascii_end();
        // `value` starts with "=".
        let value = value.get(1..).unwrap_or_default().trim_ascii_start();
        if name.is_empty() {
            self.report(Severity::Medium, FindingKind::LineMalformed);
            return;
        }
        let Some(field) = Field::from_name(name) else {
            self.report(Severity::Medium, FindingKind::KeyUnknown);
            return;
        };
        self.check_case(name, field.name());
        if field.section() != section {
            self.interface_skipped |= field.section() == Section::Interface;
            self.report(Severity::Medium, FindingKind::KeyInWrongSection(field));
            return;
        }
        if field.is_hook() && hash.is_some() {
            self.report(Severity::Low, FindingKind::HookWithHash(field));
        }
        self.read_field(field, value);
    }

    fn open_section(&mut self, header: &[u8]) {
        // Ends the peer before it, also if the section is unknown.
        self.model.close_peer(self.findings);
        let line = self.location.line().unwrap_or(0);
        self.peer = 0;
        self.location = Location::new(line, 0);
        if header.eq_ignore_ascii_case(b"[Peer]") {
            self.check_case(header, "[Peer]");
            self.place = Place::Peer;
            self.peer_keys = 0;
            self.location = self.model.open_peer(line, self.findings);
            self.peer = self.location.peer().unwrap_or(0);
        } else if header.eq_ignore_ascii_case(b"[Interface]") {
            self.check_case(header, "[Interface]");
            self.place = Place::Interface;
            if self.has_interface {
                self.report(Severity::Medium, FindingKind::SectionRepeated);
            } else {
                self.has_interface = true;
                self.model.interface.location = self.location;
            }
        } else {
            self.place = Place::Unknown;
            self.interface_skipped = true;
            self.report(Severity::Medium, FindingKind::SectionUnknown);
        }
    }

    fn check_case(&mut self, text: &[u8], manual: &str) {
        if text != manual.as_bytes() && !self.case_reported {
            self.case_reported = true;
            self.report(Severity::Info, FindingKind::KeyCase);
        }
    }

    fn read_field(&mut self, field: Field, value: &[u8]) {
        if field.is_quick_only() && self.consumer == Consumer::Wg {
            self.report(Severity::Medium, FindingKind::KeyQuickOnly(field));
        }
        let keys = match field.section() {
            Section::Interface => &mut self.interface_keys,
            Section::Peer => &mut self.peer_keys,
        };
        let is_repeated = *keys & field.bit() != 0;
        *keys |= field.bit();
        if is_repeated && !field.may_repeat() {
            self.report(Severity::Medium, FindingKind::KeyRepeated(field));
        }

        if value.is_empty() {
            self.refuse_empty(field);
        } else if field.is_hook() {
            // `wg` runs no commands. The key was reported above.
            if self.consumer == Consumer::WgQuick {
                self.model.interface.add_hook(field, self.location);
            }
        } else if let Ok(value) = core::str::from_utf8(value) {
            self.read_value(field, value);
        } else {
            self.refuse(field, ValueError::Malformed, self.location);
        }
    }

    fn refuse_empty(&mut self, field: Field) {
        let severity = match field {
            Field::PrivateKey | Field::PublicKey => Severity::High,
            // Documented for `wg set`: the peer then has no addresses.
            Field::AllowedIps => Severity::Low,
            _ => Severity::Medium,
        };
        self.report(severity, FindingKind::ValueEmpty(field));
        if field != Field::AllowedIps {
            self.model.note_unreadable(field);
        }
    }

    /// Reports a value other than a key or an endpoint.
    fn refuse(&mut self, field: Field, error: ValueError, location: Location) {
        let kind = match error {
            ValueError::Malformed => FindingKind::ValueMalformed(field),
            ValueError::OutOfRange => FindingKind::ValueOutOfRange(field),
        };
        let severity = match field {
            Field::PrivateKey | Field::PublicKey => Severity::High,
            _ => Severity::Medium,
        };
        self.findings.report(severity, kind, location);
        self.model.note_unreadable(field);
    }

    fn read_value(&mut self, field: Field, value: &str) {
        let location = self.location;
        match field {
            Field::PrivateKey => {
                let status = KeyStatus::from_base64(value.as_bytes());
                self.model.set_private_key(status, location, self.findings);
            }
            Field::PublicKey => {
                let key = PublicKey::from_base64(value.as_bytes());
                self.model.set_public_key(key, location, self.findings);
            }
            Field::PresharedKey => {
                let status = KeyStatus::from_base64(value.as_bytes());
                check_preshared_key(status, location, self.findings);
            }
            Field::Endpoint => {
                let endpoint = value::endpoint(value);
                self.model.set_endpoint(endpoint, location, self.findings);
            }
            Field::ListenPort => match value::number_16(value) {
                Ok(0) => self.model.interface.port = Port::Random,
                Ok(_) => self.model.interface.port = Port::Fixed,
                Err(error) => self.refuse(field, error, location),
            },
            Field::FwMark => {
                if let Err(error) = value::check_mark(value) {
                    self.refuse(field, error, location);
                }
            }
            Field::Mtu => match value::decimal(value) {
                Ok(mtu) => self.model.set_mtu(mtu, location, self.findings),
                Err(error) => self.refuse(field, error, location),
            },
            Field::PersistentKeepalive => match value::keepalive(value) {
                Ok(seconds) => self.model.set_keepalive(seconds),
                Err(error) => self.refuse(field, error, location),
            },
            Field::Table => self.read_table(value),
            Field::SaveConfig => match value {
                "true" => self.report(Severity::Info, FindingKind::SaveConfig),
                "false" => {}
                _ => self.report(Severity::Low, FindingKind::SaveConfigUnclear),
            },
            Field::Address | Field::Dns | Field::AllowedIps => self.read_list(field, value),
            // Handled by the caller.
            Field::PreUp | Field::PostUp | Field::PreDown | Field::PostDown => {}
        }
    }

    fn read_table(&mut self, value: &str) {
        let is_known = value == "auto" || value == "off" || value::decimal(value).is_ok();
        if !is_known {
            self.report(Severity::Low, FindingKind::TableUnclear);
        }
        if self.consumer == Consumer::WgQuick {
            // An unclear value may be ignored, so it does not lower severities.
            self.model.interface.routing = if is_known && value != "auto" {
                Routing::Other
            } else {
                Routing::Automatic
            };
        }
    }

    fn read_list(&mut self, field: Field, value: &str) {
        for (index, entry) in value.split(',').enumerate() {
            let location = self.location.entry_at(index);
            let entry = entry.trim_ascii();
            if entry.is_empty() {
                let kind = FindingKind::ListGap(field);
                self.findings.report(Severity::Medium, kind, location);
            } else if field == Field::Dns {
                self.read_dns(entry, location);
            } else {
                self.read_prefix(field, entry, location);
            }
        }
    }

    fn read_dns(&mut self, entry: &str, location: Location) {
        match value::dns_entry(entry) {
            DnsEntry::Server => self.model.interface.has_dns_server = true,
            DnsEntry::SearchDomain => self.model.interface.search_domains.add(location),
            DnsEntry::NotAnAddress => {
                let kind = FindingKind::DnsNotAnAddress;
                self.findings.report(Severity::Medium, kind, location);
                self.model.note_unreadable(Field::Dns);
            }
            DnsEntry::Malformed => self.refuse(Field::Dns, ValueError::Malformed, location),
        }
    }

    /// Reads an entry of `Address` or `AllowedIPs`.
    fn read_prefix(&mut self, field: Field, entry: &str, location: Location) {
        let (prefix, has_len) = match value::prefix(entry) {
            Ok(read) => read,
            Err(error) => {
                self.refuse(field, error, location);
                return;
            }
        };
        if field == Field::Address {
            // Host bits are normal here, and the length is optional.
            self.model.interface.needs_address = false;
            if prefix.family == Family::V6 {
                self.model.interface.uses_ipv6 = true;
            }
            return;
        }
        if !has_len {
            let kind = FindingKind::PrefixWithoutLength;
            self.findings.report(Severity::Low, kind, location);
        }
        self.model.add_prefix(prefix, location, self.findings);
    }
}

/// Finds characters that can make a line look different from what is read: control
/// characters except tab, U+0080 to U+009F, the line and paragraph separators, and
/// the characters with the Unicode property `Bidi_Control`.
fn has_misleading_character(line: &[u8]) -> bool {
    let mut rest = line;
    while let Some((first, after)) = rest.split_first() {
        let is_misleading = match *first {
            b'\t' => false,
            0..=0x1F | 0x7F => true,
            0xC2 => matches!(after, [0x80..=0x9F, ..]),
            // U+061C
            0xD8 => matches!(after, [0x9C, ..]),
            // U+200E, U+200F, U+2028 to U+202E; U+2066 to U+2069
            0xE2 => matches!(
                after,
                [0x80, 0x8E | 0x8F | 0xA8..=0xAE, ..] | [0x81, 0xA6..=0xA9, ..]
            ),
            _ => false,
        };
        if is_misleading {
            return true;
        }
        rest = after;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn misleading_characters() {
        for text in [
            "a\rb",
            "\0",
            "\u{1b}[2K",
            "\u{7f}",
            "\u{85}",
            "\u{61c}",
            "\u{200e}",
            "\u{200f}",
            "\u{2028}",
            "\u{202e}",
            "\u{2066}",
            "\u{2069}",
        ] {
            assert!(has_misleading_character(text.as_bytes()), "{text:?}");
        }
        for text in ["", "a\tb", "é", "\u{a0}", "\u{2010}", "\u{202f}", "\u{206a}", "日本"] {
            assert!(!has_misleading_character(text.as_bytes()), "{text:?}");
        }
        // Cut off inside a character.
        assert!(!has_misleading_character(&[0xE2]));
        assert!(!has_misleading_character(&[0xE2, 0x80]));
    }
}
