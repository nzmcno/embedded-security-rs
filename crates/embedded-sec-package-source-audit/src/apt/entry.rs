//! One source of apt, in either form.

use crate::address::{combine, hash, read, Address, Sources};
use crate::finding::{FindingKind, Report, Severity};
use crate::names::{resembles, state, State};
use crate::place;
use crate::text::{contains, is_blank, trim, unquote};

/// An option that is judged.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Judged {
    Trusted,
    Insecure,
    Weak,
    Downgrade,
    ValidUntil,
    Date,
    SignedBy,
}

/// Both spellings of every option: in one line, and as a field.
static OPTIONS: [(&str, &str, Option<Judged>); 24] = [
    ("trusted", "Trusted", Some(Judged::Trusted)),
    ("allow-insecure", "Allow-Insecure", Some(Judged::Insecure)),
    ("allow-weak", "Allow-Weak", Some(Judged::Weak)),
    (
        "allow-downgrade-to-insecure",
        "Allow-Downgrade-To-Insecure",
        Some(Judged::Downgrade),
    ),
    (
        "check-valid-until",
        "Check-Valid-Until",
        Some(Judged::ValidUntil),
    ),
    ("check-date", "Check-Date", Some(Judged::Date)),
    ("signed-by", "Signed-By", Some(Judged::SignedBy)),
    ("arch", "Architectures", None),
    ("lang", "Languages", None),
    ("target", "Targets", None),
    ("include", "Include", None),
    ("exclude", "Exclude", None),
    ("pdiffs", "PDiffs", None),
    ("by-hash", "By-Hash", None),
    ("valid-until-min", "Valid-Until-Min", None),
    ("valid-until-max", "Valid-Until-Max", None),
    ("date-max-future", "Date-Max-Future", None),
    ("inrelease-path", "InRelease-Path", None),
    ("snapshot", "Snapshot", None),
    ("contact", "Contact", None),
    ("bugs", "Bugs", None),
    ("description", "Description", None),
    // As fields these are handled before; in one line they have their own place.
    ("", "Components", None),
    ("", "Enabled", None),
];

/// In which form an option is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    OneLine,
    Field,
}

/// The name without what adds to a list or removes from it: `arch+=`, `arch-=`,
/// `Architectures-Add`, `Architectures-Remove`.
fn without_operator(form: Form, name: &[u8]) -> &[u8] {
    match form {
        Form::OneLine => match name {
            [rest @ .., b'+' | b'-'] => rest,
            _ => name,
        },
        Form::Field => ["-add", "-remove"]
            .iter()
            .find_map(|suffix| {
                let (rest, end) = name.split_at_checked(name.len().checked_sub(suffix.len())?)?;
                end.eq_ignore_ascii_case(suffix.as_bytes()).then_some(rest)
            })
            .unwrap_or(name),
    }
}

/// What names the key.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    None,
    Named,
    /// The line of a fingerprint.
    Fingerprint(u32),
    /// A key in the text. It counts when something was seen inside, and its end.
    Embedded { has_content: bool, is_ended: bool },
}

/// Addresses and suites of one stanza that are compared with others.
const MAX_PARTS: usize = 16;

/// Hashes of a few words.
#[derive(Clone, Copy)]
struct Few {
    items: [Option<u64>; MAX_PARTS],
}

impl Few {
    const EMPTY: Self = Self {
        items: [None; MAX_PARTS],
    };

    /// Returns false if there is no room.
    fn add(&mut self, hash: u64) -> bool {
        match self.items.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(hash);
                true
            }
            None => false,
        }
    }
}

/// What was read of a source so far.
pub(super) struct Entry {
    /// The line of each option that lowers a protection.
    trusted: Option<u32>,
    insecure: Option<u32>,
    weak: Option<u32>,
    downgrade: Option<u32>,
    expiry: Option<u32>,
    key: Key,
    addresses: Few,
    suites: Few,
    is_cut: bool,
    has_plain_suite: bool,
    has_path_suite: bool,
    has_components: bool,
}

impl Entry {
    pub(super) const fn new() -> Self {
        Self {
            trusted: None,
            insecure: None,
            weak: None,
            downgrade: None,
            expiry: None,
            key: Key::None,
            addresses: Few::EMPTY,
            suites: Few::EMPTY,
            is_cut: false,
            has_plain_suite: false,
            has_path_suite: false,
            has_components: false,
        }
    }

    pub(super) fn address<'a>(
        &mut self,
        text: &'a [u8],
        line: u32,
        report: &mut Report<'_>,
    ) -> Option<Address<'a>> {
        // The manual shows no quotation marks here. If apt takes them away, the source is
        // in use, so it is judged.
        let plain = unquote(text);
        if plain.len() != text.len() {
            report.add(line, Severity::Medium, FindingKind::LineBroken);
        }
        let address = read(plain, line, report)?;
        self.is_cut |= !self.addresses.add(address.hash());
        Some(address)
    }

    pub(super) fn suite(&mut self, text: &[u8]) {
        if text.ends_with(b"/") {
            self.has_path_suite = true;
        } else {
            self.has_plain_suite = true;
        }
        self.is_cut |= !self.suites.add(hash(text.iter().copied()));
    }

    pub(super) fn component(&mut self) {
        self.has_components = true;
    }

    /// Whether address, suite and components are there and fit together.
    pub(super) fn is_complete(&self) -> bool {
        let has_address = self.addresses.items.iter().flatten().next().is_some();
        let has_suite = self.has_plain_suite || self.has_path_suite;
        has_address
            && has_suite
            && (self.has_components || !self.has_plain_suite)
            && !(self.has_components && self.has_path_suite)
    }

    /// Judges an option, or a part of its value. An empty value changes nothing. Returns
    /// whether the option is known.
    pub(super) fn option(
        &mut self,
        form: Form,
        name: &[u8],
        value: &[u8],
        line: u32,
        report: &mut Report<'_>,
    ) -> bool {
        let name = without_operator(form, name);
        let known = OPTIONS.iter().find(|(short, field, _)| match form {
            // The manual gives only this spelling.
            Form::OneLine => !name.is_empty() && name == short.as_bytes(),
            Form::Field => name.eq_ignore_ascii_case(field.as_bytes()),
        });
        let judged = match known {
            Some((_, _, None)) => return true,
            Some((_, _, Some(judged))) => *judged,
            None => {
                let names = OPTIONS
                    .iter()
                    .filter(|(_, _, judged)| judged.is_some())
                    .map(|(_, field, _)| *field);
                if resembles(name, names) {
                    report.add(line, Severity::Medium, FindingKind::OptionMisspelt);
                } else {
                    report.add(line, Severity::Low, FindingKind::OptionUnknown);
                }
                return false;
            }
        };
        if value.is_empty() {
            return true;
        }
        let is_weak_if = match judged {
            Judged::SignedBy => {
                self.signed_by(value, line, report);
                return true;
            }
            Judged::ValidUntil | Judged::Date => false,
            Judged::Trusted | Judged::Insecure | Judged::Weak | Judged::Downgrade => true,
        };
        match state(value, is_weak_if) {
            State::Safe => {}
            State::Unclear => report.add(line, Severity::Medium, FindingKind::ValueUnclear),
            State::Weak => {
                let slot = match judged {
                    Judged::Trusted => &mut self.trusted,
                    Judged::Insecure => &mut self.insecure,
                    Judged::Weak => &mut self.weak,
                    Judged::Downgrade => &mut self.downgrade,
                    Judged::ValidUntil | Judged::Date | Judged::SignedBy => &mut self.expiry,
                };
                *slot = slot.or(Some(line));
            }
        }
        true
    }

    /// A line of the value of `Signed-By`.
    fn signed_by(&mut self, value: &[u8], line: u32, report: &mut Report<'_>) {
        let value = trim(value);
        if contains(value, b"BEGIN PGP PRIVATE KEY") {
            report.add(line, Severity::High, FindingKind::Credentials);
        }
        if value.starts_with(b"-----BEGIN") {
            self.key = Key::Embedded {
                has_content: false,
                is_ended: false,
            };
            return;
        }
        if let Key::Embedded {
            has_content,
            is_ended,
        } = &mut self.key
        {
            if value.starts_with(b"-----END") {
                *is_ended = true;
            } else if value != b"." {
                *has_content = true;
            }
            return;
        }
        for word in value
            .split(|byte| is_blank(*byte) || *byte == b',')
            .filter(|word| !word.is_empty())
        {
            let digits = word.strip_suffix(b"!").unwrap_or(word);
            if word.starts_with(b"/") {
                self.key = Key::Named;
                place::judge(word, line, Severity::High, report);
            } else if digits.len() >= 40 && digits.iter().all(u8::is_ascii_hexdigit) {
                self.key = Key::Fingerprint(line);
            } else {
                report.add(line, Severity::Medium, FindingKind::ValueUnclear);
            }
        }
    }

    /// Judges the source as a whole. `line` is where it begins, `exposure` how serious a
    /// missing check would be.
    pub(super) fn finish(
        &self,
        line: u32,
        exposure: Severity,
        is_unasked: bool,
        sources: &mut Sources,
        report: &mut Report<'_>,
    ) {
        if let Some(line) = self.trusted {
            report.add(line, exposure, FindingKind::SourceTrusted);
        } else {
            let insecure = if is_unasked {
                Severity::High
            } else {
                // apt still asks before it installs something.
                Severity::Medium
            };
            for (option, most, kind) in [
                (self.insecure, insecure, FindingKind::InsecureAllowed),
                (self.weak, Severity::Medium, FindingKind::WeakAllowed),
                (
                    self.downgrade,
                    Severity::Medium,
                    FindingKind::DowngradeAllowed,
                ),
                (self.expiry, Severity::Low, FindingKind::ExpiryNotChecked),
            ] {
                if let Some(line) = option {
                    report.add(line, most.min(exposure), kind);
                }
            }
            match self.key {
                Key::Named
                | Key::Embedded {
                    has_content: true,
                    is_ended: true,
                } => {}
                Key::None => report.add_once(line, Severity::Info, FindingKind::SharedKeyring),
                Key::Fingerprint(line) => {
                    report.add(line, Severity::Low, FindingKind::KeyByFingerprint);
                }
                Key::Embedded { .. } => {
                    report.add(line, Severity::Medium, FindingKind::ValueUnclear);
                }
            }
        }
        if self.is_cut {
            report.add(line, Severity::Info, FindingKind::TooManySources);
        }
        for address in self.addresses.items.iter().flatten() {
            for suite in self.suites.items.iter().flatten() {
                let hash = combine(*address, *suite);
                sources.compare(hash, self.trusted.is_some(), line, report);
            }
        }
    }

    pub(super) const fn is_trusted(&self) -> bool {
        self.trusted.is_some()
    }
}
