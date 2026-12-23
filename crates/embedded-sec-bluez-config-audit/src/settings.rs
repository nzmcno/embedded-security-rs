//! The settings of a file that BlueZ sees, and the findings about lines that it
//! does not see.

use crate::finding::{Finding, FindingKind, Severity};
use crate::key::{ConfigFile, Key, Section};
use crate::text::{self, Line};

/// Receives the findings.
pub(crate) type Report<'r> = dyn FnMut(Finding) + 'r;

#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) line: u32,
    pub(crate) value: &'a [u8],
}

/// The last setting of each key.
pub(crate) struct Settings<'a>([Option<Setting<'a>>; Key::COUNT]);

impl<'a> Settings<'a> {
    pub(crate) fn get(&self, key: Key) -> Option<Setting<'a>> {
        self.0.get(key as usize).copied().flatten()
    }

    /// Reads the text. If GLib refuses it, there are no settings.
    pub(crate) fn read(
        file: ConfigFile,
        text: &'a [u8],
        release: Option<u8>,
        report: &mut Report<'_>,
    ) -> Self {
        let mut settings = Self([None; Key::COUNT]);
        if let Some(line) = text::first_broken_line(text) {
            report(Finding::at(line, Severity::High, FindingKind::FileRefused));
            return settings;
        }
        let mut section = None;
        for (number, line) in text::lines(text) {
            if text::is_misleading(line) {
                report(Finding::at(
                    number,
                    Severity::Medium,
                    FindingKind::MisleadingCharacter,
                ));
            }
            match text::read_line(line) {
                Line::Section(name) => {
                    section = Section::find(file, name);
                    if section.is_none() {
                        report(Finding::at(
                            number,
                            Severity::Medium,
                            FindingKind::SectionUnknown,
                        ));
                    }
                }
                Line::Setting(name, value) => {
                    let setting = Setting {
                        line: number,
                        value,
                    };
                    settings.store(section, name, setting, release, report);
                }
                Line::Translation => report(Finding::at(
                    number,
                    Severity::Medium,
                    FindingKind::KeyWithLanguage,
                )),
                Line::Empty | Line::Broken => {}
            }
        }
        settings
    }

    /// `section` is `None` in a section that BlueZ does not know.
    fn store(
        &mut self,
        section: Option<&Section>,
        name: &[u8],
        setting: Setting<'a>,
        release: Option<u8>,
        report: &mut Report<'_>,
    ) {
        let mut found =
            |severity, kind| report(Finding::at(setting.line, severity, kind));

        let same_name = Key::ALL
            .into_iter()
            .find(|key| key.name().as_bytes() == name);
        if let Some(key) = same_name {
            if !section.is_some_and(|section| section.has_judged(key)) {
                return found(Severity::Medium, FindingKind::KeyMisplaced(key));
            }
            if release.is_some_and(|release| !key.is_known_in(release)) {
                return found(Severity::Medium, FindingKind::KeyNotInVersion(key));
            }
            let Some(place) = self.0.get_mut(key as usize) else {
                return;
            };
            if let Some(earlier) = place.replace(setting) {
                let severity = if earlier.value == setting.value {
                    Severity::Low
                } else {
                    Severity::Medium
                };
                let finding =
                    Finding::at(setting.line, severity, FindingKind::KeyRepeated(key));
                report(finding.related_to(earlier.line));
            }
            return;
        }

        let similar_name = Key::ALL
            .into_iter()
            .find(|key| key.name().as_bytes().eq_ignore_ascii_case(name));
        if let Some(key) = similar_name {
            found(Severity::Medium, FindingKind::KeyMisspelled(key));
        } else if section.is_some_and(|section| !section.has_unjudged(name)) {
            // In an unknown section, the finding about the section is enough.
            found(Severity::Low, FindingKind::KeyUnknown);
        }
    }
}
