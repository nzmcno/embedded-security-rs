//! What both files mean together: a value in the main file wins, the fallback file
//! fills in the rest.

use crate::context::{Context, Dialect, Known};
use crate::document::{Document, Value};
use crate::finding::{File, Finding, FindingKind, Place, Severity, Tally};
use crate::key::{Form, Key, Plain};
use crate::text::Text;
use crate::Source;

#[derive(Debug)]
pub(crate) struct Settings<'a> {
    pub(crate) context: Context,
    main: Document<'a>,
    fallback: Document<'a>,
}

impl<'a> Settings<'a> {
    pub(crate) fn read(
        context: Context,
        main: Source<'a>,
        fallback: Source<'a>,
        report: &mut dyn FnMut(Finding),
    ) -> Self {
        if !context.is_version_compared() {
            report(Finding::new(
                Severity::Low,
                FindingKind::VersionUnchecked,
                Place::NOWHERE,
            ));
        }
        let settings = Self {
            context,
            main: Document::read(main, File::Main, context, report),
            fallback: Document::read(fallback, File::Fallback, context, report),
        };
        let mut replaced = Tally::EMPTY;
        for key in Key::all() {
            let is_in_list = key
                .section()
                .is_some_and(|section| section.form() == Form::Objects);
            let is_single = key.form() != Form::Object && !is_in_list;
            if is_single && settings.value_in(File::Main, key).is_some() {
                if let Some((_, place)) = settings.value_in(File::Fallback, key) {
                    replaced.add(place);
                }
            }
        }
        replaced.report(Severity::Info, FindingKind::FallbackReplaced, report);
        settings
    }

    pub(crate) fn dialect(&self) -> Dialect {
        self.context.dialect()
    }

    /// `true` if a setting without a value has its default.
    pub(crate) fn is_complete(&self) -> bool {
        self.main.is_complete && self.fallback.is_complete
    }

    /// `true` if the text of this place was read to its end and has no value that
    /// the program may refuse.
    pub(crate) fn is_undamaged(&self, place: Place) -> bool {
        match place.file {
            Some(File::Main) => self.main.is_complete,
            Some(File::Fallback) => self.fallback.is_complete,
            None => self.is_complete(),
        }
    }

    /// The value in one file, unless the version ignores the setting.
    pub(crate) fn value_in(&self, file: File, key: Key) -> Option<(Value<'a>, Place)> {
        let document = match file {
            File::Main => &self.main,
            File::Fallback => &self.fallback,
        };
        if self.context.knows(key.span(self.context.program)) == Known::No {
            return None;
        }
        let (value, line) = document.value(key)?;
        Some((value, Place::new(file, line)))
    }

    /// The value that counts.
    pub(crate) fn value(&self, key: Key) -> Option<(Value<'a>, Place)> {
        self.value_in(File::Main, key)
            .or_else(|| self.value_in(File::Fallback, key))
    }

    /// The value of a list. Go takes `null` for a list that is not given.
    pub(crate) fn list(&self, key: Key) -> Option<(Value<'a>, Place)> {
        let is_go = self.dialect() == Dialect::Go;
        self.value(key)
            .filter(|(value, _)| !is_go || !matches!(value, Value::NoList))
    }

    fn plain(&self, key: Key) -> Option<(Plain<'a>, Place)> {
        match self.value(key)? {
            (Value::Plain(plain), place) => Some((plain, place)),
            _ => None,
        }
    }

    pub(crate) fn text(&self, key: Key) -> Option<(Text<'a>, Place)> {
        match self.plain(key)? {
            (Plain::Text(text), place) => Some((text, place)),
            _ => None,
        }
    }

    /// Like [`text`](Self::text), but an empty text counts as missing.
    pub(crate) fn filled_text(&self, key: Key) -> Option<(Text<'a>, Place)> {
        self.text(key).filter(|(text, _)| !text.is_empty())
    }

    pub(crate) fn number(&self, key: Key) -> Option<(i64, Place)> {
        match self.plain(key)? {
            (Plain::Number(number), place) => Some((number, place)),
            _ => None,
        }
    }

    pub(crate) fn flag(&self, key: Key) -> Option<(bool, Place)> {
        match self.plain(key)? {
            (Plain::Flag(flag), place) => Some((flag, place)),
            _ => None,
        }
    }

    /// The places of a single value and of a list that must not both be given.
    ///
    /// The single value in the fallback file and the list in the main file are a
    /// conflict only if `is_any_pair` says so.
    pub(crate) fn conflict(
        &self,
        single: Key,
        list: Key,
        is_any_pair: bool,
    ) -> Option<(Place, Place)> {
        let is_go = self.dialect() == Dialect::Go;
        let single_in = |file| match self.value_in(file, single)? {
            (Value::Plain(Plain::Text(text)), place) if !is_go || !text.is_empty() => Some(place),
            _ => None,
        };
        let list_in = |file| match self.value_in(file, list)? {
            (Value::List(_), place) => Some(place),
            (Value::NoList, place) if !is_go => Some(place),
            _ => None,
        };
        let main = single_in(File::Main);
        let fallback = single_in(File::Fallback);
        let list_in_main = list_in(File::Main);
        let list_in_fallback = list_in(File::Fallback);
        main.zip(list_in_main)
            .or(main.zip(list_in_fallback))
            .or(fallback.zip(list_in_fallback))
            .or(fallback.zip(list_in_main).filter(|_| is_any_pair))
    }
}

/// A finding with a second place, which is named only if it is in the same file.
pub(crate) fn finding_with(
    severity: Severity,
    kind: FindingKind,
    place: Place,
    other: Place,
) -> Finding {
    let line = if place.file == other.file {
        other.line
    } else {
        0
    };
    Finding::new(severity, kind, place).related_to(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{Program, Version};

    fn settings<'a>(main: &'a str, fallback: &'a str, version: Version) -> Settings<'a> {
        let context = Context {
            program: Program::Client,
            version: Some(version),
        };
        let [main, fallback] = [main, fallback].map(|text| Source::Text(text.as_bytes()));
        Settings::read(context, main, fallback, &mut |_| {})
    }

    #[test]
    fn the_main_file_wins() {
        let main = "{\"SkipVerify\": false, \"UpdateLogPath\": null}";
        let fallback = "{\"SkipVerify\": true, \"UpdateLogPath\": \"/a\", \"TenantToken\": \"\"}";
        let settings = settings(main, fallback, Version::NEWEST_CLIENT);
        let (flag, place) = settings.flag(Key::SkipVerify).unwrap();
        assert!(!flag);
        assert_eq!(place, Place::new(File::Main, 1));
        // `null` is no value.
        let (_, place) = settings.text(Key::UpdateLogPath).unwrap();
        assert_eq!(place, Place::new(File::Fallback, 1));
        assert!(settings.text(Key::TenantToken).is_some());
        assert!(settings.filled_text(Key::TenantToken).is_none());
        assert!(settings.number(Key::SkipVerify).is_none());
        assert!(settings.is_complete());
    }

    #[test]
    fn an_older_version_ignores_settings() {
        let main = "{\"ArtifactVerifyKeys\": [\"/a\"]}";
        let older = settings(main, "{}", Version::new(3, 4, 0));
        assert!(older.value(Key::ArtifactVerifyKeys).is_none());
        let newer = settings(main, "{}", Version::new(3, 5, 0));
        assert!(newer.value(Key::ArtifactVerifyKeys).is_some());
    }

    #[test]
    fn conflicts() {
        let single = "{\"ServerURL\": \"\"}";
        let list = "{\"Servers\": []}";
        let both = "{\"ServerURL\": \"a\", \"Servers\": []}";
        let has_conflict = |main, fallback, version, is_any_pair| {
            settings(main, fallback, version)
                .conflict(Key::ServerUrl, Key::Servers, is_any_pair)
                .is_some()
        };
        let newest = Version::NEWEST_CLIENT;
        assert!(has_conflict(both, "{}", newest, false));
        assert!(has_conflict("{}", both, newest, false));
        assert!(has_conflict(single, list, newest, false));
        assert!(!has_conflict(list, single, newest, false));
        assert!(has_conflict(list, single, newest, true));
        assert!(!has_conflict(list, "{}", newest, true));
        // Go takes an empty text for a missing one.
        assert!(!has_conflict(single, list, Version::new(3, 5, 3), true));
        assert!(has_conflict(both, "{}", Version::new(3, 5, 3), true));
    }
}
