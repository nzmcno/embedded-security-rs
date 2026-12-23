//! Sections and settings of all texts of one format, merged as strongSwan does it.
//!
//! No type here implements `Debug`: names and values come from the input.

use core::cell::Cell;

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Tally};
use crate::text;

/// Sections that a table holds, with the unnamed one around everything.
pub(crate) const SECTIONS: usize = 160;

/// Settings that a table holds.
pub(crate) const SETTINGS: usize = 320;

/// Sections that one section can consist of: itself and those it inherits.
pub(crate) const INHERITED: usize = 8;

const NONE: u16 = u16::MAX;

/// Index of a section.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Section(u16);

/// The unnamed section around everything.
pub(crate) const ROOT: Section = Section(0);

#[derive(Clone, Copy)]
struct Node<'a> {
    name: &'a [u8],
    /// Text between `:` and the bracket.
    references: &'a [u8],
    place: Place,
    parent: u16,
    first_child: u16,
    last_child: u16,
    next: u16,
    first_setting: u16,
    last_setting: u16,
}

impl<'a> Node<'a> {
    const fn new(name: &'a [u8], parent: u16, place: Place) -> Self {
        Self {
            name,
            references: &[],
            place,
            parent,
            first_child: NONE,
            last_child: NONE,
            next: NONE,
            first_setting: NONE,
            last_setting: NONE,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) key: &'a [u8],
    /// Without quotes and without white space around it.
    pub(crate) value: &'a [u8],
    pub(crate) place: Place,
    next: u16,
}

pub(crate) struct Table<'a> {
    nodes: [Node<'a>; SECTIONS],
    node_count: usize,
    settings: [Setting<'a>; SETTINGS],
    setting_count: usize,
    /// Which settings somebody has asked for.
    judged: [Cell<bool>; SETTINGS],
    /// First place that did not fit.
    full: Option<Place>,
}

const START: Place = Place { file: 0, line: 1 };

impl<'a> Table<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            nodes: [Node::new(&[], NONE, START); SECTIONS],
            node_count: 1,
            settings: [Setting {
                key: &[],
                value: &[],
                place: START,
                next: NONE,
            }; SETTINGS],
            setting_count: 0,
            judged: [const { Cell::new(false) }; SETTINGS],
            full: None,
        }
    }

    fn node(&self, section: Section) -> Option<&Node<'a>> {
        self.nodes.get(usize::from(section.0))
    }

    fn node_mut(&mut self, section: Section) -> Option<&mut Node<'a>> {
        self.nodes.get_mut(usize::from(section.0))
    }

    pub(crate) fn place(&self, section: Section) -> Place {
        self.node(section).map_or(START, |node| node.place)
    }

    /// The section around this one.
    pub(crate) fn parent(&self, section: Section) -> Section {
        let parent = self.node(section).map_or(0, |node| node.parent);
        Section(if parent == NONE { 0 } else { parent })
    }

    /// The section of this name directly inside another one.
    pub(crate) fn find(&self, parent: Section, name: &[u8]) -> Option<Section> {
        self.children_of(parent)
            .find(|child| self.node(*child).is_some_and(|node| node.name == name))
    }

    /// Opens a section, and tells whether it is new. `None` if the table is full.
    pub(crate) fn open(
        &mut self,
        parent: Section,
        name: &'a [u8],
        place: Place,
    ) -> Option<(Section, bool)> {
        if let Some(section) = self.find(parent, name) {
            return Some((section, false));
        }
        let index = u16::try_from(self.node_count).ok()?;
        let Some(slot) = self.nodes.get_mut(self.node_count) else {
            self.full = self.full.or(Some(place));
            return None;
        };
        *slot = Node::new(name, parent.0, place);
        self.node_count += 1;
        let last = self.node(parent).map_or(NONE, |node| node.last_child);
        if let Some(last) = self.node_mut(Section(last)) {
            last.next = index;
        } else if let Some(node) = self.node_mut(parent) {
            node.first_child = index;
        }
        if let Some(node) = self.node_mut(parent) {
            node.last_child = index;
        }
        Some((Section(index), true))
    }

    /// Remembers what a section inherits. `false` if it already inherits something
    /// else.
    pub(crate) fn refer(&mut self, section: Section, references: &'a [u8]) -> bool {
        let Some(node) = self.node_mut(section) else {
            return true;
        };
        if node.references.is_empty() {
            node.references = references;
        }
        node.references == references
    }

    /// Replaces a setting, and returns the place of the earlier one, or adds it.
    pub(crate) fn set(
        &mut self,
        section: Section,
        key: &'a [u8],
        value: &'a [u8],
        place: Place,
    ) -> Option<Place> {
        let mut next = self.first_setting(section);
        while let Some(setting) = self.settings.get_mut(usize::from(next)) {
            if setting.key == key {
                let earlier = setting.place;
                setting.value = value;
                setting.place = place;
                return Some(earlier);
            }
            next = setting.next;
        }
        self.push(section, key, value, place);
        None
    }

    /// Adds a setting even if there is one with the same name.
    pub(crate) fn push(
        &mut self,
        section: Section,
        key: &'a [u8],
        value: &'a [u8],
        place: Place,
    ) {
        let (Ok(index), Some(slot)) = (
            u16::try_from(self.setting_count),
            self.settings.get_mut(self.setting_count),
        ) else {
            self.full = self.full.or(Some(place));
            return;
        };
        *slot = Setting {
            key,
            value,
            place,
            next: NONE,
        };
        self.setting_count += 1;
        let last = self.node(section).map_or(NONE, |node| node.last_setting);
        if let Some(last) = self.settings.get_mut(usize::from(last)) {
            last.next = index;
        } else if let Some(node) = self.node_mut(section) {
            node.first_setting = index;
        }
        if let Some(node) = self.node_mut(section) {
            node.last_setting = index;
        }
    }

    fn first_setting(&self, section: Section) -> u16 {
        self.node(section).map_or(NONE, |node| node.first_setting)
    }

    fn children_of(&self, section: Section) -> Children<'_, 'a> {
        Children {
            table: self,
            next: self.node(section).map_or(NONE, |node| node.first_child),
        }
    }

    /// The settings of one section, without inherited ones.
    pub(crate) fn settings_of(&self, section: Section) -> Settings<'_, 'a> {
        Settings {
            table: self,
            next: self.first_setting(section),
        }
    }

    /// All settings of a section and of those it inherits. Settings that an earlier
    /// one overrides are there, too.
    pub(crate) const fn settings(&self, view: View) -> ViewSettings<'_, 'a> {
        ViewSettings {
            view,
            position: 0,
            current: Settings {
                table: self,
                next: NONE,
            },
        }
    }

    /// Settings that nobody has asked for with [`take`](Self::take).
    pub(crate) fn not_judged(&self) -> Tally {
        let mut tally = Tally::NONE;
        let settings = self.settings.iter().zip(&self.judged);
        for (setting, is_judged) in settings.take(self.setting_count) {
            if !is_judged.get() {
                tally.add_line(setting.place);
            }
        }
        tally
    }

    /// The section with everything that it inherits.
    pub(crate) fn view(&self, section: Section) -> View {
        let mut view = View::new(self.place(section));
        self.expand(section, &mut view);
        view
    }

    /// Adds a section and those it refers to. The depth is limited by the size of the
    /// view, since a section that is already there ends the walk.
    fn expand(&self, section: Section, view: &mut View) {
        if !view.push(section) {
            return;
        }
        let references = self.node(section).map_or(&[][..], |node| node.references);
        for (index, name) in names(references).enumerate() {
            if index >= INHERITED {
                view.is_cut = true;
                break;
            }
            if let Some(target) = self.resolve(name) {
                self.expand(target, view);
            }
        }
    }

    /// The section with this absolute name, with dots between its parts.
    fn resolve(&self, name: &[u8]) -> Option<Section> {
        let mut section = ROOT;
        for part in name.split(|byte| *byte == b'.') {
            section = self.find(section, text::trim(part))?;
        }
        Some(section)
    }

    /// The section of this name inside another one, with everything that it inherits.
    /// `None` if there is none.
    pub(crate) fn child(&self, view: &View, name: &[u8]) -> Option<View> {
        let mut result: Option<View> = None;
        for section in view.sections() {
            if let Some(child) = self.find(section, name) {
                let result = result.get_or_insert_with(|| View::new(self.place(child)));
                self.expand(child, result);
            }
        }
        result
    }

    /// The sections inside another one, each name once.
    pub(crate) fn children(&self, view: View) -> ChildViews<'_, 'a> {
        ChildViews {
            table: self,
            view,
            position: 0,
            next: NONE,
        }
    }

    /// The setting that counts: the first in the order of inheritance. An empty value
    /// counts as missing.
    pub(crate) fn get(&self, view: &View, key: &str) -> Option<Setting<'a>> {
        view.sections()
            .flat_map(|section| self.settings_of(section))
            .find(|setting| setting.key == key.as_bytes())
            .filter(|setting| !setting.value.is_empty())
    }

    /// Like [`get`](Self::get), and remembers that the setting was judged.
    pub(crate) fn take(&self, view: &View, key: &str) -> Option<Setting<'a>> {
        for section in view.sections() {
            let mut next = usize::from(self.first_setting(section));
            while let (Some(setting), Some(judged)) =
                (self.settings.get(next), self.judged.get(next))
            {
                if setting.key == key.as_bytes() {
                    judged.set(true);
                }
                next = usize::from(setting.next);
            }
        }
        self.get(view, key)
    }

    /// Reports references that lead nowhere, sections at the top that nobody uses, and
    /// that something did not fit.
    pub(crate) fn check(&self, known: &[&str], report: &mut dyn Report) {
        if let Some(place) = self.full {
            report.add(Finding::new(Severity::High, FindingKind::TooLarge).at(place));
        }
        for node in self.nodes.iter().take(self.node_count) {
            for name in names(node.references) {
                if self.resolve(name).is_none() {
                    let kind = FindingKind::ReferenceMissing;
                    report.add(Finding::new(Severity::Medium, kind).at(node.place));
                }
            }
        }
        for section in self.children_of(ROOT) {
            let Some(node) = self.node(section) else {
                continue;
            };
            let is_known = known.iter().any(|name| name.as_bytes() == node.name);
            let is_used = || {
                self.nodes
                    .iter()
                    .take(self.node_count)
                    .flat_map(|other| names(other.references))
                    .any(|name| name.split(|byte| *byte == b'.').next() == Some(node.name))
            };
            if !is_known && !is_used() {
                let kind = FindingKind::SectionUnused;
                report.add(Finding::new(Severity::Medium, kind).at(node.place));
            }
        }
    }
}

/// The names that a section refers to.
fn names(references: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    text::list(references).filter(|name| !name.is_empty())
}

struct Children<'t, 'a> {
    table: &'t Table<'a>,
    next: u16,
}

impl Iterator for Children<'_, '_> {
    type Item = Section;

    fn next(&mut self) -> Option<Section> {
        let section = Section(self.next);
        self.next = self.table.node(section)?.next;
        Some(section)
    }
}

pub(crate) struct Settings<'t, 'a> {
    table: &'t Table<'a>,
    next: u16,
}

impl<'a> Iterator for Settings<'_, 'a> {
    type Item = Setting<'a>;

    fn next(&mut self) -> Option<Setting<'a>> {
        let setting = *self.table.settings.get(usize::from(self.next))?;
        self.next = setting.next;
        Some(setting)
    }
}

/// The settings of all sections of a view.
pub(crate) struct ViewSettings<'t, 'a> {
    view: View,
    /// Number of sections of the view that were begun.
    position: usize,
    current: Settings<'t, 'a>,
}

impl<'a> Iterator for ViewSettings<'_, 'a> {
    type Item = Setting<'a>;

    fn next(&mut self) -> Option<Setting<'a>> {
        loop {
            if let Some(setting) = self.current.next() {
                return Some(setting);
            }
            let section = self.view.sections().nth(self.position)?;
            self.position += 1;
            self.current.next = self.current.table.first_setting(section);
        }
    }
}

/// A section and those it inherits, in the order in which a setting is looked up.
#[derive(Clone, Copy)]
pub(crate) struct View {
    sections: [Section; INHERITED],
    len: usize,
    /// Start of the section itself.
    pub(crate) place: Place,
    /// Whether it inherits more than fits.
    pub(crate) is_cut: bool,
}

impl View {
    pub(crate) const fn new(place: Place) -> Self {
        Self {
            sections: [ROOT; INHERITED],
            len: 0,
            place,
            is_cut: false,
        }
    }

    /// Adds a section. `false` if it is already there or does not fit.
    pub(crate) fn push(&mut self, section: Section) -> bool {
        if self.sections().any(|known| known == section) {
            return false;
        }
        let Some(slot) = self.sections.get_mut(self.len) else {
            self.is_cut = true;
            return false;
        };
        *slot = section;
        self.len += 1;
        true
    }

    pub(crate) fn sections(&self) -> impl Iterator<Item = Section> + '_ {
        self.sections.iter().copied().take(self.len)
    }
}

pub(crate) struct ChildViews<'t, 'a> {
    table: &'t Table<'a>,
    view: View,
    /// Number of sections of the view whose children were begun.
    position: usize,
    next: u16,
}

impl<'a> Iterator for ChildViews<'_, 'a> {
    /// Name and content.
    type Item = (&'a [u8], View);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let Some(node) = self.table.node(Section(self.next)) else {
                let section = self.view.sections().nth(self.position)?;
                self.position += 1;
                self.next = self
                    .table
                    .node(section)
                    .map_or(NONE, |node| node.first_child);
                continue;
            };
            self.next = node.next;
            let is_known = self
                .view
                .sections()
                .take(self.position.saturating_sub(1))
                .any(|earlier| self.table.find(earlier, node.name).is_some());
            if is_known {
                continue;
            }
            if let Some(child) = self.table.child(&self.view, node.name) {
                return Some((node.name, child));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Findings;
    use std::vec::Vec;

    fn place(line: u32) -> Place {
        Place { file: 0, line }
    }

    fn open(table: &mut Table<'static>, parent: Section, name: &'static str) -> Section {
        let (section, _) = table
            .open(parent, name.as_bytes(), place(1))
            .expect("there is room");
        section
    }

    fn value(table: &Table<'static>, view: &View, key: &str) -> Option<&'static [u8]> {
        table.get(view, key).map(|setting| setting.value)
    }

    #[test]
    fn repeated_settings_and_sections() {
        let mut table = Table::new();
        let first = open(&mut table, ROOT, "a");
        assert_eq!(table.set(first, b"x", b"1", place(2)), None);
        assert_eq!(table.set(first, b"y", b"2", place(3)), None);
        assert_eq!(table.set(first, b"x", b"3", place(4)), Some(place(2)));
        assert!(table.open(ROOT, b"a", place(5)) == Some((first, false)));
        let view = table.view(first);
        assert_eq!(value(&table, &view, "x"), Some(&b"3"[..]));
        assert_eq!(table.settings(view).count(), 2);
        assert!(table.parent(first) == ROOT && table.parent(ROOT) == ROOT);
    }

    #[test]
    fn inheritance() {
        let mut table = Table::new();
        let base = open(&mut table, ROOT, "base");
        table.set(base, b"x", b"base", place(1));
        table.set(base, b"y", b"base", place(1));
        table.set(base, b"z", b"base", place(1));
        let base_child = open(&mut table, base, "child");
        table.set(base_child, b"x", b"base", place(1));
        table.set(base_child, b"y", b"base", place(1));
        open(&mut table, base, "other");
        let top = open(&mut table, ROOT, "top");
        let own = open(&mut table, top, "own");
        assert!(table.refer(own, b" base , top.own, base"));
        table.set(own, b"x", b"own", place(9));
        table.set(own, b"y", b"", place(9));
        let own_child = open(&mut table, own, "child");
        table.set(own_child, b"x", b"own", place(9));

        let view = table.view(own);
        assert_eq!(value(&table, &view, "x"), Some(&b"own"[..]));
        // Cleared, so that the default applies.
        assert_eq!(value(&table, &view, "y"), None);
        assert_eq!(value(&table, &view, "z"), Some(&b"base"[..]));
        let children: Vec<_> = table.children(view).collect();
        let names: Vec<_> = children.iter().map(|(name, _)| *name).collect();
        let expected: [&[u8]; 2] = [b"child", b"other"];
        assert_eq!(names, expected);
        assert_eq!(value(&table, &children[0].1, "x"), Some(&b"own"[..]));
        assert_eq!(value(&table, &children[0].1, "y"), Some(&b"base"[..]));
        assert!(!view.is_cut);
    }

    #[test]
    fn long_chains_are_cut() {
        const NAMES: [&str; 10] = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
        let mut table = Table::new();
        for pair in NAMES.windows(2) {
            let section = open(&mut table, ROOT, pair[0]);
            assert!(table.refer(section, pair[1].as_bytes()));
        }
        open(&mut table, ROOT, "9");
        let view = |name: &str| {
            let section = table.find(ROOT, name.as_bytes()).expect("opened");
            table.view(section)
        };
        assert!(view("0").is_cut);
        assert!(!view("2").is_cut);
        assert_eq!(view("2").sections().count(), 8);
    }

    #[test]
    fn a_full_table_is_reported() {
        let mut table = Table::new();
        let section = open(&mut table, ROOT, "a");
        for _ in 0..SETTINGS {
            table.push(section, b"x", b"1", place(2));
        }
        assert_eq!(table.full, None);
        table.push(section, b"x", b"1", place(3));
        assert_eq!(table.full, Some(place(3)));
        let mut findings = Findings::<4>::new();
        table.check(&["a"], &mut findings);
        assert_eq!(findings.contains(FindingKind::TooLarge), Some(true));
        assert_eq!(findings.len(), 1);
    }

    #[test]
    fn unused_sections_and_missing_references() {
        let mut table = Table::new();
        for name in ["known", "used", "unused"] {
            open(&mut table, ROOT, name);
        }
        let known = open(&mut table, ROOT, "known");
        table.refer(known, b"used, missing.a");
        let mut findings = Findings::<4>::new();
        table.check(&["known"], &mut findings);
        let kinds: Vec<_> = findings.iter().map(|finding| finding.kind).collect();
        assert_eq!(kinds, [FindingKind::ReferenceMissing, FindingKind::SectionUnused]);
    }

    #[test]
    fn judged_settings_are_remembered() {
        let mut table = Table::new();
        let section = open(&mut table, ROOT, "a");
        table.set(section, b"x", b"1", place(2));
        table.set(section, b"y", b"1", place(3));
        let view = table.view(section);
        assert!(table.take(&view, "x").is_some());
        assert!(table.take(&view, "z").is_none());
        let mut findings = Findings::<4>::new();
        let rest = table.not_judged();
        rest.report(Severity::Info, FindingKind::NotJudged, &mut findings);
        let places: Vec<_> = findings.iter().map(|finding| finding.place).collect();
        assert_eq!(places, [Some(place(3))]);
    }
}
