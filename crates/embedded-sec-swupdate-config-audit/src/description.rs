//! Findings about a `sw-description`.
//!
//! SWUpdate picks the parts for one board, collection and mode. This module judges
//! all of them, since the text does not show which one a device uses.

use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::part::{handler, weak_pattern, Role};
use crate::reader::{Event, Kind, Reader, Shape, Value, MAX_DEPTH};
use crate::setting::{self, Section, Setting};
use crate::setup::{Setup, Signatures};
use crate::text::{self, Text};
use crate::values::{check, invalid, is_zero_release, without_effect, Held, Settings, Tally};

/// Modes of one collection whose targets are compared.
const MAX_MODES: usize = 4;

pub(crate) fn audit(text: &[u8], setup: Setup, report: &mut Report<'_>) {
    setup.audit(report);
    let Some(text) = text::inspect(text, report) else {
        return;
    };
    let mut reader = Reader::new(text, Kind::Description);
    let mut description = Description::new(setup);
    while let Some((event, line)) = reader.next(report) {
        description.read(event, line, report);
    }
    description.finish(report);
}

/// What a list of parts is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum List {
    Images,
    Files,
    Scripts,
    Partitions,
    /// `bootenv`, also under its old name `uboot`.
    Variables,
    /// `vars`, which the boot loader does not see.
    OwnVariables,
    /// Not a name that SWUpdate documents.
    Unknown,
}

/// What the group or list is that is open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Top,
    /// `software`, a board, a collection or a mode.
    Instructions,
    Parts(List),
    Part(List),
    /// `hardware-compatibility`
    Hardware,
    /// A group where a value or a list belongs. Only a link is right here.
    Link(Option<Setting>),
    /// The same where a list belongs, after the link.
    LinkedList,
    /// Names and values are free here, or not known.
    Free,
}

/// What is known about `software`, a board, a collection or a mode.
#[derive(Clone, Copy)]
struct Level {
    line: u32,
    has_hardware: bool,
    /// Line of the first part that no list of hardware covers, or 0.
    unlimited: u32,
    /// Line of the first image, or 0.
    images: u32,
    /// Sets boot loader variables, or has scripts that may do it.
    can_switch: bool,
    /// Has a handler that switches between two copies.
    has_swap: bool,
    /// Parts or their targets stand in another place.
    has_link: bool,
    /// Sum of the hashes of all targets, and their number.
    targets: u64,
    target_count: u32,
    /// The modes directly below this level that have images.
    modes: [Option<(u64, u32)>; MAX_MODES],
    mode_count: u32,
    /// Line of the first image of the first of them.
    mode_images: u32,
    /// One of the modes has a link or a swap, so nothing is said about them.
    is_open: bool,
}

impl Level {
    const fn new(line: u32) -> Self {
        Self {
            line,
            has_hardware: false,
            unlimited: 0,
            images: 0,
            can_switch: false,
            has_swap: false,
            has_link: false,
            targets: 0,
            target_count: 0,
            modes: [None; MAX_MODES],
            mode_count: 0,
            mode_images: 0,
            is_open: false,
        }
    }
}

/// Findings that are reported once with their number.
struct Tallies {
    links: Tally,
    placeholders: Tally,
    types_missing: Tally,
    handlers_unknown: Tally,
    hooks: Tally,
    scripts: Tally,
    shell_scripts: Tally,
    executors: Tally,
    remote: Tally,
    forwarded: Tally,
    delta: Tally,
    copied: Tally,
    partitions: Tally,
    streamed: Tally,
    without_iv: Tally,
    one_copy: Tally,
    without_switch: Tally,
}

struct Description<'a> {
    setup: Setup,
    nodes: [Node; MAX_DEPTH + 1],
    depth: usize,
    /// `software` is the first one. They stand only inside of each other.
    levels: [Level; MAX_DEPTH + 1],
    level_count: usize,
    /// The part that is open.
    settings: Settings<'a>,
    part_line: u32,
    is_part_linked: bool,
    hardware_entries: u32,
    /// Line of the last group where only a link is right.
    link_line: u32,
    has_software: bool,
    has_version: bool,
    /// `software` or a board can switch, which covers the modes below.
    has_shared_switch: bool,
    part_count: u32,
    tallies: Tallies,
}

impl<'a> Description<'a> {
    fn new(setup: Setup) -> Self {
        Self {
            setup,
            nodes: [Node::Top; MAX_DEPTH + 1],
            depth: 0,
            levels: [Level::new(0); MAX_DEPTH + 1],
            level_count: 0,
            settings: Settings::EMPTY,
            part_line: 0,
            is_part_linked: false,
            hardware_entries: 0,
            link_line: 0,
            has_software: false,
            has_version: false,
            has_shared_switch: false,
            part_count: 0,
            tallies: Tallies {
                links: Tally::NONE,
                placeholders: Tally::NONE,
                types_missing: Tally::NONE,
                handlers_unknown: Tally::NONE,
                hooks: Tally::NONE,
                scripts: Tally::NONE,
                shell_scripts: Tally::NONE,
                executors: Tally::NONE,
                remote: Tally::NONE,
                forwarded: Tally::NONE,
                delta: Tally::NONE,
                copied: Tally::NONE,
                partitions: Tally::NONE,
                streamed: Tally::NONE,
                without_iv: Tally::NONE,
                one_copy: Tally::NONE,
                without_switch: Tally::NONE,
            },
        }
    }

    /// The innermost level that is open. Without one, changes go to the first
    /// place, which `software` overwrites when it starts.
    fn level(&mut self) -> &mut Level {
        &mut self.levels[self.level_count.saturating_sub(1).min(MAX_DEPTH)]
    }

    fn read(&mut self, event: Event<'a>, line: u32, report: &mut Report<'_>) {
        let node = self.nodes[self.depth.min(MAX_DEPTH)];
        match event {
            Event::Open(name, shape) => {
                let inner = self.open(node, name, shape, line, report);
                self.start(inner, line);
                self.depth = self.depth.saturating_add(1).min(MAX_DEPTH);
                self.nodes[self.depth.min(MAX_DEPTH)] = inner;
            }
            Event::Close => {
                self.depth = self.depth.saturating_sub(1);
                self.end(node, report);
            }
            Event::Scalar(name, value) => {
                if matches!(value, Value::Text(text) if text.is_placeholder()) {
                    self.tallies.placeholders.add(line);
                }
                self.scalar(node, name, value, line, report);
            }
        }
    }

    /// Prepares the state for a group or list.
    fn start(&mut self, node: Node, line: u32) {
        match node {
            Node::Instructions => {
                if let Some(level) = self.levels.get_mut(self.level_count) {
                    *level = Level::new(line);
                }
                self.level_count = self.level_count.saturating_add(1);
            }
            Node::Part(list) => {
                self.settings = Settings::EMPTY;
                self.part_line = line;
                self.is_part_linked = false;
                self.part_count = self.part_count.saturating_add(1);
                let level = self.level();
                if level.unlimited == 0 {
                    level.unlimited = line;
                }
                if list == List::Images && level.images == 0 {
                    level.images = line;
                }
            }
            Node::Hardware => self.hardware_entries = 0,
            Node::Link(_) => self.link_line = line,
            Node::Top | Node::Parts(_) | Node::LinkedList | Node::Free => {}
        }
    }

    /// Judges a group or list that is complete.
    fn end(&mut self, node: Node, report: &mut Report<'_>) {
        match node {
            Node::Instructions => self.end_level(report),
            Node::Part(list) => self.judge_part(list, report),
            // An empty list limits nothing.
            Node::Hardware => {
                let has_entries = self.hardware_entries > 0;
                self.level().has_hardware |= has_entries;
            }
            Node::Link(setting) => {
                // There was no link in it.
                match setting {
                    Some(Setting::Sha256) => {
                        let line = self.link_line;
                        self.settings.put(Setting::Sha256, Held::Invalid, line);
                    }
                    Some(setting) => report(invalid(setting, self.link_line)),
                    None => section_unknown(self.link_line, report),
                }
            }
            Node::Top | Node::Parts(_) | Node::LinkedList | Node::Free => {}
        }
    }

    fn open(
        &mut self,
        node: Node,
        name: Option<Text<'a>>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Node {
        match (node, name) {
            (Node::Top, Some(name)) if shape == Shape::Group && name.is("software") => {
                self.has_software = true;
                return Node::Instructions;
            }
            (Node::Instructions, Some(name)) => {
                return self.open_in_instructions(name, shape, line, report);
            }
            (Node::Parts(list), None) if shape == Shape::Group => return Node::Part(list),
            (Node::Part(list), Some(name)) => {
                return self.open_in_part(list, name, shape, line, report);
            }
            (Node::Hardware, _) => {
                self.hardware_entries = self.hardware_entries.saturating_add(1);
                report(invalid(Setting::HardwareCompatibility, line));
                return Node::Free;
            }
            // The link may lead to a list right here. Its files need hashes, too.
            (Node::Link(None) | Node::LinkedList, _) if shape == Shape::List => {
                return Node::Parts(List::Unknown);
            }
            (Node::Free | Node::Link(_) | Node::LinkedList, _) => return Node::Free,
            _ => {}
        }
        section_unknown(line, report);
        Node::Free
    }

    fn open_in_instructions(
        &mut self,
        name: Text<'_>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Node {
        let lists = [
            ("images", List::Images),
            ("files", List::Files),
            ("scripts", List::Scripts),
            ("partitions", List::Partitions),
            ("bootenv", List::Variables),
            ("uboot", List::Variables),
            ("vars", List::OwnVariables),
        ];
        if let Some((_, list)) = lists.into_iter().find(|(known, _)| name.is(known)) {
            return match shape {
                Shape::List => Node::Parts(list),
                Shape::Group => Node::Link(None),
            };
        }
        let Some(entry) = setting::find(name, Section::Software) else {
            return match shape {
                Shape::Group => Node::Instructions,
                Shape::List => {
                    section_unknown(line, report);
                    Node::Parts(List::Unknown)
                }
            };
        };
        let is_hardware = entry.setting == Setting::HardwareCompatibility;
        self.has_version |= entry.setting == Setting::Version;
        if shape == Shape::Group {
            // The finding about the link says that nothing is known about it.
            self.level().has_hardware |= is_hardware;
            return Node::Link(Some(entry.setting));
        }
        if is_hardware {
            return Node::Hardware;
        }
        report(invalid(entry.setting, line));
        Node::Free
    }

    fn open_in_part(
        &mut self,
        list: List,
        name: Text<'_>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Node {
        if name.is("properties") {
            return Node::Free;
        }
        match setting::find(name, Section::Part) {
            Some(entry) if shape == Shape::Group => {
                self.settings.put(entry.setting, Held::Open, line);
                Node::Link(Some(entry.setting))
            }
            Some(entry) => {
                // An invalid hash has its own finding.
                if entry.setting != Setting::Sha256 {
                    report(invalid(entry.setting, line));
                }
                self.settings.put(entry.setting, Held::Invalid, line);
                Node::Free
            }
            None => {
                if list != List::Unknown {
                    name_unknown(line, report);
                }
                Node::Free
            }
        }
    }

    fn scalar(
        &mut self,
        node: Node,
        name: Option<Text<'a>>,
        value: Value<'a>,
        line: u32,
        report: &mut Report<'_>,
    ) {
        if name.is_some_and(|name| name.is("ref")) && self.link(node, value, line) {
            return;
        }
        match (node, name) {
            (Node::Instructions, Some(name)) => self.instruction(name, value, line, report),
            (Node::Part(list), Some(name)) => match setting::find(name, Section::Part) {
                // Only variables of the boot loader have one.
                Some(entry)
                    if entry.setting == Setting::Namespace
                        && !matches!(list, List::Variables | List::Unknown) =>
                {
                    report(without_effect(entry.setting, line));
                }
                Some(entry) => {
                    let held = check(entry, Section::Part, value, line, self.setup, report);
                    self.settings.replace(entry.setting, held, line);
                }
                None if list == List::Unknown => {}
                None => name_unknown(line, report),
            },
            (Node::Hardware, _) => {
                self.hardware_entries = self.hardware_entries.saturating_add(1);
                judge_hardware(value, line, report);
            }
            (
                Node::Free | Node::Link(_) | Node::LinkedList | Node::Parts(List::Unknown),
                _,
            ) => {}
            (Node::Parts(_), _) => section_unknown(line, report),
            _ => name_unknown(line, report),
        }
    }

    /// Notes a link. `false` if it is something else that is called `ref`.
    fn link(&mut self, node: Node, value: Value<'_>, line: u32) -> bool {
        let is_link = matches!(value, Value::Text(text) if text.starts_with("#"));
        if !is_link {
            return false;
        }
        self.tallies.links.add(line);
        match node {
            Node::Instructions => self.level().has_link = true,
            Node::Part(_) => {
                self.is_part_linked = true;
                self.level().has_link = true;
            }
            // Nothing is missing when the group ends.
            Node::Link(Some(_)) => self.nodes[self.depth.min(MAX_DEPTH)] = Node::Free,
            Node::Link(None) => {
                self.level().has_link = true;
                self.nodes[self.depth.min(MAX_DEPTH)] = Node::LinkedList;
            }
            _ => {}
        }
        true
    }

    /// A setting of `software`, a board, a collection or a mode.
    fn instruction(
        &mut self,
        name: Text<'a>,
        value: Value<'a>,
        line: u32,
        report: &mut Report<'_>,
    ) {
        let Some(entry) = setting::find(name, Section::Software) else {
            name_unknown(line, report);
            return;
        };
        let section = Section::Software;
        let Some(held) = check(entry, section, value, line, self.setup, report) else {
            return;
        };
        match (entry.setting, held) {
            (Setting::Version, held) => {
                self.has_version = true;
                if matches!(held, Held::Text(text) if is_zero_release(text).is_none()) {
                    let kind = FindingKind::ValueInvalid(Setting::Version);
                    report(Finding::new(Severity::Low, kind, line));
                }
            }
            // There is a finding about the form.
            (Setting::HardwareCompatibility, _) => self.level().has_hardware = true,
            (Setting::EmbeddedScript, _) => {
                report(Finding::new(Severity::Low, FindingKind::EmbeddedScript, line));
            }
            (Setting::TransactionMarker | Setting::StateMarker, Held::Flag(false)) => {
                let kind = FindingKind::MarkerOff(entry.setting);
                report(Finding::new(Severity::Low, kind, line));
            }
            _ => {}
        }
    }

    fn judge_part(&mut self, list: List, report: &mut Report<'_>) {
        match list {
            List::Variables => {
                self.level().can_switch = true;
                if !self.is_part_linked {
                    self.judge_variable(report);
                }
            }
            // Volumes are described here, usually without a file from the image.
            List::Partitions => {
                let name = self.settings.text(Setting::Type);
                let known = name.and_then(|(name, _)| handler(name));
                // `uniqueuuid` only checks.
                if !matches!(known, Some((Role::Plain, _))) {
                    self.tallies.partitions.add(self.part_line);
                }
            }
            List::OwnVariables | List::Unknown => {}
            List::Images | List::Files | List::Scripts => self.judge_handler(list, report),
        }
        let is_judged = matches!(list, List::Images | List::Files | List::Scripts);
        // No file belongs elsewhere, but if there is one, it needs a hash as well.
        if !is_judged && self.settings.has(Setting::Filename) && !self.is_part_linked {
            self.judge_hash(report);
        }
        // Functions can run for every kind of entry.
        self.judge_attributes(report);
        if list == List::Images {
            self.add_target();
        }
    }

    /// Says what the handler does, and whether file and hash are missing.
    fn judge_handler(&mut self, list: List, report: &mut Report<'_>) {
        let line = self.part_line;
        let name = self.settings.text(Setting::Type);
        let known = name.and_then(|(name, _)| handler(name));
        if name.is_none() && !self.settings.has(Setting::Type) && !self.is_part_linked {
            self.tallies.types_missing.add(line);
        }
        if name.is_some() && known.is_none() {
            self.tallies.handlers_unknown.add(line);
        }
        let role = match known {
            Some((role, _)) => role,
            // The default for scripts.
            None if list == List::Scripts => Role::Lua,
            None => Role::Plain,
        };
        let tallies = &mut self.tallies;
        match role {
            Role::Plain | Role::Switch | Role::Environment => {}
            Role::Lua => tallies.scripts.add(line),
            Role::Shell => tallies.shell_scripts.add(line),
            Role::Executor => tallies.executors.add(line),
            Role::Remote => tallies.remote.add(line),
            Role::Forward => tallies.forwarded.add(line),
            Role::Delta => tallies.delta.add(line),
            Role::Copy => tallies.copied.add(line),
            Role::Layout => tallies.partitions.add(line),
        }
        let level = self.level();
        level.has_swap |= role == Role::Switch;
        // What a script does is not known.
        level.can_switch |= matches!(
            role,
            Role::Switch | Role::Environment | Role::Lua | Role::Shell
        );
        if self.is_part_linked {
            return;
        }
        if self.settings.has(Setting::Filename) {
            self.judge_hash(report);
        } else if !known.is_some_and(|(_, works_without_file)| works_without_file) {
            report(Finding::new(Severity::Medium, FindingKind::FileMissing, line));
        }
    }

    fn judge_hash(&self, report: &mut Report<'_>) {
        // Without signatures, a hash only finds errors of the transport.
        let severity = match self.setup.signatures() {
            Signatures::NotRequired => Severity::Medium,
            _ => Severity::High,
        };
        let (kind, line) = match self.settings.get(Setting::Sha256) {
            Some((Held::Open, _)) => return,
            Some((Held::Text(text), _)) if text.hex_digits() == Some(64) => return,
            Some((_, line)) => (FindingKind::HashInvalid, line),
            None => (FindingKind::HashMissing, self.part_line),
        };
        report(Finding::new(severity, kind, line));
    }

    fn judge_attributes(&mut self, report: &mut Report<'_>) {
        let line = self.part_line;
        let settings = &self.settings;
        let has_function = [Setting::Hook, Setting::Preinstall, Setting::Postinstall]
            .into_iter()
            .any(|setting| settings.has(setting));
        if has_function {
            self.tallies.hooks.add(line);
        }
        if settings.is_flag(Setting::InstalledDirectly, true) {
            self.tallies.streamed.add(line);
        }
        if let Some((_, line)) = settings.text(Setting::AesKey) {
            report(Finding::new(Severity::Medium, FindingKind::KeyInText, line));
        }
        let is_encrypted = matches!(
            settings.get(Setting::Encrypted),
            Some((Held::Flag(true) | Held::Text(_), _))
        );
        if let Some((ivt, line)) = settings.text(Setting::Ivt) {
            if ivt.hex_digits() != Some(32) {
                report(invalid(Setting::Ivt, line));
            }
        } else if is_encrypted && !settings.has(Setting::Ivt) && !self.is_part_linked {
            self.tallies.without_iv.add(line);
        }
        let is_higher = settings.is_flag(Setting::InstallIfHigher, true);
        if is_higher || settings.is_flag(Setting::InstallIfDifferent, true) {
            // A hook can add what is missing.
            let is_complete = settings.has(Setting::Name) && settings.has(Setting::Version);
            if !is_complete && !settings.has(Setting::Hook) && !self.is_part_linked {
                let kind = FindingKind::VersionCheckIncomplete;
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
        if let Some((version, line)) = settings.text(Setting::Version) {
            if is_higher && is_zero_release(version).is_none() {
                report(invalid(Setting::Version, line));
            }
        }
    }

    /// Variables that end the test of the new software.
    fn judge_variable(&self, report: &mut Report<'_>) {
        // Another namespace is not the environment of the boot loader.
        if self.settings.has(Setting::Namespace) {
            return;
        }
        let Some((name, _)) = self.settings.text(Setting::Name) else {
            return;
        };
        let (is_empty, is_zero, is_one) = match self.settings.get(Setting::Value) {
            None => (true, false, false),
            Some((Held::Text(text), _)) => (text.is_empty(), text.is("0"), text.is("1")),
            Some((Held::Number(number), _)) => (false, number == 0, number == 1),
            // There is a finding about it, or it is no value for these variables.
            Some(_) => return,
        };
        // SWUpdate documents 1 as the state of an update that waits for its test.
        // U-Boot counts attempts only while `upgrade_available` is set, and only
        // if there is a `bootlimit`.
        let is_marked = (name.is("ustate") && !is_one)
            || (name.is_one_of(&["upgrade_available", "bootlimit"]) && (is_empty || is_zero));
        if is_marked {
            let kind = FindingKind::MarkedGood;
            report(Finding::new(Severity::Medium, kind, self.part_line));
        }
    }

    /// Adds the place where an image goes to its level.
    fn add_target(&mut self) {
        let mut hash = Hash::START;
        let mut has_target = false;
        let mut is_open = self.is_part_linked;
        for setting in [
            Setting::Device,
            Setting::Volume,
            Setting::Mtdname,
            Setting::Path,
            Setting::Offset,
        ] {
            let Some((held, _)) = self.settings.get(setting) else {
                continue;
            };
            has_target = true;
            hash.add(setting as u8);
            match held {
                Held::Text(text) => text.bytes().for_each(|byte| hash.add(byte)),
                Held::Number(number) => {
                    number.to_le_bytes().into_iter().for_each(|byte| hash.add(byte));
                }
                _ => is_open = true,
            }
            hash.add(0);
        }
        let level = self.level();
        level.has_link |= is_open;
        if has_target {
            level.targets = level.targets.wrapping_add(hash.0);
            level.target_count = level.target_count.saturating_add(1);
        }
    }

    /// Judges `software`, a board, a collection or a mode, and hands the rest to
    /// the level above.
    fn end_level(&mut self, report: &mut Report<'_>) {
        let level = *self.level();
        self.level_count = self.level_count.saturating_sub(1);
        // `software` is 0, a board or a collection 1.
        let height = self.level_count;
        let is_open = level.has_link || level.has_swap;
        if height <= 1 {
            self.has_shared_switch |= level.can_switch;
            if level.images > 0 && !is_open {
                self.tallies.one_copy.add(level.images);
            }
        } else if level.images > 0 && !level.can_switch && !level.has_link {
            self.tallies.without_switch.add(level.line);
        }
        // The other mode may be a link or missing.
        if level.mode_count == 1 && !level.is_open {
            self.tallies.one_copy.add(level.mode_images);
        }
        let unlimited = if level.has_hardware {
            0
        } else {
            level.unlimited
        };
        if height == 0 {
            if unlimited > 0 {
                let kind = FindingKind::HardwareNotLimited;
                report(Finding::new(Severity::Medium, kind, unlimited));
            }
            return;
        }
        let above = self.level();
        if above.unlimited == 0 {
            above.unlimited = unlimited;
        }
        if height == 1 {
            return;
        }
        above.is_open |= is_open;
        if level.images == 0 {
            return;
        }
        if above.mode_count == 0 {
            above.mode_images = level.images;
        }
        above.mode_count = above.mode_count.saturating_add(1);
        if is_open || level.target_count == 0 {
            return;
        }
        let same = above
            .modes
            .iter()
            .flatten()
            .find(|(targets, _)| *targets == level.targets);
        if let Some((_, line)) = same {
            let kind = FindingKind::SameTarget;
            report(Finding::new(Severity::Medium, kind, level.line).related_to(*line));
        } else if let Some(place) = above.modes.iter_mut().find(|place| place.is_none()) {
            *place = Some((level.targets, level.line));
        }
    }

    /// Findings that need the whole text.
    fn finish(&mut self, report: &mut Report<'_>) {
        if !self.has_software {
            report(Finding::new(Severity::High, FindingKind::SoftwareMissing, 0));
        } else if self.part_count == 0 && self.tallies.links.count == 0 {
            report(Finding::new(Severity::Low, FindingKind::NoParts, 0));
        }
        if self.has_software && !self.has_version {
            report(Finding::new(Severity::Low, FindingKind::VersionMissing, 0));
        }
        let tallies = &self.tallies;
        if !self.has_shared_switch {
            let kind = FindingKind::NoSwitch;
            tallies.without_switch.report(Severity::Low, kind, report);
        }
        for (tally, severity, kind) in [
            (tallies.one_copy, Severity::Medium, FindingKind::OneCopy),
            (tallies.links, Severity::Medium, FindingKind::LinkNotFollowed),
            (tallies.placeholders, Severity::Medium, FindingKind::Placeholder),
            (tallies.types_missing, Severity::Low, FindingKind::TypeMissing),
            (tallies.handlers_unknown, Severity::Low, FindingKind::HandlerUnknown),
            (tallies.hooks, Severity::Low, FindingKind::Hooks),
            (tallies.scripts, Severity::Info, FindingKind::Scripts),
            (tallies.shell_scripts, Severity::Low, FindingKind::ShellScripts),
            (tallies.executors, Severity::Low, FindingKind::Executor),
            (tallies.remote, Severity::Info, FindingKind::Remote),
            (tallies.forwarded, Severity::Low, FindingKind::Forwarded),
            (tallies.delta, Severity::Info, FindingKind::Delta),
            (tallies.copied, Severity::Info, FindingKind::Copied),
            (tallies.partitions, Severity::Low, FindingKind::Partitions),
            (tallies.streamed, Severity::Info, FindingKind::Streamed),
            (tallies.without_iv, Severity::Low, FindingKind::IvMissing),
        ] {
            tally.report(severity, kind, report);
        }
    }
}

/// Judges an entry of `hardware-compatibility`.
fn judge_hardware(value: Value<'_>, line: u32, report: &mut Report<'_>) {
    let Value::Text(entry) = value else {
        report(invalid(Setting::HardwareCompatibility, line));
        return;
    };
    if let Some(severity) = weak_pattern(entry) {
        report(Finding::new(severity, FindingKind::HardwarePattern, line));
    }
}

fn name_unknown(line: u32, report: &mut Report<'_>) {
    let kind = FindingKind::NameUnknown;
    report(Finding::new(Severity::Medium, kind, line));
}

fn section_unknown(line: u32, report: &mut Report<'_>) {
    let kind = FindingKind::SectionUnknown;
    report(Finding::new(Severity::Medium, kind, line));
}

/// FNV-1a with 64 bits. It compares places inside of one text, which needs no
/// protection against collisions made on purpose: the text belongs to the owner.
struct Hash(u64);

impl Hash {
    const START: Self = Self(0xcbf2_9ce4_8422_2325);

    fn add(&mut self, byte: u8) {
        self.0 = (self.0 ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
}
