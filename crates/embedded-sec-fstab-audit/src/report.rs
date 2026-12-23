//! Goes through the lines and compares them with each other.

use crate::entry::{
    has_password_in_source, mentions_secret, read, secret, Commas, Content, Entry, Flag, Flags,
    Opt, Secret,
};
use crate::family::{knowledge, Family, Knowledge};
use crate::finding::{Finding, FindingKind, Severity};
use crate::place::{by_path, demands, relation, Place, Relation};
use crate::special::Facts;
use crate::text::{is_misleading, Lines, Text};
use crate::{network, special, Context, Reader};

use FindingKind as Kind;
use Severity::{High, Info, Low, Medium};

/// Bytes that comparisons between lines may read, all together.
const WORK: usize = 8_000_000;

/// A path of this length doubles the price of a walk, since it can be read again for
/// every line. Shorter ones are free.
const LONG_PATH: usize = 64;

/// Longer lines get a finding.
const LONG_LINE: usize = 1024;

pub(crate) fn run(text: &[u8], context: &Context<'_>, sink: &mut dyn FnMut(Finding)) {
    if text.starts_with(&[0xFF, 0xFE]) || text.starts_with(&[0xFE, 0xFF]) {
        sink(Finding::new(High, Kind::Utf16, None));
        return;
    }
    let without_mark = text.strip_prefix(b"\xEF\xBB\xBF");
    if without_mark.is_some() {
        sink(Finding::new(Medium, Kind::ByteOrderMark, Some(1)));
    }
    let mut audit = Audit {
        text: without_mark.unwrap_or(text),
        context,
        sink,
        work: WORK,
        is_limited: false,
        line: 0,
        carriage_returns: None,
        has_root: false,
        has_tmp: false,
    };
    for (line, raw) in Lines::new(audit.text) {
        audit.line = line;
        audit.check_line(raw);
    }
    audit.finish();
}

struct Audit<'a, 's> {
    text: &'a [u8],
    context: &'s Context<'s>,
    sink: &'s mut dyn FnMut(Finding),
    /// What is left of [`WORK`].
    work: usize,
    is_limited: bool,
    /// The line that is judged.
    line: u32,
    /// First line with a carriage return, and number of them.
    carriage_returns: Option<(u32, u32)>,
    has_root: bool,
    has_tmp: bool,
}

/// What other lines say about an entry.
#[derive(Default)]
struct Around<'a> {
    /// The last earlier line with the same mount point.
    repeated: Option<u32>,
    /// The first later line that mounts over a directory above.
    hidden_by: Option<u32>,
    /// The mount that a bind mount shows.
    original: Cover<'a>,
    is_upper_in_memory: bool,
}

/// The mount to which a path belongs.
#[derive(Default)]
struct Cover<'a> {
    depth: usize,
    entry: Option<Entry<'a>>,
    /// Its options, if they are known.
    flags: Option<Flags>,
    is_in_memory: bool,
}

impl<'a> Cover<'a> {
    /// Takes the lines in reading order. A reader that goes by lines gets only those
    /// that are mounted by then.
    fn offer(&mut self, path: Text<'_>, other: &Entry<'a>, reader: Reader) {
        if !path.starts_with("/") || relation(path, other.target).is_none() {
            return;
        }
        let new = Flags::read(other.options, knows_values(reader));
        if other.options.has(&["remount"]) {
            let is_same = self.entry.is_some_and(|entry| {
                relation(entry.target, other.target) == Some(Relation::Same)
            });
            // Whether the reader applies the line is not certain.
            if let Some(flags) = self.flags.as_mut().filter(|_| is_same) {
                flags.weaken(new);
            }
            return;
        }
        let depth = other.target.components().count();
        // `/` is mounted before the file is read.
        let may_be_absent = depth > 0 && is_noauto(other);
        let is_behind = if reader == Reader::Systemd || may_be_absent {
            depth < self.depth
        } else {
            // The last mount lies on top, also if its mount point is higher.
            depth == 0 && self.depth > 0
        };
        if is_behind {
            return;
        }
        let family = Family::of(other);
        // The options of a bind mount can come from yet another mount.
        let is_known = family != Family::Bind && !may_be_absent;
        *self = Self {
            depth,
            entry: Some(*other),
            flags: is_known.then_some(new),
            is_in_memory: family.is_in_memory() && !may_be_absent,
        };
    }
}

/// Whether the reader knows values such as `ro=vfs` and `nosuid=recursive`. They came
/// with util-linux 2.39 and 2.41.
const fn knows_values(reader: Reader) -> bool {
    matches!(reader, Reader::UtilLinux | Reader::Systemd)
}

/// Whether the value of an option has a password behind something else.
fn has_password_in_value(option: &Opt<'_>, family: Family) -> bool {
    let separator = match family {
        // `user%password`, as other programs for SMB write it.
        Family::Smb | Family::Smb3 if option.name.is_any(&["username", "user"]) => b'%',
        // `user:password` for curlftpfs.
        Family::OtherNetwork if option.name.is_any(&["user", "proxy_user"]) => b':',
        // `key=passphrase:passphrase_passwd=...` for eCryptfs.
        _ => return option.name.is("key") && option.text().contains_ignoring_case("passwd="),
    };
    let (_, password) = option.text().split_once(separator);
    password.is_some_and(|password| !password.is_empty())
}

fn is_noauto(entry: &Entry<'_>) -> bool {
    entry
        .options
        .last(&["auto", "noauto"])
        .is_some_and(|option| option.name.is("noauto"))
}

impl<'a> Audit<'a, '_> {
    fn emit(&mut self, severity: Severity, kind: FindingKind) {
        self.emit_counted(severity, kind, 1);
    }

    /// Emits nothing if the count is 0.
    fn emit_counted(&mut self, severity: Severity, kind: FindingKind, count: u32) {
        if count > 0 {
            let mut finding = Finding::new(severity, kind, Some(self.line));
            finding.count = count;
            (self.sink)(finding);
        }
    }

    fn emit_related(&mut self, severity: Severity, kind: FindingKind, related: Option<u32>) {
        if related.is_some() {
            let mut finding = Finding::new(severity, kind, Some(self.line));
            finding.related = related;
            (self.sink)(finding);
        }
    }

    /// Pays for work, or notes that there is no more.
    fn pay(&mut self, cost: usize) -> bool {
        match self.work.checked_sub(cost) {
            Some(left) => {
                self.work = left;
                true
            }
            None => {
                self.is_limited = true;
                false
            }
        }
    }

    /// All lines once more, or none if that is too much work. `compared` is the
    /// length of the paths that are compared with every line.
    fn walk(&mut self, compared: usize) -> Lines<'a> {
        let price = (compared / LONG_PATH).saturating_add(1);
        if self.pay(self.text.len().saturating_add(1).saturating_mul(price)) {
            Lines::new(self.text)
        } else {
            Lines::none()
        }
    }

    /// Whether the reader is `mount(8)` of util-linux, of any version. systemd calls
    /// it.
    fn is_util_linux(&self) -> bool {
        matches!(
            self.context.reader,
            Reader::UtilLinux | Reader::UtilLinuxBefore2_27 | Reader::Systemd
        )
    }

    fn check_line(&mut self, raw: &[u8]) {
        if raw.contains(&0) {
            self.emit(High, Kind::NulByte);
        }
        if is_misleading(raw) {
            self.emit(Medium, Kind::MisleadingCharacter);
        }
        if raw.len() > LONG_LINE {
            self.emit(Medium, Kind::LongLine);
        }
        let content = read(raw);
        if raw.ends_with(b"\r") && matches!(content, Content::Entry(_) | Content::Malformed) {
            let (first, count) = self.carriage_returns.unwrap_or((self.line, 0));
            self.carriage_returns = Some((first, count.saturating_add(1)));
        }
        match content {
            Content::Blank => {}
            Content::Comment => self.check_unread(raw),
            Content::Malformed => {
                self.emit(Medium, Kind::LineMalformed);
                self.check_unread(raw);
            }
            Content::Entry(entry) => self.check_entry(&entry),
        }
    }

    fn check_unread(&mut self, raw: &[u8]) {
        if mentions_secret(raw) {
            self.emit(Medium, Kind::CredentialInComment);
        }
    }

    fn check_entry(&mut self, entry: &Entry<'_>) {
        let family = Family::of(entry);
        self.check_syntax(entry);
        let purpose = if family == Family::Swap {
            Place::Other
        } else {
            self.purpose(entry)
        };
        self.check_secrets(entry, family);
        self.check_names(entry, family);

        let mut flags = Flags::read(entry.options, knows_values(self.context.reader));
        self.emit_counted(Medium, Kind::ValueUnclear, flags.unclear);
        self.emit_counted(Medium, Kind::OptionCancelled, flags.cancelled);
        if flags.has_late_defaults {
            self.emit(Low, Kind::DefaultsLate);
        }
        let facts = Facts {
            family,
            purpose,
            reader: self.context.reader,
            is_read_only: flags.write.is_off(),
        };
        let line = self.line;
        let sink = &mut *self.sink;
        let mut emit = |severity, kind| sink(Finding::new(severity, kind, Some(line)));
        special::check(entry, &facts, &mut emit);
        network::check(entry.options, &facts, &mut emit);
        if family == Family::Swap {
            return;
        }

        let around = self.look_around(entry, family);
        self.check_users(&mut flags, family);
        if family == Family::Bind {
            self.check_bind(entry, &mut flags, around.original.flags);
        }
        if family.has_files() {
            let place = self.place(entry, purpose, around.original.entry);
            self.check_flags(&flags, family, purpose, place);
            self.check_writable(entry, &flags, family, purpose, around.is_upper_in_memory);
        }
        let is_expected = matches!(
            purpose,
            Place::Root
                | Place::System
                | Place::Configuration
                | Place::Boot
                | Place::SharedTemporary
                | Place::Runtime
        );
        if is_expected && (is_noauto(entry) || entry.options.has(&["nofail"])) {
            self.emit(Info, Kind::MayBeAbsent);
        }
        if entry.options.has(&["remount"]) {
            self.emit(Info, Kind::Remount);
        }
        self.emit_related(Low, Kind::MountPointRepeated, around.repeated);
        self.emit_related(Medium, Kind::HiddenByLater, around.hidden_by);
    }

    fn check_syntax(&mut self, entry: &Entry<'_>) {
        if entry.has_extra_text {
            self.emit(Medium, Kind::ExtraText);
        }
        if !entry.has_options {
            self.emit(Low, Kind::OptionsMissing);
        }
        if entry.has_unusual_escape() {
            self.emit(Medium, Kind::UnusualEscape);
        }
        let is_unclear = match entry.options.commas() {
            Commas::Plain => false,
            Commas::Quoted => !self.is_util_linux(),
            Commas::Unclear => true,
        };
        if is_unclear {
            self.emit(Medium, Kind::OptionsUnclear);
        }
    }

    /// Judges the mount point, and notes that it is in the text.
    fn purpose(&mut self, entry: &Entry<'_>) -> Place {
        if entry.target.components().any(|name| name.is("..")) {
            self.emit(Medium, Kind::PathUnclear);
            return Place::Other;
        }
        let purpose = by_path(entry.target);
        self.has_root |= purpose == Place::Root;
        self.has_tmp |= relation(entry.target, Text::new(b"/tmp")) == Some(Relation::Same);
        purpose
    }

    fn check_secrets(&mut self, entry: &Entry<'_>, family: Family) {
        let mut values = 0_u32;
        let mut files = 0_u32;
        let mut empty = 0_u32;
        for option in entry.options.iter() {
            let counter = match secret(option.name) {
                Some(Secret::Value) if option.has_text() => &mut values,
                Some(Secret::Value) => &mut empty,
                Some(Secret::File) if option.has_text() => &mut files,
                None if has_password_in_value(&option, family) => &mut values,
                _ => continue,
            };
            *counter = counter.saturating_add(1);
        }
        self.emit_counted(High, Kind::CredentialInOptions, values);
        self.emit_counted(Medium, Kind::PasswordEmpty, empty);
        self.emit_counted(Info, Kind::CredentialFile, files);

        let is_tag = ["LABEL=", "PARTLABEL=", "UUID=", "PARTUUID=", "ID="]
            .iter()
            .any(|tag| entry.source.starts_with(tag));
        if !is_tag && has_password_in_source(entry.source) {
            self.emit(High, Kind::CredentialInSource);
        }
    }

    fn check_names(&mut self, entry: &Entry<'_>, family: Family) {
        let mut unknown = 0_u32;
        let mut not_judged = 0_u32;
        for option in entry.options.iter() {
            match knowledge(family, &option) {
                Knowledge::Known => {}
                Knowledge::NotJudged => not_judged = not_judged.saturating_add(1),
                Knowledge::Unknown => unknown = unknown.saturating_add(1),
            }
        }
        self.emit_counted(Low, Kind::OptionUnknown, unknown);
        self.emit_counted(Medium, Kind::OptionNotJudged, not_judged);
    }

    /// Reads the other lines once and collects what belongs to this entry.
    fn look_around(&mut self, entry: &Entry<'_>, family: Family) -> Around<'a> {
        let line = self.line;
        let mut around = Around::default();
        let mut below_upper = Cover::default();
        let source = Some(entry.source).filter(|_| family == Family::Bind);
        let upper = entry
            .options
            .last(&["upperdir"])
            .filter(|_| family == Family::Overlay)
            .map(|option| option.text());
        let is_remount = entry.options.has(&["remount"]);
        // systemd mounts parents first, whatever the order of the lines is.
        let reader = self.context.reader;
        let is_by_line = reader != Reader::Systemd;
        let can_be_hidden = is_by_line && !is_noauto(entry);
        let compared = [Some(entry.target), source, upper]
            .iter()
            .flatten()
            .fold(0_usize, |sum, path| sum.saturating_add(path.raw_len()));
        for (number, raw) in self.walk(compared) {
            if number == line {
                continue;
            }
            let Content::Entry(other) = read(raw) else {
                continue;
            };
            if other.is_swap() {
                continue;
            }
            let is_change = other.options.has(&["remount"]);
            let is_root = other.target.components().next().is_none();
            match relation(entry.target, other.target) {
                _ if is_remount || is_change => {}
                Some(Relation::Same) if number < line => around.repeated = Some(number),
                // `/` is mounted before the file is read.
                Some(Relation::Below)
                    if can_be_hidden
                        && number > line
                        && around.hidden_by.is_none()
                        && !is_root
                        && !is_noauto(&other) =>
                {
                    around.hidden_by = Some(number);
                }
                _ => {}
            }
            // What is mounted later is not what this line shows or uses.
            if is_by_line && number > line && (is_change || !is_root) {
                continue;
            }
            if let Some(source) = source {
                around.original.offer(source, &other, reader);
            }
            if let Some(upper) = upper {
                below_upper.offer(upper, &other, reader);
            }
        }
        around.is_upper_in_memory = below_upper.is_in_memory;
        around
    }

    /// Protections that `user` and the like imply count only for util-linux.
    fn resolve_implied(&self, flags: &mut Flags) -> bool {
        let mut is_uncertain = false;
        if !self.is_util_linux() {
            for flag in [&mut flags.suid, &mut flags.dev, &mut flags.exec] {
                if *flag == Flag::ImpliedOff {
                    *flag = Flag::Unset;
                    is_uncertain = true;
                }
            }
        }
        is_uncertain
    }

    fn check_users(&mut self, flags: &mut Flags, family: Family) {
        if !flags.is_user_mount {
            return;
        }
        self.emit(Low, Kind::UserMount);
        let has_special_files = family.has_files() && family != Family::Fat;
        if has_special_files && (flags.suid == Flag::On || flags.dev == Flag::On) {
            self.emit(High, Kind::UserMountSuid);
        }
        if self.resolve_implied(flags) {
            self.emit(Low, Kind::ImpliedUncertain);
        }
    }

    fn check_bind(&mut self, entry: &Entry<'_>, flags: &mut Flags, base: Option<Flags>) {
        let options = entry.options;
        let protections = ["nosuid", "nodev", "noexec", "ro"];
        let has_protections = [flags.suid, flags.dev, flags.exec, flags.write]
            .iter()
            .any(|flag| flag.is_off());
        let is_remount = options.has(&["remount"]);
        let is_applied =
            is_remount || matches!(self.context.reader, Reader::UtilLinux | Reader::Systemd);
        if has_protections && !is_applied {
            self.emit(Medium, Kind::BindOptionsIgnored);
        }
        let is_recursive = options
            .iter()
            .filter(|option| option.name.is_any(&protections))
            .all(|option| option.text().is("recursive"));
        if has_protections && options.has(&["rbind"]) && !is_recursive {
            self.emit(Low, Kind::RbindIncomplete);
        }
        // Options that are applied replace those of the original mount. A remount does
        // so even if it names no protection.
        if is_remount || (has_protections && is_applied) {
            return;
        }
        if let Some(mut base) = base {
            self.resolve_implied(&mut base);
            for (flag, original) in [
                (&mut flags.suid, base.suid),
                (&mut flags.dev, base.dev),
                (&mut flags.exec, base.exec),
                (&mut flags.write, base.write),
            ] {
                if *flag == Flag::Unset {
                    *flag = original;
                }
            }
        }
    }

    /// Finds out how a place is known best. A bind mount of content from outside is
    /// judged like that content.
    fn place(&mut self, entry: &Entry<'_>, purpose: Place, original: Option<Entry<'_>>) -> Place {
        let own = self.place_of_line(entry, purpose);
        match original {
            Some(original) if !own.is_foreign() => {
                let shown = self.place_of_line(&original, by_path(original.target));
                if shown.is_foreign() {
                    shown
                } else {
                    own
                }
            }
            _ => own,
        }
    }

    fn place_of_line(&mut self, entry: &Entry<'_>, purpose: Place) -> Place {
        let family = Family::of(entry);
        let source = entry.source;
        let hints = self.context.removable;
        let cost = hints
            .len()
            .saturating_mul(source.raw_len().saturating_add(1));
        let is_stated = self.pay(cost) && hints.iter().any(|hint| is_source(entry, hint));
        let is_optical = family == Family::Optical
            || ["/dev/sr", "/dev/cdrom", "/dev/dvd", "/dev/fd"]
                .iter()
                .any(|device| source.starts_with(device));
        if is_stated {
            Place::RemovableStated
        } else if is_optical {
            Place::RemovableByType
        } else if family.is_foreign() || entry.options.has(&["_netdev"]) {
            Place::Network
        } else {
            purpose
        }
    }

    fn check_flags(&mut self, flags: &Flags, family: Family, purpose: Place, place: Place) {
        let demands = demands(purpose, place);
        // FAT stores neither setuid bits nor device nodes.
        let has_special_files = family != Family::Fat;
        for (flag, demand, kind) in [
            (
                flags.suid,
                demands.suid.filter(|_| has_special_files),
                Kind::SuidAllowed(place),
            ),
            (
                flags.dev,
                demands.dev.filter(|_| has_special_files),
                Kind::DevAllowed(place),
            ),
            (flags.exec, demands.exec, Kind::ExecAllowed(place)),
        ] {
            if let Some(severity) = demand.filter(|_| !flag.is_off()) {
                self.emit(severity, kind);
            }
        }
    }

    fn check_writable(
        &mut self,
        entry: &Entry<'_>,
        flags: &Flags,
        family: Family,
        purpose: Place,
        is_upper_in_memory: bool,
    ) {
        let is_never_writable = matches!(
            family,
            Family::ReadOnly | Family::Optical | Family::Devtmpfs
        );
        let severity = match purpose {
            Place::Root | Place::System => Medium,
            Place::Configuration | Place::Boot => Low,
            _ => return,
        };
        if is_never_writable || flags.write.is_off() {
            return;
        }
        if family != Family::Overlay {
            // Changes in memory are gone after a restart.
            let severity = if family.is_in_memory() { Low } else { severity };
            self.emit(severity, Kind::SystemWritable);
        } else if entry.options.has(&["upperdir"]) {
            let severity = if is_upper_in_memory { Low } else { severity };
            self.emit(severity, Kind::OverlayWritable);
        }
    }

    fn finish(mut self) {
        if let Some((line, count)) = self.carriage_returns {
            self.line = line;
            self.emit_counted(Medium, Kind::CarriageReturn, count);
        }
        let mut unused = 0_u32;
        for hint in self.context.removable {
            let is_used = self.walk(0).any(
                |(_, raw)| matches!(read(raw), Content::Entry(entry) if is_source(&entry, hint)),
            );
            if self.is_limited {
                break;
            }
            if !is_used {
                unused = unused.saturating_add(1);
            }
        }
        if unused > 0 {
            let mut finding = Finding::new(Info, Kind::HintUnused, None);
            finding.count = unused;
            (self.sink)(finding);
        }
        if !self.has_root {
            (self.sink)(Finding::new(Info, Kind::RootNotInText, None));
        }
        if !self.has_tmp {
            (self.sink)(Finding::new(Info, Kind::TmpNotInText, None));
        }
        if self.is_limited {
            (self.sink)(Finding::new(High, Kind::WorkLimit, None));
        }
    }
}

fn is_source(entry: &Entry<'_>, hint: &[u8]) -> bool {
    entry.source.bytes().eq(hint.iter().copied())
}
