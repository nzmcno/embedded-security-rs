//! Puts files, shares and clients together and judges them.

use crate::client::{Client, Reach};
use crate::conf::{Conf, FIRST_ROOTDIR};
use crate::exports::{Event, Reader};
use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::input::{Format, Reading, Setup, SourceFile, Version};
use crate::item::Item;
use crate::options::{
    looks_like_options, Flavour, Mountpoint, Options, Rights, Tls, FIRST_SIGNED,
};
use crate::path::{has_bad_escape, has_dots, purpose, relation, Decoded, Purpose, Relation};
use crate::text::{self, Occurrences};

const MAX_FILES: usize = 64;
/// Shares and clients that are compared with each other.
const MAX_SHARES: usize = 64;
const MAX_CLIENTS: usize = 96;
/// `/etc/nfs.conf`.
const FIRST_CONF: Version = Version::new(2, 1, 1);

pub(crate) fn audit(files: &[SourceFile<'_>], setup: &Setup<'_>, report: &mut Report<'_>) {
    if files.is_empty() {
        report(Finding::new(Severity::High, FindingKind::NoFiles));
        return;
    }
    let mut conf = Conf::new();
    for (index, file) in files.iter().enumerate() {
        if index == MAX_FILES {
            report(
                Finding::new(Severity::High, FindingKind::TooManyFiles).at(Place::new(index, 0)),
            );
            break;
        }
        text::check(index, file.text, report);
        let is_read = is_read(index, file, setup, report);
        if file.format == Format::Conf && is_read {
            if let Some(text) = text::usable(file.text) {
                conf.read(index, text, report);
            }
        }
    }
    conf.judge(setup, report);

    let mut audit = Audit::new(setup, &conf);
    for (index, file) in files.iter().enumerate().take(MAX_FILES) {
        if file.format == Format::Exports {
            if let Some(text) = text::usable(file.text) {
                audit.read(index, text, report);
            }
        }
    }
    audit.finish(report);
}

/// Whether the programs read the file. If not, or perhaps not, that is reported.
fn is_read(
    index: usize,
    file: &SourceFile<'_>,
    setup: &Setup<'_>,
    report: &mut Report<'_>,
) -> bool {
    let place = Place::new(index, 0);
    let (first, is_usual) = match (file.reading(), file.format) {
        (Reading::Yes, Format::Exports) => return true,
        (Reading::Yes, Format::Conf) => (FIRST_CONF, true),
        (Reading::Since(first), _) => (first, false),
        (Reading::Never, _) => {
            report(Finding::new(Severity::Low, FindingKind::NameNotRead).at(place));
            return false;
        }
    };
    match setup.version {
        Some(version) if version < first => {
            report(Finding::new(Severity::Medium, FindingKind::DropIn).at(place));
            false
        }
        Some(_) => true,
        None => {
            // A device that has `/etc/nfs.conf` will hardly be older than that file.
            if !is_usual {
                report(Finding::new(Severity::Low, FindingKind::DropIn).at(place));
            }
            true
        }
    }
}

/// What a client may do, for comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Access {
    rights: [Option<Rights>; 6],
    tls: Tls,
}

impl Access {
    fn new(options: &Options, tls: Tls) -> Self {
        let mut rights = [None; 6];
        for (slot, known) in rights.iter_mut().zip(Flavour::ALL) {
            *slot = options
                .rights()
                .find(|(flavour, _)| *flavour == known)
                .map(|(_, rights)| rights);
        }
        Self { rights, tls }
    }
}

#[derive(Clone, Copy)]
struct KnownClient<'a> {
    client: Client<'a>,
    access: Access,
    /// Index of the share.
    share: usize,
    place: Place,
}

/// What all clients of one share have together.
#[derive(Clone, Copy)]
struct Share<'a> {
    path: &'a [u8],
    place: Place,
    has_dots: bool,
    clients: u32,
    is_writable: bool,
    /// Root of some client stays root.
    has_root: bool,
    reach: Reach,
    /// Some client is not limited to the directory.
    is_unchecked: bool,
    /// As long as all clients have signed handles, with a key.
    is_signed: bool,
    is_root_of_all: bool,
    /// As long as all clients have `mountpoint`, for the directory itself.
    needs_own_mount: bool,
    /// As long as all clients have any `mountpoint`.
    needs_mount: bool,
}

impl<'a> Share<'a> {
    const fn new(path: &'a [u8], place: Place) -> Self {
        Self {
            path,
            place,
            has_dots: false,
            clients: 0,
            is_writable: false,
            has_root: false,
            reach: Reach::Own,
            is_unchecked: false,
            is_signed: true,
            is_root_of_all: false,
            needs_own_mount: true,
            needs_mount: true,
        }
    }

    fn differs(&self, other: &Self) -> bool {
        (self.is_writable, self.has_root, self.reach)
            != (other.is_writable, other.has_root, other.reach)
    }
}

struct Audit<'a, 's> {
    setup: &'s Setup<'s>,
    /// Empty if there is none, or if the version does not know it.
    rootdir: &'a [u8],
    has_rootdir_dots: bool,
    /// `false` if the version is not known, so that `rootdir` may have no effect.
    is_rootdir_certain: bool,
    has_conf: bool,
    has_key: bool,
    shares: [Option<Share<'a>>; MAX_SHARES],
    share_count: usize,
    clients: [Option<KnownClient<'a>>; MAX_CLIENTS],
    client_count: usize,
    /// The first share or client that found no place.
    not_compared: Option<Place>,
    has_shares: bool,
    without_sync: Occurrences,
}

impl<'a, 's> Audit<'a, 's> {
    fn new(setup: &'s Setup<'s>, conf: &Conf<'a>) -> Self {
        let is_too_old = setup.version.is_some_and(|version| version < FIRST_ROOTDIR);
        let rootdir = conf.rootdir().filter(|_| !is_too_old).unwrap_or_default();
        Self {
            setup,
            rootdir,
            has_rootdir_dots: has_dots(rootdir.iter().copied()),
            is_rootdir_certain: rootdir.is_empty() || setup.version.is_some(),
            has_conf: conf.is_supplied(),
            has_key: conf.has_key(),
            shares: [None; MAX_SHARES],
            share_count: 0,
            clients: [None; MAX_CLIENTS],
            client_count: 0,
            not_compared: None,
            has_shares: false,
            without_sync: Occurrences::default(),
        }
    }

    /// The path on the device, with `rootdir` and without escapes.
    fn full(&self, path: &'a [u8]) -> impl Iterator<Item = u8> + Clone + 'a {
        let rootdir: &'a [u8] = self.rootdir;
        rootdir
            .iter()
            .copied()
            .chain(core::iter::once(b'/'))
            .chain(Decoded::new(path))
    }

    /// What the directory is for. The worse one counts if `rootdir` is not certain.
    fn purpose(&self, path: &'a [u8]) -> Purpose {
        let full = purpose(self.full(path));
        if self.is_rootdir_certain {
            full
        } else {
            full.min(purpose(Decoded::new(path)))
        }
    }

    /// Whether the directory is the root of a file system, by its name or by what the
    /// caller states.
    fn is_file_system_root(&self, path: &'a [u8]) -> bool {
        relation(b"/".iter().copied(), self.full(path)) == Relation::Same
            || self
                .setup
                .roots
                .iter()
                .any(|root| relation(root.bytes(), self.full(path)) == Relation::Same)
    }

    fn read(&mut self, file: usize, text: &'a [u8], report: &mut Report<'_>) {
        let mut reader = Reader::new(file, text);
        let mut share = Share::new(&[], Place::new(file, 0));
        let mut defaults = Options::new(self.setup);
        let mut has_defaults = false;
        while let Some(event) = reader.next(report) {
            match event {
                Event::Path { path, line } => {
                    share = Share::new(path, Place::new(file, line));
                    defaults = Options::new(self.setup);
                    has_defaults = false;
                }
                Event::Defaults { list, line } => {
                    let place = Place::new(file, line);
                    if has_defaults {
                        report(
                            Finding::new(Severity::Medium, FindingKind::DefaultsTwice).at(place),
                        );
                    }
                    has_defaults = true;
                    defaults.read(list, self.setup, place, report);
                    if defaults.has_flavours() {
                        report(Finding::new(Severity::Low, FindingKind::SecInDefaults).at(place));
                    }
                }
                Event::Client {
                    name,
                    list,
                    line,
                    after_bare_client,
                } => {
                    let place = Place::new(file, line);
                    let mut options = defaults;
                    if let Some(list) = list {
                        options.read(list, self.setup, place, report);
                    }
                    let client = Client::parse(name);
                    if list.is_none() && looks_like_options(name) {
                        report(
                            Finding::new(Severity::Medium, FindingKind::OptionsWithoutBrackets)
                                .at(place),
                        );
                    } else {
                        let is_late_bracket = name.is_empty() && after_bare_client;
                        let tls = options.tls(self.setup);
                        judge_client(&client, &options, tls, is_late_bracket, place, report);
                    }
                    self.judge_options(&mut share, client, options, place, report);
                }
                Event::End => {
                    if share.clients == 0 {
                        let place = share.place;
                        report(
                            Finding::new(Severity::Medium, FindingKind::ClientMissing).at(place),
                        );
                        self.judge_options(&mut share, Client::Everyone, defaults, place, report);
                    }
                    self.judge_share(&mut share, report);
                }
            }
        }
    }

    /// Judges what a client may do, and adds it to the share.
    fn judge_options(
        &mut self,
        share: &mut Share<'a>,
        client: Client<'a>,
        mut options: Options,
        place: Place,
        report: &mut Report<'_>,
    ) {
        if let Client::Gss(flavour) = client {
            options.allow_only(flavour);
        }
        let options = &options;
        let reach = client.reach();
        let tls = options.tls(self.setup);
        let is_writable = options.rights().any(|(_, rights)| rights.write);
        let mut add = |severity: Severity, kind: FindingKind| {
            report(Finding::new(severity, kind).at(place));
        };

        // Who gets in.
        if matches!(client, Client::Everyone | Client::Gss(_)) || is_whole_network(&client) {
            let (severity, kind) = if is_writable {
                (Severity::High, FindingKind::EveryoneWrites)
            } else {
                (Severity::Medium, FindingKind::EveryoneReads)
            };
            add(soften(severity, is_proven(options.rights(), tls)), kind);
        }
        judge_root(options, reach, tls, &mut add);
        judge_identity(options, reach, tls, &mut add);

        // Everything else.
        if options.allows_high_ports()
            && options.rights().any(|(flavour, _)| !flavour.is_strong())
        {
            add(Severity::Low, FindingKind::HighPorts);
        }
        if options.is_asynchronous() {
            add(Severity::Low, FindingKind::Asynchronous);
        }
        if options.has_open_locks() {
            add(Severity::Low, FindingKind::OpenLocks);
        }
        if options.has_crossmnt() {
            let severity = if reach >= Reach::Many {
                Severity::Medium
            } else {
                Severity::Low
            };
            add(severity, FindingKind::Crossmnt);
        }
        if options.has_pnfs() {
            add(Severity::Low, FindingKind::Pnfs);
        }
        if options.has_labels() && is_writable {
            add(Severity::Low, FindingKind::SecurityLabel);
        }
        if let Some(item) = options.refer() {
            add(Severity::Info, FindingKind::Refer(item));
        }
        if options.is_signed() && self.has_conf && !self.has_key {
            add(Severity::Medium, FindingKind::SignWithoutKey);
        }
        if !options.is_sync_stated() && self.setup.version.is_none() {
            self.without_sync.note(place);
        }

        share.clients = share.clients.saturating_add(1);
        share.is_writable |= is_writable;
        share.has_root |= options.rights().any(|(_, rights)| rights.root);
        share.reach = share.reach.max(reach);
        share.is_unchecked |= !options.checks_subtree();
        share.is_signed &=
            options.is_signed() && self.has_key && !self.setup.may_be_older(FIRST_SIGNED);
        share.is_root_of_all |= options.is_root_of_all();
        share.needs_own_mount &= options.mountpoint() == Mountpoint::Itself;
        share.needs_mount &= options.mountpoint() != Mountpoint::NotStated;

        // The share gets this index at the end of its line, if there is room.
        let known = KnownClient {
            client,
            access: Access::new(options, tls),
            share: self.share_count,
            place,
        };
        match self.clients.get_mut(self.client_count) {
            Some(slot) if self.share_count < MAX_SHARES => {
                *slot = Some(known);
                self.client_count = self.client_count.saturating_add(1);
            }
            _ => self.not_compared = self.not_compared.or(Some(place)),
        }
    }

    /// Judges the directory, when all its clients are known.
    fn judge_share(&mut self, share: &mut Share<'a>, report: &mut Report<'_>) {
        self.has_shares = true;
        let mut add = |severity: Severity, kind: FindingKind| {
            report(Finding::new(severity, kind).at(share.place));
        };
        if Decoded::new(share.path).next() != Some(b'/') {
            add(Severity::Medium, FindingKind::PathUnclear);
        }
        if has_bad_escape(share.path) {
            add(Severity::Medium, FindingKind::Escape);
        }
        let has_dots = self.has_rootdir_dots || has_dots(Decoded::new(share.path));
        if has_dots {
            add(Severity::High, FindingKind::PathDots);
        } else {
            let by_rights = |writable: Severity, readable: Severity| {
                if share.is_writable {
                    writable
                } else {
                    readable
                }
            };
            match self.purpose(share.path) {
                Purpose::Control => add(
                    by_rights(Severity::High, Severity::Medium),
                    FindingKind::PathSystem,
                ),
                Purpose::Programs => add(
                    by_rights(Severity::High, Severity::Low),
                    FindingKind::PathSystem,
                ),
                Purpose::Data => add(
                    by_rights(Severity::Medium, Severity::Low),
                    FindingKind::PathSystem,
                ),
                Purpose::Removable if !share.needs_mount => {
                    add(Severity::Info, FindingKind::NoMountpoint);
                }
                Purpose::Removable | Purpose::Other => {}
            }
        }
        if share.is_unchecked && !self.is_file_system_root(share.path) {
            // Both help. But something can be mounted here with `--bind`, and a signed
            // handle is only harder to guess.
            let severity = if share.needs_own_mount || share.is_signed {
                Severity::Info
            } else {
                Severity::Low
            };
            add(severity, FindingKind::SubtreeUnchecked);
        }
        if share.is_root_of_all {
            add(Severity::Info, FindingKind::RootOfAll);
        }
        share.has_dots = has_dots;
        if let Some(slot) = self.shares.get_mut(self.share_count) {
            *slot = Some(*share);
            self.share_count = self.share_count.saturating_add(1);
        } else {
            self.not_compared = self.not_compared.or(Some(share.place));
        }
    }

    fn finish(&self, report: &mut Report<'_>) {
        if !self.has_shares {
            report(Finding::new(Severity::Info, FindingKind::NoShares));
        }
        self.without_sync
            .report(Severity::Info, FindingKind::SyncDefault, report);
        if let Some(place) = self.not_compared {
            report(Finding::new(Severity::Medium, FindingKind::NotCompared).at(place));
        }
        let first_with_path = self.compare_shares(report);
        self.compare_clients(&first_with_path, report);
    }

    /// Returns for each share the index of the first one with the same directory.
    fn compare_shares(&self, report: &mut Report<'_>) -> [usize; MAX_SHARES] {
        let mut first_with_path = [0; MAX_SHARES];
        for (index, share) in self.shares.iter().flatten().enumerate() {
            let mut first = index;
            for (earlier_index, earlier) in self.shares.iter().flatten().enumerate().take(index) {
                if share.has_dots || earlier.has_dots {
                    continue;
                }
                let inner = match relation(self.full(earlier.path), self.full(share.path)) {
                    Relation::Apart => continue,
                    Relation::Same => {
                        // The first one is enough.
                        if first == index {
                            report(
                                Finding::new(Severity::Low, FindingKind::ShareTwice)
                                    .at(share.place)
                                    .related_to(earlier.place),
                            );
                            first = earlier_index;
                        }
                        continue;
                    }
                    Relation::Above => share,
                    Relation::Below => earlier,
                };
                let severity = if self.is_file_system_root(inner.path) {
                    Severity::Info
                } else if share.differs(earlier) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                report(
                    Finding::new(severity, FindingKind::ShareNested)
                        .at(share.place)
                        .related_to(earlier.place),
                );
            }
            if let Some(slot) = first_with_path.get_mut(index) {
                *slot = first;
            }
        }
        first_with_path
    }

    fn compare_clients(&self, first_with_path: &[usize; MAX_SHARES], report: &mut Report<'_>) {
        for (index, known) in self.clients.iter().flatten().enumerate() {
            let path = first_with_path.get(known.share);
            for earlier in self.clients.iter().flatten().take(index) {
                if path != first_with_path.get(earlier.share) {
                    continue;
                }
                let (severity, kind) = if earlier.client.is_same(&known.client) {
                    if earlier.access == known.access {
                        (Severity::Low, FindingKind::ClientTwice)
                    } else {
                        (Severity::Medium, FindingKind::ClientTwice)
                    }
                } else if earlier.share == known.share
                    && earlier.client.hides(&known.client)
                    && earlier.access != known.access
                {
                    (Severity::Medium, FindingKind::ClientCovered)
                } else {
                    continue;
                };
                report(
                    Finding::new(severity, kind)
                        .at(known.place)
                        .related_to(earlier.place),
                );
                // One finding for each client.
                break;
            }
        }
    }
}

/// An address with so short a length that it stands for everybody.
fn is_whole_network(client: &Client<'_>) -> bool {
    matches!(client, Client::Address { .. }) && client.reach() == Reach::All
}

/// Whether every request with these flavours comes from a user or a machine that has
/// proven who it is.
fn is_proven(mut rights: impl Iterator<Item = (Flavour, Rights)>, tls: Tls) -> bool {
    tls == Tls::KnownClient || rights.all(|(flavour, _)| flavour.is_strong())
}

const fn soften(severity: Severity, is_proven: bool) -> Severity {
    if is_proven {
        severity.lower()
    } else {
        severity
    }
}

/// Judges how a client is written.
fn judge_client(
    client: &Client<'_>,
    options: &Options,
    tls: Tls,
    is_late_bracket: bool,
    place: Place,
    report: &mut Report<'_>,
) {
    let is_writable = options.rights().any(|(_, rights)| rights.write);
    // As for everybody: who proves who it is does not get in by its address alone.
    let is_proven = is_proven(options.rights(), tls);
    let by_rights = |writable: Severity, readable: Severity| {
        if is_writable {
            writable
        } else {
            readable
        }
    };
    let mut add = |severity: Severity, kind: FindingKind| {
        report(Finding::new(severity, kind).at(place));
    };
    if is_late_bracket {
        add(
            by_rights(Severity::High, Severity::Medium),
            FindingKind::BlankBeforeBracket,
        );
    }
    match client {
        Client::Everyone | Client::Own => {}
        Client::Address { is_loose, .. } => {
            if *is_loose {
                add(Severity::Low, FindingKind::HostBits);
            }
            if client.reach() == Reach::Many {
                let is_public = client.is_public();
                let severity = if client.is_vast() {
                    by_rights(Severity::High, Severity::Medium)
                } else if is_public {
                    Severity::Medium
                } else {
                    by_rights(Severity::Medium, Severity::Low)
                };
                let kind = if is_public {
                    FindingKind::NetworkPublic
                } else {
                    FindingKind::NetworkWide
                };
                add(soften(severity, is_proven), kind);
            }
        }
        Client::Name(_) => add(Severity::Low, FindingKind::ClientName),
        Client::Pattern {
            is_open,
            is_address,
            ..
        } => {
            if *is_address {
                add(Severity::Medium, FindingKind::PatternAddress);
            }
            if *is_open {
                let severity = by_rights(Severity::High, Severity::Medium);
                add(soften(severity, is_proven), FindingKind::PatternOpen);
            } else if !*is_address {
                add(soften(Severity::Medium, is_proven), FindingKind::Pattern);
            }
        }
        Client::Netgroup(_) => add(Severity::Low, FindingKind::Netgroup),
        Client::Gss(_) => add(Severity::Medium, FindingKind::GssClient),
        Client::Unclear { may_be_all } => {
            let severity = if *may_be_all && !is_proven {
                by_rights(Severity::High, Severity::Medium)
            } else {
                Severity::Medium
            };
            add(severity, FindingKind::ClientUnclear);
        }
    }
}

/// Judges who becomes root on the device.
fn judge_root(
    options: &Options,
    reach: Reach,
    tls: Tls,
    add: &mut impl FnMut(Severity, FindingKind),
) {
    let by_reach = |is_writable: bool| match (reach, is_writable) {
        (Reach::Own, _) | (Reach::One, false) => Severity::Low,
        (Reach::One, true) | (Reach::Network, false) => Severity::Medium,
        (Reach::Network, true) | (Reach::Many | Reach::All, _) => Severity::High,
    };
    let with_root = || options.rights().filter(|(_, rights)| rights.root);
    if with_root().next().is_some() {
        let is_writable = with_root().any(|(_, rights)| rights.write);
        add(
            soften(by_reach(is_writable), is_proven(with_root(), tls)),
            FindingKind::RootRights,
        );
        if with_root().any(|(_, rights)| !rights.users) {
            add(
                Severity::Medium,
                FindingKind::OptionContradiction(Item::NoRootSquash),
            );
        }
    }
    if options.is_anonymous_user_root() {
        let is_writable = options.rights().any(|(_, rights)| rights.write);
        // Without a user of its own, every request becomes one of root.
        let all_become_root = options
            .rights()
            .any(|(flavour, rights)| !rights.users || flavour == Flavour::None);
        let severity = if all_become_root && reach != Reach::Own {
            Severity::High
        } else {
            soften(by_reach(is_writable), is_proven(options.rights(), tls))
        };
        add(severity, FindingKind::AnonymousRoot(Item::Anonuid));
    }
    if options.is_anonymous_group_root() {
        let severity = if reach <= Reach::One {
            Severity::Low
        } else {
            Severity::Medium
        };
        add(severity, FindingKind::AnonymousRoot(Item::Anongid));
    }
}

/// Judges how clients prove who their users are.
fn judge_identity(
    options: &Options,
    reach: Reach,
    tls: Tls,
    add: &mut impl FnMut(Severity, FindingKind),
) {
    let mut has_stated = false;
    let mut has_none = false;
    let mut has_strong = false;
    let mut has_partial = false;
    // Whether a user that is only stated decides who may change a file.
    let mut matters = false;
    for (flavour, rights) in options.rights() {
        match flavour {
            Flavour::Sys | Flavour::Other => {
                has_stated = true;
                matters |= rights.write && rights.users;
            }
            Flavour::None => {
                has_none = true;
                matters |= rights.write;
            }
            Flavour::Krb5 | Flavour::Krb5i => {
                has_strong = true;
                has_partial = true;
            }
            Flavour::Krb5p => has_strong = true,
        }
    }
    let severity = if matters && reach != Reach::Own {
        Severity::Medium
    } else {
        Severity::Low
    };
    if has_none {
        add(severity, FindingKind::SecNone);
    }
    if has_strong && (has_none || (has_stated && tls != Tls::KnownClient)) {
        add(severity, FindingKind::SecMixed);
    } else if has_stated {
        match tls {
            Tls::NotRequired => add(severity, FindingKind::StatedUser),
            Tls::AnyClient => add(Severity::Low, FindingKind::TlsAnyClient),
            Tls::KnownClient => add(Severity::Info, FindingKind::TlsStatedUser),
        }
    }
    if has_partial && !has_stated && !has_none && tls == Tls::NotRequired {
        add(Severity::Low, FindingKind::SecPartial);
    }
}
