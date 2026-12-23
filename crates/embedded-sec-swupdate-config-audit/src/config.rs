//! Findings about `swupdate.cfg`.

use crate::address::{protection, Protection};
use crate::finding::{Finding, FindingKind, Report, Severity};
use crate::path::{place, place_of_command, Place};
use crate::reader::{Event, Kind, Reader, Shape, Value, MAX_DEPTH};
use crate::setting::{self, Form, Section, Setting};
use crate::setup::{Setup, Signatures, SwupdateVersion};
use crate::text::{self, Text};
use crate::values::{invalid, is_too_new, Held, Settings, Tally};

/// Three advisories about signatures made with certificates were repaired here.
const CMS_REPAIRED: SwupdateVersion = SwupdateVersion::new(2026, 5, 2);
/// GHSA-p837-xh6v-hmff names this version as the first one with the error.
const ANY_CERTIFICATE_SINCE: SwupdateVersion = SwupdateVersion::new(2023, 12, 0);
/// The web server checks where a request comes from since this version.
const ORIGIN_CHECKED: SwupdateVersion = SwupdateVersion::new(2026, 12, 0);

pub(crate) fn audit(text: &[u8], setup: Setup, report: &mut Report<'_>) {
    setup.audit(report);
    let Some(text) = text::inspect(text, report) else {
        return;
    };
    let mut reader = Reader::new(text, Kind::Config);
    let mut config = Config::new(setup);
    while let Some((event, line)) = reader.next(report) {
        config.read(event, line, report);
    }
    config.finish(report);
}

/// What the group or list is that is open.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Top,
    /// A group with settings. They do not stand inside of each other.
    Section(Section),
    UpdateTypes,
    Processes,
    /// Names and values are free here, or not known.
    Free,
}

/// The lowest version that a group sets.
#[derive(Clone, Copy)]
enum Limit {
    Missing,
    /// All versions satisfy it.
    Zero(u32),
    Set,
    /// There is a finding about the value.
    Unclear,
}

struct Config<'a> {
    setup: Setup,
    nodes: [Node; MAX_DEPTH + 1],
    depth: usize,
    /// The settings of the section that is open.
    settings: Settings<'a>,
    section_line: u32,
    /// Settings of the web server that start with `ssl`.
    web_tls: Tally,
    has_globals: bool,
    limit: Limit,
    /// `userid` of `globals` is there and is not `0`.
    has_user: bool,
    is_type_required: bool,
    types: Tally,
    /// Entries of `update-types` without a lowest version of their own.
    types_without_limit: Tally,
    /// Those of them that set `0`.
    types_with_zero: Tally,
    root_sections: Tally,
    placeholders: Tally,
}

impl<'a> Config<'a> {
    fn new(setup: Setup) -> Self {
        Self {
            setup,
            nodes: [Node::Top; MAX_DEPTH + 1],
            depth: 0,
            settings: Settings::EMPTY,
            section_line: 0,
            web_tls: Tally::NONE,
            has_globals: false,
            limit: Limit::Missing,
            has_user: false,
            is_type_required: false,
            types: Tally::NONE,
            types_without_limit: Tally::NONE,
            types_with_zero: Tally::NONE,
            root_sections: Tally::NONE,
            placeholders: Tally::NONE,
        }
    }

    fn read(&mut self, event: Event<'a>, line: u32, report: &mut Report<'_>) {
        let node = self.nodes[self.depth.min(MAX_DEPTH)];
        match event {
            Event::Open(name, shape) => {
                let inner = self.open(node, name, shape, line, report);
                if matches!(inner, Node::Section(_)) {
                    self.settings = Settings::EMPTY;
                    self.section_line = line;
                    self.web_tls = Tally::NONE;
                }
                self.depth = self.depth.saturating_add(1).min(MAX_DEPTH);
                self.nodes[self.depth.min(MAX_DEPTH)] = inner;
            }
            Event::Close => {
                self.depth = self.depth.saturating_sub(1);
                if let Node::Section(section) = node {
                    self.judge(section, report);
                }
            }
            Event::Scalar(name, value) => {
                if matches!(value, Value::Text(text) if text.is_placeholder()) {
                    self.placeholders.add(line);
                }
                self.scalar(node, name, value, line, report);
            }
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
            (Node::Top, Some(name)) => {
                if let Some(node) = self.section(name, shape, line, report) {
                    return node;
                }
            }
            (Node::Section(section), Some(name)) => {
                match setting::find(name, section) {
                    Some(entry) if entry.form == Form::Block => {}
                    Some(entry) => {
                        report(invalid(entry.setting, line));
                        self.settings.put(entry.setting, Held::Invalid, line);
                    }
                    None => self.unknown_name(name, section, line, report),
                }
                return Node::Free;
            }
            (Node::UpdateTypes, None) if shape == Shape::Group => {
                return Node::Section(Section::UpdateType);
            }
            (Node::Free | Node::Processes, _) => return node,
            _ => {}
        }
        let kind = FindingKind::SectionUnknown;
        report(Finding::new(Severity::Medium, kind, line));
        Node::Free
    }

    /// A section that this crate knows, if it has the right shape.
    fn section(
        &mut self,
        name: Text<'_>,
        shape: Shape,
        line: u32,
        report: &mut Report<'_>,
    ) -> Option<Node> {
        if name.is_one_of(&["identify", "logcolors", "versions"]) {
            return Some(Node::Free);
        }
        if let Some(entry) = setting::find(name, Section::Top) {
            if is_too_new(entry, line, self.setup, report) {
                return Some(Node::Free);
            }
            if entry.setting == Setting::Processes {
                let kind = FindingKind::Processes;
                report(Finding::new(Severity::Info, kind, line));
                return Some(Node::Processes);
            }
            return (shape == Shape::List).then_some(Node::UpdateTypes);
        }
        let section = [
            ("globals", Section::Globals),
            ("suricatta", Section::Suricatta),
            ("gservice", Section::General),
            ("thingsboard", Section::Thingsboard),
            ("download", Section::Download),
            ("delta", Section::Delta),
            ("webserver", Section::Webserver),
        ]
        .into_iter()
        .find(|(known, _)| name.is(known));
        section
            .filter(|_| shape == Shape::Group)
            .map(|(_, section)| Node::Section(section))
    }

    fn unknown_name(
        &mut self,
        name: Text<'_>,
        section: Section,
        line: u32,
        report: &mut Report<'_>,
    ) {
        if section == Section::Webserver && name.starts_with("ssl") {
            self.web_tls.add(line);
        } else {
            let kind = FindingKind::NameUnknown;
            report(Finding::new(Severity::Medium, kind, line));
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
        match (node, name) {
            (Node::Section(section), Some(name)) => match find_setting(name, section) {
                Some(entry) => self
                    .settings
                    .add(entry, value, line, self.setup, report),
                None => self.unknown_name(name, section, line, report),
            },
            (Node::Processes, _) => {
                if let Value::Text(text) = value {
                    if place_of_command(text) == Place::Temporary {
                        let kind = FindingKind::PathTemporary(Setting::Processes);
                        report(Finding::new(Severity::High, kind, line));
                    }
                }
            }
            (Node::Free, _) => {}
            // A setting outside of a section, or a value where a group belongs.
            _ => {
                let kind = FindingKind::NameUnknown;
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    /// Judges the section that ends.
    fn judge(&mut self, section: Section, report: &mut Report<'_>) {
        match section {
            Section::Globals => self.judge_globals(report),
            Section::UpdateType => self.judge_update_type(report),
            Section::Webserver => self.judge_web_server(report),
            _ => self.judge_connection(report),
        }
        if matches!(
            section,
            Section::Suricatta | Section::Download | Section::Webserver
        ) {
            // `0` is the number of root.
            let is_root = matches!(
                self.settings.get(Setting::Userid),
                None | Some((Held::Number(0), _))
            );
            if is_root {
                self.root_sections.add(self.section_line);
            }
        }
        let is_detailed = matches!(
            self.settings.get(Setting::Loglevel),
            Some((Held::Number(level), _)) if level >= 5
        );
        if is_detailed {
            let line = self.settings.line(Setting::Loglevel);
            report(Finding::new(Severity::Low, FindingKind::TraceLog, line));
        }
    }

    fn judge_globals(&mut self, report: &mut Report<'_>) {
        self.has_globals = true;
        self.limit = self.lowest_version();
        self.is_type_required = self.settings.is_flag(Setting::UpdateTypeRequired, true);
        self.has_user = matches!(
            self.settings.get(Setting::Userid),
            Some((Held::Number(number), _)) if number != 0
        );
        self.judge_keys(report);
        for setting in [Setting::AesKeyFile, Setting::DecryptionKey] {
            if self.settings.has(setting) {
                let kind = FindingKind::DecryptionKey(setting);
                report(Finding::new(Severity::Info, kind, self.settings.line(setting)));
            }
        }
        for (setting, is_fixed) in [
            (Setting::PublicKeyFile, true),
            (Setting::CaPath, true),
            (Setting::GpgHomeDir, true),
            (Setting::CrlPath, false),
            (Setting::AesKeyFile, false),
            (Setting::DecryptionKey, false),
        ] {
            self.judge_path(setting, is_fixed, Severity::High, report);
        }
        for setting in [Setting::FwenvConfigLocation, Setting::NamespaceVars] {
            self.judge_path(setting, false, Severity::Medium, report);
        }
        self.judge_commands(&[Setting::Preupdatecmd, Setting::Postupdatecmd], report);
        if let Some((name, line)) = self.settings.text(Setting::Bootloader) {
            if name.is("none") {
                let kind = FindingKind::BootloaderNone;
                report(Finding::new(Severity::Medium, kind, line));
            } else if !name.is_one_of(&["uboot", "grub", "ebg", "cboot"]) {
                let kind = FindingKind::ValueUnknown(Setting::Bootloader);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    /// What the check of signatures needs.
    fn judge_keys(&self, report: &mut Report<'_>) {
        let has_key = self.settings.has(Setting::PublicKeyFile);
        let is_for_gpg =
            self.settings.has(Setting::GpgHomeDir) || self.settings.has(Setting::GpgmeProtocol);
        let needed: &[Setting] = match self.setup.signatures() {
            Signatures::NotRequired => {
                let used = [Setting::PublicKeyFile, Setting::GpgHomeDir]
                    .into_iter()
                    .find(|setting| self.settings.has(*setting));
                if let Some(setting) = used {
                    let kind = FindingKind::KeyUnused(setting);
                    report(Finding::new(Severity::Medium, kind, self.settings.line(setting)));
                }
                return;
            }
            Signatures::Rsa | Signatures::Cms => &[Setting::PublicKeyFile],
            Signatures::Gpg => &[Setting::GpgHomeDir, Setting::GpgmeProtocol],
            _ if has_key || is_for_gpg => &[],
            _ => &[Setting::PublicKeyFile],
        };
        for setting in needed {
            if !self.settings.has(*setting) {
                let kind = FindingKind::SettingMissing(*setting);
                report(Finding::new(Severity::High, kind, 0));
            }
        }
        let (may_be_cms, may_be_gpg) = match self.setup.signatures() {
            Signatures::Rsa => (false, false),
            Signatures::Cms => (true, false),
            Signatures::Gpg => (false, true),
            _ => (has_key || !is_for_gpg, is_for_gpg),
        };
        if matches!(self.setup.signatures(), Signatures::Rsa | Signatures::Gpg) {
            self.judge_unused(report);
        }
        if may_be_gpg {
            self.judge_gpg(report);
        }
        if may_be_cms {
            self.judge_certificates(report);
        }
    }

    /// Settings that look like a protection, but are only for CMS.
    fn judge_unused(&self, report: &mut Report<'_>) {
        for setting in [
            Setting::CertPurpose,
            Setting::ForcedSignerName,
            Setting::CrlPath,
            Setting::CrlCheckAll,
        ] {
            if self.settings.has(setting) {
                let kind = FindingKind::SettingUnused(setting);
                let line = self.settings.line(setting);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
    }

    fn judge_gpg(&self, report: &mut Report<'_>) {
        let Some((protocol, line)) = self.settings.text(Setting::GpgmeProtocol) else {
            return;
        };
        if protocol.is("cms") {
            let is_affected = self.setup.may_be_older(CMS_REPAIRED)
                && !self.setup.is_older(ANY_CERTIFICATE_SINCE);
            if is_affected {
                let kind = FindingKind::AnyCertificateAccepted;
                report(Finding::new(Severity::High, kind, line));
            }
        } else if !protocol.is("openpgp") {
            let kind = FindingKind::ValueUnknown(Setting::GpgmeProtocol);
            report(Finding::new(Severity::Medium, kind, line));
        }
    }

    fn judge_certificates(&self, report: &mut Report<'_>) {
        let purpose = self.settings.text(Setting::CertPurpose);
        let is_other_purpose = purpose.is_some_and(|(purpose, _)| !purpose.is("emailProtection"));
        if let Some((name, line)) = purpose {
            if is_other_purpose && !name.is("codeSigning") {
                let kind = FindingKind::ValueUnknown(Setting::CertPurpose);
                report(Finding::new(Severity::Medium, kind, line));
            }
        }
        if self.settings.has(Setting::ForcedSignerName) {
            if self.setup.may_be_older(CMS_REPAIRED) {
                let line = self.settings.line(Setting::ForcedSignerName);
                let kind = FindingKind::SignerNameBypass;
                // One of the two errors needs no valid signature.
                report(Finding::new(Severity::High, kind, line));
            }
        } else if !is_other_purpose {
            let kind = FindingKind::SignersNotLimited;
            report(Finding::new(Severity::Low, kind, 0));
        }
        if !self.settings.has(Setting::CrlPath) {
            let kind = FindingKind::NoRevocationCheck;
            report(Finding::new(Severity::Medium, kind, 0));
            return;
        }
        let line = self.settings.line(Setting::CrlPath);
        let kind = FindingKind::RevocationListNeeded;
        report(Finding::new(Severity::Info, kind, line));
        if !self.settings.is_flag(Setting::CrlCheckAll, true) {
            let kind = FindingKind::RevocationPartial;
            report(Finding::new(Severity::Low, kind, line));
        }
    }

    fn lowest_version(&self) -> Limit {
        match self.settings.get(Setting::NoDowngrading) {
            None => Limit::Missing,
            Some((Held::Release { is_zero: true }, line)) => Limit::Zero(line),
            Some((Held::Release { is_zero: false }, _)) => Limit::Set,
            Some(_) => Limit::Unclear,
        }
    }

    fn judge_update_type(&mut self, report: &mut Report<'_>) {
        self.types.add(self.section_line);
        match self.lowest_version() {
            Limit::Missing => self.types_without_limit.add(self.section_line),
            Limit::Zero(line) => {
                self.types_without_limit.add(line);
                self.types_with_zero.add(line);
            }
            Limit::Set | Limit::Unclear => {}
        }
        self.judge_commands(&[Setting::Preupdatecmd, Setting::Postupdatecmd], report);
    }

    /// Sections with a connection to a server.
    fn judge_connection(&self, report: &mut Report<'_>) {
        // A signature protects the image, but not tokens and messages.
        let severity = self.setup.severity(Severity::High, Severity::Medium);
        for setting in [Setting::Url, Setting::Logurl] {
            let Some((url, line)) = self.settings.text(setting) else {
                continue;
            };
            match protection(url) {
                Protection::Tls | Protection::Loopback => {}
                Protection::None => {
                    let kind = FindingKind::PlainHttp(setting);
                    report(Finding::new(severity, kind, line));
                }
                Protection::Unknown => {
                    let kind = FindingKind::ValueUnknown(setting);
                    report(Finding::new(Severity::Medium, kind, line));
                }
            }
        }
        if self.settings.is_flag(Setting::Nocheckcert, true) {
            let line = self.settings.line(Setting::Nocheckcert);
            let kind = FindingKind::CertificateNotChecked;
            report(Finding::new(severity, kind, line));
        }
        let key = self.settings.line(Setting::Sslkey);
        let certificate = self.settings.line(Setting::Sslcert);
        if (key == 0) != (certificate == 0) {
            let kind = FindingKind::ClientCertificateIncomplete;
            report(Finding::new(Severity::Low, kind, key.max(certificate)));
        }
        self.judge_path(Setting::Cafile, true, Severity::High, report);
        for setting in [Setting::Sslkey, Setting::Sslcert, Setting::PrivateKey] {
            self.judge_path(setting, false, Severity::High, report);
        }
        for setting in [
            Setting::Targettoken,
            Setting::TenantToken,
            Setting::ApiKey,
            Setting::Authentication,
            Setting::Sslkeypassword,
        ] {
            if let Some((_, line)) = self.settings.text(setting) {
                let kind = FindingKind::SecretInText(setting);
                report(Finding::new(Severity::Low, kind, line));
            }
        }
        if self.settings.has(Setting::Gatewaytoken) {
            let line = self.settings.line(Setting::Gatewaytoken);
            report(Finding::new(Severity::Medium, FindingKind::SharedToken, line));
        }
        if let Some((ciphers, line)) = self.settings.text(Setting::Ciphers) {
            let (severity, kind) = if has_weak_cipher(ciphers) {
                (Severity::Medium, FindingKind::CiphersWeak)
            } else {
                (Severity::Info, FindingKind::CiphersSet)
            };
            report(Finding::new(severity, kind, line));
        }
        self.judge_commands(&[Setting::IdentityScript, Setting::InventoryScript], report);
    }

    fn judge_web_server(&self, report: &mut Report<'_>) {
        let severity = self.setup.severity(Severity::High, Severity::Medium);
        let file = self.settings.line(Setting::GlobalAuthFile);
        let domain = self.settings.line(Setting::AuthDomain);
        if file == 0 && domain == 0 {
            let kind = FindingKind::WebNoAuthentication;
            report(Finding::new(severity, kind, self.section_line));
        } else if file == 0 || domain == 0 {
            // Judged like no password at all, since it is not known what happens.
            let kind = FindingKind::WebAuthenticationIncomplete;
            report(Finding::new(severity, kind, file.max(domain)));
        }
        let severity = self.setup.severity(Severity::Medium, Severity::Low);
        if self.web_tls.count == 0 {
            report(Finding::new(severity, FindingKind::WebNoTls, self.section_line));
        }
        self.web_tls.report(severity, FindingKind::WebTlsUnchecked, report);
        let origin = self.settings.text(Setting::AllowedOrigin);
        let is_any = origin.is_some_and(|(origin, _)| origin.is("*"));
        if is_any || self.setup.may_be_older(ORIGIN_CHECKED) {
            let line = origin.map_or(self.section_line, |(_, line)| line);
            report(Finding::new(Severity::Medium, FindingKind::WebAnyOrigin, line));
        }
        let timeout = self.settings.get(Setting::Timeout);
        if matches!(timeout, None | Some((Held::Number(0), _))) {
            let line = timeout.map_or(self.section_line, |(_, line)| line);
            report(Finding::new(Severity::Low, FindingKind::WebNoTimeout, line));
        }
        self.judge_path(Setting::GlobalAuthFile, false, Severity::High, report);
        self.judge_path(Setting::DocumentRoot, false, Severity::Medium, report);
    }

    /// `is_fixed`: the file belongs to the installed system.
    fn judge_path(
        &self,
        setting: Setting,
        is_fixed: bool,
        severity: Severity,
        report: &mut Report<'_>,
    ) {
        if let Some((path, line)) = self.settings.text(setting) {
            report_place(place(path), setting, is_fixed, severity, line, report);
        }
    }

    fn judge_commands(&self, settings: &[Setting], report: &mut Report<'_>) {
        for setting in settings {
            if let Some((command, line)) = self.settings.text(*setting) {
                let kind = FindingKind::Command(*setting);
                report(Finding::new(Severity::Info, kind, line));
                let place = place_of_command(command);
                report_place(place, *setting, true, Severity::High, line, report);
            }
        }
    }

    /// Findings that need the whole text.
    fn finish(&mut self, report: &mut Report<'_>) {
        if !self.has_globals {
            self.settings = Settings::EMPTY;
            self.judge_globals(report);
        }
        let is_covered_by_types =
            self.is_type_required && self.types.count > 0 && self.types_without_limit.count == 0;
        let kind = FindingKind::OlderImages;
        match self.limit {
            Limit::Set | Limit::Unclear => {
                self.types_with_zero.report(Severity::Medium, kind, report);
            }
            Limit::Missing | Limit::Zero(_) if is_covered_by_types => {}
            Limit::Missing => report(Finding::new(Severity::Medium, kind, 0)),
            Limit::Zero(line) => report(Finding::new(Severity::Medium, kind, line)),
        }
        if self.types.count > 0 && !self.is_type_required {
            let kind = FindingKind::UpdateTypeOptional;
            report(Finding::new(Severity::Low, kind, self.types.line));
        }
        if !self.has_user {
            let kind = FindingKind::RunsAsRoot;
            self.root_sections.report(Severity::Medium, kind, report);
        }
        let kind = FindingKind::Placeholder;
        self.placeholders.report(Severity::Medium, kind, report);
    }
}

/// A setting with another name that the documentation also uses.
fn find_setting(name: Text<'_>, section: Section) -> Option<&'static setting::Entry> {
    if section == Section::Webserver && name.is("document_root") {
        return setting::find(Text::new(b"document-root", text::Style::Bare), section);
    }
    setting::find(name, section)
}

fn report_place(
    place: Place,
    setting: Setting,
    is_fixed: bool,
    severity: Severity,
    line: u32,
    report: &mut Report<'_>,
) {
    let (severity, kind) = match place {
        Place::Temporary => (severity, FindingKind::PathTemporary(setting)),
        Place::Unclear => (Severity::Low, FindingKind::PathUnclear(setting)),
        Place::Other if is_fixed => (Severity::Low, FindingKind::PathUnusual(setting)),
        Place::Relative | Place::System | Place::Other => return,
    };
    report(Finding::new(severity, kind, line));
}

/// Looks for names of weak ciphers in a list for OpenSSL. Entries that start with
/// `!` or `-` remove ciphers.
fn has_weak_cipher(list: Text<'_>) -> bool {
    const WEAK: [&[u8]; 9] = [
        b"NULL", b"EXP", b"RC4", b"DES", b"MD5", b"ADH", b"AECDH", b"LOW", b"SECLEVEL=0",
    ];
    // The end of what was read, long enough for the longest name.
    let mut last = [0u8; 10];
    let mut is_start = true;
    let mut is_removed = false;
    for byte in list.bytes() {
        if matches!(byte, b':' | b',' | b';' | b' ') {
            last = [0; 10];
            is_start = true;
            continue;
        }
        if is_start {
            is_removed = matches!(byte, b'!' | b'-');
            is_start = false;
        }
        last.rotate_left(1);
        if let Some(end) = last.last_mut() {
            *end = byte.to_ascii_uppercase();
        }
        if !is_removed && WEAK.iter().any(|name| last.ends_with(name)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_ciphers() {
        for (list, expected) in [
            ("ECDHE-RSA-AES256-GCM-SHA384", false),
            ("ECDHE+AESGCM:!aNULL:!MD5:-RC4", false),
            ("HIGH:!aNULL:RC4-SHA", true),
            ("DES-CBC3-SHA", true),
            ("AES128-SHA,rc4-md5", true),
            ("eNULL", true),
            ("DEFAULT@SECLEVEL=0", true),
            ("DEFAULT@SECLEVEL=2", false),
            ("!RC4 NULL-SHA256", true),
            ("!MD5;RC4-SHA", true),
            ("R:C4", false),
            ("", false),
        ] {
            let text = Text::new(list.as_bytes(), text::Style::Bare);
            assert_eq!(has_weak_cipher(text), expected, "{list}");
        }
    }
}
