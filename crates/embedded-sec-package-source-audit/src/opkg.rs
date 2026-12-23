//! opkg of OpenWrt and of the Yocto Project.

use crate::address::{judge_login, read, Sources};
use crate::finding::{FindingKind, Place, Report, Severity};
use crate::input::{Files, Format, OpkgVariant};
use crate::names::{resembles, state, State};
use crate::place;
use crate::text::{contains, split_word, trim, unquote, Lines};

/// Options that decide about a check.
const DECISIVE: [&str; 9] = [
    "check_signature",
    "check_pkg_signature",
    "signature_type",
    "gpg_trust_level",
    "gpg_dir",
    "ssl_dont_verify_peer",
    "no_check_certificate",
    "force_checksum",
    "force_signature",
];

/// Other options of the manual. They are not judged.
const OTHER: [&str; 31] = [
    "autoremove",
    "cache_local_files",
    "combine",
    "compress_list_files",
    "connect_timeout_ms",
    "disable_intercepts",
    "download_first",
    "download_only",
    "follow_location",
    "ftp_explicit_ssl",
    // Only in the opkg of OpenWrt.
    "http_timeout",
    "ignore_maintainer",
    "ignore_uid",
    "no_install_recommends",
    "no_proxy",
    "noaction",
    "nodeps",
    "overwrite_no_owner",
    "proxy_user",
    "query-all",
    "query_all",
    "size",
    "ssl_cert",
    "ssl_cert_type",
    "ssl_engine",
    "ssl_key",
    "ssl_key_type",
    "transfer_timeout_ms",
    "verbose_status_file",
    "verbosity",
    "volatile_cache",
];

/// Everything that was said about one switch, in any order. Which of several counts is
/// not documented, so all are kept.
#[derive(Clone, Copy, Default)]
struct Switch {
    on: Option<Place>,
    off: Option<Place>,
    unclear: Option<Place>,
}

impl Switch {
    /// Whether the check may be missing although something was said about it.
    const fn is_doubtful(&self) -> bool {
        self.off.is_some() || self.unclear.is_some()
    }
}

struct Opkg {
    variant: OpkgVariant,
    is_complete: bool,
    list: Switch,
    /// Stays empty unless the variant is that of Yocto.
    package: Switch,
    certificate_off: Option<Place>,
    /// A wrong signature or checksum is accepted, so a signed list protects nothing.
    is_forced: bool,
}

impl Opkg {
    /// Whether signatures of lists or of packages are certainly checked, and count.
    const fn is_checked(&self) -> bool {
        let is_list_checked = self.list.on.is_some() && !self.list.is_doubtful();
        (is_list_checked && !self.is_forced) || self.are_packages_checked()
    }

    const fn are_packages_checked(&self) -> bool {
        self.package.on.is_some() && !self.package.is_doubtful()
    }

    /// Whether lists are not checked, as far as anything is certain.
    const fn is_list_off(&self) -> bool {
        let is_absent = self.list.on.is_none() && self.list.unclear.is_none();
        self.list.off.is_some() || (self.is_complete && is_absent)
    }

    /// Switches a protection on.
    fn protect(&mut self, is_list: bool, value: &[u8], line: u32, report: &mut Report<'_>) {
        let place = report.place(line);
        let switch = if is_list {
            &mut self.list
        } else {
            &mut self.package
        };
        let is_presence_enough = self.variant == OpkgVariant::OpenWrt;
        match value {
            b"1" => switch.on = Some(place),
            b"" if is_presence_enough => switch.on = Some(place),
            _ if is_presence_enough => {
                switch.on = Some(place);
                report.add(line, Severity::Low, FindingKind::SwitchWithValue);
            }
            b"0" => switch.off = Some(place),
            _ => {
                switch.unclear = Some(place);
                // Without a value it is the usual form of OpenWrt.
                let severity = if value.is_empty() {
                    Severity::Medium
                } else {
                    Severity::High
                };
                report.add(line, severity, FindingKind::ValueUnclear);
            }
        }
    }

    /// Whether an option that lowers a protection has to be taken as on. `severity` is how
    /// serious that is.
    fn is_on(
        &self,
        value: &[u8],
        severity: Severity,
        line: u32,
        report: &mut Report<'_>,
    ) -> bool {
        if value != b"0" {
            return true;
        }
        if self.variant == OpkgVariant::Yocto {
            return false;
        }
        // It is on in OpenWrt, although it looks as if it were off.
        let severity = severity.min(Severity::Medium);
        report.add(line, severity, FindingKind::SwitchWithValue);
        true
    }

    fn option(&mut self, name: &[u8], value: &[u8], line: u32, report: &mut Report<'_>) {
        match name {
            b"check_signature" => self.protect(true, value, line, report),
            b"check_pkg_signature" if self.variant == OpkgVariant::Yocto => {
                self.protect(false, value, line, report);
            }
            b"check_pkg_signature" => {
                report.add(line, Severity::Low, FindingKind::OptionUnknown);
            }
            b"signature_type" => match value {
                b"gpg" | b"gpg-asc" => {}
                b"usign" if self.variant != OpkgVariant::Yocto => {}
                b"openssl" => report.add(line, Severity::Medium, FindingKind::SignatureType),
                _ => report.add(line, Severity::Medium, FindingKind::ValueUnclear),
            },
            b"gpg_trust_level" => match value {
                b"TrustOnly" => {}
                b"TrustAny" => report.add(line, Severity::Low, FindingKind::AnyTrustLevel),
                _ => report.add(line, Severity::Medium, FindingKind::ValueUnclear),
            },
            // OpenWrt added these two as arguments. The manual of Yocto has neither.
            b"no_check_certificate" | b"force_signature" | b"force-signature"
                if self.variant == OpkgVariant::Yocto =>
            {
                report.add(line, Severity::Low, FindingKind::OptionUnknown);
            }
            b"ssl_dont_verify_peer" | b"no_check_certificate" => {
                if self.is_on(value, Severity::Medium, line, report) {
                    self.certificate_off = Some(report.place(line));
                }
            }
            // The manual writes this one with a hyphen.
            b"force_checksum" | b"force-checksum" => {
                if self.is_on(value, Severity::High, line, report) {
                    self.is_forced = true;
                    report.add(line, Severity::High, FindingKind::ChecksumIgnored);
                }
            }
            b"force_signature" | b"force-signature" => {
                if self.is_on(value, Severity::High, line, report) {
                    self.is_forced = true;
                    report.add(line, Severity::High, FindingKind::InsecureAllowed);
                }
            }
            b"force_downgrade" | b"force_overwrite" => {
                if self.is_on(value, Severity::Low, line, report) {
                    report.add(line, Severity::Low, FindingKind::ForceOption);
                }
            }
            b"force_depends" | b"force_maintainer" | b"force_postinstall" | b"force_reinstall"
            | b"force_space" => {
                if self.is_on(value, Severity::Info, line, report) {
                    report.add(line, Severity::Info, FindingKind::ForceOption);
                }
            }
            b"http_proxy" | b"https_proxy" | b"ftp_proxy" => judge_login(value, line, report),
            b"http_auth" | b"proxy_passwd" | b"ssl_key_passwd" => {
                if !value.is_empty() {
                    report.add(line, Severity::Medium, FindingKind::Credentials);
                }
            }
            // Keys and programs.
            b"gpg_dir" | b"info_dir" | b"intercepts_dir" | b"signature_ca_file"
            | b"signature_ca_path" => place::judge(value, line, Severity::High, report),
            b"ssl_ca_file" | b"ssl_ca_path" => {
                place::judge(value, line, Severity::Medium, report);
            }
            // `/tmp` is usual for these on small devices.
            b"lists_dir" | b"cache_dir" | b"tmp_dir" | b"status_file" | b"lock_file"
            | b"offline_root" | b"overlay_root" => {
                place::judge(value, line, Severity::Low, report);
            }
            _ if OTHER.iter().any(|other| other.as_bytes() == name) => {}
            // OpenWrt can take another script for the check. What was read does not name
            // the option.
            _ if contains(name, b"verif") && !resembles(name, DECISIVE) => {
                report.add(line, Severity::Medium, FindingKind::VerifierChanged);
                place::judge(value, line, Severity::High, report);
            }
            _ => judge_unknown(name, line, report),
        }
    }

    /// `option NAME VALUE`. The manual shows no quotation marks around names, so with them
    /// an option counts only if it lowers a protection.
    fn named(&mut self, name: &[u8], value: &[u8], line: u32, report: &mut Report<'_>) {
        let plain = unquote(name);
        let is_protection = matches!(plain, b"check_signature" | b"check_pkg_signature");
        if is_protection && plain.len() != name.len() {
            report.add(line, Severity::Medium, FindingKind::OptionMisspelt);
        } else {
            self.option(plain, value, line, report);
        }
    }

    /// Reads a file. With `sources`, only sources are judged, else only options.
    fn read(&mut self, text: &[u8], sources: &mut Option<&mut Sources>, report: &mut Report<'_>) {
        for line in Lines::new(text) {
            let content = trim(line.bytes);
            if content.is_empty() || content.starts_with(b"#") {
                continue;
            }
            let (kind, rest) = split_word(content);
            let (name, value) = split_word(rest);
            let number = line.number;
            let is_source = matches!(
                kind,
                b"src" | b"src/gz" | b"src/trusted" | b"src/gz/trusted" | b"dist" | b"dist/gz"
            );
            if let Some(sources) = sources {
                if is_source {
                    let is_trusted = kind.ends_with(b"/trusted");
                    self.source(value, is_trusted, number, sources, report);
                }
                continue;
            }
            match kind {
                _ if is_source => {}
                b"option" if !name.is_empty() => {
                    self.named(name, unquote(value), number, report);
                }
                // The older form of `option lists_dir`, and places for packages.
                b"dest" | b"lists_dir" if !value.is_empty() => {
                    place::judge(unquote(value), number, Severity::Low, report);
                }
                b"arch" if !name.is_empty() => {}
                _ if resembles(kind, DECISIVE) => {
                    report.add(number, Severity::Medium, FindingKind::OptionMisspelt);
                }
                _ => report.add(number, Severity::Medium, FindingKind::LineBroken),
            }
        }
    }

    /// `value` is what follows the name of the source.
    fn source(
        &self,
        value: &[u8],
        mut is_trusted: bool,
        line: u32,
        sources: &mut Sources,
        report: &mut Report<'_>,
    ) {
        let (address, options) = split_word(value);
        let Some(address) = read(unquote(address), line, report) else {
            return;
        };
        for word in options
            .split(|byte| b"[], \t".contains(byte))
            .filter(|word| !word.is_empty())
        {
            let value = word.strip_prefix(b"trusted=");
            match value.map(|value| state(value, true)) {
                Some(State::Weak) => is_trusted = true,
                Some(State::Safe) => {}
                Some(State::Unclear) => {
                    report.add(line, Severity::Medium, FindingKind::ValueUnclear);
                }
                None => judge_unknown(word, line, report),
            }
        }
        let exposure = address.exposure();
        sources.note(exposure, is_trusted && address.is_tls());
        if is_trusted {
            let severity = if self.are_packages_checked() {
                exposure.min(Severity::Medium)
            } else if self.is_list_off() {
                // The cause is reported for all sources together.
                exposure.min(Severity::Low)
            } else {
                exposure
            };
            report.add(line, severity, FindingKind::SourceTrusted);
        }
        address.judge_way(line, report);
        sources.compare(address.hash(), is_trusted, line, report);
    }

    fn finish(&self, sources: &Sources, report: &mut Report<'_>) {
        let high = sources.limit(Severity::High, self.is_complete);
        if let Some(place) = self.certificate_off {
            let severity = if self.is_checked() && !sources.has_unchecked_tls() {
                Severity::Low
            } else {
                high
            };
            report.add_at(place, severity, FindingKind::CertificateNotChecked, None);
        }
        let (place, related) = match (self.list.off, self.list.on) {
            (Some(off), on) => (off, on),
            (None, None) if self.list.unclear.is_none() => (Place::EVERYWHERE, None),
            // On, or the value was reported where it stands.
            (None, _) => return,
        };
        let (severity, kind) = if self.are_packages_checked() {
            let severity = if self.is_list_off() {
                Severity::Medium
            } else {
                Severity::Low
            };
            (severity.min(high), FindingKind::ListNotChecked)
        } else if self.is_list_off() {
            (high, FindingKind::NoSignatureCheck)
        } else {
            (high.min(Severity::Medium), FindingKind::SignatureCheckNotSeen)
        };
        report.add_at(place, severity, kind, related);
    }
}

fn judge_unknown(name: &[u8], line: u32, report: &mut Report<'_>) {
    if resembles(name, DECISIVE) || resembles(name, ["trusted=yes"]) {
        report.add(line, Severity::Medium, FindingKind::OptionMisspelt);
    } else {
        report.add(line, Severity::Low, FindingKind::OptionUnknown);
    }
}

pub(crate) fn judge(
    files: &Files<'_, '_>,
    variant: OpkgVariant,
    is_complete: bool,
    report: &mut Report<'_>,
) {
    let mut opkg = Opkg {
        variant,
        is_complete,
        list: Switch::default(),
        package: Switch::default(),
        certificate_off: None,
        is_forced: false,
    };
    for (index, text) in files.sorted(Format::OpkgConf) {
        report.open(index);
        opkg.read(text, &mut None, report);
    }
    // How serious a trusted source is depends on all options.
    let mut sources = Sources::new();
    for (index, text) in files.sorted(Format::OpkgConf) {
        report.open(index);
        opkg.read(text, &mut Some(&mut sources), report);
    }
    opkg.finish(&sources, report);
    sources.finish(is_complete, report);
}
