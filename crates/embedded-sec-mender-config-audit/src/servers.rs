//! The connection to the servers: addresses, certificates, tokens. Both programs
//! have these settings, `mender-connect` only up to 1.x.

use crate::address;
use crate::context::{Dialect, Program};
use crate::document::Value;
use crate::finding::{Finding, FindingKind, Place, Severity, Tally};
use crate::json::{Event, List, Scalar};
use crate::key::{self, Key};
use crate::path::{self, Purpose};
use crate::settings::{finding_with, Settings};
use crate::text::Text;

/// An entry of `Servers`.
struct Entry<'a> {
    line: u32,
    url: Option<(Text<'a>, u32)>,
    token: Option<(Text<'a>, u32)>,
}

/// Several servers without TLS are one finding.
struct Tallies {
    missing: Tally,
    plain: Tally,
    unusable: Tally,
    on_device: Tally,
    token: Tally,
    unclear_token: Tally,
}

pub(crate) fn audit(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let is_client = settings.context.program == Program::Client;
    let mut tallies = Tallies {
        missing: Tally::EMPTY,
        plain: Tally::EMPTY,
        unusable: Tally::EMPTY,
        on_device: Tally::EMPTY,
        token: Tally::EMPTY,
        unclear_token: Tally::EMPTY,
    };
    if let Some((token, place)) = settings.filled_text(Key::TenantToken) {
        tallies.add_token(token, place);
    }

    let is_any_pair = settings.dialect() != Dialect::Cpp;
    let conflict = settings.conflict(Key::ServerUrl, Key::Servers, is_any_pair);
    if let Some((url, list)) = conflict {
        let kind = FindingKind::ServersConflict;
        report(finding_with(Severity::High, kind, url, list));
    }
    let list = settings.list(Key::Servers);
    // Without a conflict, a list in the main file replaces the single address.
    let url = settings
        .text(Key::ServerUrl)
        .filter(|_| conflict.is_some() || list.is_none());
    if let Some((url, place)) = url {
        tallies.add_url(url, Key::ServerUrl, place, settings, report);
    }
    match list {
        Some((Value::List(list), list_place)) => {
            let mut has_entry = false;
            for_each_entry(list, settings, &mut |entry| {
                has_entry = true;
                let place = |line| Place { line, ..list_place };
                match entry.url {
                    Some((url, line)) => {
                        let key = Key::ServersServerUrl;
                        tallies.add_url(url, key, place(line), settings, report);
                    }
                    None => tallies.missing.add(place(entry.line)),
                }
                if let Some((token, line)) = entry.token.filter(|(token, _)| !token.is_empty()) {
                    tallies.add_token(token, place(line));
                }
            });
            if !has_entry && url.is_none() && settings.is_undamaged(list_place) {
                tallies.missing.add(list_place);
            }
        }
        Some((_, place)) if url.is_none() && settings.is_undamaged(place) => {
            tallies.missing.add(place);
        }
        None if url.is_none() && settings.is_complete() => tallies.missing.add(Place::NOWHERE),
        _ => {}
    }

    tallies
        .plain
        .report(Severity::High, FindingKind::PlainHttp, report);
    if is_client {
        tallies
            .unusable
            .report(Severity::High, FindingKind::AddressUnusable, report);
        // `mender-connect` can get the address from the update client.
        tallies
            .missing
            .report(Severity::Medium, FindingKind::ServerMissing, report);
    }
    tallies
        .on_device
        .report(Severity::Info, FindingKind::AddressOnDevice, report);
    certificate(settings, report);
    tallies
        .unclear_token
        .report(Severity::Low, FindingKind::TokenUnclear, report);
    tallies
        .token
        .report(Severity::Info, FindingKind::TenantToken, report);
}

/// `SkipVerify` and `ServerCertificate`.
fn certificate(settings: &Settings<'_>, report: &mut dyn FnMut(Finding)) {
    let is_checked = match settings.flag(Key::SkipVerify) {
        Some((true, place)) => {
            let kind = FindingKind::CertNotChecked;
            report(Finding::new(Severity::High, kind, place));
            false
        }
        _ => true,
    };
    let key = Key::ServerCertificate;
    if let Some((path, place)) = settings.filled_text(key) {
        path::check(key, path, Purpose::Trust, place, report);
        if path.ends_with_ignoring_case("/demo.crt") {
            let kind = FindingKind::ExampleValue(key);
            report(Finding::new(Severity::Medium, kind, place));
        }
        if is_checked {
            let kind = FindingKind::ServerCertAdded;
            report(Finding::new(Severity::Info, kind, place));
        }
    }
}

impl Tallies {
    fn add_token(&mut self, token: Text<'_>, place: Place) {
        self.token.add(place);
        if !token.is_token() {
            self.unclear_token.add(place);
        }
    }

    fn add_url(
        &mut self,
        url: Text<'_>,
        key: Key,
        place: Place,
        settings: &Settings<'_>,
        report: &mut dyn FnMut(Finding),
    ) {
        if url.is_empty() {
            self.missing.add(place);
            return;
        }
        let address = address::read(url, settings.dialect());
        if address.is_on_device {
            self.on_device.add(place);
        } else if address.is_plain {
            self.plain.add(place);
        }
        if !address.is_usable {
            self.unusable.add(place);
        }
        if address.is_example {
            let kind = FindingKind::ExampleValue(key);
            report(Finding::new(Severity::Medium, kind, place));
        }
    }
}

/// Reads the list again. The last value of a repeated name counts, as in the
/// programs.
fn for_each_entry<'a>(
    list: List<'a>,
    settings: &Settings<'_>,
    handle: &mut dyn FnMut(Entry<'a>),
) {
    let context = settings.context;
    let mut entry: Option<Entry<'a>> = None;
    let mut setting = None;
    // The list has depth 1, its entries have depth 2.
    for (event, depth, line) in list.events() {
        match (event, depth) {
            (Event::Open { is_object: true }, 2) => {
                entry = Some(Entry {
                    line,
                    url: None,
                    token: None,
                });
            }
            (Event::Name(name), 2) => {
                setting = key::find(context.program, Some(Key::Servers), name)
                    .filter(|(_, is_lookalike)| !is_lookalike || context.dialect() != Dialect::Cpp)
                    .map(|(key, _)| key);
            }
            (Event::Scalar(scalar), 2) => {
                let text = match scalar {
                    Scalar::Text(text) => Some((text, line)),
                    _ => None,
                };
                if let Some(entry) = &mut entry {
                    match setting {
                        Some(Key::ServersServerUrl) => entry.url = text,
                        Some(Key::ServersTenantToken) => entry.token = text,
                        _ => {}
                    }
                }
            }
            (Event::Close, 1) => {
                if let Some(entry) = entry.take() {
                    handle(entry);
                }
            }
            _ => {}
        }
    }
    // The text ends or has an error inside of an entry.
    if let Some(entry) = entry {
        handle(entry);
    }
}
