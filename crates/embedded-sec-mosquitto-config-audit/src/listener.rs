//! One listener, and who may log in there.

use core::net::IpAddr;

use crate::finding::{Finding, FindingKind, Findings, Location, Severity};
use crate::Version;

/// Yes, no, or not to be said from the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Answer {
    No,
    Unknown,
    Yes,
}

/// Where a listener comes from. It decides about clients without a user name if
/// `allow_anonymous` is not set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// A `listener` line, or any line without `per_listener_settings`.
    Line,
    /// The default listener with `per_listener_settings`. Up to 2.0 the broker adds
    /// it after it has filled in the defaults, so `allow_anonymous` stays unset
    /// there, which counts as `true`.
    Default,
    /// The broker opens it without any line that asks for a listener.
    Bare,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Mqtt,
    Websockets,
    HttpApi,
}

/// The options that decide who may do what. They belong to the broker or, with
/// `per_listener_settings`, to a listener.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Security {
    /// The value of `allow_anonymous` and its line.
    pub(crate) anonymous: Option<(bool, Location)>,
    pub(crate) has_password_file: bool,
    pub(crate) acl_file: Option<Location>,
    pub(crate) psk_file: Option<Location>,
    pub(crate) has_plugin: bool,
}

impl Security {
    pub(crate) const NONE: Self = Self {
        anonymous: None,
        has_password_file: false,
        acl_file: None,
        psk_file: None,
        has_plugin: false,
    };
}

/// What the options of one listener say. Holds no text of the input.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Listener {
    pub(crate) place: Location,
    /// Only this machine can connect.
    pub(crate) is_local: bool,
    pub(crate) protocol: Protocol,
    pub(crate) has_certfile: bool,
    pub(crate) has_keyfile: bool,
    /// `cafile` or `capath`.
    pub(crate) has_ca: bool,
    pub(crate) has_psk_hint: bool,
    /// The line with `require_certificate true`.
    pub(crate) requires_certificate: Option<Location>,
    /// The line with `use_identity_as_username true`.
    pub(crate) uses_identity: Option<Location>,
    /// The line with `use_subject_as_username true`.
    pub(crate) uses_subject: Option<Location>,
    pub(crate) uses_name_as_id: bool,
    /// The line with `tls_version`, and whether it allows TLS 1.1.
    pub(crate) tls_version: Option<(bool, Location)>,
    pub(crate) has_origin: bool,
    pub(crate) has_connection_limit: bool,
    /// The options with `per_listener_settings`.
    pub(crate) security: Security,
    /// The value of `listener_allow_anonymous` and its line.
    pub(crate) anonymous: Option<(bool, Location)>,
    /// `plugin_use`
    pub(crate) has_plugin: bool,
}

impl Listener {
    pub(crate) const fn new(place: Location, is_local: bool) -> Self {
        Self {
            place,
            is_local,
            protocol: Protocol::Mqtt,
            has_certfile: false,
            has_keyfile: false,
            has_ca: false,
            has_psk_hint: false,
            requires_certificate: None,
            uses_identity: None,
            uses_subject: None,
            uses_name_as_id: false,
            tls_version: None,
            has_origin: false,
            has_connection_limit: false,
            security: Security::NONE,
            anonymous: None,
            has_plugin: false,
        }
    }

    /// Reports the results for this listener. `security` is what applies to it.
    ///
    /// Returns whether clients without a user name get in.
    pub(crate) fn finish<const N: usize>(
        &self,
        security: &Security,
        version: Version,
        origin: Origin,
        findings: &mut Findings<N>,
    ) -> Answer {
        let is_two = matches!(version, Version::V2_0 | Version::V2_1);
        let mut report = |severity, kind| findings.report(severity, kind, self.place);
        let has_pair = self.has_certfile && self.has_keyfile;
        let has_any_file = self.has_certfile || self.has_keyfile || self.has_ca;
        // Version 1.6 starts without TLS if there is no `cafile` or `capath`. That
        // counts for an unknown version too.
        let has_certificate = has_pair && (self.has_ca || is_two);
        let has_tls = has_certificate || self.has_psk_hint;

        if has_any_file && (self.has_psk_hint || !has_certificate) {
            report(Severity::Medium, FindingKind::TlsIncomplete);
        }
        // Version 2 refuses a half set of files, so the listener never opens.
        let is_refused = has_any_file && !has_tls && is_two;
        if !has_tls && !is_refused && !self.is_local {
            report(Severity::Medium, FindingKind::ListenerWithoutTls);
        }
        if self.has_psk_hint && security.psk_file.is_none() && !security.has_plugin {
            report(Severity::Medium, FindingKind::PskIncomplete);
        }
        if self.protocol == Protocol::Websockets && !self.has_origin {
            report(Severity::Low, FindingKind::WebsocketsOrigin);
        }
        if self.protocol == Protocol::HttpApi {
            let severity = if self.is_local {
                Severity::Info
            } else {
                Severity::Medium
            };
            report(severity, FindingKind::HttpApi);
        }
        if has_tls {
            match self.tls_version {
                Some((true, line)) => {
                    let finding =
                        Finding::new(Severity::Medium, FindingKind::TlsVersionOld, self.place);
                    findings.push(finding.related_to(Some(line)));
                }
                None if !is_two => {
                    findings.report(Severity::Low, FindingKind::TlsVersionOld, self.place);
                }
                _ => {}
            }
        }

        let is_named = self.finish_certificates(has_tls, is_refused, version, findings);
        if self.protocol == Protocol::HttpApi || is_named {
            return Answer::No;
        }
        self.finish_login(security, version, origin, has_certificate, findings)
    }

    /// Reports results about client certificates. Returns whether the user name
    /// comes from a certificate or from the name of a preshared key.
    fn finish_certificates<const N: usize>(
        &self,
        has_tls: bool,
        is_refused: bool,
        version: Version,
        findings: &mut Findings<N>,
    ) -> bool {
        let required = self.requires_certificate;
        let named = self.uses_identity.or(self.uses_subject);
        if !has_tls {
            if let Some(line) = required.or(named) {
                if !is_refused {
                    let kind = FindingKind::CertificateWithoutTls;
                    let finding = Finding::new(Severity::Medium, kind, self.place);
                    findings.push(finding.related_to(Some(line)));
                }
            }
            return false;
        }
        if self.has_psk_hint {
            return named.is_some();
        }
        let (severity, kind, line) = match (required, named) {
            (Some(line), _) if !self.has_ca => {
                (Severity::Medium, FindingKind::CertificateWithoutCa, Some(line))
            }
            (Some(line), None) => (Severity::Info, FindingKind::CertificateNotLinked, Some(line)),
            (None, Some(line)) => {
                (Severity::Medium, FindingKind::CertificateNotRequested, Some(line))
            }
            // Version 1.6 needs `cafile` or `capath` for TLS.
            (None, None) if self.has_ca && version != Version::V1_6 => {
                (Severity::Low, FindingKind::CaUnused, None)
            }
            _ => return named.is_some(),
        };
        findings.push(Finding::new(severity, kind, self.place).related_to(line));
        named.is_some()
    }

    fn finish_login<const N: usize>(
        &self,
        security: &Security,
        version: Version,
        origin: Origin,
        has_certificate: bool,
        findings: &mut Findings<N>,
    ) -> Answer {
        let line = security.anonymous.map(|(_, line)| line);
        let mut report = |severity, kind| {
            findings.push(Finding::new(severity, kind, self.place).related_to(line));
        };
        // A client needs a key of its own to connect.
        let is_limited =
            self.has_psk_hint || (has_certificate && self.requires_certificate.is_some());
        let open = if self.is_local || is_limited {
            Severity::Low
        } else {
            Severity::High
        };

        // Some version may let strangers in, or nobody.
        let unclear = open.max(Severity::Medium);

        let anonymous = accepts_anonymous(security, version, origin);
        // Versions before 2.0.21 ignored `allow_anonymous false` without a listener.
        let is_bare = origin == Origin::Bare;
        if version == Version::V2_0 && is_bare && self.is_local && anonymous == Answer::No {
            report(Severity::Low, FindingKind::LoginUnclear);
            return Answer::Unknown;
        }
        match anonymous {
            Answer::Yes => report(open, FindingKind::AnonymousAllowed),
            Answer::Unknown => report(unclear, FindingKind::LoginUnclear),
            Answer::No => {}
        }
        if !security.has_password_file && !security.has_plugin {
            match (anonymous, version) {
                (Answer::Yes, _) | (Answer::No, Version::V1_6) => {
                    report(open, FindingKind::NamesUnchecked);
                }
                (Answer::No, Version::Unknown) => {
                    report(unclear, FindingKind::LoginUnclear);
                }
                (Answer::No, _) => report(Severity::Medium, FindingKind::LoginNobody),
                (Answer::Unknown, _) => {}
            }
        }
        anonymous
    }
}

/// Whether clients without a user name get in.
fn accepts_anonymous(security: &Security, version: Version, origin: Origin) -> Answer {
    if let Some((is_allowed, _)) = security.anonymous {
        return if is_allowed { Answer::Yes } else { Answer::No };
    }
    let has_file = security.has_password_file || security.psk_file.is_some();
    match version {
        Version::V1_6 | Version::V2_0 if origin == Origin::Default => Answer::Yes,
        Version::V2_0 | Version::V2_1 if origin == Origin::Bare => Answer::Yes,
        Version::V2_0 | Version::V2_1 => Answer::No,
        Version::V1_6 if has_file => Answer::No,
        // Also with a plugin. The broker sets the default before it loads plugins,
        // and does not ask them about clients without a name and password.
        Version::V1_6 => Answer::Yes,
        // Without a listener, version 2 lets local clients in.
        Version::Unknown if has_file && origin == Origin::Line => Answer::No,
        Version::Unknown => Answer::Unknown,
    }
}

/// `true` for `localhost` and loopback addresses.
pub(crate) fn is_this_machine(host: &[u8]) -> bool {
    host.eq_ignore_ascii_case(b"localhost")
        || core::str::from_utf8(host)
            .ok()
            .and_then(|host| host.parse::<IpAddr>().ok())
            .is_some_and(|address| address.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_hosts() {
        for host in ["localhost", "LocalHost", "127.0.0.1", "127.8.9.10", "::1"] {
            assert!(is_this_machine(host.as_bytes()), "{host}");
        }
        for host in ["", "0.0.0.0", "::", "192.0.2.1", "localhost.example", "128.0.0.1", "127.1"] {
            assert!(!is_this_machine(host.as_bytes()), "{host}");
        }
    }

    #[test]
    fn defaults_for_clients_without_a_name() {
        use Answer::{No, Unknown, Yes};
        let versions = [Version::Unknown, Version::V1_6, Version::V2_0, Version::V2_1];
        let ask = |security: Security, origin| {
            versions.map(|version| accepts_anonymous(&security, version, origin))
        };
        let nothing = Security::NONE;
        let mut file = Security::NONE;
        file.has_password_file = true;
        let mut plugin = Security::NONE;
        plugin.has_plugin = true;

        assert_eq!(ask(nothing, Origin::Line), [Unknown, Yes, No, No]);
        assert_eq!(ask(nothing, Origin::Bare), [Unknown, Yes, Yes, Yes]);
        assert_eq!(ask(file, Origin::Line), [No, No, No, No]);
        assert_eq!(ask(file, Origin::Bare), [Unknown, No, Yes, Yes]);
        assert_eq!(ask(plugin, Origin::Line), [Unknown, Yes, No, No]);
        for security in [nothing, file, plugin] {
            assert_eq!(ask(security, Origin::Default), [Unknown, Yes, Yes, No]);
        }
        for (is_allowed, answer) in [(true, Yes), (false, No)] {
            let mut explicit = file;
            explicit.anonymous = Some((is_allowed, Location::CONFIG));
            for origin in [Origin::Line, Origin::Default, Origin::Bare] {
                assert_eq!(ask(explicit, origin), [answer; 4]);
            }
        }
    }
}
