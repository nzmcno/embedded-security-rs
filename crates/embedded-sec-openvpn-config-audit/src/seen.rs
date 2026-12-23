//! First pass over the text: what it sets as a whole, before single lines are judged.

use crate::option::{read, Directive, Opt, Reading, Row};
use crate::text::{lines, Line, Word, Words};
use crate::value::{extended_usage, peer, version, Peer};
use crate::Version;

/// The side of the tunnel that the text describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Server,
    Client,
    /// Point to point with TLS.
    TlsServer,
    TlsClient,
    StaticKey,
    /// Nothing protects the tunnel.
    None,
    Unclear,
}

/// Whether a server asks clients for a certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientCert {
    Required,
    Optional,
    NotUsed,
}

pub(crate) struct Seen {
    /// The last line of each option, 0 without one.
    lines: [u32; Opt::COUNT],
    /// The versions that accept all options of the text.
    pub(crate) oldest: Version,
    pub(crate) newest: Version,
    /// Options that a version does not know do not stop it.
    ignores_unknown: bool,
    mode_server: bool,
    pub(crate) script_level: u32,
    /// From `remote-cert-tls` or `remote-cert-eku`.
    pub(crate) peer: Option<Peer>,
    /// From `ns-cert-type`.
    pub(crate) old_peer: Option<Peer>,
    name_checked: bool,
    /// `peer-fingerprint` names at least one certificate.
    pub(crate) fingerprint: bool,
    pub(crate) client_cert: ClientCert,
    /// From `compat-mode`.
    pub(crate) compat: Option<u32>,
    /// IPv6 is redirected into the tunnel or blocked.
    pub(crate) ipv6: bool,
    /// Keys for the control channel stand in `<connection>` blocks.
    pub(crate) keys_by_connection: bool,
    /// Every line was understood.
    complete: bool,
}

impl Seen {
    pub(crate) fn read(text: &[u8], version: Option<Version>) -> Self {
        let mut seen = Self {
            lines: [0; Opt::COUNT],
            oldest: version.unwrap_or(Version::V2_4),
            newest: version.unwrap_or(Version::V2_7),
            ignores_unknown: false,
            mode_server: false,
            script_level: 1,
            peer: None,
            old_peer: None,
            name_checked: false,
            fingerprint: false,
            client_cert: ClientCert::Required,
            compat: None,
            ipv6: false,
            keys_by_connection: false,
            complete: true,
        };
        lines(text, &mut |line, nested| seen.line(line, nested, version));
        if version.is_none() && (seen.ignores_unknown || seen.oldest > seen.newest) {
            seen.oldest = Version::V2_4;
            seen.newest = Version::V2_7;
        }
        seen
    }

    fn line(&mut self, line: &Line<'_>, nested: bool, version: Option<Version>) {
        match read(line, nested, version) {
            Reading::Empty => {}
            Reading::Refused(_) => self.complete = false,
            Reading::Use(directive) => self.directive(line.number, nested, &directive),
        }
        if line.block.as_ref().is_some_and(|block| !block.closed) {
            self.complete = false;
        }
    }

    fn directive(&mut self, line: u32, nested: bool, directive: &Directive<'_>) {
        let Directive { row, words, .. } = directive;
        if let Some(last) = self.lines.get_mut(row.opt as usize) {
            *last = line;
        }
        if !directive.lenient {
            self.oldest = self.oldest.max(row.since);
            self.newest = self.newest.min(row.until);
        }
        let first = words.get(1);
        match row.opt {
            Opt::Mode => self.mode_server = first.is_some_and(|word| word.is("server")),
            Opt::ScriptSecurity => self.script_level = first.and_then(Word::number).unwrap_or(0),
            Opt::RemoteCertTls => self.peer = first.and_then(peer).or(self.peer),
            Opt::RemoteCertEku => self.peer = first.map(extended_usage),
            Opt::NsCertType => self.old_peer = first.and_then(peer).or(self.old_peer),
            Opt::VerifyX509Name => self.name_checked = name_check(words).is_some(),
            // Each such line adds to the list.
            Opt::PeerFingerprint => self.fingerprint |= directive.has_fingerprint(),
            Opt::ClientCertNotRequired => self.client_cert = ClientCert::NotUsed,
            Opt::VerifyClientCert => {
                self.client_cert = client_cert(first).unwrap_or(self.client_cert);
            }
            // 0 switches it off.
            Opt::CompatMode => self.compat = first.and_then(version).filter(|old| *old != 0),
            Opt::IgnoreUnknown => self.ignores_unknown = true,
            Opt::Setenv => self.ignores_unknown |= is_forward_compatible(words),
            Opt::TlsAuth | Opt::TlsCrypt | Opt::TlsCryptV2 => self.keys_by_connection |= nested,
            Opt::BlockIpv6 | Opt::RedirectGateway => self.ipv6 |= covers_ipv6(row.opt, words),
            Opt::Push => {
                for words in pushed(words).flatten() {
                    let row = words.get(0).and_then(Row::find);
                    self.ipv6 |= row.is_some_and(|row| covers_ipv6(row.opt, &words));
                }
            }
            _ => {}
        }
    }

    /// The last line with this option.
    pub(crate) fn last(&self, opt: Opt) -> Option<u32> {
        self.lines
            .get(opt as usize)
            .copied()
            .filter(|line| *line != 0)
    }

    pub(crate) fn has(&self, opt: Opt) -> bool {
        self.last(opt).is_some()
    }

    pub(crate) fn has_any(&self, opts: &[Opt]) -> bool {
        opts.iter().any(|opt| self.has(*opt))
    }

    /// Whether the text has a check that proves that the peer is the server.
    pub(crate) fn proves_server(&self) -> bool {
        self.name_checked || self.fingerprint || self.peer == Some(Peer::Server)
    }

    /// The line of a check that does not prove it for every certificate.
    pub(crate) fn unclear_check(&self) -> Option<u32> {
        // OpenSSL also accepts a certificate that does not say what it is for.
        let old = (self.old_peer == Some(Peer::Server)).then_some(Opt::NsCertType);
        [
            Some(Opt::RemoteCertEku),
            Some(Opt::TlsVerify),
            Some(Opt::RemoteCertKu),
            Some(Opt::VerifyHash),
            old,
        ]
        .into_iter()
        .flatten()
        .find_map(|opt| self.last(opt))
    }

    pub(crate) fn role(&self) -> Role {
        let server = self.mode_server || self.has(Opt::Server);
        let client = self.has_any(&[Opt::Client, Opt::Pull]);
        let listens = server || self.has(Opt::TlsServer);
        let connects = client || self.has(Opt::TlsClient);
        let secret = self.has(Opt::Secret);
        if (listens && connects) || (secret && (listens || connects)) {
            Role::Unclear
        } else if server {
            Role::Server
        } else if client {
            Role::Client
        } else if listens {
            Role::TlsServer
        } else if connects {
            Role::TlsClient
        } else if secret {
            Role::StaticKey
        } else if self.complete && !self.has_any(&[Opt::Config, Opt::EndsAtOnce]) {
            Role::None
        } else {
            Role::Unclear
        }
    }
}

/// `setenv FORWARD_COMPATIBLE 1`.
pub(crate) fn is_forward_compatible(words: &Words<'_>) -> bool {
    words.get(1).is_some_and(|word| word.is("FORWARD_COMPATIBLE"))
        && words.get(2).is_some_and(|word| word.is("1"))
}

/// The parameter of `verify-client-cert`. `None` if OpenVPN does not accept it.
pub(crate) fn client_cert(mode: Option<Word<'_>>) -> Option<ClientCert> {
    let Some(mode) = mode else {
        return Some(ClientCert::Required);
    };
    if mode.is("require") {
        Some(ClientCert::Required)
    } else if mode.is("optional") {
        Some(ClientCert::Optional)
    } else if mode.is("none") {
        Some(ClientCert::NotUsed)
    } else {
        None
    }
}

/// How `verify-x509-name` compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameCheck {
    Whole,
    Prefix,
}

/// `None` if OpenVPN does not accept the parameters.
pub(crate) fn name_check(words: &Words<'_>) -> Option<NameCheck> {
    if words.get(1).map_or(true, Word::is_empty) {
        return None;
    }
    match words.get(2) {
        Some(kind) if kind.is("name-prefix") => Some(NameCheck::Prefix),
        Some(kind) if !kind.is("subject") && !kind.is("name") => None,
        _ => Some(NameCheck::Whole),
    }
}

/// The options that a `push` line sends, as words. `None` stands for one that cannot be
/// read.
pub(crate) fn pushed<'a>(words: &Words<'a>) -> impl Iterator<Item = Option<Words<'a>>> {
    let text = words.get(1);
    text.into_iter()
        .flat_map(|text| text.parts(b','))
        .map(Word::split)
}

fn covers_ipv6(opt: Opt, words: &Words<'_>) -> bool {
    match opt {
        Opt::BlockIpv6 => true,
        Opt::RedirectGateway => words.rest().any(|word| word.is("ipv6")),
        _ => false,
    }
}
