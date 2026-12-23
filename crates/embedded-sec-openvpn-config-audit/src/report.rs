//! Second pass over the text: judges every line, then the text as a whole.

use crate::finding::{Finding, FindingKind, Severity};
use crate::option::{read, Directive, Opt, Reading, Row};
use crate::seen::{
    client_cert, is_forward_compatible, name_check, pushed, ClientCert, NameCheck, Role, Seen,
};
use crate::text::{lines, Block, Line, Word, Words};
use crate::value::{self, Cipher, Digest, Peer, PrivateKey};
use crate::Version;
use Severity::{High, Info, Low, Medium};

/// `verb` from which OpenVPN prints keys.
const VERB_WITH_KEYS: u32 = 7;

pub(crate) fn run(text: &[u8], version: Option<Version>, sink: &mut dyn FnMut(Finding)) {
    if text.starts_with(b"\xFF\xFE") || text.starts_with(b"\xFE\xFF") {
        sink(Finding::new(High, FindingKind::Utf16, None));
        return;
    }
    let seen = Seen::read(text, version);
    let mut audit = Audit {
        role: seen.role(),
        seen: &seen,
        version,
        sink,
        unknown: None,
    };
    lines(text, &mut |line, nested| audit.line(line, nested));
    audit.end_of_unknown();
    audit.whole_text();
}

struct Audit<'r, 's> {
    role: Role,
    seen: &'r Seen,
    version: Option<Version>,
    sink: &'s mut (dyn FnMut(Finding) + 's),
    /// Neighbouring lines with unknown options.
    unknown: Option<Finding>,
}

impl Audit<'_, '_> {
    fn emit(&mut self, severity: Severity, kind: FindingKind, line: u32) {
        self.emit_with(severity, kind, Some(line), None);
    }

    fn emit_with(
        &mut self,
        severity: Severity,
        kind: FindingKind,
        line: Option<u32>,
        related: Option<u32>,
    ) {
        let mut finding = Finding::new(severity, kind, line);
        finding.related = related.filter(|_| related != line);
        (self.sink)(finding);
    }

    fn refused(&mut self, line: u32) {
        self.emit(Medium, FindingKind::OptionRefused, line);
    }

    fn end_of_unknown(&mut self) {
        if let Some(finding) = self.unknown.take() {
            (self.sink)(finding);
        }
    }

    fn is_client(&self) -> bool {
        matches!(self.role, Role::Client | Role::TlsClient)
    }

    fn is_tls(&self) -> bool {
        matches!(
            self.role,
            Role::Server | Role::Client | Role::TlsServer | Role::TlsClient
        )
    }

    fn line(&mut self, line: &Line<'_>, nested: bool) {
        let number = line.number;
        let reading = read(line, nested, self.version);
        let unknown = matches!(reading, Reading::Refused(FindingKind::OptionUnknown));
        if !unknown {
            self.end_of_unknown();
        }
        if line.misleading {
            self.emit(Medium, FindingKind::MisleadingCharacter, number);
        }
        match &line.block {
            Some(block) => {
                // A secret is one, whether OpenVPN accepts the block or not.
                let opt = Row::find(block.name).map(|row| row.opt);
                self.block(number, block, opt);
            }
            // Also in a comment, or where the start of a block is damaged.
            None => self.private_key(number, value::key_header(line.text)),
        }
        match reading {
            Reading::Empty => {}
            Reading::Refused(FindingKind::OptionUnknown) => {
                let first = Finding::new(Medium, FindingKind::OptionUnknown, Some(number));
                self.unknown = Some(match self.unknown {
                    Some(mut run) => {
                        run.count = run.count.saturating_add(1);
                        run
                    }
                    None => first,
                });
            }
            Reading::Refused(kind) => self.emit(Medium, kind, number),
            Reading::Use(directive) => {
                if !nested {
                    self.replaced(number, directive.row.opt);
                }
                self.directive(number, &directive);
            }
        }
    }

    fn private_key(&mut self, line: u32, key: Option<PrivateKey>) {
        match key {
            Some(PrivateKey::Plain) => self.emit(Medium, FindingKind::PrivateKeyInText, line),
            Some(PrivateKey::Encrypted) => self.emit(Info, FindingKind::EncryptedKeyInText, line),
            None => {}
        }
    }

    fn block(&mut self, line: u32, block: &Block<'_>, opt: Option<Opt>) {
        if !block.closed {
            self.emit(High, FindingKind::BlockOpen, line);
        } else if block.name.is("connection") {
            // Its lines are judged one by one.
            return;
        }
        let key = value::private_key(block.content);
        self.private_key(line, key);
        match opt {
            // A key in a form that the crate does not recognise.
            Some(Opt::Key | Opt::Pkcs12) if key.is_none() => {
                self.emit(Medium, FindingKind::PrivateKeyInText, line);
            }
            Some(Opt::Secret | Opt::TokenSecret) => {
                self.emit(Medium, FindingKind::SharedKeyInText, line);
            }
            Some(Opt::TlsAuth | Opt::TlsCrypt | Opt::TlsCryptV2) => {
                self.emit(Low, FindingKind::SharedKeyInText, line);
            }
            Some(Opt::AuthUserPass | Opt::HttpProxyLogin) => {
                self.emit(Medium, FindingKind::PasswordInText, line);
            }
            _ => {}
        }
    }

    /// A later line has the same option, and only the last one counts.
    fn replaced(&mut self, line: u32, opt: Opt) {
        let single = matches!(
            opt,
            Opt::Mode
                | Opt::Cipher
                | Opt::DataCiphers
                | Opt::FallbackCipher
                | Opt::Auth
                | Opt::AllowCompression
                | Opt::CompatMode
                | Opt::TlsVersionMin
                | Opt::TlsVersionMax
                | Opt::CertProfile
                | Opt::Ca
                | Opt::Cert
                | Opt::Key
                | Opt::RemoteCertTls
                | Opt::RemoteCertEku
                | Opt::VerifyX509Name
                | Opt::NsCertType
                | Opt::CrlVerify
                | Opt::VerifyClientCert
                | Opt::UserPassVerify
                | Opt::TlsVerify
                | Opt::AuthGenToken
                | Opt::AuthUserPass
                | Opt::ScriptSecurity
                | Opt::Management
                | Opt::User
                | Opt::Group
                | Opt::Chroot
                | Opt::Verb
        );
        let last = self.seen.last(opt);
        if single && last > Some(line) {
            self.emit_with(Low, FindingKind::Replaced, Some(line), last);
        }
    }

    /// An option that belongs to the other side.
    fn wrong_side(&mut self, line: u32, opt: Opt, first: Option<Word<'_>>) {
        let for_server = match opt {
            Opt::ServerOnly
            | Opt::ServerScript
            | Opt::ClientConfigDir
            | Opt::UserPassVerify
            | Opt::UserPassOptional
            | Opt::NameFromLogin
            | Opt::DuplicateCn
            | Opt::AuthGenToken
            | Opt::ClientCertNotRequired
            | Opt::PortShare
            | Opt::ClientToClient => true,
            Opt::VerifyClientCert => client_cert(first) != Some(ClientCert::Required),
            _ => false,
        };
        let for_client = matches!(
            opt,
            Opt::ClientOnly
                | Opt::Connection
                | Opt::HttpProxy
                | Opt::SocksProxy
                | Opt::RedirectGateway
                | Opt::AuthUserPass
        );
        let wrong = match self.role {
            Role::Server => for_client,
            Role::Client => for_server,
            Role::TlsServer | Role::TlsClient | Role::StaticKey => {
                for_server || opt == Opt::AuthUserPass
            }
            Role::None | Role::Unclear => false,
        };
        if wrong {
            self.emit(Medium, FindingKind::Conflict, line);
        }
    }

    /// A file where every local user can write.
    fn path(&mut self, line: u32, opt: Opt, path: Word<'_>) {
        if !value::is_temporary(path) {
            return;
        }
        match opt {
            Opt::Output => self.emit(Low, FindingKind::TempPath, line),
            Opt::Config
            | Opt::Ca
            | Opt::CaPath
            | Opt::Cert
            | Opt::Key
            | Opt::Pkcs12
            | Opt::Material
            | Opt::Secret
            | Opt::TlsAuth
            | Opt::TlsCrypt
            | Opt::TlsCryptV2
            | Opt::TokenSecret
            | Opt::CrlVerify
            | Opt::Script
            | Opt::ServerScript
            | Opt::DnsUpdown
            | Opt::TlsVerify
            | Opt::UserPassVerify
            | Opt::Plugin
            | Opt::Code
            | Opt::ClientConfigDir
            | Opt::Askpass
            | Opt::AuthUserPass
            | Opt::HttpProxyLogin => self.emit(Medium, FindingKind::TempPath, line),
            _ => {}
        }
    }

    fn directive(&mut self, line: u32, directive: &Directive<'_>) {
        let opt = directive.row.opt;
        let words = &directive.words;
        let first = words.get(1);
        if words.cut {
            self.emit(Low, FindingKind::NotJudged, line);
        }
        self.wrong_side(line, opt, first);
        if let Some(first) = first {
            self.path(line, opt, first);
        }
        if self.shared(line, opt, words, false)
            || self.channel(line, opt, words)
            || self.identity(line, directive)
            || self.login(line, opt, words)
            || self.device(line, opt, words)
        {
            return;
        }
        match opt {
            Opt::Config => self.emit(High, FindingKind::Include, line),
            Opt::IgnoreUnknown => self.emit(Low, FindingKind::IgnoresUnknown, line),
            Opt::Setenv if is_forward_compatible(words) => {
                self.emit(Low, FindingKind::IgnoresUnknown, line);
            }
            Opt::Setenv if first.is_some_and(|word| word.is("GENERIC_CONFIG")) => {
                self.refused(line);
            }
            Opt::Setenv => self.variable(line, words),
            Opt::EndsAtOnce => self.emit(Medium, FindingKind::EndsAtOnce, line),
            Opt::Push => self.push(line, words),
            Opt::Mode => {
                let is = |text| first.is_some_and(|word| word.is(text));
                if is("server") {
                    if !self.seen.has_any(&[Opt::Server, Opt::TlsServer]) {
                        self.emit(Medium, FindingKind::Conflict, line);
                    }
                } else if !is("p2p") {
                    self.refused(line);
                }
            }
            Opt::ClientToClient => self.emit(Low, FindingKind::ClientToClient, line),
            Opt::PortShare => self.emit(Low, FindingKind::PortShare, line),
            Opt::PullFilter => self.emit(Info, FindingKind::PullFilter, line),
            Opt::Float => self.emit(Info, FindingKind::Float, line),
            Opt::Other => self.emit(Low, FindingKind::NotJudged, line),
            _ => {}
        }
    }

    /// Options that a server can also push. `false` if it is another one.
    fn shared(&mut self, line: u32, opt: Opt, words: &Words<'_>, pushed: bool) -> bool {
        let first = words.get(1);
        match opt {
            Opt::Cipher => self.ciphers(line, first),
            Opt::CompLzo | Opt::Compress => self.compression(line, opt, first, pushed),
            Opt::RedirectGateway => {
                if !self.seen.ipv6 {
                    self.emit(Low, FindingKind::Ipv6Outside, line);
                }
            }
            Opt::AuthToken => self.emit(Medium, FindingKind::PasswordInText, line),
            Opt::SetenvSafe => self.variable(line, words),
            Opt::DataChannel => self.emit(Low, FindingKind::NotJudged, line),
            Opt::Verb => match first.and_then(Word::number) {
                Some(level) if level < VERB_WITH_KEYS => {}
                Some(_) => self.emit(Medium, FindingKind::KeysInLog, line),
                None => self.emit(Low, FindingKind::NotJudged, line),
            },
            _ => return false,
        }
        true
    }

    /// An environment variable for programs. Its name can show that it holds a secret.
    fn variable(&mut self, line: u32, words: &Words<'_>) {
        let is_switch = |value: Word<'_>| value.is_empty() || value.is("0") || value.is("1");
        let has_value = words.get(2).is_some_and(|value| !is_switch(value));
        if has_value && words.get(1).is_some_and(value::names_secret) {
            self.emit(Medium, FindingKind::PasswordInText, line);
        }
    }

    /// The options in `push "..."`.
    fn push(&mut self, line: u32, words: &Words<'_>) {
        for words in pushed(words) {
            let Some(words) = words else {
                self.emit(Low, FindingKind::NotJudged, line);
                continue;
            };
            let Some(name) = words.get(0) else {
                continue;
            };
            let Some(row) = Row::find(name) else {
                self.emit(Low, FindingKind::OptionUnknown, line);
                continue;
            };
            if !row.takes(words.parameters()) {
                self.refused(line);
            } else if !self.shared(line, row.opt, &words, true)
                && !matches!(
                    row.opt,
                    Opt::Plain | Opt::BlockIpv6 | Opt::PersistTun | Opt::PersistKey
                )
            {
                self.emit(Medium, FindingKind::PushRefused, line);
            }
        }
    }

    /// Judges a list of ciphers, separated by colons, with one finding of each kind.
    fn ciphers(&mut self, line: u32, list: Option<Word<'_>>) {
        let names = || {
            let list = list.into_iter().flat_map(|list| list.parts(b':'));
            list.map(|name| name.without(b'?'))
                .filter(|name| !name.is("DEFAULT"))
                .map(value::cipher)
        };
        let has = |cipher: Cipher| names().any(|name| name == cipher);
        for (cipher, severity, kind) in [
            (Cipher::Off, High, FindingKind::NoEncryption),
            (Cipher::SmallBlocks, Medium, FindingKind::SmallBlocks),
            (Cipher::Unknown, Medium, FindingKind::NotJudged),
        ] {
            if has(cipher) {
                self.emit(severity, kind, line);
            }
        }
        if list.map_or(true, Word::is_empty) {
            self.refused(line);
        }
    }

    fn compression(&mut self, line: u32, opt: Opt, method: Option<Word<'_>>, pushed: bool) {
        let is = |names: &[&str]| method.is_some_and(|word| names.iter().any(|name| word.is(name)));
        let (on, off) = if opt == Opt::CompLzo {
            (method.is_none() || is(&["yes", "adaptive"]), is(&["no"]))
        } else {
            (
                is(&["lzo", "lz4", "lz4-v2"]),
                method.is_none() || is(&["stub", "stub-v2", "migrate"]),
            )
        };
        if on {
            // From 2.5 on, OpenVPN only receives compressed packets, unless
            // `allow-compression yes` changes that. The version of a client is unknown.
            let sends = pushed || self.seen.oldest <= Version::V2_4;
            let severity = if sends { Medium } else { Low };
            self.emit(severity, FindingKind::Compression, line);
        } else if !off {
            self.refused(line);
        }
    }

    /// Options of the data and the control channel. `false` if it is another one.
    fn channel(&mut self, line: u32, opt: Opt, words: &Words<'_>) -> bool {
        let first = words.get(1);
        let is = |text| first.is_some_and(|word| word.is(text));
        match opt {
            Opt::DataCiphers | Opt::FallbackCipher => self.ciphers(line, first),
            Opt::NegotiationOff => self.emit(Low, FindingKind::NegotiationOff, line),
            Opt::Auth => match first.map(value::digest) {
                Some(Digest::Off) => self.emit(High, FindingKind::NoAuthentication, line),
                Some(Digest::Old) => self.emit(Low, FindingKind::WeakDigest, line),
                Some(Digest::Sound) => {}
                Some(Digest::Unknown) | None => self.emit(Medium, FindingKind::NotJudged, line),
            },
            Opt::NoReplay | Opt::NoIv => self.emit(Medium, FindingKind::ProtectionOff, line),
            Opt::AllowCompression => {
                if is("yes") && self.seen.oldest <= Version::V2_6 {
                    self.emit(Medium, FindingKind::Compression, line);
                } else if is("yes") || is("asym") {
                    self.emit(Low, FindingKind::Compression, line);
                } else if !is("no") {
                    self.refused(line);
                }
            }
            Opt::CompatMode => match first.and_then(value::version) {
                Some(0) => {}
                Some(version) if version < 20_500 => {
                    self.emit(Medium, FindingKind::CompatMode, line);
                }
                Some(_) => self.emit(Low, FindingKind::CompatMode, line),
                None => self.refused(line),
            },
            Opt::Secret => self.emit(Medium, FindingKind::StaticKey, line),
            Opt::KeyDirection => {
                if !is("0") && !is("1") {
                    self.refused(line);
                }
            }
            Opt::TlsAuth => match words.get(2) {
                Some(direction) if !direction.is("0") && !direction.is("1") => self.refused(line),
                None if !self.seen.has(Opt::KeyDirection) => {
                    self.emit(Info, FindingKind::NoKeyDirection, line);
                }
                _ => {}
            },
            Opt::TlsVersionMin | Opt::TlsVersionMax => {
                let or_highest = words.get(2).is_some_and(|word| word.is("or-highest"));
                match first.and_then(value::tls_is_old) {
                    Some(true) => self.emit(Medium, FindingKind::OldTls, line),
                    Some(false) => {}
                    // The newest version that the TLS library has.
                    None if or_highest => {}
                    None => self.refused(line),
                }
            }
            Opt::TlsCipher => {
                if first.is_some_and(value::tls_list_is_weak) {
                    self.emit(Medium, FindingKind::WeakTlsCipher, line);
                } else {
                    self.emit(Low, FindingKind::NotJudged, line);
                }
            }
            Opt::CertProfile => {
                if is("insecure") {
                    self.emit(Medium, FindingKind::WeakCertificates, line);
                } else if !is("legacy") && !is("preferred") && !is("suiteb") {
                    self.refused(line);
                }
            }
            Opt::Providers => {
                let known = ["legacy", "default", "base", "fips"];
                if words.rest().any(|word| word.is_any_case("legacy")) {
                    self.emit(Medium, FindingKind::LegacyProvider, line);
                }
                if words.rest().any(|word| !known.iter().any(|name| word.is(name))) {
                    self.emit(Low, FindingKind::Code, line);
                }
            }
            Opt::Renewal => match first.and_then(Word::number) {
                Some(0) => self.emit(Low, FindingKind::NoRenewal, line),
                Some(_) => {}
                None => self.emit(Medium, FindingKind::NotJudged, line),
            },
            _ => return false,
        }
        true
    }

    /// The side for which the certificate of the peer is checked.
    fn peer_kind(&mut self, line: u32, peer: Peer) {
        let for_own_side = match self.role {
            Role::Client | Role::TlsClient => peer == Peer::Client,
            Role::Server | Role::TlsServer => peer == Peer::Server,
            _ => false,
        };
        if for_own_side {
            let open = self.is_client() && !self.seen.proves_server();
            let severity = if open { High } else { Medium };
            self.emit(severity, FindingKind::WrongPeerKind, line);
        }
    }

    /// Options that say who the peer must be. `false` if it is another one.
    fn identity(&mut self, line: u32, directive: &Directive<'_>) -> bool {
        let opt = directive.row.opt;
        let words = &directive.words;
        let first = words.get(1);
        match opt {
            Opt::RemoteCertTls | Opt::NsCertType => {
                match first.and_then(value::peer) {
                    Some(peer) => self.peer_kind(line, peer),
                    None => self.refused(line),
                }
                if opt == Opt::NsCertType {
                    self.emit(Low, FindingKind::OldPeerCheck, line);
                }
            }
            Opt::RemoteCertEku => {
                if let Some(word) = first {
                    self.peer_kind(line, value::extended_usage(word));
                }
            }
            Opt::VerifyHash => self.emit(Low, FindingKind::OldPeerCheck, line),
            Opt::VerifyX509Name => match name_check(words) {
                Some(NameCheck::Whole) => {}
                Some(NameCheck::Prefix) => self.emit(Low, FindingKind::NamePrefix, line),
                None => self.refused(line),
            },
            Opt::PeerFingerprint => {
                if !directive.has_fingerprint() {
                    self.refused(line);
                }
            }
            Opt::VerifyClientCert => match client_cert(first) {
                Some(ClientCert::Required) => {}
                Some(_) => self.emit(Medium, FindingKind::ClientCertOptional, line),
                None => self.refused(line),
            },
            Opt::ClientCertNotRequired => {
                self.emit(Medium, FindingKind::ClientCertOptional, line);
            }
            Opt::UserPassOptional => {
                let required = self.seen.client_cert == ClientCert::Required;
                let severity = if required { Medium } else { High };
                self.emit(severity, FindingKind::PasswordOptional, line);
            }
            Opt::UserPassVerify => {
                self.script(line);
                match words.get(2) {
                    Some(way) if way.is("via-file") => {}
                    Some(way) if way.is("via-env") => {
                        self.emit(Medium, FindingKind::PasswordEnv, line);
                    }
                    _ => self.refused(line),
                }
            }
            Opt::NameFromLogin => self.emit(Info, FindingKind::NameFromLogin, line),
            Opt::DuplicateCn => self.emit(Low, FindingKind::DuplicateCn, line),
            Opt::AuthGenToken => {
                if first.and_then(Word::number).unwrap_or(0) == 0 {
                    self.emit(Low, FindingKind::TokenNoExpiry, line);
                }
            }
            _ => return false,
        }
        true
    }

    /// Logins of the own side, also for a proxy. `false` if it is another option.
    fn login(&mut self, line: u32, opt: Opt, words: &Words<'_>) -> bool {
        let first = words.get(1);
        match opt {
            Opt::AuthUserPass => {
                let only_name = first.is_some_and(|word| word.is("username-only"));
                if !(only_name && self.seen.newest >= Version::V2_7) {
                    self.password_file(line, first);
                }
            }
            Opt::Askpass | Opt::HttpProxyLogin => self.password_file(line, first),
            Opt::HttpProxy | Opt::SocksProxy => {
                let login = words.get(3);
                let is = |text| login.is_some_and(|word| word.is(text));
                let automatic = opt == Opt::HttpProxy && (is("auto") || is("auto-nct"));
                if login.is_some() && !(automatic && is("auto-nct")) {
                    self.emit(Medium, FindingKind::ProxyClearText, line);
                }
                if !automatic {
                    self.password_file(line, login);
                }
            }
            Opt::HttpProxyOption => {
                let is = |names: &[&str]| {
                    first.is_some_and(|word| names.iter().any(|name| word.is(name)))
                };
                match words.get(2) {
                    // A header may stand in one word or in two.
                    Some(header) if is(&["CUSTOM-HEADER", "EXT1", "EXT2"]) => {
                        if value::header_has_login(header) {
                            self.emit(Medium, FindingKind::PasswordInText, line);
                        } else {
                            self.emit(Low, FindingKind::NotJudged, line);
                        }
                    }
                    Some(_) if is(&["VERSION", "AGENT"]) && words.parameters() == 2 => {}
                    _ => self.refused(line),
                }
            }
            _ => return false,
        }
        true
    }

    fn password_file(&mut self, line: u32, file: Option<Word<'_>>) {
        if file.is_some_and(|file| !file.is("stdin")) {
            self.emit(Low, FindingKind::PasswordFile, line);
        }
    }

    /// A program of the owner.
    fn script(&mut self, line: u32) {
        if self.seen.script_level >= 2 {
            self.emit(Low, FindingKind::ScriptRuns, line);
        } else {
            let level = self.seen.last(Opt::ScriptSecurity);
            self.emit_with(Low, FindingKind::ScriptBlocked, Some(line), level);
        }
    }

    /// Options that affect the device. `false` if it is another one.
    fn device(&mut self, line: u32, opt: Opt, words: &Words<'_>) -> bool {
        const SCRIPTS: [Opt; 5] = [
            Opt::Script,
            Opt::ServerScript,
            Opt::DnsUpdown,
            Opt::TlsVerify,
            Opt::UserPassVerify,
        ];
        let first = words.get(1);
        let is = |text| first.is_some_and(|word| word.is(text));
        match opt {
            Opt::ScriptSecurity => {
                let is_checked = self.seen.oldest >= Version::V2_7;
                match first.and_then(Word::number) {
                    Some(0 | 1) => {}
                    Some(2) if self.seen.has_any(&SCRIPTS) => {}
                    Some(2) => self.emit(Info, FindingKind::ScriptsAllowed, line),
                    Some(3) => self.emit(Medium, FindingKind::PasswordEnv, line),
                    _ if is_checked => self.refused(line),
                    // Older versions take a larger number like 3.
                    Some(_) => self.emit(Medium, FindingKind::PasswordEnv, line),
                    None => self.emit(Medium, FindingKind::NotJudged, line),
                }
            }
            Opt::DnsUpdown if is("disable") || is("force") => {}
            Opt::Script | Opt::ServerScript | Opt::DnsUpdown | Opt::TlsVerify => self.script(line),
            Opt::Plugin | Opt::Code => self.emit(Low, FindingKind::Code, line),
            Opt::Management => self.management(line, words),
            Opt::User | Opt::Group => {
                if is("root") || is("0") {
                    self.emit(Medium, FindingKind::KeepsPrivileges, line);
                } else if opt == Opt::User && is("nobody") {
                    self.emit(Info, FindingKind::SharedAccount, line);
                }
            }
            Opt::Chroot => {
                if !self.seen.has(Opt::User) || !self.seen.has(Opt::Group) {
                    self.emit(Medium, FindingKind::ChrootAlone, line);
                }
            }
            _ => return false,
        }
        true
    }

    fn management(&mut self, line: u32, words: &Words<'_>) {
        let password = words.get(3).is_some();
        let unix = words.get(2).is_some_and(|word| word.is("unix"));
        let limited = unix && self.seen.has(Opt::ManagementClientId);
        let (severity, kind) = if unix || words.get(1).is_some_and(value::is_loopback) {
            if password || limited {
                return;
            }
            (Medium, FindingKind::ManagementLocal)
        } else if password {
            (Medium, FindingKind::ManagementNetwork)
        } else {
            (High, FindingKind::ManagementOpen)
        };
        self.emit(severity, kind, line);
    }

    /// What is missing, or does not fit together.
    fn whole_text(&mut self) {
        match self.role {
            Role::None => self.emit_with(High, FindingKind::NoProtection, None, None),
            Role::Unclear => self.emit_with(Medium, FindingKind::RoleUnclear, None, None),
            _ => {}
        }
        self.whole_channel();
        self.whole_identity();
        self.whole_device();
    }

    fn whole_channel(&mut self) {
        let seen = self.seen;
        let conflict = match (
            seen.last(Opt::TlsAuth),
            seen.last(Opt::TlsCrypt),
            seen.last(Opt::TlsCryptV2),
        ) {
            (Some(one), Some(other), _) => Some((one, other)),
            (Some(one), None, Some(other)) | (None, Some(one), Some(other)) if self.is_client() => {
                Some((one, other))
            }
            _ => None,
        };
        if let Some((one, other)) = conflict.filter(|_| !seen.keys_by_connection) {
            self.emit_with(Medium, FindingKind::Conflict, Some(one), Some(other));
        }

        if !seen.has_any(&[Opt::Cipher, Opt::FallbackCipher]) {
            let compat = seen.compat.is_some_and(|version| version < 20_400);
            let old = match self.role {
                Role::StaticKey => true,
                Role::Server | Role::Client => compat || seen.oldest <= Version::V2_4,
                Role::TlsServer | Role::TlsClient => compat || seen.oldest <= Version::V2_5,
                Role::None | Role::Unclear => false,
            };
            if old {
                self.emit_with(Medium, FindingKind::OldDefaultCipher, None, None);
            }
        }

        if self.is_tls() {
            if !seen.has(Opt::TlsVersionMin) && seen.oldest <= Version::V2_5 {
                self.emit_with(Low, FindingKind::TlsDefault, None, None);
            }
            if !seen.has_any(&[Opt::TlsAuth, Opt::TlsCrypt, Opt::TlsCryptV2]) {
                self.emit_with(Low, FindingKind::NoControlKey, None, None);
            }
        }
    }

    fn whole_identity(&mut self) {
        let seen = self.seen;
        // With `config`, the CA may be in the other file.
        let trust = [Opt::Ca, Opt::CaPath, Opt::Pkcs12, Opt::Config];
        if self.is_tls() && !seen.has_any(&trust) && !seen.fingerprint {
            self.emit_with(Medium, FindingKind::Conflict, None, None);
        }

        let wrong_side = [seen.peer, seen.old_peer].contains(&Some(Peer::Client));
        if self.is_client() && !seen.proves_server() && !wrong_side {
            match seen.unclear_check() {
                Some(line) => self.emit(Medium, FindingKind::ServerCheckUnclear, line),
                None => self.emit_with(High, FindingKind::ServerNotVerified, None, None),
            }
        }

        if self.role == Role::Server {
            let logins = [Opt::UserPassVerify, Opt::Plugin, Opt::ManagementClientAuth];
            if seen.client_cert != ClientCert::Required && !seen.has_any(&logins) {
                let line = seen.last(Opt::VerifyClientCert);
                let line = line.or(seen.last(Opt::ClientCertNotRequired));
                self.emit_with(Medium, FindingKind::Conflict, line, None);
            }
            if seen.client_cert != ClientCert::NotUsed
                && !seen.has(Opt::CrlVerify)
                && !seen.fingerprint
            {
                self.emit_with(Low, FindingKind::NoCrl, None, None);
            }
        }

        let login = seen.last(Opt::AuthUserPass).or(seen.last(Opt::Askpass));
        if let Some(line) = login.filter(|_| !seen.has(Opt::AuthNocache)) {
            self.emit(Info, FindingKind::PasswordCached, line);
        }
    }

    fn whole_device(&mut self) {
        let seen = self.seen;
        let (user, group) = (seen.last(Opt::User), seen.last(Opt::Group));
        let chroot = seen.last(Opt::Chroot);
        if (user.is_none() || group.is_none()) && chroot.is_none() {
            self.emit_with(Low, FindingKind::KeepsPrivileges, user.or(group), None);
        }
        let dropped = user.or(group).or(chroot);
        let needs_key = seen.oldest <= Version::V2_6 && !seen.has(Opt::PersistKey);
        if dropped.is_some() && (needs_key || !seen.has(Opt::PersistTun)) {
            self.emit_with(Low, FindingKind::NotPersistent, dropped, None);
        }
    }
}
