//! Follows the packets of one client.

use crate::error::Error;
use crate::identity::IdentitySet;
use crate::method::{Method, MethodSet};
use crate::packet::{
    parse_eap, parse_eapol, Body, Code, EapInfo, EapolInfo, EapolKind, MethodInfo, NakInfo,
};
use crate::tls::{Side, TlsHello, TlsVersionSet};

/// Number of different method changes an [`Exchange`] can hold.
pub const MAX_SWITCHES: usize = 8;

/// The server offered `offered` after the client had refused `refused`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Switch {
    /// The method the client refused.
    pub refused: Method,
    /// The method the server offered next.
    pub offered: Method,
}

/// A departure from the EAP rules, or a packet of an unknown kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Anomaly {
    /// Two different packets use one identifier.
    ReusedIdentifier,
    /// A Response does not fit the Request before it.
    ResponseMismatch,
    /// A Nak although no method was offered, or after the client had already
    /// taken part in it.
    UnexpectedNak,
    /// A Nak in a Request.
    NakInRequest,
    /// A second method begins after the client took part in a first one
    /// (RFC 3748 section 2.1).
    MethodSequence,
    /// An EAP packet with an unknown code.
    UnknownCode,
    /// An EAPOL frame of an unknown type.
    UnknownEapolType,
    /// An EAPOL protocol version other than 1, 2 or 3.
    UnknownEapolVersion,
}

impl Anomaly {
    const ALL: [Self; 8] = [
        Self::ReusedIdentifier,
        Self::ResponseMismatch,
        Self::UnexpectedNak,
        Self::NakInRequest,
        Self::MethodSequence,
        Self::UnknownCode,
        Self::UnknownEapolType,
        Self::UnknownEapolVersion,
    ];

    const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// What makes two packets with the same identifier the same or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Identity,
    Notification,
    Nak,
    Method(Method),
}

/// A packet that later ones are compared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Seen {
    identifier: u8,
    kind: Kind,
}

/// The TLS messages of one side within one method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Track {
    /// The hello message was seen, with or without a readable version.
    hello_seen: bool,
    /// A packet carried TLS data, or its content was not readable.
    data_seen: bool,
    /// The latest packet announced more fragments.
    more: bool,
    /// The latest packet continued a message.
    continued: bool,
}

/// The method in progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    method: Method,
    /// The start packet of the server was seen.
    start_seen: bool,
    /// The client took part in it.
    answered: bool,
    client: Track,
    server: Track,
}

impl Run {
    fn new(method: Method) -> Self {
        Self {
            method,
            start_seen: false,
            answered: false,
            client: Track::default(),
            server: Track::default(),
        }
    }

    /// The client took part, but the hello of this side was not seen.
    fn lacks_hello(&self, side: Side) -> bool {
        let track = match side {
            Side::Client => self.client,
            Side::Server => self.server,
        };
        self.answered && self.method.is_tls_based() && !track.hello_seen
    }
}

/// State of one authentication, from its start to Success or Failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Conversation {
    /// The beginning was seen.
    started: bool,
    /// A packet is missing, could not be read at all, or does not fit the ones
    /// before it.
    gap: bool,
    request: Option<Seen>,
    /// The latest Request got a fitting Response.
    request_answered: bool,
    response: Option<Seen>,
    run: Option<Run>,
    /// The client refused a method.
    nak_seen: bool,
    /// The refused method, until the server offers the next one.
    refused: Option<Method>,
    /// The Success or Failure right before this conversation.
    previous_result: Option<(Code, u8)>,
    /// The last Response before that Success or Failure.
    previous_response: Option<Seen>,
}

/// Collects what the EAPOL frames or EAP packets of one client show.
///
/// Feed the packets in the order they were sent, and keep one `Exchange` per
/// client. Several authentications of that client may follow each other; the
/// results accumulate.
///
/// The value has a fixed size and holds no payload bytes, no identity and no
/// authentication values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Exchange {
    offered: MethodSet,
    refused: MethodSet,
    requested: MethodSet,
    selected: MethodSet,
    succeeded: MethodSet,
    outer_identities: IdentitySet,
    inner_identities: IdentitySet,
    permanent_identity_requested: bool,
    client_tls: TlsVersionSet,
    server_tls: TlsVersionSet,
    client_tls_unknown: bool,
    server_tls_unknown: bool,
    switches: [Option<Switch>; MAX_SWITCHES],
    switches_overflowed: bool,
    anomalies: u8,
    reauthentication: bool,
    success_without_method: bool,
    success_unexplained: bool,
    success_before_handshake: bool,
    successes: u16,
    failures: u16,
    repeats: u16,
    key_frames: u16,
    malformed: u16,
    first_error: Option<Error>,
    state: Conversation,
}

impl Exchange {
    /// An exchange without packets.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads one EAPOL frame and takes it into account.
    ///
    /// # Errors
    ///
    /// The errors of [`parse_eapol`]. They are counted in
    /// [`malformed`](Self::malformed), so the caller can ignore them here.
    pub fn observe_eapol(&mut self, frame: &[u8]) -> Result<EapolInfo, Error> {
        let info = parse_eapol(frame).inspect_err(|error| self.note_unreadable(*error))?;
        if !(1..=3).contains(&info.version) {
            self.note(Anomaly::UnknownEapolVersion);
        }
        match info.kind {
            EapolKind::Start => self.begin(true),
            EapolKind::Logoff => self.begin(false),
            EapolKind::Key => self.key_frames = self.key_frames.saturating_add(1),
            EapolKind::Unknown(_) => self.note(Anomaly::UnknownEapolType),
            _ => {}
        }
        if let Some(eap) = &info.eap {
            self.apply(eap);
        }
        Ok(info)
    }

    /// Reads one EAP packet, for example from a wired capture without EAPOL
    /// header, and takes it into account.
    ///
    /// # Errors
    ///
    /// The errors of [`parse_eap`]. They are counted in
    /// [`malformed`](Self::malformed), so the caller can ignore them here.
    pub fn observe_eap(&mut self, packet: &[u8]) -> Result<EapInfo, Error> {
        let info = parse_eap(packet).inspect_err(|error| self.note_unreadable(*error))?;
        self.apply(&info);
        Ok(info)
    }

    /// Methods in Requests of the server.
    #[must_use]
    pub const fn offered(&self) -> &MethodSet {
        &self.offered
    }

    /// Methods the client refused with a Nak.
    #[must_use]
    pub const fn refused(&self) -> &MethodSet {
        &self.refused
    }

    /// Methods the client asked for in a Nak.
    #[must_use]
    pub const fn requested(&self) -> &MethodSet {
        &self.requested
    }

    /// Methods the client answered, whether or not they led to a result.
    #[must_use]
    pub const fn selected(&self) -> &MethodSet {
        &self.selected
    }

    /// Methods that were in progress when a Success came.
    #[must_use]
    pub const fn succeeded(&self) -> &MethodSet {
        &self.succeeded
    }

    /// Method changes after a Nak, in the order they were first seen.
    pub fn switches(&self) -> impl Iterator<Item = Switch> + '_ {
        self.switches.iter().flatten().copied()
    }

    /// Classes of the identities in Identity Responses.
    #[must_use]
    pub const fn outer_identities(&self) -> IdentitySet {
        self.outer_identities
    }

    /// Classes of the identities that a method carried in the clear.
    #[must_use]
    pub const fn inner_identities(&self) -> IdentitySet {
        self.inner_identities
    }

    /// Whether the server asked for the permanent SIM identity.
    #[must_use]
    pub const fn permanent_identity_requested(&self) -> bool {
        self.permanent_identity_requested
    }

    /// TLS versions in the hello messages of one side. For the client these are
    /// offers, see [`TlsHello::Client`]; for the server, choices.
    #[must_use]
    pub const fn tls_versions(&self, side: Side) -> TlsVersionSet {
        match side {
            Side::Client => self.client_tls,
            Side::Server => self.server_tls,
        }
    }

    /// Whether the client took part in a TLS-based method for which the version
    /// of this side stayed unknown at least once.
    #[must_use]
    pub fn tls_version_unknown(&self, side: Side) -> bool {
        let noted = match side {
            Side::Client => self.client_tls_unknown,
            Side::Server => self.server_tls_unknown,
        };
        noted || self.state.run.is_some_and(|run| run.lacks_hello(side))
    }

    /// Whether this departure from the protocol was seen.
    #[must_use]
    pub const fn has_anomaly(&self, anomaly: Anomaly) -> bool {
        self.anomalies & anomaly.bit() != 0
    }

    /// The departures from the protocol.
    pub fn anomalies(&self) -> impl Iterator<Item = Anomaly> + '_ {
        Anomaly::ALL
            .into_iter()
            .filter(move |anomaly| self.has_anomaly(*anomaly))
    }

    /// Whether packets of EAP re-authentication (RFC 6696) were seen. Their
    /// content is not evaluated.
    #[must_use]
    pub const fn reauthentication_seen(&self) -> bool {
        self.reauthentication
    }

    /// Whether a Success came although the packets before it show that no
    /// method had been used.
    #[must_use]
    pub const fn success_without_method(&self) -> bool {
        self.success_without_method
    }

    /// Whether a Success came without a method, but packets before it seem to be
    /// missing from the input.
    #[must_use]
    pub const fn success_unexplained(&self) -> bool {
        self.success_unexplained
    }

    /// Whether a Success ended a TLS-based method although the server had sent
    /// only its start packet, and no packet seems to be missing.
    #[must_use]
    pub const fn success_before_handshake(&self) -> bool {
        self.success_before_handshake
    }

    /// Number of Success packets, without repetitions.
    #[must_use]
    pub const fn successes(&self) -> u16 {
        self.successes
    }

    /// Number of Failure packets, without repetitions.
    #[must_use]
    pub const fn failures(&self) -> u16 {
        self.failures
    }

    /// Number of packets that repeat the one before from the same side: same
    /// identifier and same type.
    #[must_use]
    pub const fn repeats(&self) -> u16 {
        self.repeats
    }

    /// Number of EAPOL-Key frames. Their content is not read.
    #[must_use]
    pub const fn key_frames(&self) -> u16 {
        self.key_frames
    }

    /// Number of packets that could not be read completely.
    #[must_use]
    pub const fn malformed(&self) -> u16 {
        self.malformed
    }

    /// The first error behind [`malformed`](Self::malformed).
    #[must_use]
    pub const fn first_error(&self) -> Option<Error> {
        self.first_error
    }

    /// Whether something did not fit the fixed storage. The sets are then
    /// incomplete.
    #[must_use]
    pub fn limit_reached(&self) -> bool {
        self.switches_overflowed
            || [
                &self.offered,
                &self.refused,
                &self.requested,
                &self.selected,
                &self.succeeded,
            ]
            .into_iter()
            .any(MethodSet::overflowed)
    }

    fn apply(&mut self, info: &EapInfo) {
        if let Some(error) = info.defect {
            self.note_error(error);
        }
        match info.code {
            Code::Request => self.request(info),
            Code::Response => self.response(info),
            Code::Success | Code::Failure => self.result(info),
            Code::Initiate | Code::Finish => self.reauthentication = true,
            Code::Unknown(_) => self.note(Anomaly::UnknownCode),
        }
    }

    fn request(&mut self, info: &EapInfo) {
        let Some(kind) = kind_of(&info.body) else {
            return;
        };
        let seen = Seen {
            identifier: info.identifier,
            kind,
        };
        let repeated = self.state.request == Some(seen);
        if repeated {
            self.repeats = self.repeats.saturating_add(1);
        } else {
            if kind == Kind::Identity {
                // A new conversation may begin with any identifier.
                self.begin(true);
            } else if let Some(last) = self.state.request {
                if info.identifier == last.identifier {
                    self.note(Anomaly::ReusedIdentifier);
                } else if info.identifier != last.identifier.wrapping_add(1) {
                    // hostapd counts up by one. RFC 3748 only asks for a
                    // different value, so this may also be another server.
                    self.state.gap = true;
                }
            }
            self.state.request = Some(seen);
            self.state.request_answered = false;
        }
        self.state.previous_result = None;

        match &info.body {
            Body::Nak(_) => self.note(Anomaly::NakInRequest),
            Body::Method(method) => self.offer(method, repeated),
            _ => {}
        }
    }

    fn offer(&mut self, info: &MethodInfo, repeated: bool) {
        let method = info.method;
        let start = info.tls.is_some_and(|tls| tls.start);
        self.offered.insert(method);
        self.permanent_identity_requested |= info.permanent_identity_requested;
        if !repeated {
            if let Some(refused) = self.state.refused.take() {
                self.note_switch(refused, method);
            }
            match self.state.run {
                // A start packet after an answer begins a new TLS handshake.
                Some(run) if run.method == method && !(start && run.answered) => {}
                previous => {
                    if previous.is_some_and(|run| run.answered && run.method != method) {
                        self.note(Anomaly::MethodSequence);
                        self.state.gap = true;
                    }
                    self.close_run();
                    self.state.run = Some(Run::new(method));
                }
            }
            if let Some(run) = &mut self.state.run {
                run.start_seen |= start;
            }
        }
        self.follow_tls(info, Side::Server, repeated);
    }

    fn response(&mut self, info: &EapInfo) {
        let Some(kind) = kind_of(&info.body) else {
            return;
        };
        let seen = Seen {
            identifier: info.identifier,
            kind,
        };
        // If the server repeats a Request, the client repeats its Response. The
        // copy may arrive after the next Request or after the result.
        let late = self.state.request.is_none() && self.state.previous_response == Some(seen);
        let repeated = late || self.state.response == Some(seen);
        if repeated {
            self.repeats = self.repeats.saturating_add(1);
        } else if self
            .state
            .response
            .is_some_and(|last| last.identifier == info.identifier)
        {
            self.note(Anomaly::ReusedIdentifier);
        }
        let fits = !late
            && self.state.request.map_or(true, |request| {
                request.identifier == info.identifier
                    && (kind == Kind::Nak || kind == request.kind)
            });
        if fits {
            self.state.request_answered = true;
        } else if !repeated {
            self.note(Anomaly::ResponseMismatch);
            self.state.gap = true;
        }
        self.state.response = Some(seen);
        if !late {
            self.state.previous_result = None;
        }

        match &info.body {
            Body::Identity(Some(class)) => self.outer_identities.insert(*class),
            Body::Nak(nak) => self.refuse(nak, fits),
            Body::Method(method) => self.select(method, fits, repeated),
            _ => {}
        }
    }

    fn refuse(&mut self, nak: &NakInfo, fits: bool) {
        self.requested.extend(&nak.methods);
        if !fits {
            return;
        }
        match self.state.request.map(|request| request.kind) {
            Some(Kind::Method(method)) => {
                let in_progress = |run: Run| run.method == method && run.answered;
                if self.state.run.is_some_and(in_progress) {
                    self.note(Anomaly::UnexpectedNak);
                    return;
                }
                self.refused.insert(method);
                self.state.nak_seen = true;
                self.state.refused = Some(method);
                self.state.run = None;
            }
            Some(_) => self.note(Anomaly::UnexpectedNak),
            None => self.state.nak_seen = true,
        }
    }

    fn select(&mut self, info: &MethodInfo, fits: bool, repeated: bool) {
        self.selected.insert(info.method);
        self.inner_identities.extend(info.identities);
        if !fits {
            // The packet belongs to no method in progress, so that nothing can
            // be said about the TLS versions. A repetition adds nothing new.
            if info.method.is_tls_based() && !repeated {
                self.client_tls_unknown = true;
                self.server_tls_unknown = true;
            }
            return;
        }
        if !self
            .state
            .run
            .is_some_and(|run| run.method == info.method)
        {
            self.close_run();
            self.state.run = Some(Run::new(info.method));
        }
        if let Some(run) = &mut self.state.run {
            run.answered = true;
        }
        self.follow_tls(info, Side::Client, repeated);
    }

    fn follow_tls(&mut self, info: &MethodInfo, side: Side, repeated: bool) {
        let Some(run) = &mut self.state.run else {
            return;
        };
        if run.method != info.method {
            return;
        }
        let track = match side {
            Side::Client => &mut run.client,
            Side::Server => &mut run.server,
        };
        if !repeated {
            track.continued = track.more;
            track.more = info.tls.is_some_and(|tls| tls.more_fragments);
        }
        track.data_seen |= info.tls.map_or(true, |tls| tls.has_tls_data);
        let Some(tls) = info.tls else {
            return;
        };
        if track.hello_seen || track.continued || tls.hello == TlsHello::NotSeen {
            return;
        }
        track.hello_seen = true;
        match tls.hello {
            TlsHello::Client(versions) => {
                self.client_tls.extend(versions);
                self.client_tls_unknown |= versions.has_unrecognised();
            }
            TlsHello::Server(version) => self.server_tls.insert(version),
            TlsHello::Undetermined | TlsHello::NotSeen => match side {
                Side::Client => self.client_tls_unknown = true,
                Side::Server => self.server_tls_unknown = true,
            },
        }
    }

    fn result(&mut self, info: &EapInfo) {
        let result = (info.code, info.identifier);
        if self.state.previous_result == Some(result) {
            self.repeats = self.repeats.saturating_add(1);
            return;
        }
        if info.code == Code::Success {
            self.successes = self.successes.saturating_add(1);
            self.judge_success(info.identifier);
        } else {
            self.failures = self.failures.saturating_add(1);
        }
        let response = self.state.response;
        self.begin(false);
        self.state.previous_result = Some(result);
        self.state.previous_response = response;
    }

    fn judge_success(&mut self, identifier: u8) {
        let state = self.state;
        // A Success repeats the identifier of the last Response (RFC 3748
        // section 4.2). Some servers add one or two, which wpa_supplicant
        // accepts, but it looks the same if one or two rounds are missing from
        // the input.
        let seamless =
            !state.gap && state.request.map_or(true, |last| last.identifier == identifier);
        match state.run {
            Some(run) if run.answered => {
                self.succeeded.insert(run.method);
                self.success_before_handshake |= seamless
                    && run.method.is_tls_based()
                    && run.start_seen
                    && !run.server.data_seen;
            }
            _ => {
                // An open Request means that a Response is missing from the
                // input, or that the server did not wait for it.
                let complete = seamless
                    && (state.started || state.nak_seen)
                    && (state.request.is_none() || state.request_answered);
                if complete {
                    self.success_without_method = true;
                } else {
                    self.success_unexplained = true;
                }
            }
        }
    }

    /// Ends the conversation. `started` says whether the beginning of the next
    /// one was seen.
    fn begin(&mut self, started: bool) {
        self.close_run();
        self.state = Conversation {
            started,
            ..Conversation::default()
        };
    }

    fn close_run(&mut self) {
        if let Some(run) = self.state.run.take() {
            self.client_tls_unknown |= run.lacks_hello(Side::Client);
            self.server_tls_unknown |= run.lacks_hello(Side::Server);
        }
    }

    fn note(&mut self, anomaly: Anomaly) {
        self.anomalies |= anomaly.bit();
    }

    fn note_unreadable(&mut self, error: Error) {
        self.note_error(error);
        self.state.gap = true;
    }

    fn note_error(&mut self, error: Error) {
        self.malformed = self.malformed.saturating_add(1);
        self.first_error.get_or_insert(error);
    }

    fn note_switch(&mut self, refused: Method, offered: Method) {
        let switch = Switch { refused, offered };
        if refused == offered || self.switches.contains(&Some(switch)) {
            return;
        }
        match self.switches.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(switch),
            None => self.switches_overflowed = true,
        }
    }
}

fn kind_of(body: &Body) -> Option<Kind> {
    Some(match body {
        Body::None => return None,
        Body::Identity(_) => Kind::Identity,
        Body::Notification => Kind::Notification,
        Body::Nak(_) => Kind::Nak,
        Body::Method(info) => Kind::Method(info.method),
    })
}
