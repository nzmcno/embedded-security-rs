//! `/etc/inetd.conf`.
//!
//! The rules for lines and addresses are those of the NetBSD, OpenBSD and FreeBSD
//! programs, the rules for quotes those of NetBSD. FreeBSD sees quotes only at the
//! start of a word, OpenBSD not at all. How BusyBox inetd reads its file is not
//! documented.

use crate::audit::{Auditor, Origin, MAX_DEPTH};
use crate::command::{is_blank, lines, split_words, Grammar, Span, Words};
use crate::finding::ClearTextService;
use crate::inittab::copy;
use crate::program::{basename, Program};
use crate::{Finding, FindingKind, Severity, MAX_LINE_LEN};

/// What the name or port of a service means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Named {
    ClearText(ClearTextService),
    Small,
    Other,
}

impl Named {
    /// Names, aliases and ports as they are usual in `/etc/services`.
    fn of(name: &[u8], udp: bool) -> Self {
        let port = port_number(name);
        let is = |names: &[&[u8]], ports: &[u32]| {
            names.iter().any(|known| name.eq_ignore_ascii_case(known))
                || port.is_some_and(|port| ports.contains(&port))
        };
        if is(&[b"telnet"], &[23]) {
            Self::ClearText(ClearTextService::Telnet)
        } else if is(&[b"ftp"], &[21]) {
            Self::ClearText(ClearTextService::Ftp)
        } else if is(&[b"tftp"], &[69]) {
            Self::ClearText(ClearTextService::Tftp)
        } else if is(&[b"finger"], &[79]) {
            Self::ClearText(ClearTextService::Finger)
        } else if is(
            &[
                b"echo",
                b"discard",
                b"sink",
                b"null",
                b"daytime",
                b"chargen",
                b"ttytst",
                b"source",
                b"time",
                b"timserver",
            ],
            &[7, 9, 13, 19, 37],
        ) {
            Self::Small
        } else if udp {
            // Ports 512 to 514 are other services over UDP.
            Self::Other
        } else if is(&[b"shell", b"cmd"], &[514]) {
            Self::ClearText(ClearTextService::Rsh)
        } else if is(&[b"login"], &[513]) {
            Self::ClearText(ClearTextService::Rlogin)
        } else if is(&[b"exec"], &[512]) {
            Self::ClearText(ClearTextService::Rexec)
        } else {
            Self::Other
        }
    }
}

/// Reads a decimal port. `None` if it is not one.
fn port_number(name: &[u8]) -> Option<u32> {
    if name.is_empty() {
        return None;
    }
    name.iter().try_fold(0u32, |port, &byte| {
        let digit = byte.is_ascii_digit().then(|| u32::from(byte - b'0'))?;
        port.checked_mul(10)?.checked_add(digit)
    })
}

/// The part in front of the first of these characters.
fn before<'a>(word: &'a [u8], marks: &[u8]) -> &'a [u8] {
    word.split(|byte| marks.contains(byte))
        .next()
        .unwrap_or_default()
}

fn is_socket_type(word: &[u8]) -> bool {
    let base = before(word, b",:");
    let known: [&[u8]; 5] = [b"stream", b"dgram", b"raw", b"rdm", b"seqpacket"];
    known.contains(&base)
}

/// The protocol without `rpc/`, `faith/` and buffer sizes.
fn base_protocol(word: &[u8]) -> &[u8] {
    let word = word
        .strip_prefix(b"rpc/")
        .or_else(|| word.strip_prefix(b"faith/"))
        .unwrap_or(word);
    before(word, b",")
}

fn is_protocol(word: &[u8]) -> bool {
    let base = base_protocol(word);
    if base == b"unix" {
        return true;
    }
    let version = base
        .strip_prefix(b"tcp")
        .or_else(|| base.strip_prefix(b"udp"));
    let known: [&[u8]; 4] = [b"", b"4", b"6", b"46"];
    version.is_some_and(|version| known.contains(&version))
}

fn is_wait(word: &[u8]) -> bool {
    let base = before(word, b".:/");
    base == b"wait" || base == b"nowait"
}

/// Whether the service runs as root. Other accounts with UID 0 cannot be
/// recognised here.
fn is_root(user: &[u8]) -> bool {
    let name = before(user, b".:/");
    name == b"root" || port_number(name) == Some(0)
}

/// Whether an indented line has the form of an entry of its own.
fn looks_like_entry(line: &[u8]) -> bool {
    let mut words = line
        .split(|&byte| is_blank(byte))
        .filter(|word| !word.is_empty())
        // `address:` in front of the service.
        .skip_while(|word| word.ends_with(b":"));
    words.nth(1).is_some_and(is_socket_type) && words.nth(3).is_some()
}

impl<F: FnMut(Finding)> Auditor<F> {
    pub(crate) fn check_inetd_conf(&mut self, bytes: &[u8]) {
        let mut carriage_return = false;
        // The entry that following indented lines belong to.
        let mut open: Option<(u32, Span)> = None;
        for line in lines(bytes) {
            self.line = Some(line.number);
            let text = line.span.of(bytes);
            if line.carriage_return && !carriage_return {
                carriage_return = true;
                self.report(Severity::Medium, FindingKind::CarriageReturn);
            }
            let is_comment = text.starts_with(b"#");
            if !is_comment && text.ends_with(b"\\") {
                self.report(Severity::Medium, FindingKind::LineContinuation);
            }

            let indented = text.first().is_some_and(|&byte| is_blank(byte));
            if let (true, Some((_, entry))) = (indented, open.as_mut()) {
                entry.end = line.span.end;
                if !text.iter().all(|&byte| is_blank(byte)) {
                    self.report(Severity::Medium, FindingKind::LineContinuation);
                    if looks_like_entry(text) {
                        self.check_entry(text);
                    }
                }
                continue;
            }
            self.close_entry(bytes, open.take());
            if !is_comment && !text.is_empty() {
                open = Some((line.number, line.span));
            }
        }
        self.close_entry(bytes, open);
    }

    fn close_entry(&mut self, bytes: &[u8], entry: Option<(u32, Span)>) {
        if let Some((number, span)) = entry {
            let current = self.line.replace(number);
            self.check_entry(span.of(bytes));
            self.line = current;
        }
    }

    fn check_entry(&mut self, entry: &[u8]) {
        let entry = self.check_nul(entry);
        let mut buffer = [0u8; MAX_LINE_LEN];
        let Some(text) = copy(entry, &mut buffer) else {
            self.report(Severity::High, FindingKind::LongLine);
            return;
        };
        let mut words = split_words(text, Grammar::Plain);
        let Some(first) = words.get(0) else {
            return;
        };
        let view: &[u8] = text;

        // `address:service`, or `address:` with the service as the next word.
        let first = first.of(view);
        if first.starts_with(b".") {
            self.report(Severity::Medium, FindingKind::Directive);
            return;
        }
        let mut base = 0usize;
        let mut service = first
            .rsplit(|&byte| byte == b':')
            .next()
            .unwrap_or_default();
        if service.is_empty() && first.ends_with(b":") {
            let Some(next) = words.get(1) else {
                self.report(Severity::Info, FindingKind::AddressLine);
                return;
            };
            base = 1;
            service = next.of(view);
        }
        if let Some(name) = service.strip_prefix(b"tcpmux/") {
            service = name.strip_prefix(b"+").unwrap_or(name);
        }

        let field = |index: usize| {
            words
                .get(base.saturating_add(index))
                .map(|span| span.of(view))
                .unwrap_or_default()
        };
        let socket_type = field(1);
        let protocol = field(2);
        let udp =
            base_protocol(protocol).starts_with(b"udp") || before(socket_type, b",:") == b"dgram";
        // NetBSD allows a comment directly behind the word, as in `on#comment`.
        let state = before(socket_type, b"#");
        let key_values = state == b"on" || state == b"off";
        let named = if state == b"off" {
            Named::Other
        } else {
            Named::of(service, udp)
        };
        let internal = field(5) == b"internal";
        let as_root = is_root(field(4));
        let count = words.len().saturating_sub(base);
        let has_known_values = (count < 2 || is_socket_type(socket_type))
            && (count < 3 || is_protocol(protocol))
            && (count < 4 || is_wait(field(3)));

        if key_values {
            self.report(Severity::High, FindingKind::KeyValueForm);
        } else {
            let needed = if internal { 6 } else { 7 };
            if count < needed {
                self.report(Severity::Medium, FindingKind::FieldCount);
            }
            if !has_known_values {
                self.report(Severity::Medium, FindingKind::FieldUnknown);
            }
        }
        match named {
            Named::ClearText(service) => {
                self.service(service);
                self.named = Some(service);
            }
            Named::Small => {
                let severity = if udp { Severity::Medium } else { Severity::Low };
                self.report(severity, FindingKind::SmallService { udp });
            }
            Named::Other if internal && !key_values => {
                self.report(Severity::Low, FindingKind::OtherInternal);
            }
            Named::Other => {}
        }
        if !key_values && !internal {
            if as_root {
                self.report(Severity::Medium, FindingKind::RunsAsRoot);
            }
            self.check_server(text, &mut words, base.saturating_add(5));
        }
        self.named = None;
    }

    /// Checks the program at index `server`. The word behind it is `argv[0]`.
    fn check_server(&mut self, text: &mut [u8], words: &mut Words, server: usize) {
        let name_index = server.saturating_add(1);
        let Some(path) = words.get(server) else {
            return;
        };
        let mut first = server;
        if let Some(name) = words.get(name_index) {
            let program = basename(path.of(text));
            // BusyBox selects the applet by argv[0], and tcpd starts argv[0].
            // For others argv[0] is only a name.
            if matches!(Program::of(program), Program::BusyBox) {
                // A `-` in front marks a login shell.
                if name.of(text).starts_with(b"-") {
                    let start = name.start.saturating_add(1);
                    words.set(name_index, Span { start, end: name.end });
                }
            } else if program != b"tcpd" {
                // But the path can be a link to BusyBox.
                let shown = name.of(text);
                let shown = basename(shown.strip_prefix(b"-").unwrap_or(shown));
                if Program::of(shown).is_listed() && !Program::of(program).is_listed() {
                    self.report(Severity::Medium, FindingKind::CommandUnclear);
                }
                words.set(name_index, path);
            }
            first = name_index;
        }
        self.check_command(text, words, first, Origin::Network, MAX_DEPTH);
        self.other_root = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports() {
        assert_eq!(port_number(b"23"), Some(23));
        assert_eq!(port_number(b"0023"), Some(23));
        assert_eq!(port_number(b"4294967295"), Some(u32::MAX));
        assert_eq!(port_number(b"4294967296"), None);
        assert_eq!(port_number(b""), None);
        assert_eq!(port_number(b"2x"), None);
    }

    #[test]
    fn service_names() {
        let telnet = Named::ClearText(ClearTextService::Telnet);
        assert!(Named::of(b"telnet", false) == telnet);
        assert!(Named::of(b"TELNET", false) == telnet);
        assert!(Named::of(b"023", false) == telnet);
        assert!(Named::of(b"514", false) == Named::ClearText(ClearTextService::Rsh));
        assert!(Named::of(b"514", true) == Named::Other);
        assert!(Named::of(b"19", true) == Named::Small);
        assert!(Named::of(b"ssh", false) == Named::Other);
        assert!(Named::of(b"", false) == Named::Other);
    }

    #[test]
    fn field_values() {
        for word in [&b"stream"[..], b"stream,10", b"stream:http", b"dgram"] {
            assert!(is_socket_type(word));
        }
        assert!(!is_socket_type(b"tcp"));
        for word in [
            &b"tcp"[..],
            b"tcp46",
            b"udp6",
            b"rpc/udp",
            b"faith/tcp6",
            b"tcp,rcvbuf=16384",
            b"unix",
        ] {
            assert!(is_protocol(word));
        }
        assert!(!is_protocol(b"tcp5"));
        assert!(!is_protocol(b""));
        for word in [&b"wait"[..], b"nowait.400", b"nowait:10", b"nowait/3/10"] {
            assert!(is_wait(word));
        }
        assert!(!is_wait(b"nowaiting"));
    }

    #[test]
    fn users() {
        for user in [&b"root"[..], b"root.wheel", b"root:adm", b"root/daemon", b"00"] {
            assert!(is_root(user));
        }
        for user in [&b"nobody"[..], b"nobody:root", b"rooter", b""] {
            assert!(!is_root(user));
        }
    }

    #[test]
    fn indented_entries() {
        assert!(looks_like_entry(b"  telnet stream tcp nowait root /x"));
        assert!(looks_like_entry(b" *: telnet stream tcp nowait root /x"));
        assert!(!looks_like_entry(b"  telnet stream tcp nowait root"));
        assert!(!looks_like_entry(b"  -a b c d e f g"));
    }
}
