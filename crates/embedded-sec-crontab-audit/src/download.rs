//! Arguments of programs that fetch files.

use crate::program::Downloader;
use crate::shell::{Command, Word};

/// Long options without a value that are often in front of an address.
const FLAGS: [&[u8]; 14] = [
    b"compressed",
    b"continue",
    b"fail",
    b"globoff",
    b"insecure",
    b"ipv4",
    b"ipv6",
    b"location",
    b"no-check-certificate",
    b"no-verbose",
    b"quiet",
    b"remote-name",
    b"show-error",
    b"silent",
];

/// What is fetched and how.
#[derive(Clone, Copy, Default)]
pub(crate) struct Request {
    /// The last address.
    pub(crate) address: Option<Word>,
    /// The name of the file, if it is given.
    pub(crate) file: Option<Word>,
    /// Goes to the output, not to a file.
    pub(crate) is_printed: bool,
    /// `-k` of curl. The long options are looked for in every command.
    pub(crate) checks_off: bool,
    /// Has a readable address without encryption.
    pub(crate) is_clear: bool,
    /// Has an address that is not readable, such as a variable.
    is_unknown: bool,
    /// An option switches the check off.
    is_insecure: bool,
}

impl Request {
    /// Whether somebody on the way can decide what arrives, as far as known.
    pub(crate) const fn is_open(&self) -> bool {
        self.checks_off
            || self.is_insecure
            || self.is_clear
            || self.is_unknown
            || self.address.is_none()
    }
}

/// How an address is protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Protection {
    Encrypted,
    /// The device itself.
    Local,
    Clear,
    Unknown,
}

fn protection(text: &[u8], expands: bool) -> Protection {
    let start = text.windows(3).position(|part| part == b"://");
    let (scheme, rest) = match start {
        Some(start) => (
            text.get(..start).unwrap_or_default(),
            text.get(start + 3..).unwrap_or_default(),
        ),
        None if expands => return Protection::Unknown,
        // Without a scheme it is http.
        None => (&b"http"[..], text),
    };
    if scheme.contains(&b'$') {
        return Protection::Unknown;
    }
    let is = |other: &[u8]| scheme.eq_ignore_ascii_case(other);
    if is(b"https") || is(b"sftp") || is(b"scp") || is(b"ftps") {
        return Protection::Encrypted;
    }
    let host = rest
        .split(|byte| b"/?#".contains(byte))
        .next()
        .unwrap_or_default();
    // Without `user:password@`.
    let host = host.rsplit(|&byte| byte == b'@').next().unwrap_or_default();
    // Without a port, unless it is an address in brackets.
    let host = if host.starts_with(b"[") {
        host
    } else {
        host.split(|&byte| byte == b':').next().unwrap_or_default()
    };
    let is_local = host.eq_ignore_ascii_case(b"localhost")
        || host.starts_with(b"[::1]")
        || (host.starts_with(b"127.")
            && host.iter().all(|byte| byte.is_ascii_digit() || *byte == b'.'));
    if is_local {
        Protection::Local
    } else {
        Protection::Clear
    }
}

/// Reads the arguments from `first` on.
pub(crate) fn read(
    buffer: &[u8],
    command: &Command,
    first: usize,
    downloader: &Downloader,
) -> Request {
    let mut request = Request::default();
    let mut uses_name = false;
    // The next word may be the value of an option.
    let mut may_be_value = false;
    let mut index = first;
    while let Some(word) = command.word(index) {
        index += 1;
        let text = word.of(buffer);
        let was_option = core::mem::replace(&mut may_be_value, false);
        if let Some(long) = text.strip_prefix(b"--") {
            let sign = long.iter().position(|&byte| byte == b'=');
            let name = long.get(..sign.unwrap_or(long.len())).unwrap_or_default();
            if name == downloader.long_output {
                request.file = match sign {
                    Some(sign) => Some(word.tail(long.len() - sign - 1)),
                    None => {
                        index += 1;
                        command.word(index - 1)
                    }
                };
                continue;
            }
            uses_name |= name.starts_with(b"remote-name");
            request.is_insecure |= matches!(
                long,
                b"insecure"
                    | b"no-check-certificate"
                    | b"no-verify-peer"
                    | b"no-verify-hostname"
                    | b"check-certificate=false"
            );
            may_be_value = sign.is_none() && !FLAGS.contains(&name);
            continue;
        }
        let letters = text.strip_prefix(b"-").unwrap_or_default();
        if !letters.is_empty() {
            let end = letters.iter().position(|letter| {
                *letter == downloader.output || downloader.values.contains(letter)
            });
            let flags = letters.get(..end.unwrap_or(letters.len())).unwrap_or_default();
            if downloader.is_curl {
                uses_name |= flags.contains(&b'O');
                request.checks_off |= flags.contains(&b'k');
            }
            if let Some(end) = end {
                let rest = letters.len() - end - 1;
                let value = if rest > 0 {
                    Some(word.tail(rest))
                } else {
                    index += 1;
                    command.word(index - 1)
                };
                if letters.get(end) == Some(&downloader.output) {
                    request.file = value;
                }
            }
            continue;
        }
        let has_scheme = text.windows(3).any(|part| part == b"://");
        if text.is_empty() || (was_option && !has_scheme) {
            continue;
        }
        request.address = Some(word);
        match protection(text, word.expands) {
            Protection::Clear => request.is_clear = true,
            Protection::Unknown => request.is_unknown = true,
            Protection::Encrypted | Protection::Local => {}
        }
    }
    let file = request.file.map(|word| word.of(buffer));
    if matches!(file, Some(b"-" | b"/dev/stdout")) {
        request.file = None;
        request.is_printed = true;
    } else {
        request.is_printed = downloader.prints && file.is_none() && !uses_name;
    }
    request
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::Program;
    use crate::shell;
    use std::string::String;

    /// Name of the file, `>` if printed; then `!` if open, `-` if in the clear.
    fn show(text: &str) -> String {
        let mut buffer = text.as_bytes().to_vec();
        buffer.resize(text.len() * 3, 0);
        let command = shell::read(&mut buffer, 0, text.len(), text.len());
        let name = command.word(0).unwrap().of(&buffer);
        let Program::Download(downloader) = Program::of(name) else {
            panic!("{text}");
        };
        let request = read(&buffer, &command, 1, downloader);
        let mut result = match request.file {
            Some(file) => String::from_utf8(file.of(&buffer).to_vec()).unwrap(),
            None => String::new(),
        };
        for (is_set, sign) in [
            (request.is_printed, '>'),
            (request.is_open(), '!'),
            (request.is_clear, '-'),
        ] {
            if is_set {
                result.push(sign);
            }
        }
        result
    }

    #[test]
    fn requests() {
        for (text, expected) in [
            ("curl https://a.example/x", ">"),
            ("curl http://a.example/x", ">!-"),
            ("curl a.example/x", ">!-"),
            ("curl -fsSL https://a.example/x", ">"),
            ("curl -skL https://a.example/x", ">!"),
            ("curl --insecure https://a.example/x", ">!"),
            ("curl -O https://a.example/x", ""),
            ("curl -so /b https://a.example/x", "/b"),
            ("curl -o/b https://a.example/x", "/b"),
            ("curl --output=/b https://a.example/x", "/b"),
            ("curl --max-time 5 https://a.example/x", ">"),
            ("curl --silent a.example/x", ">!-"),
            ("curl $X", ">!"),
            ("curl", ">!"),
            ("curl http://localhost:80/x http://127.0.0.1/y http://[::1]/z", ">"),
            ("curl http://localhost.a.example/x", ">!-"),
            ("curl http://localhost:b@a.example/x", ">!-"),
            ("curl http://b@localhost/x", ">"),
            ("wget https://a.example/x", ""),
            ("wget -qO- https://a.example/x", ">"),
            ("wget -q -O - http://a.example/x", ">!-"),
            ("wget --no-check-certificate -O /b https://a.example/x", "/b!"),
            ("wget -T 5 --output-document /b https://a.example/x", "/b"),
            ("uclient-fetch -O /b http://a.example/x", "/b!-"),
        ] {
            assert_eq!(show(text), expected, "{text}");
        }
    }
}
