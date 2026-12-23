//! Modules and their arguments, line by line.

use crate::finding::{Finding, FindingKind, Place, Report, Severity, Stack};
use crate::modules::{self, Found, Origin};
use crate::policy::{Policy, Version};
use crate::text::{is_writable, number, signed_number, Word, Words};

/// More failures in a row are too many, by NIST SP 800-63B-4, section 3.2.2.
const MANY_ATTEMPTS: u32 = 100;
/// `pam_faillock` keeps the number in 16 bits.
const LARGEST_DENY: u32 = 0xFFFF;
/// Seconds, seven days. `pam_faillock` does not accept a longer time.
const LONGEST: u32 = 604_800;

/// One line with a module.
pub(crate) struct ModuleLine<'a, 'r> {
    pub(crate) place: Place,
    /// `None` if the type is unknown.
    pub(crate) stack: Option<Stack>,
    pub(crate) args: Words<'a>,
    pub(crate) policy: &'r Policy,
    pub(crate) report: &'r mut dyn Report,
}

impl ModuleLine<'_, '_> {
    /// `is_whole` is false if a carriage return is part of a word. It has a finding of
    /// its own.
    pub(crate) fn audit(&mut self, module: &Word<'_>, is_whole: bool) {
        let (found, origin) = modules::find(module);
        let name = found.name();
        match origin {
            Origin::Usual => {}
            Origin::Unusual => self.add(name, Severity::Medium, FindingKind::ModulePath),
            Origin::Writable => self.add(name, Severity::High, FindingKind::ModuleWritable),
        }
        if self.args.has(|word| is_secret(word.raw())) {
            self.add(name, Severity::Medium, FindingKind::SecretInLine);
        }
        let module = match found {
            Found::Known(module) => module,
            Found::Unknown => {
                self.add(name, Severity::Low, FindingKind::ModuleUnknown);
                return;
            }
            Found::NotLoadable => {
                if is_whole {
                    self.add(name, Severity::Medium, FindingKind::ModuleName);
                }
                return;
            }
        };
        if module.may_be_removed(self.policy) {
            self.add(name, Severity::Medium, FindingKind::ModuleRemoved);
        }
        if module.may_be_missing_yet(self.policy) {
            self.add(name, Severity::Low, FindingKind::ModuleVersion);
        }
        if self.stack.is_some_and(|stack| !module.offers(stack)) {
            self.add(name, Severity::Medium, FindingKind::ModuleStack);
        }
        if let Some((severity, kind)) = self.logging(found) {
            self.add(name, severity, kind);
        }
        self.special(found);
    }

    fn add(&mut self, module: Option<&'static str>, severity: Severity, kind: FindingKind) {
        let mut finding = Finding::new(severity, kind).at(self.place).module(module);
        finding.stack = self.stack;
        self.report.add(finding);
    }

    fn has(&self, name: &str) -> bool {
        self.args.has(|word| word.is(name))
    }

    /// Options that write to a log.
    fn logging(&self, found: Found) -> Option<(Severity, FindingKind)> {
        let has_debug = self.args.has(|word| word.starts_with("debug"));
        let writes_secrets = match found.name() {
            // It logs the hash from the database and the one of the password.
            Some("pam_userdb") => has_debug || self.has("dump"),
            Some("pam_tty_audit") => self.has("log_passwd"),
            _ => false,
        };
        let is_check = matches!(found, Found::Known(module) if module.is_check());
        let has_audit = found.is("pam_unix") && self.args.has(|word| word.starts_with("audit"));
        if writes_secrets {
            Some((Severity::Medium, FindingKind::LogSecrets))
        } else if is_check && (has_debug || has_audit) {
            Some((Severity::Low, FindingKind::LogDebug))
        } else {
            None
        }
    }

    fn special(&mut self, found: Found) {
        let name = found.name();
        let is_auth = self.stack == Some(Stack::Auth);
        match name {
            Some("pam_unix") => self.unix(name),
            Some("pam_faillock") if is_auth => self.faillock(name),
            Some("pam_tally" | "pam_tally2") if is_auth => self.tally(name),
            Some("pam_exec") => self.program(name),
            Some("pam_script") => {
                self.add(name, Severity::Info, FindingKind::ProgramRuns);
                if self.has_writable("dir=") {
                    self.add(name, Severity::High, FindingKind::ProgramWritable);
                }
            }
            Some("pam_env") => self.env(name),
            Some("pam_listfile") => self.listfile(name),
            Some("pam_ldap") if is_auth && self.has("nullok") => {
                self.add(name, Severity::Medium, FindingKind::EmptyPassword);
            }
            Some("pam_u2f" | "pam_yubico" | "pam_google_authenticator") => {
                if self.has("alwaysok") {
                    self.add(name, Severity::Medium, FindingKind::FactorOff);
                } else if self.has("nouserok") || self.has("nullok") {
                    self.add(name, Severity::Medium, FindingKind::FactorOptional);
                }
            }
            _ => {}
        }
    }

    /// Whether the path after `option` is in a place where every user can write.
    fn has_writable(&self, option: &str) -> bool {
        self.args.has(|word| word.after(option).is_some_and(is_writable))
    }

    /// The last number after `option` that is not above `largest`.
    fn value(&mut self, module: Option<&'static str>, option: &str, largest: u32) -> Option<u32> {
        let mut value = None;
        let mut is_malformed = false;
        for text in self.args.filter_map(|word| word.after(option)) {
            match signed_number(text).filter(|number| *number <= largest) {
                Some(number) => value = Some(number),
                // Only `pam_faillock` knows the word, and only here.
                None if text == b"never" && option == "unlock_time=" && largest == LONGEST => {
                    value = Some(0);
                }
                None => is_malformed = true,
            }
        }
        if is_malformed {
            self.add(module, Severity::Low, FindingKind::AttemptsValue);
        }
        value
    }

    fn unix(&mut self, name: Option<&'static str>) {
        // The module compares only the beginning of an option.
        let args = self.args;
        let has = |option: &str| args.has(|word| word.starts_with(option));
        match self.stack {
            Some(Stack::Auth) if has("nullok") => {
                self.add(name, Severity::Medium, FindingKind::EmptyPassword);
            }
            Some(Stack::Account) if has("broken_shadow") || has("no_pass_expiry") => {
                self.add(name, Severity::Low, FindingKind::ExpiryIgnored);
            }
            Some(Stack::Password) => {
                self.hash(name);
                if self.args.has(|word| {
                    word.after("remember=")
                        .and_then(number)
                        .is_some_and(|count| count > 0)
                }) {
                    self.add(name, Severity::Low, FindingKind::HashRemember);
                }
            }
            _ => {}
        }
    }

    /// The scheme for new passwords.
    fn hash(&mut self, name: Option<&'static str>) {
        // The last scheme counts.
        let scheme = self.args.filter_map(|word| Scheme::read(&word)).last();
        let rounds = self
            .args
            .filter_map(|word| word.after("rounds=").and_then(number))
            .last();
        let since = match scheme {
            Some(Scheme::Yescrypt) => Some(Version::new(1, 4, 0)),
            Some(Scheme::Bcrypt { is_new_name: true }) => Some(Version::new(1, 7, 4)),
            _ => None,
        };
        if since.is_some_and(|version| self.policy.may_be_before(version)) {
            self.add(name, Severity::Medium, FindingKind::OptionVersion);
        }
        let finding = match scheme {
            None => {
                // Without login.defs, it is DES before 1.7.3.
                let severity = if self.policy.may_be_before(Version::new(1, 7, 3)) {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                Some((severity, FindingKind::HashUnset))
            }
            Some(Scheme::Md5) => Some((Severity::Medium, FindingKind::HashWeak)),
            Some(Scheme::Bigcrypt) => Some((Severity::High, FindingKind::HashWeak)),
            // Fewer than 1000 rounds are not accepted, the default is 5000.
            Some(Scheme::Sha2) => match rounds.filter(|rounds| *rounds >= 1000).unwrap_or(5000) {
                0..=4999 => Some((Severity::Medium, FindingKind::HashRounds)),
                5000..=99_999 => Some((Severity::Low, FindingKind::HashRounds)),
                _ => None,
            },
            Some(Scheme::Bcrypt { .. }) => (rounds.unwrap_or(5) < 10)
                .then_some((Severity::Medium, FindingKind::HashRounds)),
            Some(Scheme::Yescrypt) => (rounds.unwrap_or(5) < 5)
                .then_some((Severity::Low, FindingKind::HashRounds)),
        };
        if let Some((severity, kind)) = finding {
            self.add(name, severity, kind);
        }
    }

    fn faillock(&mut self, name: Option<&'static str>) {
        let deny = self.value(name, "deny=", u32::MAX);
        let interval = self.value(name, "fail_interval=", LONGEST);
        let unlock = self.value(name, "unlock_time=", LONGEST);
        let locks_root = self.args.has(|word| word.starts_with("even_deny_root"));
        if deny.is_none() {
            self.add(name, Severity::Info, FindingKind::AttemptsFile);
        }
        // The module takes the lower 16 bits, so a large number can become a 0.
        let is_off = deny.is_some_and(|deny| deny == 0 || deny > LARGEST_DENY);
        let is_off = is_off || interval == Some(0);
        self.limit(name, is_off, deny, unlock == Some(0) || locks_root);
        if self.has_writable("dir=") || self.has_writable("conf=") {
            self.add(name, Severity::Medium, FindingKind::AttemptsDirectory);
        }
    }

    fn tally(&mut self, name: Option<&'static str>) {
        let deny = self.value(name, "deny=", u32::MAX);
        let unlock = self.value(name, "unlock_time=", u32::MAX);
        // `root_unlock_time` implies `even_deny_root`.
        let locks_root = self.args.has(|word| {
            word.starts_with("even_deny_root") || word.starts_with("root_unlock_time=")
        });
        // The number is kept in 16 bits here, too.
        let is_off = deny.map_or(true, |deny| deny == 0 || deny > LARGEST_DENY);
        self.limit(name, is_off, deny, unlock.unwrap_or(0) == 0 || locks_root);
        if self.has_writable("file=") {
            self.add(name, Severity::Medium, FindingKind::AttemptsDirectory);
        }
        if self.has("onerr=succeed") {
            self.add(name, Severity::Low, FindingKind::ListError);
        }
    }

    fn limit(
        &mut self,
        name: Option<&'static str>,
        is_off: bool,
        deny: Option<u32>,
        locks_out: bool,
    ) {
        if is_off {
            self.add(name, Severity::Medium, FindingKind::AttemptsOff);
            return;
        }
        if deny.is_some_and(|deny| deny > MANY_ATTEMPTS) {
            self.add(name, Severity::Low, FindingKind::AttemptsMany);
        }
        if locks_out {
            self.add(name, Severity::Low, FindingKind::LockOut);
        }
    }

    fn env(&mut self, name: Option<&'static str>) {
        let value = self
            .args
            .filter_map(|word| word.after("user_readenv="))
            .last();
        let is_on = match value {
            // What is no number counts as 0.
            Some(text) => signed_number(text).unwrap_or(0) != 0,
            None => self.policy.may_be_before(Version::new(1, 4, 0)),
        };
        if is_on {
            self.add(name, Severity::Medium, FindingKind::EnvUser);
        }
    }

    fn listfile(&mut self, name: Option<&'static str>) {
        let ignores_errors =
            self.has("onerr=succeed") || self.has("errok") || self.has("errsucceed");
        if ignores_errors {
            // If the list names those who are refused, only the refusal is lost.
            let severity = if self.has("sense=deny") {
                Severity::Low
            } else {
                Severity::Medium
            };
            self.add(name, severity, FindingKind::ListError);
        }
    }

    /// `pam_exec`: its own options come first, then the program and what it gets.
    fn program(&mut self, name: Option<&'static str>) {
        self.add(name, Severity::Info, FindingKind::ProgramRuns);
        let mut gets_password = false;
        let mut args = self.args;
        let program = args.find(|word| {
            let is_own = ["debug", "stdout", "seteuid", "quiet", "quiet_log"]
                .iter()
                .any(|option| word.is_ignoring_case(option))
                || after_ignoring_case(word.raw(), "log=").is_some()
                || after_ignoring_case(word.raw(), "type=").is_some();
            let is_password = word.is_ignoring_case("expose_authtok");
            gets_password |= is_password;
            !is_own && !is_password
        });
        if !program.is_some_and(|word| word.raw().starts_with(b"/")) {
            self.add(name, Severity::Medium, FindingKind::ProgramPath);
        }
        // The program can be a shell that runs one of the other words.
        if program
            .into_iter()
            .chain(args)
            .any(|word| is_writable(word.raw()))
        {
            self.add(name, Severity::High, FindingKind::ProgramWritable);
        }
        if gets_password && matches!(self.stack, None | Some(Stack::Auth | Stack::Password)) {
            self.add(name, Severity::Medium, FindingKind::ProgramPassword);
        }
    }
}

/// Hash schemes of `pam_unix`.
#[derive(Clone, Copy)]
enum Scheme {
    Md5,
    Bigcrypt,
    Sha2,
    Bcrypt { is_new_name: bool },
    /// Also with GOST.
    Yescrypt,
}

impl Scheme {
    fn read(word: &Word<'_>) -> Option<Self> {
        [
            ("md5", Self::Md5),
            ("bigcrypt", Self::Bigcrypt),
            ("sha256", Self::Sha2),
            ("sha512", Self::Sha2),
            ("blowfish", Self::Bcrypt { is_new_name: false }),
            ("bcrypt", Self::Bcrypt { is_new_name: true }),
            ("yescrypt", Self::Yescrypt),
            ("gost_yescrypt", Self::Yescrypt),
        ]
        .into_iter()
        .find(|(name, _)| word.starts_with(name))
        .map(|(_, scheme)| scheme)
    }
}

/// What follows `prefix`, whatever the letter case.
fn after_ignoring_case<'a>(text: &'a [u8], prefix: &str) -> Option<&'a [u8]> {
    let (start, rest) = text.split_at_checked(prefix.len())?;
    start
        .eq_ignore_ascii_case(prefix.as_bytes())
        .then_some(rest)
}

/// Whether an argument gives a password or a key.
fn is_secret(argument: &[u8]) -> bool {
    let dashes = argument.iter().take_while(|byte| **byte == b'-').count();
    let argument = argument.get(dashes..).unwrap_or_default();
    // The secret of one-time codes is usually a path here.
    let is_path = |value: &[u8]| matches!(value.first(), Some(b'/' | b'$' | b'~'));
    [
        "passwd=",
        "password=",
        "pass=",
        "bindpw=",
        "rootbindpw=",
        "key=",
        "apikey=",
        "token=",
    ]
    .iter()
    .any(|name| after_ignoring_case(argument, name).is_some_and(|value| !value.is_empty()))
        || after_ignoring_case(argument, "secret=")
            .is_some_and(|value| !value.is_empty() && !is_path(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secrets() {
        for argument in [
            "passwd=a",
            "PASSWD=/a",
            "--password=a",
            "secret=a",
            "bindpw=a",
            "key=/a",
        ] {
            assert!(is_secret(argument.as_bytes()), "{argument}");
        }
        for argument in [
            "",
            "--",
            "passwd=",
            "secret=/a",
            "secret=${HOME}/a",
            "file=a",
            "passwords=a",
            "try_first_pass",
        ] {
            assert!(!is_secret(argument.as_bytes()), "{argument}");
        }
    }
}
