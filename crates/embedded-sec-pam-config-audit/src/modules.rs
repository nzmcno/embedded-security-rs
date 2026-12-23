//! The modules that this crate knows, and what they can return.
//!
//! The modules of Linux-PAM are classed by their manual pages and source. Others are
//! classed by their documentation or by general knowledge; `docs/design.md` says which.

use crate::control::{
    ACCT_EXPIRED, AUTH_ERR, IGNORE, INCOMPLETE, MODULE_UNKNOWN, PERM_DENIED, SUCCESS,
};
use crate::finding::Stack;
use crate::policy::{Policy, Version};
use crate::text::{is_writable, split_path, Word, Words};

/// What a module says about somebody, in the stacks `auth` and `account`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Always yes.
    Permit,
    /// Usually yes, without a check of a proof (or, for `account`, of the dates of the
    /// account).
    Pass,
    /// Neither yes nor no.
    Quiet,
    /// Always no.
    Refuse,
    /// Yes only after a check of a password, a key or a similar proof. In `account`, a
    /// check whether the account may be used.
    Check,
    /// Yes if a condition holds that proves nothing.
    Condition,
    /// The same, and it can also stay silent.
    ConditionOrQuiet,
    /// Silent for some users and no for the others, as `pam_wheel`.
    Member,
    /// Not known.
    Unknown,
    /// Always the same failure.
    Fails,
    /// Start of a substack. Not a module.
    Marker,
    /// Lines that were not given. Anything can happen here.
    Gap,
}

/// Whether attempts can guess the proof of a [`Role::Check`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guess {
    /// A key, a card or a finger.
    No,
    /// A password that this device checks.
    Local,
    /// A password that another machine checks, which can count the attempts.
    Server,
}

/// What a [`Role::Condition`] looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Condition {
    /// The user name that somebody claims, or an address.
    Claimed,
    /// The user who runs the program.
    Caller,
    /// Members of a group.
    Members,
    /// Everybody who is not in a group.
    Others,
    /// An earlier login.
    Recent,
    /// No key is set up for this user.
    NoKey,
}

/// Part of a limit of failed attempts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Limit {
    None,
    /// Refuses if the account is locked.
    Gate,
    /// Counts a failure.
    Counter,
    /// Counts first and then refuses, as `pam_tally2`.
    Both,
}

const AUTH: u8 = 1;
const ACCOUNT: u8 = 2;
const PASSWORD: u8 = 4;
const SESSION: u8 = 8;
const ALL: u8 = AUTH | ACCOUNT | PASSWORD | SESSION;

pub(crate) struct Module {
    pub(crate) name: &'static str,
    /// Types that it offers.
    stacks: u8,
    auth: Role,
    account: Role,
    guess: Guess,
    since: Option<Version>,
    removed: Option<Version>,
}

impl Module {
    const fn new(name: &'static str, stacks: u8, auth: Role, account: Role) -> Self {
        Self {
            name,
            stacks,
            auth,
            account,
            guess: Guess::No,
            since: None,
            removed: None,
        }
    }

    /// A module for sessions or passwords only.
    const fn other(name: &'static str, stacks: u8) -> Self {
        Self::new(name, stacks, Role::Quiet, Role::Quiet)
    }

    const fn guess(mut self, guess: Guess) -> Self {
        self.guess = guess;
        self
    }

    const fn since(mut self, major: u8, minor: u8) -> Self {
        self.since = Some(Version::new(major, minor, 0));
        self
    }

    const fn removed(mut self, major: u8, minor: u8, patch: u8) -> Self {
        self.removed = Some(Version::new(major, minor, patch));
        self
    }

    pub(crate) const fn offers(&self, stack: Stack) -> bool {
        self.stacks & (1 << stack.index()) != 0
    }

    /// Whether it checks a proof of identity.
    pub(crate) fn is_check(&self) -> bool {
        self.auth == Role::Check
    }

    pub(crate) fn may_be_missing_yet(&self, policy: &Policy) -> bool {
        self.since
            .is_some_and(|version| policy.may_be_before(version))
    }

    pub(crate) fn may_be_removed(&self, policy: &Policy) -> bool {
        self.removed
            .is_some_and(|version| policy.may_be_since(version))
    }

    fn is_surely_removed(&self, policy: &Policy) -> bool {
        self.removed
            .is_some_and(|version| !policy.may_be_before(version))
    }
}

use Role::{
    Check, Condition as Conditional, ConditionOrQuiet, Member, Pass, Permit, Quiet, Refuse,
    Unknown,
};

/// Sorted by name.
pub(crate) const MODULES: &[Module] = &[
    Module::new("pam_access", ALL, Conditional, Pass),
    Module::other("pam_apparmor", SESSION),
    Module::new("pam_canonicalize_user", AUTH, Quiet, Quiet).since(1, 6),
    Module::new("pam_cap", AUTH, Pass, Quiet),
    Module::other("pam_ck_connector", SESSION),
    Module::other("pam_cracklib", PASSWORD).removed(1, 5, 0),
    Module::new("pam_debug", ALL, Permit, Permit),
    Module::new("pam_deny", ALL, Refuse, Refuse),
    Module::new("pam_echo", ALL, Pass, Pass),
    Module::other("pam_elogind", SESSION),
    Module::other("pam_env", AUTH | SESSION),
    Module::new("pam_exec", ALL, Unknown, Unknown),
    Module::other("pam_faildelay", AUTH),
    Module::new("pam_faillock", AUTH | ACCOUNT, Pass, Pass).since(1, 4),
    Module::new("pam_filter", ALL, Pass, Pass),
    Module::new("pam_fprintd", ALL, Check, Unknown),
    Module::new("pam_ftp", AUTH, Conditional, Quiet),
    Module::new("pam_gnome_keyring", ALL, Pass, Pass),
    Module::new("pam_google_authenticator", ALL, Check, Unknown).guess(Guess::Server),
    Module::other("pam_group", AUTH),
    Module::new("pam_issue", AUTH, Pass, Quiet),
    Module::other("pam_keyinit", AUTH | SESSION),
    Module::new("pam_krb5", ALL, Check, Check).guess(Guess::Server),
    Module::new("pam_kwallet5", ALL, Pass, Pass),
    Module::new("pam_lastlog", AUTH | ACCOUNT | SESSION, Pass, Pass),
    Module::other("pam_lastlog2", SESSION),
    Module::new("pam_ldap", ALL, Check, Check).guess(Guess::Server),
    Module::other("pam_limits", SESSION),
    Module::new("pam_listfile", ALL, ConditionOrQuiet, ConditionOrQuiet),
    Module::new("pam_localuser", ALL, Conditional, Conditional),
    Module::new("pam_loginuid", ACCOUNT | SESSION, Quiet, Pass),
    Module::other("pam_mail", AUTH | SESSION),
    Module::other("pam_mkhomedir", SESSION),
    Module::other("pam_motd", SESSION),
    Module::new("pam_mysql", ALL, Check, Check).guess(Guess::Local),
    Module::other("pam_namespace", SESSION),
    Module::other("pam_nologin", AUTH | ACCOUNT),
    Module::new("pam_oath", ALL, Check, Unknown).guess(Guess::Local),
    Module::new("pam_p11", ALL, Check, Unknown),
    Module::other("pam_passwdqc", PASSWORD),
    Module::new("pam_permit", ALL, Permit, Permit),
    Module::new("pam_pkcs11", ALL, Check, Unknown),
    Module::new("pam_pwdfile", ALL, Check, Pass).guess(Guess::Local),
    Module::other("pam_pwhistory", PASSWORD),
    Module::other("pam_pwquality", PASSWORD),
    Module::new("pam_radius_auth", ALL, Check, Pass).guess(Guess::Server),
    Module::new("pam_rhosts", AUTH, Conditional, Quiet),
    Module::new("pam_rhosts_auth", AUTH, Conditional, Quiet).removed(0, 99, 10),
    Module::new(
        "pam_rootok",
        AUTH | ACCOUNT | PASSWORD,
        Conditional,
        Conditional,
    ),
    Module::new("pam_script", ALL, Unknown, Unknown),
    Module::new("pam_securetty", AUTH | ACCOUNT, Pass, Pass),
    Module::other("pam_selinux", SESSION),
    Module::new(
        "pam_sepermit",
        AUTH | ACCOUNT,
        ConditionOrQuiet,
        ConditionOrQuiet,
    ),
    Module::other("pam_setquota", SESSION).since(1, 4),
    Module::new("pam_shells", AUTH | ACCOUNT, Pass, Pass),
    Module::new("pam_ssh_agent_auth", ALL, Check, Unknown),
    Module::new("pam_sss", ALL, Check, Check).guess(Guess::Server),
    Module::new("pam_stress", ALL, Pass, Pass),
    Module::new("pam_succeed_if", ALL, Conditional, Conditional),
    Module::other("pam_systemd", SESSION),
    Module::new("pam_systemd_home", ALL, Check, Check).guess(Guess::Local),
    Module::new("pam_tally", AUTH | ACCOUNT, Pass, Pass).removed(1, 5, 0),
    Module::new("pam_tally2", AUTH | ACCOUNT, Pass, Pass).removed(1, 5, 0),
    Module::new("pam_time", ACCOUNT, Quiet, Pass),
    Module::new("pam_timestamp", AUTH | SESSION, Conditional, Quiet),
    Module::other("pam_tty_audit", SESSION),
    Module::new("pam_u2f", ALL, Check, Unknown),
    Module::other("pam_umask", SESSION),
    Module::new("pam_unix", ALL, Check, Check).guess(Guess::Local),
    Module::new("pam_userdb", AUTH | ACCOUNT, Check, Pass).guess(Guess::Local),
    Module::new("pam_usertype", ALL, Conditional, Conditional).since(1, 4),
    Module::other("pam_warn", ALL),
    Module::new("pam_wheel", AUTH | ACCOUNT, Member, Member),
    Module::new("pam_winbind", ALL, Check, Check).guess(Guess::Server),
    Module::other("pam_wtmpdb", SESSION),
    Module::other("pam_xauth", SESSION),
    Module::new("pam_yubico", ALL, Check, Unknown),
];

/// What a name stands for.
#[derive(Clone, Copy)]
pub(crate) enum Found {
    Known(&'static Module),
    Unknown,
    /// No file that can be loaded has this name.
    NotLoadable,
}

impl Found {
    pub(crate) const fn name(self) -> Option<&'static str> {
        match self {
            Self::Known(module) => Some(module.name),
            Self::Unknown | Self::NotLoadable => None,
        }
    }

    pub(crate) fn is(self, name: &str) -> bool {
        self.name() == Some(name)
    }
}

/// Where a module comes from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    Usual,
    Unusual,
    Writable,
}

pub(crate) fn find(word: &Word<'_>) -> (Found, Origin) {
    let path = word.raw();
    let (directory, file) = split_path(path);
    let found = match file.strip_suffix(b".so") {
        Some(name) => MODULES
            .iter()
            .find(|module| module.name.as_bytes() == name)
            .map_or(Found::Unknown, Found::Known),
        // With a version number after the name, it can be a library.
        None if file.windows(4).any(|part| part == b".so.") => Found::Unknown,
        None => Found::NotLoadable,
    };
    (found, origin(path, directory))
}

fn origin(path: &[u8], directory: &[u8]) -> Origin {
    if is_writable(path) {
        return Origin::Writable;
    }
    // Linux-PAM replaces `$ISA` by the directory for the machine.
    let directory = directory.strip_suffix(b"$ISA").unwrap_or(directory);
    let directory = directory.strip_suffix(b"/").unwrap_or(directory);
    if directory.is_empty() && !path.starts_with(b"/") {
        return Origin::Usual;
    }
    let is_system = [
        "/lib/",
        "/lib32/",
        "/lib64/",
        "/usr/lib/",
        "/usr/lib32/",
        "/usr/lib64/",
        "/nix/store/",
    ]
    .iter()
    .any(|start| directory.starts_with(start.as_bytes()));
    if is_system && directory.ends_with(b"/security") {
        Origin::Usual
    } else {
        Origin::Unusual
    }
}

const fn bit(code: u8) -> u32 {
    1 << code
}

/// All results that are failures. `incomplete` is left out: it does not end a login.
const FAILURES: u32 = !(bit(SUCCESS) | bit(IGNORE) | bit(INCOMPLETE));

/// What one line of a stack can return.
#[derive(Clone, Copy)]
pub(crate) struct Behaviour {
    pub(crate) role: Role,
    /// The result for somebody who has no proof and fulfils no condition.
    pub(crate) usual: u8,
    /// All other results that are possible, one bit for each.
    pub(crate) others: u32,
    pub(crate) condition: Condition,
    pub(crate) limit: Limit,
    pub(crate) guess: Guess,
    /// Uses only a password that another module asked for.
    pub(crate) needs_password: bool,
    /// Can ask for a password.
    pub(crate) asks: bool,
}

impl Behaviour {
    pub(crate) const fn new(role: Role, stack: Stack) -> Self {
        let failure = match (role, stack) {
            (Role::Check, Stack::Account) => ACCT_EXPIRED,
            (Role::Member | Role::Fails, _) => PERM_DENIED,
            _ => AUTH_ERR,
        };
        let failures = FAILURES & !bit(failure);
        let (usual, others) = match role {
            Role::Permit => (SUCCESS, 0),
            Role::Pass => (SUCCESS, FAILURES | bit(IGNORE)),
            Role::Quiet => (IGNORE, FAILURES),
            Role::Check | Role::Condition => (failure, failures | bit(SUCCESS)),
            Role::ConditionOrQuiet | Role::Unknown => {
                (failure, failures | bit(SUCCESS) | bit(IGNORE))
            }
            Role::Member => (failure, failures | bit(IGNORE)),
            Role::Refuse | Role::Fails | Role::Marker | Role::Gap => (failure, 0),
        };
        Self {
            role,
            usual,
            others,
            condition: Condition::Claimed,
            limit: Limit::None,
            guess: Guess::No,
            needs_password: false,
            asks: matches!(role, Role::Unknown | Role::Gap),
        }
    }

    /// A module that cannot be loaded or does not offer the type.
    const fn not_loaded(stack: Stack) -> Self {
        let mut behaviour = Self::new(Role::Fails, stack);
        behaviour.usual = MODULE_UNKNOWN;
        behaviour
    }
}

/// What a line with this module can return.
pub(crate) fn behaviour(
    found: Found,
    stack: Stack,
    args: Words<'_>,
    policy: &Policy,
) -> Behaviour {
    let module = match found {
        Found::Known(module) => module,
        Found::Unknown => return Behaviour::new(Role::Unknown, stack),
        Found::NotLoadable => return Behaviour::not_loaded(stack),
    };
    if !module.offers(stack) || module.is_surely_removed(policy) {
        return Behaviour::not_loaded(stack);
    }
    let role = match stack {
        Stack::Auth => module.auth,
        Stack::Account => module.account,
        // These stacks are not judged as a whole.
        Stack::Password | Stack::Session => return Behaviour::new(Role::Quiet, stack),
    };
    let has = |name: &str| args.has(|word| word.is(name));
    let mut behaviour = Behaviour::new(role, stack);
    behaviour.guess = module.guess;
    behaviour.asks |= module.guess != Guess::No;
    match module.name {
        "pam_access" | "pam_localuser" if role == Role::Condition => {
            behaviour.usual = PERM_DENIED;
            behaviour.others = (FAILURES | bit(SUCCESS)) & !bit(PERM_DENIED);
        }
        "pam_nologin" if has("successok") => behaviour = Behaviour::new(Role::Pass, stack),
        "pam_debug" => {
            let option = match stack {
                Stack::Auth => "auth=",
                _ => "acct=",
            };
            if args.has(|word| word.starts_with(option)) {
                behaviour = Behaviour::new(Role::Unknown, stack);
            }
        }
        "pam_ftp" => behaviour.asks = true,
        "pam_exec" => {
            behaviour.asks = args.has(|word| word.is_ignoring_case("expose_authtok"));
        }
        "pam_faillock" if stack == Stack::Auth => {
            // The last mode counts. Without one, it is `preauth`.
            let is_counter = args.fold(false, |is_counter, word| {
                word.is("authfail") || (is_counter && !word.is("preauth") && !word.is("authsucc"))
            });
            if is_counter {
                behaviour = Behaviour::new(Role::Quiet, stack);
                behaviour.limit = Limit::Counter;
            } else {
                behaviour.limit = Limit::Gate;
            }
        }
        "pam_tally" | "pam_tally2" if stack == Stack::Auth => behaviour.limit = Limit::Both,
        "pam_rootok" => behaviour.condition = Condition::Caller,
        "pam_succeed_if" | "pam_usertype" if has("use_uid") => {
            behaviour.condition = Condition::Caller;
        }
        "pam_timestamp" => behaviour.condition = Condition::Recent,
        "pam_wheel" => {
            let has_trust = has("trust");
            if has_trust {
                behaviour.others |= bit(SUCCESS);
            }
            behaviour.condition = if has_trust && has("deny") {
                Condition::Others
            } else {
                Condition::Members
            };
        }
        "pam_u2f" | "pam_yubico" if has("alwaysok") => {
            behaviour = Behaviour::new(Role::Permit, stack);
        }
        "pam_u2f" | "pam_yubico" if has("nouserok") || has("nullok") => {
            // Depending on the version, success or `ignore` for a user without a key.
            behaviour = Behaviour::new(Role::ConditionOrQuiet, stack);
            behaviour.condition = Condition::NoKey;
        }
        _ => {}
    }
    if behaviour.role == Role::Check {
        behaviour.needs_password = args.has(|word| word.starts_with("use_first_pass"));
        if can_be_quiet(module, stack, args) {
            behaviour.others |= bit(IGNORE);
        }
    }
    behaviour
}

/// Whether a check stays silent for some users or errors, so that a stack goes on as if
/// it did not exist.
fn can_be_quiet(module: &Module, stack: Stack, args: Words<'_>) -> bool {
    match module.name {
        // They never return `ignore`.
        "pam_unix" | "pam_userdb" => false,
        // For everybody who did not log in with Kerberos.
        "pam_krb5" if stack == Stack::Account => true,
        // Without a card, unless its own file asks for one.
        "pam_pkcs11" => true,
        _ => args.has(|word| {
            [
                "ignore_unknown_user",
                "ignore_authinfo_unavail",
                "ignore_root",
                "localifdown",
                "minimum_uid=",
                "nullok",
            ]
            .iter()
            .any(|option| word.starts_with(option))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text::Rules;

    fn look(line: &str, stack: Stack) -> (Found, Origin, Behaviour) {
        let rule = Rules::new(line.as_bytes()).next().expect("a rule");
        let mut words = rule.words();
        let (found, origin) = find(&words.next().expect("a module"));
        let behaviour = behaviour(found, stack, words, &Policy::new());
        (found, origin, behaviour)
    }

    fn returns(line: &str, stack: Stack, code: u8) -> bool {
        let behaviour = look(line, stack).2;
        behaviour.usual == code || behaviour.others & bit(code) != 0
    }

    #[test]
    fn table_is_sorted_and_consistent() {
        assert!(MODULES
            .windows(2)
            .all(|pair| pair[0].name.as_bytes() < pair[1].name.as_bytes()));
        for module in MODULES {
            assert!(module.name.starts_with("pam_"), "{}", module.name);
            assert!(module.stacks & ALL != 0, "{}", module.name);
            // Only a check has a proof that can be guessed.
            assert!(
                module.guess == Guess::No || module.auth == Role::Check,
                "{}",
                module.name
            );
        }
    }

    #[test]
    fn names_and_paths() {
        for (path, name, expected) in [
            ("pam_unix.so", Some("pam_unix"), Origin::Usual),
            ("$ISA/pam_unix.so", Some("pam_unix"), Origin::Usual),
            ("/lib/security/pam_unix.so", Some("pam_unix"), Origin::Usual),
            ("/lib/security/$ISA/pam_unix.so", Some("pam_unix"), Origin::Usual),
            ("/usr/lib/arm-linux-gnueabihf/security/pam_env.so", Some("pam_env"), Origin::Usual),
            ("/opt/a/pam_unix.so", Some("pam_unix"), Origin::Unusual),
            ("/pam_unix.so", Some("pam_unix"), Origin::Unusual),
            ("a/pam_unix.so", Some("pam_unix"), Origin::Unusual),
            ("/tmp/pam_unix.so", Some("pam_unix"), Origin::Writable),
            ("../pam_unix.so", Some("pam_unix"), Origin::Writable),
            ("pam_vendor.so", None, Origin::Usual),
        ] {
            let (found, origin, _) = look(path, Stack::Auth);
            assert_eq!(found.name(), name, "{path}");
            assert!(origin == expected, "{path}");
            assert!(!matches!(found, Found::NotLoadable), "{path}");
        }
        for path in ["pam_unix", "pam_unix.so\r", "PAM_UNIX.SO", "/lib/security/"] {
            assert!(matches!(look(path, Stack::Auth).0, Found::NotLoadable), "{path}");
        }
        assert!(matches!(look("pam_unix.so.1", Stack::Auth).0, Found::Unknown));
    }

    #[test]
    fn results() {
        for (line, stack, usual) in [
            ("pam_permit.so", Stack::Auth, SUCCESS),
            ("pam_deny.so", Stack::Auth, AUTH_ERR),
            ("pam_unix.so", Stack::Auth, AUTH_ERR),
            ("pam_unix.so", Stack::Account, ACCT_EXPIRED),
            ("pam_env.so", Stack::Auth, IGNORE),
            ("pam_env.so", Stack::Account, MODULE_UNKNOWN),
            ("pam_securetty.so", Stack::Account, SUCCESS),
            ("pam_issue.so", Stack::Auth, SUCCESS),
            ("pam_nologin.so", Stack::Auth, IGNORE),
            ("pam_nologin.so successok", Stack::Auth, SUCCESS),
            ("pam_faillock.so", Stack::Auth, SUCCESS),
            ("pam_faillock.so preauth", Stack::Auth, SUCCESS),
            ("pam_faillock.so preauth authfail deny=3", Stack::Auth, IGNORE),
            ("pam_faillock.so authfail authsucc", Stack::Auth, SUCCESS),
            ("pam_wheel.so", Stack::Auth, PERM_DENIED),
            ("pam_vendor.so", Stack::Auth, AUTH_ERR),
            ("pam_u2f.so alwaysok", Stack::Auth, SUCCESS),
        ] {
            assert_eq!(look(line, stack).2.usual, usual, "{line}");
        }
        assert!(!returns("pam_unix.so nullok", Stack::Auth, IGNORE));
        assert!(!returns("pam_sss.so", Stack::Auth, IGNORE));
        assert!(returns("pam_sss.so ignore_unknown_user", Stack::Auth, IGNORE));
        // Without a database it is an error, not silence.
        assert!(!returns("pam_userdb.so", Stack::Auth, IGNORE));
        assert!(returns("pam_krb5.so", Stack::Account, IGNORE));
        assert!(!returns("pam_krb5.so", Stack::Auth, IGNORE));
        assert!(returns("pam_krb5.so ignore_root", Stack::Auth, IGNORE));
        assert!(returns("pam_pkcs11.so", Stack::Auth, IGNORE));
        assert!(!returns("pam_wheel.so", Stack::Auth, SUCCESS));
        assert!(returns("pam_wheel.so trust", Stack::Auth, SUCCESS));
        assert!(!returns("pam_deny.so", Stack::Auth, SUCCESS));
        assert!(!returns("pam_vendor.so", Stack::Auth, INCOMPLETE));
    }

    #[test]
    fn removed_modules() {
        let old = Policy::new().with_version(Version::new(1, 3, 1));
        let new = Policy::new().with_version(Version::new(1, 5, 0));
        let (found, _, unknown) = look("pam_tally2.so deny=3", Stack::Auth);
        assert_eq!(unknown.usual, SUCCESS);
        let Found::Known(module) = found else {
            panic!("pam_tally2 is in the table");
        };
        assert!(!module.may_be_removed(&old) && module.may_be_removed(&Policy::new()));
        let rule = Rules::new(b"a").next().expect("a rule");
        assert_eq!(behaviour(found, Stack::Auth, rule.words(), &new).usual, MODULE_UNKNOWN);
        assert_eq!(behaviour(found, Stack::Auth, rule.words(), &old).usual, SUCCESS);
    }
}
