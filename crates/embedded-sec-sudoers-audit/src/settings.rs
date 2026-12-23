//! Options of `Defaults`, and what each state means.
//!
//! The names are those of sudo in December 2026, in alphabetical order. The judgement
//! is this crate's own.

use crate::finding::Severity;
use crate::finding::Severity::{High, Low, Medium};
use crate::text::Operator;

/// How an option is written.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form {
    /// `name` or `!name`
    Flag,
    /// `name=value`
    Text,
    /// `name=value` or `!name`
    TextOrOff,
    /// `name=value`, `name` or `!name`
    Choice,
    /// Also with `+=` and `-=`.
    List,
}

impl Form {
    /// Whether sudo accepts this. Otherwise it ignores the option with a warning.
    pub(crate) fn accepts(self, operator: Operator, is_negated: bool) -> bool {
        match operator {
            Operator::None => match self {
                Self::Flag | Self::Choice => true,
                Self::TextOrOff | Self::List => is_negated,
                Self::Text => false,
            },
            Operator::Set => self != Self::Flag,
            Operator::Add | Operator::Remove => self == Self::List,
        }
    }
}

/// What the audit does with an option.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// Does not change who gets which rights, or only makes things stricter.
    Plain,
    /// Can change the result, but is not judged.
    Review,
    /// A flag that lowers the protection in this state.
    Weak(bool, Severity),
    /// A path that must not lie where users can write.
    Path(Severity),
    Authenticate,
    EnvDelete,
    EnvKeep,
    EnvReset,
    ExemptGroup,
    /// `listpw` and `verifypw`
    ListPassword,
    LogFile,
    /// `rootpw`, `runaspw` and `targetpw`, as one bit each
    OtherPassword(u8),
    PasswordFeedback,
    Pty,
    RunasDefault,
    RunChroot,
    RunDirectory,
    SecurePath,
    Setenv,
    Syslog,
    SyslogPriority,
    TimestampTimeout,
    TimestampType,
    Tries,
    TtyTickets,
}

pub(crate) struct Known {
    pub(crate) name: &'static str,
    pub(crate) form: Form,
    pub(crate) role: Role,
}

macro_rules! settings {
    ($($name:ident $form:ident $role:expr;)*) => {
        /// In alphabetical order.
        pub(crate) const SETTINGS: &[Known] = &[
            $(Known { name: stringify!($name), form: Form::$form, role: $role },)*
        ];
    };
}

settings! {
    admin_flag TextOrOff Role::Plain;
    always_query_group_plugin Flag Role::Plain;
    always_set_home Flag Role::Plain;
    apparmor_profile Text Role::Plain;
    authenticate Flag Role::Authenticate;
    authfail_message Text Role::Plain;
    badpass_message Text Role::Plain;
    case_insensitive_group Flag Role::Plain;
    case_insensitive_user Flag Role::Plain;
    closefrom Text Role::Plain;
    closefrom_override Flag Role::Weak(true, Low);
    cmddenial_message Text Role::Plain;
    command_timeout TextOrOff Role::Plain;
    compress_io Flag Role::Plain;
    editor Text Role::Path(High);
    env_check List Role::EnvKeep;
    env_delete List Role::EnvDelete;
    env_editor Flag Role::Plain;
    env_file TextOrOff Role::Path(High);
    env_keep List Role::EnvKeep;
    env_reset Flag Role::EnvReset;
    exec_background Flag Role::Plain;
    exempt_group TextOrOff Role::ExemptGroup;
    fast_glob Flag Role::Weak(true, Low);
    fdexec Choice Role::Review;
    fqdn Flag Role::Plain;
    group_plugin Text Role::Review;
    ignore_audit_errors Flag Role::Plain;
    ignore_dot Flag Role::Weak(false, Low);
    ignore_iolog_errors Flag Role::Plain;
    ignore_local_sudoers Flag Role::Review;
    ignore_logfile_errors Flag Role::Plain;
    ignore_unknown_defaults Flag Role::Plain;
    insults Flag Role::Plain;
    intercept Flag Role::Plain;
    intercept_allow_setid Flag Role::Plain;
    intercept_authenticate Flag Role::Plain;
    intercept_type Text Role::Plain;
    intercept_verify Flag Role::Plain;
    iolog_dir Text Role::Path(Medium);
    iolog_file Text Role::Plain;
    iolog_flush Flag Role::Plain;
    iolog_group TextOrOff Role::Plain;
    iolog_mode Text Role::Plain;
    iolog_user TextOrOff Role::Plain;
    lecture Choice Role::Plain;
    lecture_file TextOrOff Role::Plain;
    lecture_status_dir Text Role::Plain;
    limitprivs Text Role::Plain;
    listpw Choice Role::ListPassword;
    log_allowed Flag Role::Weak(false, Low);
    log_denied Flag Role::Weak(false, Low);
    log_exit_status Flag Role::Plain;
    log_format Text Role::Plain;
    log_host Flag Role::Plain;
    log_input Flag Role::Plain;
    log_output Flag Role::Plain;
    log_passwords Flag Role::Plain;
    log_server_cabundle TextOrOff Role::Plain;
    log_server_keepalive Flag Role::Plain;
    log_server_peer_cert TextOrOff Role::Plain;
    log_server_peer_key TextOrOff Role::Plain;
    log_server_timeout TextOrOff Role::Plain;
    log_server_verify Flag Role::Weak(false, Low);
    log_servers List Role::Plain;
    log_stderr Flag Role::Plain;
    log_stdin Flag Role::Plain;
    log_stdout Flag Role::Plain;
    log_subcmds Flag Role::Plain;
    log_ttyin Flag Role::Plain;
    log_ttyout Flag Role::Plain;
    log_year Flag Role::Plain;
    logfile TextOrOff Role::LogFile;
    loglinelen TextOrOff Role::Plain;
    long_otp_prompt Flag Role::Plain;
    mail_all_cmnds Flag Role::Plain;
    mail_always Flag Role::Plain;
    mail_badpass Flag Role::Plain;
    mail_no_host Flag Role::Plain;
    mail_no_perms Flag Role::Plain;
    mail_no_user Flag Role::Plain;
    mailerflags TextOrOff Role::Plain;
    mailerpath TextOrOff Role::Path(High);
    mailfrom TextOrOff Role::Plain;
    mailsub Text Role::Plain;
    mailto TextOrOff Role::Plain;
    match_group_by_gid Flag Role::Plain;
    maxseq Text Role::Plain;
    netgroup_tuple Flag Role::Plain;
    noexec Flag Role::Plain;
    noninteractive_auth Flag Role::Plain;
    pam_acct_mgmt Flag Role::Weak(false, Low);
    pam_askpass_service Text Role::Review;
    pam_login_service Text Role::Review;
    pam_rhost Flag Role::Plain;
    pam_ruser Flag Role::Plain;
    pam_service Text Role::Review;
    pam_session Flag Role::Plain;
    pam_setcred Flag Role::Plain;
    pam_silent Flag Role::Plain;
    passprompt Text Role::Plain;
    passprompt_override Flag Role::Plain;
    passprompt_regex List Role::Plain;
    passwd_timeout TextOrOff Role::Plain;
    passwd_tries Text Role::Tries;
    path_info Flag Role::Plain;
    preserve_groups Flag Role::Weak(true, Low);
    privs Text Role::Plain;
    pwfeedback Flag Role::PasswordFeedback;
    requiretty Flag Role::Plain;
    restricted_env_file TextOrOff Role::Path(Medium);
    rlimit_as TextOrOff Role::Plain;
    rlimit_core TextOrOff Role::Plain;
    rlimit_cpu TextOrOff Role::Plain;
    rlimit_data TextOrOff Role::Plain;
    rlimit_fsize TextOrOff Role::Plain;
    rlimit_locks TextOrOff Role::Plain;
    rlimit_memlock TextOrOff Role::Plain;
    rlimit_nofile TextOrOff Role::Plain;
    rlimit_nproc TextOrOff Role::Plain;
    rlimit_rss TextOrOff Role::Plain;
    rlimit_stack TextOrOff Role::Plain;
    role Text Role::Plain;
    root_sudo Flag Role::Plain;
    rootpw Flag Role::OtherPassword(1);
    runas_allow_unknown_id Flag Role::Weak(true, Low);
    runas_check_shell Flag Role::Plain;
    runas_default Text Role::RunasDefault;
    runaspw Flag Role::OtherPassword(2);
    runchroot TextOrOff Role::RunChroot;
    runcwd TextOrOff Role::RunDirectory;
    secure_path TextOrOff Role::SecurePath;
    selinux Flag Role::Plain;
    set_home Flag Role::Plain;
    set_logname Flag Role::Plain;
    set_utmp Flag Role::Plain;
    setenv Flag Role::Setenv;
    shell_noargs Flag Role::Plain;
    stay_setuid Flag Role::Weak(true, Low);
    sudoedit_checkdir Flag Role::Weak(false, Medium);
    sudoedit_follow Flag Role::Weak(true, Medium);
    sudoers_locale Text Role::Plain;
    syslog Choice Role::Syslog;
    syslog_badpri TextOrOff Role::SyslogPriority;
    syslog_goodpri TextOrOff Role::SyslogPriority;
    syslog_maxlen Text Role::Plain;
    syslog_pid Flag Role::Plain;
    targetpw Flag Role::OtherPassword(4);
    timestamp_timeout TextOrOff Role::TimestampTimeout;
    timestamp_type Text Role::TimestampType;
    timestampdir Text Role::Path(High);
    timestampowner Text Role::Review;
    tty_tickets Flag Role::TtyTickets;
    type Text Role::Plain;
    umask TextOrOff Role::Review;
    umask_override Flag Role::Weak(true, Low);
    use_loginclass Flag Role::Plain;
    use_netgroups Flag Role::Plain;
    use_pty Flag Role::Pty;
    user_command_timeouts Flag Role::Plain;
    utmp_runas Flag Role::Plain;
    verifypw Choice Role::ListPassword;
    visiblepw Flag Role::Weak(true, Low);
}

/// Names that sudo-rs 0.2.16 reads, some of them only to ignore them.
const SUDO_RS: [&str; 35] = [
    "always_query_group_plugin",
    "always_set_home",
    "apparmor_profile",
    "editor",
    "env_check",
    "env_delete",
    "env_editor",
    "env_keep",
    "env_reset",
    "fqdn",
    "ignore_dot",
    "insults",
    "lecture",
    "log_allowed",
    "log_denied",
    "mail_badpass",
    "mailerpath",
    "match_group_by_gid",
    "noexec",
    "noninteractive_auth",
    "passwd_timeout",
    "passwd_tries",
    "pwfeedback",
    "rootpw",
    "runcwd",
    "secure_path",
    "setenv",
    "targetpw",
    "timestamp_timeout",
    "timestamp_type",
    "umask",
    "umask_override",
    "use_pty",
    "verifypw",
    "visiblepw",
];

/// Index in [`SETTINGS`].
pub(crate) fn find(name: &[u8]) -> Option<usize> {
    SETTINGS
        .iter()
        .position(|known| known.name.as_bytes() == name)
}

pub(crate) fn is_known_to_sudo_rs(name: &str) -> bool {
    SUDO_RS.contains(&name)
}

/// A number of minutes such as `15`, `2.5` or `-1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Minutes {
    /// Below 0: never ends.
    Never,
    /// Whole minutes; a fraction is rounded up.
    Some(u32),
}

pub(crate) fn minutes(text: &[u8]) -> Option<Minutes> {
    let (is_negative, digits) = match text {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        _ => (false, text),
    };
    let mut parts = digits.splitn(2, |&b| b == b'.');
    let whole = parts.next()?;
    let fraction = parts.next().unwrap_or_default();
    let is_number = |part: &[u8]| part.iter().all(u8::is_ascii_digit);
    if !is_number(whole) || !is_number(fraction) || whole.is_empty() && fraction.is_empty() {
        return None;
    }
    let mut value = 0_u32;
    for digit in whole {
        value = value
            .saturating_mul(10)
            .saturating_add(u32::from(digit.saturating_sub(b'0')));
    }
    if fraction.iter().any(|&b| b != b'0') {
        value = value.saturating_add(1);
    }
    Some(if is_negative && value > 0 {
        Minutes::Never
    } else {
        Minutes::Some(value)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted() {
        assert!(SETTINGS.windows(2).all(|pair| pair[0].name < pair[1].name));
        assert!(find(b"use_pty").is_some() && find(b"Use_pty").is_none());
        assert!(SUDO_RS.iter().all(|name| find(name.as_bytes()).is_some()));
    }

    #[test]
    fn forms() {
        assert!(Form::Flag.accepts(Operator::None, true));
        assert!(!Form::Flag.accepts(Operator::Set, false));
        assert!(!Form::Text.accepts(Operator::None, true));
        assert!(Form::TextOrOff.accepts(Operator::None, true));
        assert!(!Form::TextOrOff.accepts(Operator::None, false));
        assert!(Form::Choice.accepts(Operator::None, false));
        assert!(Form::List.accepts(Operator::Add, false));
        assert!(!Form::Choice.accepts(Operator::Add, false));
    }

    #[test]
    fn numbers() {
        for (text, value) in [
            ("0", Some(Minutes::Some(0))),
            ("-0", Some(Minutes::Some(0))),
            ("15", Some(Minutes::Some(15))),
            ("2.5", Some(Minutes::Some(3))),
            (".5", Some(Minutes::Some(1))),
            ("-1", Some(Minutes::Never)),
            ("-0.1", Some(Minutes::Never)),
            ("99999999999", Some(Minutes::Some(u32::MAX))),
            ("", None),
            (".", None),
            ("5m", None),
            ("1.2.3", None),
        ] {
            assert_eq!(minutes(text.as_bytes()), value, "{text}");
        }
    }
}
