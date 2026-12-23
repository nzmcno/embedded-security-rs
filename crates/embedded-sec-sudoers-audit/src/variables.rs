//! Environment variables that change what a program does.
//!
//! The lists are this crate's own, from general knowledge of loaders, shells and
//! interpreters.

use crate::path::matches;

/// They name code to load or to run, or change how a shell reads commands.
const DANGEROUS: [&str; 41] = [
    "BASHOPTS",
    "BASH_ENV",
    "CDPATH",
    "CLASSPATH",
    "ENV",
    "FPATH",
    "GCONV_PATH",
    "GETCONF_DIR",
    "GIT_EDITOR",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "HOSTALIASES",
    "IFS",
    "JAVA_TOOL_OPTIONS",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "LESSOPEN",
    "LOCPATH",
    "LUA_INIT",
    "MANPAGER",
    "NODE_OPTIONS",
    "NODE_PATH",
    "OPENSSL_CONF",
    "OPENSSL_MODULES",
    "PAGER",
    "PERL5DB",
    "PERL5LIB",
    "PERL5OPT",
    "PROMPT_COMMAND",
    "PS4",
    "PYTHONHOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "RUBYLIB",
    "RUBYOPT",
    "SHELLOPTS",
    "TAR_OPTIONS",
    "ZDOTDIR",
];

/// Every variable that begins like this counts as dangerous.
const DANGEROUS_STARTS: [&str; 4] = ["BASH_FUNC_", "GIT_CONFIG", "LD_", "_RLD"];

/// They name configuration files, editors or places for programs.
const WEAK: [&str; 7] = [
    "EDITOR",
    "HOME",
    "PATH",
    "SUDO_EDITOR",
    "TMPDIR",
    "VISUAL",
    "XDG_CONFIG_HOME",
];

/// Language, terminal, display and names.
const HARMLESS: [&str; 25] = [
    "COLORS",
    "COLORTERM",
    "DISPLAY",
    "HISTSIZE",
    "HOSTNAME",
    "KRB5CCNAME",
    "LANG",
    "LANGUAGE",
    "LC_*",
    "LINES",
    "LINGUAS",
    "LS_COLORS",
    "MAIL",
    "NO_COLOR",
    "PS1",
    "PS2",
    "SSH_AUTH_SOCK",
    "SSH_CLIENT",
    "SSH_CONNECTION",
    "SSH_TTY",
    "TERM",
    "TZ",
    "USERNAME",
    "XAUTHORITY",
    "XDG_CURRENT_DESKTOP",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Variable {
    Harmless,
    Unknown,
    Weak(&'static str),
    Dangerous(&'static str),
}

/// What it means to keep the variables that fit this pattern, in which `*` stands for
/// any text.
pub(crate) fn classify(pattern: &[u8]) -> Variable {
    let fits = |name: &&&str| matches(pattern, name.as_bytes());
    if let Some(name) = DANGEROUS.iter().find(fits) {
        return Variable::Dangerous(name);
    }
    let start = DANGEROUS_STARTS
        .iter()
        .find(|start| pattern.starts_with(start.as_bytes()));
    if let Some(start) = start {
        return Variable::Dangerous(start);
    }
    if let Some(name) = WEAK.iter().find(fits) {
        return Variable::Weak(name);
    }
    let is_harmless = HARMLESS
        .iter()
        .any(|harmless| matches(harmless.as_bytes(), pattern));
    if is_harmless {
        Variable::Harmless
    } else {
        Variable::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        for (pattern, class) in [
            ("LD_PRELOAD", Variable::Dangerous("LD_PRELOAD")),
            ("LD_BIND_NOW", Variable::Dangerous("LD_")),
            ("PYTHON*", Variable::Dangerous("PYTHONHOME")),
            ("*", Variable::Dangerous("BASHOPTS")),
            ("HOME", Variable::Weak("HOME")),
            ("LC_*", Variable::Harmless),
            ("LC_ALL", Variable::Harmless),
            ("LANG", Variable::Harmless),
            ("lang", Variable::Unknown),
            ("http_proxy", Variable::Unknown),
        ] {
            assert_eq!(classify(pattern.as_bytes()), class, "{pattern}");
        }
    }

    #[test]
    fn lists_are_sorted() {
        for list in [&DANGEROUS[..], &DANGEROUS_STARTS, &WEAK, &HARMLESS] {
            assert!(list.windows(2).all(|pair| pair[0] < pair[1]));
        }
    }
}
