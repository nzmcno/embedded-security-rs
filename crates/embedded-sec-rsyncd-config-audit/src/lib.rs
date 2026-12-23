//! Audit of an `rsyncd.conf` that the owner of a device supplies.
//!
//! [`audit`] reads the text of the configuration, and optionally the texts of the
//! secrets files, and returns typed [`Findings`]: modules that everybody can read
//! or write, lists of hosts that let in more than they seem to, logins and weak
//! passwords, modules that work as root or outside of a chroot, commands, and
//! settings that do nothing because of their name or place.
//!
//! The crate opens no file and no connection. No finding and no `Debug` output
//! has text of the input. An empty result does not mean that a daemon is safe; the
//! README lists what is not checked.
//!
//! ```
//! use embedded_sec_rsyncd_config_audit::{audit, FindingKind, Policy, Severity, Version};
//!
//! let config = b"uid = nobody\n\
//!                use chroot = yes\n\
//!                [upload]\n\
//!                path = /srv/upload\n\
//!                read only = no\n";
//! let policy = Policy::new().with_version(Version::new(3, 5, 2));
//! let findings = audit::<32>(config, &[], &policy);
//!
//! let worst = findings.iter().max_by_key(|finding| finding.severity).unwrap();
//! assert_eq!(worst.kind, FindingKind::OpenWrite);
//! assert_eq!(worst.severity, Severity::High);
//! assert_eq!((worst.module, worst.line), (Some(1), Some(5)));
//! assert_eq!(findings.dropped(), 0);
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(test)]
extern crate std;

mod commands;
mod finding;
mod hosts;
mod judge;
mod options;
mod place;
mod policy;
mod reader;
mod secrets;
mod settings;
mod text;
mod users;

pub use finding::{Finding, FindingKind, Findings, Severity};
pub use policy::{Policy, Reach, Version};
pub use secrets::SecretsText;

use finding::Report;
use judge::{Judge, Survey};

/// Longest text that is judged, in bytes. The rest gives
/// [`FindingKind::TooLarge`].
pub const MAX_TEXT_LEN: usize = 65_536;

/// Number of modules that are judged. More give [`FindingKind::TooManyModules`].
pub const MAX_MODULES: usize = 64;

/// Number of entries that are judged in one value. More give
/// [`FindingKind::ListTooLong`].
pub const MAX_LIST_ENTRIES: usize = 128;

/// Judges the text of an `rsyncd.conf`.
///
/// `secrets` has the texts of the secrets files, if the caller wants their
/// passwords to be judged. `N` is the number of findings that are kept.
///
/// The configuration is read twice and once more for each secrets text.
#[must_use]
pub fn audit<const N: usize>(
    config: &[u8],
    secrets: &[SecretsText<'_>],
    policy: &Policy<'_>,
) -> Findings<N> {
    let mut findings = Findings::new();
    let readable = (!is_unreadable(config)).then(|| part_in_reach(config));
    if let Some(text) = readable {
        if text.len() < config.len() {
            findings.add(Finding::new(Severity::High, FindingKind::TooLarge));
        }
        let is_old = !policy.version().is_some_and(Version::is_hardened);
        let mut survey = Survey::new(is_old);
        reader::read(text, policy.version(), &mut survey);
        let mut judge = Judge::new(policy, secrets, &survey, &mut findings);
        reader::read(text, policy.version(), &mut judge);
    } else {
        findings.add(Finding::new(Severity::High, FindingKind::Encoding));
    }
    secrets::judge(readable, secrets, policy, &mut findings);
    findings
}

/// The lines that are judged: all, or those that end within the limit.
fn part_in_reach(text: &[u8]) -> &[u8] {
    if text.len() <= MAX_TEXT_LEN {
        return text;
    }
    let part = text.get(..MAX_TEXT_LEN).unwrap_or_default();
    let end = part.iter().rposition(|byte| *byte == b'\n').unwrap_or(0);
    part.get(..end).unwrap_or_default()
}

/// Whether the text has NUL bytes. This is also so for UTF-16.
fn is_unreadable(text: &[u8]) -> bool {
    part_in_reach(text).contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    #[test]
    fn long_texts_end_with_a_whole_line() {
        let mut text = vec![b'a'; MAX_TEXT_LEN + 2];
        assert!(part_in_reach(&text).is_empty());
        text[9] = b'\n';
        assert_eq!(part_in_reach(&text).len(), 9);
        text.truncate(MAX_TEXT_LEN);
        assert_eq!(part_in_reach(&text).len(), MAX_TEXT_LEN);
    }
}
