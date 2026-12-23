//! Judges the texts of crontabs from your own device or firmware image.
//!
//! You supply the text of `/etc/crontab`, of files in `/etc/cron.d`, of crontabs of
//! single accounts, of `/etc/anacrontab`, `cron.allow` and `cron.deny`, and say which
//! cron program reads them. [`audit_crontabs`] returns findings with a stable code, a
//! severity and a line: commands of root in places where others can write, downloads
//! that are run, secrets, and lines that do not do what they seem to say.
//!
//! The crate runs nothing and opens no files. No finding, `Debug` or `Display` output
//! contains text of the input.
//!
//! See the README for the findings, their limits, and what to do before you change a
//! crontab.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(any(test, feature = "std"))]
extern crate std;

mod access;
mod audit;
mod download;
mod entry;
mod finding;
mod input;
mod judge;
mod place;
mod program;
mod schedule;
mod secret;
mod setting;
mod shell;

pub use audit::audit_crontabs;
pub use finding::{Finding, FindingKind, Findings, Place, Severity};
pub use input::{CronProgram, File, FileKind};
