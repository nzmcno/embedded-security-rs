//! apt of Debian, Ubuntu and Yocto images with deb packages.

mod conf;
mod entry;
mod list;
mod settings;
mod stanza;

use crate::address::Sources;
use crate::finding::Report;
use crate::input::{Files, Format};
use settings::Settings;

pub(crate) fn judge(files: &Files<'_, '_>, is_complete: bool, report: &mut Report<'_>) {
    let mut settings = Settings::new();
    for (index, text) in files.sorted(Format::AptConf) {
        report.open(index);
        conf::read(text, &mut |event| settings.apply(event, report));
    }

    let mut sources = Sources::new();
    let is_unasked = settings.is_unauthenticated_allowed();
    for (index, text) in files.sorted(Format::AptList) {
        report.open(index);
        list::read(text, is_unasked, &mut sources, report);
    }
    for (index, text) in files.sorted(Format::AptSources) {
        report.open(index);
        stanza::read(text, is_unasked, &mut sources, report);
    }

    // How serious these are depends on the sources.
    for (index, text) in files.sorted(Format::AptConf) {
        report.open(index);
        conf::read(text, &mut |event| {
            settings.judge_scoped(event, &sources, is_complete, report);
        });
    }
    settings.finish(&sources, is_complete, report);
    sources.finish(is_complete, report);
}
