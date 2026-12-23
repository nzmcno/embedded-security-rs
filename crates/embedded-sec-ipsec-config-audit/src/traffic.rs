//! Judges which traffic a tunnel covers, for both formats.

use crate::finding::{Finding, FindingKind, Place, Report, Severity};
use crate::reader;
use crate::table::Setting;
use crate::text::{self, Extent};

/// What happens to the traffic.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Tunnel,
    Transport,
    /// Passes without IPsec.
    Pass,
    /// Is thrown away.
    Drop,
}

impl Mode {
    /// Whether the traffic never enters a tunnel, so that no peer is needed.
    pub(crate) const fn is_shunt(self) -> bool {
        matches!(self, Self::Pass | Self::Drop)
    }
}

/// Traffic selectors of one connection.
pub(crate) struct Traffic<'a> {
    /// Start of the section, or the setting for the mode.
    pub(crate) place: Place,
    pub(crate) mode: Mode,
    pub(crate) mode_option: &'static str,
    /// Selectors with the name of the setting. Without them, only the two hosts are
    /// meant.
    pub(crate) local: (Option<Setting<'a>>, &'static str),
    pub(crate) remote: (Option<Setting<'a>>, &'static str),
    /// Whether peers may come from many addresses.
    pub(crate) has_many_peers: bool,
    /// Whether a mark or interface decides about traffic that comes in, so that wide
    /// selectors are normal.
    pub(crate) is_marked_in: bool,
    /// The same for traffic that goes out.
    pub(crate) is_marked_out: bool,
}

impl Traffic<'_> {
    pub(crate) fn judge(&self, report: &mut dyn Report) {
        let local = extent(self.local, report);
        let remote = extent(self.remote, report);
        match self.mode {
            Mode::Drop => return,
            Mode::Pass => {
                if local == Extent::Loopback || remote == Extent::Loopback {
                    return;
                }
                let severity = match remote {
                    Extent::Everything | Extent::Unclear => Severity::Medium,
                    _ => Severity::Low,
                };
                report.add(self.finding(severity, FindingKind::Bypass));
                return;
            }
            Mode::Transport => {
                report.add(self.finding(Severity::Info, FindingKind::TransportMode));
            }
            Mode::Tunnel => {}
        }
        // Towards a known gateway, everything is what a device wants to send.
        if let (Extent::Everything, true, (Some(setting), option)) =
            (remote, self.has_many_peers, self.remote)
        {
            let severity = if self.is_marked_out {
                Severity::Info
            } else {
                Severity::Medium
            };
            report.add(
                Finding::new(severity, FindingKind::RemoteOpen)
                    .at(setting.place)
                    .option(option),
            );
        }
        if let (Extent::Everything, (Some(setting), option)) = (local, self.local) {
            let severity = if self.is_marked_in {
                Severity::Info
            } else {
                Severity::Low
            };
            report.add(
                Finding::new(severity, FindingKind::LocalOpen)
                    .at(setting.place)
                    .option(option),
            );
        }
    }

    const fn finding(&self, severity: Severity, kind: FindingKind) -> Finding {
        Finding::new(severity, kind)
            .at(self.place)
            .option(self.mode_option)
    }
}

/// Reports a rule for traffic without a tunnel that is not installed when the settings
/// are loaded. Without a rule that drops it, traffic leaves.
pub(crate) fn report_not_installed(
    mode: Mode,
    place: Place,
    option: &'static str,
    report: &mut dyn Report,
) {
    let severity = if mode == Mode::Drop {
        Severity::Medium
    } else {
        Severity::Low
    };
    report.add(
        Finding::new(severity, FindingKind::RuleNotInstalled)
            .at(place)
            .option(option),
    );
}

/// Extent of the selectors, which are reported if they cannot be read.
fn extent(side: (Option<Setting<'_>>, &'static str), report: &mut dyn Report) -> Extent {
    let (Some(setting), option) = side else {
        return Extent::Limited;
    };
    let extent = text::extent_of_selectors(setting.value);
    if extent == Extent::Unclear {
        reader::malformed(setting.place, option, report);
    }
    extent
}
