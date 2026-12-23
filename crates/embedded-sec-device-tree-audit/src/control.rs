//! Checks of the control tree: `/signature`, `/image/pre-load/sig` and `/config`.

use crate::audit::{Auditor, Enforcement, Paid};
use crate::context::DeviceStage;
use crate::finding::{FindingKind, Severity};
use crate::key::{Key, Required};
use crate::text::Text;

/// Property look-ups for each key, rounded up. Each one is a walk through the properties of the key.
const KEY_LOOKUPS: u64 = 12;

/// The same for `/config` and for the node of the pre-load signature.
const SETTING_LOOKUPS: u64 = 4;

impl Auditor<'_> {
    /// Judges `/signature`.
    pub(crate) fn keys(&mut self) -> Paid<Enforcement> {
        // After a defect, keys can be missing that a reader would find in the undamaged tree.
        let whole = self.tree.defect().is_none();
        self.ambiguous = false;
        let (root, root_place) = self.root();
        let Some((signature, place)) = self.find_node(&root, root_place, "signature")? else {
            if !whole {
                return Ok(Enforcement::Unknown);
            }
            self.add(FindingKind::NoKeys, root_place);
            return Ok(Enforcement::Nothing);
        };
        self.pay(KEY_LOOKUPS, place)?;

        let (mut total, mut configurations, mut images, mut optional) = (0u32, 0u32, 0u32, 0u32);
        let mut first_optional = place;
        for node in signature.children() {
            let here = place.node(&node);
            total = total.saturating_add(1);
            let required = self.text(&node, here, "required");
            // The bytes behind the value are often zeros. U-Boot then reads the text all the same.
            self.ambiguous |= required == Text::Unterminated;
            match Required::from_text(required) {
                Required::Configuration => configurations = configurations.saturating_add(1),
                Required::Image => images = images.saturating_add(1),
                Required::No => {
                    if optional == 0 {
                        first_optional = here;
                    }
                    optional = optional.saturating_add(1);
                }
                Required::Unrecognised(_) => {
                    self.add(FindingKind::RequiredUnrecognised, here.with("required"));
                }
            }
            // For the finding about a second `algo`.
            self.text(&node, here, "algo");
            let state = Key::new(node).state();
            if !state.usable {
                self.add(FindingKind::KeyUnusable, here);
            }
            if state.weak {
                self.add(FindingKind::WeakKey, here);
            }
        }

        let mode = self.text(&signature, place, "required-mode");
        if mode.is("any") {
            if configurations > 1 {
                self.add(FindingKind::AnyKeyAccepted, place.with("required-mode"));
            }
        } else if mode != Text::Missing && !mode.is("all") {
            self.add(FindingKind::RequiredModeUnrecognised, place.with("required-mode"));
        }

        if configurations > 0 || images > 0 {
            self.add_many(FindingKind::KeyNotRequired, optional, first_optional);
            self.add(FindingKind::EnforcementNotProven, place);
        }
        if !whole {
            return Ok(Enforcement::Unknown);
        }
        let enforcement = if total == 0 {
            self.add(FindingKind::NoKeys, place);
            Enforcement::Nothing
        } else if configurations > 0 {
            Enforcement::Configurations
        } else if images > 0 {
            self.add(FindingKind::OnlyImageKeysRequired, place);
            Enforcement::ImagesOnly
        } else {
            self.add(FindingKind::NoRequiredKey, place);
            Enforcement::Nothing
        };
        // Another reader may see another key or another `required`.
        if self.ambiguous || self.tree.hidden_properties() > 0 {
            return Ok(Enforcement::Unknown);
        }
        Ok(enforcement)
    }

    /// Judges `/image/pre-load/sig`.
    pub(crate) fn preload(&mut self) -> Paid<()> {
        let (mut node, mut place) = self.root();
        for name in ["image", "pre-load", "sig"] {
            match self.find_node(&node, place, name)? {
                Some(found) => (node, place) = found,
                None => return Ok(()),
            }
        }
        self.pay(SETTING_LOOKUPS, place)?;
        let kind = if self.text(&node, place, "mandatory").is("yes") {
            FindingKind::PreloadMandatory
        } else {
            FindingKind::PreloadNotMandatory
        };
        self.add(kind, place);
        Ok(())
    }

    /// Judges `/config` and returns its `bootdelay`, if U-Boot is sure to use it.
    pub(crate) fn config(&mut self) -> Paid<Option<i32>> {
        let (root, root_place) = self.root();
        let Some((config, place)) = self.find_node(&root, root_place, "config")? else {
            self.add(FindingKind::BootDelayElsewhere, root_place);
            self.add(FindingKind::EnvironmentLoaded, root_place);
            return Ok(None);
        };
        self.pay(SETTING_LOOKUPS, place)?;
        // With a live tree (`CONFIG_OF_LIVE`), U-Boot finds only a node with exactly this name.
        let certain = config.name().as_bytes() == b"config";
        if !certain {
            self.add(FindingKind::BootDelayElsewhere, place);
            self.add(FindingKind::EnvironmentLoaded, place);
        }

        // U-Boot reads these numbers as signed.
        let delay = self
            .number(&config, place, "bootdelay")
            .map(|cell| i32::from_be_bytes(cell.to_be_bytes()));
        let secure = self
            .number(&config, place, "bootsecure")
            .is_some_and(|cell| cell != 0);
        let command = self.text(&config, place, "bootcmd").value();
        if command.is_some() {
            self.add(FindingKind::BootCommandInTree, place.with("bootcmd"));
        }
        if secure {
            let place = place.with("bootsecure");
            self.add(FindingKind::SecureBootCommand, place);
            if command.is_none() {
                self.add(FindingKind::SecureCommandFromEnvironment, place);
            }
        } else {
            if command.is_some_and(|text| text.as_bytes().is_empty()) {
                let severity = self.unless_development(Severity::High);
                let place = place.with("bootcmd");
                self.report(FindingKind::AutobootDisabled, severity, None, place);
            }
            let place = place.with("bootdelay");
            match delay {
                None => self.add(FindingKind::BootDelayElsewhere, place),
                Some(-2) => {}
                Some(-1) => {
                    let severity = self.unless_development(Severity::High);
                    self.report(FindingKind::AutobootDisabled, severity, None, place);
                }
                Some(0..) => {
                    let severity = match self.context.keyed_autoboot() {
                        Some(true) => Severity::Low,
                        Some(false) => Severity::High,
                        None => Severity::Medium,
                    };
                    let severity = self.unless_development(severity);
                    self.report(FindingKind::AutobootInterruptible, severity, None, place);
                }
                Some(_) => self.add(FindingKind::BootDelayUnclear, place),
            }
        }
        if self.number(&config, place, "load-environment") != Some(0) {
            self.add(FindingKind::EnvironmentLoaded, place.with("load-environment"));
        }
        Ok(delay.filter(|_| certain))
    }

    fn unless_development(&self, severity: Severity) -> Severity {
        if self.context.stage() == DeviceStage::Development {
            Severity::Info
        } else {
            severity
        }
    }
}
