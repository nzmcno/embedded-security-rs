//! The audit: its report, its work budget, and the look-ups that all checks share.

use crate::context::{Context, DeviceStage, Purpose};
use crate::error::Error;
use crate::finding::{Finding, FindingKind, FindingList, Place, Severity};
use crate::key::Key;
use crate::text::Text;
use crate::tree::{be32, name_matches, Node, Tree};

/// What U-Boot insists on when it boots a FIT image, as far as a control tree can say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Enforcement {
    /// Cannot be said: the tree was not audited as control tree, it is damaged or ambiguous, or the work
    /// budget ran out.
    Unknown,
    /// No key is required. U-Boot boots unsigned images, unless `CONFIG_FIT_REQUIRE_CONFIG_SIGS` is set.
    Nothing,
    /// Images must be signed, configurations need not be.
    ImagesOnly,
    /// The configuration must be signed. This holds only under conditions that the blob cannot show: the
    /// build checks signatures, nobody replaces the control tree, the environment does not have `verify=no`,
    /// and the device starts nothing but configurations of FIT images. `bootm <address>:<image>` takes an
    /// image by its name and skips the signature of the configuration.
    Configurations,
}

/// Result of [`audit`].
#[derive(Clone)]
pub struct Report<'a> {
    tree: Tree<'a>,
    findings: FindingList<'a>,
    enforcement: Enforcement,
    boot_delay: Option<i32>,
}

impl core::fmt::Debug for Report<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Report")
            .field("tree", &self.tree)
            .field("enforcement", &self.enforcement)
            .field("boot_delay", &self.boot_delay)
            .field("findings", &self.findings.iter().count())
            .finish_non_exhaustive()
    }
}

impl<'a> Report<'a> {
    /// All findings, in the order in which they were found first.
    pub fn findings(&self) -> impl Iterator<Item = &Finding<'a>> + '_ {
        self.findings.iter()
    }

    /// The first finding of this kind. There can be more with another [`Finding::subject`].
    #[must_use]
    pub fn finding(&self, kind: FindingKind) -> Option<&Finding<'a>> {
        self.findings.iter().find(|finding| finding.kind == kind)
    }

    /// The highest severity of all findings.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings.iter().map(|finding| finding.severity).max()
    }

    /// Whether every check of this crate for the stated purpose ran on the whole tree and every finding is
    /// listed. `false` if the tree is damaged, the budget ran out, or the list was full. It does not cover
    /// what the crate never looks at, such as overlays and the memory reservation block.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.dropped() == 0
            && self.finding(FindingKind::StructureDamaged).is_none()
            && self.finding(FindingKind::AnalysisIncomplete).is_none()
    }

    /// How many times a finding did not fit in the list. The most severe findings stay.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.findings.dropped()
    }

    /// What U-Boot insists on.
    #[must_use]
    pub const fn enforcement(&self) -> Enforcement {
        self.enforcement
    }

    /// `/config/bootdelay`, if the tree was audited as control tree and has a usable value. It replaces the
    /// variable `bootdelay` of the environment.
    #[must_use]
    pub const fn boot_delay(&self) -> Option<i32> {
        self.boot_delay
    }

    /// Every subnode of `/signature`, whatever the purpose. U-Boot does not look at their `status`.
    pub fn keys(&self) -> impl Iterator<Item = Key<'a>> + 'a {
        self.tree
            .root()
            .child("signature")
            .into_iter()
            .flat_map(|node| node.children())
            .map(Key::new)
    }

    /// The tree, for a closer look.
    #[must_use]
    pub const fn tree(&self) -> &Tree<'a> {
        &self.tree
    }
}

/// Judges the device tree blob at the start of `dtb` for the stated purpose. Bytes after the tree are
/// ignored.
///
/// No signature is verified. The absence of findings does not mean that a device boots securely. The memory
/// reservation block is not judged, and an overlay that is applied later can change every answer.
///
/// # Errors
///
/// If the header, the blocks or the root node cannot be read; see [`Error`]. Later defects are findings.
pub fn audit<'a>(
    dtb: &'a [u8],
    purpose: Purpose,
    context: &Context,
) -> Result<Report<'a>, Error> {
    let tree = Tree::parse(dtb)?;
    let mut auditor = Auditor {
        tree,
        weight: tree.weight(),
        context: *context,
        work_left: context.max_work(),
        ambiguous: false,
        findings: FindingList::new(),
    };
    auditor.structure();
    let mut enforcement = Enforcement::Unknown;
    let mut boot_delay = None;
    // A part without enough budget has added its finding. The other parts still run.
    if purpose.is_control() {
        enforcement = auditor.keys().unwrap_or(Enforcement::Unknown);
        auditor.preload().unwrap_or_default();
        boot_delay = auditor.config().unwrap_or_default();
    } else {
        auditor.look_for_keys().unwrap_or_default();
    }
    if purpose.is_linux() {
        auditor.chosen().unwrap_or_default();
        auditor.reserved_memory().unwrap_or_default();
        auditor.devices().unwrap_or_default();
    } else {
        auditor.look_for_arguments().unwrap_or_default();
    }
    Ok(Report { tree, findings: auditor.findings, enforcement, boot_delay })
}

/// The work budget does not cover the next walk. The finding exists already.
#[derive(Debug)]
pub(crate) struct NoBudget;

/// Result of a step that has to be paid for.
pub(crate) type Paid<T> = Result<T, NoBudget>;

pub(crate) struct Auditor<'a> {
    pub(crate) tree: Tree<'a>,
    /// Work for one walk through the whole tree.
    weight: u64,
    pub(crate) context: Context,
    work_left: u64,
    /// Whether a node or property that was looked up exists twice.
    pub(crate) ambiguous: bool,
    findings: FindingList<'a>,
}

impl<'a> Auditor<'a> {
    pub(crate) fn root(&self) -> (Node<'a>, Place<'a>) {
        (self.tree.root(), Place::root(&self.tree))
    }

    pub(crate) fn report(
        &mut self,
        kind: FindingKind,
        severity: Severity,
        subject: Option<&'static str>,
        place: Place<'a>,
    ) {
        self.findings.push(Finding { kind, severity, subject, count: 1, first: place });
    }

    /// Adds a finding with the usual severity of its kind.
    pub(crate) fn add(&mut self, kind: FindingKind, place: Place<'a>) {
        self.report(kind, kind.usual_severity(), None, place);
    }

    /// Adds a finding that was seen `count` times. Nothing happens for zero.
    pub(crate) fn add_many(&mut self, kind: FindingKind, count: u32, first: Place<'a>) {
        if count > 0 {
            let severity = kind.usual_severity();
            self.findings.push(Finding { kind, severity, subject: None, count, first });
        }
    }

    /// Severity of something that is expected in development and not in production.
    pub(crate) fn by_stage(&self) -> Severity {
        match self.context.stage() {
            DeviceStage::Production => Severity::Medium,
            DeviceStage::Unknown => Severity::Low,
            DeviceStage::Development => Severity::Info,
        }
    }

    /// The severity, or Info in development, where such a way in is wanted.
    pub(crate) fn unless_development(&self, severity: Severity) -> Severity {
        if self.context.stage() == DeviceStage::Development {
            Severity::Info
        } else {
            severity
        }
    }

    /// Pays for `times` walks through the whole tree.
    pub(crate) fn pay(&mut self, times: u64, place: Place<'a>) -> Paid<()> {
        self.pay_units(self.weight.saturating_mul(times), place)
    }

    pub(crate) fn pay_units(&mut self, cost: u64, place: Place<'a>) -> Paid<()> {
        match self.work_left.checked_sub(cost) {
            Some(left) => {
                self.work_left = left;
                Ok(())
            }
            None => {
                self.add(FindingKind::AnalysisIncomplete, place);
                Err(NoBudget)
            }
        }
    }

    /// The subnode that libfdt finds for `name`. A second one gives a finding.
    pub(crate) fn find_node(
        &mut self,
        parent: &Node<'a>,
        place: Place<'a>,
        name: &'static str,
    ) -> Paid<Option<(Node<'a>, Place<'a>)>> {
        self.pay(1, place)?;
        let mut matches = parent
            .children()
            .filter(|node| name_matches(node.name().as_bytes(), name.as_bytes()));
        let Some(node) = matches.next() else {
            return Ok(None);
        };
        let place = place.node(&node);
        if matches.next().is_some() {
            self.ambiguous = true;
            self.add(FindingKind::DuplicateNode, place);
        }
        Ok(Some((node, place)))
    }

    /// Value of the first property called `name`. A second one gives a finding.
    ///
    /// This walks through the properties of the node. The caller has paid for it.
    pub(crate) fn value(
        &mut self,
        node: &Node<'a>,
        place: Place<'a>,
        name: &'static str,
    ) -> Option<&'a [u8]> {
        let mut values = node.values(name);
        let first = values.next()?;
        if values.next().is_some() {
            self.ambiguous = true;
            self.add(FindingKind::DuplicateProperty, place.with(name));
        }
        Some(first)
    }

    /// A property that holds one text. Everything but zeros after its end gives a finding.
    pub(crate) fn text(
        &mut self,
        node: &Node<'a>,
        place: Place<'a>,
        name: &'static str,
    ) -> Text<'a> {
        let value = self.value(node, place, name);
        let text = Text::from_property(value);
        let malformed = match text {
            Text::Missing => false,
            Text::Unterminated => true,
            Text::Value(used) => value
                .and_then(|bytes| bytes.get(used.as_bytes().len()..))
                .is_some_and(|rest| rest.iter().any(|byte| *byte != 0)),
        };
        if malformed {
            self.add(FindingKind::PropertyMalformed, place.with(name));
        }
        text
    }

    /// A number: the first four bytes, as U-Boot reads it. Another length gives a finding.
    pub(crate) fn number(
        &mut self,
        node: &Node<'a>,
        place: Place<'a>,
        name: &'static str,
    ) -> Option<u32> {
        let value = self.value(node, place, name)?;
        if value.len() != 4 {
            self.add(FindingKind::PropertyMalformed, place.with(name));
        }
        be32(value, 0)
    }

    /// Findings about the container. All of them come from the first pass.
    fn structure(&mut self) {
        let (_, place) = self.root();
        let tree = self.tree;
        if tree.input_is_short() {
            self.add(FindingKind::InputShorterThanTree, place);
        }
        if tree.defect().is_some() {
            self.add(FindingKind::StructureDamaged, place);
        }
        if tree.trailing_bytes() > 0 {
            self.add(FindingKind::TrailingStructureData, place);
        }
        self.add_many(FindingKind::PropertyAfterSubnode, tree.hidden_properties(), place);
        if tree.blocks_overlap() {
            self.add(FindingKind::BlocksOverlap, place);
        }
    }

    /// A `/signature` node in a tree that is not audited as control tree.
    fn look_for_keys(&mut self) -> Paid<()> {
        let (root, place) = self.root();
        self.pay(1, place)?;
        if let Some(node) = root.child("signature") {
            self.add(FindingKind::OtherPurposeNotJudged, place.node(&node));
        }
        Ok(())
    }

    /// Kernel arguments or seeds in a tree that is not audited for Linux.
    fn look_for_arguments(&mut self) -> Paid<()> {
        let (root, place) = self.root();
        self.pay(2, place)?;
        if let Some(node) = root.child("chosen") {
            let any = ["bootargs", "kaslr-seed", "rng-seed"]
                .iter()
                .any(|name| node.property(name).is_some());
            if any {
                self.add(FindingKind::OtherPurposeNotJudged, place.node(&node));
            }
        }
        Ok(())
    }
}
