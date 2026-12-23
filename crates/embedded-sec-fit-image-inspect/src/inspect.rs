//! The checks that turn a FIT and a control tree into a [`Report`].

use crate::algorithm::{HashStrength, PublicKeyAlgorithm, SignatureAlgorithm};
use crate::control::{ControlTree, Required, RequiredMode};
use crate::error::Error;
use crate::finding::{Finding, FindingKind, FindingList, Input, Place, Severity};
use crate::fit::{
    Configuration, DataSource, Fit, HashedStrings, Image, Padding, ReferenceKind, Signature,
};
use crate::text::{List, Name, Text};
use crate::tree::{name_matches, units, Node, Tree};

/// Properties that a configuration signature never covers.
const UNSIGNED_PROPERTIES: [&[u8]; 4] = [b"data", b"data-size", b"data-position", b"data-offset"];

/// Settings of the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Policy {
    /// Budget for checks that compare nodes with each other. A unit is about one token or 16 bytes of
    /// text. If it runs out there is a finding ([`FindingKind::AnalysisIncomplete`]).
    pub max_work: u64,
    /// Shortest RSA modulus that gives no finding. The default, 2048 bits, is the limit of NIST SP 800-131A
    /// Rev. 2 for making signatures.
    pub min_rsa_bits: u32,
}

impl Policy {
    /// 4,000,000 units of work and 2048 bits.
    pub const DEFAULT: Self = Self { max_work: 4_000_000, min_rsa_bits: 2048 };

    /// Replaces [`Policy::max_work`].
    #[must_use]
    pub const fn with_max_work(mut self, units: u64) -> Self {
        self.max_work = units;
        self
    }

    /// Replaces [`Policy::min_rsa_bits`].
    #[must_use]
    pub const fn with_min_rsa_bits(mut self, bits: u32) -> Self {
        self.min_rsa_bits = bits;
        self
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Which parts of the FIT have a signature value. **It says nothing about validity.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigningScheme {
    /// No part has one.
    None,
    /// Only images have one.
    ImagesOnly,
    /// Some configurations have one, others do not.
    SomeConfigurations,
    /// Every configuration has one.
    AllConfigurations,
}

/// What the control tree makes U-Boot insist on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Enforcement {
    /// No control tree was supplied, or it is unreadable or damaged.
    Unknown,
    /// No key is required. U-Boot boots unsigned images, unless it was built with
    /// `CONFIG_FIT_REQUIRE_CONFIG_SIGS`.
    Nothing,
    /// Keys are required for images only.
    ImagesOnly,
    /// At least one key is required for configurations.
    Configurations,
}

/// Numbers and names that describe the FIT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Summary<'a> {
    /// Number of images.
    pub images: u32,
    /// Images with at least one signature value.
    pub images_with_signature: u32,
    /// Number of configurations.
    pub configurations: u32,
    /// Configurations with at least one signature value.
    pub configurations_with_signature: u32,
    /// Name of the configuration that `default` leads to.
    pub default_configuration: Option<Name<'a>>,
    /// Which parts have a signature value.
    pub signing: SigningScheme,
    /// What the control tree makes U-Boot insist on.
    pub enforcement: Enforcement,
}

/// Result of [`inspect`].
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    fit: Fit<'a>,
    control: Option<Result<ControlTree<'a>, Error>>,
    summary: Summary<'a>,
    findings: FindingList<'a>,
}

impl<'a> Report<'a> {
    /// The FIT, for a closer look.
    #[must_use]
    pub const fn fit(&self) -> &Fit<'a> {
        &self.fit
    }

    /// The control tree, if one was supplied and can be read.
    #[must_use]
    pub const fn control(&self) -> Option<&ControlTree<'a>> {
        match &self.control {
            Some(Ok(control)) => Some(control),
            _ => None,
        }
    }

    /// Why the supplied control tree cannot be read.
    #[must_use]
    pub const fn control_error(&self) -> Option<Error> {
        match &self.control {
            Some(Err(error)) => Some(*error),
            _ => None,
        }
    }

    /// Numbers and names.
    #[must_use]
    pub const fn summary(&self) -> &Summary<'a> {
        &self.summary
    }

    /// All findings in the order of their codes.
    pub fn findings(&self) -> impl Iterator<Item = &Finding<'a>> + '_ {
        self.findings.iter()
    }

    /// The finding of this kind.
    #[must_use]
    pub fn finding(&self, kind: FindingKind) -> Option<&Finding<'a>> {
        self.findings.get(kind)
    }

    /// The highest severity of all findings.
    #[must_use]
    pub fn highest_severity(&self) -> Option<Severity> {
        self.findings().map(Finding::severity).max()
    }

    /// Whether every check ran on the whole of both trees. `false` if a tree is damaged or unreadable or
    /// the budget ran out. A control tree that was not supplied does not count.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        [
            FindingKind::StructureDamaged,
            FindingKind::AnalysisIncomplete,
            FindingKind::ControlUnreadable,
            FindingKind::ControlDamaged,
        ]
        .into_iter()
        .all(|kind| self.finding(kind).is_none())
    }
}

/// Describes a FIT and reports what stands out.
///
/// `fit` starts with the FIT; external data may follow. `control` is the device tree that is built into
/// U-Boot. Without it, nobody can say whether U-Boot insists on signatures.
///
/// No signature is verified and no hash is calculated.
///
/// # Errors
///
/// If `fit` is not a readable device tree; see [`Error`]. An unreadable control tree is a finding.
pub fn inspect<'a>(
    fit: &'a [u8],
    control: Option<&'a [u8]>,
    policy: &Policy,
) -> Result<Report<'a>, Error> {
    let fit = Fit::parse(fit)?;
    let mut inspector = Inspector {
        fit,
        policy: *policy,
        work_left: policy.max_work,
        images_weight: fit.images_node().map_or(1, |node| node.weight(false)),
        configurations_weight: fit.configurations_node().map_or(1, |node| node.weight(true)),
        findings: FindingList::new(),
    };
    inspector.structure();
    let images = inspector.images();
    let configurations = inspector.configurations();
    let signing = inspector.signing_scheme(images, configurations);
    let control = control.map(ControlTree::parse);
    let enforcement = inspector.control(control.as_ref());
    Ok(Report {
        fit,
        control,
        summary: Summary {
            images: images.total,
            images_with_signature: images.signed,
            configurations: configurations.total,
            configurations_with_signature: configurations.signed,
            default_configuration: fit.default_configuration().map(|conf| conf.name()),
            signing,
            enforcement,
        },
        findings: inspector.findings,
    })
}

/// How many nodes there are, and how many have a signature value.
#[derive(Clone, Copy, Default)]
struct Tally {
    total: u32,
    signed: u32,
}

impl Tally {
    fn count(&mut self, signed: bool) {
        self.total = self.total.saturating_add(1);
        if signed {
            self.signed = self.signed.saturating_add(1);
        }
    }
}

fn has_value<'a>(mut signatures: impl Iterator<Item = Signature<'a>>) -> bool {
    signatures.any(|signature| signature.value().is_some())
}

struct Inspector<'a> {
    fit: Fit<'a>,
    policy: Policy,
    work_left: u64,
    /// Work for one walk through `/images`.
    images_weight: u64,
    /// Work for one walk through `/configurations`, values included.
    configurations_weight: u64,
    findings: FindingList<'a>,
}

impl<'a> Inspector<'a> {
    fn add(&mut self, kind: FindingKind, place: Place<'a>) {
        self.findings.add(kind, place);
    }

    /// Pays for work before it is done. After the first refusal nothing is left, so later work is refused
    /// too.
    fn pay(&mut self, cost: u64, place: Place<'a>) -> bool {
        match self.work_left.checked_sub(cost) {
            Some(left) => {
                self.work_left = left;
                true
            }
            None => {
                self.work_left = 0;
                self.add(FindingKind::AnalysisIncomplete, place);
                false
            }
        }
    }

    /// Findings about the tree as a whole.
    fn structure(&mut self) {
        let root = Place::root(Input::Fit);
        let tree = *self.fit.tree();
        if input_is_short(&tree) {
            self.add(FindingKind::InputShorterThanTree, root);
        }
        if tree.defect().is_some() {
            self.add(FindingKind::StructureDamaged, root);
        }
        if tree.trailing_structure_bytes() > 0 {
            self.add(FindingKind::TrailingStructureData, root);
        }
        if let Some(hidden) = tree.hidden_properties() {
            let place = root.with(hidden.first);
            self.findings.add_n(FindingKind::PropertyAfterSubnode, place, hidden.count);
        }
        if let Some(marked) = tree.unit_addresses() {
            let place = root.with(marked.first);
            self.findings.add_n(FindingKind::UnitAddress, place, marked.count);
        }
        self.names(&tree.root(), root);
    }

    /// Duplicate subnodes and properties of one node.
    fn names(&mut self, node: &Node<'a>, place: Place<'a>) {
        let children = u64::try_from(node.children().count()).unwrap_or(u64::MAX);
        if children > 1 && self.pay(children.saturating_mul(node.weight(false)), place) {
            let mut rest = node.children();
            while let Some(first) = rest.next() {
                for second in rest.clone() {
                    let (a, b) = (first.name().as_bytes(), second.name().as_bytes());
                    if a == b {
                        self.add(FindingKind::DuplicateNode, place.node(second.name()));
                    } else if name_matches(a, b) || name_matches(b, a) {
                        self.add(FindingKind::AliasedNode, place.node(second.name()));
                    }
                }
            }
        }
        if self.has_duplicate_property(node, place) {
            self.add(FindingKind::DuplicateProperty, place);
        }
    }

    /// Whether a property occurs twice. `false` with a finding if the budget is too small to tell.
    fn has_duplicate_property(&mut self, node: &Node<'a>, place: Place<'a>) -> bool {
        let count = property_count(node);
        if count < 2 || !self.pay(count.saturating_mul(count), place) {
            return false;
        }
        let mut rest = node.properties();
        while let Some(first) = rest.next() {
            if rest.clone().any(|second| second.name() == first.name()) {
                return true;
            }
        }
        false
    }

    fn images(&mut self) -> Tally {
        let root = Place::root(Input::Fit);
        let mut tally = Tally::default();
        let fit = self.fit;
        if let Some(node) = fit.images_node() {
            let parent = root.node(node.name());
            self.names(&node, parent);
            for image in fit.images() {
                let place = parent.node(image.name());
                tally.count(has_value(image.signatures()));
                self.names(&image.node(), place);
                self.image_data(&image, place);
                self.image_hashes(&image, place);
                for signature in image.signatures() {
                    self.signature(&signature, place.node(signature.name()));
                }
                self.image_use(&image, place);
            }
        }
        if tally.total == 0 {
            self.add(FindingKind::NoImages, root);
        }
        tally
    }

    fn image_data(&mut self, image: &Image<'a>, place: Place<'a>) {
        let data = self.fit.image_data(image);
        if data.source == DataSource::Missing || data.len == Some(0) {
            self.add(FindingKind::ImageDataMissing, place);
        }
        if data.start.is_some() {
            self.add(FindingKind::ExternalImageData, place);
        }
        if data.contradictory {
            self.add(FindingKind::ImageDataContradictory, place);
        }
        if data.inside_tree {
            self.add(FindingKind::ImageDataInsideTree, place);
        }
        if data.inside_input == Some(false) {
            self.add(FindingKind::ImageDataOutsideInput, place);
        }
    }

    fn image_hashes(&mut self, image: &Image<'a>, place: Place<'a>) {
        let (mut any, mut strong, mut weak, mut checksum, mut other) =
            (false, false, false, false, false);
        for hash in image.hashes() {
            any = true;
            let place = place.node(hash.name());
            self.names(&hash.node(), place);
            if hash.is_ignored() {
                self.add(FindingKind::HashIgnored, place);
                continue;
            }
            let (Some(algorithm), Some(value)) = (hash.algorithm(), hash.value()) else {
                self.add(FindingKind::HashUnusable, place);
                continue;
            };
            if algorithm.value_len().is_some_and(|len| len != value.len()) {
                self.add(FindingKind::HashUnusable, place);
                continue;
            }
            match algorithm.strength() {
                HashStrength::Strong => strong = true,
                HashStrength::Weak => weak = true,
                HashStrength::Checksum => checksum = true,
                HashStrength::NotJudged => other = true,
            }
        }
        if !any {
            self.add(FindingKind::ImageWithoutHash, place);
        }
        // U-Boot checks every hash node, so the strongest one counts.
        if strong {
            return;
        }
        if weak {
            self.add(FindingKind::WeakImageHash, place);
        } else if other {
            self.add(FindingKind::ImageHashNotJudged, place);
        } else if checksum {
            self.add(FindingKind::ChecksumOnly, place);
        }
    }

    /// Whether any configuration names the image.
    fn image_use(&mut self, image: &Image<'a>, place: Place<'a>) {
        let fit = self.fit;
        if fit.configurations_node().is_none() || !self.pay(self.configurations_weight, place) {
            return;
        }
        let name = image.name().as_bytes();
        let used = fit
            .configurations()
            .flat_map(|configuration| configuration.references())
            .any(|property| match property.images {
                List::Strings(mut names) => {
                    names.any(|wanted| name_matches(name, wanted.as_bytes()))
                }
                List::Missing | List::Malformed => false,
            });
        if !used {
            self.add(FindingKind::ImageNotReferenced, place);
        }
    }

    /// Checks that need only the signature node itself.
    fn signature(&mut self, signature: &Signature<'a>, place: Place<'a>) {
        self.names(&signature.node(), place);
        match signature.value() {
            None => self.add(FindingKind::SignatureWithoutValue, place),
            Some(_) => self.add(FindingKind::SignaturesNotVerified, place),
        }
        let algorithm = signature.algorithm();
        let padding_known = !matches!(signature.padding(), Padding::Other(_));
        if !padding_known || !algorithm.is_some_and(is_known) {
            self.add(FindingKind::SignatureAlgorithmUnknown, place);
        }
        let Some(algorithm) = algorithm else {
            return;
        };
        if is_weak(algorithm) {
            self.add(FindingKind::WeakSignatureHash, place);
        }
        if let PublicKeyAlgorithm::Rsa(bits) = algorithm.public_key {
            if bits < self.policy.min_rsa_bits {
                self.add(FindingKind::ShortRsaKey, place);
            }
            let wrong = |value: &[u8]| {
                u64::try_from(value.len()).map_or(true, |len| len != u64::from(bits).div_ceil(8))
            };
            if signature.value().is_some_and(wrong) {
                self.add(FindingKind::SignatureLengthWrong, place);
            }
        }
    }

    fn configurations(&mut self) -> Tally {
        let root = Place::root(Input::Fit);
        let mut tally = Tally::default();
        let fit = self.fit;
        if let Some(node) = fit.configurations_node() {
            let parent = root.node(node.name());
            self.names(&node, parent);
            let root_walk = property_count(&fit.tree().root());
            for configuration in fit.configurations() {
                let place = parent.node(configuration.name());
                tally.count(has_value(configuration.signatures()));
                self.names(&configuration.node(), place);
                self.references(&configuration, place);
                // The two checks at the end of the loop walk the properties of the root node once and those of
                // the configuration three times, for every signature.
                let walk = property_count(&configuration.node())
                    .saturating_mul(3)
                    .saturating_add(root_walk);
                for signature in configuration.signatures() {
                    let place = place.node(signature.name());
                    self.signature(&signature, place);
                    if !self.pay(walk, place) {
                        continue;
                    }
                    self.sign_images(&configuration, &signature, place);
                    if signature.value().is_some() {
                        self.coverage(node.name(), &configuration, &signature, place);
                    }
                }
            }
            if tally.total > 0 {
                if fit.default_name() == Text::Missing {
                    self.add(FindingKind::DefaultMissing, parent);
                } else if fit.default_configuration().is_none() {
                    self.add(FindingKind::DefaultUnresolved, parent);
                }
            }
        }
        if tally.total == 0 {
            self.add(FindingKind::NoConfigurations, root);
        }
        tally
    }

    /// Looks up an image and pays for it. `None` if the budget is used up.
    fn find_image(&mut self, name: Name<'a>, place: Place<'a>) -> Option<Option<Image<'a>>> {
        if self.pay(self.images_weight, place) {
            Some(self.fit.image(name.as_bytes()))
        } else {
            None
        }
    }

    fn references(&mut self, configuration: &Configuration<'a>, place: Place<'a>) {
        let mut any = false;
        for property in configuration.references() {
            let known = property.kind != ReferenceKind::Other;
            let List::Strings(names) = property.images else {
                let kind = if known {
                    FindingKind::ReferenceMalformed
                } else {
                    FindingKind::UnknownProperty
                };
                self.add(kind, place.with(property.name));
                continue;
            };
            let mut found = false;
            let mut missing = None;
            for name in names {
                match self.find_image(name, place) {
                    None => return,
                    Some(Some(_)) => found = true,
                    Some(None) => {
                        if known {
                            self.add(FindingKind::ReferenceUnresolved, place.with(name));
                        } else if missing.is_none() {
                            missing = Some(name);
                        }
                    }
                }
            }
            any |= found;
            if let Some(name) = missing {
                // An unknown property that names at least one image is taken for a reference.
                if found {
                    self.add(FindingKind::ReferenceUnresolved, place.with(name));
                } else {
                    self.add(FindingKind::UnknownProperty, place.with(property.name));
                }
            }
        }
        if !any {
            self.add(FindingKind::ConfigurationWithoutImages, place);
        }
    }

    /// Whether `sign-images`, if there is one, names every property that leads to an image.
    fn sign_images(
        &mut self,
        configuration: &Configuration<'a>,
        signature: &Signature<'a>,
        place: Place<'a>,
    ) {
        let listed = match signature.sign_images() {
            List::Missing => return,
            List::Malformed => {
                self.add(FindingKind::SignImagesIncomplete, place);
                return;
            }
            List::Strings(listed) => listed,
        };
        for property in configuration.references() {
            let List::Strings(names) = property.images else {
                continue;
            };
            if !self.pay(1 + units(listed.byte_len()), place) {
                return;
            }
            if List::Strings(listed).contains(property.name.as_bytes()) == Some(true) {
                continue;
            }
            for name in names {
                match self.find_image(name, place) {
                    None => return,
                    Some(Some(_)) => {
                        self.add(FindingKind::SignImagesIncomplete, place.with(property.name));
                        break;
                    }
                    Some(None) => {}
                }
            }
        }
    }

    /// Compares what a configuration uses with what its signature lists.
    fn coverage(
        &mut self,
        parent: Name<'a>,
        configuration: &Configuration<'a>,
        signature: &Signature<'a>,
        place: Place<'a>,
    ) {
        // Every look at the list walks the properties of the signature node to find it.
        let walk = property_count(&signature.node());
        let list_cost = match signature.hashed_nodes() {
            List::Strings(entries) => {
                walk.saturating_add(1).saturating_add(units(entries.byte_len()))
            }
            List::Missing | List::Malformed => {
                self.add(FindingKind::CoverageNotRecorded, place);
                walk
            }
        };
        let root = self.fit.tree().root();
        let own_path = [parent, configuration.name()];
        if !self.pay(list_cost.saturating_mul(2), place) {
            return;
        }
        if signature.lists_node(&[]) == Some(false)
            || signature.lists_node(&own_path) == Some(false)
        {
            self.add(FindingKind::ConfigurationNotCovered, place);
        }
        let mut strings_end = names_end(&root).max(names_end(&configuration.node()));

        let Some(images) = self.fit.images_node() else {
            return self.hashed_strings(signature, strings_end, place);
        };
        for property in configuration.references() {
            let List::Strings(names) = property.images else {
                continue;
            };
            for name in names {
                let image = match self.find_image(name, place) {
                    None => return,
                    Some(None) => continue,
                    Some(Some(image)) => image,
                };
                let place = place.with(image.name());
                let children = u64::try_from(image.node().children().count()).unwrap_or(u64::MAX);
                if !self.pay(children.saturating_add(4).saturating_mul(list_cost), place) {
                    return;
                }
                strings_end = strings_end.max(names_end(&image.node()));
                let missing = |node: Name<'a>| {
                    signature.lists_node(&[images.name(), image.name(), node]) == Some(false)
                };
                if signature.lists_node(&[images.name(), image.name()]) == Some(false) {
                    self.add(FindingKind::ImageNotCovered, place);
                }
                for hash in image.hashes() {
                    strings_end = strings_end.max(names_end(&hash.node()));
                    if missing(hash.name()) {
                        self.add(FindingKind::HashNotCovered, place);
                    }
                }
                if image.dm_verity().is_some_and(|node| missing(node.name())) {
                    self.add(FindingKind::VerityNotCovered, place);
                }
                if image.cipher().is_some_and(|node| missing(node.name())) {
                    self.add(FindingKind::SubnodeNotCovered, place);
                }
                for request in image.os_requests() {
                    if missing(request.name()) {
                        self.add(FindingKind::SubnodeNotCovered, place);
                    }
                }
            }
        }
        self.hashed_strings(signature, strings_end, place);
    }

    /// `needed` is the end of the last property name that the signature should cover.
    fn hashed_strings(&mut self, signature: &Signature<'a>, needed: u64, place: Place<'a>) {
        let block = self.fit.tree().header().strings_size;
        let usable = match signature.hashed_strings() {
            HashedStrings::Region { start: 0, size } => size <= block && u64::from(size) >= needed,
            HashedStrings::Region { .. } | HashedStrings::Missing | HashedStrings::Malformed => {
                false
            }
        };
        if !usable {
            self.add(FindingKind::HashedStringsUnusable, place);
        }
    }

    fn signing_scheme(&mut self, images: Tally, configurations: Tally) -> SigningScheme {
        let root = Place::root(Input::Fit);
        let fit = self.fit;
        if configurations.signed > 0 {
            if configurations.signed == configurations.total {
                return SigningScheme::AllConfigurations;
            }
            let parent = root.node(name_or(fit.configurations_node(), "configurations"));
            for configuration in fit.configurations() {
                if !has_value(configuration.signatures()) {
                    let place = parent.node(configuration.name());
                    self.add(FindingKind::ConfigurationUnsigned, place);
                }
            }
            return SigningScheme::SomeConfigurations;
        }
        if images.signed == 0 {
            self.add(FindingKind::NothingSigned, root);
            return SigningScheme::None;
        }
        self.add(FindingKind::OnlyImagesSigned, root);
        let parent = root.node(name_or(fit.images_node(), "images"));
        for image in fit.images() {
            if !has_value(image.signatures()) {
                self.add(FindingKind::ImageUnsigned, parent.node(image.name()));
            }
        }
        SigningScheme::ImagesOnly
    }

    fn control(&mut self, control: Option<&Result<ControlTree<'a>, Error>>) -> Enforcement {
        let root = Place::root(Input::Control);
        let control = match control {
            None => {
                self.add(FindingKind::ControlNotSupplied, root);
                return Enforcement::Unknown;
            }
            Some(Err(_)) => {
                self.add(FindingKind::ControlUnreadable, root);
                return Enforcement::Unknown;
            }
            Some(Ok(control)) => control,
        };
        let tree = control.tree();
        let damaged = input_is_short(tree)
            || tree.defect().is_some()
            || tree.hidden_properties().is_some();
        if damaged {
            self.add(FindingKind::ControlDamaged, root);
        }
        self.control_names(control);

        let (mut total, mut for_configurations, mut for_images) = (0u32, 0u32, 0u32);
        let mut not_required = None;
        let keys = root.node(name_or(control.signature_node(), "signature"));
        for key in control.keys() {
            let place = keys.node(key.name());
            total = total.saturating_add(1);
            match key.required() {
                Required::Configuration => {
                    for_configurations = for_configurations.saturating_add(1);
                }
                Required::Image => for_images = for_images.saturating_add(1),
                Required::No => not_required = not_required.or(Some(place)),
                Required::Unrecognised(_) => self.add(FindingKind::RequiredUnrecognised, place),
            }
            let algorithm = key.algorithm();
            if key.is_complete() != Some(true) || !algorithm.is_some_and(is_known) {
                self.add(FindingKind::KeyUnusable, place);
            }
            let short = |algorithm: SignatureAlgorithm<'_>| {
                matches!(algorithm.public_key,
                    PublicKeyAlgorithm::Rsa(bits) if bits < self.policy.min_rsa_bits)
            };
            if algorithm.is_some_and(|algorithm| is_weak(algorithm) || short(algorithm)) {
                self.add(FindingKind::WeakKey, place);
            }
        }

        if total == 0 {
            self.add(FindingKind::NoKeys, root);
        } else if for_configurations == 0 && for_images == 0 {
            self.add(FindingKind::NoRequiredKey, keys);
        } else {
            if for_configurations == 0 {
                self.add(FindingKind::OnlyImageKeysRequired, keys);
            }
            if let Some(place) = not_required {
                self.add(FindingKind::KeyNotRequired, place);
            }
        }
        match control.required_mode() {
            RequiredMode::Any if for_configurations > 1 => {
                self.add(FindingKind::AnyKeyAccepted, keys);
            }
            RequiredMode::Unrecognised(_) => self.add(FindingKind::RequiredModeUnrecognised, keys),
            RequiredMode::Any | RequiredMode::All => {}
        }
        if for_configurations > 0 {
            self.match_keys(control);
        }

        if damaged {
            Enforcement::Unknown
        } else if for_configurations > 0 {
            Enforcement::Configurations
        } else if for_images > 0 {
            Enforcement::ImagesOnly
        } else {
            Enforcement::Nothing
        }
    }

    /// Duplicates of `/signature`, of the keys, and of the properties in them.
    fn control_names(&mut self, control: &ControlTree<'a>) {
        let root = Place::root(Input::Control);
        let nodes = control
            .tree()
            .root()
            .children()
            .filter(|node| name_matches(node.name().as_bytes(), b"signature"))
            .count();
        if nodes > 1 {
            self.add(FindingKind::ControlAmbiguous, root);
        }
        let Some(signature) = control.signature_node() else {
            return;
        };
        let place = root.node(signature.name());
        let children = u64::try_from(signature.children().count()).unwrap_or(u64::MAX);
        if self.pay(children.saturating_mul(signature.weight(false)), place) {
            let mut rest = signature.children();
            while let Some(first) = rest.next() {
                let (a, mut others) = (first.name().as_bytes(), rest.clone());
                if others.any(|second| {
                    let b = second.name().as_bytes();
                    name_matches(a, b) || name_matches(b, a)
                }) {
                    self.add(FindingKind::ControlAmbiguous, place.node(first.name()));
                }
            }
        }
        if self.has_duplicate_property(&signature, place) {
            self.add(FindingKind::ControlAmbiguous, place);
        }
        for key in control.keys() {
            let place = place.node(key.name());
            if self.has_duplicate_property(&key.node(), place) {
                self.add(FindingKind::ControlAmbiguous, place);
            }
        }
    }

    /// Whether every signed configuration has a signature with the algorithm of the required keys. U-Boot
    /// compares the whole text of `algo`. The key name hint plays no part for required keys.
    fn match_keys(&mut self, control: &ControlTree<'a>) {
        let any_is_enough = control.required_mode() == RequiredMode::Any;
        let key_count = u64::try_from(control.keys().count()).unwrap_or(u64::MAX);
        let keys_weight = control.signature_node().map_or(0, |node| node.weight(true));
        let fit = self.fit;
        let parent = Place::root(Input::Fit)
            .node(name_or(fit.configurations_node(), "configurations"));
        for configuration in fit.configurations() {
            let place = parent.node(configuration.name());
            if !has_value(configuration.signatures()) {
                continue; // reported as unsigned
            }
            let cost = configuration.node().weight(true).saturating_mul(key_count);
            if !self.pay(cost.saturating_add(keys_weight), place) {
                return;
            }
            let mut matched = false;
            let mut unmatched = None;
            for key in control.keys() {
                if key.required() != Required::Configuration {
                    continue;
                }
                let wanted = key.algorithm_text();
                let found = matches!(wanted, Text::Value(_))
                    && configuration.signatures().any(|signature| {
                        signature.value().is_some() && signature.algorithm_text() == wanted
                    });
                if found {
                    matched = true;
                } else if unmatched.is_none() {
                    unmatched = Some(key.name());
                }
            }
            if let Some(key) = unmatched {
                if !(any_is_enough && matched) {
                    self.add(FindingKind::NoSignatureForKey, place.with(key));
                }
            }
        }
    }
}

/// Name of the node, or `name` if there is no node.
fn name_or<'a>(node: Option<Node<'a>>, name: &'static str) -> Name<'a> {
    node.map_or(Name::new(name.as_bytes()), |node| node.name())
}

/// Work for one walk over the properties of `node`.
fn property_count(node: &Node<'_>) -> u64 {
    u64::try_from(node.properties().count()).unwrap_or(u64::MAX)
}

fn input_is_short(tree: &Tree<'_>) -> bool {
    usize::try_from(tree.header().total_size).map_or(true, |total| total > tree.input_len())
}

/// Whether this crate knows both parts of the algorithm well enough to judge them.
fn is_known(algorithm: SignatureAlgorithm<'_>) -> bool {
    algorithm.hash.strength() != HashStrength::NotJudged
        && !matches!(algorithm.public_key, PublicKeyAlgorithm::Other(_))
}

/// Whether the signature is made over a hash that is too weak for it.
fn is_weak(algorithm: SignatureAlgorithm<'_>) -> bool {
    matches!(algorithm.hash.strength(), HashStrength::Weak | HashStrength::Checksum)
}

/// End of the last property name of `node` in the strings block, without the properties that are never
/// signed. Zero for a node without properties.
fn names_end(node: &Node<'_>) -> u64 {
    node.properties()
        .filter(|property| !UNSIGNED_PROPERTIES.contains(&property.name().as_bytes()))
        .map(|property| property.name_end())
        .max()
        .unwrap_or(0)
}
