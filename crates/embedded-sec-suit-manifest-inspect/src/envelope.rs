//! Envelope, manifest and common part (§8.2 to §8.4.5).

use core::fmt;

use crate::auth::Authentication;
use crate::cbor::{open, read_map, Blob, EncodingNotes, Items, Key, Tally, Value};
use crate::digest::{DigestCheck, NotCheckedReason, SuitDigest};
use crate::error::{Error, ErrorKind, Part};
use crate::flow::{Evidence, Flow};
use crate::names::{Parameter, Section, SECTION_COUNT};
use crate::sequence::{Commands, Selected};
use crate::sets::MAX_COMPONENTS;

/// The only manifest version the draft defines (§8.4.1).
const MANIFEST_VERSION: u64 = 1;

/// Describes one SUIT envelope.
///
/// Reads every authenticated part once, including severed members and nested
/// command sequences. Executes nothing and verifies no signature.
///
/// # Errors
///
/// Returns an [`Error`] with the reason, part and offset if the input is not
/// well-formed CBOR, has a wrong type where the format leaves no choice, is
/// not a version 1 envelope, or exceeds a limit of this crate.
pub fn parse(input: &[u8]) -> Result<Envelope<'_>, Error> {
    let mut notes = EncodingNotes::default();
    let root = open(input, 0, Part::Envelope, &mut notes)?;
    let (tagged, body) = match root.tag() {
        None => (false, root),
        Some((107, body)) => (true, body),
        Some((1070, _)) => return Err(root.fail(ErrorKind::BareManifest)),
        Some((other, _)) => return Err(root.fail(ErrorKind::UnexpectedTag(other))),
    };
    let entries = body.map().ok_or(body.unexpected("envelope map"))?;

    let mut wrapper: Option<Blob<'_>> = None;
    let mut manifest: Option<Blob<'_>> = None;
    let mut wrapper_is_late = false;
    let mut members = [None; SECTION_COUNT];
    let mut unknown_keys = Tally::default();
    read_map(entries, &mut notes, |key, value, _| {
        let member = value.blob();
        let member_or_error = member.ok_or(value.unexpected("byte string"));
        match key.key() {
            Key::Uint(2) => {
                wrapper = Some(member_or_error?);
                wrapper_is_late = manifest.is_some();
            }
            Key::Uint(3) => manifest = Some(member_or_error?),
            Key::Uint(number) => {
                match Section::from_key(number).filter(|section| section.is_severable()) {
                    Some(section) => {
                        let blob = member_or_error?;
                        if let Some(slot) = members.get_mut(section.index()) {
                            *slot = Some(blob);
                        }
                    }
                    None => unknown_keys.add(key.offset()),
                }
            }
            Key::Text(_) => {
                member_or_error?;
            }
            _ => unknown_keys.add(key.offset()),
        }
        Ok(())
    })?;

    let authentication = match wrapper {
        Some(blob) => {
            Some(Authentication::read(blob.content, blob.content_offset, &mut notes)?)
        }
        None => None,
    };
    let manifest = match manifest {
        Some(blob) => Some(Manifest::read(blob, &mut notes)?),
        None => None,
    };
    let mut envelope = Envelope {
        tagged,
        entries,
        authentication,
        flow: Flow::new(manifest.as_ref().map_or(0, Manifest::component_count)),
        manifest,
        members,
        unknown_keys,
        wrapper_is_late,
        notes,
    };
    envelope.read_sections()?;
    Ok(envelope)
}

/// Content of a manifest entry that can be severed.
#[derive(Clone, Copy)]
enum Source<'a> {
    Inline(Blob<'a>),
    Severed(SuitDigest<'a>),
}

/// Where the content of a [`Section`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SectionState<'a> {
    /// The manifest does not have it.
    Absent,
    /// In the manifest.
    Inline,
    /// The manifest has only a digest.
    Severed {
        /// The digest in the manifest.
        digest: SuitDigest<'a>,
        /// The envelope has the member. Its digest is not compared here; see
        /// [`Envelope::check_section_digest`].
        present: bool,
    },
}

/// Summary of one component, from all visible command sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ComponentSummary {
    /// An image digest is set.
    pub digest: Evidence,
    /// An image size is set.
    pub size: Evidence,
    /// The component is the target of a fetch, those in uninstall left out.
    pub fetched: Evidence,
    /// Whether a fetch, uninstall included, is followed by a check.
    pub fetch_check: FetchCheck,
}

/// Whether what is fetched into a component is checked afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum FetchCheck {
    /// No fetch or unchecked copy was seen that still waits for a check.
    /// Read together with [`ComponentSummary::fetched`].
    NothingOpen,
    /// Fetched, and no check follows in any visible sequence, or only after
    /// the component was invoked.
    Missing,
    /// Cannot be told without executing the manifest.
    Unknown,
}

/// A described SUIT envelope. Its `Debug` output has no text, identifiers or
/// signatures.
#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    tagged: bool,
    entries: Items<'a>,
    authentication: Option<Authentication<'a>>,
    manifest: Option<Manifest<'a>>,
    members: [Option<Blob<'a>>; SECTION_COUNT],
    unknown_keys: Tally,
    wrapper_is_late: bool,
    notes: EncodingNotes,
    flow: Flow,
}

impl<'a> Envelope<'a> {
    /// The input starts with tag 107.
    #[must_use]
    pub const fn is_tagged(&self) -> bool {
        self.tagged
    }

    /// The authentication wrapper. `Some` does not mean that a signature is
    /// present, let alone valid.
    #[must_use]
    pub const fn authentication(&self) -> Option<&Authentication<'a>> {
        self.authentication.as_ref()
    }

    /// The manifest.
    #[must_use]
    pub const fn manifest(&self) -> Option<&Manifest<'a>> {
        self.manifest.as_ref()
    }

    /// Deviations from the deterministic encoding.
    #[must_use]
    pub const fn encoding(&self) -> &EncodingNotes {
        &self.notes
    }

    /// Envelope keys this crate does not know.
    #[must_use]
    pub const fn unknown_keys(&self) -> Tally {
        self.unknown_keys
    }

    pub(crate) const fn wrapper_is_late(&self) -> bool {
        self.wrapper_is_late
    }

    pub(crate) const fn flow(&self) -> &Flow {
        &self.flow
    }

    /// Where the content of a section is.
    #[must_use]
    pub fn section(&self, section: Section) -> SectionState<'a> {
        match self.source(section) {
            None => SectionState::Absent,
            Some(Source::Inline(_)) => SectionState::Inline,
            Some(Source::Severed(digest)) => {
                SectionState::Severed { digest, present: self.member(section).is_some() }
            }
        }
    }

    /// The envelope has a member for which the manifest has no digest. Nothing
    /// authenticates it, and this crate does not read it.
    #[must_use]
    pub fn has_unauthenticated_member(&self, section: Section) -> bool {
        self.member(section).is_some()
            && !matches!(self.source(section), Some(Source::Severed(_)))
    }

    /// Commands of a section, taken from the manifest or from the severed
    /// member. `None` if the section is absent, was severed and is not in the
    /// envelope, or holds no commands.
    #[must_use]
    pub fn commands(&self, section: Section) -> Option<Commands<'a>> {
        if !section.is_sequence() {
            return None;
        }
        let part = Part::Section(section);
        Commands::open(self.content(section)?, part, &mut EncodingNotes::default()).ok()
    }

    /// Integrated payloads and dependencies: envelope members with a text key.
    #[must_use]
    pub const fn integrated(&self) -> IntegratedMembers<'a> {
        IntegratedMembers { entries: self.entries }
    }

    /// Summary of a component, `None` if there is no such component.
    #[must_use]
    pub fn component(&self, index: u8) -> Option<ComponentSummary> {
        if index >= self.manifest.as_ref()?.component_count() {
            return None;
        }
        let (missing, unknown, unknown_target) = self.flow.unchecked_fetches();
        Some(ComponentSummary {
            digest: self.flow.parameter(Parameter::ImageDigest, index),
            size: self.flow.parameter(Parameter::ImageSize, index),
            fetched: self.flow.fetch(index),
            fetch_check: if missing.contains(index) {
                FetchCheck::Missing
            } else if unknown.contains(index) || unknown_target {
                FetchCheck::Unknown
            } else {
                FetchCheck::NothingOpen
            },
        })
    }

    /// Compares the digest in the authentication wrapper with the manifest.
    /// A match does not show that the wrapper is authentic.
    #[must_use]
    pub fn check_manifest_digest(&self) -> DigestCheck {
        match (&self.authentication, &self.manifest) {
            (Some(authentication), Some(manifest)) => {
                authentication.digest().check(manifest.blob.encoded)
            }
            _ => DigestCheck::NotChecked(NotCheckedReason::NothingToCompare),
        }
    }

    /// Compares the digest in the manifest with a severed member.
    #[must_use]
    pub fn check_section_digest(&self, section: Section) -> DigestCheck {
        match (self.source(section), self.member(section)) {
            (Some(Source::Severed(digest)), Some(member)) => digest.check(member.encoded),
            _ => DigestCheck::NotChecked(NotCheckedReason::NothingToCompare),
        }
    }

    fn source(&self, section: Section) -> Option<Source<'a>> {
        self.manifest.as_ref()?.sections.get(section.index()).copied().flatten()
    }

    fn member(&self, section: Section) -> Option<Blob<'a>> {
        self.members.get(section.index()).copied().flatten()
    }

    /// Authenticated content of a section, if it is in the input.
    fn content(&self, section: Section) -> Option<Blob<'a>> {
        match self.source(section)? {
            Source::Inline(blob) => Some(blob),
            Source::Severed(_) => self.member(section),
        }
    }

    fn repeat_shared(&mut self) -> Result<(), Error> {
        let Some(blob) = self.content(Section::Shared) else {
            return Ok(());
        };
        // Noted by the first walk.
        let mut ignored = EncodingNotes::default();
        let commands = Commands::open(blob, Part::Section(Section::Shared), &mut ignored)?;
        self.flow.repeat_shared(commands, &mut ignored)
    }

    fn read_sections(&mut self) -> Result<(), Error> {
        // The first walk of the shared sequence serves the sequence after it.
        let mut shared_is_due = false;
        for section in Section::ALL {
            let part = Part::Section(section);
            match self.content(section) {
                Some(blob) if section.is_sequence() => {
                    if shared_is_due {
                        self.repeat_shared()?;
                    }
                    shared_is_due = section != Section::Shared;
                    let commands = Commands::open(blob, part, &mut self.notes)?;
                    self.flow.walk(section, commands, &mut self.notes)?;
                }
                Some(blob) => {
                    let value = open(blob.content, blob.content_offset, part, &mut self.notes)?;
                    if section == Section::Text && value.map().is_none() {
                        return Err(value.unexpected("text map"));
                    }
                }
                None => {
                    if section.is_sequence() && self.source(section).is_some() {
                        self.flow.hide();
                    }
                }
            }
        }
        // A dependency is a component too (trust domains, section 5).
        if let Some(manifest) = self.manifest {
            let mut dependencies = manifest.dependencies;
            while let Some((key, _)) = dependencies.as_mut().and_then(Items::next_entry) {
                let index = key.uint().unwrap_or(u64::MAX);
                if Selected::one(index, manifest.components).out_of_range {
                    self.flow.index_out_of_range.add(key.offset());
                }
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Envelope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let authenticators = self.authentication.as_ref().map(|a| a.authenticators().count());
        f.debug_struct("Envelope")
            .field("tagged", &self.tagged)
            .field("authenticators", &authenticators)
            .field("manifest", &self.manifest)
            .field("integrated", &self.integrated().count())
            .field("encoding", &self.notes)
            .finish_non_exhaustive()
    }
}

/// The manifest without the content of its command sequences.
#[derive(Clone, Copy)]
pub struct Manifest<'a> {
    blob: Blob<'a>,
    version: Option<u64>,
    sequence_number: Option<u64>,
    reference_uri: Option<&'a str>,
    has_common: bool,
    component_list: Option<Items<'a>>,
    components: u8,
    dependencies: Option<Items<'a>>,
    dependency_count: u8,
    component_id: Option<Items<'a>>,
    has_set_version: bool,
    unknown_keys: Tally,
    sections: [Option<Source<'a>>; SECTION_COUNT],
}

impl<'a> Manifest<'a> {
    fn read(blob: Blob<'a>, notes: &mut EncodingNotes) -> Result<Self, Error> {
        let value = open(blob.content, blob.content_offset, Part::Manifest, notes)?;
        let entries = value.map().ok_or(value.unexpected("manifest map"))?;
        // Another version may use other types, so look at it first.
        let mut search = entries;
        while let Some((key, version)) = search.next_entry() {
            if key.uint() == Some(1) {
                match version.uint() {
                    Some(MANIFEST_VERSION) => {}
                    Some(other) => return Err(version.fail(ErrorKind::UnsupportedVersion(other))),
                    None => return Err(version.unexpected("version number")),
                }
                break;
            }
        }

        let mut this = Self {
            blob,
            version: None,
            sequence_number: None,
            reference_uri: None,
            has_common: false,
            component_list: None,
            components: 0,
            dependencies: None,
            dependency_count: 0,
            component_id: None,
            has_set_version: false,
            unknown_keys: Tally::default(),
            sections: [None; SECTION_COUNT],
        };
        read_map(entries, notes, |key, value, notes| {
            match key.uint() {
                Some(1) => this.version = value.uint(),
                Some(2) => {
                    let number = value.uint().ok_or(value.unexpected("sequence number"))?;
                    this.sequence_number = Some(number);
                }
                Some(3) => {
                    let common = value.blob().ok_or(value.unexpected("byte string"))?;
                    this.has_common = true;
                    this.read_common(common, notes)?;
                }
                Some(4) => {
                    let uri = value.text().ok_or(value.unexpected("reference uri text"))?;
                    this.reference_uri = Some(uri);
                }
                Some(5) => this.component_id = Some(component_identifier(value)?),
                Some(6) => {
                    value.blob().ok_or(value.unexpected("byte string"))?;
                    this.has_set_version = true;
                }
                number => match number.and_then(Section::from_key) {
                    Some(section) => this.read_section(section, value)?,
                    None => this.unknown_keys.add(key.offset()),
                },
            }
            Ok(())
        })?;
        Ok(this)
    }

    fn read_section(&mut self, section: Section, value: Value<'a>) -> Result<(), Error> {
        let source = match value.blob() {
            Some(blob) => Source::Inline(blob),
            None if section.is_severable() => Source::Severed(SuitDigest::read(value)?),
            None => return Err(value.unexpected("byte string")),
        };
        if let Some(slot) = self.sections.get_mut(section.index()) {
            *slot = Some(source);
        }
        Ok(())
    }

    fn read_common(&mut self, blob: Blob<'a>, notes: &mut EncodingNotes) -> Result<(), Error> {
        let value = open(blob.content, blob.content_offset, Part::Common, notes)?;
        let entries = value.map().ok_or(value.unexpected("common map"))?;
        read_map(entries, notes, |key, value, notes| {
            match key.uint() {
                Some(1) => {
                    let map = value.map().ok_or(value.unexpected("dependency map"))?;
                    self.dependencies = Some(map);
                    self.read_dependencies(map, notes)?;
                }
                Some(2) => {
                    let list = value.array().ok_or(value.unexpected("component list"))?;
                    self.component_list = Some(list);
                    for component in list {
                        if usize::from(self.components) >= MAX_COMPONENTS {
                            return Err(component.fail(ErrorKind::ComponentLimit));
                        }
                        component_identifier(component)?;
                        self.components = self.components.saturating_add(1);
                    }
                }
                Some(4) => self.read_section(Section::Shared, value)?,
                _ => self.unknown_keys.add(key.offset()),
            }
            Ok(())
        })
    }

    fn read_dependencies(
        &mut self,
        map: Items<'a>,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        read_map(map, notes, |index, metadata, notes| {
            index.uint().ok_or(index.unexpected("component index"))?;
            self.dependency_count = self.dependency_count.saturating_add(1);
            let entries = metadata.map().ok_or(metadata.unexpected("dependency metadata"))?;
            read_map(entries, notes, |key, value, _| {
                if key.uint() == Some(1) {
                    component_identifier(value)?;
                } else {
                    self.unknown_keys.add(key.offset());
                }
                Ok(())
            })
        })
    }

    /// Manifest version; always 1 if present, because [`parse`] refuses every
    /// other version.
    #[must_use]
    pub const fn version(&self) -> Option<u64> {
        self.version
    }

    /// Sequence number for the rollback check (§8.4.2).
    #[must_use]
    pub const fn sequence_number(&self) -> Option<u64> {
        self.sequence_number
    }

    /// Reference URI (§8.4.3). It can contain credentials.
    #[must_use]
    pub const fn reference_uri(&self) -> Option<&'a str> {
        self.reference_uri
    }

    /// The common part is present.
    #[must_use]
    pub const fn has_common(&self) -> bool {
        self.has_common
    }

    /// Number of components.
    #[must_use]
    pub const fn component_count(&self) -> u8 {
        self.components
    }

    /// Component identifiers in index order.
    pub fn component_ids(&self) -> impl Iterator<Item = ComponentId<'a>> {
        self.component_list
            .into_iter()
            .flatten()
            .filter_map(Value::array)
            .map(|segments| ComponentId { segments })
    }

    /// Number of dependencies (trust domains).
    #[must_use]
    pub const fn dependency_count(&self) -> u8 {
        self.dependency_count
    }

    /// Where the manifest itself is stored (trust domains, key 5).
    #[must_use]
    pub fn manifest_component_id(&self) -> Option<ComponentId<'a>> {
        self.component_id.map(|segments| ComponentId { segments })
    }

    /// The manifest carries a version (update management, key 6). It is not
    /// decoded.
    #[must_use]
    pub const fn has_set_version(&self) -> bool {
        self.has_set_version
    }

    /// Keys this crate does not know in the manifest, the common part and the
    /// dependency entries.
    #[must_use]
    pub const fn unknown_keys(&self) -> Tally {
        self.unknown_keys
    }

    /// The manifest as a byte string with its header: what the digest in the
    /// authentication wrapper covers (§8.3).
    #[must_use]
    pub const fn digest_input(&self) -> &'a [u8] {
        self.blob.encoded
    }
}

impl fmt::Debug for Manifest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("version", &self.version)
            .field("sequence_number", &self.sequence_number)
            .field("has_reference_uri", &self.reference_uri.is_some())
            .field("components", &self.components)
            .field("dependencies", &self.dependency_count)
            .finish_non_exhaustive()
    }
}

/// `[* bstr]` (§8.4.5.1).
fn component_identifier(value: Value<'_>) -> Result<Items<'_>, Error> {
    let segments = value.array().ok_or(value.unexpected("component identifier"))?;
    for segment in segments {
        segment.blob().ok_or(segment.unexpected("component identifier byte string"))?;
    }
    Ok(segments)
}

/// A component identifier: a list of byte strings.
#[derive(Clone, Copy)]
pub struct ComponentId<'a> {
    segments: Items<'a>,
}

impl<'a> ComponentId<'a> {
    /// The byte strings in order.
    pub fn segments(&self) -> impl Iterator<Item = &'a [u8]> {
        self.segments.filter_map(|segment| segment.blob().map(|blob| blob.content))
    }
}

impl fmt::Debug for ComponentId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ComponentId(<{} segments>)", self.segments.count())
    }
}

/// Envelope members with a text key, repeated keys included.
#[derive(Clone)]
pub struct IntegratedMembers<'a> {
    entries: Items<'a>,
}

impl<'a> Iterator for IntegratedMembers<'a> {
    type Item = IntegratedMember<'a>;

    fn next(&mut self) -> Option<IntegratedMember<'a>> {
        loop {
            let (key, value) = self.entries.next_entry()?;
            if let (Some(name), Some(blob)) = (key.text(), value.blob()) {
                return Some(IntegratedMember { name, blob });
            }
        }
    }
}

impl fmt::Debug for IntegratedMembers<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.clone()).finish()
    }
}

/// An integrated payload or an integrated dependency. The format uses the same
/// kind of key for both.
#[derive(Clone, Copy)]
pub struct IntegratedMember<'a> {
    name: &'a str,
    blob: Blob<'a>,
}

impl<'a> IntegratedMember<'a> {
    /// The key: a URI or a URI fragment.
    #[must_use]
    pub const fn name(&self) -> &'a str {
        self.name
    }

    /// The payload. The signature does not cover it; only an image digest in
    /// the manifest does.
    #[must_use]
    pub const fn content(&self) -> &'a [u8] {
        self.blob.content
    }

    /// Offset of the payload from the start of the input.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.blob.content_offset
    }

    /// The payload begins with tag 107, as a dependency should. This is a
    /// hint: a payload may begin with the same bytes, and a dependency may
    /// lack the tag.
    #[must_use]
    pub fn looks_like_envelope(&self) -> bool {
        self.blob.content.starts_with(&[0xD8, 0x6B])
    }
}

impl fmt::Debug for IntegratedMember<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntegratedMember")
            .field("name_len", &self.name.len())
            .field("len", &self.blob.content.len())
            .finish_non_exhaustive()
    }
}
