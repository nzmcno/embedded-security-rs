//! What the command sequences set, fetch and check, collected without
//! executing them. The rules are listed in docs/design.md.

use crate::cbor::{read_map, EncodingNotes, Tally, Value};
use crate::digest::SuitDigest;
use crate::error::{Error, Part};
use crate::names::{Command, DigestAlgorithm, Parameter, Section};
use crate::sequence::{Commands, Selected, Step, MAX_SEQUENCE_DEPTH};
use crate::sets::{CommandSet, ComponentSet};

/// Parameter codes are below this (checked by a test in `names`).
const PARAMETER_SLOTS: usize = 32;

/// Whether something was seen in the command sequences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Evidence {
    /// On at least one path. Other paths may lack it.
    Seen,
    /// On no path, and nothing was hidden from this crate.
    NotSeen,
    /// Not seen, but it may be in a part that is absent or not understood.
    Unknown,
}

/// Where an identity condition is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// In no visible sequence.
    Absent,
    /// Outside the shared sequence, or only on some of its paths.
    Partial,
    /// Always executed, in the shared sequence.
    Shared,
}

/// Components a command applies to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Known(ComponentSet),
    Unknown,
}

/// What earlier commands may have done.
#[derive(Clone, Copy)]
struct State {
    /// Per parameter code: components it was set for.
    set: [ComponentSet; PARAMETER_SLOTS],
    /// Bit per parameter code: also set for components that are not known.
    set_somewhere: u32,
    /// Commands were absent or not understood.
    hidden: bool,
    fetched: ComponentSet,
    /// Fetched and not checked since.
    unchecked: ComponentSet,
    /// Part of `unchecked` for which a check may have happened.
    maybe_checked: ComponentSet,
    /// A fetch for components that are not known, not checked since.
    unknown_fetch: bool,
    /// Used while unchecked, or fetched by uninstall and left unchecked. A
    /// later check does not repair that.
    late: ComponentSet,
    /// The same, where a check may have come in time.
    late_unclear: ComponentSet,
    /// Strict order was switched off.
    unordered: bool,
}

/// State of one nesting level of sequences.
#[derive(Clone, Copy)]
struct Scope {
    level: usize,
    sequence: u32,
    target_at_entry: Target,
    target: Target,
    soft: bool,
}

/// Everything collected from the command sequences.
#[derive(Clone, Copy)]
pub(crate) struct Flow {
    components: u8,
    state: State,
    /// This is a repetition of the shared sequence.
    repeated: bool,
    /// Validate has a command that checks integrity.
    pub validate_checks: bool,
    /// Validate, load or invoke has such a command.
    boot_checks: bool,
    pub invoke_unverified: Tally,
    pub vendor_check: Place,
    pub class_check: Place,
    pub commands: CommandSet,
    pub unknown_commands: Tally,
    pub custom_commands: Tally,
    pub not_allowed_in_shared: Tally,
    pub bad_arguments: Tally,
    pub bad_parameters: Tally,
    pub unknown_parameters: Tally,
    pub custom_parameters: Tally,
    pub image_digest_algorithm: Tally,
    pub index_out_of_range: Tally,
    pub index_not_set: Tally,
    pub parameter_not_set: Tally,
    pub soft_failure: Tally,
    pub soft_failure_outside: Tally,
}

/// Parameter codes that fit the tables.
fn slot(code: i64) -> Option<usize> {
    usize::try_from(code).ok().filter(|index| *index < PARAMETER_SLOTS)
}

fn slot_bit(slot: usize) -> u32 {
    u32::try_from(slot).ok().and_then(|shift| 1_u32.checked_shl(shift)).unwrap_or(0)
}

impl State {
    fn mark_set(&mut self, parameter: Parameter, target: Target) {
        let Some(index) = slot(parameter.code()) else {
            return;
        };
        match target {
            Target::Known(set) => {
                if let Some(entry) = self.set.get_mut(index) {
                    *entry = entry.union(set);
                }
            }
            Target::Unknown => self.set_somewhere |= slot_bit(index),
        }
    }

    /// Unchecked components: those certainly without a check, and those for
    /// which it cannot be told.
    fn open_fetches(&self) -> (ComponentSet, ComponentSet) {
        // An AEAD-encrypted payload is authenticated by its decryption, so a
        // missing image match is not necessarily a gap.
        let encrypted = self.set_for(Parameter::EncryptionInfo);
        let unclear = if self.may_be_set_unseen(Parameter::EncryptionInfo) {
            self.unchecked
        } else {
            self.unchecked.intersection(self.maybe_checked.union(encrypted))
        };
        (self.unchecked.without(unclear), unclear)
    }

    /// From here on a check of `used` comes too late.
    fn keep_open(&mut self, used: ComponentSet) {
        let (missing, unclear) = self.open_fetches();
        self.late = self.late.union(missing.intersection(used));
        self.late_unclear = self.late_unclear.union(unclear.intersection(used));
    }

    fn set_for(&self, parameter: Parameter) -> ComponentSet {
        slot(parameter.code())
            .and_then(|index| self.set.get(index).copied())
            .unwrap_or(ComponentSet::EMPTY)
    }

    /// The parameter may be set for components although this was not seen.
    fn may_be_set_unseen(&self, parameter: Parameter) -> bool {
        self.hidden
            || slot(parameter.code()).is_some_and(|i| self.set_somewhere & slot_bit(i) != 0)
    }
}

fn evidence(seen: ComponentSet, unseen_possible: bool, component: u8) -> Evidence {
    if seen.contains(component) {
        Evidence::Seen
    } else if unseen_possible {
        Evidence::Unknown
    } else {
        Evidence::NotSeen
    }
}

impl Flow {
    pub(crate) fn new(components: u8) -> Self {
        Self {
            components,
            state: State {
                set: [ComponentSet::EMPTY; PARAMETER_SLOTS],
                set_somewhere: 0,
                hidden: false,
                fetched: ComponentSet::EMPTY,
                unchecked: ComponentSet::EMPTY,
                maybe_checked: ComponentSet::EMPTY,
                unknown_fetch: false,
                late: ComponentSet::EMPTY,
                late_unclear: ComponentSet::EMPTY,
                unordered: false,
            },
            repeated: false,
            validate_checks: false,
            boot_checks: false,
            invoke_unverified: Tally::default(),
            vendor_check: Place::Absent,
            class_check: Place::Absent,
            commands: CommandSet::EMPTY,
            unknown_commands: Tally::default(),
            custom_commands: Tally::default(),
            not_allowed_in_shared: Tally::default(),
            bad_arguments: Tally::default(),
            bad_parameters: Tally::default(),
            unknown_parameters: Tally::default(),
            custom_parameters: Tally::default(),
            image_digest_algorithm: Tally::default(),
            index_out_of_range: Tally::default(),
            index_not_set: Tally::default(),
            parameter_not_set: Tally::default(),
            soft_failure: Tally::default(),
            soft_failure_outside: Tally::default(),
        }
    }

    /// A sequence exists, but its commands are not in the input.
    pub(crate) fn hide(&mut self) {
        self.state.hidden = true;
    }

    /// Evidence that `parameter` is set for a component.
    pub(crate) fn parameter(&self, parameter: Parameter, component: u8) -> Evidence {
        let unseen = self.state.may_be_set_unseen(parameter);
        evidence(self.state.set_for(parameter), unseen, component)
    }

    /// Evidence that a component is the target of a fetch.
    pub(crate) fn fetch(&self, component: u8) -> Evidence {
        let unseen = self.state.hidden || self.state.unknown_fetch;
        evidence(self.state.fetched, unseen, component)
    }

    /// Fetched components without a check afterwards and before they are
    /// invoked, and those for which this cannot be told. The flag says that a
    /// fetch had an unknown target.
    pub(crate) fn unchecked_fetches(&self) -> (ComponentSet, ComponentSet, bool) {
        let state = &self.state;
        let (open, unclear) = state.open_fetches();
        let missing = state.late.union(open);
        let unknown = state.late_unclear.union(unclear).without(missing);
        (missing, unknown, state.unknown_fetch)
    }

    /// The device runs the shared sequence before each of the others (§5.3.2,
    /// §5.3.3). Only the effect on the state is kept: its findings were
    /// recorded by the first walk.
    pub(crate) fn repeat_shared(
        &mut self,
        commands: Commands<'_>,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        let mut again = Self { repeated: true, ..*self };
        again.walk(Section::Shared, commands, notes)?;
        self.state = again.state;
        Ok(())
    }

    /// Walks one sequence.
    pub(crate) fn walk(
        &mut self,
        section: Section,
        mut commands: Commands<'_>,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        // Uninstall is a procedure of its own (trust domains, section 5): what
        // it sets or fetches says nothing about the update. What it leaves
        // unchecked is kept.
        let before = self.state;
        if section == Section::Uninstall {
            self.state.unchecked = ComponentSet::EMPTY;
            self.state.maybe_checked = ComponentSet::EMPTY;
        }
        let start = if self.components == 1 {
            Target::Known(ComponentSet::first(1))
        } else {
            Target::Unknown
        };
        let outermost =
            Scope { level: 1, sequence: 0, target_at_entry: start, target: start, soft: false };
        let mut scopes = [outermost; MAX_SEQUENCE_DEPTH];
        let mut depth = 1_usize;
        let mut first = true;
        while let Some(step) = commands.next_step(notes)? {
            depth = enter(&mut scopes, depth, &step);
            let Some(scope) = depth.checked_sub(1).and_then(|i| scopes.get_mut(i)) else {
                break;
            };
            if first && self.components > 1 && !sets_index(step.command()) {
                self.index_not_set.add(step.offset());
            }
            first = false;
            self.apply(section, &step, scope, notes)?;
        }
        if section == Section::Uninstall {
            let left = self.state.unchecked;
            self.state.keep_open(left);
            self.state = State {
                late: self.state.late,
                late_unclear: self.state.late_unclear,
                unknown_fetch: self.state.unknown_fetch,
                ..before
            };
        }
        Ok(())
    }

    fn apply(
        &mut self,
        section: Section,
        step: &Step<'_>,
        scope: &mut Scope,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        let command = step.command();
        let offset = step.offset();
        self.commands = self.commands.with(command);
        if section == Section::Shared && !command.allowed_in_shared() {
            self.not_allowed_in_shared.add(offset);
        }
        if !argument_fits(step) {
            self.bad_arguments.add(offset);
        }
        self.require_parameter(command, scope.target, offset);

        match command {
            Command::VendorIdentifier => raise(&mut self.vendor_check, section, step, scope),
            Command::ClassIdentifier => raise(&mut self.class_check, section, step, scope),
            Command::SetComponentIndex => match step.selection(self.components) {
                Some(selected) => scope.target = self.select(selected, offset),
                None => scope.target = Target::Unknown,
            },
            Command::SetParameters | Command::OverrideParameters => {
                self.read_parameters(section, step.argument(), step, scope, notes)?;
            }
            Command::OverrideMultiple => {
                if let Some(map) = step.argument().map() {
                    read_map(map, notes, |index, value, notes| {
                        // The index stays on the last component listed.
                        scope.target = match index.uint() {
                            Some(index) => {
                                self.select(Selected::one(index, self.components), offset)
                            }
                            None => Target::Unknown,
                        };
                        self.read_parameters(section, value, step, scope, notes)
                    })?;
                }
            }
            Command::CopyParameters => {
                if let Some(map) = step.argument().map() {
                    read_map(map, notes, |source, list, _| {
                        self.check_source(source);
                        // Whether the source has the parameter is not tracked.
                        for code in list.array().into_iter().flatten().filter_map(Value::int) {
                            let parameter = Parameter::from_code(code);
                            match parameter {
                                // The copied value may be the unsafe one.
                                Parameter::SoftFailure => scope.soft = true,
                                Parameter::StrictOrder => self.state.unordered = true,
                                Parameter::Unknown(_) => {
                                    self.unknown_parameter(parameter, section, offset);
                                }
                                _ => {}
                            }
                            self.state.mark_set(parameter, Target::Unknown);
                        }
                        Ok(())
                    })?;
                }
            }
            Command::Fetch => self.fetched(scope.target),
            Command::Copy | Command::Swap => self.moved(scope.target),
            Command::ImageMatch | Command::CheckContent | Command::DependencyIntegrity => {
                self.validate_checks |= section == Section::Validate;
                self.boot_checks |= runs_at_boot(section);
                // Whether a processor really repeats the shared sequence is
                // not certain, so a repeated check is not either.
                let certain = !step.is_conditional()
                    && !scope.soft
                    && !self.state.unordered
                    && !self.repeated;
                self.checked(scope.target, certain);
            }
            Command::Invoke => {
                if runs_at_boot(section) && !self.boot_checks {
                    self.invoke_unverified.add(offset);
                }
                self.invoked(scope.target);
            }
            // The commands of the dependency are not in this manifest.
            Command::ProcessDependency => self.state.hidden = true,
            Command::Unknown(_) => {
                if command.is_custom() {
                    self.custom_commands.add(offset);
                } else {
                    self.unknown_commands.add(offset);
                }
                self.state.hidden = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn select(&mut self, selected: Selected, offset: usize) -> Target {
        if selected.out_of_range {
            self.index_out_of_range.add(offset);
        }
        Target::Known(selected.set)
    }

    fn require_parameter(&mut self, command: Command, target: Target, offset: usize) {
        let Some(parameter) = command.required_parameter() else {
            return;
        };
        let set = self.state.set_for(parameter);
        let missing = match target {
            Target::Known(target) => !target.without(set).is_empty(),
            // Whatever the target is: it is set for no component.
            Target::Unknown => set.is_empty(),
        };
        if missing && !self.state.may_be_set_unseen(parameter) {
            self.parameter_not_set.add(offset);
        }
    }

    /// The source of a copy is an index into the component list as well.
    fn check_source(&mut self, source: Value<'_>) {
        if source.uint().is_some_and(|index| index >= u64::from(self.components)) {
            self.index_out_of_range.add(source.offset());
        }
    }

    fn fetched(&mut self, target: Target) {
        let state = &mut self.state;
        match target {
            Target::Known(set) => {
                state.fetched = state.fetched.union(set);
                state.unchecked = state.unchecked.union(set);
                state.maybe_checked = state.maybe_checked.without(set);
            }
            Target::Unknown => state.unknown_fetch = true,
        }
    }

    /// What runs now must have been checked before.
    fn invoked(&mut self, target: Target) {
        let state = &mut self.state;
        match target {
            Target::Known(set) => state.keep_open(set),
            Target::Unknown => state.late_unclear = state.late_unclear.union(state.unchecked),
        }
    }

    /// Copy and swap: the source is not tracked, so unchecked data may now be
    /// in the target as well, and a check of the target may cover the source.
    fn moved(&mut self, target: Target) {
        let state = &mut self.state;
        if state.unchecked.is_empty() && !state.unknown_fetch {
            return;
        }
        match target {
            Target::Known(set) => state.unchecked = state.unchecked.union(set),
            Target::Unknown => state.unknown_fetch = true,
        }
        state.maybe_checked = state.maybe_checked.union(state.unchecked);
    }

    fn checked(&mut self, target: Target, certain: bool) {
        let state = &mut self.state;
        match target {
            Target::Known(set) if certain => {
                state.unchecked = state.unchecked.without(set);
                state.maybe_checked = state.maybe_checked.without(set);
            }
            Target::Known(set) => {
                state.maybe_checked =
                    state.maybe_checked.union(set.intersection(state.unchecked));
            }
            Target::Unknown => {
                state.maybe_checked = state.maybe_checked.union(state.unchecked);
            }
        }
    }

    fn unknown_parameter(&mut self, parameter: Parameter, section: Section, offset: usize) {
        if parameter.is_custom() {
            self.custom_parameters.add(offset);
            if section == Section::Shared {
                self.not_allowed_in_shared.add(offset);
            }
        } else {
            self.unknown_parameters.add(offset);
        }
    }

    fn read_parameters(
        &mut self,
        section: Section,
        map: Value<'_>,
        step: &Step<'_>,
        scope: &mut Scope,
        notes: &mut EncodingNotes,
    ) -> Result<(), Error> {
        let Some(entries) = map.map() else {
            // `argument_fits` has reported it. The device may read it anyway.
            self.state.hidden = true;
            return Ok(());
        };
        read_map(entries, notes, |key, value, notes| {
            let offset = key.offset();
            let Some(code) = key.int() else {
                self.unknown_parameters.add(offset);
                return Ok(());
            };
            let parameter = Parameter::from_code(code);
            if let Parameter::Unknown(_) = parameter {
                self.unknown_parameter(parameter, section, offset);
                return Ok(());
            }
            if !self.parameter_fits(parameter, value, Part::Section(section), notes) {
                self.bad_parameters.add(offset);
            }
            match parameter {
                Parameter::SoftFailure => {
                    if step.level() == 1 {
                        self.soft_failure_outside.add(offset);
                    }
                    // In a try-each it is the default, elsewhere a change.
                    if value.boolean() != Some(false) {
                        scope.soft = true;
                        if !step.is_conditional() {
                            self.soft_failure.add(offset);
                        }
                    }
                }
                Parameter::StrictOrder => {
                    // Never switched back here: commands started before may
                    // still have run in another order.
                    if value.boolean() != Some(true) {
                        self.state.unordered = true;
                    }
                }
                Parameter::SourceComponent => self.check_source(value),
                _ => {}
            }
            self.state.mark_set(parameter, scope.target);
            Ok(())
        })
    }

    /// Type and length from the CDDL of the drafts.
    fn parameter_fits(
        &mut self,
        parameter: Parameter,
        value: Value<'_>,
        part: Part,
        notes: &mut EncodingNotes,
    ) -> bool {
        let uuid = |value: Value<'_>| value.blob().is_some_and(|b| b.content.len() == 16);
        match parameter {
            Parameter::VendorIdentifier => {
                // A UUID or a tagged private enterprise number.
                uuid(value) || value.tag().is_some_and(|(t, v)| t == 112 && v.blob().is_some())
            }
            Parameter::ClassIdentifier | Parameter::DeviceIdentifier => uuid(value),
            Parameter::ImageDigest => {
                let Some(blob) = value.blob() else {
                    return false;
                };
                let digest = crate::cbor::open(blob.content, blob.content_offset, part, notes)
                    .and_then(SuitDigest::read);
                let Ok(digest) = digest else {
                    return false;
                };
                if let DigestAlgorithm::Unknown(_) = digest.algorithm() {
                    self.image_digest_algorithm.add(value.offset());
                }
                digest.length_fits() != Some(false)
            }
            Parameter::UseBefore
            | Parameter::ComponentSlot
            | Parameter::ImageSize
            | Parameter::SourceComponent
            | Parameter::MinimumBattery => value.uint().is_some(),
            Parameter::UpdatePriority => value.int().is_some(),
            Parameter::StrictOrder | Parameter::SoftFailure => value.boolean().is_some(),
            Parameter::Uri => value.text().is_some(),
            Parameter::Content
            | Parameter::EncryptionInfo
            | Parameter::InvokeArguments
            | Parameter::FetchArguments
            | Parameter::Version
            | Parameter::WaitInfo
            | Parameter::ComponentMetadata => value.blob().is_some(),
            Parameter::Unknown(_) => true,
        }
    }
}

/// The invocation procedure (§5.3.3), which runs at every start.
const fn runs_at_boot(section: Section) -> bool {
    matches!(section, Section::Validate | Section::Load | Section::Invoke)
}

const fn sets_index(command: Command) -> bool {
    matches!(command, Command::SetComponentIndex | Command::OverrideMultiple)
}

/// Records an identity condition; the best place wins.
fn raise(place: &mut Place, section: Section, step: &Step<'_>, scope: &Scope) {
    let always = section == Section::Shared && !step.is_conditional() && !scope.soft;
    *place = match (*place, always) {
        (Place::Shared, _) | (_, true) => Place::Shared,
        _ => Place::Partial,
    };
}

/// Moves the scope stack to the sequence of `step` and returns the new depth.
fn enter(scopes: &mut [Scope; MAX_SEQUENCE_DEPTH], depth: usize, step: &Step<'_>) -> usize {
    let mut depth = depth;
    // Leave finished sequences.
    while let Some(inner) = depth.checked_sub(1).and_then(|i| scopes.get(i)).copied() {
        if inner.sequence == step.sequence() || inner.level < step.level() {
            break;
        }
        let Some(outer) = depth.checked_sub(2).and_then(|i| scopes.get_mut(i)) else {
            break;
        };
        // The draft does not say which index holds after a nested sequence
        // that changed it.
        if inner.target != inner.target_at_entry {
            outer.target = Target::Unknown;
        }
        depth = depth.saturating_sub(1);
    }
    let Some(outer) = depth.checked_sub(1).and_then(|i| scopes.get(i)).copied() else {
        return depth;
    };
    if outer.sequence == step.sequence() {
        return depth;
    }
    if let Some(slot) = scopes.get_mut(depth) {
        *slot = Scope {
            level: step.level(),
            sequence: step.sequence(),
            target_at_entry: outer.target,
            target: outer.target,
            // Stricter than the draft, where nested sequences start afresh.
            soft: outer.soft,
        };
        depth = depth.saturating_add(1);
    }
    depth
}

/// Whether the argument has the form Appendix A gives for the command. `true`
/// for unknown commands, which are reported as such.
fn argument_fits(step: &Step<'_>) -> bool {
    let argument = step.argument();
    let nonempty_map = |value: Value<'_>| value.map().is_some_and(|mut m| m.next().is_some());
    match step.command() {
        Command::Unknown(_) => true,
        // The range of the index is checked separately.
        Command::SetComponentIndex => step.selection(0).is_some(),
        Command::TryEach => {
            let Some(items) = argument.array() else {
                return false;
            };
            // At least two sequences, then optionally nil.
            let mut sequences = 0_u32;
            let mut ended = false;
            for item in items {
                if ended || !(item.is_null() || item.blob().is_some()) {
                    return false;
                }
                if item.is_null() {
                    ended = true;
                } else {
                    sequences = sequences.saturating_add(1);
                }
            }
            sequences >= 2
        }
        Command::RunSequence => argument.blob().is_some(),
        Command::SetParameters | Command::OverrideParameters => nonempty_map(argument),
        Command::OverrideMultiple => {
            let Some(mut entries) = argument.map() else {
                return false;
            };
            let mut any = false;
            while let Some((index, map)) = entries.next_entry() {
                if index.uint().is_none() || !nonempty_map(map) {
                    return false;
                }
                any = true;
            }
            any
        }
        Command::CopyParameters => {
            let Some(mut entries) = argument.map() else {
                return false;
            };
            let mut any = false;
            while let Some((source, list)) = entries.next_entry() {
                let mut codes = 0_u32;
                for code in list.array().into_iter().flatten() {
                    if code.int().is_none() {
                        return false;
                    }
                    codes = codes.saturating_add(1);
                }
                if source.uint().is_none() || codes == 0 {
                    return false;
                }
                any = true;
            }
            any
        }
        // A reporting policy: bits 0 to 3 (§8.4.7).
        _ => argument.uint().is_some_and(|policy| policy <= 15),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slots() {
        assert_eq!(slot(31), Some(31));
        assert_eq!(slot(32), None);
        assert_eq!(slot(-1), None);
        assert_eq!(slot_bit(31), 0x8000_0000);
        assert_eq!(slot_bit(32), 0);
    }

    #[test]
    fn parameter_evidence() {
        let mut flow = Flow::new(2);
        let digest = Parameter::ImageDigest;
        flow.state.mark_set(digest, Target::Known(ComponentSet::single(0)));
        assert_eq!(flow.parameter(digest, 0), Evidence::Seen);
        assert_eq!(flow.parameter(digest, 1), Evidence::NotSeen);
        flow.state.mark_set(digest, Target::Unknown);
        assert_eq!(flow.parameter(digest, 1), Evidence::Unknown);
        assert_eq!(flow.parameter(Parameter::ImageSize, 0), Evidence::NotSeen);
        flow.hide();
        assert_eq!(flow.parameter(Parameter::ImageSize, 0), Evidence::Unknown);
    }

    #[test]
    fn fetch_marks() {
        let one = Target::Known(ComponentSet::single(0));
        let mut flow = Flow::new(2);
        flow.fetched(one);
        assert_eq!(flow.unchecked_fetches().0, ComponentSet::single(0));
        flow.checked(one, false);
        assert_eq!(flow.unchecked_fetches().1, ComponentSet::single(0));
        flow.checked(one, true);
        assert_eq!(
            flow.unchecked_fetches(),
            (ComponentSet::EMPTY, ComponentSet::EMPTY, false)
        );
        // A second fetch after the check needs a check of its own.
        flow.fetched(one);
        assert_eq!(flow.unchecked_fetches().0, ComponentSet::single(0));
        // Copied on: both components are unclear.
        flow.moved(Target::Known(ComponentSet::single(1)));
        assert_eq!(flow.unchecked_fetches().1, ComponentSet::first(2));
    }

    #[test]
    fn a_check_after_the_use_does_not_help() {
        let one = Target::Known(ComponentSet::single(0));
        let mut flow = Flow::new(2);
        flow.fetched(one);
        // Another component is invoked.
        flow.invoked(Target::Known(ComponentSet::single(1)));
        flow.checked(one, true);
        assert!(flow.unchecked_fetches().0.is_empty());
        flow.fetched(one);
        flow.invoked(one);
        flow.checked(one, true);
        assert_eq!(flow.unchecked_fetches().0, ComponentSet::single(0));
        // An unknown target may be the unchecked component.
        let mut flow = Flow::new(2);
        flow.fetched(one);
        flow.invoked(Target::Unknown);
        flow.checked(one, true);
        assert_eq!(flow.unchecked_fetches().1, ComponentSet::single(0));
    }
}
