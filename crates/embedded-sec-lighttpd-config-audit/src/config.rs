//! The settings of all texts, with the conditions they stand in.

use crate::condition::Context;
use crate::finding::{Finding, FindingKind, Place, Severity};
use crate::options::{Module, Opt};
use crate::text::Str;
use crate::value::{Entry, Value};

pub(crate) const MAX_CONTEXTS: usize = 64;
pub(crate) const MAX_SETTINGS: usize = 192;
/// Blocks inside each other.
pub(crate) const MAX_BLOCKS: usize = 16;

/// The part outside all conditions.
pub(crate) const GLOBAL: u8 = 0;

/// `=`, `:=` or `+=`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Set,
    Replace,
    Append,
}

/// One statement that sets an option.
#[derive(Clone, Copy)]
pub(crate) struct Setting<'a> {
    pub(crate) option: Opt,
    pub(crate) context: u8,
    pub(crate) operation: Operation,
    pub(crate) value: Value<'a>,
    pub(crate) place: Place,
}

/// Value of an option in a context.
#[derive(Clone, Copy)]
pub(crate) enum Answer<T> {
    /// Not in the text. The default counts.
    Unset,
    Is(T, Place),
    /// Set, but not to a value that can be judged. Another finding says so.
    Unclear(Place),
}

impl<T> Answer<T> {
    pub(crate) fn place(self) -> Option<Place> {
        match self {
            Self::Is(_, place) | Self::Unclear(place) => Some(place),
            Self::Unset => None,
        }
    }
}

/// First use of an option of a module.
#[derive(Clone, Copy)]
pub(crate) struct Use {
    pub(crate) place: Place,
    pub(crate) option: &'static str,
}

pub(crate) struct Config<'a> {
    contexts: [Context<'a>; MAX_CONTEXTS],
    context_count: usize,
    settings: [Option<Setting<'a>>; MAX_SETTINGS],
    setting_count: usize,
    uses: [Option<Use>; Module::COUNT],
    /// Place in the list of modules, from 1. 0 for one that lighttpd adds in front.
    positions: [Option<usize>; Module::COUNT],
    /// Whether lighttpd adds modules that are needed but not named.
    pub(crate) adds_modules: bool,
    /// Whether a part of the configuration is unknown, so that more modules can be
    /// loaded than the text says.
    pub(crate) is_incomplete: bool,
    /// Whether every client is trusted as a proxy, so that it can choose the address
    /// and the scheme that conditions compare.
    pub(crate) trusts_everyone: bool,
}

impl<'a> Config<'a> {
    pub(crate) const fn new() -> Self {
        Self {
            contexts: [Context::GLOBAL; MAX_CONTEXTS],
            context_count: 1,
            settings: [None; MAX_SETTINGS],
            setting_count: 0,
            uses: [None; Module::COUNT],
            positions: [None; Module::COUNT],
            adds_modules: true,
            is_incomplete: false,
            trusts_everyone: false,
        }
    }

    /// Returns the index of the condition, the old one if it is there already.
    /// `None` if there is no room.
    pub(crate) fn add_context(&mut self, context: Context<'a>) -> Option<u8> {
        let known = self
            .contexts
            .iter_mut()
            .enumerate()
            .take(self.context_count)
            .skip(1)
            .find(|(_, known)| known.is_same(&context));
        let index = match known {
            Some((index, known)) => {
                // One block for both, so an `else` before one of them restricts both.
                known.is_chained |= context.is_chained;
                index
            }
            None => {
                *self.contexts.get_mut(self.context_count)? = context;
                self.context_count += 1;
                self.context_count - 1
            }
        };
        u8::try_from(index).ok()
    }

    /// `false` if there is no room.
    pub(crate) fn add_setting(&mut self, setting: Setting<'a>) -> bool {
        let Some(slot) = self.settings.get_mut(self.setting_count) else {
            return false;
        };
        *slot = Some(setting);
        self.setting_count += 1;
        true
    }

    pub(crate) fn add_use(&mut self, module: Module, option: &'static str, place: Place) {
        if let Some(slot) = self.uses.get_mut(module.index()) {
            *slot = slot.or(Some(Use { place, option }));
        }
    }

    pub(crate) fn module_use(&self, module: Module) -> Option<Use> {
        self.uses.get(module.index()).copied().flatten()
    }

    pub(crate) fn set_positions(&mut self, positions: [Option<usize>; Module::COUNT]) {
        self.positions = positions;
    }

    pub(crate) fn position(&self, module: Module) -> Option<usize> {
        self.positions.get(module.index()).copied().flatten()
    }

    pub(crate) fn is_loaded(&self, module: Module) -> bool {
        module == Module::Core
            || self.position(module).is_some()
            || (self.adds_modules && (module.is_default() || self.is_added(module)))
    }

    /// Whether lighttpd adds the module because of another one in the list.
    fn is_added(&self, module: Module) -> bool {
        let causes: &[Module] = match module {
            Module::AuthnFile | Module::AuthnLdap => &[Module::Auth],
            Module::Vhostdb => &[
                Module::VhostdbDbi,
                Module::VhostdbLdap,
                Module::VhostdbMysql,
                Module::VhostdbPgsql,
            ],
            _ => &[],
        };
        causes.iter().any(|cause| self.position(*cause).is_some())
    }

    /// Whether the module can be there. For what is dangerous if it is there;
    /// [`is_loaded`](Self::is_loaded) is for what protects.
    pub(crate) fn may_be_loaded(&self, module: Module) -> bool {
        self.is_incomplete || self.is_loaded(module)
    }

    /// Whether requests can be answered by `module` before `protection` looks at
    /// them.
    pub(crate) fn answers_before(&self, module: Module, protection: Module) -> bool {
        module.answers_by_url()
            && match (self.position(module), self.position(protection)) {
                (Some(module), Some(protection)) => module < protection,
                _ => false,
            }
    }

    pub(crate) fn context(&self, id: u8) -> &Context<'a> {
        self.contexts
            .get(usize::from(id))
            .unwrap_or(&self.contexts[0])
    }

    /// All conditions with their index, without the part outside of them.
    pub(crate) fn conditions(&self) -> impl Iterator<Item = (u8, &Context<'a>)> + '_ {
        (0_u8..=u8::MAX)
            .zip(self.contexts.iter().take(self.context_count))
            .skip(1)
    }

    /// The condition itself and all around it, from the inside.
    pub(crate) fn chain(&self, id: u8) -> impl Iterator<Item = (u8, &Context<'a>)> + '_ {
        core::iter::successors(Some(id), move |id| Some(self.context(*id).parent))
            .take_while(|id| *id != GLOBAL)
            .take(MAX_CONTEXTS)
            .map(move |id| (id, self.context(id)))
    }

    pub(crate) fn settings(&self) -> impl Iterator<Item = &Setting<'a>> + '_ {
        self.settings.iter().flatten()
    }

    /// All statements about the option, in the order of the text.
    pub(crate) fn settings_of(&self, option: Opt) -> impl Iterator<Item = &Setting<'a>> + '_ {
        self.settings()
            .filter(move |setting| setting.option == option)
    }

    /// The last statement about the option in exactly this context.
    pub(crate) fn own(&self, option: Opt, context: u8) -> Option<&Setting<'a>> {
        self.settings()
            .filter(|setting| setting.option == option && setting.context == context)
            .last()
    }

    /// The contexts that set the option themselves, in the order of the text.
    pub(crate) fn holders(&self, option: Opt) -> impl Iterator<Item = u8> + '_ {
        (0_u8..=u8::MAX)
            .take(self.context_count)
            .filter(move |context| self.own(option, *context).is_some())
    }

    /// The statements that make up the value of an option in a context: ranges of
    /// positions, each with the context it counts for.
    ///
    /// `+=` extends a copy of the outer value as it was at that point of the text.
    /// Without a value of its own, a context has the final value of the next one
    /// around it.
    fn ranges(&self, option: Opt, context: u8) -> [Option<(u8, usize, usize)>; MAX_BLOCKS + 1] {
        let mut ranges = [None; MAX_BLOCKS + 1];
        let mut context = context;
        let mut until = usize::MAX;
        for range in &mut ranges {
            // The first statement that counts here, and whether it starts afresh.
            let mut first = None;
            for (position, setting) in self.settings().enumerate().take(until) {
                if setting.option == option && setting.context == context {
                    if setting.operation != Operation::Append {
                        first = Some((position, true));
                    } else if first.is_none() {
                        first = Some((position, false));
                    }
                }
            }
            if let Some((position, is_fresh)) = first {
                *range = Some((context, position, until));
                if is_fresh {
                    break;
                }
                until = position;
            }
            if context == GLOBAL {
                break;
            }
            context = self.context(context).parent;
        }
        ranges
    }

    /// The statements that make up the value of an option in a context.
    pub(crate) fn parts(
        &self,
        option: Opt,
        context: u8,
    ) -> impl Iterator<Item = &Setting<'a>> + '_ {
        let ranges = self.ranges(option, context);
        self.settings()
            .enumerate()
            .filter(move |(index, setting)| {
                setting.option == option
                    && ranges.iter().flatten().any(|(context, from, until)| {
                        setting.context == *context && (*from..*until).contains(index)
                    })
            })
            .map(|(_, setting)| setting)
    }

    /// The entries of a list in a context, with their places.
    pub(crate) fn entries(
        &self,
        option: Opt,
        context: u8,
    ) -> impl Iterator<Item = (Entry<'a>, Place)> + '_ {
        self.parts(option, context).flat_map(|setting| {
            let file = setting.place.file;
            setting.value.entries().map(move |entry| {
                let line = entry.line();
                (entry, Place { file, line })
            })
        })
    }

    /// Whether a list can be read completely, without variables. `true` if it is not
    /// set at all.
    pub(crate) fn is_readable(&self, option: Opt, context: u8) -> bool {
        self.parts(option, context)
            .all(|setting| setting.value.is_list() && !setting.value.needs_evaluation())
    }

    /// Whether a list has no entries for certain.
    pub(crate) fn is_empty(&self, option: Opt, context: u8) -> bool {
        self.is_readable(option, context) && self.entries(option, context).next().is_none()
    }

    /// The first statement of the value, if there is one.
    pub(crate) fn first_part(&self, option: Opt, context: u8) -> Option<Place> {
        self.parts(option, context)
            .next()
            .map(|setting| setting.place)
    }

    fn scalar<T>(
        &self,
        option: Opt,
        context: u8,
        read: impl Fn(Value<'a>) -> Option<T>,
    ) -> Answer<T> {
        let mut parts = self.parts(option, context);
        let Some(first) = parts.next() else {
            return Answer::Unset;
        };
        if parts.next().is_some() {
            return Answer::Unclear(first.place);
        }
        read(first.value).map_or(Answer::Unclear(first.place), |value| {
            Answer::Is(value, first.place)
        })
    }

    pub(crate) fn flag(&self, option: Opt, context: u8) -> Answer<bool> {
        self.scalar(option, context, Value::flag)
    }

    /// Whether a switch is on. `None` if it cannot be told.
    pub(crate) fn is_on(&self, option: Opt, context: u8, default: bool) -> Option<bool> {
        match self.flag(option, context) {
            Answer::Unset => Some(default),
            Answer::Is(is_on, _) => Some(is_on),
            Answer::Unclear(_) => None,
        }
    }

    pub(crate) fn number(&self, option: Opt, context: u8) -> Answer<u64> {
        self.scalar(option, context, Value::number)
    }

    pub(crate) fn text(&self, option: Opt, context: u8) -> Answer<Str<'a>> {
        self.scalar(option, context, Value::text)
    }

    /// Whether requests in this context come over TLS only, by a condition on the
    /// scheme.
    pub(crate) fn is_https_only(&self, context: u8) -> bool {
        !self.trusts_everyone && self.chain(context).any(|(_, outer)| outer.is_https_only())
    }

    /// Whether all requests without TLS meet the condition, unless an outer one
    /// excludes some.
    pub(crate) fn is_every_http(&self, context: &Context<'_>) -> bool {
        !self.trusts_everyone && context.is_every_http()
    }

    /// All URLs in this context begin like this. Empty if nothing is known.
    pub(crate) fn url_start(&self, context: u8) -> &'a [u8] {
        self.chain(context)
            .map(|(_, outer)| outer.url_start())
            .max_by_key(|start| start.len())
            .unwrap_or_default()
    }
}

/// A finding about an option.
pub(crate) const fn finding(
    severity: Severity,
    kind: FindingKind,
    option: Opt,
    place: Place,
) -> Finding {
    Finding::new(severity, kind).at(place).option(option.name())
}
