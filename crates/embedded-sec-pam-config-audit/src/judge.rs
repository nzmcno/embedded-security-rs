//! Whether a stack can say yes without a check. `docs/design.md` explains the method.
//!
//! Every action leads forward. So one pass over the entries finds all states that can
//! occur at each of them, and one pass backwards finds from where the stack ends with a
//! yes. There is no search over single ways and no recursion.

use crate::control::{Action, AUTH_ERR, IGNORE, SUCCESS};
use crate::finding::{Finding, FindingKind, Place, Report, Severity, Stack};
use crate::modules::{Condition, Guess, Limit, Role};
use crate::stack::{Entry, MAX_DEPTH, MAX_ENTRIES};

/// What the stack says so far.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Undecided,
    Yes,
    /// Yes, but with a result that is no success. It cannot become a success again.
    Doubtful,
    No,
}

const STATES: [State; 4] = [State::Undecided, State::Yes, State::Doubtful, State::No];
/// All four states without the flag.
const ALL_STATES: u8 = 0x0F;

impl State {
    const fn bit(self) -> u8 {
        match self {
            Self::Undecided => 1,
            Self::Yes => 2,
            Self::Doubtful => 4,
            Self::No => 8,
        }
    }
}

/// The state after an entry.
#[derive(Clone, Copy)]
enum Next {
    State(State),
    /// The one from the start of the substack, after `reset`.
    Saved,
}

/// What one result of an entry does.
#[derive(Clone, Copy)]
struct Step {
    action: Action,
    is_success: bool,
    /// Entry that comes next. The number of entries stands for the end.
    to: usize,
    /// Where the substack ends, for actions that can end it.
    end: usize,
    /// A jump that goes too far.
    is_beyond: bool,
}

impl Step {
    fn apply(&self, state: State) -> (usize, Next) {
        let next = |state| (self.to, Next::State(state));
        match self.action {
            Action::Ignore => next(state),
            Action::Ok | Action::Done => {
                let state = match state {
                    State::Undecided | State::Yes if self.is_success => State::Yes,
                    State::Undecided | State::Yes => State::Doubtful,
                    State::Doubtful | State::No => state,
                };
                if self.action == Action::Done && state != State::No {
                    (self.end, Next::State(state))
                } else {
                    next(state)
                }
            }
            Action::Bad => next(State::No),
            Action::Die => (self.end, Next::State(State::No)),
            Action::Reset => (self.to, Next::Saved),
            Action::Jump(_) if self.is_beyond => next(State::No),
            Action::Jump(_) => next(state),
        }
    }

    /// The entry that comes next and the states that are possible there. It is more than
    /// one only after `reset`, if `saved` has more than one.
    fn follow(&self, state: State, saved: u8) -> (usize, u8) {
        let (to, next) = self.apply(state);
        match next {
            Next::State(state) => (to, state.bit()),
            Next::Saved => (to, saved),
        }
    }
}

/// The states that can occur. The lower four bits stand for states without the flag of
/// the walk, the upper four for those with it.
struct Flow {
    /// Before each entry, and at the end.
    at: [u8; MAX_ENTRIES + 1],
    /// States from the start of the substack around each entry.
    saved: [u8; MAX_ENTRIES],
}

impl Flow {
    fn join(&mut self, index: usize, states: u8) {
        if let Some(slot) = self.at.get_mut(index) {
            *slot |= states;
        }
    }

    fn at(&self, index: usize) -> u8 {
        self.at.get(index).copied().unwrap_or(u8::MAX)
    }

    fn saved(&self, index: usize) -> u8 {
        self.saved.get(index).copied().unwrap_or(ALL_STATES)
    }
}

const fn bit(code: u8) -> u32 {
    1 << code
}

/// The numbers of the bits that are set.
fn codes(set: u32) -> impl Iterator<Item = u8> {
    (0..32_u8).filter(move |code| set & bit(*code) != 0)
}

/// Who starts the programs that use a service.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Caller {
    /// A user, as with `su`.
    User,
    /// The system. The program runs as root for everybody.
    System,
    /// The login screen, for itself or for an automatic login. It lets a fixed user in
    /// without a check on purpose.
    Screen,
    Unknown,
}

/// A stack and what is known about its service.
pub(crate) struct Judge<'a> {
    pub(crate) entries: &'a [Entry],
    pub(crate) stack: Stack,
    pub(crate) service: Place,
    pub(crate) caller: Caller,
    /// The service `other`, which may refuse everybody.
    pub(crate) is_other: bool,
}

impl Judge<'_> {
    /// Judges the stack. Only for `auth` and `account`.
    pub(crate) fn audit(&self, report: &mut dyn Report) {
        if self.entries.is_empty() {
            return;
        }
        let (state, decider) = self.run();
        if let (State::Yes, Some(entry)) = (state, decider) {
            self.add(report, self.severity_of_open(), FindingKind::StackOpen, entry);
        } else {
            self.ways(state, report);
        }
        self.jumps(report);
        if self.stack == Stack::Auth {
            self.attempts(report);
            self.first_pass(report);
        }
    }

    fn severity_of_open(&self) -> Severity {
        match (self.stack, self.caller) {
            (Stack::Account, _) | (_, Caller::Screen) => Severity::Medium,
            _ => Severity::High,
        }
    }

    fn add(&self, report: &mut dyn Report, severity: Severity, kind: FindingKind, entry: &Entry) {
        report.add(
            Finding::new(severity, kind)
                .at(entry.place)
                .stack(self.stack)
                .module(entry.module)
                .service(self.service),
        );
    }

    fn has(&self, role: Role) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.behaviour.role == role)
    }

    fn step(&self, index: usize, entry: &Entry, code: u8) -> Step {
        let action = entry.actions.get(code);
        let after = index + 1;
        let mut step = Step {
            action,
            is_success: code == SUCCESS,
            to: after,
            end: after,
            is_beyond: false,
        };
        match action {
            Action::Done | Action::Die => {
                while self.is_inside(step.end, entry.level) {
                    step.end += 1;
                }
            }
            Action::Jump(count) => {
                for _ in 0..count {
                    if !self.is_inside(step.to, entry.level) {
                        step.is_beyond = true;
                        break;
                    }
                    step.to += 1;
                    // A substack counts as one entry.
                    while self.is_inside(step.to, entry.level + 1) {
                        step.to += 1;
                    }
                }
            }
            _ => {}
        }
        step
    }

    /// Whether there is an entry that is at least so deep.
    fn is_inside(&self, index: usize, level: usize) -> bool {
        self.entries
            .get(index)
            .is_some_and(|entry| entry.level >= level)
    }

    /// Follows the stack with the usual result of each entry: every check and every
    /// condition fails. Returns the last state and the entry that made it a yes.
    fn run(&self) -> (State, Option<&Entry>) {
        let mut state = State::Undecided;
        let mut decider = None;
        let mut saved = [State::Undecided; MAX_DEPTH + 1];
        let mut index = 0;
        while let Some(entry) = self.entries.get(index) {
            if entry.behaviour.role == Role::Marker {
                if let Some(slot) = saved.get_mut(entry.level + 1) {
                    *slot = state;
                }
                index += 1;
                continue;
            }
            let (to, next) = self
                .step(index, entry, entry.behaviour.usual)
                .apply(state);
            let next = match next {
                Next::State(state) => state,
                Next::Saved => saved.get(entry.level).copied().unwrap_or(State::Undecided),
            };
            if next == State::Yes && state != State::Yes {
                decider = Some(entry);
            }
            state = next;
            // Always greater than before.
            index = to;
        }
        (state, decider)
    }

    /// Finds the states that can occur if each entry returns one of the results that
    /// `results` allows. `mark` sets or clears the flag of a way.
    fn flow(
        &self,
        results: impl Fn(&Entry) -> u32,
        mark: impl Fn(&Entry, u8, bool) -> bool,
    ) -> Flow {
        let mut flow = Flow {
            at: [0; MAX_ENTRIES + 1],
            saved: [ALL_STATES; MAX_ENTRIES],
        };
        let mut levels = [State::Undecided.bit(); MAX_DEPTH + 1];
        flow.join(0, State::Undecided.bit());
        for (index, entry) in self.entries.iter().enumerate() {
            let states = flow.at(index);
            let saved = levels.get(entry.level).copied().unwrap_or(ALL_STATES);
            if let Some(slot) = flow.saved.get_mut(index) {
                *slot = saved;
            }
            if entry.behaviour.role == Role::Gap {
                // The lines can do anything, also jump over later ones. A jump that seems
                // to go over all of them can end inside, so `states` does not matter.
                for later in index + 1..=self.entries.len() {
                    flow.join(later, u8::MAX);
                }
                continue;
            }
            if states == 0 {
                continue;
            }
            if entry.behaviour.role == Role::Marker {
                flow.join(index + 1, states);
                if let Some(slot) = levels.get_mut(entry.level + 1) {
                    *slot = (states | (states >> 4)) & ALL_STATES;
                }
                continue;
            }
            for code in codes(results(entry)) {
                let step = self.step(index, entry, code);
                for (state, shift) in STATES
                    .into_iter()
                    .flat_map(|state| [(state, 0), (state, 4)])
                {
                    if states & (state.bit() << shift) == 0 {
                        continue;
                    }
                    let (to, next) = step.follow(state, saved);
                    let is_marked = mark(entry, code, shift != 0);
                    flow.join(to, if is_marked { next << 4 } else { next });
                }
            }
        }
        flow
    }

    /// For each entry the states from which the stack surely ends with a yes, although
    /// from here on every check and every condition fails.
    fn wins(&self, flow: &Flow) -> [u8; MAX_ENTRIES + 1] {
        let mut wins = [0; MAX_ENTRIES + 1];
        if let Some(end) = wins.get_mut(self.entries.len()) {
            *end = State::Yes.bit();
        }
        for (index, entry) in self.entries.iter().enumerate().rev() {
            let states = match entry.behaviour.role {
                Role::Marker => wins.get(index + 1).copied().unwrap_or(0),
                Role::Gap => 0,
                _ => {
                    let step = self.step(index, entry, entry.behaviour.usual);
                    STATES
                        .into_iter()
                        .filter(|state| {
                            let (to, next) = step.follow(*state, flow.saved(index));
                            wins.get(to).is_some_and(|wins| next & !wins == 0)
                        })
                        .fold(0, |states, state| states | state.bit())
                }
            };
            if let Some(slot) = wins.get_mut(index) {
                *slot = states;
            }
        }
        wins
    }

    /// Looks for the results that turn a refusal into a yes, for a stack that refuses
    /// if every check and every condition fails.
    fn ways(&self, state: State, report: &mut dyn Report) {
        // The flag means that a check has succeeded.
        let flow = self.flow(
            |entry| bit(entry.behaviour.usual) | entry.behaviour.others,
            |entry, code, flag| flag || is_proof(entry, code),
        );
        let wins = self.wins(&flow);
        for (index, entry) in self.entries.iter().enumerate() {
            let (mut opens, mut has_condition, mut has_error, mut is_unknown) =
                (false, false, false, false);
            let states = flow.at(index);
            // States without a proof from which the stack refuses so far.
            let losing = states & !wins.get(index).copied().unwrap_or(0);
            let results = match entry.behaviour.role {
                // Not modules.
                Role::Marker | Role::Gap => 0,
                _ => bit(entry.behaviour.usual) | entry.behaviour.others,
            };
            for code in codes(results) {
                let step = self.step(index, entry, code);
                for state in STATES {
                    if losing & state.bit() == 0 {
                        continue;
                    }
                    let (to, next) = step.follow(state, flow.saved(index));
                    if !wins.get(to).is_some_and(|wins| wins & next != 0) {
                        continue;
                    }
                    let is_mild = matches!(code, SUCCESS | IGNORE);
                    match entry.behaviour.role {
                        _ if is_proof(entry, code) => {}
                        // Only a `reset` that goes back to a yes from an earlier entry.
                        _ if code == entry.behaviour.usual => opens = true,
                        Role::Unknown => is_unknown = true,
                        Role::Condition | Role::ConditionOrQuiet | Role::Member if is_mild => {
                            has_condition = true;
                        }
                        Role::Pass if is_mild => opens = true,
                        _ => has_error = true,
                    }
                }
            }
            let is_auth = self.stack == Stack::Auth;
            if opens {
                self.add(report, self.severity_of_open(), FindingKind::StackOpen, entry);
            }
            if has_condition {
                let severity = self.severity_of(entry.behaviour.condition);
                self.add(report, severity, FindingKind::StackCondition, entry);
            }
            if has_error {
                let severity = if is_auth { Severity::High } else { Severity::Low };
                self.add(report, severity, FindingKind::StackError, entry);
            }
            if is_unknown {
                let severity = if is_auth { Severity::Medium } else { Severity::Low };
                self.add(report, severity, FindingKind::StackUnknown, entry);
            }
            let is_check =
                entry.behaviour.role == Role::Check || entry.behaviour.limit != Limit::None;
            if is_check && states == 0 {
                self.add(report, Severity::Medium, FindingKind::CheckNotReached, entry);
            }
        }
        let yes = State::Yes.bit() | (State::Yes.bit() << 4);
        if flow.at(self.entries.len()) & yes == 0 {
            self.closed(report);
        } else if state == State::Undecided && !self.has(Role::Gap) {
            if let Some(last) = self.entries.last() {
                self.add(report, Severity::Low, FindingKind::StackUndecided, last);
            }
        }
    }

    /// Nobody gets in. On purpose, if the stack only refuses.
    fn closed(&self, report: &mut dyn Report) {
        let expects_a_yes = self.entries.iter().any(|entry| {
            matches!(
                entry.behaviour.role,
                Role::Check
                    | Role::Condition
                    | Role::ConditionOrQuiet
                    | Role::Member
                    | Role::Unknown
                    // A mistake in the line.
                    | Role::Fails
            )
        });
        let is_on_purpose = !expects_a_yes && self.has(Role::Refuse);
        if is_on_purpose && self.is_other {
            return;
        }
        let severity = if is_on_purpose {
            Severity::Info
        } else {
            Severity::High
        };
        let place = self
            .entries
            .iter()
            .find(|entry| matches!(entry.behaviour.role, Role::Refuse | Role::Fails))
            .or(self.entries.last());
        if let Some(entry) = place {
            self.add(report, severity, FindingKind::StackClosed, entry);
        }
    }

    fn severity_of(&self, condition: Condition) -> Severity {
        let in_auth = match condition {
            Condition::Claimed | Condition::Others | Condition::NoKey => Severity::High,
            Condition::Caller => match self.caller {
                Caller::User => Severity::Info,
                Caller::System | Caller::Screen => Severity::High,
                Caller::Unknown => Severity::Medium,
            },
            // The module looks at the user who runs the program. That is root here, and
            // root is in the group 0, which counts if there is no group `wheel`.
            Condition::Members if self.caller == Caller::System => Severity::High,
            Condition::Members => Severity::Medium,
            Condition::Recent => Severity::Low,
        };
        if self.stack == Stack::Account {
            // `auth` has asked for a proof before.
            in_auth.min(Severity::Low)
        } else {
            in_auth.min(self.severity_of_open())
        }
    }

    /// Jumps that lead too far. Lines that were not given could be their goal.
    fn jumps(&self, report: &mut dyn Report) {
        if self.has(Role::Gap) {
            return;
        }
        for (index, entry) in self.entries.iter().enumerate() {
            let results = bit(entry.behaviour.usual) | entry.behaviour.others;
            if codes(results).any(|code| self.step(index, entry, code).is_beyond) {
                self.add(report, Severity::Medium, FindingKind::JumpBeyond, entry);
            }
        }
    }

    /// Whether failed attempts are counted, and whether a lock has an effect.
    fn attempts(&self, report: &mut dyn Report) {
        let find = |guess| {
            self.entries
                .iter()
                .position(|entry| is_guessable(entry, guess))
        };
        let (local, server) = (find(Guess::Local), find(Guess::Server));
        let Some(password) = local.or(server).and_then(|index| self.entries.get(index)) else {
            return;
        };
        if self.has(Role::Gap) {
            // The limit can be in the lines that were not given.
            return;
        }
        let Some(limit) = self
            .entries
            .iter()
            .position(|entry| entry.behaviour.limit != Limit::None)
        else {
            let severity = if local.is_some() {
                Severity::Medium
            } else {
                Severity::Info
            };
            self.add(report, severity, FindingKind::AttemptsUnlimited, password);
            return;
        };

        // The account is locked, and somebody knows the password. The flag means that a
        // password was right.
        let locked = self.flow(
            |entry| match (entry.behaviour.limit, entry.behaviour.role) {
                (Limit::None, Role::Check) => bit(entry.behaviour.usual) | bit(SUCCESS),
                (Limit::None, _) => mild_results(entry),
                _ => bit(AUTH_ERR),
            },
            |entry, code, flag| {
                flag || (code == SUCCESS
                    && (is_guessable(entry, Guess::Local) || is_guessable(entry, Guess::Server)))
            },
        );
        if locked.at(self.entries.len()) & (State::Yes.bit() << 4) != 0 {
            if let Some(entry) = self.entries.get(limit) {
                self.add(report, Severity::Medium, FindingKind::AttemptsSkipped, entry);
            }
        }

        // Every password is wrong. The flag means that a failure is not counted yet.
        let Some(local) = local else {
            return;
        };
        let is_counted_first = self
            .entries
            .iter()
            .take(local)
            .any(|entry| entry.behaviour.limit == Limit::Both);
        if is_counted_first {
            return;
        }
        let failed = self.flow(mild_results, |entry, _, flag| {
            match entry.behaviour.limit {
                Limit::Counter | Limit::Both => false,
                Limit::None | Limit::Gate => flag || is_guessable(entry, Guess::Local),
            }
        });
        if failed.at(self.entries.len()) & (ALL_STATES << 4) != 0 {
            self.add(report, Severity::Medium, FindingKind::AttemptsUncounted, password);
        }
    }

    /// Checks that need the password of an earlier module, if there is none.
    fn first_pass(&self, report: &mut dyn Report) {
        let mut has_asked = false;
        for entry in self.entries {
            if entry.behaviour.needs_password && !has_asked {
                self.add(report, Severity::Low, FindingKind::FirstPass, entry);
            }
            has_asked |= entry.behaviour.asks;
        }
    }
}

fn is_proof(entry: &Entry, code: u8) -> bool {
    entry.behaviour.role == Role::Check && code == SUCCESS
}

fn is_guessable(entry: &Entry, guess: Guess) -> bool {
    entry.behaviour.role == Role::Check && entry.behaviour.guess == guess
}

/// The usual result, and for a condition also the others that are no errors.
fn mild_results(entry: &Entry) -> u32 {
    let usual = bit(entry.behaviour.usual);
    match entry.behaviour.role {
        Role::Condition | Role::ConditionOrQuiet | Role::Member => {
            usual | (entry.behaviour.others & (bit(SUCCESS) | bit(IGNORE)))
        }
        _ => usual,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::{Files, Set};
    use crate::finding::Findings;
    use crate::policy::{File, Policy};
    use crate::stack::{self, Service};
    use std::string::String;
    use std::vec;
    use std::vec::Vec;

    /// Lines without `auth`. `>` in front stands for a line of a substack, which has to
    /// be the last one.
    fn judge(lines: &[&str]) -> Vec<String> {
        let mut outer = String::new();
        let mut inner = String::new();
        for line in lines {
            match line.strip_prefix('>') {
                Some(line) => inner += &std::format!("auth {line}\n"),
                None => outer += &std::format!("auth {line}\n"),
            }
        }
        let files = [
            File::new("/etc/pam.d/a", outer.as_bytes()),
            File::new("/etc/pam.d/b", inner.as_bytes()),
        ];
        let service = Service {
            name: b"a",
            file: 0,
            line: 1,
            field: None,
        };
        let mut findings = Findings::<16>::new();
        let entries = stack::read(
            &mut Files::new(&files),
            &service,
            Stack::Auth,
            &Policy::new(),
            &mut Set::default(),
            &mut findings,
        );
        let judge = Judge {
            entries: entries.as_slice(),
            stack: Stack::Auth,
            service: service.place(),
            caller: Caller::Unknown,
            is_other: false,
        };
        judge.audit(&mut findings);
        findings
            .iter()
            .filter(|finding| finding.kind != FindingKind::AttemptsUnlimited)
            .map(|finding| {
                let line = finding.place.map_or(0, |place| place.line);
                std::format!("{} {line}", finding.kind.code())
            })
            .collect()
    }

    #[test]
    fn plain_control_words() {
        for (lines, expected) in [
            (vec!["required pam_unix.so"], vec![]),
            (vec!["required pam_permit.so"], vec!["PAM-STACK-OPEN 1"]),
            // A failed `required` stays, whatever follows.
            (vec!["required pam_unix.so", "sufficient pam_permit.so"], vec![]),
            (
                vec!["sufficient pam_unix.so", "required pam_permit.so"],
                vec!["PAM-STACK-OPEN 2"],
            ),
            (
                vec!["sufficient pam_unix.so"],
                vec!["PAM-STACK-UNDECIDED 1"],
            ),
            (vec!["sufficient pam_unix.so", "required pam_deny.so"], vec![]),
            (
                vec!["optional pam_permit.so", "sufficient pam_unix.so"],
                vec!["PAM-STACK-OPEN 1"],
            ),
            (vec!["required pam_deny.so"], vec!["PAM-STACK-CLOSED 1"]),
            (
                vec!["requisite pam_deny.so", "required pam_unix.so"],
                vec!["PAM-CHECK-UNREACHED 2", "PAM-STACK-CLOSED 1"],
            ),
        ] {
            assert_eq!(judge(&lines), expected, "{lines:?}");
        }
    }

    #[test]
    fn jumps_and_lists() {
        for (lines, expected) in [
            // The usual form of Debian.
            (
                vec![
                    "[success=1 default=ignore] pam_unix.so",
                    "requisite pam_deny.so",
                    "required pam_permit.so",
                ],
                vec![],
            ),
            // One too many.
            (
                vec![
                    "[success=2 default=ignore] pam_unix.so",
                    "requisite pam_deny.so",
                    "required pam_permit.so",
                ],
                vec!["PAM-STACK-CLOSED 2"],
            ),
            (
                vec![
                    "[default=1] pam_unix.so",
                    "requisite pam_deny.so",
                    "required pam_permit.so",
                ],
                vec!["PAM-STACK-OPEN 3"],
            ),
            (
                vec![
                    "[success=1 authinfo_unavail=1 default=ignore] pam_unix.so",
                    "requisite pam_deny.so",
                    "required pam_permit.so",
                ],
                vec!["PAM-STACK-ERROR 1"],
            ),
            (
                vec!["[success=3 default=die] pam_unix.so", "required pam_env.so"],
                vec!["PAM-STACK-CLOSED 2", "PAM-JUMP 1"],
            ),
        ] {
            assert_eq!(judge(&lines), expected, "{lines:?}");
        }
    }

    #[test]
    fn ok_for_a_failure_is_no_success() {
        // `ok` for a failure makes the stack end with this failure.
        let lines = ["[default=ok] pam_unix.so", "optional pam_permit.so"];
        assert_eq!(judge(&lines), [""; 0]);
    }

    #[test]
    fn substacks() {
        // `done` ends only the substack, and a failure stays.
        let lines = [
            "substack b",
            "required pam_deny.so",
            ">sufficient pam_unix.so",
        ];
        assert_eq!(judge(&lines), ["PAM-STACK-CLOSED 2"]);
        let lines = [
            "substack b",
            "optional pam_permit.so",
            ">requisite pam_unix.so",
        ];
        assert_eq!(judge(&lines), [""; 0]);
        // A jump over a substack skips all of it.
        let lines = [
            "[default=1] pam_env.so",
            "substack b",
            "required pam_permit.so",
            ">required pam_unix.so",
            ">required pam_unix.so",
        ];
        assert_eq!(
            judge(&lines),
            ["PAM-STACK-OPEN 3"],
            "the check is never reached"
        );
        // `reset`, here in line 2 of the substack, forgets the failure.
        let lines = [
            "required pam_permit.so",
            "substack b",
            ">required pam_unix.so",
            ">[default=reset] pam_env.so",
        ];
        assert_eq!(judge(&lines), ["PAM-STACK-OPEN 2"]);
        // Only after a success of `pam_rootok` there is a yes to go back to.
        let lines = [
            "optional pam_rootok.so",
            "substack b",
            ">required pam_unix.so",
            ">[default=reset] pam_env.so",
        ];
        assert_eq!(
            judge(&lines),
            [
                "PAM-STACK-OPEN 2",
                "PAM-STACK-ERROR 2",
                "PAM-STACK-UNDECIDED 2"
            ]
        );
    }

    #[test]
    fn a_jump_can_end_in_lines_that_were_not_given() {
        // `b` is empty, `c` does not exist. The included lines could let anybody in.
        let lines = [
            "[default=1] pam_env.so",
            "include c",
            "required pam_deny.so",
        ];
        assert_eq!(judge(&lines), [""; 0], "not closed for sure");
    }

    #[test]
    fn unknown_modules() {
        assert_eq!(
            judge(&["sufficient pam_vendor.so", "required pam_deny.so"]),
            ["PAM-STACK-UNKNOWN 1"]
        );
        // It cannot help after a check that has to succeed.
        assert_eq!(
            judge(&["required pam_unix.so", "sufficient pam_vendor.so"]),
            [""; 0]
        );
    }

    #[test]
    fn numbers_of_codes() {
        let set: Vec<u8> = codes(bit(0) | bit(31)).collect();
        assert_eq!(set, [0, 31]);
        assert_eq!(codes(u32::MAX).count(), 32);
    }
}
