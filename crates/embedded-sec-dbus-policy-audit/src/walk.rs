//! Finds the elements that have a meaning at their place.

use crate::item::Item;
use crate::rule::{Rule, Subject};
use crate::value::Value;
use crate::xml::{Event, Problem, Reader, Tag};

/// What one file has, in reading order. The numbers are lines.
pub(crate) enum Step<'t, 'a> {
    Problem(Problem, u32),
    Comment(&'a str, u32),
    /// Text where only elements belong.
    StrayText(u32),
    /// The outermost element is another one. Nothing follows but problems and
    /// comments.
    NotBusConfig(u32),
    /// Nothing follows from inside of it.
    Unknown(u32),
    /// The same.
    Misplaced(Item, u32),
    /// The start of any element that has a meaning.
    Start(Item, &'t Tag<'a>),
    /// The end of an element directly in `busconfig`, with its text. Not for
    /// `policy`.
    Setting(Item, &'t Tag<'a>, Value<'a>),
    /// Follows after its `Start`.
    Rule(Rule<'t, 'a>),
}

/// An element directly in `busconfig`.
struct Outer<'a> {
    item: Item,
    tag: Tag<'a>,
}

pub(crate) fn walk<'a>(text: &'a str, visit: &mut dyn FnMut(Step<'_, 'a>)) {
    let mut reader = Reader::new(text);
    let mut depth = 0usize;
    // The depth of an element that is left out with all that is in it.
    let mut left_out = None;
    let mut outer: Option<Outer<'a>> = None;
    while let Some(event) = reader.next() {
        match event {
            Event::Problem(problem, line) => visit(Step::Problem(problem, line)),
            Event::Comment(comment, line) => visit(Step::Comment(comment, line)),
            Event::Text(line) => {
                let is_expected =
                    depth == 2 && outer.as_ref().is_some_and(|outer| outer.item.has_text());
                if left_out.is_none() && !is_expected {
                    visit(Step::StrayText(line));
                }
            }
            Event::Start(tag) => {
                depth = depth.saturating_add(1);
                if left_out.is_some() {
                    continue;
                }
                let known = Item::element(tag.name);
                let Some(item) = known.filter(|item| belongs(*item, depth, outer.as_ref())) else {
                    left_out = Some(depth);
                    visit(match known {
                        _ if depth == 1 => Step::NotBusConfig(tag.line),
                        Some(item) => Step::Misplaced(item, tag.line),
                        None => Step::Unknown(tag.line),
                    });
                    continue;
                };
                visit(Step::Start(item, &tag));
                if depth == 2 {
                    outer = Some(Outer { item, tag });
                } else if matches!(item, Item::Allow | Item::Deny) {
                    if let Some(policy) = &outer {
                        visit(Step::Rule(Rule {
                            is_allow: item == Item::Allow,
                            subject: Subject::of(&policy.tag),
                            tag: &tag,
                        }));
                    }
                }
            }
            Event::End(value) => {
                if left_out == Some(depth) {
                    left_out = None;
                } else if left_out.is_none() && depth == 2 {
                    if let Some(Outer { item, tag }) = outer.take() {
                        if item != Item::Policy {
                            visit(Step::Setting(item, &tag, value));
                        }
                    }
                }
                depth = depth.saturating_sub(1);
            }
        }
    }
}

fn belongs(item: Item, depth: usize, outer: Option<&Outer<'_>>) -> bool {
    match depth {
        1 => item == Item::BusConfig,
        2 => item.is_setting(),
        3 => match outer.map(|outer| outer.item) {
            Some(Item::Policy) => matches!(item, Item::Allow | Item::Deny),
            Some(Item::Selinux) => item == Item::Associate,
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;
    use std::string::String;
    use std::vec::Vec;

    fn steps(text: &str) -> String {
        let mut steps = Vec::new();
        walk(text, &mut |step| {
            steps.push(match step {
                Step::Problem(problem, line) => format!("{problem:?} {line}"),
                Step::Comment(_, line) => format!("comment {line}"),
                Step::StrayText(line) => format!("stray {line}"),
                Step::NotBusConfig(line) => format!("root {line}"),
                Step::Unknown(line) => format!("unknown {line}"),
                Step::Misplaced(item, line) => format!("misplaced {} {line}", item.name()),
                Step::Start(item, tag) => format!("{} {}", item.name(), tag.line),
                Step::Setting(item, _, value) => format!("/{} {:?}", item.name(), value.raw()),
                Step::Rule(rule) => format!("rule {}", rule.is_allow),
            });
        });
        steps.join(", ")
    }

    #[test]
    fn places() {
        assert_eq!(
            steps("<busconfig>\n<user>x</user>\n<policy>\n<allow/>\n<deny></deny></policy></busconfig>"),
            "busconfig 1, user 2, /user \"x\", policy 3, allow 4, rule true, deny 5, rule false"
        );
        assert_eq!(
            steps("<busconfig><selinux><associate/><allow/></selinux></busconfig>"),
            "busconfig 1, selinux 1, associate 1, misplaced allow 1, \
             /selinux \"<associate/><allow/>\""
        );
    }

    #[test]
    fn what_is_left_out() {
        assert_eq!(
            steps("<busconfig><x>t<user>y</user></x><allow>t</allow>t</busconfig>"),
            "busconfig 1, unknown 1, misplaced allow 1, stray 1"
        );
        assert_eq!(
            steps("<busconfig><policy>t<policy><allow/></policy><deny/></policy></busconfig>"),
            "busconfig 1, policy 1, stray 1, misplaced policy 1, deny 1, rule false"
        );
        assert_eq!(
            steps("<policy><allow/></policy><!-- -->"),
            "root 1, comment 1"
        );
        assert_eq!(
            steps("<busconfig><listen>a<b/></listen><fork>t</fork></busconfig>"),
            "busconfig 1, listen 1, unknown 1, /listen \"a<b/>\", fork 1, stray 1, /fork \"t\""
        );
    }
}
