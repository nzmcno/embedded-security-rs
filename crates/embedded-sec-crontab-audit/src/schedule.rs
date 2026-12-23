//! The five time fields.

use crate::input::CronProgram;

/// What the times mean.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Times {
    pub(crate) every_minute: bool,
    pub(crate) never: bool,
    /// Day of month and day of week work together in a way that is easy to get wrong.
    pub(crate) days: bool,
    /// Field with a step that is larger than its range.
    pub(crate) step: Option<&'static str>,
}

/// One of the five fields.
struct Field {
    name: &'static str,
    low: u8,
    high: u8,
    /// Names for the values from `low` on.
    names: &'static [&'static str],
}

const DAY_OF_WEEK: &str = "day of week";

static FIELDS: [Field; 5] = [
    Field {
        name: "minute",
        low: 0,
        high: 59,
        names: &[],
    },
    Field {
        name: "hour",
        low: 0,
        high: 23,
        names: &[],
    },
    Field {
        name: "day of month",
        low: 1,
        high: 31,
        names: &[],
    },
    Field {
        name: "month",
        low: 1,
        high: 12,
        names: &[
            "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
        ],
    },
    Field {
        name: DAY_OF_WEEK,
        low: 0,
        high: 7,
        names: &["sun", "mon", "tue", "wed", "thu", "fri", "sat"],
    },
];

/// Most days of each month.
const DAYS: [u8; 12] = [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// The values of a field, as bits.
#[derive(Clone, Copy, Default)]
struct Set {
    bits: u64,
    /// Begins with `*`. cron looks at this, not at the values.
    star: bool,
    step_too_large: bool,
}

impl Set {
    const fn has(self, value: u8) -> bool {
        value < 64 && (self.bits >> value) & 1 == 1
    }

    fn is_full(self, field: &Field) -> bool {
        // 7 is another name for Sunday.
        let high = if field.name == DAY_OF_WEEK { 6 } else { field.high };
        (field.low..=high).all(|value| self.has(value))
    }
}

/// Reads the five fields. The error is the name of the field that cannot be read.
pub(crate) fn parse(texts: &[&[u8]; 5], program: CronProgram) -> Result<Times, &'static str> {
    let mut sets = [Set::default(); 5];
    let mut times = Times::default();
    for ((text, field), set) in texts.iter().zip(&FIELDS).zip(&mut sets) {
        *set = parse_field(text, field, program).ok_or(field.name)?;
        if set.step_too_large {
            times.step = times.step.or(Some(field.name));
        }
    }
    let [minute, hour, day, month, weekday] = sets;
    let is_limited = |index: usize, set: Set| {
        FIELDS
            .get(index)
            .is_some_and(|field| !set.is_full(field))
    };
    let day_limited = is_limited(2, day);
    let weekday_limited = is_limited(4, weekday);
    times.every_minute = !is_limited(0, minute)
        && !is_limited(1, hour)
        && !is_limited(3, month)
        && !day_limited
        && !weekday_limited;

    let date_exists = (1u8..).zip(DAYS).any(|(number, days)| {
        month.has(number) && (1..=days).any(|value| day.has(value))
    });
    // One of the two is enough, unless one begins with `*`.
    let is_either = !day.star && !weekday.star;
    times.never = minute.bits == 0
        || hour.bits == 0
        || month.bits == 0
        || if is_either {
            !date_exists && weekday.bits == 0
        } else {
            !date_exists || weekday.bits == 0
        };
    times.days =
        (day_limited && weekday_limited) || (is_either && (day_limited || weekday_limited));
    Ok(times)
}

fn parse_field(text: &[u8], field: &Field, program: CronProgram) -> Option<Set> {
    let mut set = Set {
        star: text.first() == Some(&b'*'),
        ..Set::default()
    };
    for item in text.split(|&byte| byte == b',') {
        let mut parts = item.splitn(2, |&byte| byte == b'/');
        let range = parts.next()?;
        let step = match parts.next() {
            Some(step) => Some(number(step)?),
            None => None,
        };
        let (low, high) = if range == b"*" {
            (field.low, field.high)
        } else if let Some(sign) = range.iter().position(|&byte| byte == b'~') {
            // A random value of the range, both ends can be left out.
            if program != CronProgram::Cronie {
                return None;
            }
            let end = |text: Option<&[u8]>, missing: u8| match text {
                None | Some([]) => Some(missing),
                Some(text) => value(text, field),
            };
            let low = end(range.get(..sign), field.low)?;
            let high = end(range.get(sign + 1..), field.high)?;
            if low > high || step.is_some() {
                return None;
            }
            (low, high)
        } else {
            let mut ends = range.splitn(2, |&byte| byte == b'-');
            let low = value(ends.next()?, field)?;
            match ends.next() {
                Some(high) => {
                    let high = value(high, field)?;
                    let is_sunday = field.name == DAY_OF_WEEK && high == 0;
                    if is_sunday && low > 0 && program == CronProgram::Cronie {
                        (low, 7)
                    } else {
                        (low, high)
                    }
                }
                // A step needs a range.
                None if step.is_some() => return None,
                None => (low, low),
            }
        };
        let step = step.unwrap_or(1);
        if step == 0 {
            return None;
        }
        if low > high {
            match program {
                // No error, but no value fits.
                CronProgram::Debian => {}
                // Goes over the end, as from 23 to 7.
                CronProgram::Dcron => {
                    set.bits |= range_bits(low, field.high, step) | range_bits(field.low, high, step);
                }
                _ => return None,
            }
            continue;
        }
        set.step_too_large |= step > 1 && step > high - low;
        set.bits |= range_bits(low, high, step);
    }
    if field.name == DAY_OF_WEEK && set.has(7) {
        // Bit 7 becomes bit 0.
        set.bits = (set.bits & !(1u64 << 7)) | 1;
    }
    Some(set)
}

/// The step is not 0, and the values are below 64.
fn range_bits(low: u8, high: u8, step: u8) -> u64 {
    (low..=high.min(63))
        .step_by(usize::from(step.max(1)))
        .fold(0, |bits, value| bits | (1u64 << value))
}

/// A number with one to three digits, up to 255.
fn number(text: &[u8]) -> Option<u8> {
    if text.is_empty() || text.len() > 3 {
        return None;
    }
    text.iter().try_fold(0u8, |sum, byte| {
        let digit = byte.checked_sub(b'0').filter(|digit| *digit <= 9)?;
        sum.checked_mul(10)?.checked_add(digit)
    })
}

/// A number or a name, within the bounds of the field.
fn value(text: &[u8], field: &Field) -> Option<u8> {
    let named = (field.low..)
        .zip(field.names)
        .find(|(_, name)| text.eq_ignore_ascii_case(name.as_bytes()))
        .map(|(value, _)| value);
    named
        .or_else(|| number(text))
        .filter(|value| (field.low..=field.high).contains(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str, program: CronProgram) -> Result<Times, &'static str> {
        let mut words = text.split(' ').map(str::as_bytes);
        let fields = [(); 5].map(|()| words.next().unwrap());
        parse(&fields, program)
    }

    #[test]
    fn usual_times() {
        for text in [
            "17 * * * *",
            "25 6 * * *",
            "47 6 * * 7",
            "52 6 1 * *",
            "*/5 0-23/2 * jan-DEC mon-fri",
            "5-55/10 * * * *",
            "0 0 29 2 *",
            "0 0 1,15 * *",
            "0,30 * * * 0-6",
            "0 0 1-31 * *",
        ] {
            for program in [CronProgram::Debian, CronProgram::Cronie, CronProgram::Unknown] {
                assert_eq!(read(text, program), Ok(Times::default()), "{text}");
            }
        }
    }

    #[test]
    fn unreadable_fields() {
        for (text, field) in [
            ("60 * * * *", "minute"),
            ("-5 * * * *", "minute"),
            (", * * * *", "minute"),
            ("*/0 * * * *", "minute"),
            ("*/ * * * *", "minute"),
            ("5/10 * * * *", "minute"),
            ("*5 * * * *", "minute"),
            ("1~5 * * * *", "minute"),
            ("0 24 * * *", "hour"),
            ("0 0 0 * *", "day of month"),
            ("0 0 1 13 *", "month"),
            ("0 0 1 0 *", "month"),
            ("0 0 * * 8", "day of week"),
            ("0 0 * * monday", "day of week"),
            ("0 22-6 * * *", "hour"),
        ] {
            assert_eq!(read(text, CronProgram::Unknown), Err(field), "{text}");
        }
        assert!(read("1~5 ~ ~9 * *", CronProgram::Cronie).is_ok());
        assert!(read("9~5 * * * *", CronProgram::Cronie).is_err());
    }

    #[test]
    fn never() {
        for text in ["0 0 30 2 *", "0 0 31 2,4,6,9,11 *", "0 0 31 4 */2"] {
            let times = read(text, CronProgram::Unknown).unwrap();
            assert!(times.never, "{text}");
        }
        // Mondays are enough.
        assert!(!read("0 0 30 2 1", CronProgram::Unknown).unwrap().never);
        // Backwards.
        assert!(read("0 22-6 * * *", CronProgram::Debian).unwrap().never);
        assert!(!read("0 22-6 * * *", CronProgram::Dcron).unwrap().never);
        assert!(read("0 0 * * 5-0", CronProgram::Debian).unwrap().never);
        assert!(!read("0 0 * * 5-0", CronProgram::Cronie).unwrap().never);
    }

    #[test]
    fn steps_and_days() {
        assert_eq!(
            read("*/90 */24 * * *", CronProgram::Unknown).unwrap().step,
            Some("minute")
        );
        assert_eq!(
            read("*/59 */24 * * *", CronProgram::Unknown).unwrap().step,
            Some("hour")
        );
        for text in ["0 0 1 * 1", "0 0 1-7 * 1", "0 0 1-31 * 1", "0 0 */2 * 1"] {
            assert!(read(text, CronProgram::Unknown).unwrap().days, "{text}");
        }
        assert!(read("* * * * *", CronProgram::Unknown).unwrap().every_minute);
        assert!(read("*/1 0-23 * * 0-7", CronProgram::Unknown).unwrap().every_minute);
        assert!(!read("*/2 * * * *", CronProgram::Unknown).unwrap().every_minute);
    }
}
