//! Whole-message reader: header plus a lazy, bounded iterator over the four
//! sections (RFC 1035 §4.1).

use core::fmt;

use crate::header::{Header, HEADER_LEN};
use crate::name::Name;
use crate::record::{Class, Question, Record, RecordType};
use crate::wire::{u16_at, u32_at};
use crate::Error;

/// Resource limits applied while reading a message.
///
/// Construct with [`Limits::default`] (or [`Limits::DEFAULT`]) and adjust
/// fields as needed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Limits {
    /// Longest accepted message in octets (default 65 535, the largest DNS
    /// message representable over TCP).
    pub max_message_len: usize,
    /// Most entries read from any one section (default 256). Larger counts
    /// yield [`Error::TooManyRecords`] after this many entries were read.
    pub max_records_per_section: u16,
    /// Most compression pointers followed per name (default 16).
    pub max_pointer_jumps: u8,
}

impl Limits {
    /// Default limits.
    pub const DEFAULT: Self = Self {
        max_message_len: 65_535,
        max_records_per_section: 256,
        max_pointer_jumps: 16,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Message section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Section {
    /// Question section.
    Question,
    /// Answer section.
    Answer,
    /// Authority section.
    Authority,
    /// Additional section.
    Additional,
}

const SECTIONS: [Section; 4] = [
    Section::Question,
    Section::Answer,
    Section::Authority,
    Section::Additional,
];

/// A DNS message whose header has been read.
///
/// `Debug` prints the header and length, not the message octets.
#[derive(Clone, Copy)]
pub struct Message<'a> {
    bytes: &'a [u8],
    header: Header,
    limits: Limits,
}

impl fmt::Debug for Message<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Message")
            .field("len", &self.bytes.len())
            .field("header", &self.header)
            .field("limits", &self.limits)
            .finish()
    }
}

impl<'a> Message<'a> {
    /// Checks the length limit and reads the header. Sections are read lazily
    /// by [`Message::entries`].
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] or [`Error::Truncated`].
    pub fn parse(bytes: &'a [u8], limits: Limits) -> Result<Self, Error> {
        if bytes.len() > limits.max_message_len {
            return Err(Error::TooLong);
        }
        let header = Header::parse(bytes)?;
        Ok(Self {
            bytes,
            header,
            limits,
        })
    }

    /// Decoded header.
    #[must_use]
    pub const fn header(&self) -> Header {
        self.header
    }

    /// Raw message octets.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Limits in effect.
    #[must_use]
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// Lazily iterates over questions, then answer, authority and additional
    /// records. The iterator yields `Err` once and then stops.
    #[must_use]
    pub fn entries(&self) -> Entries<'a> {
        let h = self.header;
        Entries {
            bytes: self.bytes,
            limits: self.limits,
            counts: [h.qdcount, h.ancount, h.nscount, h.arcount],
            section: 0,
            index: 0,
            pos: HEADER_LEN,
            done: false,
        }
    }
}

/// One question or resource record, tagged with its section and index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry<'a> {
    /// A question.
    Question {
        /// Zero-based index within the question section.
        index: u16,
        /// The question.
        question: Question<'a>,
    },
    /// A resource record.
    Record {
        /// Section containing the record.
        section: Section,
        /// Zero-based index within the section.
        index: u16,
        /// The record.
        record: Record<'a>,
    },
}

impl Entry<'_> {
    /// Section of this entry.
    #[must_use]
    pub const fn section(&self) -> Section {
        match self {
            Self::Question { .. } => Section::Question,
            Self::Record { section, .. } => *section,
        }
    }

    /// Index within the section.
    #[must_use]
    pub const fn index(&self) -> u16 {
        match self {
            Self::Question { index, .. } | Self::Record { index, .. } => *index,
        }
    }
}

/// Iterator returned by [`Message::entries`].
///
/// Work is bounded by `4 × max_records_per_section` entries, each of which
/// reads a bounded name and fixed fields.
#[derive(Clone)]
pub struct Entries<'a> {
    bytes: &'a [u8],
    limits: Limits,
    counts: [u16; 4],
    section: usize,
    index: u16,
    pos: usize,
    done: bool,
}

impl fmt::Debug for Entries<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries")
            .field("section", &self.section())
            .field("index", &self.index)
            .field("position", &self.pos)
            .field("done", &self.done)
            .finish()
    }
}

impl<'a> Entries<'a> {
    /// Offset of the next unread octet. After the iterator finished without
    /// error, octets from here to the end of the message are trailing data.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.pos
    }

    /// Section being read (or where reading stopped), `None` once all
    /// sections are complete.
    #[must_use]
    pub fn section(&self) -> Option<Section> {
        SECTIONS.get(self.section).copied()
    }

    /// Index of the next entry within [`Entries::section`].
    #[must_use]
    pub const fn index(&self) -> u16 {
        self.index
    }

    fn read_question(&mut self) -> Result<Question<'a>, Error> {
        let (name, end) = Name::parse_at(self.bytes, self.pos, self.limits.max_pointer_jumps)?;
        let qtype = u16_at(self.bytes, end).ok_or(Error::Truncated)?;
        let qclass = u16_at(self.bytes, end.saturating_add(2)).ok_or(Error::Truncated)?;
        self.pos = end.checked_add(4).ok_or(Error::Truncated)?;
        Ok(Question {
            name,
            qtype: RecordType::from_u16(qtype),
            qclass: Class::from_u16(qclass),
        })
    }

    fn read_record(&mut self) -> Result<Record<'a>, Error> {
        let (name, end) = Name::parse_at(self.bytes, self.pos, self.limits.max_pointer_jumps)?;
        let rtype = u16_at(self.bytes, end).ok_or(Error::Truncated)?;
        let class = u16_at(self.bytes, end.saturating_add(2)).ok_or(Error::Truncated)?;
        let ttl = u32_at(self.bytes, end.saturating_add(4)).ok_or(Error::Truncated)?;
        let rdlen = u16_at(self.bytes, end.saturating_add(8)).ok_or(Error::Truncated)?;
        let rdata_offset = end.checked_add(10).ok_or(Error::Truncated)?;
        let rdata_end = rdata_offset
            .checked_add(usize::from(rdlen))
            .ok_or(Error::Truncated)?;
        if rdata_end > self.bytes.len() {
            return Err(Error::Truncated);
        }
        self.pos = rdata_end;
        Ok(Record::new(
            name,
            RecordType::from_u16(rtype),
            class,
            ttl,
            self.bytes,
            rdata_offset,
            rdata_end,
            self.limits.max_pointer_jumps,
        ))
    }
}

impl<'a> Iterator for Entries<'a> {
    type Item = Result<Entry<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        // Skip exhausted sections (at most four steps).
        let (section, count) = loop {
            let Some(section) = SECTIONS.get(self.section).copied() else {
                self.done = true;
                return None;
            };
            let count = self.counts.get(self.section).copied().unwrap_or(0);
            if self.index < count {
                break (section, count);
            }
            self.section = self.section.saturating_add(1);
            self.index = 0;
        };
        debug_assert!(self.index < count);

        if self.index >= self.limits.max_records_per_section {
            self.done = true;
            return Some(Err(Error::TooManyRecords));
        }
        if self.pos >= self.bytes.len() {
            self.done = true;
            return Some(Err(Error::CountExceedsData));
        }

        let index = self.index;
        let result = if section == Section::Question {
            self.read_question()
                .map(|question| Entry::Question { index, question })
        } else {
            self.read_record().map(|record| Entry::Record {
                section,
                index,
                record,
            })
        };
        match result {
            Ok(entry) => {
                self.index = self.index.saturating_add(1);
                Some(Ok(entry))
            }
            Err(e) => {
                self.done = true;
                Some(Err(e))
            }
        }
    }
}

impl core::iter::FusedIterator for Entries<'_> {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    /// Query: id 0x1234, RD, one question www.example.com A IN.
    fn query() -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(b"\x03www\x07example\x03com\x00");
        m.extend_from_slice(&[0, 1, 0, 1]);
        m
    }

    #[test]
    fn reads_single_question() {
        let m = query();
        let msg = Message::parse(&m, Limits::default()).unwrap();
        let mut it = msg.entries();
        match it.next() {
            Some(Ok(Entry::Question { index: 0, question })) => {
                assert_eq!(question.qtype, RecordType::A);
                assert_eq!(question.qclass, Class::In);
            }
            other => panic!("unexpected {other:?}"),
        }
        assert!(it.next().is_none());
        assert_eq!(it.position(), m.len());
        assert_eq!(it.section(), None);
    }

    #[test]
    fn count_exceeding_data_at_boundary() {
        let mut m = query();
        m[7] = 1; // ancount = 1 but no record follows
        let msg = Message::parse(&m, Limits::default()).unwrap();
        let mut it = msg.entries();
        assert!(matches!(it.next(), Some(Ok(_))));
        assert_eq!(it.next(), Some(Err(Error::CountExceedsData)));
        assert_eq!(it.section(), Some(Section::Answer));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn truncated_mid_question() {
        let m = query();
        let cut = &m[..m.len() - 1];
        let msg = Message::parse(cut, Limits::default()).unwrap();
        let mut it = msg.entries();
        assert_eq!(it.next(), Some(Err(Error::Truncated)));
        assert_eq!(it.next(), None);
    }

    #[test]
    fn record_limit_enforced() {
        let mut m = query();
        m[5] = 2; // qdcount = 2
        m.extend_from_slice(&[0, 0, 1, 0, 1]); // second question: root A IN
        let mut limits = Limits::default();
        limits.max_records_per_section = 1;
        let msg = Message::parse(&m, limits).unwrap();
        let mut it = msg.entries();
        assert!(matches!(it.next(), Some(Ok(_))));
        assert_eq!(it.next(), Some(Err(Error::TooManyRecords)));
        limits.max_records_per_section = 2;
        let msg = Message::parse(&m, limits).unwrap();
        assert_eq!(msg.entries().filter(Result::is_ok).count(), 2);
    }

    #[test]
    fn message_length_limit() {
        let m = query();
        let mut limits = Limits::default();
        limits.max_message_len = m.len();
        assert!(Message::parse(&m, limits).is_ok());
        limits.max_message_len = m.len() - 1;
        assert_eq!(Message::parse(&m, limits).unwrap_err(), Error::TooLong);
    }

    #[test]
    fn record_rdata_past_end_is_truncated() {
        let mut m = query();
        m[7] = 1; // ancount = 1
        // answer: pointer to 12, type A, class IN, ttl 60, rdlength 4, only 2 octets
        m.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0]);
        let msg = Message::parse(&m, Limits::default()).unwrap();
        let mut it = msg.entries();
        assert!(matches!(it.next(), Some(Ok(_))));
        assert_eq!(it.next(), Some(Err(Error::Truncated)));
    }
}
