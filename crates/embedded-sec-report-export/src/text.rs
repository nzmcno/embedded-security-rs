//! Plain-text aligned table writer with bounded column widths.

use core::fmt::{self, Display, Write};

use crate::Error;

/// Horizontal alignment of a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Align {
    /// Pad on the right.
    Left,
    /// Pad on the left.
    Right,
}

/// A table column: title, fixed width in `char`s (1..=255) and alignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Column<'a> {
    title: &'a str,
    width: u8,
    align: Align,
}

impl<'a> Column<'a> {
    /// Creates a column description. Width 0 is rejected by [`TableWriter::new`].
    #[must_use]
    pub const fn new(title: &'a str, width: u8, align: Align) -> Self {
        Self {
            title,
            width,
            align,
        }
    }

    /// Column title.
    #[must_use]
    pub const fn title(&self) -> &'a str {
        self.title
    }

    /// Column width in `char`s.
    #[must_use]
    pub const fn width(&self) -> u8 {
        self.width
    }

    /// Column alignment.
    #[must_use]
    pub const fn align(&self) -> Align {
        self.align
    }
}

/// Column separator.
const SEPARATOR: &str = "  ";
/// Marker replacing the last visible character of a truncated cell.
const TRUNCATION_MARK: char = '~';
/// Replacement for control and bidirectional-override characters.
const REPLACEMENT: char = '?';

/// Writes a fixed-column text table to a [`core::fmt::Write`] sink.
///
/// * Every cell is padded with spaces to its column width; columns are
///   separated by two spaces; lines end with `'\n'`. The last column is not
///   padded on the right (no trailing spaces).
/// * Cells longer than the width are cut to `width - 1` characters followed
///   by `~`.
/// * Control characters (`char::is_control`) and Unicode bidirectional
///   override/isolate characters (U+202A..=U+202E, U+2066..=U+2069) are
///   replaced by `?`, so attacker-supplied names cannot inject terminal escape
///   sequences or reorder displayed text.
/// * Widths count Unicode scalar values, not terminal display columns.
///
/// ```rust
/// use embedded_sec_report_export::{Align, Column, TableWriter};
///
/// let mut out = String::new();
/// let mut t = TableWriter::new(
///     &mut out,
///     [Column::new("name", 6, Align::Left), Column::new("n", 3, Align::Right)],
/// )?;
/// t.header()?;
/// t.row(&["alpha", "7"])?;
/// t.row_display(&[&"a-very-long-name", &1234])?;
/// assert_eq!(
///     out,
///     "name      n\n------  ---\nalpha     7\na-ver~  12~\n"
/// );
/// # Ok::<(), embedded_sec_report_export::Error>(())
/// ```
pub struct TableWriter<'c, W, const COLS: usize> {
    out: W,
    columns: [Column<'c>; COLS],
    poisoned: bool,
}

impl<'c, W: Write, const COLS: usize> TableWriter<'c, W, COLS> {
    /// Creates a table writer. Nothing is written.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidColumn`] if `COLS == 0` or a column has width 0.
    pub fn new(out: W, columns: [Column<'c>; COLS]) -> Result<Self, Error> {
        if COLS == 0 || columns.iter().any(|c| c.width == 0) {
            return Err(Error::InvalidColumn);
        }
        Ok(Self {
            out,
            columns,
            poisoned: false,
        })
    }

    /// The column descriptions.
    #[must_use]
    pub fn columns(&self) -> &[Column<'c>; COLS] {
        &self.columns
    }

    /// Writes the title line followed by a rule of `-` characters.
    ///
    /// # Errors
    ///
    /// [`Error::Write`] (the writer is then poisoned).
    pub fn header(&mut self) -> Result<(), Error> {
        self.live()?;
        let columns = self.columns;
        let res = (|| -> fmt::Result {
            for (i, col) in columns.iter().enumerate() {
                let last = i + 1 == COLS;
                if i > 0 {
                    self.out.write_str(SEPARATOR)?;
                }
                write_cell(&mut self.out, &col.title, col, last)?;
            }
            self.out.write_char('\n')?;
            for (i, col) in columns.iter().enumerate() {
                if i > 0 {
                    self.out.write_str(SEPARATOR)?;
                }
                for _ in 0..col.width {
                    self.out.write_char('-')?;
                }
            }
            self.out.write_char('\n')
        })();
        self.check(res)
    }

    /// Writes one row of text cells.
    ///
    /// # Errors
    ///
    /// [`Error::ColumnCountMismatch`] (nothing written) or [`Error::Write`].
    pub fn row(&mut self, cells: &[&str]) -> Result<(), Error> {
        self.live()?;
        if cells.len() != COLS {
            return Err(Error::ColumnCountMismatch);
        }
        let columns = self.columns;
        let res = (|| -> fmt::Result {
            for (i, (col, cell)) in columns.iter().zip(cells.iter()).enumerate() {
                if i > 0 {
                    self.out.write_str(SEPARATOR)?;
                }
                write_cell(&mut self.out, cell, col, i + 1 == COLS)?;
            }
            self.out.write_char('\n')
        })();
        self.check(res)
    }

    /// Writes one row of `Display` cells (numbers, [`crate::Scalar`]s, …).
    ///
    /// Each cell is rendered twice (once to measure, once to write); a
    /// `Display` implementation that is not deterministic may misalign the
    /// row but can never exceed the column width.
    ///
    /// # Errors
    ///
    /// [`Error::ColumnCountMismatch`] (nothing written) or [`Error::Write`].
    pub fn row_display(&mut self, cells: &[&dyn Display]) -> Result<(), Error> {
        self.live()?;
        if cells.len() != COLS {
            return Err(Error::ColumnCountMismatch);
        }
        let columns = self.columns;
        let res = (|| -> fmt::Result {
            for (i, (col, cell)) in columns.iter().zip(cells.iter()).enumerate() {
                if i > 0 {
                    self.out.write_str(SEPARATOR)?;
                }
                write_cell(&mut self.out, *cell, col, i + 1 == COLS)?;
            }
            self.out.write_char('\n')
        })();
        self.check(res)
    }

    /// Returns the sink.
    pub fn into_inner(self) -> W {
        self.out
    }

    fn live(&self) -> Result<(), Error> {
        if self.poisoned {
            Err(Error::Write)
        } else {
            Ok(())
        }
    }

    fn check(&mut self, res: fmt::Result) -> Result<(), Error> {
        if res.is_err() {
            self.poisoned = true;
            return Err(Error::Write);
        }
        Ok(())
    }
}

impl<W, const COLS: usize> fmt::Debug for TableWriter<'_, W, COLS> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableWriter")
            .field("columns", &self.columns)
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

/// `true` for characters that must not reach a terminal verbatim.
fn is_unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Counts the characters a `Display` value renders to.
struct CharCounter(usize);

impl Write for CharCounter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0 = self.0.saturating_add(s.chars().count());
        Ok(())
    }
}

/// Forwards at most `budget` sanitised characters to the inner sink.
struct Clipped<'w, W: ?Sized> {
    out: &'w mut W,
    budget: usize,
}

impl<W: Write + ?Sized> Write for Clipped<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.budget == 0 {
                break;
            }
            self.out
                .write_char(if is_unsafe_char(c) { REPLACEMENT } else { c })?;
            self.budget -= 1;
        }
        Ok(())
    }
}

fn write_spaces<W: Write + ?Sized>(out: &mut W, n: usize) -> fmt::Result {
    for _ in 0..n {
        out.write_char(' ')?;
    }
    Ok(())
}

fn write_cell<W: Write + ?Sized>(
    out: &mut W,
    value: &dyn Display,
    col: &Column<'_>,
    last: bool,
) -> fmt::Result {
    let width = usize::from(col.width);
    let mut counter = CharCounter(0);
    write!(counter, "{value}")?;
    let truncated = counter.0 > width;
    let shown = if truncated {
        width.saturating_sub(1)
    } else {
        counter.0
    };
    let used = if truncated { width } else { counter.0 };
    let pad = width.saturating_sub(used);

    if col.align == Align::Right {
        write_spaces(out, pad)?;
    }
    let mut clip = Clipped {
        out: &mut *out,
        budget: shown,
    };
    write!(clip, "{value}")?;
    if truncated {
        out.write_char(TRUNCATION_MARK)?;
    }
    if col.align == Align::Left && !last {
        write_spaces(out, pad)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::String;

    #[test]
    fn rejects_zero_width_and_zero_columns() {
        let mut s = String::new();
        assert_eq!(
            TableWriter::new(&mut s, [Column::new("a", 0, Align::Left)]).err(),
            Some(Error::InvalidColumn)
        );
        let empty: [Column<'_>; 0] = [];
        assert_eq!(
            TableWriter::new(&mut s, empty).err(),
            Some(Error::InvalidColumn)
        );
    }

    #[test]
    fn width_boundaries() {
        // width 3: "ab" padded, "abc" exact, "abcd" truncated to "ab~".
        let mut s = String::new();
        let mut t = TableWriter::new(
            &mut s,
            [Column::new("x", 3, Align::Left), Column::new("y", 1, Align::Left)],
        )
        .unwrap();
        t.row(&["ab", "z"]).unwrap();
        t.row(&["abc", "z"]).unwrap();
        t.row(&["abcd", "zz"]).unwrap();
        t.row(&["", ""]).unwrap();
        assert_eq!(s, "ab   z\nabc  z\nab~  ~\n     \n");
    }

    #[test]
    fn right_alignment_and_multibyte() {
        let mut s = String::new();
        let mut t = TableWriter::new(&mut s, [Column::new("v", 4, Align::Right)]).unwrap();
        t.row(&["é"]).unwrap();
        t.row_display(&[&-12i32]).unwrap();
        assert_eq!(s, "   é\n -12\n");
    }

    #[test]
    fn control_and_bidi_characters_are_replaced() {
        let mut s = String::new();
        let mut t = TableWriter::new(&mut s, [Column::new("n", 8, Align::Left)]).unwrap();
        t.row(&["a\u{1b}[2Jb"]).unwrap();
        t.row(&["x\u{202E}y\n"]).unwrap();
        assert_eq!(s, "a?[2Jb\nx?y?\n");
    }

    #[test]
    fn column_count_mismatch_writes_nothing() {
        let mut s = String::new();
        let mut t = TableWriter::new(
            &mut s,
            [Column::new("a", 2, Align::Left), Column::new("b", 2, Align::Left)],
        )
        .unwrap();
        assert_eq!(t.row(&["1"]), Err(Error::ColumnCountMismatch));
        assert_eq!(t.row_display(&[&1, &2, &3]), Err(Error::ColumnCountMismatch));
        drop(t);
        assert!(s.is_empty());
    }

    #[test]
    fn sink_failure_poisons() {
        let mut buf = [0u8; 3];
        let mut sink = crate::SliceWriter::new(&mut buf);
        let mut t = TableWriter::new(&mut sink, [Column::new("abcdef", 6, Align::Left)]).unwrap();
        assert_eq!(t.header(), Err(Error::Write));
        assert_eq!(t.row(&["a"]), Err(Error::Write));
    }

    #[test]
    fn width_one_truncation_shows_only_marker() {
        let mut s = String::new();
        let mut t = TableWriter::new(&mut s, [Column::new("abc", 1, Align::Right)]).unwrap();
        t.header().unwrap();
        assert_eq!(s, "~\n-\n");
    }
}
