//! Per-report bit totals.

/// Report direction/kind, from the Main item that declares the field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportKind {
    /// Input item (device to host).
    Input,
    /// Output item (host to device).
    Output,
    /// Feature item (bidirectional configuration data).
    Feature,
}

/// Bit totals of one report ID across the three report kinds.
///
/// Totals cover the fields declared by Input/Output/Feature items, including
/// constant (padding) fields, and exclude the one-byte report ID prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct ReportTotals {
    /// Report ID, or `None` for a descriptor that uses no report IDs.
    pub report_id: Option<u8>,
    /// Input report bits (saturated at `u32::MAX` on overflow).
    pub input_bits: u32,
    /// Output report bits (saturated at `u32::MAX` on overflow).
    pub output_bits: u32,
    /// Feature report bits (saturated at `u32::MAX` on overflow).
    pub feature_bits: u32,
}

impl ReportTotals {
    pub(crate) const fn empty(report_id: Option<u8>) -> Self {
        Self {
            report_id,
            input_bits: 0,
            output_bits: 0,
            feature_bits: 0,
        }
    }

    /// Total bits of one kind.
    #[must_use]
    pub const fn bits(&self, kind: ReportKind) -> u32 {
        match kind {
            ReportKind::Input => self.input_bits,
            ReportKind::Output => self.output_bits,
            ReportKind::Feature => self.feature_bits,
        }
    }

    pub(crate) fn bits_mut(&mut self, kind: ReportKind) -> &mut u32 {
        match kind {
            ReportKind::Input => &mut self.input_bits,
            ReportKind::Output => &mut self.output_bits,
            ReportKind::Feature => &mut self.feature_bits,
        }
    }

    /// Bytes on the wire for one kind: bits rounded up to whole bytes, plus
    /// one byte for the report ID prefix when IDs are used. 0 if the report
    /// declares no bits of this kind.
    #[must_use]
    pub const fn bytes(&self, kind: ReportKind) -> u32 {
        let bits = self.bits(kind);
        if bits == 0 {
            return 0;
        }
        let id_byte = if self.report_id.is_some() { 1 } else { 0 };
        bits.div_ceil(8).saturating_add(id_byte)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_up_and_count_id_prefix() {
        let mut t = ReportTotals::empty(None);
        *t.bits_mut(ReportKind::Input) = 64;
        *t.bits_mut(ReportKind::Output) = 5;
        assert_eq!(t.bytes(ReportKind::Input), 8);
        assert_eq!(t.bytes(ReportKind::Output), 1);
        assert_eq!(t.bytes(ReportKind::Feature), 0);

        let mut with_id = ReportTotals::empty(Some(2));
        *with_id.bits_mut(ReportKind::Feature) = 9;
        assert_eq!(with_id.bytes(ReportKind::Feature), 3);
        *with_id.bits_mut(ReportKind::Feature) = u32::MAX;
        assert_eq!(with_id.bytes(ReportKind::Feature), 536_870_913);
    }
}
