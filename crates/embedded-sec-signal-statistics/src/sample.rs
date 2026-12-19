//! The sealed [`Sample`] trait.

mod sealed {
    pub trait Sealed {}
}

/// Integer sample types accepted by this crate: `i8`, `i16`, `i32`, `u8`,
/// `u16`, `u32`. All convert to `i64` exactly, which keeps every accumulator
/// within documented bounds (|x| < 2^32). Sealed: cannot be implemented
/// outside this crate.
pub trait Sample: sealed::Sealed + Copy {
    /// Exact conversion to `i64`.
    fn to_i64(self) -> i64;
}

macro_rules! impl_sample {
    ($($t:ty),* $(,)?) => {
        $(
            impl sealed::Sealed for $t {}
            impl Sample for $t {
                #[inline]
                fn to_i64(self) -> i64 {
                    i64::from(self)
                }
            }
        )*
    };
}

impl_sample!(i8, i16, i32, u8, u16, u32);

#[cfg(test)]
mod tests {
    use super::Sample;

    #[test]
    fn conversions_are_exact_at_extremes() {
        assert_eq!(i8::MIN.to_i64(), -128);
        assert_eq!(i16::MIN.to_i64(), -32_768);
        assert_eq!(i32::MIN.to_i64(), -2_147_483_648);
        assert_eq!(u8::MAX.to_i64(), 255);
        assert_eq!(u16::MAX.to_i64(), 65_535);
        assert_eq!(u32::MAX.to_i64(), 4_294_967_295);
    }
}
