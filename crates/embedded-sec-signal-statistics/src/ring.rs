//! Private fixed-capacity ring buffer of `i64` samples.

/// Fixed-capacity FIFO. `N == 0` is allowed and stores nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Ring<const N: usize> {
    buf: [i64; N],
    /// Index of the slot the next push writes (the oldest value when full).
    head: usize,
    len: usize,
}

impl<const N: usize> Ring<N> {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; N],
            head: 0,
            len: 0,
        }
    }

    /// Appends `x`. Returns the evicted oldest value when the ring was full.
    /// With `N == 0` nothing is stored and `None` is returned.
    pub(crate) fn push(&mut self, x: i64) -> Option<i64> {
        let Some(slot) = self.buf.get_mut(self.head) else {
            return None;
        };
        let evicted = if self.len == N {
            Some(*slot)
        } else {
            self.len += 1;
            None
        };
        *slot = x;
        self.head = if self.head + 1 >= N { 0 } else { self.head + 1 };
        evicted
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn is_full(&self) -> bool {
        N > 0 && self.len == N
    }

    pub(crate) fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::Ring;

    #[test]
    fn evicts_oldest_in_order() {
        let mut r: Ring<3> = Ring::new();
        assert_eq!(r.push(1), None);
        assert_eq!(r.push(2), None);
        assert_eq!(r.push(3), None);
        assert!(r.is_full());
        assert_eq!(r.push(4), Some(1));
        assert_eq!(r.push(5), Some(2));
        assert_eq!(r.push(6), Some(3));
        assert_eq!(r.push(7), Some(4));
        assert_eq!(r.len(), 3);
        r.clear();
        assert_eq!(r.len(), 0);
        assert_eq!(r.push(8), None);
    }

    #[test]
    fn zero_capacity_stores_nothing() {
        let mut r: Ring<0> = Ring::new();
        assert_eq!(r.push(1), None);
        assert_eq!(r.len(), 0);
        assert!(!r.is_full());
    }
}
