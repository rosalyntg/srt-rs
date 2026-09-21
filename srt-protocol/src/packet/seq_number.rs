use super::modular_num::modular_num;

modular_num! {
    pub SeqNumber(u32, 31)
}

impl SeqNumber {
    #[must_use]
    pub fn increment(&mut self) -> Self {
        let next = *self;
        *self += 1;
        next
    }

    /// Circular distance from `other` up to `self`, saturating at `0` when
    /// `self` is modularly *before* `other`.
    ///
    /// This is the modular analogue of `u32::saturating_sub`: it decides
    /// before/after with the circular [`Ord`](std::cmp::Ord) and measures the
    /// gap with the circular [`Sub`](std::ops::Sub), so it is correct across
    /// the `2^31` sequence-number wrap. (A raw `u32` subtraction collapses to
    /// `0` whenever the window straddles the wrap — see the regression tests.)
    ///
    /// Like every circular comparison, the result is only meaningful when the
    /// operands lie within half the sequence space (`MAX_DIFF`) of each other.
    /// The buffer-index callers guarantee that: `seqno0` is the window base and
    /// the window never exceeds the flow window.
    pub fn saturating_sub(self, other: Self) -> usize {
        if self < other {
            0
        } else {
            (self - other) as usize
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saturating_sub_far_from_wrap() {
        assert_eq!(SeqNumber(100).saturating_sub(SeqNumber(40)), 60);
        // modularly before -> saturates to 0
        assert_eq!(SeqNumber(40).saturating_sub(SeqNumber(100)), 0);
        assert_eq!(SeqNumber(7).saturating_sub(SeqNumber(7)), 0);
    }

    #[test]
    fn saturating_sub_across_wrap() {
        // the Kani counterexample (kani-candidates-assessment.md): a window
        // based just below the 2^31 wrap. `seq` (3) is 13 packets *after*
        // `seqno0` (MAX - 10) circularly, so the distance is 13 — but a raw
        // u32 subtraction gives `3.saturating_sub(MAX - 10) == 0`, silently
        // mis-indexing every wrap-crossing DropRequest.
        let seqno0 = SeqNumber(SeqNumber::MAX - 10);
        let seq = SeqNumber(3);
        assert_eq!(seq.saturating_sub(seqno0), 13);
        // and the other direction still saturates to 0
        assert_eq!(seqno0.saturating_sub(seq), 0);
    }
}
