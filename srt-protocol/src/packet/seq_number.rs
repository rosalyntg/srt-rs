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

/// Kani proof harnesses (experiment branch). Inert under `cargo test`/`cargo
/// build`; run with `cargo kani --harness <name> -p srt-protocol`.
///
/// Input spaces are exhaustive over every value the `kani::any()`/`assume`
/// pairs admit — these are proofs over that space, not samples.
#[cfg(kani)]
mod verify {
    use super::*;

    fn any_seq() -> SeqNumber {
        let raw: u32 = kani::any();
        kani::assume(raw < SeqNumber::MAX);
        SeqNumber(raw)
    }

    /// The PRE-FIX implementation, verbatim from `bff686d^` (raw `u32`
    /// subtraction instead of modular). Kept here as ground truth so the
    /// divergence harness below pins the bug class forever.
    fn raw_saturating_sub(a: SeqNumber, b: SeqNumber) -> usize {
        a.0.saturating_sub(b.0) as usize
    }

    /// H1 — the bug, re-discovered: the raw pre-fix form provably diverges
    /// from the live modular form somewhere in the lawful operand space
    /// (operands within half the sequence space of each other). Kani finds a
    /// wrap-straddling counterexample; `should_panic` turns "a counterexample
    /// exists" into the passing property.
    ///
    /// Input space: all (a, b) pairs with raw values < 2^31 whose circular
    /// distance is within MAX_DIFF in one direction or the other.
    #[kani::proof]
    #[kani::should_panic]
    fn raw_saturating_sub_diverges_from_modular() {
        let a = any_seq();
        let b = any_seq();
        kani::assume(a - b < SeqNumber::MAX_DIFF || b - a < SeqNumber::MAX_DIFF);
        assert_eq!(raw_saturating_sub(a, b), a.saturating_sub(b));
    }

    /// H2 — saturation is exactly the circular order: zero iff `self` is
    /// modularly at-or-before `other`. Input space: all pairs.
    #[kani::proof]
    fn saturating_sub_zero_iff_not_after() {
        let a = any_seq();
        let b = any_seq();
        assert_eq!(a.saturating_sub(b) == 0, a <= b);
    }

    /// H3 — a nonzero result is the exact circular gap: adding it back to
    /// `other` returns `self`, and it is always a lawful distance (< 2^31).
    /// Input space: all pairs.
    #[kani::proof]
    fn saturating_sub_roundtrips() {
        let a = any_seq();
        let b = any_seq();
        let d = a.saturating_sub(b);
        assert!(d < SeqNumber::MAX as usize);
        if d > 0 {
            assert_eq!(b + d as u32, a);
        }
    }

    /// H4 — Ord antisymmetry over ALL pairs, including the exact-antipode
    /// tie-break (the single point where the circular comparison is
    /// ambiguous). Supersedes the sampled proptest `cmp_antisymmetric`.
    #[kani::proof]
    fn cmp_antisymmetric_all_pairs() {
        let a = any_seq();
        let b = any_seq();
        assert_eq!(a.cmp(&b), b.cmp(&a).reverse());
    }

    /// H5 — Ord transitivity for every chain inside a half-window: the
    /// precondition under which ordered collections (the sender lost list)
    /// are lawful. Input space: all (base, o1≤o2≤o3<MAX_DIFF) combinations —
    /// every ordered triple the protocol can legally hold at once.
    #[kani::proof]
    fn cmp_transitive_within_half_window() {
        let base = any_seq();
        let o1: u32 = kani::any();
        let o2: u32 = kani::any();
        let o3: u32 = kani::any();
        kani::assume(o1 <= o2 && o2 <= o3 && o3 < SeqNumber::MAX_DIFF);
        let (a, b, c) = (base + o1, base + o2, base + o3);
        assert!(a <= b);
        assert!(b <= c);
        assert!(a <= c);
    }
}
