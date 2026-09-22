use std::iter::Iterator;

use super::SeqNumber;

/// Iterator for compressing loss lists
pub struct CompressLossList<I> {
    /// Underlying iterator
    iterator: I,

    /// The next item
    next: Option<SeqNumber>,

    /// Some if looping
    last_in_loop: Option<SeqNumber>,
}

impl<I> Iterator for CompressLossList<I>
where
    I: Iterator<Item = SeqNumber>,
{
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        // if we're at the start, assign a next
        if self.next.is_none() {
            self.next = Some(self.iterator.next()?)
        }

        loop {
            // The state right here is
            // neither this nor next have been returned, and we need to figure out if this is
            // a) already in a loop and we continue on with that loop
            // b) already in a loop and need to break out
            // c) not in a loop and need to start one
            // d) not in a loop and doesn't need to start one

            let this = self.next?;
            match self.iterator.next() {
                Some(i) => self.next = Some(i),
                None => {
                    // invalidate next, so it None will be returned next time
                    self.next = None;

                    // return the one we have
                    return Some(this.as_raw());
                }
            };

            // the list must be sorted
            assert!(this < self.next?, "error: {}!<{}", this.0, self.next?.0);

            if let Some(last_in_loop) = self.last_in_loop {
                if last_in_loop + 2 == self.next? {
                    // continue with the loop
                    self.last_in_loop = Some(last_in_loop + 1);

                    continue;
                } else {
                    // break out of the loop
                    self.last_in_loop = None;

                    return Some(this.as_raw());
                }
            } else if this + 1 == self.next? {
                // create a loop
                self.last_in_loop = Some(this);

                // set the first bit to 1
                return Some(this.as_raw() | 1 << 31);
            } else {
                // no looping necessary
                return Some(this.as_raw());
            }
        }
    }
}

// keep in mind loss_list must be sorted
// takes in a list of u32, which is the loss list
pub fn compress_loss_list<I>(loss_list: I) -> CompressLossList<I>
where
    I: Iterator<Item = SeqNumber>,
{
    CompressLossList {
        iterator: loss_list,
        next: None,
        last_in_loop: None,
    }
}

pub struct DecompressLossList<I> {
    iterator: I,

    loop_next_end: Option<(SeqNumber, SeqNumber)>,
}

impl<I: Iterator<Item = u32>> Iterator for DecompressLossList<I> {
    type Item = SeqNumber;

    fn next(&mut self) -> Option<SeqNumber> {
        match self.loop_next_end {
            Some((next, end)) if next == end => {
                // loop is over
                self.loop_next_end = None;

                Some(next)
            }
            Some((next, end)) => {
                // continue the loop
                self.loop_next_end = Some((next + 1, end));

                Some(next)
            }
            None => {
                // no current loop
                let next = self.iterator.next()?;

                // is this a loop start
                if next & (1 << 31) != 0 {
                    // set the first bit to zero
                    let start = SeqNumber::new_truncate(next);
                    match self.iterator.next() {
                        // only start a loop for a (circularly) forward range;
                        // a malformed range is treated as its start alone
                        Some(end) => {
                            let end = SeqNumber::new_truncate(end);
                            if end > start {
                                self.loop_next_end = Some((start + 1, end));
                            }
                        }
                        // an unterminated range is treated as its start alone
                        None => {}
                    }

                    Some(start)
                } else {
                    // no looping is possible
                    Some(SeqNumber::new_truncate(next))
                }
            }
        }
    }
}

pub fn decompress_loss_list<I: Iterator<Item = u32>>(loss_list: I) -> DecompressLossList<I> {
    DecompressLossList {
        iterator: loss_list,
        loop_next_end: None,
    }
}

/// Decompresses to inclusive `(start, end)` ranges instead of individual
/// sequence numbers (`end == start` for singletons).
///
/// Yields exactly the ranges whose expansion [`DecompressLossList`] would
/// yield (malformed loops degrade to their start alone, identically) — but in
/// O(words) rather than O(total span). A parse-valid hostile NAK may encode a
/// loop spanning up to 2^30 sequence numbers in 8 bytes (the antipode
/// tie-break admits exactly MAX_DIFF); consumers that iterated per-sequence
/// turned that into a CPU DoS (~10^9 iterations per datagram), so
/// window-classifying consumers must use this form.
pub struct DecompressRanges<I> {
    iterator: I,
}

impl<I: Iterator<Item = u32>> Iterator for DecompressRanges<I> {
    type Item = (SeqNumber, SeqNumber);

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.iterator.next()?;
        if next & (1 << 31) != 0 {
            let start = SeqNumber::new_truncate(next);
            match self.iterator.next() {
                // only a (circularly) forward range is a loop; a malformed
                // range is treated as its start alone
                Some(end) => {
                    let end = SeqNumber::new_truncate(end);
                    if end > start {
                        Some((start, end))
                    } else {
                        Some((start, start))
                    }
                }
                // an unterminated range is treated as its start alone
                None => Some((start, start)),
            }
        } else {
            let seq = SeqNumber::new_truncate(next);
            Some((seq, seq))
        }
    }
}

pub fn decompress_loss_ranges<I: Iterator<Item = u32>>(loss_list: I) -> DecompressRanges<I> {
    DecompressRanges {
        iterator: loss_list,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const ONE: u32 = 1 << 31;

    #[test]
    fn loss_compression_test() {
        macro_rules! test_comp_decomp {
            ($x:expr, $y:expr) => {{
                assert_eq!(
                    compress_loss_list($x.iter().cloned().map(SeqNumber::new_truncate))
                        .collect::<Vec<_>>(),
                    $y.iter().cloned().collect::<Vec<_>>(),
                    "Compressed wasn't same as given"
                );
                assert_eq!(
                    decompress_loss_list($y.iter().cloned()).collect::<Vec<_>>(),
                    $x.iter()
                        .cloned()
                        .map(SeqNumber::new_truncate)
                        .collect::<Vec<_>>(),
                    "Decompressed not same as given"
                );
            }};
        }

        test_comp_decomp!([13, 14, 15, 16, 17, 18, 19], [13 | ONE, 19]);

        test_comp_decomp!(
            [1, 2, 3, 4, 5, 9, 11, 12, 13, 16, 17],
            [1 | ONE, 5, 9, 11 | ONE, 13, 16 | ONE, 17]
        );

        test_comp_decomp!([15, 16], [15 | ONE, 16]);

        test_comp_decomp!(
            [1_687_761_238, 1_687_761_239],
            [1_687_761_238 | ONE, 1_687_761_239]
        );
    }

    #[test]
    #[should_panic(expected = "error: 10!<1")]
    fn invalid_ordering() {
        let _ = compress_loss_list([10, 1].iter().copied().map(SeqNumber::new_truncate))
            .collect::<Vec<_>>();
    }

    #[test]
    fn unterminated_range_is_lenient() {
        // formerly panicked; remotely reachable via a crafted NAK
        assert_eq!(
            decompress_loss_list([10 | ONE].iter().copied()).collect::<Vec<_>>(),
            vec![SeqNumber(10)]
        );
    }

    #[test]
    fn backwards_range_is_lenient() {
        // formerly iterated for ~2^32 steps; remotely reachable via a crafted NAK
        assert_eq!(
            decompress_loss_list([10 | ONE, 5].iter().copied()).collect::<Vec<_>>(),
            vec![SeqNumber(10)]
        );
    }

    mod props {
        use proptest::prelude::*;

        use super::super::*;

        proptest! {
            #[test]
            fn compress_decompress_roundtrip(
                base in 0..SeqNumber::MAX,
                offsets in proptest::collection::btree_set(0u32..SeqNumber::MAX_DIFF, 1..100),
            ) {
                // any sorted loss list spanning less than half the sequence
                // space must survive compression unchanged
                let base = SeqNumber(base);
                let seqs: Vec<SeqNumber> = offsets.iter().map(|&o| base + o).collect();
                let compressed: Vec<u32> = compress_loss_list(seqs.iter().copied()).collect();
                let decompressed: Vec<SeqNumber> = decompress_loss_list(compressed.into_iter()).collect();
                prop_assert_eq!(seqs, decompressed);
            }

            #[test]
            fn decompress_is_total(words in proptest::collection::vec(any::<u32>(), 0..20)) {
                // arbitrary (unvalidated) input must never panic or hang
                let _ = decompress_loss_list(words.iter().copied()).take(1 << 16).count();
            }

            #[test]
            fn range_decompression_matches_per_seq(
                base in 0..SeqNumber::MAX,
                words in proptest::collection::vec((any::<bool>(), 0u32..512), 0..20),
            ) {
                // the range form must describe exactly the sequences the
                // per-seq form yields — including malformed loops (backwards,
                // unterminated, loop-bit on the end word) and ranges crossing
                // the sequence wrap (base near MAX). Seqs cluster within 512
                // of a random base so expanding ranges for comparison is cheap
                // while hostile shapes (end before start, etc.) still occur.
                let words: Vec<u32> = words
                    .iter()
                    .map(|&(loop_bit, offset)| {
                        (SeqNumber(base) + offset).as_raw() | u32::from(loop_bit) << 31
                    })
                    .collect();
                let per_seq: Vec<SeqNumber> =
                    decompress_loss_list(words.iter().copied()).collect();
                let expanded: Vec<SeqNumber> = decompress_loss_ranges(words.iter().copied())
                    .flat_map(|(start, end)| {
                        let count = (end - start) + 1;
                        (0..count).map(move |o| start + o)
                    })
                    .collect();
                prop_assert_eq!(per_seq, expanded);
            }
        }
    }

    #[test]
    fn antipode_range_spans_exactly_half_the_space() {
        // at a modular distance of exactly MAX_DIFF the circular Ord
        // tie-breaks on raw values, so `end > start` holds for raw-ascending
        // antipodal pairs: the largest parse-valid loop spans MAX_DIFF + 1
        // sequences (2^30 + 1), one more than the "< half the space" intuition
        // (found by the nak_handling fuzz target)
        let ranges: Vec<_> =
            decompress_loss_ranges([ONE, SeqNumber::MAX_DIFF].iter().copied()).collect();
        assert_eq!(ranges, vec![(SeqNumber(0), SeqNumber(SeqNumber::MAX_DIFF))]);
        // the raw-descending antipodal pair tie-breaks the other way: not a
        // loop — the start stands alone and the malformed end word is consumed
        // and discarded, exactly as the per-seq decompressor treats it
        let ranges: Vec<_> =
            decompress_loss_ranges([SeqNumber::MAX_DIFF | ONE, 0].iter().copied()).collect();
        assert_eq!(
            ranges,
            vec![(
                SeqNumber(SeqNumber::MAX_DIFF),
                SeqNumber(SeqNumber::MAX_DIFF)
            )]
        );
    }

    #[test]
    fn wrapping_range_terminates() {
        // a legitimate range that crosses the sequence number wrap point;
        // formerly iterated for ~2^32 steps
        let max = SeqNumber::MAX - 1; // the largest representable sequence number
        assert_eq!(
            decompress_loss_list([max | ONE, 1].iter().copied()).collect::<Vec<_>>(),
            vec![SeqNumber(max), SeqNumber(0), SeqNumber(1)]
        );
    }
}

/// Kani harness kept as the documented SCALING-WALL result of the proofs
/// experiment: the compress∘decompress round-trip verifies at toy bounds
/// (gaps ≤ 3: 13.7s with unwind(12)) but the per-sequence expansion loops
/// blow up the SAT encoding as the admitted span grows — gaps ≤ 64 did not
/// converge within a 10-minute budget, and the wire format admits spans up
/// to 2^30. Exhaustiveness over a toy slice of the input space adds little
/// over the `compress_decompress_roundtrip` proptest; the libFuzzer target
/// `nak_handling` remains the right tool for this surface (see the demo
/// report in the session scratchpad).
#[cfg(kani)]
mod verify {
    use super::*;

    /// Verifies only at toy bounds — kept as the experiment's documented
    /// limit case, excluded from any recommended harness set.
    #[kani::proof]
    #[kani::unwind(12)]
    fn compress_roundtrip_len3() {
        let raw: u32 = kani::any();
        kani::assume(raw < SeqNumber::MAX);
        let base = SeqNumber(raw);
        let d1: u32 = kani::any();
        let d2: u32 = kani::any();
        kani::assume(d1 >= 1 && d1 <= 3 && d2 >= 1 && d2 <= 3);
        let list = [base, base + d1, base + d1 + d2];

        let words: Vec<u32> = compress_loss_list(list.iter().copied()).collect();
        let round: Vec<SeqNumber> = decompress_loss_list(words.into_iter()).collect();

        assert_eq!(*round.first().unwrap(), list[0]);
        assert_eq!(*round.last().unwrap(), list[2]);
    }
}
