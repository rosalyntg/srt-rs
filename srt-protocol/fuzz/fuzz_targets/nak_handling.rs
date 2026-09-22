#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use srt_protocol::packet::{ControlTypes, Packet, SeqNumber};

// Any NAK that survives parsing must decompress without panicking and
// without unbounded iteration. The per-sequence form is capped (a parse-valid
// loop may legitimately span up to 2^30 - 1 sequences — walking it in full is
// the CPU-DoS consumers must avoid); the range form must be O(words), with
// every range circularly forward and shorter than half the sequence space,
// and must describe exactly the sequences the per-seq form yields.
fuzz_target!(|data: &[u8]| {
    let mut buf = Cursor::new(data);
    if let Ok(Packet::Control(control)) = Packet::parse(&mut buf, false) {
        if let ControlTypes::Nak(nak) = control.control_type {
            const CAP: usize = 1 << 16;

            let per_seq: Vec<SeqNumber> = nak.iter_decompressed().take(CAP).collect();

            let mut expanded = Vec::with_capacity(per_seq.len());
            for (start, end) in nak.into_iter_decompressed_ranges() {
                let span = end - start; // modular distance
                // `end > start` admits spans up to and INCLUDING the antipode
                // (exactly MAX_DIFF), where the circular Ord tie-breaks on raw
                // values — found by this very fuzz target
                assert!(
                    span <= SeqNumber::MAX_DIFF,
                    "decompressed range must be circularly forward and span \
                     at most half the sequence space: {start}..={end}"
                );
                let mut seq = start;
                loop {
                    if expanded.len() == CAP {
                        break;
                    }
                    expanded.push(seq);
                    if seq == end {
                        break;
                    }
                    seq = seq + 1;
                }
                if expanded.len() == CAP {
                    break;
                }
            }

            assert_eq!(
                per_seq, expanded,
                "range decompression must describe exactly the per-seq sequences"
            );
        }
    }
});
