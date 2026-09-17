//! # Ordering — deliveries are in send order, gaps are drops, never reorderings
//!
//! The strongest ordering statement in the spec corpus is draft §7.1 (live
//! streaming): "the receiver will still deliver packets in order, but based on the
//! timestamps. In the case of a packet arriving too late and skipped by the
//! TLPKTDROP mechanism, the order of delivery is still maintained except for
//! potential sequence discontinuity." Gaps are allowed; inversions never are.

use std::time::Instant;

use super::{
    ledger::Ledger,
    params::EnvelopeParams,
    report::{Clause, Grade, Report},
};

/// Running state for the online ordering check.
#[derive(Debug, Default)]
pub(super) struct OrderingState {
    last_send_index: Option<usize>,
    last_source_ts: Option<Instant>,
}

/// ## ORD-1 — Deliveries occur in strictly increasing send order (HARD)
///
/// "In live mode ... packets are always delivered when the time comes (always in
/// order)" (libsrt docs/API/API.md:232-234); delivery order is sequence order, not
/// arrival order (libsrt srtcore/buffer_rcv.cpp monotone `m_iStartSeqNo`). In srt-rs
/// every release pops the buffer front and `seqno0` advances monotonically
/// (src/protocol/receiver/buffer.rs), so the application observes strictly
/// increasing send indices and non-decreasing source timestamps.
///
/// Enforced on every fresh delivery.
pub(super) fn delivered_in_send_order(
    params: &EnvelopeParams,
    state: &mut OrderingState,
    at: Instant,
    send_index: usize,
    source_ts: Instant,
    report: &mut Report,
) {
    if let Some(last) = state.last_send_index {
        if send_index <= last {
            report.violation(
                Grade::Hard,
                Clause::Ord1,
                Some(at.saturating_duration_since(params.start)),
                format!("send #{send_index} delivered after send #{last}"),
            );
        }
    }
    if let Some(last_ts) = state.last_source_ts {
        if source_ts < last_ts {
            report.violation(
                Grade::Hard,
                Clause::Ord1,
                Some(at.saturating_duration_since(params.start)),
                format!(
                    "source timestamp regressed by {:?} between consecutive deliveries",
                    last_ts.saturating_duration_since(source_ts)
                ),
            );
        }
    }
    state.last_send_index = Some(
        state
            .last_send_index
            .map_or(send_index, |l| l.max(send_index)),
    );
    state.last_source_ts = Some(source_ts);
}

/// ## ORD-2 — Every delivery gap is a drop, and sender-announced where required (CONDITIONAL)
///
/// A gap in the delivered send indices must be a too-late drop, never a silent
/// reordering. Two legal drop origins exist and only one is wire-visible:
///
/// - **Sender-announced**: the sender dropped the packets and sent a Drop Request
///   (draft §3.2.9); srt-rs emits one per `Dropped` NAK range
///   (src/protocol/sender/mod.rs).
/// - **Receiver-side TLPKTDROP**: "The fact that a packet was skipped remains
///   unknown by the sender" (draft §4.6 — the fake-ACK mechanism). This origin
///   leaves **no wire artifact**, so the oracle cannot verify it from the outside;
///   gaps not covered by a DropRequest are *attributed* to it and reported as an
///   observation, not a violation.
///
/// Enforced at finish; applicable only with `too_late_packet_drop` (without it no
/// gap is ever legal — but see COMP-4/D1: that configuration stalls instead).
pub(super) fn gaps_are_announced_drops(
    params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    if !params.too_late_packet_drop {
        return;
    }

    let last_delivered = ledger
        .sends
        .iter()
        .rposition(|send| send.delivered_at.is_some());
    let last_delivered = match last_delivered {
        Some(index) => index,
        None => return,
    };

    let announced = ledger.drop_requested_send_indices();
    let mut unannounced = 0usize;
    for (index, send) in ledger.sends.iter().enumerate().take(last_delivered) {
        if send.delivered_at.is_none() && !announced.binary_search(&index).is_ok() {
            unannounced += 1;
        }
    }

    if unannounced > 0 {
        report.observe(
            "ORD-2/receiver-tlpktdrop",
            format!(
                "{unannounced} dropped send(s) had no sender DropRequest; attributed to \
                 receiver-side TLPKTDROP, which is invisible on the wire (draft §4.6 fake ACK)"
            ),
        );
    }
}
