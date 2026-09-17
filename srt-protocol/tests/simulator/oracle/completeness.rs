//! # Completeness — everything sent is delivered, except sanctioned too-late drops
//!
//! The canonical trade (draft §7.1): "data integrity might not be ensured if
//! packets or retransmitted packets do not arrive within the expected time frame
//! ... but the overall latency is maintained". With TLPKTDROP on, loss is allowed
//! but only through the too-late rules; with zero faults, delivery must be exact.

use std::time::Duration;

use super::{
    ledger::Ledger,
    params::EnvelopeParams,
    report::{Clause, Grade, Report},
};

/// ## COMP-1 — Exact accounting: sent = delivered + dropped + tail (HARD)
///
/// Every app send is accounted for exactly once: delivered to the receiving app,
/// dropped inside a delivery gap (sanctioned by TLPKTDROP/DropRequest — see ORD-2
/// for attribution), or part of the undelivered tail at the end of the run
/// (in-flight when the stream closed). This generalizes the identity asserted
/// inline by tests/not_enough_latency.rs:126. Duplicates and unknown payloads are
/// excluded by INT-1/INT-2, so `deliveries == delivered sends` must also hold.
///
/// Enforced at finish.
pub(super) fn every_send_accounted_once(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    let delivered = ledger
        .sends
        .iter()
        .filter(|send| send.delivered_at.is_some())
        .count();
    let last_delivered = ledger
        .sends
        .iter()
        .rposition(|send| send.delivered_at.is_some());

    let (gaps, tail) = match last_delivered {
        Some(last) => {
            let gaps = ledger.sends[..last]
                .iter()
                .filter(|send| send.delivered_at.is_none())
                .count();
            (gaps, ledger.sends.len() - (last + 1))
        }
        None => (0, ledger.sends.len()),
    };

    report.summary.app_sends = ledger.sends.len();
    report.summary.app_deliveries = ledger.deliveries.len();
    report.summary.delivered_gap_packets = gaps;
    report.summary.tail_undelivered = tail;

    if delivered + gaps + tail != ledger.sends.len() {
        report.violation(
            Grade::Hard,
            Clause::Comp1,
            None,
            format!(
                "accounting identity broken: {} delivered + {} gaps + {} tail != {} sent",
                delivered,
                gaps,
                tail,
                ledger.sends.len()
            ),
        );
    }
    if ledger.deliveries.len() != delivered {
        report.violation(
            Grade::Hard,
            Clause::Comp1,
            None,
            format!(
                "{} deliveries for {} delivered sends (duplicates/unknowns present)",
                ledger.deliveries.len(),
                delivered
            ),
        );
    }
}

/// ## COMP-2 — Sender drops only when too late (CONDITIONAL, enforced SOFT in slice 1)
///
/// The sender may abandon a packet only once it is too old to arrive in time:
/// recommended threshold 1.25× latency with a 1-second floor (draft §4.6); libsrt's
/// formula is `max(PEERLATENCY + SNDDROPDELAY, 1000) + 2×ACKinterval` ms
/// (srtcore/core.cpp:7012). srt-rs uses `max(1.25 × send_latency, 1s)` applied
/// unconditionally (src/protocol/sender/buffer.rs:57 — deviations D2/D3: the
/// negotiated flag and SRTO_SNDDROPDELAY are ignored).
///
/// The wire-visible artifact is the DropRequest: its emission time must be at least
/// the drop window after the send time of every packet it covers. Enforced SOFT in
/// slice 1 (a DropRequest can also classify packets already acknowledged-and-gone
/// under edge conditions; soak evidence decides whether to harden).
pub(super) fn sender_drops_only_when_too_late(
    params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    if !params.too_late_packet_drop {
        return;
    }

    let window = (params.latency + params.latency / 4).max(Duration::from_secs(1));
    // scheduling slack: the DropRequest is emitted on NAK arrival, not at drop time
    let slack = Duration::from_millis(100);

    for request in &ledger.drop_requests {
        let (lo, hi) = request.range;
        for (_, send_index) in ledger.seq_to_send.range(lo..=hi) {
            let send = &ledger.sends[*send_index];
            let age = request.at.saturating_duration_since(send.at) + slack;
            if age < window {
                report.violation(
                    Grade::Soft,
                    Clause::Comp2,
                    Some(request.at.saturating_duration_since(params.start)),
                    format!(
                        "DropRequest covered send #{send_index} only {age:?} after it was \
                         submitted; the drop window is {window:?}"
                    ),
                );
            }
        }
    }
}

/// ## COMP-3 — Under zero faults, delivery is exact (HARD when lossless)
///
/// With no loss and no corruption there is nothing to be "too late": every send is
/// delivered, exactly once, in order, and no drops of any kind occur. This is the
/// envelope behind tests/timestamp_rollover.rs's zero-drop assertions.
///
/// Enforced at finish when `fault.lossless()`.
pub(super) fn lossless_delivery_is_exact(
    params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    if !params.fault.lossless() {
        return;
    }

    let undelivered = ledger
        .sends
        .iter()
        .enumerate()
        .filter(|(_, send)| send.delivered_at.is_none())
        .count();
    if undelivered != 0 {
        report.violation(
            Grade::Hard,
            Clause::Comp3,
            None,
            format!(
                "lossless network, yet {undelivered} of {} sends were never delivered",
                ledger.sends.len()
            ),
        );
    }
    if !ledger.drop_requests.is_empty() {
        report.violation(
            Grade::Hard,
            Clause::Comp3,
            None,
            format!(
                "lossless network, yet the sender emitted {} DropRequest(s)",
                ledger.drop_requests.len()
            ),
        );
    }
}

/// ## COMP-4 — `too_late_packet_drop = false` (documented deviation D1 — observed, never failed)
///
/// The reference semantics: receiver drop disabled means "a lost packet can simply
/// pause a delivery for some longer, potentially undefined time" while the sender
/// stalls at the flow-control window (libsrt API.md:571-577,
/// API-socket-options.md:520-524) — delivery stays *clean*, only unbounded.
///
/// **srt-rs deviation D1**: the sender's too-late drop runs regardless of the
/// negotiated flag and the resulting receiver-side `Dropped` slots never drain
/// (src/protocol/sender/buffer.rs drop path; src/protocol/receiver/buffer.rs
/// drop_packets does not advance `lrsn`), so the configuration permanently stalls.
/// The oracle therefore treats this configuration as outside the supported
/// envelope: it emits an observation when it detects no delivery progress with
/// undelivered data, and enforces nothing else.
pub(super) fn tlpktdrop_off_is_a_stall(
    params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    if params.too_late_packet_drop {
        return;
    }

    let undelivered = ledger
        .sends
        .iter()
        .filter(|send| send.delivered_at.is_none())
        .count();
    if undelivered > 0 {
        report.observe(
            "D1",
            format!(
                "too_late_packet_drop=false run ended with {undelivered} undelivered send(s); \
                 this configuration is a known permanent-stall deviation in srt-rs"
            ),
        );
    }
}
