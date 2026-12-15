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
/// (srtcore/core.cpp:7012). srt-rs uses `max(1.25 × send_latency, 1s) + SNDDROPDELAY`,
/// gated on the negotiated TLPKTDROP flag (src/protocol/sender/buffer.rs — D1,
/// D2, and D3 all fixed: SRTO_SNDDROPDELAY now extends the window via
/// `SenderDropDelay::Extra`, or disables sender drops entirely via `Never`/-1).
/// srt-rs intentionally keeps its 1.25× base rather than libsrt's additive-latency
/// base — the window is a local sender policy, not wire-negotiated. The check
/// below uses the 1.25× base window: every DST workload runs the default
/// SNDDROPDELAY of 0, so the extra term is zero here; a config with a nonzero
/// extra would need `EnvelopeParams` to carry it.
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

    let window = (params.send_latency + params.send_latency / 4).max(Duration::from_secs(1));
    // scheduling slack: the DropRequest is emitted on NAK arrival, not at drop time
    let slack = Duration::from_millis(100);

    for request in &ledger.drop_requests {
        for send_index in ledger.send_indices_in_seq_range(request.range) {
            let send = &ledger.sends[send_index];
            let age = request.at.saturating_duration_since(send.at);
            if age + slack < window {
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

/// ## COMP-4 — No sanctioned drops without TLPKTDROP (HARD)
///
/// The reference semantics: receiver drop disabled means "a lost packet can simply
/// pause a delivery for some longer, potentially undefined time" while the sender
/// stalls at the flow-control window (libsrt API.md:571-577,
/// API-socket-options.md:520-524) — delivery stays *clean*, only unbounded. The
/// wire-visible consequence: a sender on a `too_late_packet_drop = false`
/// connection must never emit a DropRequest — abandoning data is exactly what the
/// negotiated flag forbids (src/protocol/sender/buffer.rs drop gate).
///
/// **Deviation D1 (fixed)**: srt-rs used to run the sender's too-late drop
/// regardless of the negotiated flag, and the resulting receiver-side `Dropped`
/// slots never drained, so the configuration permanently stalled on the first
/// unrecovered loss. The sender drop is now gated on the negotiated flag, and the
/// receiver drains already-abandoned slots unconditionally (they can never be
/// filled; draining them is not a "too late drop"). With both halves fixed the
/// configuration is quasi-reliable, and COMP-1/-3/-5 apply to it.
pub(super) fn no_drop_requests_without_tlpktdrop(
    params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    if params.too_late_packet_drop {
        return;
    }

    if !ledger.drop_requests.is_empty() {
        report.violation(
            Grade::Hard,
            Clause::Comp4,
            None,
            format!(
                "too_late_packet_drop=false, yet the sender emitted {} DropRequest(s)",
                ledger.drop_requests.len()
            ),
        );
    }
}

/// ## COMP-5 — Delivery-progress watchdog (HARD; bound depends on TLPKTDROP)
///
/// With too-late packet drop enabled, a loss can stall delivery for at most
/// the receiver's buffering latency plus the sender's drop window — after
/// that, TLPKTDROP must skip the gap and the stream must move again
/// (draft §4.6; srt-rs src/protocol/receiver/buffer.rs drop path). So for any
/// two consecutive deliveries, the delivery-time gap may exceed the
/// corresponding send-time gap by at most
/// `latency + max(1.25×latency, 1s) + latency_tolerance + slack`.
///
/// With TLPKTDROP off (quasi-reliable since the D1 fix), a gap closes only by
/// retransmission, and recovery time is bounded only in probability: each
/// round costs on the order of an RTT (NAK feedback backs off at k×RTT), and
/// a round fails with the loss rate. Sixteen rounds put the residual miss
/// probability below 1e-22 at a 4% loss rate — generous enough never to be
/// flaky, finite enough to catch a genuine wedge (which is infinite). The
/// bound is `latency + latency_tolerance + slack + 16 × max(rtt, 1s)`,
/// using the test-provided `mean_rtt_hint` (floor 1s when unset).
///
/// A violation is a wedged receive path — the D1 failure class (permanently
/// undrainable slots). This clause is the tripwire that catches any
/// regression with that shape in either configuration.
pub(super) fn delivery_progress(params: &EnvelopeParams, ledger: &Ledger, report: &mut Report) {
    let watchdog = if params.too_late_packet_drop {
        params.recv_latency
            + (params.send_latency + params.send_latency / 4).max(Duration::from_secs(1))
            + params.latency_tolerance
            + params.quiescence_slack
    } else {
        params.recv_latency
            + params.latency_tolerance
            + params.quiescence_slack
            + 16 * params.mean_rtt_hint.max(Duration::from_secs(1))
    };

    let mut previous: Option<(std::time::Instant, std::time::Instant)> = None;
    for delivery in &ledger.deliveries {
        let send_at = match delivery.send_index {
            Some(index) => ledger.sends[index].at,
            None => continue,
        };
        if let Some((prev_at, prev_send_at)) = previous {
            let delivery_gap = delivery.at.saturating_duration_since(prev_at);
            let send_gap = send_at.saturating_duration_since(prev_send_at);
            if delivery_gap > send_gap + watchdog {
                report.violation(
                    Grade::Hard,
                    Clause::Comp5,
                    Some(delivery.at.saturating_duration_since(params.start)),
                    format!(
                        "delivery stalled for {delivery_gap:?} (send gap {send_gap:?}); \
                         the watchdog bound is send gap + {watchdog:?}"
                    ),
                );
            }
        }
        previous = Some((delivery.at, send_at));
    }

    // Mass-stagnation: the pairwise check above is blind to deliveries that
    // simply STOP — the receiver goes deaf, the sender's too-late machinery
    // "legalizes" every gap with DropRequests, the run closes promptly, and
    // 59% of the stream reads as sanctioned drops plus a legal tail (the key-
    // divergence wedge delivered 822 of 2000 and passed). Time bounds cannot
    // catch it either: a short test's send phase can end well inside any
    // honest watchdog. Counts can: each send has the whole latency budget of
    // retransmission rounds, so under a few-percent fault model the chance
    // that N *consecutive* sends all fail is ~p^(rounds·N) — a long run of
    // consecutive never-delivered sends is impossible as weather and can only
    // be systemic (key divergence, a wedged buffer, a dead path). The bound
    // is deliberately generous (correlated-loss bursts span dozens of
    // packets, not hundreds). Lossless runs are COMP-3's business.
    // A send whose play time falls at or after the receiver's close was never
    // deliverable (reasoning and citation below); the count is reported
    // so throughput expectations can be stated against the stream the
    // connection actually lived to carry.
    let connection_alive_until = ledger.closed_at.receiver;
    let deliverable = |send: &crate::simulator::oracle::ledger::SendRecord| {
        connection_alive_until.is_none_or(|end| send.at + params.recv_latency < end)
    };
    report.summary.deliverable_sends = ledger.sends.iter().filter(|s| deliverable(s)).count();

    if !params.fault.lossless() {
        // A send whose play time falls at or after the receiver's close was
        // never deliverable: TSBPD holds it until `instant_from(ts) + latency`,
        // and a closing connection does not wait. libsrt is identical —
        // `receiveMessage` on a broken or closing connection reads "just for
        // formality", gating on `isRcvDataReady(steady_clock::now())`, so data
        // whose time has not come is never returned and the application gets
        // connection-lost instead (core.cpp:7492-7500). Counting that tail as
        // stagnation reported a wedge for a connection that simply closed on
        // time; a genuine wedge still shows, since its run extends far beyond
        // one latency window (the two this clause caught ran 1433 and 211 sends
        // against a 500-send window) and interior runs are untouched.
        let longest_run = ledger
            .sends
            .iter()
            .fold((0usize, 0usize), |(longest, current), send| {
                if send.delivered_at.is_none() && deliverable(send) {
                    (longest.max(current + 1), current + 1)
                } else {
                    (longest, 0)
                }
            })
            .0;
        if longest_run > params.max_undelivered_run {
            report.violation(
                Grade::Hard,
                Clause::Comp5,
                None,
                format!(
                    "{longest_run} consecutive sends were never delivered (bound {}): runs this \
                     long cannot be fault-model weather — delivery systemically stagnated",
                    params.max_undelivered_run
                ),
            );
        }
    }
}
