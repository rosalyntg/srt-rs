//! # Quiescence — the connection winds down promptly and announces it
//!
//! Close semantics assembled from the srt-rs state machine (src/connection/status.rs:
//! `Open → Shutdown(deadline) → Drain(same deadline) → Closed`, deadline =
//! data-end + 2×send_latency; the Shutdown control packet is emitted at the
//! Shutdown→Drain edge) and the reference's caveats: the SHUTDOWN message itself is
//! unreliable UDP ("this is UDP so there's no guarantee", libsrt core.cpp:6884 — N-1),
//! and the fallback is the peer-idle timeout (default 5s, ≥16 EXP expirations).
//!
//! "Quiescent" for an open-but-idle connection means *keepalives only* (one per
//! ~1s of send silence — draft §3.2.3; srt-rs src/protocol/output/mod.rs), not
//! wire silence.

use std::time::Duration;

use super::{
    events::Side,
    ledger::Ledger,
    params::EnvelopeParams,
    report::{Clause, Grade, Report},
};

/// ## QUI-1 — Both sides close within the structural bound (HARD)
///
/// Sender: once the app closes the data stream, the drain deadline is
/// `close + 2×send_latency` for the whole Shutdown→Drain→Closed walk
/// (src/connection/status.rs — Drain inherits the Shutdown deadline).
///
/// Receiver: its drain starts when the sender's Shutdown control *arrives*. If
/// that packet was lost (N-1 — shutdown is unreliable UDP), the receiver only
/// breaks via the EXP backoff: >16 expirations with growing periods, a
/// *cumulative* wait of Σₖ k·max(4·RTT+RTTVar+SYN, 300ms) ≈ 46s at the floor
/// (src/protocol/time/mod.rs) — captured by
/// [`EnvelopeParams::orphan_close_bound`](super::params::EnvelopeParams). Its
/// bound is `max(shutdown_arrival + 2×latency, sender_close + orphan_bound +
/// max_delay)`; when the slow path was taken the oracle also records an
/// observation, because a run that exercises it is worth noticing.
///
/// `EnvelopeParams::quiescence_slack` absorbs timer granularity and the final
/// keepalive/ACK exchanges.
pub(super) fn closes_within_bound(params: &EnvelopeParams, ledger: &Ledger, report: &mut Report) {
    let data_end = match ledger.send_closed_at {
        Some(at) => at,
        None => return, // stream never closed; clause not applicable
    };

    let sender_bound = data_end + 2 * params.latency + params.quiescence_slack;
    match ledger.closed_at.get(Side::Sender) {
        None => report.violation(
            Grade::Hard,
            Clause::Qui1,
            None,
            "sender never closed".to_string(),
        ),
        Some(at) if *at > sender_bound => report.violation(
            Grade::Hard,
            Clause::Qui1,
            Some(at.saturating_duration_since(params.start)),
            format!(
                "sender closed {:?} after the data stream ended; bound is {:?}",
                at.saturating_duration_since(data_end),
                sender_bound.saturating_duration_since(data_end)
            ),
        ),
        Some(_) => {}
    }

    let via_shutdown = ledger
        .shutdown_delivered_at
        .map(|at| at + 2 * params.latency);
    let via_idle_timeout = ledger
        .closed_at
        .sender
        .map(|at| at + params.orphan_close_bound + ledger.max_network_delay);
    let receiver_bound = match (via_shutdown, via_idle_timeout) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
    .map(|bound| bound + params.quiescence_slack);

    if ledger.shutdown_delivered_at.is_none() {
        if let Some(at) = ledger.closed_at.get(Side::Receiver) {
            report.observe(
                "N-1/lost-shutdown",
                format!(
                    "the Shutdown packet never reached the receiver; it closed via EXP \
                     backoff {:?} after the data stream ended",
                    at.saturating_duration_since(data_end)
                ),
            );
        }
    }

    match (ledger.closed_at.get(Side::Receiver), receiver_bound) {
        (None, _) => report.violation(
            Grade::Hard,
            Clause::Qui1,
            None,
            "receiver never closed".to_string(),
        ),
        (Some(at), Some(bound)) if *at > bound => report.violation(
            Grade::Hard,
            Clause::Qui1,
            Some(at.saturating_duration_since(params.start)),
            format!(
                "receiver closed {:?} after the data stream ended; bound is {:?}",
                at.saturating_duration_since(data_end),
                bound.saturating_duration_since(data_end)
            ),
        ),
        _ => {}
    }
}

/// ## QUI-2 — The sender announces shutdown on the wire (HARD)
///
/// The sender must emit at least one Shutdown control packet when winding down
/// (src/connection/status.rs check_sender_shutdown emits it at the Shutdown→Drain
/// edge; libsrt sends UMSG_SHUTDOWN from close, core.cpp:6801). Emission is what is
/// checked — *arrival* is explicitly not guaranteed (N-1). Deviation D15
/// (receiver-drain close discarding queued output, which could have suppressed
/// emission) is FIXED: every close path now drains the output queue first, so a
/// queued Shutdown always reaches the wire — including the receiving side's own
/// peer-idle-timeout Shutdown, which the D15 discard used to swallow entirely.
pub(super) fn shutdown_is_announced(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    report: &mut Report,
) {
    if ledger.send_closed_at.is_some() && ledger.wire.sender.shutdowns == 0 {
        report.violation(
            Grade::Hard,
            Clause::Qui2,
            None,
            "the sender never emitted a Shutdown control packet".to_string(),
        );
    }
}

/// ## QUI-3 — An idle open connection emits keepalives only (CONDITIONAL — not yet checked)
///
/// After 1s without sending anything, a peer emits a KeepAlive (draft §3.2.3;
/// srt-rs src/protocol/output/mod.rs `ensure_alive`, reset by every send). A
/// quiescent-but-open connection therefore shows ~1 packet/s of KeepAlive and
/// nothing else — no data, ACK, NAK, or ACK2 traffic.
///
/// **Not checked:** no current simulation holds a connection open and idle; the
/// clause activates with an idle-phase workload (assert per-second wire counts).
pub(super) fn idle_means_keepalives_only(
    _params: &EnvelopeParams,
    _ledger: &Ledger,
    _report: &mut Report,
) {
}

/// ## QUI-4 — No invented data: originals never exceed app sends (HARD)
///
/// Every original (non-retransmitted) data packet corresponds to exactly one app
/// send (live mode, one packet per message — INT-3), so the count of originals the
/// sender emits can never exceed the number of app sends. Fewer is legal: the
/// sender's too-late drop can discard packets that were never sent once
/// (draft §4.8.2 "the sender will begin to drop packets without even sending them").
pub(super) fn no_invented_data(_params: &EnvelopeParams, ledger: &Ledger, report: &mut Report) {
    let originals = ledger.wire.sender.originals;
    let sends = ledger.sends.len() as u64;
    if originals > sends {
        report.violation(
            Grade::Hard,
            Clause::Qui4,
            None,
            format!("{originals} original data packets emitted for only {sends} app sends"),
        );
    }
}
