//! # Latency — delivery happens at send time plus the negotiated latency
//!
//! The TSBPD promise (draft §4.5): "SRT provides a fixed end-to-end latency of the
//! stream", delivery at `PktTsbpdTime = TsbpdTimeBase + PKT_TIMESTAMP + TsbpdDelay
//! + Drift`. Two asymmetric halves:
//!
//! - the **lower bound is hard**: latency is defined as "the *minimum* receiver
//!   buffering delay before delivering" (libsrt API-socket-options.md:1374) — early
//!   delivery is a protocol violation;
//! - the **upper bound is soft**: the end-to-end figure is only "approximately"
//!   `RTT_0/2 + SRT latency` (draft §4.5) / "(close to) constant"
//!   (API-socket-options.md:1401), and a late-but-present packet is delivered late
//!   as a normal, counted event (libsrt core.cpp `now >= tsbpd_time`).
//!
//! In this harness both sides share `socket_start_time` and `rtt = 0`
//! (tests/simulator/mod.rs build), so the ±RTT/2 clock-base term of the real
//! handshake is zero and the bounds can be checked tightly against the app-send
//! instants the drive loop supplies.

use std::time::Instant;

use super::{
    params::EnvelopeParams,
    report::{Clause, Grade, Report, Summary},
};

/// ## LAT-1 — Never deliver early: `deliver_at >= send_at + latency − ε` (HARD)
///
/// Release eligibility in srt-rs is `now >= instant_from(ts) + recv_tsbpd_latency`
/// (src/protocol/receiver/buffer.rs pop path). The only sanctioned early-delivery
/// allowance is the receiver's hardcoded 5ms `tsbpd_tolerance`
/// (src/protocol/receiver/buffer.rs:195, applied on the drop path), captured in
/// `EnvelopeParams::early_tolerance` (default 6ms = 5ms + timer granularity).
pub(super) fn never_delivered_early(
    params: &EnvelopeParams,
    at: Instant,
    send_at: Instant,
    send_index: usize,
    report: &mut Report,
) {
    let actual = at.saturating_duration_since(send_at);
    let floor = params.recv_latency.saturating_sub(params.early_tolerance);
    if actual < floor {
        report.violation(
            Grade::Hard,
            Clause::Lat1,
            Some(at.saturating_duration_since(params.start)),
            format!(
                "send #{send_index} delivered after {actual:?}, before the latency floor {floor:?}"
            ),
        );
    }
}

/// ## LAT-2 — Deliver close to on time: `deliver_at <= send_at + latency + tolerance` (SOFT)
///
/// The documented additive error terms on the upper bound: handshake clock-base
/// offset (±RTT/2, draft §4.5 — zero in this harness), drift adjustment steps
/// (≤5ms per 1000-sample window, srt-rs src/protocol/receiver/time.rs; libsrt
/// tsbpd_time.h TSBPD_DRIFT_MAX_VALUE), release-wakeup granularity when the buffer
/// front is a loss (+20ms NAK floor … +300ms EXP floor — srt-rs deviation D6, no
/// wakeup is scheduled for a Lost front), and drive-loop/output-queue slack.
/// `EnvelopeParams::latency_tolerance` defaults to 300ms, the in-tree empirical
/// envelope (tests/lossy_deterministic.rs, ±300ms at 1s latency). Breaches are
/// collected, never failed, so soak runs can tighten the tolerance with evidence.
pub(super) fn delivered_close_to_on_time(
    params: &EnvelopeParams,
    at: Instant,
    send_at: Instant,
    send_index: usize,
    report: &mut Report,
) {
    let actual = at.saturating_duration_since(send_at);
    let ceiling = params.recv_latency + params.latency_tolerance;
    if actual > ceiling {
        report.violation(
            Grade::Soft,
            Clause::Lat2,
            Some(at.saturating_duration_since(params.start)),
            format!(
                "send #{send_index} delivered after {actual:?}, beyond the soft ceiling {ceiling:?}"
            ),
        );
    }
}

/// Track the observed latency range for the report summary.
pub(super) fn track_latency(summary: &mut Summary, at: Instant, send_at: Instant) {
    let actual = at.saturating_duration_since(send_at);
    summary.max_latency_seen = Some(summary.max_latency_seen.map_or(actual, |m| m.max(actual)));
    summary.min_latency_seen = Some(summary.min_latency_seen.map_or(actual, |m| m.min(actual)));
}

/// ## LAT-3 — Wakeup granularity after a loss at the buffer front (SOFT — not yet checked)
///
/// When the receive-buffer front is a `Lost` slot, srt-rs schedules no release
/// wakeup (src/protocol/receiver/buffer.rs next_message_release_time filters on
/// `is_first`); the following release then waits for the next NAK (≥20ms) or EXP
/// (≥300ms) tick — deviation D6. The effect is *included* in LAT-2's tolerance but
/// cannot be attributed from outside: buffer-front state is not observable without
/// production changes. Recorded so the envelope explains where the 300ms tolerance
/// comes from; tightening LAT-2 requires fixing D6 first.
pub(super) fn wakeup_granularity_after_loss(_params: &EnvelopeParams, _report: &mut Report) {}
