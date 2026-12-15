//! Envelope parameterization.
//!
//! The envelope is not one fixed set of rules: which clauses apply, and how strictly,
//! depends on the connection's negotiated options and on the fault model the network
//! simulation injects. [`EnvelopeParams`] captures both, and every clause consults it.
//!
//! The enable/disable matrix (see each family module for the clauses themselves):
//!
//! | Condition | Effect |
//! |---|---|
//! | `fault.lossless()` | COMP-3 (exact delivery) becomes HARD; gap clauses are vacuous |
//! | `!too_late_packet_drop` | COMP-2 vacuous (no sanctioned drops exist); COMP-4 forbids |
//! |   | DropRequests outright; COMP-5 uses the retransmission-rounds bound |
//! |   | (quasi-reliable since the D1 fix) |
//! | `encrypted` | INT-1 payload identity still holds (payloads compared end-to-end, |
//! |   | plaintext at both edges); INT-4 (tamper rejection) applies with |
//! |   | `fault.corruption` (the DupCorrupt model) |
//! | `fault.corruption` | INT-5 flips from the hard zero-decrypt-failure clause to the |
//! |   | soft proportionality bound (errors scale with `corruption_rate`); |
//! |   | COMP-5's mass-stagnation bound applies to every lossy model |

use std::time::{Duration, Instant};

use srt_protocol::connection::ConnectionSettings;

/// What the simulated network is allowed to do to packets.
#[derive(Debug, Clone, Default)]
pub struct FaultModel {
    /// Baseline packet loss probability (0.0 = lossless).
    pub loss_rate: f64,
    /// Per-packet independent delay implies wire reordering is possible.
    pub reorder: bool,
    /// Payload/header corruption (the DupCorrupt fault model byte-flips 2%).
    pub corruption: bool,
    /// Per-packet corruption probability when `corruption` is set. Feeds the
    /// INT-5 proportionality bound: decrypt failures in a corruption run
    /// should scale with this rate, not with the stream.
    pub corruption_rate: f64,
    /// Packet duplication (the DupCorrupt fault model duplicates 2%).
    pub duplication: bool,
    /// Loss/delay vary smoothly over time (bursts) rather than i.i.d.
    pub correlated: bool,
}

impl FaultModel {
    pub fn lossless(&self) -> bool {
        self.loss_rate == 0.0 && !self.corruption
    }
}

/// Everything the envelope clauses need to know about the connection under test
/// and the network it ran over.
#[derive(Debug, Clone)]
pub struct EnvelopeParams {
    /// Simulation epoch; violation timestamps are reported relative to this.
    pub start: Instant,
    /// The receiver's effective TSBPD latency (negotiated: max of both sides'
    /// declarations — `hsv5.rs`; in the simulator both sides are built equal).
    /// The latency the RECEIVER applies: release is gated on
    /// `now >= instant_from(ts) + recv_tsbpd_latency`, so every
    /// delivery-timing clause is judged against this one.
    pub recv_latency: Duration,
    /// The latency the SENDER applies: its too-late drop window and its close
    /// deadline derive from `send_tsbpd_latency`.
    ///
    /// The two are equal whenever the handshake is clean, which is why one
    /// field sufficed until a corrupted (unauthenticated) latency extension
    /// left the sides on different contracts — at which point judging a
    /// delivery against the sender's view reported the whole stream as early.
    pub send_latency: Duration,
    /// Negotiated too-late packet drop (local AND peer-advertised).
    pub too_late_packet_drop: bool,
    /// Periodic NAK reports enabled (affects only documented latency terms).
    pub nak_report: bool,
    /// Whether a cipher is configured.
    pub encrypted: bool,
    /// The fault model the drive loop used.
    pub fault: FaultModel,
    /// LAT-2 (upper bound) tolerance. Default 300ms: the in-tree empirical
    /// envelope from `lossy_deterministic.rs` (±300ms at 1s latency). The
    /// documented error terms are: handshake clock-base offset (±RTT/2 — zero in
    /// this harness, both sides share `socket_start_time`), drift adjustment
    /// steps, +5ms receiver `tsbpd_tolerance`, release-wakeup granularity when
    /// the buffer front is a loss (+20ms NAK floor … +300ms EXP floor), and
    /// output-queue delay.
    pub latency_tolerance: Duration,
    /// LAT-1 (lower bound) tolerance. Default 6ms: the receiver's hardcoded 5ms
    /// `tsbpd_tolerance` (`receiver/buffer.rs:195`) plus 1ms timer granularity.
    pub early_tolerance: Duration,
    /// COMP-5 mass-stagnation bound: the longest tolerated run of consecutive
    /// never-delivered sends in a faulty (non-lossless) run. Each send gets a
    /// full latency budget of retransmission rounds, so honest fault-model
    /// weather produces short runs (correlated bursts span dozens of packets);
    /// anything longer is systemic — key divergence, a wedged buffer.
    pub max_undelivered_run: usize,
    /// QUI-1 scheduling slack added on top of the structural close bound.
    pub quiescence_slack: Duration,
    /// QUI-1 fallback bound for a peer that never receives the Shutdown packet
    /// (which is legal — N-1: "this is UDP so there's no guarantee"). The orphaned
    /// side breaks on the EXP timer only after >16 expirations with a growing
    /// period (src/protocol/time/mod.rs: period_k = max(k·(4·RTT+RTTVar+SYN),
    /// k·300ms)), i.e. a *cumulative* backoff of Σk·period ≈ 46s at the 300ms
    /// floor and more at high RTT — not the 5s peer-idle constant one might
    /// expect. Default is a generous ceiling; the oracle separately observes
    /// when the slow path was taken.
    pub orphan_close_bound: Duration,
    /// Mean RTT hint (2× mean one-way delay) for documentation/reporting.
    pub mean_rtt_hint: Duration,
}

impl EnvelopeParams {
    /// Both sides' settings are required because the clauses judge different
    /// quantities: delivery timing against what the receiver applies, drop and
    /// close bounds against what the sender applies.
    pub fn new(
        sender: &ConnectionSettings,
        receiver: &ConnectionSettings,
        start: Instant,
        fault: FaultModel,
    ) -> Self {
        EnvelopeParams {
            start,
            recv_latency: receiver.recv_tsbpd_latency,
            send_latency: sender.send_tsbpd_latency,
            too_late_packet_drop: receiver.too_late_packet_drop,
            nak_report: receiver.nak_report,
            encrypted: receiver.cipher.is_some(),
            fault,
            latency_tolerance: Duration::from_millis(300),
            early_tolerance: Duration::from_millis(6),
            max_undelivered_run: 64,
            quiescence_slack: Duration::from_secs(1),
            orphan_close_bound: Duration::from_secs(120),
            mean_rtt_hint: Duration::ZERO,
        }
    }
}
