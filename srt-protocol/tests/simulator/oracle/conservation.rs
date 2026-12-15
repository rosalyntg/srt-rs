//! # Conservation — the statistics reconcile with wire-level ground truth
//!
//! The harness counts every packet itself, so `SocketStatistics` must agree with it
//! exactly where the counters are documented to increment at an observable boundary
//! (src/connection/mod.rs `next_packet` for tx, `handle_packet` for rx). The libsrt
//! identities (statistics.md) provide the cross-side law:
//! `pktSentUniqueTotal = pktSentTotal − pktRetransTotal` (V-1) and
//! `pktRecvUniqueTotal + pktRcvDropTotal ≈ pktSentUniqueTotal` (V-4).
//!
//! Known srt-rs statistics deviations make several reference identities
//! **non-assertable**; they are listed in CON-6 below and in the module-level
//! deviation table, and the oracle deliberately does not assert them.

use super::{
    ledger::Ledger,
    params::EnvelopeParams,
    report::{Clause, Grade, Report},
};
use srt_protocol::statistics::SocketStatistics;

/// ## CON-1 — Total packet counts match the wire (HARD)
///
/// `tx_all_packets` increments exactly when a packet is handed to the I/O layer
/// (src/connection/mod.rs:197) — compared against every emission the drive loop
/// pumped. `rx_all_packets` increments when a packet is accepted past the
/// address/socket-id filter (src/connection/mod.rs:342) — compared against the
/// *ingestion* count the drive loop reports (`Oracle::on_packet_ingested`), not
/// against network delivery: packets still in flight when a peer closes are
/// delivered by the network but never ingested.
pub(super) fn totals_match_wire(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    sender: &SocketStatistics,
    receiver: &SocketStatistics,
    report: &mut Report,
) {
    let checks = [
        (
            "sender tx_all_packets",
            sender.tx_all_packets,
            ledger.wire.sender.all,
        ),
        (
            "receiver tx_all_packets",
            receiver.tx_all_packets,
            ledger.wire.receiver.all,
        ),
        (
            "sender rx_all_packets",
            sender.rx_all_packets,
            ledger.ingested.sender.all,
        ),
        (
            "receiver rx_all_packets",
            receiver.rx_all_packets,
            ledger.ingested.receiver.all,
        ),
    ];
    for (name, stat, truth) in checks {
        if stat != truth {
            report.violation(
                Grade::Hard,
                Clause::Con1,
                None,
                format!("{name} = {stat}, but the wire saw {truth}"),
            );
        }
    }
}

/// ## CON-2 — Data packet counts match the wire (HARD)
///
/// `tx_data` increments in the same `next_packet` call, on the `Packet::Data` arm
/// (src/connection/mod.rs:202); libsrt's `pktSentTotal` is likewise
/// retransmissions-inclusive (statistics.md:133, V-2).
pub(super) fn data_counts_match_wire(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    sender: &SocketStatistics,
    report: &mut Report,
) {
    if sender.tx_data != ledger.wire.sender.data {
        report.violation(
            Grade::Hard,
            Clause::Con2,
            None,
            format!(
                "sender tx_data = {}, but the wire saw {} data packets",
                sender.tx_data, ledger.wire.sender.data
            ),
        );
    }
}

/// ## CON-3 — Unique-send counts match original emissions (HARD)
///
/// The libsrt identity V-1 (`sentUnique = sent − retrans`, statistics.md:145)
/// restated against ground truth: `tx_unique_data` must equal the originals
/// (retransmitted-flag clear) the wire saw, exactly. The two historical
/// overcount paths are both closed: the D15 discard-at-close is fixed
/// (`check_receive_close_timeout` drains the output queue before the graceful
/// close), and the sender's too-late drop removes packets from the send
/// buffer *before* the Send action, so an un-transmitted packet never
/// increments `tx_unique_data` in the first place (its drop counts in
/// `tx_dropped_data` instead — D11, fixed). Any mismatch in either direction
/// is a hard violation.
pub(super) fn unique_counts_match_originals(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    sender: &SocketStatistics,
    report: &mut Report,
) {
    let stat = sender.tx_unique_data;
    let wire = ledger.wire.sender.originals;
    if stat != wire {
        report.violation(
            Grade::Hard,
            Clause::Con3,
            None,
            format!(
                "sender tx_unique_data = {stat}, but the wire saw {wire} original data packets"
            ),
        );
    }
}

/// ## CON-4 — Received-data count matches delivered wire packets (HARD)
///
/// `rx_data` increments for every data packet the connection handles
/// (src/protocol/receiver/mod.rs:125, before decryption/admission) — compared
/// against the data packets the drive loop reports as ingested
/// (`Oracle::on_packet_ingested`); see CON-1 for why ingestion, not network
/// delivery, is the correct ground truth.
pub(super) fn received_matches_delivered(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    receiver: &SocketStatistics,
    report: &mut Report,
) {
    if receiver.rx_data != ledger.ingested.receiver.data {
        report.violation(
            Grade::Hard,
            Clause::Con4,
            None,
            format!(
                "receiver rx_data = {}, but the connection ingested {} data packets",
                receiver.rx_data, ledger.ingested.receiver.data
            ),
        );
    }
}

/// ## CON-5 — The cross-side delivery law (CONDITIONAL HARD on overcount)
///
/// libsrt V-4: every uniquely sent packet is either delivered-unique or dropped —
/// `pktRecvUniqueTotal + pktRcvDropTotal ≈ pktSentUniqueTotal`. With deviations
/// D9 (double-counted receiver drops), D11 (uncounted sender drops), and D22
/// (recovered first-copies miscounted as non-unique) fixed, `rx_unique_data`
/// is novelty-based exactly like libsrt's `pktRecvUniqueTotal` — every first
/// successful admission counts, original or retransmitted alike — so the
/// identity applies directly, and each never-delivered sequence number the
/// receiver learns about increments `rx_dropped_data` exactly once (at
/// DropRequest marking or at the too-late drain, whichever first).
/// `rx_retransmit_data` no longer participates: it is an R-bit arrival count
/// that overlaps `rx_unique_data` (a recovered first-copy is in both).
///
/// Therefore `rx_unique + rx_dropped ≤ tx_unique` must hold: an overcount
/// means a packet was counted twice (the D9/D22 bug class) and is a **hard**
/// violation. A shortfall is legitimate — the receiver cannot count what it
/// never learns about — and is reported as an observation. Documented error
/// terms for the shortfall:
/// - originals still in flight (or lost) when the receiver closed,
/// - tail losses never followed by a later packet (no gap ⇒ no loss record),
/// - an orphaned receiver's close clears the buffer without draining it.
pub(super) fn cross_side_delivery_law(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    sender: &SocketStatistics,
    receiver: &SocketStatistics,
    report: &mut Report,
) {
    // Phantom drops: the handshake's init_seq_num is unauthenticated (D23's
    // class — so is the latency field), and a corrupted one leaves the two
    // sides' sequence spaces offset. The receiver then opens its buffer behind
    // where the sender's data actually starts, reads the gap as loss, and NAKs
    // it; the sender answers with a DropRequest for sequences it never sent and
    // the receiver dutifully counts them. Both sides are behaving correctly on
    // the information they have — only the oracle, which knows what was
    // actually emitted, can tell these apart, so they are excluded from an
    // identity about real packets. (Measured: seed 8847533598689434977 sees a
    // 161-sequence offset and exactly 161 phantom drops.)
    let phantom_drops = ledger
        .drop_requests
        .iter()
        .map(|request| {
            let (lo, hi) = request.range;
            let width = u64::from(hi.wrapping_sub(lo)) + 1;
            let real = ledger.send_indices_in_seq_range(request.range).len() as u64;
            width.saturating_sub(real)
        })
        .sum::<u64>();

    let lhs = (receiver.rx_unique_data + receiver.rx_dropped_data).saturating_sub(phantom_drops);
    let rhs = sender.tx_unique_data;
    if lhs > rhs {
        report.violation(
            Grade::Hard,
            Clause::Con5,
            None,
            format!(
                "rx_unique + rx_dropped = {lhs} exceeds \
                 tx_unique_data = {rhs}: some packet was counted twice"
            ),
        );
    } else if lhs < rhs {
        report.observe(
            "CON-5",
            format!(
                "rx_unique + rx_dropped = {lhs} vs tx_unique_data = {rhs} \
                 (shortfall {}: in-flight tail, unheard tail losses, or orphan close)",
                rhs - lhs
            ),
        );
    }
}

/// ## CON-6 — Explicit non-assertions (documented)
///
/// The following reference identities are **deliberately not asserted** against
/// srt-rs statistics; each is blocked by a known deviation (module-level table):
///
/// - the permanently-zero fields (rx_loss_bytes, tx_retransmit_bytes,
///   tx_unique_bytes, rx_belated_time, rx_acknowledged_data/bytes,
///   tx_buffer_time, tx/rx_buffer_available_bytes) — never written. With the
///   D9 fix `rx_dropped_bytes` joined this list: the payload sizes of
///   never-received packets are unknowable without libsrt's estimation
///   heuristic (a future slice may add one).
///
/// Fixed and since asserted: D9/D11 (CON-5), D10 (`tx_loss_data` /
/// `tx_dropped_data` count packets, re-reports excluded), D12
/// (`rx_ack2_errors` counts unmatched ACK2s). If a remaining entry begins to
/// reconcile, the deviation was fixed: update the table and promote it.
pub(super) fn explicit_non_assertions(_params: &EnvelopeParams, _report: &mut Report) {}
