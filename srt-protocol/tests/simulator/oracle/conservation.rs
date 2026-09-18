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
/// (retransmitted-flag clear) the wire saw. Note `tx_unique_data` increments at
/// enqueue, not egress (src/protocol/sender/mod.rs). Deviation **D15** (a
/// receive-drain close marking the connection Closed with the output queue
/// still populated, discarding an enqueued-but-never-emitted packet) is FIXED:
/// `check_receive_close_timeout` now requires the output queue to drain before
/// the graceful close. The one remaining legitimate overcount is the sender's
/// own too-late drop (TLPKTDROP), which can discard a packet that was enqueued
/// but never transmitted (see QUI-4 and deviation D11) — every such drop also
/// produces a DropRequest on the wire. An overcount without any DropRequest is
/// therefore a hard violation; with DropRequests present it is reported as a
/// D11 observation. An undercount is always a hard violation.
pub(super) fn unique_counts_match_originals(
    _params: &EnvelopeParams,
    ledger: &Ledger,
    sender: &SocketStatistics,
    report: &mut Report,
) {
    let stat = sender.tx_unique_data;
    let wire = ledger.wire.sender.originals;
    if stat < wire {
        report.violation(
            Grade::Hard,
            Clause::Con3,
            None,
            format!(
                "sender tx_unique_data = {stat}, but the wire saw {wire} original data packets"
            ),
        );
    } else if stat > wire {
        if ledger.drop_requests.is_empty() {
            report.violation(
                Grade::Hard,
                Clause::Con3,
                None,
                format!(
                    "sender tx_unique_data = {stat} exceeds the {wire} originals on the wire \
                     with no DropRequest to account for the difference: {} packet(s) were \
                     enqueued but never emitted (the D15 discard-at-close is fixed; this \
                     should no longer happen)",
                    stat - wire
                ),
            );
        } else {
            report.observe(
                "D11",
                format!(
                    "tx_unique_data = {stat} exceeds the {wire} originals on the wire: \
                     {} packet(s) were enqueued but dropped too-late before first \
                     transmission",
                    stat - wire
                ),
            );
        }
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

/// ## CON-5 — The cross-side delivery law, reported not asserted (SOFT/observation)
///
/// libsrt V-4: every uniquely sent packet is either delivered-unique or dropped —
/// `pktRecvUniqueTotal + pktRcvDropTotal ≈ pktSentUniqueTotal`. In srt-rs the exact
/// identity is corrupted by known deviations **D9** (`rx_dropped_data` has three
/// increment sites and double-counts DropRequest + TLPKTDROP overlap) and **D11**
/// (sender-side too-late drops increment nothing), so the delta is reported as an
/// observation for trend-watching rather than asserted.
pub(super) fn cross_side_delivery_law(
    _params: &EnvelopeParams,
    _ledger: &Ledger,
    sender: &SocketStatistics,
    receiver: &SocketStatistics,
    report: &mut Report,
) {
    let lhs = receiver.rx_unique_data + receiver.rx_dropped_data;
    let rhs = sender.tx_unique_data;
    if lhs != rhs {
        report.observe(
            "CON-5/D9/D11",
            format!(
                "rx_unique_data + rx_dropped_data = {lhs} vs tx_unique_data = {rhs} \
                 (delta {}; exact identity not assertable due to D9/D11)",
                lhs as i64 - rhs as i64
            ),
        );
    }
}

/// ## CON-6 — Explicit non-assertions (documented)
///
/// The following reference identities are **deliberately not asserted** against
/// srt-rs statistics; each is blocked by a known deviation (module-level table):
///
/// - `rx_dropped_data` exactness — **D9** (triple-sourced, double-counts).
/// - `tx_loss_data` / `tx_dropped_data` per-packet semantics — **D10** (they count
///   coalesced NAK *ranges*, not packets, src/protocol/sender/mod.rs).
/// - sender too-late drops in any counter — **D11** (uncounted,
///   src/protocol/sender/mod.rs `SenderAction::Drop(_) => {}`).
/// - `rx_ack2_errors` — **D12** (incremented on *success*, inverted).
/// - the ten permanently-zero fields (rx_loss_bytes, tx_retransmit_bytes,
///   tx_unique_bytes, rx_belated_*, rx_acknowledged_data/bytes,
///   tx_buffer_time, tx/rx_buffer_available_bytes) — never written.
///
/// If any of these begins to reconcile, the deviation was fixed: update the table
/// and promote the identity to an asserted clause.
pub(super) fn explicit_non_assertions(_params: &EnvelopeParams, _report: &mut Report) {}
