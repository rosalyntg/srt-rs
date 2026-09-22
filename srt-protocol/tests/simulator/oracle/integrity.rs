//! # Integrity — delivered data is exactly data that was sent
//!
//! SRT's live mode trades *completeness* for latency, never *integrity*: whatever
//! does reach the application must be byte-identical to something the sending
//! application submitted, whole, and at most once.

use super::{
    ledger::MatchOutcome,
    params::EnvelopeParams,
    report::{Clause, Grade, Report},
    PacketView,
};
use srt_protocol::statistics::SocketStatistics;
use std::time::Instant;

/// ## INT-1 — Delivered payloads are byte-identical to sent payloads (HARD)
///
/// "The reading function will always return only a payload that was sent"
/// (libsrt docs/API/API.md:555-558); message-mode byte-count identity: the receiver
/// receives "exactly the number of bytes that was sent" (API.md:673-676). In srt-rs
/// the receive buffer stores and releases the payload bytes unmodified
/// (src/protocol/receiver/buffer.rs: release_single_packet_message /
/// release_full_message). Corrupted or undecryptable packets are never stored
/// (libsrt statistics.md:251; srt-rs src/protocol/encryption/mod.rs decrypt-failure
/// path drops the packet).
///
/// Enforced on every delivery: the payload must match a send-ledger entry.
pub(super) fn payload_matches_some_send(
    params: &EnvelopeParams,
    at: Instant,
    outcome: MatchOutcome,
    payload_len: usize,
    report: &mut Report,
) {
    if outcome == MatchOutcome::Unknown {
        report.violation(
            Grade::Hard,
            Clause::Int1,
            Some(at.saturating_duration_since(params.start)),
            format!("delivered a {payload_len}-byte payload that no app send produced"),
        );
    }
}

/// ## INT-2 — No payload is delivered more than once (HARD)
///
/// Wire-level duplicates are legal ("lost packets [may be] retransmitted more than
/// once", draft-sharabayko-srt-01 §4.8.2) but the receive buffer is indexed by
/// sequence number, so the application never sees one: a packet for an
/// already-`Received` slot is discarded (srt-rs src/protocol/receiver/buffer.rs
/// DiscardedDuplicate; libsrt statistics.md pktRecvUniqueTotal "doesn't count
/// duplicate packets").
///
/// Enforced on every delivery: a payload that only matches already-delivered sends
/// is a duplicate.
pub(super) fn no_duplicate_delivery(
    params: &EnvelopeParams,
    at: Instant,
    outcome: MatchOutcome,
    report: &mut Report,
) {
    if let MatchOutcome::Duplicate(index) = outcome {
        report.violation(
            Grade::Hard,
            Clause::Int2,
            Some(at.saturating_duration_since(params.start)),
            format!("send #{index} delivered more than once"),
        );
    }
}

/// ## INT-3 — Messages are all-or-nothing; in live mode, one packet per message (HARD)
///
/// "Until the message is complete (all packets are received) the application will
/// not be allowed to read it" (draft §4.2.1); "When the message is not complete ...
/// it will not be copied to the application's buffer" (libsrt
/// API-socket-options.md:954-956). srt-rs releases only complete FIRST..LAST runs
/// (src/protocol/receiver/buffer.rs MessagePacketCount). Live mode additionally pins
/// one UDP packet per message (libsrt API-functions.md:1873; draft §7.1 allows only
/// PP="11b").
///
/// Enforced as a guard on every wire data packet: in these simulations every
/// payload fits one packet, so `message_loc` must be `ONLY` — which also keeps the
/// order-based send↔seq correlation (ledger docs) valid.
pub(super) fn messages_are_single_packets(
    params: &EnvelopeParams,
    at: Instant,
    view: &PacketView,
    report: &mut Report,
) {
    if let PacketView::Data { loc, seq, .. } = view {
        if *loc != srt_protocol::packet::PacketLocation::ONLY {
            report.violation(
                Grade::Hard,
                Clause::Int3,
                Some(at.saturating_duration_since(params.start)),
                format!("data packet {seq:?} has message_loc {loc:?}, expected ONLY"),
            );
        }
    }
}

/// ## INT-4 — Tampered or undecryptable packets are never delivered (CONDITIONAL — not yet checked)
///
/// With AES-GCM, a packet whose payload, tag, or authenticated header was modified
/// fails tag verification and is dropped before the receive buffer
/// (src/protocol/encryption/stream.rs decrypt_in_place_detached failure path;
/// verified by `gcm_rejects_tampering` unit tests). The silent hole it leaves is
/// counted as `rx_decrypt_errors`, not `rx_loss_data`, and is never NAK'd
/// (src/protocol/receiver/mod.rs).
///
/// **Not checked:** requires a corruption fault model and cipher-enabled
/// simulations; the current fault models produce neither. The clause is recorded
/// here so the envelope is complete; enabling it is a fault-model task, not an
/// oracle change (feed `WireFate::Corrupted` and assert the payload never surfaces).
pub(super) fn tampered_is_never_delivered(_params: &EnvelopeParams, _report: &mut Report) {}

/// ## INT-5 — Key continuity: no self-inflicted decryption failures (HARD when corruption-free)
///
/// Every data packet the sender emits — first transmission or retransmission —
/// must be decryptable by the key set the receiver provably holds when it
/// arrives. A decryption failure in a run with **no wire corruption** is
/// therefore self-inflicted: the sender rotated a key out from under data still
/// in flight. Under CTR that surfaces as garbage delivered to the application
/// (caught by INT-1); under GCM the tag fails, the packet is dropped and
/// re-NAK'd forever, and a `too_late_packet_drop = false` connection wedges —
/// a defect INT-1 cannot see because nothing is delivered.
///
/// The envelope states the invariant directly: when `fault.corruption` is
/// false, `receiver_stats.rx_decrypt_errors == 0` (HARD). With a corruption
/// fault model, decryption failures are legitimate (a flipped ciphertext byte),
/// so the clause is inapplicable — INT-4 governs that regime instead.
///
/// **Deviation D21 (fixed by sender-side key-retirement pacing)**: srt-rs
/// encrypts once at send-buffer insertion and reuses the stored ciphertext for
/// retransmissions (as libsrt does). The 2-slot KK wire encoding means that
/// once the sender commissions the second-next key, the key two generations
/// back is unrecoverable; a deep retransmission tail (RTT ≫ refresh period)
/// outlived it. The sender now defers each key commission until the send buffer
/// has drained every packet encrypted under the key that commission would
/// destroy (`src/protocol/encryption/mod.rs` `retiring_before`), so this cannot
/// occur regardless of configured refresh rate.
///
/// Enforced at finish when `!fault.corruption`.
pub(super) fn no_self_inflicted_decrypt_failures(
    params: &EnvelopeParams,
    delivered_data_packets: usize,
    receiver_stats: &SocketStatistics,
    report: &mut Report,
) {
    if !params.fault.corruption {
        if receiver_stats.rx_decrypt_errors != 0 {
            report.violation(
                Grade::Hard,
                Clause::Int5,
                None,
                format!(
                    "{} decryption failure(s) with no wire corruption: the sender retired a key \
                     while data encrypted under it was still in flight (deviation D21)",
                    receiver_stats.rx_decrypt_errors
                ),
            );
        }
        return;
    }

    // Under a corruption fault model, each arriving data packet fails
    // decryption independently with ~the corruption rate — so the error count
    // must scale with that rate, not with the stream. A receiver failing on
    // *every* packet (key divergence: a corrupted KM poisoned the key set or
    // nonce salt) drowns in errors instead; the generous 8× factor plus an
    // absolute floor keeps honest statistical excursions quiet. SOFT: a ratio
    // heuristic, recorded for review rather than failing the run — the HARD
    // catch for a divergence wedge is COMP-5's terminal-stall check.
    let expected = params.fault.corruption_rate * delivered_data_packets as f64;
    let bound = (8.0 * expected) as u64 + 32;
    if receiver_stats.rx_decrypt_errors > bound {
        report.violation(
            Grade::Soft,
            Clause::Int5,
            None,
            format!(
                "{} decryption failures, but ~{expected:.0} expected from the corruption rate \
                 ({:.1}%) over {delivered_data_packets} arriving data packets (bound {bound}): \
                 decrypt failures this far out of proportion suggest key divergence, not \
                 corruption",
                receiver_stats.rx_decrypt_errors,
                params.fault.corruption_rate * 100.0,
            ),
        );
    }
}
