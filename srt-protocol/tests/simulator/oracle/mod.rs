//! # The SRT Envelope of Allowed Behavior
//!
//! This module is both a **specification** and its **enforcement**: every clause of
//! the envelope is written as a rustdoc comment directly above the function that
//! checks it, with citations into the three sources it was derived from. The spec
//! and the oracle cannot drift apart because they are the same artifact.
//!
//! ## Sources
//!
//! 1. **The IETF draft** — `draft-sharabayko-srt-01` (cited as `draft §x.y`).
//!    Notably, the draft contains almost no RFC-2119 MUST/SHOULD language about
//!    delivery behavior: the envelope is assembled from descriptive prose.
//! 2. **The reference implementation** — libsrt v1.5.7+ docs and source (cited as
//!    `libsrt <path>:<line>`), graded HARD (stated as invariant), CONDITIONAL
//!    (holds under stated options), or SOFT (hedged: "approximately", "close to").
//! 3. **srt-rs itself** — exact formulas and increment points (cited as
//!    `src/<path>`), including its *known deviations* from the reference (table
//!    below). The envelope describes the intended behavior; deviations are recorded
//!    rather than silently normalized.
//!
//! ## Property families
//!
//! | Family | Module | Essence |
//! |---|---|---|
//! | Integrity | [`integrity`] | delivered data is exactly data that was sent |
//! | Ordering | [`ordering`] | in order with gaps, never reordered |
//! | Latency | [`latency`] | send time + negotiated latency, hard floor / soft ceiling |
//! | Completeness | [`completeness`] | everything delivered except sanctioned too-late drops |
//! | Quiescence | [`quiescence`] | prompt, announced wind-down; idle = keepalives only |
//! | Conservation | [`conservation`] | statistics reconcile with wire ground truth |
//!
//! ## Observation model
//!
//! The oracle sees only what the simulation drive loop feeds it — it never reads
//! connection internals:
//!
//! | Ground truth | Drive-loop observation point |
//! |---|---|
//! | app send (time, payload) | `Input::Data(Some((t, b)))` dispatch |
//! | app stream close | `Input::Data(None)` dispatch |
//! | every wire packet + fate | the `next_packet` pump; fate from the fault model |
//! | app delivery (time, source ts, payload) | the `next_data` loop |
//! | side closed | `is_open()` transition |
//! | statistics | `statistics()` at finish |
//!
//! Not observable without production changes: receiver-internal TLPKTDROP decisions
//! (no wire artifact — draft §4.6 fake ACK), receive-buffer front state, drift
//! adjustments. Clauses needing those are documented but unchecked (they exist as
//! empty functions so the spec stays complete).
//!
//! ## Known deviations (srt-rs vs the reference envelope)
//!
//! | Id | Symptom | Oracle behavior |
//! |---|---|---|
//! | D1 | ~~`too_late_packet_drop=false` permanently stalls~~ **fixed**: sender drop gated on the negotiated flag; receiver drains abandoned slots unconditionally | config is quasi-reliable; COMP-1/-3/-5 apply, [`completeness::no_drop_requests_without_tlpktdrop`] enforces COMP-4 |
//! | D2 | ~~sender too-late drop ignores the negotiated TLPKTDROP flag~~ **fixed** with D1 (same gate) | COMP-4 enforces |
//! | D3 | ~~`SRTO_SNDDROPDELAY` parsed but never applied~~ **FIXED**: the window is `max(1.25×latency, 1s) + SNDDROPDELAY`, or disabled entirely for `-1` (`SenderDropDelay::Never`); srt-rs keeps its 1.25× base rather than libsrt's additive-latency base (local policy, not wire-negotiated) | COMP-2 checks the 1.25× base window (DST workloads run the default delay of 0) |
//! | D6 | no release wakeup scheduled when the buffer front is a loss (+20ms..+300ms delay) | included in LAT-2 tolerance; [`latency::wakeup_granularity_after_loss`] documents |
//! | D9 | FIXED: `rx_dropped_data` counts each undelivered packet once (belated arrivals moved to `rx_belated_data`) | CON-5 asserted |
//! | D10 | FIXED: `tx_loss_data`/`tx_dropped_data` count packets; loss re-reports excluded | CON-6 updated |
//! | D11 | FIXED: sender too-late drops count in `tx_dropped_data` at the drop | CON-5 asserted |
//! | D12 | FIXED: `rx_ack2_errors` counts unmatched ACK2s | CON-6 updated |
//! | D22 | ~~`rx_unique_data` excluded recovered first-copies (they counted only in `rx_retransmit_data`)~~ **FIXED**: `rx_unique_data` is novelty-based and `rx_retransmit_data` is R-bit-based, exactly libsrt's `pktRecvUniqueTotal`/`pktRcvRetransTotal` semantics; the categories overlap on recovered first-copies | CON-5 asserts the V-4 identity directly |
//! | D15 | ~~receiver-drain close may discard queued output (incl. Shutdown)~~ **FIXED**: close now drains the output queue first (`check_receive_close_timeout` takes `output_empty`; regression: `tests/shutdown_flush.rs`) | CON-3 overcount is now HARD absent DropRequests |
//! | D21 | ~~a deep retransmission tail outlived the KM refresh window, so a retransmission encrypted under a retired key decrypted to garbage (CTR) or wedged the connection (GCM)~~ **FIXED**: sender defers each key commission until the send buffer drains every packet under the key it would retire (`src/protocol/encryption/mod.rs` `retiring_before`) | [`integrity::no_self_inflicted_decrypt_failures`] enforces INT-5 |
//! | D23 | ~~the receiver installed any keywrap-valid KM message, but the salt's first 8 bytes (the nonce base) and the cipher field are covered by no integrity check: a corrupted KMREQ duplicate changed the salt, poisoned every subsequent nonce, and the deaf receiver's frozen ACK front deferred the refresh that used to heal it~~ **FIXED**: salt, cipher and SEK length are session constants — a mid-session change of any of them is rejected (`refresh_key_material`: `SaltChanged`/`CipherChanged`/`KeyLengthChanged`, the last matching libsrt's "KMX refresh came in with a DIFFERENT KEY LEN") | COMP-5's mass-stagnation bound catches any such wedge; INT-5's ratio bound flags disproportionate decrypt failures softly |
//! | D17 | `in_order_delivery` flag and `SRTO_LOSSMAXTTL` wired but inert | no clause depends on them |
//! | D20 | ten statistics fields permanently zero | CON-6 non-assertion list |
//!
//! (Full D1–D20 inventory with citations lives in the session research corpus and
//! the project memory; rows here are the ones a clause touches.)
//!
//! ## Reading this spec
//!
//! The spec is designed to be read in-source: each clause's rustdoc sits
//! immediately above its assertion. (`cargo rustdoc --test <name>` would render
//! it as HTML, but cargo currently fails to link the package's own lib when
//! documenting integration-test targets, so in-source is the supported view;
//! promotion to a dedicated crate — below — would also solve rendering.)
//!
//! ## Promotion path
//!
//! When srt-tokio (or external users) want the oracle, promote this module to its
//! own crate; it depends only on `srt-protocol` public types, `bytes`, and `log`.

#![allow(dead_code)] // each test binary compiles its own copy of the simulator

pub mod completeness;
pub mod conservation;
pub mod events;
pub mod integrity;
pub mod latency;
pub mod ledger;
pub mod ordering;
pub mod params;
pub mod quiescence;
pub mod report;

use std::time::Instant;

use bytes::Bytes;
use srt_protocol::{packet::Packet, statistics::SocketStatistics};

pub use events::{PacketView, Side, WireFate};
pub use params::{EnvelopeParams, FaultModel};
pub use report::{Clause, Grade, Report};

use ledger::{Ledger, MatchOutcome};

/// The envelope oracle: feed it ground truth, then [`finish`](Oracle::finish).
///
/// Online clauses (integrity, ordering, latency) run as events arrive; accounting
/// clauses (completeness, quiescence, conservation) run at finish.
#[derive(Debug)]
pub struct Oracle {
    params: EnvelopeParams,
    ledger: Ledger,
    report: Report,
    ordering: ordering::OrderingState,
}

impl Oracle {
    pub fn new(params: EnvelopeParams) -> Oracle {
        Oracle {
            params,
            ledger: Ledger::default(),
            report: Report::default(),
            ordering: ordering::OrderingState::default(),
        }
    }

    /// The sending application submitted a payload at `at`.
    pub fn on_app_send(&mut self, at: Instant, payload: &Bytes) {
        self.ledger.on_app_send(at, payload);
    }

    /// The sending application closed the data stream.
    pub fn on_app_send_closed(&mut self, at: Instant) {
        if self.ledger.send_closed_at.is_none() {
            self.ledger.send_closed_at = Some(at);
        }
    }

    /// A peer emitted a packet; the fault model decided its fate.
    pub fn on_wire_packet(&mut self, from: Side, at: Instant, packet: &Packet, fate: WireFate) {
        let view = PacketView::from_packet(packet);
        integrity::messages_are_single_packets(&self.params, at, &view, &mut self.report);
        self.ledger.on_wire_packet(from, at, &view, &fate);
    }

    /// A side's connection ingested a packet (it was handed to
    /// `handle_packet_input`). This is the exact increment point of the `rx_*`
    /// statistics (src/connection/mod.rs handle_packet), so the conservation
    /// clauses compare against it rather than against network delivery, which
    /// can outlive the peer (packets in flight when a side closes are
    /// delivered by the network but never ingested).
    pub fn on_packet_ingested(&mut self, side: Side, packet: &Packet) {
        self.ledger
            .on_packet_ingested(side, matches!(packet, Packet::Data(_)));
    }

    /// The receiving application was handed a payload.
    pub fn on_app_deliver(&mut self, now: Instant, source_ts: Instant, payload: &Bytes) {
        let (_delivery, outcome) = self.ledger.on_app_deliver(now, source_ts, payload);

        integrity::payload_matches_some_send(
            &self.params,
            now,
            outcome,
            payload.len(),
            &mut self.report,
        );
        integrity::no_duplicate_delivery(&self.params, now, outcome, &mut self.report);

        if let MatchOutcome::Fresh(index) = outcome {
            let send_at = self.ledger.sends[index].at;
            ordering::delivered_in_send_order(
                &self.params,
                &mut self.ordering,
                now,
                index,
                source_ts,
                &mut self.report,
            );
            latency::never_delivered_early(&self.params, now, send_at, index, &mut self.report);
            latency::delivered_close_to_on_time(
                &self.params,
                now,
                send_at,
                index,
                &mut self.report,
            );
            latency::track_latency(&mut self.report.summary, now, send_at);
        }
    }

    /// Whether the oracle has not yet recorded the sender as closed.
    pub fn sender_open(&self) -> bool {
        self.ledger.closed_at.sender.is_none()
    }

    /// Whether the oracle has not yet recorded the receiver as closed.
    pub fn receiver_open(&self) -> bool {
        self.ledger.closed_at.receiver.is_none()
    }

    /// A side's connection transitioned to closed.
    pub fn on_closed(&mut self, side: Side, at: Instant) {
        let slot = self.ledger.closed_at.get_mut(side);
        if slot.is_none() {
            *slot = Some(at);
        }
    }

    /// Run the terminal accounting clauses and produce the verdict.
    pub fn finish(
        mut self,
        _now: Instant,
        sender_stats: &SocketStatistics,
        receiver_stats: &SocketStatistics,
    ) -> Report {
        self.report.summary.originals_emitted = self.ledger.wire.sender.originals;
        self.report.summary.retransmits_emitted = self.ledger.wire.sender.retransmits;
        self.report.summary.drop_request_ranges = self.ledger.drop_requests.len();
        self.report.summary.km_refresh_requests = self.ledger.wire.sender.km_refresh_requests;

        integrity::no_self_inflicted_decrypt_failures(
            &self.params,
            self.ledger.wire.sender.data_delivered_to_peer as usize,
            receiver_stats,
            &mut self.report,
        );
        ordering::gaps_are_announced_drops(&self.params, &self.ledger, &mut self.report);
        completeness::every_send_accounted_once(&self.params, &self.ledger, &mut self.report);
        completeness::sender_drops_only_when_too_late(&self.params, &self.ledger, &mut self.report);
        completeness::lossless_delivery_is_exact(&self.params, &self.ledger, &mut self.report);
        completeness::no_drop_requests_without_tlpktdrop(
            &self.params,
            &self.ledger,
            &mut self.report,
        );
        completeness::delivery_progress(&self.params, &self.ledger, &mut self.report);
        quiescence::closes_within_bound(&self.params, &self.ledger, &mut self.report);
        quiescence::shutdown_is_announced(&self.params, &self.ledger, &mut self.report);
        quiescence::idle_means_keepalives_only(&self.params, &self.ledger, &mut self.report);
        quiescence::no_invented_data(&self.params, &self.ledger, &mut self.report);
        conservation::totals_match_wire(
            &self.params,
            &self.ledger,
            sender_stats,
            receiver_stats,
            &mut self.report,
        );
        conservation::data_counts_match_wire(
            &self.params,
            &self.ledger,
            sender_stats,
            &mut self.report,
        );
        conservation::unique_counts_match_originals(
            &self.params,
            &self.ledger,
            sender_stats,
            &mut self.report,
        );
        conservation::received_matches_delivered(
            &self.params,
            &self.ledger,
            receiver_stats,
            &mut self.report,
        );
        conservation::cross_side_delivery_law(
            &self.params,
            &self.ledger,
            sender_stats,
            receiver_stats,
            &mut self.report,
        );

        self.report
    }
}
