//! Ground-truth ledger: records facts, makes no judgments.
//!
//! The ledger is the oracle's privileged position made concrete — the harness *is*
//! the network, so it has perfect knowledge of every app send, every wire packet and
//! its fate, and every app delivery. Clause functions are pure checks over this state.
//!
//! ## Send ↔ sequence-number correlation
//!
//! In live mode each app send becomes exactly one data packet, app sends are FIFO,
//! and original (non-retransmitted) packets are emitted in sequence order. The n-th
//! original emission therefore binds the n-th app send to its sequence number. This
//! holds regardless of payload encoding and would survive encryption (binding is by
//! order, payload identity is checked separately per INT-1).
//!
//! Determinism: only `Vec` and `BTreeMap` — iteration order is stable so a seeded
//! run produces a byte-identical `Report`.

use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

use bytes::Bytes;
use srt_protocol::packet::SeqNumber;

use super::events::{PacketView, PerSide, Side, WireFate};

#[derive(Debug, Clone)]
pub struct SendRecord {
    pub at: Instant,
    pub payload: Bytes,
    /// Sequence number bound by the first original emission (see module docs).
    pub seq: Option<SeqNumber>,
    /// When the receiving app got it, if ever.
    pub delivered_at: Option<Instant>,
}

#[derive(Debug, Clone, Default)]
pub struct WireCounts {
    /// Every packet emitted by this side.
    pub all: u64,
    /// Data packets emitted.
    pub data: u64,
    /// Original (retransmitted == false) data packets emitted.
    pub originals: u64,
    /// Retransmitted data packets emitted.
    pub retransmits: u64,
    /// Data packets emitted by this side that the network delivered to the peer.
    pub data_delivered_to_peer: u64,
    /// All packets emitted by this side that the network delivered to the peer.
    pub all_delivered_to_peer: u64,
    /// Shutdown control packets emitted.
    pub shutdowns: u64,
    /// KeepAlive control packets emitted.
    pub keepalives: u64,
    /// Mid-stream key-material refresh requests emitted (KMREQ).
    pub km_refresh_requests: u64,
}

#[derive(Debug, Clone)]
pub struct Delivery {
    pub at: Instant,
    pub source_ts: Instant,
    /// Index into `sends`, when the payload could be matched.
    pub send_index: Option<usize>,
}

/// How a delivered payload matched against the send ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchOutcome {
    /// First delivery of this send.
    Fresh(usize),
    /// The payload matches a send that was already delivered — a duplicate.
    Duplicate(usize),
    /// No send ever carried this payload.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct DropRequestRecord {
    pub at: Instant,
    /// Raw sequence range (inclusive). Raw u32 ordering is valid while the test's
    /// sequence window does not wrap, which the simulations guarantee.
    pub range: (u32, u32),
}

/// Packets a side's connection actually ingested (handed to handle_packet_input).
#[derive(Debug, Clone, Default)]
pub struct IngestCounts {
    pub all: u64,
    pub data: u64,
}

#[derive(Debug, Default)]
pub struct Ledger {
    pub sends: Vec<SendRecord>,
    pub send_closed_at: Option<Instant>,
    /// payload bytes -> indices of not-yet-delivered sends with that payload
    payload_index: BTreeMap<Bytes, Vec<usize>>,
    /// bound sequence number (raw) -> send index
    pub seq_to_send: BTreeMap<u32, usize>,
    /// how many originals have been emitted (== how many sends are seq-bound)
    next_original: usize,
    pub wire: PerSide<WireCounts>,
    pub ingested: PerSide<IngestCounts>,
    pub drop_requests: Vec<DropRequestRecord>,
    pub deliveries: Vec<Delivery>,
    pub closed_at: PerSide<Option<Instant>>,
    /// Latest observed wire delivery instant of a sender->receiver Shutdown.
    pub shutdown_delivered_at: Option<Instant>,
    /// Largest one-way delivery delay the network actually produced.
    pub max_network_delay: Duration,
}

impl Ledger {
    pub fn on_app_send(&mut self, at: Instant, payload: &Bytes) {
        let index = self.sends.len();
        self.sends.push(SendRecord {
            at,
            payload: payload.clone(),
            seq: None,
            delivered_at: None,
        });
        self.payload_index
            .entry(payload.clone())
            .or_default()
            .push(index);
    }

    pub fn on_wire_packet(&mut self, from: Side, at: Instant, view: &PacketView, fate: &WireFate) {
        let counts = self.wire.get_mut(from);
        counts.all += 1;
        if fate.is_delivered() {
            counts.all_delivered_to_peer += 1;
        }

        if let WireFate::Delivered { at: delivered_at } = fate {
            let delay = delivered_at.saturating_duration_since(at);
            self.max_network_delay = self.max_network_delay.max(delay);
        }

        match view {
            PacketView::Data {
                seq, retransmitted, ..
            } => {
                counts.data += 1;
                if fate.is_delivered() {
                    counts.data_delivered_to_peer += 1;
                }
                if *retransmitted {
                    counts.retransmits += 1;
                } else {
                    counts.originals += 1;
                    if from == Side::Sender {
                        // bind the n-th original emission to the n-th app send
                        if let Some(record) = self.sends.get_mut(self.next_original) {
                            record.seq = Some(*seq);
                            self.seq_to_send.insert(seq.as_raw(), self.next_original);
                        }
                        self.next_original += 1;
                    }
                }
            }
            PacketView::DropRequest { range } => {
                self.drop_requests.push(DropRequestRecord {
                    at,
                    range: (range.start().as_raw(), range.end().as_raw()),
                });
            }
            PacketView::Shutdown => {
                counts.shutdowns += 1;
                if from == Side::Sender {
                    if let WireFate::Delivered { at } = fate {
                        self.shutdown_delivered_at =
                            Some(self.shutdown_delivered_at.map_or(*at, |t| t.max(*at)));
                    }
                }
            }
            PacketView::KeepAlive => counts.keepalives += 1,
            PacketView::KeyRefreshRequest => counts.km_refresh_requests += 1,
            _ => {}
        }
    }

    /// Match a delivered payload to a send; marks fresh matches as delivered.
    pub fn on_app_deliver(
        &mut self,
        at: Instant,
        source_ts: Instant,
        payload: &Bytes,
    ) -> (Delivery, MatchOutcome) {
        let outcome = match self.payload_index.get(payload) {
            None => MatchOutcome::Unknown,
            Some(indices) => match indices
                .iter()
                .find(|i| self.sends[**i].delivered_at.is_none())
            {
                Some(index) => MatchOutcome::Fresh(*index),
                // all sends with this payload were already delivered
                None => MatchOutcome::Duplicate(indices[0]),
            },
        };

        let send_index = match outcome {
            MatchOutcome::Fresh(index) => {
                self.sends[index].delivered_at = Some(at);
                Some(index)
            }
            MatchOutcome::Duplicate(index) => Some(index),
            MatchOutcome::Unknown => None,
        };

        let delivery = Delivery {
            at,
            source_ts,
            send_index,
        };
        self.deliveries.push(delivery.clone());
        (delivery, outcome)
    }

    pub fn on_packet_ingested(&mut self, side: Side, is_data: bool) {
        let counts = self.ingested.get_mut(side);
        counts.all += 1;
        if is_data {
            counts.data += 1;
        }
    }

    /// The send indices bound to sequence numbers in the modular range
    /// `lo..=hi`. Sequence numbers wrap at 2^31, so a legitimate range can be
    /// inverted in raw terms (`lo > hi`) — `BTreeMap::range` would panic on it.
    pub fn send_indices_in_seq_range(&self, (lo, hi): (u32, u32)) -> Vec<usize> {
        let halves = if lo <= hi {
            [Some(lo..=hi), None]
        } else {
            [Some(lo..=u32::MAX), Some(0..=hi)]
        };
        halves
            .into_iter()
            .flatten()
            .flat_map(|half| self.seq_to_send.range(half).map(|(_, index)| *index))
            .collect()
    }

    /// The send indices covered by any sender DropRequest range.
    pub fn drop_requested_send_indices(&self) -> Vec<usize> {
        let mut indices = Vec::new();
        for request in &self.drop_requests {
            indices.extend(self.send_indices_in_seq_range(request.range));
        }
        indices.sort_unstable();
        indices.dedup();
        indices
    }
}
