//! Ground-truth event types fed to the [`Oracle`](super::Oracle) by a simulation drive loop.
//!
//! The oracle never inspects the connection's internals: everything it knows arrives
//! through these events, all of which the existing drive loops can observe today
//! (app-side sends/deliveries, every wire packet with its simulated fate, close times).

use std::{net::SocketAddr, ops::RangeInclusive, time::Instant};

use bytes::Bytes;
use srt_protocol::packet::*;

/// Which peer an event belongs to. The data stream flows `Sender -> Receiver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Sender,
    Receiver,
}

/// A small per-side pair, indexed by [`Side`].
#[derive(Debug, Default, Clone)]
pub struct PerSide<T> {
    pub sender: T,
    pub receiver: T,
}

impl<T> PerSide<T> {
    pub fn get(&self, side: Side) -> &T {
        match side {
            Side::Sender => &self.sender,
            Side::Receiver => &self.receiver,
        }
    }

    pub fn get_mut(&mut self, side: Side) -> &mut T {
        match side {
            Side::Sender => &mut self.sender,
            Side::Receiver => &mut self.receiver,
        }
    }
}

/// What the simulated network did with an emitted packet.
///
/// The fault model decides the fate at emission time, so the drive loop knows it
/// immediately. `Corrupted` and `Duplicated` are forward-compatibility for richer
/// fault models; no current simulation produces them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireFate {
    Delivered { at: Instant },
    Dropped,
    Corrupted { delivered_at: Instant },
    Duplicated { at: Vec<Instant> },
}

impl WireFate {
    pub fn from_schedule(schedule: Option<Instant>) -> WireFate {
        match schedule {
            Some(at) => WireFate::Delivered { at },
            None => WireFate::Dropped,
        }
    }

    pub fn is_delivered(&self) -> bool {
        matches!(
            self,
            WireFate::Delivered { .. } | WireFate::Corrupted { .. } | WireFate::Duplicated { .. }
        )
    }
}

/// The parts of a wire [`Packet`] the envelope clauses consume.
///
/// Owned and cheap (`Bytes` clones are reference-counted) so the ledger can retain
/// what it needs without borrowing from the connection.
#[derive(Debug, Clone)]
pub enum PacketView {
    Data {
        seq: SeqNumber,
        msg: MsgNumber,
        loc: PacketLocation,
        retransmitted: bool,
        ts: TimeStamp,
        payload: Bytes,
    },
    DropRequest {
        range: RangeInclusive<SeqNumber>,
    },
    Shutdown,
    KeepAlive,
    Ack,
    Ack2,
    Nak,
    /// A key-material refresh request (SRT extension KMREQ sent mid-stream)
    KeyRefreshRequest,
    /// A key-material refresh response (KMRSP)
    KeyRefreshResponse,
    OtherControl,
}

impl PacketView {
    pub fn from_packet(packet: &Packet) -> PacketView {
        match packet {
            Packet::Data(data) => PacketView::Data {
                seq: data.seq_number,
                msg: data.message_number,
                loc: data.message_loc,
                retransmitted: data.retransmitted,
                ts: data.timestamp,
                payload: data.payload.clone(),
            },
            Packet::Control(control) => match &control.control_type {
                ControlTypes::DropRequest { range, .. } => PacketView::DropRequest {
                    range: range.clone(),
                },
                ControlTypes::Shutdown => PacketView::Shutdown,
                ControlTypes::KeepAlive => PacketView::KeepAlive,
                ControlTypes::Ack(_) => PacketView::Ack,
                ControlTypes::Ack2(_) => PacketView::Ack2,
                ControlTypes::Nak(_) => PacketView::Nak,
                ControlTypes::Srt(SrtControlPacket::KeyRefreshRequest(_)) => {
                    PacketView::KeyRefreshRequest
                }
                ControlTypes::Srt(SrtControlPacket::KeyRefreshResponse(_)) => {
                    PacketView::KeyRefreshResponse
                }
                _ => PacketView::OtherControl,
            },
        }
    }
}

/// Convenience: destination used by the drive loop when it routes a packet.
#[allow(dead_code)]
pub type Destination = SocketAddr;
