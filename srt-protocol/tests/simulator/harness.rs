//! The shared simulation drive loop.
//!
//! Drives a sender/receiver [`DuplexConnection`] pair over a [`NetworkSimulator`]
//! until both close, feeding the [`Oracle`](super::oracle::Oracle) every
//! observable event (see the oracle module docs for the observation model).
//! Test-specific bookkeeping happens in the `on_deliver` callback; envelope
//! checking is the oracle's job.

use std::{cmp::min, io::Cursor, net::SocketAddr, time::Instant};

use bytes::Bytes;
use log::trace;
use rand::prelude::*;
use srt_protocol::{
    connection::{DuplexConnection, Input},
    packet::*,
};

use super::{
    oracle::{Oracle, Report, Side, WireFate},
    NetworkSimulator,
};

/// What the fault model decided to do with one emitted packet.
#[derive(Debug, Clone)]
pub enum PacketFate {
    Deliver(Instant),
    Drop,
    /// Deliver two copies (e.g. a spurious retransmission by the network).
    Duplicate {
        first: Instant,
        second: Instant,
    },
    /// Deliver a byte-corrupted copy: the serialized packet has one byte
    /// XORed with `flip_mask` at `flip_index % len`. If the mutation breaks
    /// parsing, the peer receives a parse error instead of a packet —
    /// exactly what a real UDP datagram with flipped bits would produce.
    Corrupt {
        at: Instant,
        flip_index: usize,
        flip_mask: u8,
    },
}

impl From<Option<Instant>> for PacketFate {
    fn from(schedule: Option<Instant>) -> PacketFate {
        match schedule {
            Some(at) => PacketFate::Deliver(at),
            None => PacketFate::Drop,
        }
    }
}

/// Wraps a base delay/loss schedule with seeded duplication and corruption.
pub struct FaultInjector<S> {
    pub base: S,
    pub rng: StdRng,
    pub duplicate_probability: f64,
    pub corrupt_probability: f64,
}

impl<S: FnMut(Instant) -> Option<Instant>> FaultInjector<S> {
    pub fn new(seed: u64, base: S, duplicate_probability: f64, corrupt_probability: f64) -> Self {
        Self {
            base,
            rng: StdRng::seed_from_u64(seed ^ 0xFA17_FA17_FA17_FA17),
            duplicate_probability,
            corrupt_probability,
        }
    }

    pub fn fate(&mut self, now: Instant) -> PacketFate {
        let at = match (self.base)(now) {
            Some(at) => at,
            None => return PacketFate::Drop,
        };
        if self.rng.gen_bool(self.corrupt_probability) {
            return PacketFate::Corrupt {
                at,
                flip_index: self.rng.gen(),
                flip_mask: self.rng.gen_range(1..=255),
            };
        }
        if self.rng.gen_bool(self.duplicate_probability) {
            // second copy trails the first by the base schedule's delay
            let second = (self.base)(now).unwrap_or(at);
            return PacketFate::Duplicate {
                first: at,
                second: second.max(at),
            };
        }
        PacketFate::Deliver(at)
    }
}

/// Execute a fate on the simulated network; returns the oracle's view of it.
pub fn transmit(
    network: &mut NetworkSimulator,
    packet: (Packet, SocketAddr),
    fate: &PacketFate,
) -> WireFate {
    match fate {
        PacketFate::Deliver(at) => {
            network.send(*at, packet);
            WireFate::Delivered { at: *at }
        }
        PacketFate::Drop => {
            trace!("Dropping {:?}", packet);
            WireFate::Dropped
        }
        PacketFate::Duplicate { first, second } => {
            network.send(*first, packet.clone());
            network.send(*second, packet);
            WireFate::Duplicated {
                at: vec![*first, *second],
            }
        }
        PacketFate::Corrupt {
            at,
            flip_index,
            flip_mask,
        } => {
            let (packet, to) = packet;
            let mut bytes = Vec::new();
            packet.serialize(&mut bytes);
            let index = flip_index % bytes.len();
            bytes[index] ^= flip_mask;
            match Packet::parse(&mut Cursor::new(&bytes), false) {
                Ok(corrupted) => network.send(*at, (corrupted, to)),
                Err(error) => network.send_error(*at, to, ReceivePacketError::Parse(error)),
            }
            WireFate::Corrupted { delivered_at: *at }
        }
    }
}

/// Drive both connections to completion.
///
/// `fate` is the fault model: it decides each emitted packet's [`PacketFate`]
/// (wrap an `Option<Instant>` schedule with `.into()`). `on_deliver` is
/// invoked for every application-level delivery with `(now, source_ts, payload)`.
///
/// Returns the oracle's [`Report`]; the caller decides whether to
/// [`assert_ok`](Report::assert_ok) and applies its own workload expectations.
pub fn drive(
    network: &mut NetworkSimulator,
    sender: &mut DuplexConnection,
    receiver: &mut DuplexConnection,
    mut oracle: Oracle,
    mut fate: impl FnMut(Instant) -> PacketFate,
    start: Instant,
    mut on_deliver: impl FnMut(Instant, Instant, &Bytes),
) -> Report {
    // replicate the connection's ingress filter (src/connection/mod.rs
    // handle_packet): packets whose dest socket id does not match are silently
    // discarded before any statistic increments — e.g. handshake
    // retransmissions still in flight from the establishment phase
    let sender_sockid = sender.settings().local_sockid;
    let receiver_sockid = receiver.settings().local_sockid;

    let mut now = start;
    let mut iterations = 0u64;
    let mut zero_delta_streak = 0u64;

    loop {
        iterations += 1;
        assert!(
            iterations < 50_000_000,
            "simulation runaway: {iterations} iterations without closing (virtual time {:?})",
            now - start
        );
        assert!(
            now - start < std::time::Duration::from_secs(4 * 3600),
            "simulation runaway: four hours of virtual time without closing"
        );

        let sender_next_time = if sender.is_open() {
            assert_eq!(sender.next_data(now), None);

            while let Some(packet) = sender.next_packet(now) {
                let fate = fate(now);
                let view = packet.0.clone();
                let wire_fate = transmit(network, packet, &fate);
                oracle.on_wire_packet(Side::Sender, now, &view, wire_fate);
            }

            let next_timer = sender.check_timers(now);
            let (next_time, input) = network.sender.select_next_input(now, next_timer);
            match &input {
                Input::Data(Some((at, payload))) => oracle.on_app_send(*at, payload),
                Input::Data(None) => oracle.on_app_send_closed(next_time),
                _ => {}
            }
            match input {
                Input::Data(data) => sender.handle_data_input(next_time, data),
                Input::Packet(packet) => {
                    if let Ok((packet, _)) = &packet {
                        if packet.dest_sockid() == sender_sockid {
                            oracle.on_packet_ingested(Side::Sender, packet);
                        }
                    }
                    sender.handle_packet_input(next_time, packet)
                }
                _ => {}
            };
            Some(next_time)
        } else {
            if oracle.sender_open() {
                oracle.on_closed(Side::Sender, now);
            }
            None
        };

        let receiver_next_time = if receiver.is_open() {
            while let Some((ts, by)) = receiver.next_data(now) {
                oracle.on_app_deliver(now, ts, &by);
                on_deliver(now, ts, &by);
            }

            while let Some(packet) = receiver.next_packet(now) {
                let fate = fate(now);
                let view = packet.0.clone();
                let wire_fate = transmit(network, packet, &fate);
                oracle.on_wire_packet(Side::Receiver, now, &view, wire_fate);
            }

            let next_timer = receiver.check_timers(now);
            let (next_time, input) = network.receiver.select_next_input(now, next_timer);
            match input {
                Input::Data(data) => receiver.handle_data_input(now, data),
                Input::Packet(packet) => {
                    if let Ok((packet, _)) = &packet {
                        if packet.dest_sockid() == receiver_sockid {
                            oracle.on_packet_ingested(Side::Receiver, packet);
                        }
                    }
                    receiver.handle_packet_input(now, packet)
                }
                _ => {}
            };
            Some(next_time)
        } else {
            if oracle.receiver_open() {
                oracle.on_closed(Side::Receiver, now);
            }
            None
        };

        let next_time = match (sender_next_time, receiver_next_time) {
            (Some(s), Some(r)) => min(s, r),
            (Some(s), None) => s,
            (None, Some(r)) => r,
            _ => break,
        };

        let delta = next_time - now;
        trace!("Delta = {:?}", delta);
        if delta == std::time::Duration::ZERO {
            zero_delta_streak += 1;
            // a frozen virtual clock means some timer keeps claiming an event
            // in the past that its handler never acts on (e.g. the receive
            // buffer's old release-time contract); fail fast and loudly
            assert!(
                zero_delta_streak < 1_000_000,
                "virtual-time livelock at {:?}: sender open={} next={:?}, receiver open={} next={:?}",
                now - start,
                sender.is_open(),
                sender_next_time.map(|t| t - start),
                receiver.is_open(),
                receiver_next_time.map(|t| t - start),
            );
        } else {
            zero_delta_streak = 0;
        }
        now = next_time;
    }

    oracle.finish(now, sender.statistics(), receiver.statistics())
}
