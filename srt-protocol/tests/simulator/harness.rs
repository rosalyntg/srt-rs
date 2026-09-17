//! The shared simulation drive loop.
//!
//! Drives a sender/receiver [`DuplexConnection`] pair over a [`NetworkSimulator`]
//! until both close, feeding the [`Oracle`](super::oracle::Oracle) every
//! observable event (see the oracle module docs for the observation model).
//! Test-specific bookkeeping happens in the `on_deliver` callback; envelope
//! checking is the oracle's job.

use std::{cmp::min, time::Instant};

use bytes::Bytes;
use log::trace;
use srt_protocol::connection::{DuplexConnection, Input};

use super::{
    oracle::{Oracle, Report, Side, WireFate},
    NetworkSimulator,
};

/// Drive both connections to completion.
///
/// `schedule` is the fault model: it decides each emitted packet's fate
/// (`Some(release_at)` = delivered, `None` = dropped). `on_deliver` is invoked
/// for every application-level delivery with `(now, source_ts, payload)`.
///
/// Returns the oracle's [`Report`]; the caller decides whether to
/// [`assert_ok`](Report::assert_ok) and applies its own workload expectations.
pub fn drive(
    network: &mut NetworkSimulator,
    sender: &mut DuplexConnection,
    receiver: &mut DuplexConnection,
    mut oracle: Oracle,
    mut schedule: impl FnMut(Instant) -> Option<Instant>,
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

    loop {
        let sender_next_time = if sender.is_open() {
            assert_eq!(sender.next_data(now), None);

            while let Some(packet) = sender.next_packet(now) {
                let release_at = schedule(now);
                oracle.on_wire_packet(
                    Side::Sender,
                    now,
                    &packet.0,
                    WireFate::from_schedule(release_at),
                );
                match release_at {
                    Some(release_at) => network.send(release_at, packet),
                    None => trace!("Dropping {:?}", packet),
                }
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
                let release_at = schedule(now);
                oracle.on_wire_packet(
                    Side::Receiver,
                    now,
                    &packet.0,
                    WireFate::from_schedule(release_at),
                );
                match release_at {
                    Some(release_at) => network.send(release_at, packet),
                    None => trace!("Dropping {:?}", packet),
                }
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
        now = next_time;
    }

    oracle.finish(now, sender.statistics(), receiver.statistics())
}
