//! Connection establishment over the simulated network.
//!
//! Drives a caller [`Connect`] and a listener [`Listen`] state machine over the
//! same faulty network the data phase uses, until both sides are connected —
//! i.e. a *real* handshake: induction cookies, HSv5 conclusion, capability-flag
//! negotiation, and key-material exchange all happen on the (lossy) wire.
//!
//! This is what makes full-lifecycle simulation different from
//! `RandomLossSimulation::build`, which fabricates two pre-connected endpoints
//! with identical clocks: an established pair here has a genuine `rtt`, a
//! responder clock base offset of ±RTT/2 (the envelope's LAT tolerances must
//! absorb it — see `full_lifecycle.rs`), and negotiated settings.
//!
//! The oracle is *not* fed during establishment: handshake packets emitted by
//! the pending state machines never pass through `DuplexConnection::next_packet`,
//! so the connection statistics never count them, and the conservation clauses
//! compare post-connection traffic only.

use std::{cmp::min, net::SocketAddr, time::Duration, time::Instant};

use log::debug;

use srt_protocol::{
    connection::{Connection, Input},
    packet::*,
    protocol::pending_connection::{connect::Connect, listen::Listen, ConnectionResult},
};

use super::NetworkSimulator;

const CONN_TICK_TIME: Duration = Duration::from_millis(100);
const TIME_LIMIT: Duration = Duration::from_secs(30);

pub struct EstablishedPair {
    pub caller: Connection,
    pub listener: Connection,
    /// Virtual time at which both sides were connected.
    pub connected_at: Instant,
}

#[allow(clippy::large_enum_variant)]
enum Entity {
    PendingCaller(Connect, Instant),
    PendingListener(Listen),
    Done(Option<Connection>),
}

impl Entity {
    fn handle_packet(
        &mut self,
        packet: Packet,
        now: Instant,
        remote: SocketAddr,
        network: &mut NetworkSimulator,
        schedule: &mut impl FnMut(Instant) -> Option<Instant>,
    ) {
        use ConnectionResult::*;
        let result = match self {
            Entity::PendingCaller(connect, _) => connect.handle_packet(Ok((packet, remote)), now),
            Entity::PendingListener(listen) => listen.handle_packet(now, Ok((packet, remote))),
            Entity::Done(Some(connection)) => {
                // a connected side still answers retransmitted handshakes
                if let Packet::Control(ControlPacket {
                    control_type: ControlTypes::Handshake(hs),
                    ..
                }) = &packet
                {
                    match connection.handshake.handle_handshake(hs.clone()) {
                        Some(control_type) => SendPacket((
                            Packet::Control(ControlPacket {
                                control_type,
                                ..packet.control().unwrap().clone()
                            }),
                            remote,
                        )),
                        None => NoAction,
                    }
                } else {
                    NoAction
                }
            }
            Entity::Done(None) => unreachable!("entity already drained"),
        };
        self.dispatch(result, now, network, schedule);
    }

    fn handle_tick(
        &mut self,
        now: Instant,
        network: &mut NetworkSimulator,
        schedule: &mut impl FnMut(Instant) -> Option<Instant>,
    ) {
        if let Entity::PendingCaller(connect, next_tick) = self {
            if now >= *next_tick {
                *next_tick += CONN_TICK_TIME;
                let result = connect.handle_tick(now);
                self.dispatch(result, now, network, schedule);
            }
        }
    }

    fn dispatch(
        &mut self,
        result: ConnectionResult,
        now: Instant,
        network: &mut NetworkSimulator,
        schedule: &mut impl FnMut(Instant) -> Option<Instant>,
    ) {
        use ConnectionResult::*;
        let mut send = |packet: (Packet, SocketAddr)| match schedule(now) {
            Some(release_at) => network.send(release_at, packet),
            None => debug!("handshake packet dropped: {:?}", packet.0),
        };
        match result {
            Reject(_, rejection) => panic!("handshake rejected: {rejection:?}"),
            SendPacket(packet) => send(packet),
            Connected(Some(packet), connection) => {
                send(packet);
                *self = Entity::Done(Some(connection));
            }
            Connected(None, connection) => *self = Entity::Done(Some(connection)),
            NotHandled(_) | NoAction | Failure(_) | RequestAccess(_) => {}
        }
    }

    fn next_tick_time(&self) -> Option<Instant> {
        match self {
            Entity::PendingCaller(_, next_tick) => Some(*next_tick),
            _ => None,
        }
    }
}

/// Run the handshake to completion over the simulated network.
///
/// The caller occupies the network's `sender` peer, the listener its `receiver`
/// peer (matching the roles the data phase will use).
pub fn establish(
    network: &mut NetworkSimulator,
    schedule: &mut impl FnMut(Instant) -> Option<Instant>,
    caller: Connect,
    listener: Listen,
    start: Instant,
) -> EstablishedPair {
    let mut caller = Entity::PendingCaller(caller, start);
    let mut listener = Entity::PendingListener(listener);
    let mut now = start;

    loop {
        assert!(
            now - start < TIME_LIMIT,
            "handshake did not complete within {TIME_LIMIT:?}"
        );

        let caller_time = loop {
            let fallback = caller
                .next_tick_time()
                .unwrap_or(now + Duration::from_secs(1));
            match network.sender.select_next_input(now, fallback) {
                (time, Input::Packet(Ok((packet, from)))) => {
                    caller.handle_packet(packet, time, from, network, schedule)
                }
                (time, Input::Timer) => break time,
                _ => unreachable!("only packets are scheduled during establishment"),
            }
        };
        let listener_time = loop {
            let fallback = listener
                .next_tick_time()
                .unwrap_or(now + Duration::from_secs(1));
            match network.receiver.select_next_input(now, fallback) {
                (time, Input::Packet(Ok((packet, from)))) => {
                    listener.handle_packet(packet, time, from, network, schedule)
                }
                (time, Input::Timer) => break time,
                _ => unreachable!("only packets are scheduled during establishment"),
            }
        };

        caller.handle_tick(now, network, schedule);
        listener.handle_tick(now, network, schedule);

        if let (Entity::Done(caller), Entity::Done(listener)) = (&mut caller, &mut listener) {
            return EstablishedPair {
                caller: caller.take().unwrap(),
                listener: listener.take().unwrap(),
                connected_at: now,
            };
        }

        now = min(caller_time, listener_time);
    }
}
