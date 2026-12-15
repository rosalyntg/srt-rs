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
    protocol::pending_connection::{
        connect::Connect, listen::Listen, ConnectionReject, ConnectionResult,
    },
};

use super::{
    harness::{transmit, PacketFate},
    NetworkSimulator,
};

const CONN_TICK_TIME: Duration = Duration::from_millis(100);
/// The io layer's default `connect.timeout` (srt-tokio `socket/call.rs`).
/// Without a timeout a caller retries forever at the protocol layer, which is
/// correct — `Connect` has no internal deadline by design — but it is not what
/// the composed system does, and the difference matters: corruption of an
/// induction response's SYN cookie makes the caller echo a cookie the listener
/// will ignore for as long as it is offered (listen.rs drops a mismatched
/// conclusion silently, as it must — answering one is an amplification
/// vector). Production escapes by giving up and reconnecting, which draws a
/// fresh cookie; a harness without the timeout just spins until TIME_LIMIT.
///
/// It is a parameter rather than a constant because it is a parameter in
/// production too, and a workload whose link is slower than the default would
/// otherwise abandon every attempt before the handshake could finish.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Backstop for a harness bug, not a protocol deadline: each attempt is capped
/// by CONNECT_TIMEOUT, so reaching this means `establish` itself is stuck.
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
    /// The handshake was rejected — e.g. a corrupted conclusion's key
    /// material is indistinguishable from a wrong passphrase (BadSecret).
    /// The protocol is right to reject; the caller of [`establish`] decides
    /// whether to retry like an application would.
    Rejected(ConnectionReject),
}

impl Entity {
    /// What this side is, and for a pending side what it is waiting for.
    fn describe(&self) -> String {
        match self {
            Entity::PendingCaller(connect, _) => format!("{connect:?}"),
            Entity::PendingListener(listen) => format!("{listen:?}"),
            Entity::Done(_) => "Done".to_string(),
            Entity::Rejected(reject) => format!("Rejected({reject:?})"),
        }
    }

    fn handle_packet(
        &mut self,
        packet: Packet,
        now: Instant,
        remote: SocketAddr,
        network: &mut NetworkSimulator,
        fate: &mut impl FnMut(Instant) -> PacketFate,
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
            Entity::Rejected(_) => NoAction,
        };
        self.dispatch(result, now, network, fate);
    }

    fn handle_tick(
        &mut self,
        now: Instant,
        network: &mut NetworkSimulator,
        fate: &mut impl FnMut(Instant) -> PacketFate,
    ) {
        if let Entity::PendingCaller(connect, next_tick) = self {
            if now >= *next_tick {
                *next_tick += CONN_TICK_TIME;
                let result = connect.handle_tick(now);
                self.dispatch(result, now, network, fate);
            }
        }
    }

    fn dispatch(
        &mut self,
        result: ConnectionResult,
        now: Instant,
        network: &mut NetworkSimulator,
        fate: &mut impl FnMut(Instant) -> PacketFate,
    ) {
        use ConnectionResult::*;
        let mut send = |packet: (Packet, SocketAddr)| {
            let fate = fate(now);
            debug!("handshake packet fate {:?}: {:?}", fate, packet.0);
            let _ = transmit(network, packet, &fate);
        };
        match result {
            Reject(_, rejection) => *self = Entity::Rejected(rejection),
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
/// peer (matching the roles the data phase will use). `Err` means one side
/// rejected (possible under corruption: a damaged conclusion's key material
/// reads as a wrong passphrase) — the test retries like an application would.
pub fn establish(
    network: &mut NetworkSimulator,
    fate: &mut impl FnMut(Instant) -> PacketFate,
    caller: Connect,
    listener: Listen,
    start: Instant,
    connect_timeout: Duration,
) -> Result<EstablishedPair, ConnectionReject> {
    let mut caller = Entity::PendingCaller(caller, start);
    let mut listener = Entity::PendingListener(listener);
    let mut now = start;

    loop {
        // a bare timeout says nothing about *why*: report what each side was
        // waiting for and what is still in flight, so a stalled handshake is
        // diagnosable from the failure alone
        // the io layer abandons an attempt that has not connected in time; the
        // application (here, `do_full_lifecycle`) then reconnects from scratch
        if now - start > connect_timeout && !matches!(caller, Entity::Done(_)) {
            return Err(ConnectionReject::Rejecting(
                CoreRejectReason::Timeout.into(),
            ));
        }

        assert!(
            now - start < TIME_LIMIT,
            "handshake did not complete within {TIME_LIMIT:?}\n  caller:   {}\n  listener: {}\n  in flight to caller: {}\n  in flight to listener: {}",
            caller.describe(),
            listener.describe(),
            network.sender.pending_count(),
            network.receiver.pending_count(),
        );

        let caller_time = loop {
            let fallback = caller
                .next_tick_time()
                .unwrap_or(now + Duration::from_secs(1));
            match network.sender.select_next_input(now, fallback) {
                (time, Input::Packet(Ok((packet, from)))) => {
                    caller.handle_packet(packet, time, from, network, fate)
                }
                (_, Input::Packet(Err(_))) => {} // corrupted-beyond-parsing datagram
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
                    listener.handle_packet(packet, time, from, network, fate)
                }
                (_, Input::Packet(Err(_))) => {} // corrupted-beyond-parsing datagram
                (time, Input::Timer) => break time,
                _ => unreachable!("only packets are scheduled during establishment"),
            }
        };

        caller.handle_tick(now, network, fate);
        listener.handle_tick(now, network, fate);

        if let (Entity::Done(caller), Entity::Done(listener)) = (&mut caller, &mut listener) {
            return Ok(EstablishedPair {
                caller: caller.take().unwrap(),
                listener: listener.take().unwrap(),
                connected_at: now,
            });
        }
        if let Entity::Rejected(rejection) = &caller {
            return Err(*rejection);
        }
        if let Entity::Rejected(rejection) = &listener {
            return Err(*rejection);
        }

        now = min(caller_time, listener_time);
    }
}
