mod input;
mod session;
mod statistics;

use std::{
    collections::{hash_map::Entry, HashMap},
    fmt::Debug,
    net::SocketAddr,
    time::Duration,
    time::Instant,
};

use crate::{packet::*, protocol::time::Timer, settings::ConnInitSettings};

use session::*;

pub use input::*;
pub use statistics::*;

/// How long a caller may take to conclude its handshake. A caller gives up
/// after 3 seconds by default, here and in libsrt, but may set a longer connect
/// timeout (SRTO_CONNTIMEO).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
pub struct ListenerSettings {}

#[derive(Debug)]
pub struct MultiplexListener {
    start_time: Instant,
    local_address: SocketAddr,
    settings: ConnInitSettings,
    sessions: HashMap<SessionId, SessionState>,
    stats: ListenerStatistics,
    stats_timer: Timer,
}

impl MultiplexListener {
    pub fn new(now: Instant, local_address: SocketAddr, settings: ConnInitSettings) -> Self {
        Self {
            start_time: now,
            local_address,
            settings,
            sessions: Default::default(),
            stats: Default::default(),
            stats_timer: Timer::new(now, Duration::from_secs(1)),
        }
    }

    pub fn handle_input(&mut self, now: Instant, input: Input) -> Action<'_> {
        match input {
            Input::Packet(packet) => self.handle_input_packet(now, packet),
            Input::AccessResponse(response) => self.handle_input_access_response(now, response),
            Input::Timer => self.handle_timer(now),
            Input::Success(result_of) => self.handle_success(now, result_of),
            Input::Failure(result_of) => self.handle_failure(now, result_of),
        }
    }

    fn handle_input_packet(&mut self, now: Instant, packet: ReceivePacketResult) -> Action<'_> {
        match packet {
            Ok(packet) => self.handle_packet(now, packet),
            Err(error) => self.handle_packet_receive_error(now, error),
        }
    }

    fn handle_input_access_response(
        &mut self,
        now: Instant,
        response: Option<(SessionId, AccessControlResponse)>,
    ) -> Action<'_> {
        match response {
            Some((session_id, response)) => {
                self.handle_access_control_response(now, session_id, response)
            }
            None => self.handle_close(),
        }
    }

    fn handle_packet(&mut self, now: Instant, packet: (Packet, SocketAddr)) -> Action<'_> {
        self.stats.rx_packets += 1;
        //self.stats.rx_bytes += packet
        let session_id = SessionId(packet.1);
        let session = match self.sessions.entry(session_id) {
            Entry::Occupied(session) => session.into_mut(),
            Entry::Vacant(session) if is_induction(&packet.0) => {
                session.insert(SessionState::new_pending(self.settings.clone()))
            }
            Entry::Vacant(_) => return Action::WaitForInput,
        };
        session.handle_packet(now, session_id, packet)
    }

    fn handle_packet_receive_error(
        &mut self,
        now: Instant,
        error: ReceivePacketError,
    ) -> Action<'_> {
        self.warn(now, "packet", &error);

        use ReceivePacketError::*;
        match error {
            Parse(_) => self.stats.rx_parse_errors += 1,
            Io(_) => self.stats.rx_io_errors += 1,
        }

        Action::WaitForInput
    }

    fn handle_access_control_response(
        &mut self,
        now: Instant,
        session_id: SessionId,
        response: AccessControlResponse,
    ) -> Action<'_> {
        match self.sessions.get_mut(&session_id) {
            Some(session) => session.handle_access_control_response(now, session_id, response),
            None => Action::DropConnection(session_id),
        }
    }

    fn handle_timer(&mut self, now: Instant) -> Action<'_> {
        if self.stats_timer.check_expired(now).is_some() {
            self.sessions
                .retain(|_, session| !session.is_expired(now, HANDSHAKE_TIMEOUT));
            Action::UpdateStatistics(&self.stats)
        } else {
            // TODO: create an action that returns an action with an Iterator that ticks time forward
            //  for all the sessions, yielding the results to the I/O loop
            Action::WaitForInput
        }
    }

    fn handle_success(&mut self, _now: Instant, result_of: ResultOf) -> Action<'_> {
        use ResultOf::*;
        match result_of {
            SendPacket(_) => {
                self.stats.tx_packets += 1;
            }
            RequestAccess(_) => {
                self.stats.cx_inbound += 1;
            }
            RejectConnection(session_id) => {
                self.stats.cx_rejected += 1;
                self.sessions.remove(&session_id);
            }
            OpenConnection(_) => {
                self.stats.cx_opened += 1;
            }
            DelegatePacket(_) => {
                self.stats.delegated_packets += 1;
            }
            DropConnection(session_id) => {
                self.stats.cx_dropped += 1;
                self.sessions.remove(&session_id);
            }
            UpdateStatistics => {}
        }
        Action::WaitForInput
    }

    fn handle_failure(&mut self, now: Instant, result_of: ResultOf) -> Action<'_> {
        self.warn(now, "failure", &result_of);

        use ResultOf::*;
        match result_of {
            DelegatePacket(session_id) => Action::DropConnection(session_id),
            // TODO: stats? anything else?
            _ => Action::WaitForInput,
        }
    }

    fn handle_close(&mut self) -> Action<'_> {
        Action::Close
    }

    fn warn(&self, now: Instant, tag: &str, debug: &impl Debug) {
        log::warn!(
            "{:?}|listen:{}|{} - {:?}",
            TimeSpan::from_interval(self.start_time, now),
            self.local_address.port(),
            tag,
            debug
        );
    }
}

fn is_induction(packet: &Packet) -> bool {
    matches!(
        packet,
        Packet::Control(ControlPacket {
            control_type: ControlTypes::Handshake(HandshakeControlInfo {
                shake_type: ShakeType::Induction,
                ..
            }),
            ..
        })
    )
}

#[cfg(test)]
mod test {
    use assert_matches::assert_matches;
    use std::{
        net::{IpAddr, Ipv4Addr},
        time::Duration,
    };

    use rand::random;

    use crate::settings::CookieSecret;

    use crate::options::{KeySize, PacketCount, PacketSize, SrtVersion};

    use super::*;

    fn conn_addr() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 8765)
    }

    fn test_induction() -> HandshakeControlInfo {
        HandshakeControlInfo {
            init_seq_num: random(),
            max_packet_size: PacketSize(1316),
            max_flow_size: PacketCount(256_000),
            shake_type: ShakeType::Induction,
            socket_id: SocketId(15),
            syn_cookie: 0,
            peer_addr: IpAddr::from([127, 0, 0, 1]),
            info: HandshakeVsInfo::V5(HsV5Info::default()),
        }
    }

    fn test_conclusion() -> HandshakeControlInfo {
        HandshakeControlInfo {
            init_seq_num: random(),
            max_packet_size: PacketSize(1316),
            max_flow_size: PacketCount(256_000),
            shake_type: ShakeType::Conclusion,
            socket_id: SocketId(15),
            syn_cookie: crate::protocol::pending_connection::cookie::gen_cookie(
                &CookieSecret::from([7; 16]),
                &conn_addr(),
                1234,
            ),
            peer_addr: IpAddr::from([127, 0, 0, 1]),
            info: HandshakeVsInfo::V5(HsV5Info {
                key_size: KeySize::Unspecified,
                ext_hs: Some(SrtControlPacket::HandshakeRequest(SrtHandshake {
                    version: SrtVersion::CURRENT,
                    flags: SrtShakeFlags::SUPPORTED,
                    send_latency: Duration::from_secs(1),
                    recv_latency: Duration::from_secs(2),
                })),
                ext_km: None,
                ext_group: None,
                sid: None,
            }),
        }
    }

    fn dest_sock_id() -> SocketId {
        SocketId(6)
    }

    fn session_id() -> SessionId {
        SessionId(conn_addr())
    }

    fn build_hs_pack(i: HandshakeControlInfo) -> Packet {
        Packet::Control(ControlPacket {
            timestamp: TimeStamp::from_micros(0),
            dest_sockid: dest_sock_id(),
            control_type: ControlTypes::Handshake(i),
        })
    }

    #[test]
    fn connect() {
        let settings = ConnInitSettings {
            cookie_secret: CookieSecret::from([7; 16]),
            clock_anchor: (Instant::now(), 1234 * 60),
            ..Default::default()
        };
        let local = "0.0.0.0:2000".parse().unwrap();
        let mut listener = MultiplexListener::new(Instant::now(), local, settings);

        let packet = build_hs_pack(test_induction());
        let action =
            listener.handle_input(Instant::now(), Input::Packet(Ok((packet, conn_addr()))));
        assert_matches!(action, Action::SendPacket(_));

        let packet = build_hs_pack(test_conclusion());
        let action =
            listener.handle_input(Instant::now(), Input::Packet(Ok((packet, conn_addr()))));
        assert_matches!(action, Action::RequestAccess(_, _));

        let action = listener.handle_input(
            Instant::now(),
            Input::AccessResponse(Some((session_id(), AccessControlResponse::Accepted(None)))),
        );
        assert_matches!(action, Action::OpenConnection(_, _));

        use crate::listener::ResultOf::*;

        let action =
            listener.handle_input(Instant::now(), Input::Success(OpenConnection(session_id())));
        assert_matches!(action, Action::WaitForInput);

        let packet = build_hs_pack(test_conclusion());
        let action =
            listener.handle_input(Instant::now(), Input::Packet(Ok((packet, conn_addr()))));
        assert_matches!(action, Action::DelegatePacket(_, _));
    }

    #[test]
    fn reject() {
        let settings = ConnInitSettings {
            cookie_secret: CookieSecret::from([7; 16]),
            clock_anchor: (Instant::now(), 1234 * 60),
            ..Default::default()
        };
        let local = "127.0.0.1:2000".parse().unwrap();
        let mut listener = MultiplexListener::new(Instant::now(), local, settings);

        let packet = build_hs_pack(test_induction());
        let action =
            listener.handle_input(Instant::now(), Input::Packet(Ok((packet, conn_addr()))));
        assert_matches!(action, Action::SendPacket(_));

        let packet = build_hs_pack(test_conclusion());
        let action =
            listener.handle_input(Instant::now(), Input::Packet(Ok((packet, conn_addr()))));
        assert_matches!(action, Action::RequestAccess(_, _));

        let action = listener.handle_input(
            Instant::now(),
            Input::AccessResponse(Some((
                session_id(),
                AccessControlResponse::Rejected(RejectReason::User(100)),
            ))),
        );
        assert_matches!(
            action,
            Action::RejectConnection(_, Some((Packet::Control(_), _)))
        );

        let packet = build_hs_pack(test_conclusion());
        let action =
            listener.handle_input(Instant::now(), Input::Packet(Ok((packet, conn_addr()))));
        assert_matches!(
            action,
            Action::RejectConnection(_, Some((Packet::Control(_), _)))
        );

        let action = listener.handle_input(
            Instant::now(),
            Input::Success(ResultOf::RejectConnection(session_id())),
        );
        assert_eq!(action, Action::WaitForInput);
    }

    fn test_listener(now: Instant) -> MultiplexListener {
        let settings = ConnInitSettings {
            cookie_secret: CookieSecret::from([7; 16]),
            clock_anchor: (now, 1234 * 60),
            ..Default::default()
        };
        MultiplexListener::new(now, "127.0.0.1:2000".parse().unwrap(), settings)
    }

    fn receive(info: HandshakeControlInfo) -> Input {
        Input::Packet(Ok((build_hs_pack(info), conn_addr())))
    }

    #[test]
    fn only_an_induction_creates_a_session() {
        let now = Instant::now();
        let mut listener = test_listener(now);

        let data = Packet::Data(DataPacket {
            seq_number: random(),
            message_loc: PacketLocation::ONLY,
            in_order_delivery: false,
            encryption: DataEncryption::None,
            retransmitted: false,
            message_number: random(),
            timestamp: TimeStamp::from_micros(0),
            dest_sockid: dest_sock_id(),
            payload: b"asdf"[..].into(),
        });
        let keep_alive = Packet::Control(ControlPacket {
            timestamp: TimeStamp::from_micros(0),
            dest_sockid: dest_sock_id(),
            control_type: ControlTypes::KeepAlive,
        });
        for packet in [data, keep_alive, build_hs_pack(test_conclusion())] {
            let action = listener.handle_input(now, Input::Packet(Ok((packet, conn_addr()))));
            assert_eq!(action, Action::WaitForInput);
            assert_eq!(listener.sessions.len(), 0);
        }

        let action = listener.handle_input(now, receive(test_induction()));
        assert_matches!(action, Action::SendPacket(_));
        assert_eq!(listener.sessions.len(), 1);
    }

    #[test]
    fn induction_without_conclusion_expires() {
        let start = Instant::now();
        let mut listener = test_listener(start);

        let action = listener.handle_input(start, receive(test_induction()));
        assert_matches!(action, Action::SendPacket(_));

        listener.handle_input(start + Duration::from_secs(9), Input::Timer);
        assert_eq!(listener.sessions.len(), 1);

        listener.handle_input(start + Duration::from_secs(11), Input::Timer);
        assert_eq!(listener.sessions.len(), 0);

        let now = start + Duration::from_secs(12);
        let action = listener.handle_input(now, receive(test_induction()));
        assert_matches!(action, Action::SendPacket(_));
        let action = listener.handle_input(now, receive(test_conclusion()));
        assert_matches!(action, Action::RequestAccess(_, _));

        let now = now + Duration::from_secs(60);
        listener.handle_input(now, Input::Timer);
        let action = listener.handle_input(
            now,
            Input::AccessResponse(Some((session_id(), AccessControlResponse::Accepted(None)))),
        );
        assert_matches!(action, Action::OpenConnection(_, _));
        listener.handle_input(now + Duration::from_secs(60), Input::Timer);
        assert_eq!(listener.sessions.len(), 1);
    }

    #[test]
    fn new_caller_replaces_a_pending_handshake() {
        let now = Instant::now();
        let mut listener = test_listener(now);
        let first = test_induction();
        let second = HandshakeControlInfo {
            socket_id: SocketId(16),
            ..test_induction()
        };

        let Action::SendPacket(first_response) = listener.handle_input(now, receive(first.clone()))
        else {
            panic!("expected an induction response");
        };

        let action = listener.handle_input(now, receive(first));
        assert_eq!(action, Action::SendPacket(first_response));

        let action = listener.handle_input(now, receive(second));
        assert_matches!(
            action,
            Action::SendPacket((response, _)) if response.dest_sockid() == SocketId(16)
        );

        let action = listener.handle_input(
            now,
            receive(HandshakeControlInfo {
                socket_id: SocketId(16),
                ..test_conclusion()
            }),
        );
        assert_matches!(
            action,
            Action::RequestAccess(_, request) if request.remote_socket_id == SocketId(16)
        );
    }

    #[test]
    fn conclusion_without_usable_extension_is_rejected() {
        let now = Instant::now();
        let mut listener = test_listener(now);
        let HandshakeVsInfo::V5(valid) = test_conclusion().info else {
            unreachable!()
        };
        let without_hsreq = HsV5Info::default();
        let without_kmreq = HsV5Info {
            ext_km: valid.ext_hs.clone(),
            ..valid
        };

        for info in [without_hsreq, without_kmreq] {
            listener.handle_input(now, receive(test_induction()));
            let action = listener.handle_input(
                now,
                receive(HandshakeControlInfo {
                    info: HandshakeVsInfo::V5(info),
                    ..test_conclusion()
                }),
            );
            assert_matches!(
                action,
                Action::RejectConnection(
                    _,
                    Some((
                        Packet::Control(ControlPacket {
                            control_type: ControlTypes::Handshake(HandshakeControlInfo {
                                shake_type: ShakeType::Rejection(RejectReason::Core(
                                    CoreRejectReason::Rogue
                                )),
                                ..
                            }),
                            ..
                        }),
                        _
                    ))
                )
            );

            listener.handle_input(
                now,
                Input::Success(ResultOf::RejectConnection(session_id())),
            );
            assert_eq!(listener.sessions.len(), 0);
        }
    }
}
