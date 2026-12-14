pub mod status;
pub use status::*;

use std::{
    convert::TryFrom,
    fmt::Debug,
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

use bytes::Bytes;

use crate::{
    options::*,
    packet::*,
    protocol::{
        handshake::Handshake,
        output::Output,
        receiver::{Receiver, ReceiverContext},
        sender::{Sender, SenderContext},
        time::Timers,
    },
    settings::CipherSettings,
    statistics::SocketStatistics,
};

#[derive(Debug, Eq, PartialEq)]
pub struct Connection {
    pub settings: ConnectionSettings,
    pub handshake: Handshake,
}

#[derive(Debug, Eq, PartialEq, Clone)]
pub struct ConnectionSettings {
    /// The remote socket to send & receive to
    pub remote: SocketAddr,

    /// The socket id of the UDT entity on the other side
    pub remote_sockid: SocketId,

    /// The local UDT socket id
    pub local_sockid: SocketId,

    /// The time that this socket started at, used to develop timestamps
    /// This is precisely the time that the Initiator sends the first packet (or an approximation if not the initiator, assuming symmetrical latency)
    pub socket_start_time: Instant,

    /// the initial RTT, to be used with TSBPD
    pub rtt: Duration,

    /// The first sequence number that will be sent/received
    pub init_seq_num: SeqNumber,

    /// The maximum packet size
    pub max_packet_size: PacketSize,

    /// The maximum flow size
    pub max_flow_size: PacketCount,

    /// The TSBPD of the connection--the max of each side's respective latencies
    pub send_tsbpd_latency: Duration,
    pub recv_tsbpd_latency: Duration,

    /// The Too-Late Packet Drop (TLPKTDROP) mechanism allows the sender to
    /// drop packets that have no chance to be delivered in time, and allows
    /// the receiver to skip missing packets that have not been delivered in time
    /// This is the negotiated value: enabled locally AND advertised by the peer
    pub too_late_packet_drop: bool,

    /// Periodic NAK reports (SRTO_NAKREPORT): when enabled, the receiver
    /// repeats loss reports until the loss is recovered or dropped
    pub nak_report: bool,

    /// SRTO_SNDDROPDELAY: tunes (or, with `Never`, disables) the sender's
    /// Too-Late-Packet-Drop window. Only consulted when TLPKTDROP is negotiated
    /// on (see `too_late_packet_drop`).
    pub snd_drop_delay: SenderDropDelay,
    /// SRTO_RETRANSMITALGO: `true` = aggressive (retransmit on every NAK),
    /// `false` (default) = efficient — the sender ignores a NAK for a packet
    /// whose previous retransmission may still arrive in time (requires the
    /// peer to send periodic NAK reports; see `peer_flags`).
    pub intensive_retransmission: bool,

    /// The capability flags the peer advertised in its handshake
    pub peer_flags: SrtShakeFlags,

    pub peer_idle_timeout: Duration,

    /// Size of the receive buffer, in packets
    pub recv_buffer_size: PacketCount,
    /// Size of the send buffer, in packets
    pub send_buffer_size: PacketCount,
    pub cipher: Option<CipherSettings>,
    pub stream_id: Option<String>,
    pub bandwidth: LiveBandwidthMode,
    pub statistics_interval: Duration,
}

#[derive(Debug, Clone)]
pub struct DuplexConnection {
    settings: ConnectionSettings,
    timers: Timers,
    handshake: Handshake,
    output: Output,
    sender: Sender,
    receiver: Receiver,
    stats: SocketStatistics,
    status: ConnectionStatus,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum Action<'a> {
    ReleaseData((Instant, Bytes)),
    SendPacket((Packet, SocketAddr)),
    UpdateStatistics(&'a SocketStatistics),
    WaitForData(Duration),
    Close,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum Input {
    Data(Option<(Instant, Bytes)>),
    Packet(ReceivePacketResult),
    DataReleased,
    PacketSent,
    StatisticsUpdated,
    Timer,
}

impl DuplexConnection {
    pub fn new(connection: Connection) -> DuplexConnection {
        let settings = connection.settings;

        DuplexConnection {
            settings: settings.clone(),
            handshake: connection.handshake,
            output: Output::new(&settings),
            status: ConnectionStatus::new(settings.send_tsbpd_latency * 2), // the timeout should be larger than latency as otherwise packets that have just arrived definitely have a change to flush
            timers: Timers::new(
                settings.socket_start_time,
                settings.statistics_interval,
                settings.peer_idle_timeout,
            ),
            stats: SocketStatistics::new(),
            receiver: Receiver::new(settings.clone()),
            sender: Sender::new(settings),
        }
    }

    pub fn handle_input(&mut self, now: Instant, input: Input) -> Action<'_> {
        self.debug(now, "input", &input);

        match input {
            Input::Data(data) => self.handle_data_input(now, data),
            Input::Packet(packet) => self.handle_packet_input(now, packet),
            _ => {}
        };

        let action = if self.should_close(now) {
            Action::Close
        } else if self.should_update_statistics(now) {
            self.update_statistics(now);
            Action::UpdateStatistics(&self.stats)
        } else if let Some(packet) = self.next_packet(now) {
            Action::SendPacket(packet)
        } else if let Some(data) = self.next_data(now) {
            Action::ReleaseData(data)
        } else {
            Action::WaitForData(self.next_timer(now) - now)
        };

        self.debug(now, "action", &action);
        action
    }

    /// EXPERIMENT (branch-only): a deterministic digest of every
    /// behavior-relevant field, used by the stateright model to deduplicate
    /// explored states. Statistics are excluded deliberately — they are pure
    /// counters, never read back by protocol logic, and including them would
    /// make semantically identical states (different event orderings with the
    /// same outcome) hash differently. Settings and handshake are constants
    /// for a given connection and are omitted for the same reason.
    #[doc(hidden)]
    pub fn model_fingerprint(&self) -> String {
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}",
            self.timers, self.output, self.sender, self.receiver, self.status
        )
    }

    pub fn is_open(&self) -> bool {
        self.status.is_open()
    }

    pub fn settings(&self) -> &ConnectionSettings {
        &self.settings
    }

    pub fn update_statistics(&mut self, now: Instant) {
        self.stats.elapsed_time = now - self.settings.socket_start_time;
        self.stats.tx_buffered_time = self.sender.tx_buffered_time();
        self.stats.tx_buffered_data = self.sender.tx_buffered_packets();
        self.stats.tx_buffered_bytes = self.sender.tx_buffered_bytes();

        self.stats.tx_average_rtt = self.sender.rtt().mean_as_duration();
        self.stats.tx_flow_window = self.sender.flow_window();
        self.stats.tx_unacknowledged_data = self.sender.flight_size();
        self.stats.tx_snd_period = self.timers.snd_period();

        self.stats.rx_acknowledged_time = self.receiver.rx_acknowledged_time();
        self.stats.rx_average_rtt = self.receiver.arq.rtt().mean_as_duration();
        if let Some(capacity) = self.receiver.arq.link_capacity() {
            self.stats.rx_bandwidth = u64::from(capacity);
        }
    }

    pub fn next_packet(&mut self, now: Instant) -> Option<(Packet, SocketAddr)> {
        let p = self.output.pop_packet()?;
        self.stats.tx_all_packets += 1;
        self.stats.tx_all_bytes += u64::try_from(p.wire_size()).unwrap();

        // payload length + (20 bytes IPv4 + 8 bytes UDP + 16 bytes SRT)
        match &p {
            Packet::Data(d) => {
                self.stats.tx_data += 1;
                self.stats.tx_bytes += u64::try_from(d.wire_size()).unwrap();
            }
            Packet::Control(c) => match c.control_type {
                ControlTypes::Ack(ref a) => {
                    self.stats.tx_ack += 1;
                    if matches!(a, Acknowledgement::Lite(_)) {
                        self.stats.tx_light_ack += 1;
                    }
                }
                ControlTypes::Nak(_) => {
                    self.stats.tx_nak += 1;
                }
                ControlTypes::Ack2(_) => {
                    self.stats.tx_ack2 += 1;
                }
                _ => {}
            },
        }
        self.debug(now, "send", &p);
        Some((p, self.settings.remote))
    }

    pub fn next_data(&mut self, now: Instant) -> Option<(Instant, Bytes)> {
        match self.receiver.arq.pop_next_message(now) {
            Ok(Some(data)) => {
                self.debug(now, "output", &data);
                Some(data)
            }
            Err(error) => {
                self.warn(now, "output", &error);
                // only slots this drain newly abandons count: received slots
                // are in rx_unique_data, DropRequest-marked slots were counted
                // when marked (each undelivered packet counts exactly once)
                self.stats.rx_dropped_data += error.never_received;
                None
            }
            _ => None,
        }
    }

    pub fn next_timer(&self, now: Instant) -> Instant {
        let has_packets_to_send = self.sender.has_packets_to_send();
        let next_message = self.receiver.arq.next_message_release_time();
        let unacked_packets = self.receiver.arq.unacked_packet_count();
        self.timers
            .next_timer(now, has_packets_to_send, next_message, unacked_packets)
    }

    pub fn should_close(&mut self, now: Instant) -> bool {
        if !self.is_open() {
            true
        } else {
            self.check_timers(now);
            false
        }
    }

    pub fn should_update_statistics(&mut self, now: Instant) -> bool {
        self.timers.check_statistics(now).is_some()
    }

    pub fn statistics(&self) -> &SocketStatistics {
        &self.stats
    }

    pub fn check_timers(&mut self, now: Instant) -> Instant {
        // Ordering invariant: every step that can QUEUE output must run
        // before any step that can CLOSE the connection. The io layer only
        // pumps packets while the connection is open, so anything queued
        // after a close decision in the same pass is silently destroyed
        // (deviation D15; model-checker findings F1 and F2). The close gates
        // consult `output.is_empty()`, so queueing first correctly defers
        // the close by one pump instead.
        if self.timers.check_full_ack(now).is_some() {
            self.receiver().on_full_ack_event(now);
        }
        if self.timers.check_nak(now).is_some() && self.settings.nak_report {
            self.receiver().on_nak_event(now);
        }
        if self.timers.check_peer_idle_timeout(now).is_some() {
            self.on_peer_idle_timeout(now);
        }
        if let Some(elapsed_periods) = self.timers.check_snd(now) {
            self.sender().on_snd_event(now, elapsed_periods)
        }
        self.output.ensure_alive(now);

        // close-capable checks last; check_sender_shutdown may still queue a
        // Shutdown (Shutdown→Drain), but its own close arm and the receive
        // close below both require an empty output queue, so that Shutdown
        // reaches the wire before either can close
        if self.status.check_sender_shutdown(
            now,
            self.sender.is_flushed(),
            self.receiver.is_flushed(),
            self.output.is_empty(),
        ) {
            self.output.send_control(now, ControlTypes::Shutdown);
        }
        if self.status.check_receive_close_timeout(
            now,
            self.receiver.is_flushed(),
            self.output.is_empty(),
            self.settings.local_sockid,
        ) {
            self.receiver().on_close_timeout(now);
        }

        self.next_timer(now)
    }

    pub fn handle_data_input(&mut self, now: Instant, data: Option<(Instant, Bytes)>) {
        self.debug(now, "input", &data);
        match data {
            Some(item) => {
                self.sender().handle_data(now, item);
            }
            None => {
                self.handle_data_stream_close(now);
            }
        }
    }

    pub fn handle_packet_input(&mut self, now: Instant, packet: ReceivePacketResult) {
        self.debug(now, "packet", &packet);
        use ReceivePacketError::*;
        match packet {
            Ok(packet) => self.handle_packet(now, packet),
            Err(Io(error)) => self.handle_socket_close(now, error),
            Err(Parse(e)) => self.warn(now, "packet", &e),
        }
    }

    fn handle_data_stream_close(&mut self, now: Instant) {
        self.info(now, "closed data", &());
        self.status.on_data_stream_closed(now);
    }

    fn handle_socket_close(&mut self, now: Instant, error: io::Error) {
        self.warn(now, "closed socket", &error);
        self.status.on_socket_closed(now);
    }

    pub fn on_peer_idle_timeout(&mut self, now: Instant) {
        self.output.send_control(now, ControlTypes::Shutdown);
        self.status.on_peer_idle_timeout(now);
    }

    fn handle_packet(&mut self, now: Instant, (packet, from): (Packet, SocketAddr)) {
        // TODO: record/report packets from invalid hosts?
        // We don't care about packets from elsewhere
        if from != self.settings.remote {
            self.info(now, "invalid address", &(packet, from));
            return;
        }

        if self.settings.local_sockid != packet.dest_sockid() {
            self.info(now, "invalid socket id", &(packet, from));
            return;
        }

        self.timers.reset_exp(now);

        self.stats.rx_all_packets += 1;
        self.stats.rx_all_bytes += u64::try_from(packet.wire_size()).unwrap();
        match packet {
            Packet::Data(data) => self.receiver().handle_data_packet(now, data),
            Packet::Control(control) => self.handle_control_packet(now, control),
        }
    }

    fn handle_control_packet(&mut self, now: Instant, control: ControlPacket) {
        self.receiver().synchronize_clock(now, control.timestamp);

        use ControlTypes::*;
        match control.control_type {
            // sender-responsible packets
            Ack(ack) => self.sender().handle_ack_packet(now, ack),
            DropRequest { range, .. } => self.receiver().handle_drop_request(now, range),
            Handshake(shake) => self.handle_handshake_packet(now, shake),
            Nak(nak) => self.sender().handle_nak_packet(now, nak),
            // receiver-responsible
            Ack2(seq_num) => self.receiver().handle_ack2_packet(now, seq_num),
            // both
            Shutdown => self
                .status
                .handle_shutdown_packet(now, self.settings.local_sockid),
            // neither--this exists just to keep the connection alive
            KeepAlive => {}
            // TODO: case UMSG_CGWARNING: // 100 - Delay Warning
            //            // One way packet delay is increasing, so decrease the sending rate
            //            ControlTypes::DelayWarning?
            CongestionWarning => self.warn(now, "unimplemented: congestion warning", &()),
            // TODO: case UMSG_PEERERROR: // 1000 - An error has happened to the peer side
            // only sent during file transfers, which are not yet supported
            PeerError(code) => self.warn(now, "unimplemented: peer error", &code),
            // TODO: case UMSG_EXT: // 0x7FFF - reserved and user defined messages
            Srt(s) => self.handle_srt_control_packet(now, s),
        }
    }

    fn handle_handshake_packet(&mut self, now: Instant, handshake: HandshakeControlInfo) {
        if let Some(control) = self.handshake.handle_handshake(handshake) {
            self.output.send_control(now, control);
        }
    }

    fn handle_srt_control_packet(&mut self, now: Instant, pack: SrtControlPacket) {
        use self::SrtControlPacket::*;
        match pack {
            HandshakeRequest(_) | HandshakeResponse(_) => self.warn(now, "handshake", &pack),
            KeyRefreshRequest(keying_material) => self
                .receiver()
                .handle_key_refresh_request(now, keying_material),
            KeyRefreshResponse(keying_material) => {
                self.sender().handle_key_refresh_response(keying_material)
            }
            // congestion, filter, and group extensions are not supported; ignore
            // them rather than dropping the connection
            _ => self.warn(now, "unsupported SRT control packet", &pack),
        }
    }

    fn sender(&mut self) -> SenderContext<'_> {
        SenderContext::new(
            &mut self.status,
            &mut self.timers,
            &mut self.output,
            &mut self.stats,
            &mut self.sender,
        )
    }

    fn receiver(&mut self) -> ReceiverContext<'_> {
        ReceiverContext::new(
            &mut self.timers,
            &mut self.output,
            &mut self.stats,
            &mut self.receiver,
        )
    }

    fn debug(&self, now: Instant, tag: &str, debug: &impl Debug) {
        log::debug!(
            "{:?}|{:?}|{} - {:?}",
            TimeSpan::from_interval(self.settings.socket_start_time, now),
            self.settings.local_sockid,
            tag,
            debug
        );
    }

    fn info(&self, now: Instant, tag: &str, debug: &impl Debug) {
        log::info!(
            "{:?}|{:?}|{} - {:?}",
            TimeSpan::from_interval(self.settings.socket_start_time, now),
            self.settings.local_sockid,
            tag,
            debug
        );
    }

    fn warn(&self, now: Instant, tag: &str, debug: &impl Debug) {
        log::warn!(
            "{:?}|{:?}|{} - {:?}",
            TimeSpan::from_interval(self.settings.socket_start_time, now),
            self.settings.local_sockid,
            tag,
            debug
        );
    }
}

#[cfg(test)]
mod duplex_connection {
    use assert_matches::assert_matches;

    use Action::*;
    use ControlTypes::*;
    use Packet::*;

    use crate::protocol::time::Rtt;

    use super::*;

    const MILLIS: Duration = Duration::from_millis(1);
    const SND: Duration = MILLIS;
    const TSBPD: Duration = Duration::from_secs(1);

    fn remote_addr() -> SocketAddr {
        ([127, 0, 0, 1], 2223).into()
    }

    fn remote_sockid() -> SocketId {
        SocketId(2)
    }

    fn local_sockid() -> SocketId {
        SocketId(2)
    }

    fn new_connection(now: Instant) -> Connection {
        Connection {
            settings: ConnectionSettings {
                remote: remote_addr(),
                remote_sockid: remote_sockid(),
                local_sockid: local_sockid(),
                socket_start_time: now,
                rtt: Duration::default(),
                init_seq_num: SeqNumber::new_truncate(0),
                max_packet_size: PacketSize(1316),
                max_flow_size: PacketCount(8192),
                send_tsbpd_latency: TSBPD,
                recv_tsbpd_latency: TSBPD,
                recv_buffer_size: PacketCount(1024),
                send_buffer_size: PacketCount(1024),
                cipher: None,
                stream_id: None,
                bandwidth: LiveBandwidthMode::Unlimited,
                statistics_interval: Duration::from_secs(10),
                peer_idle_timeout: Duration::from_secs(5),
                too_late_packet_drop: true,
                nak_report: true,
                snd_drop_delay: SenderDropDelay::default(),
                intensive_retransmission: false,
                peer_flags: SrtShakeFlags::SUPPORTED,
            },
            handshake: crate::protocol::handshake::Handshake::Connector,
        }
    }

    #[test]
    fn input_data_close() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));

        let mut now = start;
        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(_));
        assert_eq!(
            connection.handle_input(now, Input::Data(Some((start, Bytes::new())))),
            WaitForData(SND)
        );
        assert_eq!(
            connection.handle_input(now, Input::Data(Some((start, Bytes::new())))),
            WaitForData(SND)
        );

        assert_eq!(
            connection.handle_input(now, Input::Data(None)),
            WaitForData(SND),
            "input data 'close' should drain the send buffers"
        );

        now += SND;
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(_), _))
        );
        // only send packets at a rate in accordance with the calculated SND period
        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(_));

        now += SND;
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(_), _))
        );

        // acknowledge first packet
        let packet = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: SocketId(2),
            control_type: Ack(Acknowledgement::Full(
                SeqNumber(1),
                AckStatistics {
                    rtt: Rtt::new(TimeSpan::ZERO, TimeSpan::ZERO),
                    buffer_available: 10000,
                    packet_receive_rate: None,
                    estimated_link_capacity: None,
                    data_receive_rate: None,
                },
                FullAckSeqNumber::INITIAL,
            )),
        });
        assert_eq!(
            connection.handle_input(now, Input::Packet(Ok((packet, remote_addr())))),
            SendPacket((
                Control(ControlPacket {
                    timestamp: TimeStamp::from_micros(2_000),
                    dest_sockid: SocketId(2),
                    control_type: Ack2(FullAckSeqNumber::INITIAL),
                }),
                remote_addr()
            ))
        );

        // if the last packet was not acknowledged wait for drain timeout to actually close
        //  which can include sending keep alive messages too
        now += Duration::from_secs(4);
        // queueing steps run before close-capable checks (D15/F1/F2 ordering
        // invariant), so the keepalive due after the 4s idle gap is queued
        // ahead of the Shutdown in the same pass
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((
                Control(ControlPacket {
                    control_type: KeepAlive,
                    ..
                }),
                _
            ))
        );
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((
                Control(ControlPacket {
                    control_type: Shutdown,
                    ..
                }),
                _
            ))
        );
        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(_));
        assert_eq!(connection.handle_input(now, Input::Timer), Close);
    }

    #[test]
    fn too_late_packet_drop() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));

        let mut now = start;
        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(_));
        assert_eq!(
            connection.handle_input(now, Input::Data(Some((start, Bytes::new())))),
            WaitForData(SND)
        );
        // the last packet sent is kept around for retransmit on flush
        // keeping this original behavior intact otherwise integration tests fail
        assert_eq!(
            connection.handle_input(now, Input::Data(Some((start, Bytes::new())))),
            WaitForData(SND)
        );

        now += SND;
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(DataPacket { seq_number, retransmitted: false, .. }), _)) if seq_number.0 == 0
        );
        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(SND));

        // timeout : retransmits 0 and sends 1
        now += TSBPD;

        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(DataPacket {seq_number, retransmitted: true, ..}), _)) if seq_number.0 == 0
        );
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(DataPacket {seq_number, retransmitted: false, ..}), _)) if seq_number.0 == 1
        );

        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(_));

        now += TSBPD / 4; // TSBPD * 1.25
        assert_matches!(connection.handle_input(now, Input::Timer), WaitForData(_));

        // https://datatracker.ietf.org/doc/html/draft-sharabayko-srt-00#section-3.2.9
        //
        // 3.2.9.  Message Drop Request
        //
        //    A Message Drop Request control packet is sent by the sender to the
        //    receiver when it requests the retransmission of an unacknowledged
        //    packet (all or part of a message) which is not present in the
        //    sender's buffer.  This may happen, for example, when a TTL parameter
        //    (passed in the sending function) triggers a timeout for
        //    retransmitting lost packets which constitute parts of a message,
        //    causing these packets to be removed from the sender's buffer.
        //
        //    The sender notifies the receiver that it must not wait for
        //    retransmission of this message.  Note that a Message Drop Request
        //    control packet is not sent if the Too Late Packet Drop mechanism
        //    (Section 4.6) causes the sender to drop a message, as in this case
        //    the receiver is expected to drop it anyway.
        assert_eq!(
            connection.handle_input(
                now,
                Input::Packet(Ok((
                    Control(ControlPacket {
                        timestamp: TimeStamp::MIN + SND + TSBPD + TSBPD / 4,
                        dest_sockid: remote_sockid(),
                        control_type: Nak((SeqNumber(0)..SeqNumber(2)).into()),
                    }),
                    remote_addr()
                )))
            ),
            SendPacket((
                Control(ControlPacket {
                    timestamp: TimeStamp::MIN + SND + TSBPD + TSBPD / 4,
                    dest_sockid: remote_sockid(),
                    control_type: DropRequest {
                        msg_to_drop: MsgNumber(0),
                        range: SeqNumber(0)..=SeqNumber(1)
                    }
                }),
                remote_addr()
            ))
        );
    }

    fn count_naks_sent(nak_report: bool) -> usize {
        let start = Instant::now();
        let mut connection = new_connection(start);
        connection.settings.nak_report = nak_report;
        let mut connection = DuplexConnection::new(connection);

        let data = |seq: u32, now: Instant| {
            Data(DataPacket {
                seq_number: SeqNumber(seq),
                message_loc: PacketLocation::ONLY,
                in_order_delivery: false,
                encryption: DataEncryption::None,
                retransmitted: false,
                message_number: MsgNumber(seq),
                timestamp: TimeStamp::MIN + (now - start),
                dest_sockid: local_sockid(),
                payload: Bytes::from_static(b"hello"),
            })
        };

        fn is_nak(action: &Action) -> bool {
            matches!(
                action,
                Action::SendPacket((
                    Packet::Control(ControlPacket {
                        control_type: ControlTypes::Nak(_),
                        ..
                    }),
                    _,
                ))
            )
        }

        let mut now = start;
        let mut naks = 0;

        // packet 0 arrives, packet 1 is lost, packet 2 arrives: loss detected
        if is_nak(&connection.handle_input(now, Input::Packet(Ok((data(0, now), remote_addr()))))) {
            naks += 1;
        }
        if is_nak(&connection.handle_input(now, Input::Packet(Ok((data(2, now), remote_addr()))))) {
            naks += 1;
        }

        // drive the connection for a TSBPD window; with periodic NAK enabled
        // the loss is re-reported, without it only the initial report is sent
        while now < start + TSBPD {
            now += 10 * MILLIS;
            if is_nak(&connection.handle_input(now, Input::Timer)) {
                naks += 1;
            }
        }
        naks
    }

    #[test]
    fn sender_statistics_gauges_are_populated() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));

        let mut now = start;
        let _ = connection.handle_input(now, Input::Data(Some((now, Bytes::from("hello")))));
        let _ = connection.handle_input(now, Input::Data(Some((now, Bytes::from("hello")))));
        let _ = connection.handle_input(now, Input::Data(None));

        // send both packets
        now += SND;
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(_), _))
        );
        now += SND;
        assert_matches!(
            connection.handle_input(now, Input::Timer),
            SendPacket((Data(_), _))
        );

        connection.update_statistics(now);
        let stats = connection.statistics();
        assert_eq!(stats.tx_flow_window, 8192);
        assert_eq!(stats.tx_unacknowledged_data, 2);
        assert!(stats.tx_average_rtt > Duration::ZERO);
        assert!(stats.tx_snd_period > Duration::ZERO);
    }

    #[test]
    fn receiver_statistics_are_populated() {
        // reuses the lossy receive scenario: packet 1 of 0..=2 is lost
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));

        let data = |seq: u32| {
            Data(DataPacket {
                seq_number: SeqNumber(seq),
                message_loc: PacketLocation::ONLY,
                in_order_delivery: false,
                encryption: DataEncryption::None,
                retransmitted: false,
                message_number: MsgNumber(seq),
                timestamp: TimeStamp::MIN,
                dest_sockid: local_sockid(),
                payload: Bytes::from_static(b"hello"),
            })
        };

        let _ = connection.handle_input(start, Input::Packet(Ok((data(0), remote_addr()))));
        let _ = connection.handle_input(start, Input::Packet(Ok((data(2), remote_addr()))));

        connection.update_statistics(start);
        let stats = connection.statistics();
        assert_eq!(stats.rx_loss_data, 1);
        assert!(stats.rx_average_rtt > Duration::ZERO);
    }

    #[test]
    fn periodic_nak_reports_follow_nak_report_setting() {
        assert_eq!(count_naks_sent(false), 1);
        assert!(count_naks_sent(true) > 1);
    }

    #[test]
    fn unsupported_control_packets_are_ignored() {
        // these packets are all valid SRT control packets that a conformant
        // (e.g. libsrt 1.5.x) or hostile peer could send mid-connection; none
        // of them are supported yet, but they must not panic or close the
        // connection
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));

        let control_types = [
            CongestionWarning,
            PeerError(4000),
            Srt(SrtControlPacket::StreamId("stream".into())),
            Srt(SrtControlPacket::Congestion("file".into())),
            Srt(SrtControlPacket::Filter(FilterSpec(
                [("cols".to_string(), "10".to_string())].into(),
            ))),
            Srt(SrtControlPacket::Group {
                ty: GroupType::Broadcast,
                flags: GroupFlags::MSG_SYNC,
                weight: 1,
            }),
            Srt(SrtControlPacket::Reject),
        ];

        for control_type in control_types {
            let packet = Control(ControlPacket {
                timestamp: TimeStamp::MIN,
                dest_sockid: local_sockid(),
                control_type,
            });
            let _ = connection.handle_input(start, Input::Packet(Ok((packet, remote_addr()))));
        }

        assert!(connection.is_open());
    }

    fn test_data(seq: u32, loc: PacketLocation, msg: u32, sent_elapsed: Duration) -> Packet {
        Data(DataPacket {
            seq_number: SeqNumber(seq),
            message_loc: loc,
            in_order_delivery: false,
            encryption: DataEncryption::None,
            retransmitted: false,
            message_number: MsgNumber(msg),
            timestamp: TimeStamp::MIN + sent_elapsed,
            dest_sockid: local_sockid(),
            payload: Bytes::from_static(b"stat"),
        })
    }

    fn test_data_retransmitted(seq: u32, msg: u32, sent_elapsed: Duration) -> Packet {
        match test_data(seq, PacketLocation::ONLY, msg, sent_elapsed) {
            Data(mut data) => {
                data.retransmitted = true;
                Data(data)
            }
            _ => unreachable!(),
        }
    }

    /// D22 (fixed): receive statistics classify like libsrt —
    /// `rx_unique_data` by NOVELTY (every first successful admission, whether
    /// the carrying datagram was original or retransmitted;
    /// libsrt `pktRecvUniqueTotal`, core.cpp:11163), and `rx_retransmit_data`
    /// by the WIRE R-BIT (every retransmitted-flagged arrival, novel or
    /// duplicate; libsrt `pktRcvRetransTotal`, core.cpp:11270). The two
    /// overlap: a recovered first-copy counts in both.
    #[test]
    fn receive_stats_classify_by_novelty_and_wire_flag() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));
        let now = start;

        // anchor the receiver's remote clock (plausible first control sample)
        let keepalive = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: local_sockid(),
            control_type: KeepAlive,
        });
        connection.handle_packet_input(now, Ok((keepalive, remote_addr())));

        let recv = |connection: &mut DuplexConnection, packet: Packet| {
            connection.handle_packet_input(now, Ok((packet, remote_addr())));
        };

        // original novel arrival: unique, not retransmit
        recv(
            &mut connection,
            test_data(0, PacketLocation::ONLY, 0, Duration::ZERO),
        );
        assert_eq!(connection.statistics().rx_unique_data, 1);
        assert_eq!(connection.statistics().rx_retransmit_data, 0);

        // jump ahead: slots Lost(1), Lost(2), Received(4)
        recv(
            &mut connection,
            test_data(4, PacketLocation::ONLY, 4, Duration::from_millis(8)),
        );
        assert_eq!(connection.statistics().rx_unique_data, 2);

        // retransmitted RECOVERED first-copy: novel, so unique — AND an R-bit
        // arrival, so retransmit. The categories overlap (libsrt semantics).
        recv(
            &mut connection,
            test_data_retransmitted(1, 1, Duration::from_millis(2)),
        );
        assert_eq!(
            connection.statistics().rx_unique_data,
            3,
            "a recovered first-copy is unique: whichever packet comes first counts"
        );
        assert_eq!(
            connection.statistics().rx_retransmit_data,
            1,
            "and it is also a retransmitted arrival"
        );
        let unique_bytes = connection.statistics().rx_unique_bytes;

        // ORIGINAL-flagged reordered arrival filling a Lost slot: novel, so
        // unique — but not an R-bit arrival
        recv(
            &mut connection,
            test_data(2, PacketLocation::ONLY, 2, Duration::from_millis(4)),
        );
        assert_eq!(connection.statistics().rx_unique_data, 4);
        assert_eq!(
            connection.statistics().rx_retransmit_data,
            1,
            "a reordered original is not a retransmission"
        );
        assert!(
            connection.statistics().rx_unique_bytes > unique_bytes,
            "unique bytes track unique packets"
        );

        // retransmitted DUPLICATE: not novel (no unique), but still an R-bit
        // arrival (libsrt counts it before the duplicate check)
        recv(
            &mut connection,
            test_data_retransmitted(0, 0, Duration::ZERO),
        );
        assert_eq!(connection.statistics().rx_unique_data, 4);
        assert_eq!(
            connection.statistics().rx_retransmit_data,
            2,
            "a retransmitted duplicate still counts as a retransmitted arrival"
        );

        // original duplicate: neither
        recv(
            &mut connection,
            test_data(4, PacketLocation::ONLY, 4, Duration::from_millis(8)),
        );
        assert_eq!(connection.statistics().rx_unique_data, 4);
        assert_eq!(connection.statistics().rx_retransmit_data, 2);
    }

    /// Run the timers and drain the output queue, like the event loop does.
    fn pump(connection: &mut DuplexConnection, now: Instant) -> Vec<Packet> {
        let _ = connection.check_timers(now);
        let mut emitted = Vec::new();
        while let Some((packet, _)) = connection.next_packet(now) {
            emitted.push(packet);
        }
        emitted
    }

    /// D12: `rx_ack2_errors` counts ACK2s that match no outstanding full ACK —
    /// failures, not successes.
    #[test]
    fn ack2_errors_count_failures_not_successes() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));

        // error case: an ACK2 for a full ACK this side never sent
        let bogus = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: local_sockid(),
            control_type: Ack2(FullAckSeqNumber::INITIAL),
        });
        connection.handle_packet_input(start, Ok((bogus, remote_addr())));
        assert_eq!(connection.statistics().rx_ack2, 1);
        assert_eq!(
            connection.statistics().rx_ack2_errors,
            1,
            "an unmatched ACK2 is the error case"
        );

        // success case: receive data, let the full-ACK timer fire, answer it
        let mut now = start;
        connection.handle_packet_input(
            now,
            Ok((
                test_data(0, PacketLocation::ONLY, 0, Duration::ZERO),
                remote_addr(),
            )),
        );
        let mut sent_full_ack = None;
        for _ in 0..5 {
            now += 10 * MILLIS;
            for packet in pump(&mut connection, now) {
                if let Control(ControlPacket {
                    control_type: Ack(Acknowledgement::Full(_, _, full_ack_seq)),
                    ..
                }) = packet
                {
                    sent_full_ack = Some(full_ack_seq);
                }
            }
            if sent_full_ack.is_some() {
                break;
            }
        }
        let matching = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: local_sockid(),
            control_type: Ack2(sent_full_ack.expect("receiver should emit a full ACK")),
        });
        connection.handle_packet_input(now, Ok((matching, remote_addr())));
        assert_eq!(connection.statistics().rx_ack2, 2);
        assert_eq!(
            connection.statistics().rx_ack2_errors,
            1,
            "a matched ACK2 is not an error"
        );
    }

    /// D9: every packet the receiver abandons undelivered is counted in
    /// `rx_dropped_data` exactly once, across all three abandonment paths
    /// (DropRequest marking, too-late drain, and belated re-arrival), and
    /// received-but-discarded packets are not counted as drops at all
    /// (they were already counted as received).
    #[test]
    fn receiver_drops_count_each_undelivered_packet_once() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));
        let mut now = start;

        // anchor the receiver's remote clock (plausible first control sample)
        let keepalive = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: local_sockid(),
            control_type: KeepAlive,
        });
        connection.handle_packet_input(now, Ok((keepalive, remote_addr())));

        // slots: Received(0), Lost(1), Lost(2), Received(3)
        connection.handle_packet_input(
            now,
            Ok((
                test_data(0, PacketLocation::ONLY, 0, Duration::ZERO),
                remote_addr(),
            )),
        );
        connection.handle_packet_input(
            now,
            Ok((
                test_data(3, PacketLocation::ONLY, 3, Duration::from_millis(10)),
                remote_addr(),
            )),
        );

        // the sender abandons seq 2: Lost(2) -> Dropped(2), counted now
        let drop_request = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: local_sockid(),
            control_type: ControlTypes::new_drop_request(MsgNumber(2), SeqNumber(2)..SeqNumber(3)),
        });
        connection.handle_packet_input(now, Ok((drop_request, remote_addr())));
        assert_eq!(connection.statistics().rx_dropped_data, 1);

        // 0 releases at its play time; the gap blocks everything else
        now += TSBPD + Duration::from_millis(5);
        assert!(connection.next_data(now).is_some(), "0 must deliver");
        assert_eq!(connection.next_data(now), None);
        assert_eq!(connection.statistics().rx_dropped_data, 1);

        // once Received(3) ages past the tolerance the drain covers
        // Lost(1) + Dropped(2) + Received(3). Only Lost(1) is newly abandoned:
        // Dropped(2) was counted at the DropRequest, and Received(3) was
        // admitted (it is in rx_unique_data, not a drop)
        now += Duration::from_millis(15);
        assert_eq!(connection.next_data(now), None);
        assert_eq!(
            connection.statistics().rx_dropped_data,
            2,
            "seq 1 and seq 2 each count exactly once; received seq 3 is not a drop"
        );

        // a belated copy of seq 1 arrives: belated, not another drop
        connection.handle_packet_input(
            now,
            Ok((
                test_data(1, PacketLocation::ONLY, 1, Duration::ZERO),
                remote_addr(),
            )),
        );
        assert_eq!(connection.statistics().rx_belated_data, 1);
        assert_eq!(connection.statistics().rx_dropped_data, 2);

        // a received FIRST-only fragment (message never completes) is
        // discarded by the drain without blocking the fresher packet behind
        // it; the fragment was received -- not a drop
        let sent = now - start;
        connection.handle_packet_input(
            now,
            Ok((test_data(4, PacketLocation::FIRST, 4, sent), remote_addr())),
        );
        connection.handle_packet_input(
            now,
            Ok((
                test_data(5, PacketLocation::ONLY, 5, sent + Duration::from_millis(10)),
                remote_addr(),
            )),
        );
        now = start + sent + TSBPD + Duration::from_millis(7);
        assert_eq!(
            connection.next_data(now),
            None,
            "fragment drain releases nothing"
        );
        now += Duration::from_millis(10);
        assert!(
            connection.next_data(now).is_some(),
            "5 must deliver past the fragment"
        );
        assert_eq!(
            connection.statistics().rx_dropped_data,
            2,
            "a received-but-discarded fragment is not a drop"
        );
    }

    /// D10: `tx_loss_data` counts packets newly reported lost, not NAK ranges,
    /// and periodic re-reports of the same loss do not count again.
    #[test]
    fn nak_loss_counts_packets_not_ranges() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));
        let mut now = start;

        for _ in 0..5 {
            connection.handle_data_input(now, Some((now, Bytes::from_static(b"stat"))));
            now += SND;
            let _ = pump(&mut connection, now);
        }
        assert_eq!(connection.statistics().tx_unique_data, 5);

        let nak = |seqs: &[u32]| {
            Control(ControlPacket {
                timestamp: TimeStamp::MIN,
                dest_sockid: local_sockid(),
                control_type: Nak(seqs.iter().map(|s| SeqNumber(*s)).collect()),
            })
        };

        // one NAK, one range, three packets
        connection.handle_packet_input(now, Ok((nak(&[1, 2, 3]), remote_addr())));
        assert_eq!(
            connection.statistics().tx_loss_data,
            3,
            "three packets were reported lost"
        );

        // a periodic NAK re-reporting the same loss adds nothing
        connection.handle_packet_input(now, Ok((nak(&[1, 2, 3]), remote_addr())));
        assert_eq!(
            connection.statistics().tx_loss_data,
            3,
            "re-reported losses must not count again"
        );
    }

    /// D11: sender too-late drops count the dropped packets in
    /// `tx_dropped_data` (once, at the drop); stale NAKs answered with a
    /// DropRequest do not count again.
    #[test]
    fn sender_too_late_drops_are_counted_once() {
        let start = Instant::now();
        let mut connection = DuplexConnection::new(new_connection(start));
        let mut now = start;

        for _ in 0..5 {
            connection.handle_data_input(now, Some((now, Bytes::from_static(b"stat"))));
            now += SND;
            let _ = pump(&mut connection, now);
        }
        assert_eq!(connection.statistics().tx_unique_data, 5);
        assert_eq!(connection.statistics().tx_dropped_data, 0);

        // jump past the drop window: max(1.25 × latency, 1s) = 1.25s
        now += Duration::from_millis(1300);
        let _ = pump(&mut connection, now);
        assert_eq!(
            connection.statistics().tx_dropped_data,
            5,
            "all five unacknowledged packets were dropped too-late"
        );

        // a stale NAK for already-dropped packets answers with a DropRequest
        // but counts nothing new
        let stale_nak = Control(ControlPacket {
            timestamp: TimeStamp::MIN,
            dest_sockid: local_sockid(),
            control_type: Nak([SeqNumber(0), SeqNumber(1)].iter().collect()),
        });
        connection.handle_packet_input(now, Ok((stale_nak, remote_addr())));
        assert_eq!(connection.statistics().tx_dropped_data, 5);
        assert_eq!(connection.statistics().tx_loss_data, 0);
    }
}
