use std::{
    cmp::max,
    collections::BinaryHeap,
    convert::TryFrom,
    net::SocketAddr,
    time::{Duration, Instant},
};

use log::{error, warn};
use rand::{distributions::Bernoulli, prelude::*};
use rand_distr::Normal;

use srt_protocol::{
    connection::{Connection, ConnectionSettings, DuplexConnection, Input},
    options::*,
    packet::*,
    protocol::handshake::Handshake,
};

pub mod establish;
pub mod harness;
pub mod noise;
pub mod oracle;

struct ScheduledInput(Instant, Input);

impl PartialEq for ScheduledInput {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for ScheduledInput {}

impl PartialOrd for ScheduledInput {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ScheduledInput {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.cmp(&other.0).reverse() // reverse to make it a min-heap
    }
}

pub fn input_data_simulation(
    start: Instant,
    count: usize,
    pace: Duration,
    peer: &mut PeerSimulator,
) {
    let count = u32::try_from(count).unwrap();
    for i in 1..=count {
        let t = start + pace * i;
        peer.schedule_input(t, Input::Data(Some((t, i.to_string().into()))));
    }
    peer.schedule_input(start + pace * (count + 1), Input::Data(None));
}

pub struct PeerSimulator {
    addr: SocketAddr,
    input: BinaryHeap<ScheduledInput>,
}

impl PeerSimulator {
    pub fn new(addr: SocketAddr) -> PeerSimulator {
        PeerSimulator {
            addr,
            input: BinaryHeap::new(),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn schedule_input(&mut self, release_at: Instant, input: Input) {
        self.input.push(ScheduledInput(release_at, input));
    }

    pub fn select_next_input(&mut self, now: Instant, next_timer: Instant) -> (Instant, Input) {
        if self.has_scheduled_input(next_timer) {
            self.input.pop().map(|i| (max(now, i.0), i.1)).unwrap()
        } else {
            (next_timer, Input::Timer)
        }
    }

    /// How many inputs are still queued for this peer — i.e. what is in
    /// flight toward it, for diagnosing a stalled exchange.
    pub fn pending_count(&self) -> usize {
        self.input.len()
    }

    fn has_scheduled_input(&self, now: Instant) -> bool {
        self.input
            .peek()
            .map(|i| i.0)
            .filter(|t| *t <= now)
            .is_some()
    }
}

pub struct NetworkSimulator {
    pub sender: PeerSimulator,
    pub receiver: PeerSimulator,
}

impl NetworkSimulator {
    pub fn new(sender_addr: SocketAddr, receiver_addr: SocketAddr) -> NetworkSimulator {
        NetworkSimulator {
            sender: PeerSimulator::new(sender_addr),
            receiver: PeerSimulator::new(receiver_addr),
        }
    }

    pub fn send(&mut self, release_at: Instant, (packet, to): (Packet, SocketAddr)) {
        if to == self.sender.addr() {
            self.sender.schedule_input(
                release_at,
                Input::Packet(Ok((packet, self.receiver.addr()))),
            );
        } else if to == self.receiver.addr() {
            self.receiver
                .schedule_input(release_at, Input::Packet(Ok((packet, self.sender.addr()))));
        } else {
            error!("Dropping {:?}", packet)
        }
    }

    /// Deliver a receive-side error (e.g. a parse failure from a corrupted
    /// datagram) to the peer at `to`.
    pub fn send_error(&mut self, release_at: Instant, to: SocketAddr, error: ReceivePacketError) {
        if to == self.sender.addr() {
            self.sender
                .schedule_input(release_at, Input::Packet(Err(error)));
        } else if to == self.receiver.addr() {
            self.receiver
                .schedule_input(release_at, Input::Packet(Err(error)));
        } else {
            error!("Dropping error for unknown destination {to}");
        }
    }

    pub fn send_lossy(
        &mut self,
        sim: &mut RandomLossSimulation,
        now: Instant,
        packet: (Packet, SocketAddr),
    ) {
        self.send(
            match sim.next_packet_schedule(now) {
                Some(time) => time,
                None => {
                    warn!("Dropping {:?} to {}", packet.0, packet.1);
                    return;
                }
            },
            packet,
        )
    }
}

pub struct RandomLossSimulation {
    pub rng: StdRng,
    pub delay_dist: Normal<f64>,
    pub drop_dist: Bernoulli,
}

impl RandomLossSimulation {
    pub fn build(
        &mut self,
        start: Instant,
        latency: Duration,
        recv_buffer_size: PacketCount,
    ) -> (NetworkSimulator, DuplexConnection, DuplexConnection) {
        self.build_inner(start, latency, recv_buffer_size, None)
    }

    /// Like [`build`](Self::build) but pins the initial sequence number, so a
    /// test can place the stream deliberately across the 2^31 sequence wrap.
    pub fn build_with_init_seq(
        &mut self,
        start: Instant,
        latency: Duration,
        recv_buffer_size: PacketCount,
        init_seq_num: SeqNumber,
    ) -> (NetworkSimulator, DuplexConnection, DuplexConnection) {
        self.build_inner(start, latency, recv_buffer_size, Some(init_seq_num))
    }

    /// Like [`build`](Self::build) but lets the test adjust the (shared)
    /// connection settings before the pair is split — e.g. to flip
    /// SRTO_RETRANSMITALGO or advertise peer capability flags. The default
    /// fixture models a peer that did NOT advertise NAKREPORT (peer_flags =
    /// SUPPORTED only), which keeps the legacy suites' baselines pinned to
    /// aggressive-equivalent retransmission; real-handshake suites
    /// (full_lifecycle) negotiate the flags genuinely.
    pub fn build_with_settings(
        &mut self,
        start: Instant,
        latency: Duration,
        recv_buffer_size: PacketCount,
        customize: impl FnOnce(&mut ConnectionSettings),
    ) -> (NetworkSimulator, DuplexConnection, DuplexConnection) {
        self.build_inner_with(start, latency, recv_buffer_size, None, customize)
    }

    fn build_inner(
        &mut self,
        start: Instant,
        latency: Duration,
        recv_buffer_size: PacketCount,
        init_seq_num: Option<SeqNumber>,
    ) -> (NetworkSimulator, DuplexConnection, DuplexConnection) {
        self.build_inner_with(start, latency, recv_buffer_size, init_seq_num, |_| {})
    }

    fn build_inner_with(
        &mut self,
        start: Instant,
        latency: Duration,
        recv_buffer_size: PacketCount,
        init_seq_num: Option<SeqNumber>,
        customize: impl FnOnce(&mut ConnectionSettings),
    ) -> (NetworkSimulator, DuplexConnection, DuplexConnection) {
        let mut sender = self.new_connection_settings(start, latency);
        // override after new_connection_settings so the rng stream (and thus
        // every other seeded value) is unchanged by the pin
        if let Some(init_seq_num) = init_seq_num {
            sender.init_seq_num = init_seq_num;
        }
        customize(&mut sender);
        let receiver = ConnectionSettings {
            remote: (sender.remote.ip(), sender.remote.port().wrapping_add(1)).into(),
            remote_sockid: sender.local_sockid,
            local_sockid: sender.remote_sockid,
            init_seq_num: sender.init_seq_num,
            recv_buffer_size,
            ..sender.clone()
        };

        let network = NetworkSimulator::new(receiver.remote, sender.remote);
        let sender = DuplexConnection::new(Connection {
            settings: sender,
            handshake: Handshake::Connector,
        });
        let receiver = DuplexConnection::new(Connection {
            settings: receiver,
            handshake: Handshake::Connector,
        });

        (network, sender, receiver)
    }

    pub fn next_packet_schedule(&mut self, now: Instant) -> Option<Instant> {
        if !self.drop_dist.sample(&mut self.rng) {
            Some(now + Duration::from_secs_f64(self.delay_dist.sample(&mut self.rng).abs()))
        } else {
            None
        }
    }

    fn new_connection_settings(&mut self, start: Instant, latency: Duration) -> ConnectionSettings {
        ConnectionSettings {
            remote: ([127, 0, 0, 1], self.rng.gen()).into(),
            remote_sockid: self.rng.gen(),
            local_sockid: self.rng.gen(),
            socket_start_time: start,
            rtt: Duration::default(),
            init_seq_num: self.rng.gen(),
            max_packet_size: PacketSize(1316),
            max_flow_size: PacketCount(8192),
            send_tsbpd_latency: latency,
            recv_tsbpd_latency: latency,
            cipher: None,
            stream_id: None,
            bandwidth: Default::default(),
            recv_buffer_size: PacketCount(8192),
            send_buffer_size: PacketCount(8192),
            statistics_interval: Duration::from_secs(1),
            peer_idle_timeout: Duration::from_secs(5),
            too_late_packet_drop: true,
            nak_report: true,
            intensive_retransmission: false,
            snd_drop_delay: SenderDropDelay::default(),
            peer_flags: SrtShakeFlags::SUPPORTED,
        }
    }
}
