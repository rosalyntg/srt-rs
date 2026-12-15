use std::{
    cmp::{max, Reverse},
    collections::{BTreeSet, VecDeque},
    convert::TryFrom,
    ops::Range,
    time::Duration,
};

use keyed_priority_queue::KeyedPriorityQueue;

use crate::{
    connection::ConnectionSettings,
    options::{ByteCount, PacketCount},
    packet::*,
    protocol::time::{Rtt, Timers},
};

#[derive(Debug, Clone)]
pub struct SendBuffer {
    /// The too-late drop window, or `None` when SRTO_SNDDROPDELAY is `-1`
    /// (`SenderDropDelay::Never`): the sender never abandons a packet for being
    /// late and retransmits it until acknowledged (deviation D3, sender half).
    latency_window: Option<Duration>,
    /// The negotiated TLPKTDROP flag (local AND peer). With it off, the
    /// sender must keep retransmitting past the drop window instead of
    /// abandoning packets with a DropRequest (deviation D1, sender half).
    too_late_packet_drop: bool,
    flow_window_size: usize,
    /// SRTO_RETRANSMITALGO: `true` retransmits on every NAK (the pre-1.4.4
    /// libsrt behavior); `false` (default, "efficient") ignores a NAK for a
    /// packet whose previous retransmission may still arrive in time.
    intensive_retransmission: bool,
    /// Whether the peer advertised periodic NAK reports (SrtShakeFlags::
    /// NAKREPORT). The efficient algorithm is only sound with re-reports:
    /// an ignored NAK must eventually be re-requested (libsrt's
    /// m_bPeerNakReport gate, core.cpp:10052).
    peer_nak_report: bool,
    buffer: VecDeque<SendBufferEntry>,
    max_buffer_size: usize,
    buffer_len_bytes: usize, // Invariant: buffer_len_bytes = sum of wire sizes of buffer
    next_send: SeqNumber,
    /// Everything strictly below this has been acknowledged. The buffer front
    /// alone cannot say so — it also advances when a packet is abandoned — and
    /// the two cases classify a stale NAK differently (see
    /// [`WindowClassifier::classify`]).
    acked_front: Option<SeqNumber>,
    next_full_ack: FullAckSeqNumber,
    // 1) Sender's Loss List: The sender's loss list is used to store the
    //    sequence numbers of the lost packets fed back by the receiver
    //    through NAK packets or inserted in a timeout event. The numbers
    //    are stored in increasing order.
    lost_list: BTreeSet<SeqNumber>,
    rtt: Rtt,
    rto_queue: KeyedPriorityQueue<SeqNumber, Reverse<(TimeStamp, SeqNumber)>>,
}

#[derive(Debug, Clone)]
struct SendBufferEntry {
    packet: DataPacket,
    // this is transmit count, including the one that may be lost
    // ie, the first time a packet is sent, this is one
    transmit_count: i32,
    /// When this packet was last RETRANSMITTED — `None` until the first
    /// retransmission; the original send does not arm it (libsrt's
    /// m_tsRexmitTime, buffer_snd.cpp:213,527: zero at insertion, stamped
    /// only by the retransmission read). The first NAK for a packet
    /// therefore always passes the efficient-algorithm gate.
    last_retransmit_time: Option<TimeStamp>,
}

type DroppedPackets = (PacketCount, ByteCount);
type PushDataResult = Result<(), DroppedPackets>;

impl SendBuffer {
    pub fn new(settings: &ConnectionSettings) -> Self {
        Self {
            buffer: VecDeque::new(),
            buffer_len_bytes: 0,
            next_send: settings.init_seq_num,
            acked_front: None,
            next_full_ack: FullAckSeqNumber::INITIAL,
            lost_list: BTreeSet::new(),
            flow_window_size: settings.max_flow_size.0 as usize,
            max_buffer_size: settings.send_buffer_size.0 as usize,
            // base window: 125% of TSBPD, floored at 1s. SRTO_SNDDROPDELAY
            // tunes this: `Extra(d)` adds `d` (default 0 → base unchanged);
            // `Never` disables sender drops entirely (None). We keep srt-rs's
            // 1.25x base rather than libsrt's `max(latency + delay, 1s)` form
            // (core.cpp:7012) — the window is a local sender policy, not wire-
            // negotiated, and the additive form keeps the default byte-identical.
            latency_window: {
                use crate::options::SenderDropDelay::*;
                let base = max(
                    settings.send_tsbpd_latency + settings.send_tsbpd_latency / 4,
                    Duration::from_secs(1),
                );
                match settings.snd_drop_delay {
                    Never => None,
                    Extra(extra) => Some(base + extra),
                }
            },
            too_late_packet_drop: settings.too_late_packet_drop,
            intensive_retransmission: settings.intensive_retransmission,
            peer_nak_report: settings.peer_flags.contains(SrtShakeFlags::NAKREPORT),
            rtt: Rtt::default(),
            rto_queue: Default::default(),
        }
    }

    pub fn push_data(&mut self, packet: DataPacket) -> PushDataResult {
        let result = if self.buffer.len() < self.max_buffer_size {
            Ok(())
        // pop_front (the method) also removes the evicted packet's RTO
        // entry: a stale rto_queue head whose packet left the buffer would
        // block all RTO retransmission for the rest of the connection
        } else if let Some(entry) = self.pop_front() {
            self.buffer_len_bytes -= entry.packet.wire_size();

            // remove packet from lost list if we are dropping it
            if self.lost_list.first() == Some(&entry.packet.seq_number) {
                self.pop_lost_list();
            }

            Err((PacketCount(1), ByteCount(entry.packet.wire_size() as u64)))
        } else {
            Ok(())
        };

        self.buffer_len_bytes += packet.wire_size();
        self.buffer.push_back(SendBufferEntry {
            packet,
            transmit_count: 0,
            last_retransmit_time: None,
        });

        result
    }

    pub fn is_flushed(&self) -> bool {
        self.lost_list.is_empty() && self.buffer.is_empty()
    }

    pub fn has_packets_to_send(&self) -> bool {
        self.get(self.next_send).is_some() || !self.lost_list.is_empty()
    }

    pub fn duration(&self) -> Duration {
        match (self.buffer.front(), self.buffer.back()) {
            (Some(f), Some(l)) => Duration::from_micros(
                u64::try_from((l.packet.timestamp - f.packet.timestamp).as_micros()).unwrap_or(0),
            ),
            _ => Duration::from_secs(0),
        }
    }

    pub fn len(&self) -> usize {
        self.buffer.len()
    }

    pub fn len_bytes(&self) -> usize {
        self.buffer_len_bytes
    }

    pub fn update_largest_acked_seq_number(
        &mut self,
        ack_number: SeqNumber,
        full_ack: Option<FullAckSeqNumber>,
        rtt: Option<Rtt>,
    ) -> Result<AckAction, AckError> {
        use AckError::*;
        let first = self.front_packet().ok_or(SendBufferEmpty)?;
        let next = self.next_send;
        if ack_number < first || ack_number > next {
            return Err(InvalidAck {
                ack_number,
                first,
                next,
            });
        }

        self.acked_front = Some(match self.acked_front {
            // ACKs can arrive out of order on a lossy link; the acknowledged
            // point only ever moves forward
            Some(previous) if previous > ack_number => previous,
            _ => ack_number,
        });

        if let Some(rtt) = rtt {
            // untrusted wire input: see Rtt::clamped
            self.rtt = rtt.clamped();
        }

        if let Some(received_full_ack) = full_ack {
            if received_full_ack < self.next_full_ack {
                return Err(InvalidFullAck {
                    received_full_ack,
                    next_full_ack: self.next_full_ack,
                });
            }
            self.next_full_ack = received_full_ack + 1;
        }

        let mut recovered = 0;
        let mut received = 0;
        while self.peek_next_lost(ack_number).is_some() {
            let _ = self.pop_lost_list();
            recovered += 1;
        }

        while self.front_packet().filter(|f| *f < ack_number).is_some() {
            let p = self.pop_front().unwrap();
            self.buffer_len_bytes = self.buffer_len_bytes.saturating_sub(p.packet.wire_size());

            received += 1;
        }

        Ok(AckAction {
            received,
            recovered,
            send_ack2: full_ack,
        })
    }

    pub fn rtt(&self) -> &Rtt {
        &self.rtt
    }

    /// The configured flow control window, in packets (pktFlowWindow)
    pub fn flow_window(&self) -> u64 {
        self.flow_window_size as u64
    }

    /// The number of packets sent but not yet acknowledged (pktFlightSize)
    pub fn flight_size(&self) -> u64 {
        self.front_packet()
            .map(|front| u64::from(self.next_send - front))
            .unwrap_or(0)
    }

    pub fn add_to_loss_list(
        &mut self,
        nak: CompressedLossList,
    ) -> impl Iterator<Item = (Loss, Range<SeqNumber>)> + '_ {
        LossIterator {
            ranges: nak.into_iter_decompressed_ranges(),
            current: None,
            pending: None,
            buffer: self,
        }
    }

    pub fn next_snd_actions(
        &mut self,
        ts_now: TimeStamp,
        packets_to_send: u32,
        should_drain: bool,
    ) -> impl Iterator<Item = SenderAction> + '_ {
        SenderAlgorithmIterator::new(self, ts_now, packets_to_send, should_drain)
    }

    fn send_next_packet(&mut self, ts_now: TimeStamp) -> Option<DataPacket> {
        let packet_to_send = self.send_packet(ts_now, self.next_send)?;
        self.next_send += 1; // increment after send_packet, which can return None
        Some(packet_to_send)
    }

    fn send_next_16n_packet(&mut self, ts_now: TimeStamp) -> Option<DataPacket> {
        if self.next_send % 16 == 0 {
            self.send_next_packet(ts_now)
        } else {
            None
        }
    }

    fn send_next_lost_packet(&mut self, ts_now: TimeStamp) -> Option<DataPacket> {
        while let Some(seq) = self.pop_lost_list() {
            if self.suppress_retransmit(seq, ts_now) {
                // SRTO_RETRANSMITALGO "efficient": the previous retransmission
                // of this packet may still arrive in time, so this NAK is
                // ignored. Like libsrt (packLostData: popLostSeq then
                // checkRexmitRightTime, core.cpp:10036), the sequence stays
                // consumed — the peer's periodic NAK report re-requests it if
                // the in-flight copy was lost too, and the per-packet RTO is
                // the backstop should those reports stop coming.
                continue;
            }
            match self.send_packet(ts_now, seq) {
                Some(packet) => return Some(packet),
                // a loss-list entry can refer to a packet no longer in the
                // buffer (e.g. acknowledged or dropped since the NAK was
                // received); skip it rather than panicking
                None => {
                    log::warn!(
                        "Packet in loss list was not in buffer, skipping; seq={} front_packet={:?} buffer.len={} back_packet={:?}",
                        seq,
                        self.front_packet(),
                        self.buffer.len(),
                        self.buffer.back().map(|b| b.packet.seq_number)
                    );
                }
            }
        }
        None
    }

    /// SRTO_RETRANSMITALGO's efficient-algorithm gate (libsrt
    /// checkRexmitRightTime, core.cpp:10049): ignore a NAK for a packet whose
    /// last RETRANSMISSION is younger than the suppression window — that copy
    /// can still reach the receiver in time. The window is `SRTT − 4·RTTVar`
    /// (deliberately conservative: a noisy RTT estimate shrinks it, clamped at
    /// zero where it becomes inert). The gate requires the peer to send
    /// periodic NAK reports — an ignored NAK must eventually be re-requested —
    /// and never fires before the first retransmission (the original send does
    /// not arm `last_retransmit_time`), so the first NAK always passes.
    ///
    /// The RTO retransmission path deliberately bypasses this gate: the
    /// per-packet RTO is re-armed at every transmission with a period of at
    /// least `SRTT + 4·RTTVar + 2·SYN`, which exceeds the suppression window,
    /// so the gate would always pass by the time an RTO fires — and the RTO is
    /// the safety net for exactly the case where NAK reports stop arriving.
    fn suppress_retransmit(&self, seq: SeqNumber, ts_now: TimeStamp) -> bool {
        if self.intensive_retransmission || !self.peer_nak_report {
            return false;
        }
        let Some(last_retransmit) = self.get(seq).and_then(|e| e.last_retransmit_time) else {
            return false;
        };
        ts_now - last_retransmit <= retransmit_suppression_window(&self.rtt)
    }

    fn send_next_rto_packet(&mut self, ts_now: TimeStamp) -> Option<DataPacket> {
        let next_rto = *self
            .rto_queue
            .peek()
            .filter(|(_, rto)| rto.0 .0 < ts_now)?
            .0;
        self.send_packet(ts_now, next_rto)
    }

    // All packets that are sent go through this function
    // It records transmit count and sets the per entry RTO timer
    fn send_packet(&mut self, ts_now: TimeStamp, seq_number: SeqNumber) -> Option<DataPacket> {
        let index = seq_number - self.front_packet()?;
        let entry = self.buffer.get_mut(index as usize)?;

        // RTT + 4 * RTTVar + 2 * SYN
        let rto_constant = self.rtt.mean() + 4 * self.rtt.variance() + 2 * Timers::SYN;
        let rto = if entry.transmit_count == 0 {
            rto_constant
        } else {
            // RTO = RexmitCount * (RTT + 4 * RTTVar + 2 * SYN) + SYN
            // saturating: a retransmission storm must back off, not overflow
            TimeSpan::from_micros(
                entry
                    .transmit_count
                    .saturating_mul(rto_constant.as_micros())
                    .saturating_add(Timers::SYN.as_micros() as i32),
            )
        };
        let _ = self
            .rto_queue
            .push(seq_number, Reverse((ts_now + rto, seq_number)));

        // clone packet first, then update retransmitted flag
        // this way, only the first will have it as false
        let packet = entry.packet.clone();
        if entry.transmit_count >= 1 {
            // this call is a retransmission: arm the efficient-algorithm gate
            entry.last_retransmit_time = Some(ts_now);
        }
        entry.packet.retransmitted = true;
        entry.transmit_count += 1;

        Some(packet)
    }

    fn drop_too_late_packets(&mut self, ts_now: TimeStamp) -> Option<Range<SeqNumber>> {
        // only a negotiated TLPKTDROP sanctions abandoning late packets;
        // with it off the packets stay buffered for retransmission until
        // acknowledged (libsrt gates its sender drop the same way)
        if !self.too_late_packet_drop {
            return None;
        }
        // SRTO_SNDDROPDELAY = -1: never drop on the sender regardless of TLPKTDROP
        let latency_window = self.latency_window?;
        let front = &self
            .buffer
            .front()
            .filter(|p| ts_now > p.packet.timestamp + latency_window)?
            .packet;

        if std::env::var("DUMP_DROP").is_ok() {
            eprintln!(
                "DROP front seq={:?} msg={:?} ts={:?} ts_now={:?} age={:?} window={:?}",
                front.seq_number,
                front.message_number,
                front.timestamp,
                ts_now,
                ts_now - front.timestamp,
                latency_window,
            );
        }
        let first = front.seq_number;
        let mut last = first;
        let mut message = front.message_number;
        for next in self.buffer.iter() {
            if ts_now > next.packet.timestamp + latency_window {
                message = next.packet.message_number;
                last = next.packet.seq_number;
            } else if next.packet.message_number == message {
                last = next.packet.seq_number;
            } else {
                break;
            }
        }

        let drop_range = first..last + 1;

        let count = last - first + 1;
        let _ = self.buffer.drain(0..count as usize).count();

        // remove any lost packets from loss list
        while let Some(&seq) = self.lost_list.iter().next() {
            if drop_range.contains(&seq) {
                self.lost_list.remove(&seq);
            } else {
                break;
            }
        }

        self.next_send = max(self.next_send, last + 1);
        Some(drop_range)
    }

    fn flush_on_close(&mut self, should_drain: bool) -> Option<DataPacket> {
        if should_drain && self.buffer.len() == 1 {
            // self.next_send = None; TODO: i'm not sure what functionality this was supposed to expose

            let p = self.pop_front().map(|p| p.packet);
            // This needs to be saturating because of the hack in Self::push_data, can be regular subtract otherwise
            self.buffer_len_bytes = self
                .buffer_len_bytes
                .saturating_sub(p.as_ref().unwrap().wire_size());
            p
        } else {
            None
        }
    }

    fn flow_window_exceeded(&self) -> bool {
        self.number_of_unacked_packets() > self.flow_window_size
    }

    fn number_of_unacked_packets(&self) -> usize {
        self.buffer
            .front()
            .map_or(0, |e| self.next_send - e.packet.seq_number) as usize
    }

    fn pop_lost_list(&mut self) -> Option<SeqNumber> {
        let next = self.lost_list.iter().copied().next()?;
        let _ = self.lost_list.remove(&next);
        Some(next)
    }

    // find the first item that has a sequence number less than seq_num in the loss list
    fn peek_next_lost(&self, seq_num: SeqNumber) -> Option<SeqNumber> {
        self.lost_list.range(..seq_num).copied().next()
    }

    fn pop_front(&mut self) -> Option<SendBufferEntry> {
        let entry = self.buffer.pop_front()?;
        let _ = self.rto_queue.remove(&entry.packet.seq_number);
        Some(entry)
    }

    fn get(&self, seq: SeqNumber) -> Option<&SendBufferEntry> {
        self.buffer.get((seq - self.front_packet()?) as usize)
    }

    fn front_packet(&self) -> Option<SeqNumber> {
        self.buffer.front().map(|p| p.packet.seq_number)
    }
}

/// The efficient retransmission algorithm's suppression window: a NAK for a
/// packet retransmitted more recently than this is ignored. libsrt computes
/// `now − (SRTT − 4·RTTVar)` as the cutoff instant (core.cpp:10054); this is
/// the same quantity expressed as a window, clamped at zero — with a noisy
/// RTT estimate (variance ≥ mean/4) the gate is inert rather than wrong.
/// Pure arithmetic over the saturating `TimeSpan` ops.
fn retransmit_suppression_window(rtt: &Rtt) -> TimeSpan {
    max(TimeSpan::ZERO, rtt.mean() - 4 * rtt.variance())
}

#[derive(Debug, Eq, PartialEq)]
pub enum AckError {
    InvalidFullAck {
        received_full_ack: FullAckSeqNumber,
        next_full_ack: FullAckSeqNumber,
    },
    InvalidAck {
        ack_number: SeqNumber,
        first: SeqNumber,
        next: SeqNumber,
    },
    SendBufferEmpty,
}

#[derive(Debug, Eq, PartialEq)]
pub struct AckAction {
    pub received: u64,
    pub recovered: u64,
    pub send_ack2: Option<FullAckSeqNumber>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Loss {
    Added,
    Dropped,
    Ignored,
}

/// Classifies NAK'd sequence ranges against the live send window.
///
/// Classification is per-SEGMENT, not per-sequence: a parse-valid hostile NAK
/// can encode a loop spanning up to 2^30 − 1 sequence numbers in 8 bytes, and
/// walking it one sequence at a time is a remotely triggered CPU DoS (~10^9
/// iterations per 16-byte datagram). Out-of-window spans classify wholesale in
/// O(1) per segment; only the in-window portion — bounded by the buffer's
/// actual occupancy — is handled per sequence (the lost list decides
/// Added/Ignored per packet). The emitted `(Loss, Range)` runs are exactly
/// those the per-sequence walk produced, so DropRequest coalescing and the
/// dd79d23 statistics semantics are unchanged.
pub struct LossIterator<'a, I: Iterator<Item = (SeqNumber, SeqNumber)>> {
    buffer: &'a mut SendBuffer,
    ranges: I,
    /// Inclusive remainder of the NAK range currently being classified.
    current: Option<(SeqNumber, SeqNumber)>,
    /// Coalesced run awaiting either extension or emission.
    pending: Option<(Loss, Range<SeqNumber>)>,
}

/// The pure window-classification core of [`LossIterator`], split out so the
/// classification rules can be exercised (and, on the proofs experiment
/// branch, machine-checked) against a window state alone, without the rest of
/// [`SendBuffer`]. `LossIterator` delegates verbatim; behavior is identical.
struct WindowClassifier<'a> {
    front: Option<SeqNumber>,
    next_send: SeqNumber,
    /// How [`SeqRegion::Abandoned`] classifies: answering with a DropRequest
    /// is only sanctioned when TLPKTDROP was negotiated, otherwise nothing may
    /// be announced as dropped.
    abandoned: Loss,
    /// Everything strictly below this was acknowledged, so a NAK naming it is
    /// answered with nothing at all — the data arrived. libsrt bounds its loss
    /// list to [m_iSndLastDataAck, m_iSndCurrSeqNo] for the same reason, and
    /// emits drop requests only from its too-late machinery.
    acked_front: Option<SeqNumber>,
    lost_list: &'a mut BTreeSet<SeqNumber>,
}

impl WindowClassifier<'_> {
    /// How many sequences from `cur` (inclusive, at most `remaining`) share
    /// `cur`'s classification. The circular comparisons in [`Self::classify`]
    /// can only change value where the modular distance to a pivot crosses
    /// 0 or MAX_DIFF (the antipode, where `Ord` tie-breaks on raw values —
    /// a single-point anomaly, hence the `+ 1` boundaries), so the extent runs
    /// to the nearest such boundary.
    fn wholesale_extent(&self, cur: SeqNumber, remaining: u32) -> u32 {
        let mut extent = remaining;
        let mut bound = |pivot: SeqNumber| {
            for boundary in [
                pivot,
                pivot + SeqNumber::MAX_DIFF,
                pivot + SeqNumber::MAX_DIFF + 1,
            ] {
                let distance = boundary - cur;
                if distance > 0 && distance < extent {
                    extent = distance;
                }
            }
        };
        bound(self.next_send);
        if let Some(front) = self.front {
            bound(front);
        }
        extent
    }

    /// Where a NAK'd sequence sits relative to the sender's state.
    ///
    /// Naming the regions is not decoration. `Acknowledged` and `Abandoned`
    /// both sit *behind the buffer front* and were once handled by one
    /// policy, which is how the sender came to announce DropRequests for data
    /// the receiver had already acknowledged. As a closed set matched
    /// exhaustively, a region cannot be folded into another by omission, and
    /// adding one fails to compile until every caller decides what it means.
    fn region(&self, cur: SeqNumber) -> SeqRegion {
        if cur >= self.next_send {
            return SeqRegion::Unsent;
        }
        match (self.front, self.acked_front) {
            // inside the live window: the lost list decides per packet
            (Some(front), _) if cur >= front => SeqRegion::Live,
            // behind the front and below the acknowledged point: it arrived
            (_, Some(acked)) if cur < acked => SeqRegion::Acknowledged,
            // behind the front, never acknowledged: it left the buffer
            _ => SeqRegion::Abandoned,
        }
    }

    /// One classified segment starting at `cur`: the `Loss` kind and how many
    /// sequences it covers. In-window segments are a single sequence (the
    /// lost list decides Added vs Ignored packet by packet); out-of-window
    /// segments extend to the nearest classification boundary.
    fn classify(&mut self, cur: SeqNumber, remaining: u32) -> (Loss, u32) {
        use Loss::*;
        match self.region(cur) {
            // nothing to retransmit and nothing to announce: either it never
            // left, or it arrived
            SeqRegion::Unsent | SeqRegion::Acknowledged => {
                (Ignored, self.wholesale_extent(cur, remaining))
            }
            SeqRegion::Abandoned => (self.abandoned, self.wholesale_extent(cur, remaining)),
            SeqRegion::Live => {
                // a periodic NAK re-reporting a loss already on the list is
                // not a new loss: only first insertions classify as Added
                // (pktSndLossTotal counts unique packets)
                if self.lost_list.insert(cur) {
                    (Added, 1)
                } else {
                    (Ignored, 1)
                }
            }
        }
    }
}

/// Where a NAK'd sequence sits relative to the sender's state — see
/// [`WindowClassifier::region`] for why these are named rather than implied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SeqRegion {
    /// Acknowledged: the data arrived.
    Acknowledged,
    /// Left the buffer unacknowledged — abandoned by the too-late drop, or
    /// lost to an app-level buffer overrun. The peer may need told.
    Abandoned,
    /// Inside the live send window.
    Live,
    /// Not sent yet.
    Unsent,
}

impl<'a, I> LossIterator<'a, I>
where
    I: Iterator<Item = (SeqNumber, SeqNumber)>,
{
    fn classify(&mut self, cur: SeqNumber, remaining: u32) -> (Loss, u32) {
        use Loss::*;
        WindowClassifier {
            front: self.buffer.front_packet(),
            next_send: self.buffer.next_send,
            abandoned: if self.buffer.too_late_packet_drop {
                Dropped
            } else {
                Ignored
            },
            acked_front: self.buffer.acked_front,
            lost_list: &mut self.buffer.lost_list,
        }
        .classify(cur, remaining)
    }
}

impl<'a, I> Iterator for LossIterator<'a, I>
where
    I: Iterator<Item = (SeqNumber, SeqNumber)>,
{
    type Item = (Loss, Range<SeqNumber>);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let (cur, end) = match self.current.take().or_else(|| self.ranges.next()) {
                Some(range) => range,
                // input exhausted: flush the last coalesced run
                None => return self.pending.take(),
            };

            let remaining = (end - cur) + 1;
            let (loss, extent) = self.classify(cur, remaining);
            debug_assert!(extent >= 1 && extent <= remaining);
            if extent < remaining {
                self.current = Some((cur + extent, end));
            }

            let segment = cur..(cur + extent);
            match &mut self.pending {
                // contiguous same-kind segments coalesce, exactly as the
                // per-sequence walk coalesced them (including across the
                // boundaries of adjacent compressed ranges)
                Some((kind, run)) if *kind == loss && run.end == segment.start => {
                    run.end = segment.end;
                }
                None => self.pending = Some((loss, segment)),
                Some(_) => return self.pending.replace((loss, segment)),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SenderAction {
    Send(DataPacket),
    // Retransmission from RTO
    RetransmitRto(DataPacket),
    // Retransmission from NAK
    RetransmitNak(DataPacket),
    // The close-drain re-emission of the last unacknowledged packet (it was
    // already sent once, so it goes out with the retransmitted flag set and
    // counts as a retransmission, not another unique send)
    RetransmitFlush(DataPacket),
    Drop(Range<SeqNumber>),
    WaitForInput,
    // sender flow window exceeded"
    WaitForAck {
        window_size: u32,
        unacked_packets: u32,
    },
}

pub struct SenderAlgorithmIterator<'a> {
    buffer: &'a mut SendBuffer,
    ts_now: TimeStamp,
    should_drain: bool,
    packets_to_send: u32,
    attempt_16n_packet: bool,
}

impl<'a> SenderAlgorithmIterator<'a> {
    pub fn new(
        buffer: &'a mut SendBuffer,
        ts_now: TimeStamp,
        packets_to_send: u32,
        should_drain: bool,
    ) -> Self {
        Self {
            buffer,
            ts_now,
            should_drain,
            packets_to_send,
            attempt_16n_packet: false,
        }
    }

    fn send(&mut self, p: DataPacket) -> Option<SenderAction> {
        self.packets_to_send = self.packets_to_send.saturating_sub(1);
        Some(SenderAction::Send(p))
    }

    fn retransmit_nak(&mut self, p: DataPacket) -> Option<SenderAction> {
        self.packets_to_send = self.packets_to_send.saturating_sub(1);
        Some(SenderAction::RetransmitNak(p))
    }

    fn retransmit_rto(&mut self, p: DataPacket) -> Option<SenderAction> {
        self.packets_to_send = self.packets_to_send.saturating_sub(1);
        Some(SenderAction::RetransmitRto(p))
    }

    fn retransmit_flush(&mut self, p: DataPacket) -> Option<SenderAction> {
        self.packets_to_send = self.packets_to_send.saturating_sub(1);
        Some(SenderAction::RetransmitFlush(p))
    }

    fn wait_for_input(&mut self) -> Option<SenderAction> {
        self.packets_to_send = 0;
        Some(SenderAction::WaitForInput)
    }

    fn wait_for_ack(&mut self) -> Option<SenderAction> {
        self.packets_to_send = 0;
        Some(SenderAction::WaitForAck {
            window_size: 10_000,
            unacked_packets: self.buffer.number_of_unacked_packets() as u32,
        })
    }

    fn drop(&self, range: Range<SeqNumber>) -> Option<SenderAction> {
        Some(SenderAction::Drop(range))
    }
}

impl<'a> Iterator for SenderAlgorithmIterator<'a> {
    type Item = SenderAction;

    fn next(&mut self) -> Option<Self::Item> {
        if self.attempt_16n_packet {
            self.attempt_16n_packet = false;
            if let Some(p) = self.buffer.send_next_16n_packet(self.ts_now) {
                return self.send(p);
            }
        }

        // respect congestion control
        if self.packets_to_send == 0 {
            return None;
        }

        // NOTE: 2) before 1) so we drop loss list packets if they are too late
        //
        //   2) In messaging mode, if the packets have been in the loss list for a
        //      time more than the application specified TTL, send a message drop
        //      request and remove all related packets from the loss list. Go to
        //      1).
        if let Some(range) = self.buffer.drop_too_late_packets(self.ts_now) {
            self.drop(range)
        }
        //   1) If the sender's loss list is not empty, retransmit the first
        //      packet in the list and remove it from the list. Go to 5).
        //
        // NOTE: the reference implementation doesn't jump to 5), so we don't either
        else if let Some(p) = self.buffer.send_next_lost_packet(self.ts_now) {
            self.retransmit_nak(p)
        } else if let Some(p) = self.buffer.send_next_rto_packet(self.ts_now) {
            self.retransmit_rto(p)
        }
        //   4)
        //        a. If the number of unacknowledged packets exceeds the
        //           flow/congestion window size, wait until an ACK comes. Go to
        //           1).
        // TODO: account for looping here <--- WAT?
        else if self.buffer.flow_window_exceeded() {
            self.wait_for_ack()
        } else if let Some(p) = self.buffer.send_next_packet(self.ts_now) {
            //        b. Pack a new data packet and send it out.
            //   5) If the sequence number of the current packet is 16n, where n is an
            //      integer, go to 2).
            //
            //      NOTE: to get the closest timing, we ignore congestion control
            //      and send the 16th packet immediately, instead of proceeding to step 2
            self.attempt_16n_packet = true;

            self.send(p)
        } else if let Some(p) = self.buffer.flush_on_close(self.should_drain) {
            // already transmitted once: a retransmission on the wire
            self.retransmit_flush(p)
        } else {
            // NOTE: we wait the same amount regardless if we are waiting for packets or data
            //
            //   3) Wait until there is application data to be sent.
            //
            //   6) Wait (SND - t) time, where SND is the inter-packet interval
            //      updated by congestion control and t is the total time used by step
            //      1 to step 5. Go to 1).

            // NOTE: because this sender algorithm iterator code only runs when SND is triggered,
            // exiting the SND event handler will satisfy 6), though we'll update SND as well to
            // ensure congestion control is respected.
            self.wait_for_input()
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    use std::time::{Duration, Instant};

    use assert_matches::assert_matches;
    use bytes::Bytes;

    use crate::options::{PacketCount, PacketSize, SenderDropDelay};

    const MILLIS: Duration = Duration::from_millis(1);
    const TSBPD: Duration = Duration::from_secs(2);

    fn new_settings() -> ConnectionSettings {
        ConnectionSettings {
            remote: ([127, 0, 0, 1], 2223).into(),
            remote_sockid: SocketId(2),
            local_sockid: SocketId(2),
            socket_start_time: Instant::now(),
            rtt: Duration::default(),
            init_seq_num: SeqNumber::new_truncate(0),
            max_packet_size: PacketSize(1316),
            max_flow_size: PacketCount(8192),
            send_tsbpd_latency: TSBPD,
            recv_tsbpd_latency: TSBPD,
            cipher: None,
            stream_id: None,
            bandwidth: Default::default(),
            recv_buffer_size: PacketCount(8196),
            send_buffer_size: PacketCount(8196),
            statistics_interval: Duration::from_secs(10),
            peer_idle_timeout: Duration::from_secs(5),
            too_late_packet_drop: true,
            nak_report: true,
            snd_drop_delay: SenderDropDelay::default(),
            intensive_retransmission: false,
            peer_flags: SrtShakeFlags::SUPPORTED,
        }
    }

    fn test_data_packet(n: u32, retransmitted: bool) -> DataPacket {
        DataPacket {
            seq_number: SeqNumber(n),
            message_loc: PacketLocation::ONLY,
            in_order_delivery: false,
            encryption: DataEncryption::None,
            message_number: MsgNumber(n / 2),
            timestamp: TimeStamp::MIN + n * MILLIS,
            dest_sockid: SocketId(2),
            payload: Bytes::new(),
            retransmitted,
        }
    }

    fn send_data_packet(n: u32) -> SenderAction {
        SenderAction::Send(test_data_packet(n, false))
    }

    fn nak_retransmit_packet(n: u32) -> SenderAction {
        SenderAction::RetransmitNak(test_data_packet(n, true))
    }

    fn data_packet_at(seq: SeqNumber) -> DataPacket {
        DataPacket {
            seq_number: seq,
            ..test_data_packet(0, false)
        }
    }

    /// Build a buffer with the live window [init, init + sent).
    fn buffer_with_window(init: SeqNumber, sent: u32) -> SendBuffer {
        let settings = ConnectionSettings {
            init_seq_num: init,
            ..new_settings()
        };
        let mut buffer = SendBuffer::new(&settings);
        for n in 0..sent {
            let _ = buffer.push_data(data_packet_at(init + n));
        }
        let _ = buffer.next_snd_actions(TimeStamp::MIN, sent, false).count();
        buffer
    }

    #[test]
    fn hostile_nak_spans_classify_wholesale() {
        // One 16-byte parse-valid NAK can carry a loop range spanning up to
        // 2^30 − 1 sequence numbers. Classification must be per-RANGE-segment,
        // not per-sequence: walking ~10^9 iterations from a single datagram is
        // a remotely triggered CPU DoS. The wall-clock bound is a canary with
        // ~5 orders of magnitude of headroom (segment-wise: microseconds;
        // per-seq: tens of seconds) — the exact-output asserts below carry the
        // correctness burden.
        use Loss::*;
        let max_diff = SeqNumber::MAX_DIFF; // 2^30

        // window [0, 8), front = Some(0)
        let mut buffer = buffer_with_window(SeqNumber(0), 8);

        let start = Instant::now();

        // ahead-of-window giant range [8, MAX_DIFF + 7]: the first chunk is
        // circularly "ahead" of next_send (Ignored); past the antipode of
        // next_send (8 + MAX_DIFF, tie-break included) it reads as behind the
        // front (Dropped, since TLPKTDROP is on)
        let hostile =
            CompressedLossList::try_from_range(SeqNumber(8)..SeqNumber(max_diff + 8)).unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(hostile).collect();
        assert_eq!(
            results,
            vec![(Ignored, SeqNumber(8)..SeqNumber(max_diff + 8))],
            "a giant ahead-of-window range must coalesce to one Ignored run"
        );

        // behind-the-front giant range [MAX_DIFF + 9, 2^31 - 1]: entirely
        // "behind" front = 0, must coalesce to a single Dropped run (which is
        // what drives the single DropRequest upstream)
        let hostile = CompressedLossList::try_from_range(
            SeqNumber(max_diff + 9)..SeqNumber(SeqNumber::MAX - 1),
        )
        .unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(hostile).collect();
        assert_eq!(
            results,
            vec![(
                Dropped,
                SeqNumber(max_diff + 9)..SeqNumber(SeqNumber::MAX - 1)
            )],
            "a giant behind-the-front range must coalesce to one Dropped run"
        );

        // a giant range straddling the antipode of next_send: Ignored flips to
        // Dropped exactly after 8 + MAX_DIFF (the tie-break point included)
        let mut buffer = buffer_with_window(SeqNumber(0), 8);
        let hostile =
            CompressedLossList::try_from_range(SeqNumber(max_diff)..SeqNumber(max_diff + 2000))
                .unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(hostile).collect();
        assert_eq!(
            results,
            vec![
                (Ignored, SeqNumber(max_diff)..SeqNumber(max_diff + 9)),
                (Dropped, SeqNumber(max_diff + 9)..SeqNumber(max_diff + 2000)),
            ],
            "classification must flip exactly at the next_send antipode"
        );

        assert!(
            start.elapsed() < Duration::from_secs(2),
            "hostile NAK spans took {:?}: the per-sequence walk is back",
            start.elapsed()
        );
        assert!(
            !buffer.has_packets_to_send(),
            "no out-of-window sequence may enter the lost list"
        );
    }

    #[test]
    fn nak_straddling_window_matches_per_seq_classification() {
        // clipping must not change classification for ranges overlapping the
        // live window; expectations hand-computed from the per-seq rules
        use Loss::*;

        // window [5, 9): push 0..9, send all, ack through 5
        let mut buffer = buffer_with_window(SeqNumber(0), 9);
        buffer
            .update_largest_acked_seq_number(SeqNumber(5), None, None)
            .unwrap();

        let nak = CompressedLossList::try_from_range(SeqNumber(2)..SeqNumber(13)).unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(nak).collect();
        assert_eq!(
            results,
            vec![
                // 2..5 was acknowledged (ack through 5), so it is ignored, not
                // announced as dropped — see
                // `nak_for_acknowledged_data_is_ignored_not_dropped`
                (Ignored, SeqNumber(2)..SeqNumber(5)),
                (Added, SeqNumber(5)..SeqNumber(9)),
                (Ignored, SeqNumber(9)..SeqNumber(13)),
            ]
        );

        // re-reporting the same range: the window portion is already on the
        // lost list, so it degrades to Ignored and coalesces with the tail
        let nak = CompressedLossList::try_from_range(SeqNumber(2)..SeqNumber(13)).unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(nak).collect();
        assert_eq!(
            results,
            vec![
                // acknowledged, so Ignored — and now it coalesces with the
                // already-on-the-loss-list tail into one run
                (Ignored, SeqNumber(2)..SeqNumber(13)),
            ]
        );

        // singleton NAKs must classify identically to the batched range
        let mut buffer = buffer_with_window(SeqNumber(0), 9);
        buffer
            .update_largest_acked_seq_number(SeqNumber(5), None, None)
            .unwrap();
        let mut singleton_results = Vec::new();
        for s in 2..13 {
            let nak = CompressedLossList::try_from_range(SeqNumber(s)..SeqNumber(s + 1)).unwrap();
            singleton_results.extend(buffer.add_to_loss_list(nak));
        }
        let flat: Vec<(Loss, SeqNumber)> = singleton_results
            .iter()
            .map(|(loss, range)| (*loss, range.start))
            .collect();
        let expected: Vec<(Loss, SeqNumber)> = (2..13)
            .map(|s| {
                let seq = SeqNumber(s);
                let loss = if s < 5 {
                    // acknowledged: ignored, not dropped
                    Ignored
                } else if s < 9 {
                    Added
                } else {
                    Ignored
                };
                (loss, seq)
            })
            .collect();
        assert_eq!(flat, expected);
    }

    #[test]
    fn nak_ranges_near_sequence_wrap() {
        // the live window straddles the 2^31 sequence wrap; segment boundary
        // math must use circular comparisons and modular distances throughout
        use Loss::*;
        let max = SeqNumber::MAX; // 2^31, exclusive bound
        let max_diff = SeqNumber::MAX_DIFF; // 2^30

        // window [2^31 - 4, 4): wraps through zero
        let init = SeqNumber(max - 4);
        let mut buffer = buffer_with_window(init, 8);

        // in-window range crossing the raw wrap point
        let nak = CompressedLossList::try_from_range(SeqNumber(max - 2)..SeqNumber(2)).unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(nak).collect();
        assert_eq!(
            results,
            vec![(Added, SeqNumber(max - 2)..SeqNumber(2))],
            "an in-window range crossing the wrap must be Added whole"
        );

        // behind the front, near the wrap
        let nak =
            CompressedLossList::try_from_range(SeqNumber(max - 10)..SeqNumber(max - 5)).unwrap();
        let results: Vec<_> = buffer.add_to_loss_list(nak).collect();
        assert_eq!(
            results,
            vec![(Dropped, SeqNumber(max - 10)..SeqNumber(max - 5))]
        );

        // a giant range straddling the antipode of next_send = 4: Ignored
        // through the tie-break point 4 + MAX_DIFF, Dropped after it
        let nak = CompressedLossList::try_from_range(SeqNumber(max_diff + 3)..SeqNumber(max - 10))
            .unwrap();
        let start = Instant::now();
        let results: Vec<_> = buffer.add_to_loss_list(nak).collect();
        assert_eq!(
            results,
            vec![
                (Ignored, SeqNumber(max_diff + 3)..SeqNumber(max_diff + 5)),
                (Dropped, SeqNumber(max_diff + 5)..SeqNumber(max - 10)),
            ]
        );
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "wrap-window hostile NAK took {:?}: the per-sequence walk is back",
            start.elapsed()
        );
    }

    #[test]
    fn capacity_eviction_does_not_wedge_rto() {
        // push_data's capacity eviction must clean up the evicted packet's
        // RTO entry: a stale rto_queue head whose packet left the buffer
        // short-circuits send_next_rto_packet forever, silently disabling
        // ALL RTO retransmission for the rest of the connection
        let mut settings = new_settings();
        settings.send_buffer_size = PacketCount(2);
        let mut buffer = SendBuffer::new(&settings);
        let _ = buffer.push_data(test_data_packet(0, false));
        let _ = buffer.push_data(test_data_packet(1, false));
        // transmit both so each has an RTO entry
        let _ = buffer.next_snd_actions(TimeStamp::MIN, 2, false).count();
        // overflow: evicts packet 0, whose RTO entry must go with it
        assert!(buffer.push_data(test_data_packet(2, false)).is_err());

        // later (within the too-late drop window), RTO retransmission of the
        // surviving packet 1 must fire
        let late = TimeStamp::MIN + Duration::from_secs(2);
        let actions = buffer.next_snd_actions(late, 1, false).collect::<Vec<_>>();
        assert!(
            actions.iter().any(
                |a| matches!(a, SenderAction::RetransmitRto(p) if p.seq_number == SeqNumber(1))
            ),
            "RTO retransmission wedged on the evicted packet's stale entry: {actions:?}"
        );
    }

    #[test]
    fn nak_for_acknowledged_data_is_ignored_not_dropped() {
        // A NAK behind the buffer front can mean two different things, and the
        // sender must not conflate them: data that was ACKNOWLEDGED (it
        // arrived — there is nothing to drop and nothing to retransmit) versus
        // data that left the buffer unacknowledged. libsrt ignores the former
        // outright: CSndLossList::insert bounds inserts to
        // [m_iSndLastDataAck, m_iSndCurrSeqNo], and drop requests come only
        // from its too-late machinery, never from NAK handling. srt-rs
        // answered an acknowledged sequence with a DropRequest whenever
        // TLPKTDROP was negotiated, telling the receiver to abandon packets it
        // had already delivered — visible in simulation as DropRequests
        // covering sends barely 40ms old.
        let mut settings = new_settings();
        settings.too_late_packet_drop = true;
        let mut buffer = SendBuffer::new(&settings);
        for n in 0..4 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }
        let _ = buffer.next_snd_actions(TimeStamp::MIN, 4, false).count();
        buffer
            .update_largest_acked_seq_number(SeqNumber(2), None, None)
            .unwrap();

        // 0 and 1 are acknowledged; a duplicated or stale NAK naming them must
        // not be announced as dropped even with TLPKTDROP on
        for (loss, range) in buffer.add_to_loss_list([SeqNumber(0), SeqNumber(1)].iter().collect())
        {
            assert_eq!(
                loss,
                Loss::Ignored,
                "a NAK for acknowledged data must be ignored, not dropped: {range:?}"
            );
        }
    }

    #[test]
    fn stale_nak_without_tlpktdrop_is_ignored() {
        // a NAK behind the buffer front refers to data that was already
        // acknowledged (or lost to an app-level buffer overrun). With
        // TLPKTDROP negotiated off, the sender must not answer it with a
        // DropRequest — nothing was sanctioned to drop
        let mut settings = new_settings();
        settings.too_late_packet_drop = false;
        let mut buffer = SendBuffer::new(&settings);
        for n in 0..4 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }
        let _ = buffer.next_snd_actions(TimeStamp::MIN, 4, false).count();
        buffer
            .update_largest_acked_seq_number(SeqNumber(2), None, None)
            .unwrap();

        for (loss, range) in buffer.add_to_loss_list([SeqNumber(0), SeqNumber(1)].iter().collect())
        {
            assert_eq!(
                loss,
                Loss::Ignored,
                "stale NAK must not produce a drop with TLPKTDROP off: {range:?}"
            );
        }
    }

    #[test]
    fn no_sender_drops_when_tlpktdrop_negotiated_off() {
        // D1, sender half: with TLPKTDROP negotiated off the sender must keep
        // packets available for retransmission past the drop window instead
        // of abandoning them with a DropRequest
        let mut settings = new_settings();
        settings.too_late_packet_drop = false;
        let mut buffer = SendBuffer::new(&settings);
        let _ = buffer.push_data(test_data_packet(0, false));
        // emit it once so it is in flight
        let _ = buffer.next_snd_actions(TimeStamp::MIN, 1, false).count();

        // far past the drop window (max(1.25 × TSBPD, 1s))
        let late = TimeStamp::MIN + TSBPD * 10;
        let actions = buffer.next_snd_actions(late, 1, false).collect::<Vec<_>>();
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, SenderAction::Drop(_))),
            "sender dropped despite TLPKTDROP off: {actions:?}"
        );
        // the packet is still buffered for retransmission
        assert_eq!(buffer.front_packet(), Some(SeqNumber(0)));
    }

    #[test]
    fn hostile_nak_outside_window_is_never_added() {
        // SeqNumber's modular Ord is only a lawful total order for values
        // spanning less than half the sequence space; the lost list is a
        // BTreeSet keyed on it. A corrupted or hostile NAK carrying far-away
        // sequence numbers must therefore never be inserted — only entries
        // inside the live send window [front, next_send) may be Added
        use Loss::*;
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());
        for n in 0..4 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }
        let _ = buffer.next_snd_actions(start, 4, false).count();

        let garbage = [
            SeqNumber(1 << 29),
            SeqNumber(1 << 30),
            SeqNumber((1 << 31) - 1),
        ];
        for (loss, range) in buffer.add_to_loss_list(garbage.iter().collect()) {
            assert_ne!(loss, Added, "{range:?} must not enter the lost list");
        }
        assert!(
            !buffer.has_packets_to_send(),
            "garbage NAK entries were inserted into the lost list"
        );
    }

    #[test]
    fn hostile_ack_rtt_is_clamped() {
        // RTT mean/variance in an ACK are untrusted wire input: a corrupted or
        // hostile ACK carrying huge values must not poison RTO arithmetic
        // (4 * variance overflows i32 microseconds)
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());
        let _ = buffer.push_data(test_data_packet(0, false));
        assert_eq!(
            buffer.next_snd_actions(start, 1, false).collect::<Vec<_>>(),
            vec![SenderAction::Send(test_data_packet(0, false))]
        );

        buffer
            .update_largest_acked_seq_number(
                SeqNumber(1),
                None,
                Some(Rtt::new(TimeSpan::MAX, TimeSpan::MAX)),
            )
            .unwrap();

        let _ = buffer.push_data(test_data_packet(1, false));
        assert!(buffer.send_packet(start, SeqNumber(1)).is_some());
        assert!(buffer.send_packet(start, SeqNumber(1)).is_some());
    }

    #[test]
    fn rto_saturates_after_many_retransmissions() {
        // a retransmission storm (e.g. wire-corrupted NAKs re-requesting the
        // same packet) must not overflow the linear RTO backoff into a panic
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());
        let _ = buffer.push_data(test_data_packet(0, false));
        for _ in 0..150_000 {
            assert!(buffer.send_packet(start, SeqNumber(0)).is_some());
        }
    }

    #[test]
    fn send_packets() {
        use SenderAction::*;
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());
        for n in 0..=16u32 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        for n in 0..=16 {
            let actions = buffer.next_snd_actions(start, 1, false).collect::<Vec<_>>();
            match n {
                0..=14 => assert_eq!(actions, vec![send_data_packet(n)], "n={n}"),
                // even if only 1 packet is requested, it should send the 16th packet immediately anyway
                15 => assert_eq!(actions, vec![send_data_packet(n), send_data_packet(n + 1)]),
                _ => assert_eq!(actions, vec![WaitForInput]),
            };
        }

        assert!(!buffer.has_packets_to_send());
        assert!(!buffer.is_flushed());
    }

    #[test]
    fn nak_retransmit() {
        use SenderAction::*;
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());

        for n in 0..=13 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        let actions = buffer
            .next_snd_actions(start, 14, false)
            .filter(|a| !matches!(a, &Send(_)))
            .collect::<Vec<_>>();
        assert_eq!(actions, vec![]);
        assert!(!buffer.has_packets_to_send());

        // simulate NAKs with overlapping nad out of order sequence numbers
        let _ = buffer
            .add_to_loss_list([SeqNumber(11), SeqNumber(13)].iter().collect())
            .count();
        let _ = buffer
            .add_to_loss_list([SeqNumber(7), SeqNumber(12)].iter().collect())
            .count();
        assert!(buffer.has_packets_to_send());

        // retransmit lost packets
        // prioritize the oldest packets: retransmit in order of ascending sequence number
        let actions = buffer.next_snd_actions(start, 2, false).collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![nak_retransmit_packet(7), nak_retransmit_packet(11),]
        );
        assert!(buffer.has_packets_to_send());

        // when there are no packets left to retransmit, wait for more data
        let actions = buffer.next_snd_actions(start, 3, false).collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![
                nak_retransmit_packet(12),
                nak_retransmit_packet(13),
                WaitForInput,
            ]
        );
        assert!(!buffer.has_packets_to_send());
    }

    #[test]
    fn rto_retransmit() {
        use SenderAction::*;
        let start = TimeStamp::MAX;
        let mut buffer = SendBuffer::new(&new_settings());

        for n in 0..=2 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        assert_eq!(buffer.next_snd_actions(start, 3, false).count(), 3);

        assert_eq!(
            buffer.next_snd_actions(start, 3, false).collect::<Vec<_>>(),
            vec![WaitForInput]
        );

        let now = start + TimeSpan::from_millis(1_000);

        let actions = buffer.next_snd_actions(now, 3, false).collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![
                RetransmitRto(test_data_packet(0, true)),
                RetransmitRto(test_data_packet(1, true)),
                RetransmitRto(test_data_packet(2, true)),
            ]
        );
    }

    #[test]
    fn ack() {
        use AckError::*;
        let now = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());

        for n in 0..=5 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        let _ = buffer.next_snd_actions(now, 5, false).count();
        assert_eq!(
            buffer.update_largest_acked_seq_number(SeqNumber(2), None, None),
            Ok(AckAction {
                received: 2,
                recovered: 0,
                send_ack2: None,
            })
        );
        let full_ack = FullAckSeqNumber::new(1);
        assert_eq!(
            buffer.update_largest_acked_seq_number(SeqNumber(4), full_ack, None),
            Ok(AckAction {
                received: 2,
                recovered: 0,
                send_ack2: full_ack,
            })
        );

        // ACK with from a Full ACK from the past should be ignored
        assert_eq!(
            buffer.update_largest_acked_seq_number(SeqNumber(5), full_ack, None),
            Err(InvalidFullAck {
                received_full_ack: full_ack.unwrap(),
                next_full_ack: full_ack.unwrap() + 1
            })
        );

        // ACK for packets from the past should be ignored
        assert_eq!(
            buffer.update_largest_acked_seq_number(SeqNumber(1), None, None),
            Err(InvalidAck {
                ack_number: SeqNumber(1),
                first: SeqNumber(4),
                next: SeqNumber(5)
            })
        );

        // ACK for unsent packets should be ignored
        assert_eq!(
            buffer.update_largest_acked_seq_number(SeqNumber(6), None, None),
            Err(InvalidAck {
                ack_number: SeqNumber(6),
                first: SeqNumber(4),
                next: SeqNumber(5)
            })
        );
    }

    #[test]
    fn nak() {
        use Loss::*;
        let now = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());

        for n in 0..=2 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        let _ = buffer.next_snd_actions(now, 3, false).count();
        assert!(!buffer.has_packets_to_send());

        let _ = buffer.update_largest_acked_seq_number(SeqNumber(1), None, None);

        let loss = buffer
            .add_to_loss_list(
                [SeqNumber(0), SeqNumber(1), SeqNumber(2), SeqNumber(3)]
                    .iter()
                    .collect(),
            )
            .collect::<Vec<_>>();
        assert_eq!(
            loss,
            vec![
                // seq 0 was acknowledged by the ACK above, so the NAK naming it
                // is ignored rather than announced as dropped — this assertion
                // read `Dropped` while the sender conflated "acknowledged" with
                // "abandoned" (libsrt bounds its loss list below by
                // m_iSndLastDataAck and never drops from NAK handling)
                (Ignored, SeqNumber(0)..SeqNumber(1)),
                (Added, SeqNumber(1)..SeqNumber(3)),
                (Ignored, SeqNumber(3)..SeqNumber(4)),
            ]
        );
        assert!(buffer.has_packets_to_send());

        // handle duplicate NAKs gracefully: a re-report of packets already
        // on the loss list classifies as Ignored so it is not counted again
        let loss = buffer
            .add_to_loss_list([SeqNumber(1), SeqNumber(2)].iter().collect())
            .collect::<Vec<_>>();
        assert_eq!(loss, vec![(Ignored, SeqNumber(1)..SeqNumber(3)),]);
    }

    #[test]
    fn nak_then_ack() {
        let now = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());

        for n in 0..=2 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        let _ = buffer.next_snd_actions(now, 3, false).count();
        let _ = buffer
            .add_to_loss_list([SeqNumber(1)].iter().collect())
            .count();

        // three packets received, one of them was lost but recovered
        assert_eq!(
            buffer.update_largest_acked_seq_number(SeqNumber(3), None, None),
            Ok(AckAction {
                received: 3,
                recovered: 1,
                send_ack2: None
            })
        );
        assert!(!buffer.has_packets_to_send());
    }

    #[test]
    fn drop_too_late_packets() {
        use Loss::*;
        use SenderAction::*;
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());
        for n in 0..=4 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        // drop queued packets when they are too late
        // send the reset or leave them queued
        let ts_now = start + TSBPD + TSBPD / 4 + 2 * MILLIS;
        let actions = buffer
            .next_snd_actions(ts_now, 1, false)
            .collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![Drop(SeqNumber(0)..SeqNumber(2)), send_data_packet(2)]
        );
        assert!(buffer.has_packets_to_send());

        // drop sent packets too
        let ts_now = ts_now + 2 * MILLIS;
        let actions = buffer
            .next_snd_actions(ts_now, 1, false)
            .collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![Drop(SeqNumber(2)..SeqNumber(4)), send_data_packet(4)]
        );
        assert!(!buffer.has_packets_to_send());

        // drop lost packets too
        assert_eq!(
            buffer
                .add_to_loss_list([SeqNumber(4)].iter().collect())
                .collect::<Vec<_>>(),
            vec![(Added, SeqNumber(4)..SeqNumber(5))]
        );
        assert!(buffer.has_packets_to_send());
        let ts_now = ts_now + 4 * MILLIS;
        let actions = buffer
            .next_snd_actions(ts_now, 1, false)
            .collect::<Vec<_>>();
        assert_eq!(
            actions,
            vec![Drop(SeqNumber(4)..SeqNumber(5)), WaitForInput]
        );
        assert!(!buffer.has_packets_to_send());
        assert!(buffer.lost_list.is_empty());
    }

    fn settings_with_retransmit(intensive: bool, peer_nak_report: bool) -> ConnectionSettings {
        let mut peer_flags = SrtShakeFlags::SUPPORTED;
        if peer_nak_report {
            peer_flags |= SrtShakeFlags::NAKREPORT;
        }
        ConnectionSettings {
            intensive_retransmission: intensive,
            peer_flags,
            ..new_settings()
        }
    }

    /// Sends packets 0..=2 at `start`, sets a 100ms/5ms RTT estimate (gate
    /// window = 100 − 4×5 = 80ms), and returns the buffer.
    fn sent_buffer_with_rtt(settings: &ConnectionSettings) -> SendBuffer {
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(settings);
        for n in 0..=2 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }
        let sent = buffer.next_snd_actions(start, 3, false).count();
        assert_eq!(sent, 3);
        buffer
            .update_largest_acked_seq_number(
                SeqNumber(0),
                None,
                Some(Rtt::new(
                    TimeSpan::from_millis(100),
                    TimeSpan::from_millis(5),
                )),
            )
            .unwrap();
        buffer
    }

    fn nak_one(buffer: &mut SendBuffer, n: u32) {
        let _ = buffer
            .add_to_loss_list([SeqNumber(n)].iter().collect())
            .count();
    }

    /// SRTO_RETRANSMITALGO = efficient (the default): a NAK re-report for a
    /// packet whose previous retransmission is younger than SRTT − 4·RTTVar is
    /// ignored — that copy may still arrive, and the peer's periodic NAK
    /// report will re-request the packet if it was truly lost (libsrt
    /// checkRexmitRightTime, core.cpp:10049).
    #[test]
    fn efficient_suppresses_rexmit_within_rtt_window() {
        use SenderAction::*;
        let start = TimeStamp::MIN;
        let mut buffer = sent_buffer_with_rtt(&settings_with_retransmit(false, true));

        // the first NAK always retransmits, even immediately after the
        // ORIGINAL send: the original transmission does not arm the gate
        nak_one(&mut buffer, 1);
        let t1 = start + TimeSpan::from_millis(1);
        let actions = buffer.next_snd_actions(t1, 1, false).collect::<Vec<_>>();
        assert_eq!(actions, vec![nak_retransmit_packet(1)]);

        // a re-report 10ms after that retransmission (window: 80ms) is
        // suppressed: the sequence is consumed from the loss list and nothing
        // is sent
        nak_one(&mut buffer, 1);
        let t2 = t1 + TimeSpan::from_millis(10);
        let actions = buffer.next_snd_actions(t2, 1, false).collect::<Vec<_>>();
        assert_eq!(actions, vec![WaitForInput]);
        assert!(!buffer.has_packets_to_send());

        // a re-report beyond the window retransmits again
        nak_one(&mut buffer, 1);
        let t3 = t1 + TimeSpan::from_millis(200);
        let actions = buffer.next_snd_actions(t3, 1, false).collect::<Vec<_>>();
        assert_eq!(actions, vec![nak_retransmit_packet(1)]);
    }

    /// SRTO_RETRANSMITALGO = aggressive: every NAK retransmits, however
    /// recent the previous retransmission (today's behavior, pinned).
    #[test]
    fn aggressive_rexmits_every_nak() {
        let start = TimeStamp::MIN;
        let mut buffer = sent_buffer_with_rtt(&settings_with_retransmit(true, true));

        for millis in [1, 2, 3] {
            nak_one(&mut buffer, 1);
            let t = start + TimeSpan::from_millis(millis);
            let actions = buffer.next_snd_actions(t, 1, false).collect::<Vec<_>>();
            assert_eq!(actions, vec![nak_retransmit_packet(1)], "at +{millis}ms");
        }
    }

    /// Without the peer's periodic-NAK-report capability, a suppressed NAK
    /// would never be re-requested, so the efficient algorithm must stand
    /// down (libsrt's m_bPeerNakReport gate).
    #[test]
    fn no_peer_nak_report_disables_suppression() {
        let start = TimeStamp::MIN;
        let mut buffer = sent_buffer_with_rtt(&settings_with_retransmit(false, false));

        for millis in [1, 2] {
            nak_one(&mut buffer, 1);
            let t = start + TimeSpan::from_millis(millis);
            let actions = buffer.next_snd_actions(t, 1, false).collect::<Vec<_>>();
            assert_eq!(actions, vec![nak_retransmit_packet(1)], "at +{millis}ms");
        }
    }

    fn settings_with_drop_delay(drop_delay: SenderDropDelay) -> ConnectionSettings {
        ConnectionSettings {
            snd_drop_delay: drop_delay,
            ..new_settings()
        }
    }

    #[test]
    fn snd_drop_delay_extra_extends_the_window() {
        // D3: SRTO_SNDDROPDELAY=Extra(d) adds d to the base drop window. The
        // base is 1.25*TSBPD (= 2.5s at TSBPD=2s); with +500ms the window is
        // 3.0s, so a packet too-late under the default window is NOT dropped
        // until the extended window elapses.
        use SenderAction::*;
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&settings_with_drop_delay(SenderDropDelay::Extra(
            Duration::from_millis(500),
        )));
        for n in 0..=4 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        // past the DEFAULT window (2.5s) but within the extended one (3.0s):
        // nothing is dropped, the packet is simply sent in order
        let ts_now = start + TSBPD + TSBPD / 4 + 2 * MILLIS;
        let actions = buffer
            .next_snd_actions(ts_now, 1, false)
            .collect::<Vec<_>>();
        assert_eq!(actions, vec![send_data_packet(0)]);

        // once past base + 500ms, the too-late drop fires as usual
        let ts_now = start + TSBPD + TSBPD / 4 + Duration::from_millis(500) + 2 * MILLIS;
        let actions = buffer
            .next_snd_actions(ts_now, 1, false)
            .collect::<Vec<_>>();
        assert_matches!(actions.first(), Some(Drop(_)));
    }

    #[test]
    fn snd_drop_delay_never_disables_sender_drops() {
        // D3: SRTO_SNDDROPDELAY=-1 (Never) means the sender never abandons a
        // packet for being late, even with TLPKTDROP negotiated on — it stays
        // buffered for retransmission.
        use SenderAction::*;
        let start = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&settings_with_drop_delay(SenderDropDelay::Never));
        for n in 0..=4 {
            let _ = buffer.push_data(test_data_packet(n, false));
        }

        // an absurdly late time that would drop everything under any finite
        // window: no Drop is ever emitted
        let ts_now = start + Duration::from_secs(600);
        let actions = buffer
            .next_snd_actions(ts_now, 5, false)
            .collect::<Vec<_>>();
        assert!(
            !actions.iter().any(|a| matches!(a, Drop(_))),
            "SenderDropDelay::Never must not drop: {actions:?}"
        );
        assert!(buffer.has_packets_to_send() || !actions.is_empty());
    }

    #[test]
    fn buffer_duration_size() {
        use SenderAction::*;

        let mut buffer = SendBuffer::new(&new_settings());
        assert_eq!(buffer.duration(), Duration::from_micros(0));

        let wire_size = test_data_packet(0, false).wire_size();

        for n in 0..10 {
            let _ = buffer.push_data(test_data_packet(n, false));
            assert_eq!(buffer.duration(), Duration::from_millis(1) * n);
            assert_eq!(buffer.len(), n as usize + 1);
            assert_eq!(buffer.len_bytes(), wire_size * (n as usize + 1));
        }

        for n in 0..10 {
            let a = buffer
                .next_snd_actions(TimeStamp::MIN + n * TimeSpan::from_micros(1_000), 1, false)
                .collect::<Vec<_>>();
            assert_eq!(a.len(), 1);
            assert_matches!(a[0], Send(_));
            assert_eq!(buffer.duration(), Duration::from_millis(9)); // not removed from buffer until ack

            assert_eq!(buffer.len(), 10);
            assert_eq!(buffer.len_bytes(), wire_size * 10);
        }

        for n in 0..10 {
            buffer
                .update_largest_acked_seq_number(SeqNumber(n + 1), None, None)
                .unwrap();

            assert_eq!(
                buffer.duration(),
                Duration::from_millis(8u64.saturating_sub(n.into()))
            );
            assert_eq!(buffer.len(), 9 - n as usize);
            assert_eq!(buffer.len_bytes(), wire_size * (9 - n as usize));
        }
    }

    #[test]
    fn flow_window_exceeded() {
        let mut buffer = SendBuffer::new(&new_settings());

        let max_flow_size = new_settings().max_flow_size.0 as u32 + 1;
        for n in 0..max_flow_size {
            assert_eq!(buffer.push_data(test_data_packet(n, false)), Ok(()));
        }

        // if the buffer is full of unsent packets it
        assert!(!buffer.flow_window_exceeded());

        // if the buffer is full of too many packets sent and un-ACKed packets, it will exceed the flow window
        let actions = buffer.next_snd_actions(TimeStamp::MIN, max_flow_size, false);
        assert_eq!(actions.count(), max_flow_size as usize);
        assert!(buffer.flow_window_exceeded());

        // if the sent packets in the buffer are then dropped before they are ACKed, it will no longer exceed the flow window
        let latency = Duration::from_secs(10);
        let action = buffer.next_snd_actions(TimeStamp::MIN + latency, max_flow_size, false);
        assert!(action.count() > 1);
        assert!(!buffer.flow_window_exceeded());
    }

    #[test]
    fn max_send_buffer_size() {
        let mut buffer = SendBuffer::new(&new_settings());

        let send_buffer_size = new_settings().send_buffer_size.0 as u32;
        for n in 0..send_buffer_size {
            assert_eq!(buffer.push_data(test_data_packet(n, false)), Ok(()));
        }

        let expected_dropped_bytes = test_data_packet(0, false).wire_size() as u64;
        let overflow_packet = test_data_packet(send_buffer_size, false);
        assert_eq!(
            buffer.push_data(overflow_packet),
            Err((PacketCount(1), ByteCount(expected_dropped_bytes)))
        );
    }

    #[test]
    fn loss_then_fill_buffer() {
        let now = TimeStamp::MIN;
        let mut buffer = SendBuffer::new(&new_settings());

        for n in 0..=2 {
            assert_matches!(buffer.push_data(test_data_packet(n, false)), Ok(_));
        }

        let _ = buffer.next_snd_actions(now, 3, false).count();
        let _ = buffer
            .add_to_loss_list([SeqNumber(1)].iter().collect())
            .count();

        for n in 3..=8195 {
            assert_matches!(buffer.push_data(test_data_packet(n, false)), Ok(_));
        }
        assert_matches!(buffer.push_data(test_data_packet(8296, false)), Err(_));
        assert_matches!(buffer.push_data(test_data_packet(8297, false)), Err(_));

        buffer.send_next_lost_packet(now);
    }
}

/// Kani proof harnesses (experiment branch) — conventions in seq_number.rs.
/// These target [`WindowClassifier`], the pure classification core the live
/// [`LossIterator`] delegates to (extracted precisely so the proof needs no
/// heap-heavy `SendBuffer` or OS randomness — a seam provability paid for).
///
/// One more concession was required: `BTreeSet::insert` with a symbolic key
/// did not solve within a 10-minute budget (twice; see the demo report), so
/// `classify_shadow` mirrors the live `classify` guards verbatim while
/// treating the in-window arm as always-`Added`. The dedup arm only ever
/// *weakens* `Added` to `Ignored`, so the window invariant proved here
/// subsumes the live behavior; the live `wholesale_extent` is called
/// directly, unshadowed. The shadow must be kept in lockstep with
/// [`WindowClassifier::classify`] — that drift risk is a documented
/// maintenance cost of the experiment.
#[cfg(kani)]
mod verify {
    use super::*;

    /// H9 — the efficient-retransmission suppression window is panic-free and
    /// nonnegative over the FULL (mean, variance) space, including hostile
    /// wire-fed RTT values (`Rtt::clamped` bounds what reaches the sender in
    /// production, but the window must be sound without relying on it), and a
    /// noisier estimate never widens it.
    /// Input space: all (mean, variance) i32 microsecond pairs, plus a
    /// second variance ≥ the first for monotonicity.
    #[kani::proof]
    fn retransmit_suppression_window_is_sound() {
        let mean = TimeSpan::from_micros(kani::any());
        let variance = TimeSpan::from_micros(kani::any());
        let window = retransmit_suppression_window(&Rtt::new(mean, variance));
        assert!(window >= TimeSpan::ZERO);

        let noisier = TimeSpan::from_micros(kani::any());
        kani::assume(noisier >= variance);
        assert!(retransmit_suppression_window(&Rtt::new(mean, noisier)) <= window);
    }

    fn any_seq() -> SeqNumber {
        let raw: u32 = kani::any();
        kani::assume(raw < SeqNumber::MAX);
        SeqNumber(raw)
    }

    /// The live `classify` guards, with the lost-list arm as always-Added.
    fn classify_shadow(
        classifier: &WindowClassifier<'_>,
        cur: SeqNumber,
        remaining: u32,
    ) -> (Loss, u32) {
        use Loss::*;
        match classifier.region(cur) {
            SeqRegion::Unsent | SeqRegion::Acknowledged => {
                (Ignored, classifier.wholesale_extent(cur, remaining))
            }
            SeqRegion::Abandoned => (
                classifier.abandoned,
                classifier.wholesale_extent(cur, remaining),
            ),
            SeqRegion::Live => (Added, 1),
        }
    }

    /// H7 — the DupCorrupt-era hand proof, machine-checked against the live
    /// guard geometry and the live `wholesale_extent`: for ANY window
    /// position (full 2^31 space — wrap-complete), ANY window size up to the
    /// flow-window cap, ANY NAK segment start, and ANY remaining span up to
    /// the 2^30 decompressor maximum, a segment classified `Added` lies
    /// inside the live window [front, next_send) — nothing outside it can
    /// enter the lost-list BTreeSet, so the circular Ord stays lawful (H5's
    /// half-window precondition). Also proves 1 ≤ extent ≤ remaining (the
    /// iterator's debug_assert) on every path, for both TLPKTDROP modes.
    #[kani::proof]
    fn nak_classification_adds_only_in_window() {
        let front = any_seq();
        let window: u32 = kani::any();
        kani::assume(window >= 1 && window <= 8192);
        let next_send = front + window;

        let mut lost_list = BTreeSet::new();
        let cur = any_seq();
        let abandoned = if kani::any() {
            Loss::Dropped
        } else {
            Loss::Ignored
        };
        let remaining: u32 = kani::any();
        kani::assume(remaining >= 1 && remaining <= SeqNumber::MAX_DIFF);

        // the acknowledged point is at or behind the front (the front advances
        // past acknowledged data), and may be unset before the first ACK
        let acked_front: Option<SeqNumber> = if kani::any() {
            let acked = any_seq();
            kani::assume(acked <= front);
            Some(acked)
        } else {
            None
        };

        let classifier = WindowClassifier {
            front: Some(front),
            next_send,
            abandoned,
            acked_front,
            lost_list: &mut lost_list,
        };
        let (loss, extent) = classify_shadow(&classifier, cur, remaining);

        assert!(extent >= 1 && extent <= remaining);
        if loss == Loss::Added {
            assert!(cur - front < window, "Added outside the live window");
        }
    }

    /// H8 — the DoS-termination argument, machine-checked: driving the
    /// classify/advance loop (the core of `LossIterator::next`) over ANY
    /// hostile segment terminates in at most a dozen segments — the
    /// wholesale extents must reach the next boundary. If any input could
    /// force a per-sequence walk of an out-of-window span again,
    /// verification would fail at the loop bound.
    #[kani::proof]
    #[kani::unwind(16)]
    fn nak_classification_terminates_wholesale() {
        let front = any_seq();
        let window: u32 = kani::any();
        // in-window segments legitimately classify one sequence at a time,
        // so bound that region tightly; the DoS claim is about the
        // out-of-window spans, whose extent must be wholesale regardless of
        // the span's (up to 2^30) size
        kani::assume(window >= 1 && window <= 4);
        let next_send = front + window;
        let mut lost_list = BTreeSet::new();

        let start = any_seq();
        let span: u32 = kani::any();
        kani::assume(span >= 1 && span <= SeqNumber::MAX_DIFF);

        let acked_front: Option<SeqNumber> = if kani::any() {
            let acked = any_seq();
            kani::assume(acked <= front);
            Some(acked)
        } else {
            None
        };

        let classifier = WindowClassifier {
            front: Some(front),
            next_send,
            abandoned: Loss::Dropped,
            acked_front,
            lost_list: &mut lost_list,
        };

        let mut cur = start;
        let mut remaining = span;
        let mut segments = 0usize;
        while remaining > 0 {
            let (_, extent) = classify_shadow(&classifier, cur, remaining);
            assert!(extent >= 1 && extent <= remaining);
            cur = cur + extent;
            remaining -= extent;
            segments += 1;
            assert!(segments <= 12, "per-sequence walk resurfaced");
        }
    }
}
