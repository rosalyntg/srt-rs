use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::{Rng, SeedableRng};
use rand_chacha::ChaCha12Rng;

use crate::{options, packet::Packet};

use super::*;

#[derive(Debug, Clone)]
pub struct ConnInitSettings {
    pub local_sockid: SocketId,
    pub key_settings: Option<KeySettings>,
    pub key_negotiation: options::KeyNegotiation,
    pub crypto_mode: options::CryptoMode,
    pub key_refresh: KeyMaterialRefreshSettings,
    pub send_latency: Duration,
    pub recv_latency: Duration,
    pub peer_idle_timeout: Duration,
    pub bandwidth: options::LiveBandwidthMode,
    pub statistics_interval: Duration,
    pub too_late_packet_drop: bool,
    pub nak_report: bool,
    /// SRTO_RETRANSMITALGO: `true` = aggressive (retransmit on every NAK),
    /// `false` (default) = efficient (ignore a NAK while the previous
    /// retransmission may still arrive in time).
    pub intensive_retransmission: bool,
    /// SRTO_SNDDROPDELAY: tunes (or disables) the sender's too-late drop window
    pub snd_drop_delay: options::SenderDropDelay,
    /// Receive buffer size in packets
    pub recv_buffer_size: options::PacketCount,
    /// Size of the send buffer, in packets
    pub send_buffer_size: options::PacketCount,
    pub max_packet_size: options::PacketSize,
    pub max_flow_size: options::PacketCount,

    /// All connection-setup randomness (salts, session keys, key-refresh
    /// seeds) is drawn from here, so a connection is a pure function of its
    /// settings and inputs. Seeded from entropy by default; a simulation
    /// seeds it explicitly.
    ///
    /// NOTE: never share a plainly-cloned settings value between two
    /// connections — a cloned RNG replays the identical stream, which reuses
    /// key material. Fork with [`ConnInitSettings::copy_randomize`] instead.
    pub rng: ChaCha12Rng,

    /// Secret for SYN cookie generation; per listener, so an off-path
    /// attacker cannot predict cookies
    pub cookie_secret: CookieSecret,

    /// Anchor mapping the monotonic clock to wall-clock time
    /// (monotonic instant, unix seconds at that instant), used for SYN
    /// cookie rotation without reading the system clock in the core
    pub clock_anchor: (Instant, u64),
}

impl Default for ConnInitSettings {
    fn default() -> Self {
        options::SocketOptions::default().into()
    }
}

impl ConnInitSettings {
    /// A copy of these settings with a freshly forked RNG and a new socket
    /// id drawn from it. Forking (rather than cloning) the RNG keeps every
    /// connection's random stream distinct while remaining a deterministic
    /// function of the parent seed.
    pub fn copy_randomize(&mut self) -> ConnInitSettings {
        let mut rng = ChaCha12Rng::from_rng(&mut self.rng).expect("fork rng");
        ConnInitSettings {
            local_sockid: rng.gen(),
            rng,
            ..self.clone()
        }
    }

    /// Generate a SYN cookie for a peer address: a pure function of these
    /// settings (secret, clock anchor) and `now`, rotating every minute
    pub fn gen_cookie(&self, saddr: &std::net::SocketAddr, now: Instant) -> i32 {
        crate::protocol::pending_connection::cookie::gen_cookie(
            &self.cookie_secret,
            saddr,
            self.cookie_epoch_mins(now),
        )
    }

    /// The rotating cookie epoch (minutes since the unix epoch) for a
    /// monotonic `now`, derived from the clock anchor
    fn cookie_epoch_mins(&self, now: Instant) -> u64 {
        let (anchor, anchor_unix_secs) = self.clock_anchor;
        let elapsed = now.saturating_duration_since(anchor);
        (anchor_unix_secs + elapsed.as_secs()) / 60
    }
}

impl From<options::SocketOptions> for ConnInitSettings {
    fn from(options: options::SocketOptions) -> Self {
        let mut rng = ChaCha12Rng::from_entropy();
        let clock_anchor = (
            Instant::now(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or_default(),
        );
        Self {
            local_sockid: rng.gen(),
            cookie_secret: CookieSecret::new_random(&mut rng),
            clock_anchor,
            key_settings: options
                .encryption
                .passphrase
                .clone()
                .map(|passphrase| KeySettings {
                    key_size: options.encryption.key_size,
                    passphrase,
                }),
            key_negotiation: options.encryption.key_negotiation,
            crypto_mode: options.encryption.crypto_mode,
            key_refresh: {
                let period = options.encryption.km_refresh.period.0;
                let pre_announce = options.encryption.km_refresh.pre_announcement_period.0;
                let flow_window = options.sender.flow_control_window_size.0;
                // libsrt's documented constraint: the pre-announce period (which
                // doubles as the retired-key retention window) should never be
                // less than the flight window, or a retransmission can outlive
                // its key. Sender-side key-retirement pacing keeps this safe even
                // when violated, but warn so operators can widen the window.
                if pre_announce < flow_window {
                    log::warn!(
                        "SRTO_KMPREANNOUNCE ({pre_announce}) is below the flow control window \
                         ({flow_window}); key refresh will be paced by send-buffer drain to stay \
                         correct, but libsrt recommends KMPREANNOUNCE >= SRTO_FC"
                    );
                }
                KeyMaterialRefreshSettings::new(period as usize, pre_announce as usize).unwrap()
            },
            send_latency: options.sender.peer_latency,
            recv_latency: options.receiver.latency,
            peer_idle_timeout: {
                let timeout = options.session.peer_idle_timeout;
                // the idle close is also gated on >16 EXP expirations, so a
                // timeout below this floor cannot detect a silent peer sooner;
                // warn rather than silently ignore the operator's intent
                let floor = crate::protocol::time::Timers::MIN_PEER_IDLE_CLOSE;
                if timeout < floor {
                    log::warn!(
                        "SRTO_PEERIDLETIMEO ({timeout:?}) is below the EXP-count floor ({floor:?}); \
                         a silent peer will not be detected before the floor regardless"
                    );
                }
                timeout
            },
            bandwidth: options.sender.bandwidth,
            statistics_interval: options.session.statistics_interval,
            recv_buffer_size: options.receiver.buffer_size
                / (options.session.max_segment_size - Packet::HEADER_SIZE),
            send_buffer_size: options.sender.buffer_size
                / (options.session.max_segment_size - Packet::HEADER_SIZE),
            max_packet_size: options.sender.max_payload_size,
            max_flow_size: options.sender.flow_control_window_size,
            too_late_packet_drop: options.receiver.too_late_packet_drop,
            nak_report: options.receiver.nak_report,
            intensive_retransmission: options.sender.intensive_retransmission,
            snd_drop_delay: options.sender.drop_delay,
            rng,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded(seed: u64) -> ConnInitSettings {
        ConnInitSettings {
            rng: ChaCha12Rng::seed_from_u64(seed),
            ..Default::default()
        }
    }

    #[test]
    fn copy_randomize_forks_the_rng() {
        // forked copies draw distinct random streams (no key/sockid reuse)...
        let mut parent = seeded(3);
        let a = parent.copy_randomize();
        let b = parent.copy_randomize();
        assert_ne!(a.local_sockid, b.local_sockid);

        // ...but the whole sequence is a pure function of the parent seed
        let mut parent2 = seeded(3);
        let a2 = parent2.copy_randomize();
        let b2 = parent2.copy_randomize();
        assert_eq!(a.local_sockid, a2.local_sockid);
        assert_eq!(b.local_sockid, b2.local_sockid);
    }

    #[test]
    fn default_settings_are_unique() {
        // entropy-seeded at the boundary: two sockets never share ids/secrets
        let a = ConnInitSettings::default();
        let b = ConnInitSettings::default();
        assert_ne!(a.local_sockid, b.local_sockid);
        assert_ne!(a.cookie_secret, b.cookie_secret);
    }
}
