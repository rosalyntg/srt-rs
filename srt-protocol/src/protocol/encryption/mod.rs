pub mod key;
pub mod stream;
mod wrap;

use std::fmt::Debug;

use bytes::BytesMut;
use rand_chacha::{rand_core::SeedableRng, ChaCha12Rng};

use crate::{packet::*, settings::*};

use stream::KeyMaterialError;

#[derive(Debug, Eq, PartialEq)]
pub enum DecryptionError {
    // "Tried to decrypt but key was none"
    UnexpectedEncryptedPacket(DataPacket),
    // an unencrypted data packet in a GCM stream: unauthenticated input
    UnexpectedUnencryptedPacket(DataPacket),
    EncryptionFailure,
    DecryptionFailure,
}

#[derive(Debug, Clone)]
pub struct Decryption(Option<(StreamEncryptionKeys, KeySettings)>);

impl Decryption {
    pub fn new(settings: Option<CipherSettings>) -> Self {
        Self(settings.map(|settings| (settings.stream_keys, settings.key_settings)))
    }

    pub fn decrypt(&self, packet: DataPacket) -> Result<(usize, DataPacket), DecryptionError> {
        use DecryptionError::*;
        let mut packet = packet;
        match (packet.encryption, &self.0) {
            // under AEAD, every data packet must carry a verified tag: an
            // unencrypted packet (KK=00) is unauthenticated input — accepting
            // it would let a single flipped byte bypass GCM entirely
            (DataEncryption::None, Some((stream_keys, _)))
                if stream_keys.cipher() == CipherType::Gcm =>
            {
                Err(UnexpectedUnencryptedPacket(packet))
            }
            // otherwise unencrypted packets are accepted even when encryption
            // is configured: this is how the peer without a passphrase sends
            // data when SRTO_ENFORCEDENCRYPTION is disabled
            (DataEncryption::None, _) => Ok((0, packet)),
            (DataEncryption::Even | DataEncryption::Odd, None) => {
                Err(UnexpectedEncryptedPacket(packet))
            }
            (selected_sek, Some((stream_keys, _))) => {
                // the AAD is the header as received (key flags included),
                // so it must be computed before clearing the encryption flags
                let aad = packet.aad();

                // this requires an extra copy here...maybe DataPacket should have a BytesMut in it instead...
                let mut data = BytesMut::with_capacity(packet.payload.len());
                data.extend_from_slice(&packet.payload[..]);
                let bytes = stream_keys
                    .decrypt(selected_sek, packet.seq_number, &aad, &mut data)
                    .ok_or(DecryptionFailure)?;
                packet.encryption = DataEncryption::None;
                packet.payload = data.freeze();
                Ok((bytes, packet))
            }
        }
    }

    pub fn refresh_key_material(
        &mut self,
        keying_material: KeyingMaterialMessage,
    ) -> Result<Option<KeyingMaterialMessage>, KeyMaterialError> {
        use KeyMaterialError::*;
        let (stream_keys, key_settings) = self.0.as_mut().ok_or(NoKeys)?;

        // Salt and cipher are session constants: KM refresh rotates SEKs only
        // (HaiCrypt never regenerates the salt mid-session). The keywrap
        // integrity check cannot vouch for either — its KEK derives from the
        // salt's LAST 8 bytes, while the FIRST 8 (the nonce base, which a
        // corrupted-in-flight copy can silently alter) and the cipher field
        // are covered by nothing. Accepting a changed salt poisons the nonce
        // of every subsequent packet: the receiver goes permanently deaf, and
        // since a deaf receiver stops advancing the ACK front, key-retirement
        // pacing (deviation D21) would defer the refresh that used to
        // accidentally heal it. Reject; the peer's KMREQ retry converges.
        if keying_material.cipher != stream_keys.cipher() {
            return Err(CipherChanged(stream_keys.cipher(), keying_material.cipher));
        }
        if keying_material.salt.as_slice() != stream_keys.salt().as_slice() {
            return Err(SaltChanged);
        }

        let new_keys = StreamEncryptionKeys::unwrap_from(key_settings, &keying_material)?;

        // The SEK length is the third session constant: PBKEYLEN is negotiated
        // once, in the handshake, and `unwrap_from` adopts whatever length the
        // message carries — so without this check a peer that rotates PBKEYLEN
        // mid-session would have the new length silently installed, while the
        // reference implementation tears the connection down instead ("KMX
        // refresh came in with a DIFFERENT KEY LEN", libsrt crypto.cpp:207-211).
        // Unlike a forged salt, a forged length cannot get this far — the length
        // picks the KEK size, so a tampered one fails the keywrap check above —
        // which makes this a correctness guard against a legitimate-but-wrong
        // peer rather than a hostile one.
        if new_keys.key_size() != stream_keys.key_size() {
            return Err(KeyLengthChanged(
                stream_keys.key_size(),
                new_keys.key_size(),
            ));
        }

        *stream_keys = new_keys;
        Ok(Some(keying_material))
    }
}

#[derive(Debug, Clone)]
pub struct Encryption(Option<EncryptionState>);

#[derive(Debug, Clone)]
struct EncryptionState {
    key_settings: KeySettings,
    key_refresh: KeyMaterialRefreshSettings,
    stream_keys: StreamEncryptionKeys,
    active_sek: DataEncryption,
    packets_until_pre_announcement: usize,
    packets_until_transmit: usize,
    packets_until_key_switch: usize,
    last_key_material: Option<KeyingMaterialMessage>,
    // true once a key has been commissioned for the upcoming switch and the
    // active SEK has not yet flipped to it; gates `try_switch_stream_keys` so a
    // deferred commission (see `retiring_before`) cannot be followed by a
    // switch to a key the receiver was never told about
    awaiting_switch: bool,
    // The first sequence number of the current key generation. The *next*
    // commission overwrites the key two generations back — the one every
    // packet below this boundary was encrypted with — so that commission must
    // wait until the send buffer has no such packet left to retransmit.
    // `None` until the first key switch (the first commission destroys only
    // the unused handshake key of the opposite parity, so it is never gated).
    retiring_before: Option<SeqNumber>,
    // Lowest unacknowledged sequence number (the ACK's "next expected"), fed
    // from `handle_ack_packet`. Everything below it is acknowledged and can
    // never be retransmitted again. `None` until the first ACK arrives, which
    // is always long before `retiring_before` is first set.
    acked_front: Option<SeqNumber>,
    // seeded from CipherSettings::refresh_seed so key refresh is replayable
    rng: ChaCha12Rng,
}

impl EncryptionState {
    fn try_encrypt_packet(&mut self, mut packet: DataPacket) -> Option<(usize, DataPacket)> {
        // the key flags are part of the authenticated header (AAD), so they
        // must be set before encryption
        packet.encryption = self.active_sek;
        let aad = packet.aad();

        // this requires an extra copy here...maybe DataPacket should have a BytesMut in it instead...
        let mut data = BytesMut::with_capacity(packet.payload.len() + stream::GCM_TAG_SIZE);
        data.extend_from_slice(&packet.payload[..]);
        let bytes =
            self.stream_keys
                .encrypt(self.active_sek, packet.seq_number, &aad, &mut data)?;
        packet.payload = data.freeze();
        Some((bytes, packet))
    }

    fn try_schedule_pre_announcment(&mut self) {
        if self.packets_until_pre_announcement == 0 {
            // Serialize: at most one key commission may be pending its switch.
            // The next key's generation boundary (`retiring_before`) is only
            // known once the current pending switch completes, so committing a
            // second key first would retire a generation using a stale boundary
            // — which, under a deep (RTT ≫ refresh period) link where the switch
            // lags the commission counter by many packets, destroys a key whose
            // generation is still in flight. Wait for the switch.
            if self.awaiting_switch {
                return;
            }

            // Key-retirement pacing (deviation D21): commissioning the next
            // key overwrites the key two generations back. If the send buffer
            // still holds a packet encrypted under that key, a retransmission
            // of it would be undecryptable at the peer (CTR garbage; GCM tag
            // failure and a possible stall). Defer the commission — keep the
            // counter at 0 so every subsequent packet retries — until the ACK
            // front has passed the retiring generation entirely. Wire-
            // compatible: KM refresh simply happens later, and KMREQ is
            // idempotent. Fail-safe: defer while the ACK front is unknown.
            if let Some(retiring) = self.retiring_before {
                if self.acked_front.is_none_or(|front| front < retiring) {
                    return;
                }
            }

            self.packets_until_pre_announcement = self.key_refresh.period();
            self.packets_until_transmit = 0;

            if self.last_key_material.is_none() {
                self.last_key_material = self.stream_keys.commission_next_key(
                    self.active_sek,
                    &self.key_settings,
                    &mut self.rng,
                );
            }
            self.awaiting_switch = true;
        }
    }

    fn try_send_key_material(&mut self) -> Option<KeyingMaterialMessage> {
        let km = self.last_key_material.as_ref()?;
        if self.packets_until_transmit == 0 {
            self.packets_until_transmit =
                std::cmp::min(self.key_refresh.pre_announcement_period(), 1_000);
            Some(km.clone())
        } else {
            self.packets_until_transmit -= 1;
            None
        }
    }

    fn try_switch_stream_keys(&mut self, seq_number: SeqNumber) {
        use DataEncryption::*;
        if self.packets_until_key_switch == 0 {
            self.packets_until_key_switch = self.key_refresh.period();
            // `awaiting_switch` ensures a commission actually happened for this
            // generation (it may have been deferred past the nominal switch
            // point); `last_key_material.is_none()` ensures the peer has
            // acknowledged the new key (KMRSP received). Both are required so a
            // deferred commission never triggers a switch to an unannounced key.
            if self.awaiting_switch && self.last_key_material.is_none() {
                self.active_sek = match self.active_sek {
                    Even => Odd,
                    Odd => Even,
                    None => None,
                };
                self.awaiting_switch = false;
                // the packet just encrypted was the last of the retiring
                // generation; the new generation begins at the next sequence
                // number, and the next commission must not retire its key
                // until this whole generation has been acknowledged
                self.retiring_before = Some(seq_number + 1);
            }
        }
    }
}

impl Encryption {
    pub fn new(settings: Option<CipherSettings>) -> Self {
        Self(settings.map(|settings| EncryptionState {
            key_settings: settings.key_settings,
            key_refresh: settings.key_refresh.clone(),
            stream_keys: settings.stream_keys,
            active_sek: DataEncryption::Even,

            packets_until_pre_announcement: settings.key_refresh.period()
                - settings.key_refresh.pre_announcement_period(),
            packets_until_transmit: 0,
            packets_until_key_switch: settings.key_refresh.period(),
            last_key_material: None,
            awaiting_switch: false,
            retiring_before: None,
            acked_front: None,
            rng: ChaCha12Rng::from_seed(settings.refresh_seed),
        }))
    }

    /// Feed the sender's acknowledgement front (lowest unacknowledged sequence
    /// number) so key-retirement pacing knows when the retiring generation is
    /// fully acknowledged and can no longer be retransmitted. See
    /// `EncryptionState::retiring_before`.
    pub fn on_ack_front(&mut self, acked_front: SeqNumber) {
        if let Some(this) = self.0.as_mut() {
            this.acked_front = Some(acked_front);
        }
    }

    pub fn encrypt(
        &mut self,
        packet: DataPacket,
    ) -> Option<(usize, DataPacket, Option<KeyingMaterialMessage>)> {
        match &mut self.0 {
            Some(this) => {
                let (bytes, packet) = this.try_encrypt_packet(packet)?;
                let seq_number = packet.seq_number;

                this.try_schedule_pre_announcment();
                this.try_switch_stream_keys(seq_number);
                let km = this.try_send_key_material();

                // saturating: a deferred pre-announcement holds this counter at
                // 0 across many packets (see try_schedule_pre_announcment)
                this.packets_until_pre_announcement =
                    this.packets_until_pre_announcement.saturating_sub(1);
                this.packets_until_key_switch = this.packets_until_key_switch.saturating_sub(1);

                Some((bytes, packet, km))
            }
            None => Some((0, packet, None)),
        }
    }

    pub fn handle_key_refresh_response(
        &mut self,
        keying_material: KeyingMaterialMessage,
    ) -> Result<(), KeyMaterialError> {
        use KeyMaterialError::*;
        if let Some(settings) = self.0.as_mut() {
            let expected_key_material = settings.last_key_material.as_ref().ok_or(NoKeys)?;
            if keying_material == *expected_key_material {
                settings.packets_until_transmit = 0;
                settings.last_key_material = None;
            } else {
                return Err(InvalidRefreshResponse(keying_material));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_rng() -> impl rand::RngCore {
        ChaCha12Rng::seed_from_u64(1)
    }

    fn key_settings() -> KeySettings {
        KeySettings {
            key_size: KeySize::AES192,
            passphrase: "1234567890".into(),
        }
    }

    fn new_settings() -> CipherSettings {
        CipherSettings::new_random(
            &key_settings(),
            &Default::default(),
            CipherType::Ctr,
            &mut test_rng(),
        )
    }

    fn data_packet(encryption: DataEncryption, payload: &str) -> DataPacket {
        DataPacket {
            seq_number: SeqNumber(3),
            message_loc: PacketLocation::ONLY,
            in_order_delivery: false,
            encryption,
            retransmitted: false,
            message_number: MsgNumber(1),
            timestamp: TimeStamp::MIN,
            dest_sockid: SocketId(0),
            payload: bytes::Bytes::copy_from_slice(payload.as_bytes()),
        }
    }

    // a fixed keying material message: unwrapping it yields deterministic
    // stream keys, so any nondeterminism after this point is a leak
    fn fixed_key_material() -> (KeySettings, KeyingMaterialMessage) {
        let key_settings = KeySettings {
            key_size: KeySize::AES128,
            passphrase: "password123".into(),
        };
        let key_material = KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags: KeyFlags::EVEN,
            keki: 0,
            cipher: CipherType::Ctr,
            auth: Auth::None,
            salt: b"\x00\x00\x00\x00\x00\x00\x00\x00\x85\x2c\x3c\xcd\x02\x65\x1a\x22".to_vec(),
            wrapped_keys: b"31ea\x11\xe8\xb0P\xfe\x99\x9f\xd5h\xc2b\xfb\x1a3\xcc\xc8\x9cNw\xca"
                .to_vec(),
        };
        (key_settings, key_material)
    }

    #[test]
    fn key_refresh_is_deterministic() {
        // the whole lifecycle must be a pure function of (settings, inputs):
        // two encryption states built from identical settings must announce
        // identical refreshed key material
        let run = || {
            let (key_settings, key_material) = fixed_key_material();
            let key_refresh = KeyMaterialRefreshSettings::new(4, 1).unwrap();
            let settings =
                CipherSettings::new(&key_settings, &key_refresh, &key_material, &mut test_rng())
                    .unwrap();

            let mut encryption = Encryption::new(Some(settings));
            // model a promptly-acknowledged stream so key-retirement pacing
            // never defers (every packet uses the fixed seq 3; keep the ACK
            // front ahead of the retiring boundary)
            encryption.on_ack_front(SeqNumber(1000));
            let mut announced = Vec::new();
            for _ in 0..8 {
                let (_, _, km) = encryption
                    .encrypt(data_packet(DataEncryption::None, "hello"))
                    .unwrap();
                if let Some(km) = km {
                    announced.push(km);
                }
            }
            assert!(!announced.is_empty());
            announced
        };

        assert_eq!(run(), run());
    }

    // a data packet carrying an explicit sequence number, so generation
    // boundaries advance like a real stream
    fn seq_packet(seq: u32) -> DataPacket {
        DataPacket {
            seq_number: SeqNumber(seq),
            ..data_packet(DataEncryption::None, "deep tail")
        }
    }

    #[test]
    fn km_refresh_rejects_session_constant_changes() {
        // The AES keywrap integrity check only covers the wrapped keys (its
        // KEK derives from the salt's LAST 8 bytes); the salt's first 8 bytes
        // — which feed the CTR/GCM nonce — and the cipher field are
        // authenticated by nothing. Both are session constants in the
        // reference implementation (KM refresh rotates SEKs only), so a
        // mid-session KM message that changes either is invalid: accepting a
        // corrupted duplicate's salt poisons every subsequent nonce and the
        // receiver goes permanently deaf.
        let settings = CipherSettings {
            key_refresh: KeyMaterialRefreshSettings::new(8, 2).unwrap(),
            ..new_settings()
        };
        let mut encryption = Encryption::new(Some(settings.clone()));
        encryption.on_ack_front(SeqNumber(1_000_000));
        let mut decryption = Decryption::new(Some(settings));

        // drive to the first legitimate refresh and capture its message
        let km = (0..8)
            .find_map(|seq| encryption.encrypt(seq_packet(seq)).unwrap().2)
            .expect("a KMREQ within one period");

        // a corrupted duplicate: same wrapped keys, one flipped salt byte in
        // the unauthenticated region (the KEK bytes are untouched, so the
        // keywrap check alone cannot catch it)
        let mut salt_corrupted = km.clone();
        salt_corrupted.salt[0] ^= 0x40;
        assert!(
            decryption.refresh_key_material(salt_corrupted).is_err(),
            "a mid-session salt change must be rejected"
        );

        // a corrupted duplicate flipping the cipher field
        let mut cipher_corrupted = km.clone();
        cipher_corrupted.cipher = CipherType::Gcm;
        assert!(
            decryption.refresh_key_material(cipher_corrupted).is_err(),
            "a mid-session cipher change must be rejected"
        );

        // a well-formed refresh at a DIFFERENT key length: same salt, same
        // cipher, and keys legitimately wrapped under a KEK of the new size, so
        // the keywrap integrity check passes. Only an explicit guard can reject
        // it, and the reference implementation has one — "KMX refresh came in
        // with a DIFFERENT KEY LEN" (libsrt crypto.cpp:207-211) — because the
        // SEK length is a session constant exactly like the salt and cipher.
        let mut relengthened = km.clone();
        let salt = key::Salt::try_from(km.salt.as_slice()).unwrap();
        let kek = key::KeyEncryptionKey::new(
            &KeySettings {
                key_size: KeySize::AES256,
                passphrase: key_settings().passphrase,
            },
            &salt,
        );
        // two 32-byte keys, matching the EVEN|ODD flags the refresh carries
        relengthened.wrapped_keys = kek.encrypt_wrapped_keys(&[0x5a; 64]);
        assert_eq!(
            decryption.refresh_key_material(relengthened),
            Err(KeyMaterialError::KeyLengthChanged(
                KeySize::AES192,
                KeySize::AES256
            )),
            "a mid-session key-length change must be rejected"
        );

        // the clean message still installs (same salt, same cipher)
        assert_eq!(
            decryption.refresh_key_material(km.clone()),
            Ok(Some(km.clone())),
            "the legitimate refresh must still be accepted"
        );
        // and re-installing it is idempotent (sender retries until KMRSP)
        assert_eq!(decryption.refresh_key_material(km.clone()), Ok(Some(km)));
    }

    #[test]
    fn retired_key_breaks_decryption_without_pacing() {
        // documents the invariant the pacing gate exists for: once the sender
        // commissions the second-next key, the key two generations back is
        // gone on both ends, so a packet still encrypted under it no longer
        // decrypts. Here the ACK front is kept wide open (no pacing), so the
        // sender rotates freely and an old packet's stored ciphertext fails.
        let (key_settings, key_material) = fixed_key_material();
        let key_refresh = KeyMaterialRefreshSettings::new(8, 2).unwrap();
        let settings =
            CipherSettings::new(&key_settings, &key_refresh, &key_material, &mut test_rng())
                .unwrap();
        let mut encryption = Encryption::new(Some(settings.clone()));
        let mut decryption = Decryption::new(Some(settings));
        encryption.on_ack_front(SeqNumber(1_000_000)); // never pace

        // encrypt packet 0 and stash its ciphertext (an unacked retransmit)
        let (_, first_ciphertext, _) = encryption.encrypt(seq_packet(0)).unwrap();
        let first_sek = first_ciphertext.encryption;

        // drive two full generations past it, delivering every KMREQ so the
        // receiver tracks the sender's rotation
        for seq in 1..40 {
            let (_, _, km) = encryption.encrypt(seq_packet(seq)).unwrap();
            if let Some(km) = km {
                let _ = decryption.refresh_key_material(km.clone());
                let _ = encryption.handle_key_refresh_response(km);
            }
        }

        // the active SEK has rotated away from (and back over) the first key
        let (_, latest, _) = encryption.encrypt(seq_packet(40)).unwrap();
        assert_eq!(first_sek, latest.encryption, "expected ≥2 generations");

        // retransmitting packet 0's stale ciphertext now decrypts to garbage
        let recovered = decryption.decrypt(first_ciphertext);
        assert!(
            recovered.is_err() || recovered.unwrap().1.payload != seq_packet(0).payload,
            "retired-key retransmission should no longer decrypt correctly"
        );
    }

    #[test]
    fn pacing_defers_commission_until_retiring_generation_is_acked() {
        // the gate: with the ACK front pinned behind the retiring generation,
        // the sender switches keys at most once (the first commission retires
        // only the unused handshake key) and then refuses to commission the
        // next generation — no KMREQ — until the front advances.
        let (key_settings, key_material) = fixed_key_material();
        let key_refresh = KeyMaterialRefreshSettings::new(8, 2).unwrap();
        let settings =
            CipherSettings::new(&key_settings, &key_refresh, &key_material, &mut test_rng())
                .unwrap();
        let mut encryption = Encryption::new(Some(settings));

        // ack only the very first packets, then stall the front
        encryption.on_ack_front(SeqNumber(1));

        let mut seks: Vec<DataEncryption> = Vec::new();
        let mut kmreqs = 0;
        for seq in 0..64 {
            // deliver KMRSP immediately so a switch is never blocked on the peer
            let (_, packet, km) = encryption.encrypt(seq_packet(seq)).unwrap();
            if !seks.contains(&packet.encryption) {
                seks.push(packet.encryption);
            }
            if let Some(km) = km {
                kmreqs += 1;
                let _ = encryption.handle_key_refresh_response(km);
            }
        }

        // at most one switch happened (Even, then at most Odd); crucially the
        // second generation's commission never fired while the front was stuck
        assert!(
            seks.len() <= 2,
            "key kept rotating despite the stalled ACK front: {seks:?}"
        );
        let kmreqs_while_stalled = kmreqs;

        // advance the front past everything; the deferred commission resumes
        encryption.on_ack_front(SeqNumber(64));
        for seq in 64..160 {
            let (_, _, km) = encryption.encrypt(seq_packet(seq)).unwrap();
            if let Some(km) = km {
                kmreqs += 1;
                let _ = encryption.handle_key_refresh_response(km);
            }
        }
        assert!(
            kmreqs > kmreqs_while_stalled,
            "commission never resumed after the ACK front advanced"
        );
    }

    #[test]
    fn round_trip() {
        let settings = new_settings();
        let original_packet = data_packet(DataEncryption::None, "test round_trip");

        let mut encryption = Encryption::new(Some(settings.clone()));
        let (bytes, encrypted_packet, key_material) =
            encryption.encrypt(original_packet.clone()).unwrap();
        assert_eq!(bytes, original_packet.payload.len());
        assert_ne!(encrypted_packet, original_packet);
        assert_eq!(key_material, None);

        let decryption = Decryption::new(Some(settings));
        let (bytes, decrypted_packet) = decryption.decrypt(encrypted_packet).unwrap();
        assert_eq!(bytes, original_packet.payload.len());
        assert_eq!(decrypted_packet, original_packet);
    }

    #[test]
    fn decryption_falure() {
        use DecryptionError::*;
        let with_keys = |with_keys| {
            if with_keys {
                Decryption::new(Some(new_settings()))
            } else {
                Decryption::new(None)
            }
        };

        let new_packet = |encryption| data_packet(encryption, "test decryption_falureR");

        // unencrypted packets pass through even when keys are configured
        let packet = new_packet(DataEncryption::None);
        assert_eq!(with_keys(true).decrypt(packet.clone()), Ok((0, packet)));

        let packet = new_packet(DataEncryption::Even);
        assert_eq!(
            with_keys(false).decrypt(packet.clone()),
            Err(UnexpectedEncryptedPacket(packet))
        );

        let packet = new_packet(DataEncryption::Odd);
        assert_eq!(
            with_keys(false).decrypt(packet.clone()),
            Err(UnexpectedEncryptedPacket(packet))
        );

        let packet = new_packet(DataEncryption::None);
        assert_eq!(with_keys(false).decrypt(packet.clone()), Ok((0, packet)));
    }

    #[test]
    fn gcm_rejects_unencrypted_packets() {
        // AEAD's whole point is integrity: accepting an unauthenticated
        // plaintext data packet (KK=00) into a GCM stream would let a single
        // flipped byte (clearing the KK bits) bypass tag verification entirely
        let settings = CipherSettings::new_random(
            &key_settings(),
            &Default::default(),
            CipherType::Gcm,
            &mut test_rng(),
        );
        let decryption = Decryption::new(Some(settings));
        let packet = data_packet(DataEncryption::None, "plaintext injection");
        assert_eq!(
            decryption.decrypt(packet.clone()),
            Err(DecryptionError::UnexpectedUnencryptedPacket(packet))
        );
    }

    #[test]
    fn refresh_key_material() {
        let settings = CipherSettings {
            key_refresh: KeyMaterialRefreshSettings::new(3_000, 1_000).unwrap(),
            ..new_settings()
        };
        let mut encryption = Encryption::new(Some(settings.clone()));
        // promptly-acknowledged stream: keep the ACK front past the retiring
        // boundary so key-retirement pacing never defers a commission
        encryption.on_ack_front(SeqNumber(1000));
        let mut decryption = Decryption::new(Some(settings.clone()));
        let original_packet = data_packet(DataEncryption::None, "test refresh_key_material");

        let count = settings.key_refresh.period() - settings.key_refresh.pre_announcement_period();
        for i in 0..count {
            let (_, packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
            assert_eq!(km, None);
            assert_eq!(packet.encryption, DataEncryption::Even, "{i:?}");
        }

        let (_, first_packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
        assert_ne!(km, None);
        assert_eq!(first_packet.encryption, DataEncryption::Even);

        let key_material = km.unwrap();
        let response = decryption.refresh_key_material(key_material.clone());
        assert_eq!(response, Ok(Some(key_material.clone())));

        assert_eq!(encryption.handle_key_refresh_response(key_material), Ok(()));

        for i in 0..settings.key_refresh.pre_announcement_period() {
            let (_, packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
            assert_eq!(km, None, "{i:?}");
            assert_eq!(packet.encryption, DataEncryption::Even);
        }

        let (_, second_packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
        assert_eq!(km, None);
        assert_eq!(second_packet.encryption, DataEncryption::Odd);

        let (bytes, decrypted_packet) = decryption.decrypt(first_packet).unwrap();
        assert_eq!(bytes, original_packet.payload.len());
        assert_eq!(decrypted_packet, original_packet);

        let (bytes, decrypted_packet) = decryption.decrypt(second_packet).unwrap();
        assert_eq!(bytes, original_packet.payload.len());
        assert_eq!(decrypted_packet, original_packet);

        let count = settings.key_refresh.period() - settings.key_refresh.pre_announcement_period();
        for _ in 1..count - 1 {
            let (_, packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
            assert_eq!(km, None);
            assert_eq!(packet.encryption, DataEncryption::Odd);
        }

        let (_, third_packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
        assert_ne!(km, None);
        assert_eq!(third_packet.encryption, DataEncryption::Odd);

        let key_material = km.unwrap();
        let response = decryption.refresh_key_material(key_material.clone());
        assert_eq!(response, Ok(Some(key_material)));

        let (bytes, decrypted_packet) = decryption.decrypt(third_packet).unwrap();
        assert_eq!(bytes, original_packet.payload.len());
        assert_eq!(decrypted_packet, original_packet);
    }

    #[test]
    fn retry_refresh_key_material() {
        let settings = CipherSettings {
            key_refresh: KeyMaterialRefreshSettings::new(44_000, 20_000).unwrap(),
            ..new_settings()
        };
        let mut encryption = Encryption::new(Some(settings.clone()));
        // promptly-acknowledged stream (see refresh_key_material)
        encryption.on_ack_front(SeqNumber(1000));
        let original_packet = data_packet(DataEncryption::None, "test refresh_key_material");

        let mut km_resp = None;
        let count = (0..settings.key_refresh.period() - 10_000)
            // let count = (0..settings.key_refresh.period())
            .filter_map(|_| {
                let (_, packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
                if let Some(km) = &km {
                    km_resp = Some(km.clone());
                }
                km.map(|k| (packet.encryption, k))
            })
            .count();

        assert_eq!(count, 10);

        encryption
            .handle_key_refresh_response(km_resp.unwrap())
            .unwrap();

        let count = (0..10_000
            + (settings.key_refresh.period() - settings.key_refresh.pre_announcement_period()))
            .filter_map(|_| {
                let (_, packet, km) = encryption.encrypt(original_packet.clone()).unwrap();
                km.map(|k| (packet.encryption, k))
            })
            .count();

        // none received after the response
        assert_eq!(count, 0);
    }
}
