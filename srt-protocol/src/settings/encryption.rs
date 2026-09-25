use std::fmt::{self, Debug, Display, Formatter};

use rand::RngCore;

pub use crate::{
    options::{KeySize, Passphrase},
    packet::{CipherType, DataEncryption, KeyingMaterialMessage},
    protocol::encryption::{
        key::WrapInitializationVector,
        key::{EncryptionKey, Salt},
        stream::{KeyMaterialError, StreamEncryptionKeys},
    },
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeySettings {
    pub key_size: KeySize,
    pub passphrase: Passphrase,
}

// https://datatracker.ietf.org/doc/html/draft-sharabayko-srt-00#section-6
// https://github.com/Haivision/srt/blob/master/docs/features/encryption.md
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyMaterialRefreshSettings {
    period: usize,

    pre_announcement_period: usize,
}

impl Default for KeyMaterialRefreshSettings {
    fn default() -> Self {
        Self {
            pre_announcement_period: 4_000,
            period: 1 << 25, // 2^25
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct KeyMaterialRefreshSettingsError(usize, usize);

impl Display for KeyMaterialRefreshSettingsError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "KM Refresh Period ({}) must be non-zero and greater than 1/2 the KM Pre Announce Period ({}).", self.0, self.1)
    }
}

impl KeyMaterialRefreshSettings {
    pub fn new(
        period: usize,
        pre_announcement_period: usize,
    ) -> Result<Self, KeyMaterialRefreshSettingsError> {
        if period > 0 && period / pre_announcement_period >= 2 {
            Ok(Self {
                period,
                pre_announcement_period,
            })
        } else {
            Err(KeyMaterialRefreshSettingsError(
                period,
                pre_announcement_period,
            ))
        }
    }

    pub fn period(&self) -> usize {
        self.period
    }

    pub fn pre_announcement_period(&self) -> usize {
        self.pre_announcement_period
    }

    /// KM Refresh Period specifies the number of packets to be sent
    /// before switching to the new SEK
    ///
    /// The recommended KM Refresh Period is after 2^25 packets encrypted
    /// with the same SEK are sent.
    pub fn with_period(self, period: usize) -> Result<Self, KeyMaterialRefreshSettingsError> {
        Self::new(period, self.pre_announcement_period)
    }

    /// KM Pre-Announcement Period specifies when a new key is announced
    /// in a number of packets before key switchover.  The same value is
    /// used to determine when to decommission the old key after
    /// switchover.
    ///
    /// The recommended KM Pre-Announcement Period is 4000 packets (i.e.
    /// a new key is generated, wrapped, and sent at 2^25 minus 4000
    /// packets; the old key is decommissioned at 2^25 plus 4000
    /// packets).
    pub fn with_pre_announcement_period(
        self,
        pre_announcement_period: usize,
    ) -> Result<Self, KeyMaterialRefreshSettingsError> {
        Self::new(self.period, pre_announcement_period)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CipherSettings {
    pub key_settings: KeySettings,
    pub key_refresh: KeyMaterialRefreshSettings,
    pub stream_keys: StreamEncryptionKeys,
    /// Seed for the key-refresh RNG: refreshed session keys are drawn from
    /// this, never derived from the initial key material (which would forfeit
    /// forward secrecy). Injected so an entire session replays from a seed.
    pub refresh_seed: [u8; 32],
}

impl CipherSettings {
    pub fn new_random(
        key_settings: &KeySettings,
        km_refresh: &KeyMaterialRefreshSettings,
        cipher: CipherType,
        rng: &mut impl RngCore,
    ) -> Self {
        let mut refresh_seed = [0u8; 32];
        rng.fill_bytes(&mut refresh_seed);
        Self {
            // the generated keys have a concrete length, so the settings carry
            // the effective one (PBKEYLEN=0 means 16) rather than "unspecified"
            key_settings: KeySettings {
                key_size: key_settings.key_size.resolved(),
                passphrase: key_settings.passphrase.clone(),
            },
            key_refresh: km_refresh.clone(),
            stream_keys: StreamEncryptionKeys::new_random(key_settings.key_size, cipher, rng),
            refresh_seed,
        }
    }

    pub fn new(
        key_settings: &KeySettings,
        km_refresh: &KeyMaterialRefreshSettings,
        key_material: &KeyingMaterialMessage,
        rng: &mut impl RngCore,
    ) -> Result<Self, KeyMaterialError> {
        let mut refresh_seed = [0u8; 32];
        rng.fill_bytes(&mut refresh_seed);
        let stream_keys = StreamEncryptionKeys::unwrap_from(key_settings, key_material)?;
        Ok(Self {
            // PBKEYLEN negotiation: adopt the peer's key length, so that
            // refreshed keys — and the key encryption key used to wrap them —
            // keep matching the peer's (libsrt crypto.cpp:220)
            key_settings: KeySettings {
                key_size: stream_keys.key_size(),
                passphrase: key_settings.passphrase.clone(),
            },
            stream_keys,
            key_refresh: km_refresh.clone(),
            refresh_seed,
        })
    }

    pub fn wrap_keying_material(&self) -> Option<KeyingMaterialMessage> {
        self.stream_keys.wrap_with(&self.key_settings)
    }
}
