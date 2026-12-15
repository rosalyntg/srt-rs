use std::fmt::Debug;

use aes::cipher::StreamCipher;
use aes_gcm::{
    aead::{consts::U12, AeadInPlace, KeyInit},
    AesGcm, Tag,
};
use bytes::BytesMut;
use cipher::KeyIvInit;
use rand::RngCore;

type Aes128Ctr = ctr::Ctr64BE<aes::Aes128>;
type Aes192Ctr = ctr::Ctr64BE<aes::Aes192>;
type Aes256Ctr = ctr::Ctr64BE<aes::Aes256>;

type Aes128Gcm = AesGcm<aes::Aes128, U12>;
type Aes192Gcm = AesGcm<aes::Aes192, U12>;
type Aes256Gcm = AesGcm<aes::Aes256, U12>;

/// The AES-GCM authentication tag appended to each encrypted payload
pub const GCM_TAG_SIZE: usize = 16;

use crate::{
    packet::*,
    settings::{KeySettings, KeySize},
};

use super::key::*;

#[derive(Debug, Eq, PartialEq)]
pub enum KeyMaterialError {
    NoKeys,
    InvalidSaltLength,
    InvalidKeyFlags(KeyFlags, KeySize, usize),
    InvalidInitializationVector(WrapInitializationVector),
    InvalidRefreshResponse(KeyingMaterialMessage),
    UnsupportedCipher(CipherType),
    // salt and cipher are session constants (KM refresh rotates SEKs only);
    // a mid-session change can only be a corrupted or hostile message — and
    // the salt's first 8 bytes (the nonce base) are covered by no integrity
    // check, so accepting one would poison every subsequent decryption
    SaltChanged,
    CipherChanged(CipherType, CipherType),
    /// The SEK length is a session constant too: PBKEYLEN is negotiated once,
    /// during the handshake. A refresh at a different length is rejected like
    /// a changed salt or cipher ("KMX refresh came in with a DIFFERENT KEY
    /// LEN", libsrt crypto.cpp:207-211).
    KeyLengthChanged(KeySize, KeySize),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamEncryptionKeys {
    cipher: CipherType,
    salt: Salt,
    even_key: Option<EncryptionKey>,
    odd_key: Option<EncryptionKey>,
}

impl StreamEncryptionKeys {
    pub fn new_random(key_size: KeySize, cipher: CipherType, rng: &mut impl RngCore) -> Self {
        Self {
            cipher,
            salt: Salt::new_random(rng),
            even_key: Some(EncryptionKey::new_random(key_size, rng)),
            odd_key: Some(EncryptionKey::new_random(key_size, rng)),
        }
    }

    pub fn salt(&self) -> &Salt {
        &self.salt
    }

    pub fn cipher(&self) -> CipherType {
        self.cipher
    }

    /// The negotiated key length — for keys unwrapped from a peer's key
    /// material this is the peer's PBKEYLEN, which this side adopts.
    pub fn key_size(&self) -> KeySize {
        let key = self.even_key.as_ref().or(self.odd_key.as_ref());
        key.and_then(|key| KeySize::try_from_sek_len(key.len()))
            .unwrap_or(KeySize::Unspecified)
    }

    pub fn commission_next_key(
        &mut self,
        active_sek: DataEncryption,
        key_settings: &KeySettings,
        rng: &mut impl RngCore,
    ) -> Option<KeyingMaterialMessage> {
        use DataEncryption::*;
        match active_sek {
            Even => self.odd_key = Some(EncryptionKey::new_random(key_settings.key_size, rng)),
            Odd => self.even_key = Some(EncryptionKey::new_random(key_settings.key_size, rng)),
            None => return Option::None,
        }
        self.wrap_with(key_settings)
    }

    pub fn first_active_sek(&self) -> DataEncryption {
        if self.even_key.is_some() {
            DataEncryption::Even
        } else if self.odd_key.is_some() {
            DataEncryption::Odd
        } else {
            DataEncryption::None
        }
    }

    pub fn unwrap_from(
        key_settings: &KeySettings,
        key_material: &KeyingMaterialMessage,
    ) -> Result<Self, KeyMaterialError> {
        use KeyMaterialError::*;
        // TODO: revisit errors, KeyingMaterialMessage has a lot of fields that ought be validated
        if !matches!(key_material.cipher, CipherType::Ctr | CipherType::Gcm) {
            return Err(UnsupportedCipher(key_material.cipher));
        }
        let salt = Salt::try_from(key_material.salt.as_slice()).map_err(|_| InvalidSaltLength)?;

        // a message with no key flags carries no keys at all (the parser then
        // yields just the 8-byte wrap IV) — reject it before AES key unwrap,
        // which requires at least one wrapped block
        if (key_material.key_flags & (KeyFlags::EVEN | KeyFlags::ODD)).is_empty() {
            return Err(NoKeys);
        }

        // PBKEYLEN negotiation: the SEK length is the one in the message, not
        // the local setting — the local PBKEYLEN only influenced what this side
        // advertised in the handshake. libsrt derives it the same way
        // (hcryptMsg_KM_GetSekLen) and overwrites its own key length with it
        // unconditionally (crypto.cpp:205-220). The length is attacker
        // controlled, so it must divide evenly and name a real AES key size.
        // (at least one key flag is set, so the count is never zero)
        let key_count = key_material.key_flags.bits().count_ones() as usize;
        let keys_len = key_material.wrapped_keys.len().saturating_sub(8);
        let sek_len = keys_len / key_count;
        // the keys must account for the whole message (a too-short message
        // leaves keys_len at 0, which no key size matches)
        let key_size =
            KeySize::try_from_sek_len(sek_len).filter(|_| sek_len * key_count == keys_len);
        let key_size = match key_size {
            Some(key_size) => key_size,
            None => {
                return Err(KeyMaterialError::InvalidKeyFlags(
                    key_material.key_flags,
                    key_settings.key_size,
                    key_material.wrapped_keys.len(),
                ))
            }
        };
        // the key encryption key is derived at the adopted length, like the
        // reference implementation's single keylen for both contexts
        let kek = KeyEncryptionKey::new(
            &KeySettings {
                key_size,
                passphrase: key_settings.passphrase.clone(),
            },
            &salt,
        );

        let wrapped_keys = key_material.wrapped_keys.as_slice();
        let keys = kek
            .decrypt_wrapped_keys(wrapped_keys)
            .map_err(InvalidInitializationVector)?;

        let key_flags = key_material.key_flags;
        let key_size = kek.len();
        let even_key = if key_flags.contains(KeyFlags::EVEN) {
            Some(EncryptionKey::try_from(&keys[0..key_size]).unwrap())
        } else {
            None
        };
        let odd_key = if key_flags.contains(KeyFlags::ODD) {
            Some(EncryptionKey::try_from(&keys[keys.len() - key_size..]).unwrap())
        } else {
            None
        };

        Ok(StreamEncryptionKeys {
            cipher: key_material.cipher,
            salt,
            even_key,
            odd_key,
        })
    }

    pub fn wrap_with(&self, key_settings: &KeySettings) -> Option<KeyingMaterialMessage> {
        let kek = KeyEncryptionKey::new(key_settings, &self.salt);

        let mut keys = Vec::new();
        if let Some(k) = &self.even_key {
            keys.extend(k.as_bytes());
        }
        if let Some(k) = &self.odd_key {
            keys.extend(k.as_bytes());
        }

        let wrapped_keys = kek.encrypt_wrapped_keys(keys.as_slice());

        Some(KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags: match (&self.even_key, &self.odd_key) {
                (Some(_), Some(_)) => KeyFlags::EVEN | KeyFlags::ODD,
                (Some(_), None) => KeyFlags::EVEN,
                (None, Some(_)) => KeyFlags::ODD,
                (None, None) => return None,
            },
            keki: 0, // xxx
            cipher: self.cipher,
            auth: match self.cipher {
                CipherType::Gcm => Auth::AesGcm,
                _ => Auth::None,
            },
            salt: self.salt.as_slice().to_vec(),
            wrapped_keys,
        })
    }

    fn apply_ctr_keystream(&self, sek: &EncryptionKey, seq_number: SeqNumber, data: &mut [u8]) {
        let iv = self.salt.generate_strean_iv_for(seq_number);
        let nonce = iv.as_bytes();
        use EncryptionKey::*;
        match sek {
            Bytes16(key) => Aes128Ctr::new(key.into(), nonce[..].into()).apply_keystream(data),
            Bytes24(key) => Aes192Ctr::new(key.into(), nonce[..].into()).apply_keystream(data),
            Bytes32(key) => Aes256Ctr::new(key.into(), nonce[..].into()).apply_keystream(data),
        };
    }

    /// Decrypt a payload in place. For GCM, `aad` is the packet's wire header
    /// (see [`DataPacket::aad`]) and the payload must end with the 16-byte
    /// authentication tag, which is verified and stripped.
    /// Returns the plaintext length, or None on failure.
    pub fn decrypt(
        &self,
        sek_selection: DataEncryption,
        seq_number: SeqNumber,
        aad: &[u8; 16],
        data: &mut BytesMut,
    ) -> Option<usize> {
        let sek = self.get_key(sek_selection)?;
        match self.cipher {
            CipherType::Ctr => {
                self.apply_ctr_keystream(sek, seq_number, data.as_mut());
                Some(data.len())
            }
            CipherType::Gcm => {
                if data.len() < GCM_TAG_SIZE {
                    return None;
                }
                let tag_offset = data.len() - GCM_TAG_SIZE;
                let tag = Tag::clone_from_slice(&data[tag_offset..]);
                data.truncate(tag_offset);

                let nonce = self.salt.generate_gcm_nonce_for(seq_number);
                use EncryptionKey::*;
                let result = match sek {
                    Bytes16(key) => Aes128Gcm::new(key.into()).decrypt_in_place_detached(
                        (&nonce).into(),
                        aad,
                        data.as_mut(),
                        &tag,
                    ),
                    Bytes24(key) => Aes192Gcm::new(key.into()).decrypt_in_place_detached(
                        (&nonce).into(),
                        aad,
                        data.as_mut(),
                        &tag,
                    ),
                    Bytes32(key) => Aes256Gcm::new(key.into()).decrypt_in_place_detached(
                        (&nonce).into(),
                        aad,
                        data.as_mut(),
                        &tag,
                    ),
                };
                result.ok()?;
                Some(data.len())
            }
            _ => None,
        }
    }

    /// Encrypt a payload in place. For GCM, `aad` is the packet's wire header
    /// (see [`DataPacket::aad`]) and the 16-byte authentication tag is
    /// appended to the payload.
    /// Returns the resulting payload length, or None on failure.
    pub fn encrypt(
        &self,
        sek_selection: DataEncryption,
        seq_number: SeqNumber,
        aad: &[u8; 16],
        data: &mut BytesMut,
    ) -> Option<usize> {
        let sek = self.get_key(sek_selection)?;
        match self.cipher {
            CipherType::Ctr => {
                self.apply_ctr_keystream(sek, seq_number, data.as_mut());
                Some(data.len())
            }
            CipherType::Gcm => {
                let nonce = self.salt.generate_gcm_nonce_for(seq_number);
                use EncryptionKey::*;
                let tag = match sek {
                    Bytes16(key) => Aes128Gcm::new(key.into()).encrypt_in_place_detached(
                        (&nonce).into(),
                        aad,
                        data.as_mut(),
                    ),
                    Bytes24(key) => Aes192Gcm::new(key.into()).encrypt_in_place_detached(
                        (&nonce).into(),
                        aad,
                        data.as_mut(),
                    ),
                    Bytes32(key) => Aes256Gcm::new(key.into()).encrypt_in_place_detached(
                        (&nonce).into(),
                        aad,
                        data.as_mut(),
                    ),
                }
                .ok()?;
                data.extend_from_slice(&tag);
                Some(data.len())
            }
            _ => None,
        }
    }

    fn get_key(&self, active: DataEncryption) -> Option<&EncryptionKey> {
        use crate::packet::DataEncryption::*;
        match active {
            Even => self.even_key.as_ref(),
            Odd => self.odd_key.as_ref(),
            None => Option::None,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use assert_matches::assert_matches;

    fn key_settings() -> KeySettings {
        KeySettings {
            key_size: KeySize::AES128,
            passphrase: "password123".into(),
        }
    }

    fn test_rng() -> impl RngCore {
        use rand_chacha::{rand_core::SeedableRng, ChaCha12Rng};
        ChaCha12Rng::seed_from_u64(1)
    }

    #[test]
    fn wrap_keys() {
        let salt = b"\x00\x00\x00\x00\x00\x00\x00\x00\x85\x2c\x3c\xcd\x02\x65\x1a\x22";
        let stream_encryption = StreamEncryptionKeys {
            cipher: CipherType::Ctr,
            salt: Salt::try_from(salt).unwrap(),
            odd_key: None,
            even_key: EncryptionKey::try_from(b"\r\xab\xc8n/2\xb4\xa7\xb9\xbb\xa2\xf31*\xe4\"")
                .ok(),
        };

        let kek = KeyEncryptionKey::new(&key_settings(), &stream_encryption.salt);
        assert_eq!(
            kek.as_bytes(),
            b"\xe9\xa0\xa4\x30\x2f\x59\xd0\x63\xc8\x83\x32\xbe\x35\x88\x82\x08"
        );

        let expected_wrapped_keys =
            b"31ea\x11\xe8\xb0P\xfe\x99\x9f\xd5h\xc2b\xfb\x1a3\xcc\xc8\x9cNw\xca";
        let expected_keying_material = KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags: KeyFlags::EVEN,
            keki: 0,
            cipher: CipherType::Ctr,
            auth: Auth::None,
            salt: salt.to_vec(),
            wrapped_keys: expected_wrapped_keys.to_vec(),
        };

        let keying_material = stream_encryption.wrap_with(&key_settings());
        assert_eq!(
            &keying_material.as_ref().unwrap().wrapped_keys[..],
            &expected_wrapped_keys[..]
        );

        assert_eq!(keying_material.unwrap(), expected_keying_material);
    }

    #[test]
    fn gcm_round_trip() {
        let keys =
            StreamEncryptionKeys::new_random(KeySize::AES256, CipherType::Gcm, &mut test_rng());
        let seq = SeqNumber(1234);
        let aad = [7u8; 16];
        let plaintext = b"a most secret message";

        let mut data = BytesMut::from(&plaintext[..]);
        let encrypted_len = keys
            .encrypt(DataEncryption::Even, seq, &aad, &mut data)
            .unwrap();
        assert_eq!(encrypted_len, plaintext.len() + GCM_TAG_SIZE);
        assert_ne!(&data[..plaintext.len()], &plaintext[..]);

        let decrypted_len = keys
            .decrypt(DataEncryption::Even, seq, &aad, &mut data)
            .unwrap();
        assert_eq!(decrypted_len, plaintext.len());
        assert_eq!(&data[..], &plaintext[..]);
    }

    #[test]
    fn gcm_rejects_tampering() {
        let keys =
            StreamEncryptionKeys::new_random(KeySize::AES128, CipherType::Gcm, &mut test_rng());
        let seq = SeqNumber(42);
        let aad = [1u8; 16];

        let encrypt = |aad: &[u8; 16]| {
            let mut data = BytesMut::from(&b"hello"[..]);
            keys.encrypt(DataEncryption::Even, seq, aad, &mut data)
                .unwrap();
            data
        };

        // tampered ciphertext
        let mut data = encrypt(&aad);
        data[0] ^= 0xff;
        assert_eq!(
            keys.decrypt(DataEncryption::Even, seq, &aad, &mut data),
            None
        );

        // tampered tag
        let mut data = encrypt(&aad);
        let last = data.len() - 1;
        data[last] ^= 0xff;
        assert_eq!(
            keys.decrypt(DataEncryption::Even, seq, &aad, &mut data),
            None
        );

        // tampered header (AAD)
        let mut data = encrypt(&aad);
        let other_aad = [2u8; 16];
        assert_eq!(
            keys.decrypt(DataEncryption::Even, seq, &other_aad, &mut data),
            None
        );

        // truncated payload (shorter than the tag)
        let mut data = BytesMut::from(&b"short"[..]);
        assert_eq!(
            keys.decrypt(DataEncryption::Even, seq, &aad, &mut data),
            None
        );
    }

    #[test]
    fn gcm_keying_material_round_trip() {
        // keying material for a GCM stream declares cipher=4/auth=1 and
        // survives wrap/unwrap with the cipher preserved
        let keys =
            StreamEncryptionKeys::new_random(KeySize::AES128, CipherType::Gcm, &mut test_rng());
        let km = keys.wrap_with(&key_settings()).unwrap();
        assert_eq!(km.cipher, CipherType::Gcm);
        assert_eq!(km.auth, Auth::AesGcm);

        let unwrapped = StreamEncryptionKeys::unwrap_from(&key_settings(), &km).unwrap();
        assert_eq!(unwrapped, keys);
    }

    #[test]
    fn bad_password() {
        let key_settings = &KeySettings {
            key_size: KeySize::AES128,
            passphrase: "badpassword".into(),
        };
        let key_material = KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags: KeyFlags::ODD,
            keki: 0,
            cipher: CipherType::Ctr,
            auth: Auth::None,
            salt: b"\x00\x00\x00\x00\x00\x00\x00\x00\x85\x2c\x3c\xcd\x02\x65\x1a\x22"[..].into(),
            wrapped_keys: b"31ea\x11\xe8\xb0P\xfe\x99\x9f\xd5h\xc2b\xfb\x1a3\xcc\xc8\x9cNw\xca"[..]
                .into(),
        };

        let res = StreamEncryptionKeys::unwrap_from(key_settings, &key_material);

        assert_matches!(res, Err(_));
    }

    #[test]
    fn no_keys() {
        // a single bit flip can zero the key-flags byte on the wire; the parser
        // then yields a self-consistent message with 8 bytes of wrapped-key
        // material and no keys, which must be rejected, not panic in aes_unwrap
        let key_material = KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags: KeyFlags::empty(),
            keki: 0,
            cipher: CipherType::Ctr,
            auth: Auth::None,
            salt: b"\x00\x00\x00\x00\x00\x00\x00\x00\x85\x2c\x3c\xcd\x02\x65\x1a\x22"[..].into(),
            wrapped_keys: b"\x11\xe8\xb0P\xfe\x99\x9f\xd5"[..].into(),
        };

        let res = StreamEncryptionKeys::unwrap_from(&key_settings(), &key_material);

        assert_eq!(res, Err(KeyMaterialError::NoKeys));
    }

    #[test]
    fn adopts_peer_key_size() {
        // PBKEYLEN negotiation: the key length that matters is the one in the
        // key material, not the local setting. libsrt's responder overwrites
        // its own key length with the received SEK length unconditionally
        // ("it doesn't make sense to somehow keep the original setting because
        // it will only make KMX impossible" — crypto.cpp:205-220), so an
        // AES-256 peer must be unwrapped as AES-256 whether the local PBKEYLEN
        // is 0 (Unspecified) or an explicit, differing value.
        let peer = KeySettings {
            key_size: KeySize::AES256,
            passphrase: "password123".into(),
        };
        let keys =
            StreamEncryptionKeys::new_random(KeySize::AES256, CipherType::Ctr, &mut test_rng());
        let km = keys.wrap_with(&peer).unwrap();

        for local_size in [KeySize::Unspecified, KeySize::AES128, KeySize::AES256] {
            let local = KeySettings {
                key_size: local_size,
                passphrase: "password123".into(),
            };
            let unwrapped = StreamEncryptionKeys::unwrap_from(&local, &km).unwrap();
            assert_eq!(unwrapped, keys, "local PBKEYLEN {local_size:?}");
            assert_eq!(unwrapped.key_size(), KeySize::AES256);
        }
    }

    #[test]
    fn rejects_implausible_key_size() {
        // the SEK length is derived from the wrapped-key length, which is
        // attacker-controlled: only 16/24/32 may be accepted
        let make = |key_flags: KeyFlags, wrapped_len: usize| KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags,
            keki: 0,
            cipher: CipherType::Ctr,
            auth: Auth::None,
            salt: b"\x00\x00\x00\x00\x00\x00\x00\x00\x85\x2c\x3c\xcd\x02\x65\x1a\x22"[..].into(),
            wrapped_keys: vec![0u8; wrapped_len],
        };

        // 20-byte "key"
        assert_matches!(
            StreamEncryptionKeys::unwrap_from(&key_settings(), &make(KeyFlags::EVEN, 8 + 20)),
            Err(KeyMaterialError::InvalidKeyFlags(..))
        );
        // two keys that don't divide evenly
        assert_matches!(
            StreamEncryptionKeys::unwrap_from(
                &key_settings(),
                &make(KeyFlags::EVEN | KeyFlags::ODD, 8 + 33)
            ),
            Err(KeyMaterialError::InvalidKeyFlags(..))
        );
        // no key bytes at all
        assert_matches!(
            StreamEncryptionKeys::unwrap_from(&key_settings(), &make(KeyFlags::EVEN, 8)),
            Err(KeyMaterialError::InvalidKeyFlags(..))
        );
    }

    #[test]
    fn wrap_key2() {
        let salt = b"\x00\x00\x00\x00\x00\x00\x00\x00n\xd5+\x196\nq8";
        let stream_encryption = StreamEncryptionKeys {
            cipher: CipherType::Ctr,
            salt: Salt::try_from(salt).unwrap(),
            odd_key: EncryptionKey::try_from(b"\r\xab\xc8n/2\xb4\xa7\xb9\xbb\xa2\xf31*\xe4\"").ok(),
            even_key: None,
        };

        let kek = KeyEncryptionKey::new(&key_settings(), &stream_encryption.salt);
        assert_eq!(
            kek.as_bytes(),
            b"\xde#\x1b\xfd9\x93z\xfb\xc3w\xa7\x80\xee\x80'\xa3"
        );

        let keying_material = KeyingMaterialMessage {
            pt: PacketType::KeyingMaterial,
            key_flags: KeyFlags::ODD,
            keki: 0,
            cipher: CipherType::Ctr,
            auth: Auth::None,
            salt: salt.to_vec(),
            wrapped_keys: b"U\x06\xe9\xfd\xdfd\xf1'nr\xf4\xe9f\x81#(\xb7\xb5D\x19{\x9b\xcdx"
                .to_vec(),
        };

        let stream_encryption =
            StreamEncryptionKeys::unwrap_from(&key_settings(), &keying_material).unwrap();

        assert_eq!(
            stream_encryption.wrap_with(&key_settings()),
            Some(keying_material)
        );
    }
}
