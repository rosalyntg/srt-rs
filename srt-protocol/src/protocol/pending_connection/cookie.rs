use std::{
    collections::hash_map::DefaultHasher,
    fmt::{self, Debug, Formatter},
    hash::{Hash, Hasher},
    net::SocketAddr,
};

use rand::RngCore;

/// A per-listener secret that keys SYN cookie generation, so that an
/// off-path attacker cannot predict cookies
#[derive(Clone, Eq, PartialEq)]
pub struct CookieSecret([u8; 16]);

impl CookieSecret {
    pub fn new_random(rng: &mut impl RngCore) -> Self {
        let mut secret = [0; 16];
        rng.fill_bytes(&mut secret[..]);
        Self(secret)
    }
}

impl From<[u8; 16]> for CookieSecret {
    fn from(secret: [u8; 16]) -> Self {
        Self(secret)
    }
}

impl Debug for CookieSecret {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("CookieSecret").finish()
    }
}

/// Generate a SYN cookie: a pure function of a per-listener secret, the peer
/// address, and the current minute (see [`ConnInitSettings::cookie_epoch_mins`]).
/// The secret keys the hash so that an off-path attacker cannot predict
/// cookies; the epoch rotates them every minute.
///
/// [`ConnInitSettings::cookie_epoch_mins`]: crate::settings::ConnInitSettings::cookie_epoch_mins
pub fn gen_cookie(secret: &CookieSecret, saddr: &SocketAddr, epoch_mins: u64) -> i32 {
    let mut hasher = DefaultHasher::new();
    // DefaultHasher has a fixed key, so the secret must be the first input
    secret.0.hash(&mut hasher);
    saddr.hash(&mut hasher);
    epoch_mins.hash(&mut hasher);

    hasher.finish() as u32 as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> CookieSecret {
        CookieSecret::from([7; 16])
    }

    #[test]
    fn cookie_is_a_pure_function() {
        let addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        assert_eq!(
            gen_cookie(&secret(), &addr, 1234),
            gen_cookie(&secret(), &addr, 1234)
        );
    }

    #[test]
    fn cookie_rotates_with_time() {
        // formerly the epoch seconds were multiplied by 60 instead of
        // divided, so the cookie changed every second instead of every minute
        let addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        assert_ne!(
            gen_cookie(&secret(), &addr, 1234),
            gen_cookie(&secret(), &addr, 1235)
        );
    }

    #[test]
    fn cookie_differs_by_address() {
        let a: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2001".parse().unwrap();
        assert_ne!(
            gen_cookie(&secret(), &a, 1234),
            gen_cookie(&secret(), &b, 1234)
        );
    }

    #[test]
    fn cookie_does_not_leak_through_debug() {
        assert_eq!(format!("{:?}", secret()), "CookieSecret");
    }

    #[test]
    fn cookie_differs_by_secret() {
        // formerly keyed by DefaultHasher's fixed key: predictable off-path
        let addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        assert_ne!(
            gen_cookie(&secret(), &addr, 1234),
            gen_cookie(&CookieSecret::from([8; 16]), &addr, 1234)
        );
    }
}
