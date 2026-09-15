use std::{
    collections::hash_map::RandomState,
    hash::{BuildHasher, Hash, Hasher},
    net::SocketAddr,
    sync::OnceLock,
    time::{SystemTime, UNIX_EPOCH},
};

/// Process-wide random hasher key: SYN cookies must not be predictable by an
/// off-path attacker, so they are keyed with a random per-process secret
fn hasher_key() -> &'static RandomState {
    static KEY: OnceLock<RandomState> = OnceLock::new();
    KEY.get_or_init(RandomState::new)
}

pub fn gen_cookie(saddr: &SocketAddr) -> i32 {
    let epoch_mins = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time was before the the unix epoch!!!")
        .as_secs()
        / 60;

    gen_cookie_at(saddr, epoch_mins)
}

fn gen_cookie_at(saddr: &SocketAddr, epoch_mins: u64) -> i32 {
    let mut hasher = hasher_key().build_hasher();
    saddr.hash(&mut hasher);
    epoch_mins.hash(&mut hasher);

    hasher.finish() as u32 as i32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_is_stable_within_a_minute() {
        let addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        assert_eq!(gen_cookie_at(&addr, 1234), gen_cookie_at(&addr, 1234));
    }

    #[test]
    fn cookie_rotates_with_time() {
        // formerly the epoch seconds were multiplied by 60 instead of
        // divided, so the cookie changed every second instead of every minute
        let addr: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        assert_ne!(gen_cookie_at(&addr, 1234), gen_cookie_at(&addr, 1235));
    }

    #[test]
    fn cookie_differs_by_address() {
        let a: SocketAddr = "127.0.0.1:2000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:2001".parse().unwrap();
        assert_ne!(gen_cookie_at(&a, 1234), gen_cookie_at(&b, 1234));
    }
}
