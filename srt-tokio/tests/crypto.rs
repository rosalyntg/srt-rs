use std::{
    io,
    time::{Duration, Instant},
};

use srt_protocol::options::{CryptoMode, KeyNegotiation};
use srt_tokio::SrtSocket;

use assert_matches::assert_matches;
use bytes::Bytes;
use futures::{SinkExt, TryStreamExt};
use log::info;
use tokio::{select, spawn, time::sleep};

async fn test_crypto(size: u16) {
    let sender = SrtSocket::builder()
        .encryption(size, "password123")
        .listen_on(":2000");

    let recvr = SrtSocket::builder()
        .encryption(size, "password123")
        .call("127.0.0.1:2000", None);

    let t = spawn(async move {
        let mut sender = sender.await.unwrap();
        sender
            .send((Instant::now(), Bytes::from("Hello")))
            .await
            .unwrap();
        info!("Sent!");
        sleep(Duration::from_secs(1)).await;
        sender.close().await.unwrap();
        info!("Sender closed");
    });

    let mut recvr = recvr.await.unwrap();
    let (_, by) = recvr.try_next().await.unwrap().unwrap();
    info!("Got data");
    assert_eq!(&by[..], b"Hello");
    recvr.close().await.unwrap();
    info!("Receiver closed");
    t.await.unwrap();
}

#[tokio::test]
async fn crypto_exchange() {
    let _ = pretty_env_logger::try_init();

    test_crypto(16).await;
    sleep(Duration::from_millis(100)).await;
    test_crypto(24).await;
    sleep(Duration::from_millis(100)).await;
    test_crypto(32).await;
}

#[tokio::test]
async fn gcm_exchange() {
    // both sides explicitly AES-GCM
    let sender = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.crypto_mode = CryptoMode::Gcm)
        .listen_on(":2010");

    let recvr = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.crypto_mode = CryptoMode::Gcm)
        .call("127.0.0.1:2010", None);

    let t = spawn(async move {
        let mut sender = sender.await.unwrap();
        sender
            .send((Instant::now(), Bytes::from("Hello")))
            .await
            .unwrap();
        sleep(Duration::from_secs(1)).await;
        sender.close().await.unwrap();
    });

    let mut recvr = recvr.await.unwrap();
    let (_, by) = recvr.try_next().await.unwrap().unwrap();
    assert_eq!(&by[..], b"Hello");
    recvr.close().await.unwrap();
    t.await.unwrap();
}

#[tokio::test]
async fn gcm_caller_auto_listener() {
    // an Auto listener accepts whichever mode the caller requests
    let listener = SrtSocket::builder()
        .encryption(16, "password123")
        .listen_on(":2011");

    let caller = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.crypto_mode = CryptoMode::Gcm)
        .call("127.0.0.1:2011", None);

    let t = spawn(async move {
        let mut listener = listener.await.unwrap();
        let (_, by) = listener.try_next().await.unwrap().unwrap();
        assert_eq!(&by[..], b"Hello");
        listener.close().await.unwrap();
    });

    let mut caller = caller.await.unwrap();
    caller
        .send((Instant::now(), Bytes::from("Hello")))
        .await
        .unwrap();
    sleep(Duration::from_secs(1)).await;
    caller.close().await.unwrap();
    t.await.unwrap();
}

#[tokio::test]
async fn gcm_caller_ctr_listener_rejected() {
    // a listener pinned to CTR rejects a GCM caller with the Crypto reason,
    // regardless of enforced encryption
    let listener = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.crypto_mode = CryptoMode::Ctr)
        .listen_on(":2012");

    let caller = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.crypto_mode = CryptoMode::Gcm)
        .call("127.0.0.1:2012", None);

    let listener_fut = spawn(async move {
        listener.await.unwrap();
    });

    let res = caller.await;
    assert_matches!(res, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused);

    assert_matches!(
        tokio::time::timeout(Duration::from_millis(100), listener_fut).await,
        Err(_)
    );
}

#[tokio::test]
async fn bad_password_listen() {
    let listener = SrtSocket::builder()
        .encryption(16, "password1234")
        .listen_on(":3000");

    let caller = SrtSocket::builder()
        .encryption(16, "password123")
        .call("127.0.0.1:3000", None);

    let listener_fut = spawn(async move {
        listener.await.unwrap();
    });

    let res = caller.await;
    assert_matches!(res, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused);

    assert_matches!(
        tokio::time::timeout(Duration::from_millis(100), listener_fut).await,
        Err(_)
    );
}

#[tokio::test]
async fn encrypted_caller_unencrypted_listener() {
    // formerly panicked the listener with unimplemented!("expected no secrets")
    let listener = SrtSocket::builder().listen_on(":3010");

    let caller = SrtSocket::builder()
        .encryption(16, "password123")
        .call("127.0.0.1:3010", None);

    let listener_fut = spawn(async move {
        listener.await.unwrap();
    });

    let res = caller.await;
    assert_matches!(res, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused);

    assert_matches!(
        tokio::time::timeout(Duration::from_millis(100), listener_fut).await,
        Err(_)
    );
}

#[tokio::test]
async fn unencrypted_caller_encrypted_listener() {
    let listener = SrtSocket::builder()
        .encryption(16, "password123")
        .listen_on(":3011");

    let caller = SrtSocket::builder().call("127.0.0.1:3011", None);

    let listener_fut = spawn(async move {
        listener.await.unwrap();
    });

    let res = caller.await;
    assert_matches!(res, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused);

    assert_matches!(
        tokio::time::timeout(Duration::from_millis(100), listener_fut).await,
        Err(_)
    );
}

#[tokio::test]
async fn allow_asymmetric_unencrypted_caller_encrypted_listener() {
    // SRTO_ENFORCEDENCRYPTION=false on both sides: a keyless caller may
    // connect to a keyed listener; no key material is exchanged, so data
    // flows unencrypted
    let listener = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.key_negotiation = KeyNegotiation::AllowAsymmetric)
        .listen_on(":3012");

    let caller = SrtSocket::builder()
        .set(|o| o.encryption.key_negotiation = KeyNegotiation::AllowAsymmetric)
        .call("127.0.0.1:3012", None);

    let t = spawn(async move {
        let mut listener = listener.await.unwrap();
        let (_, by) = listener.try_next().await.unwrap().unwrap();
        assert_eq!(&by[..], b"Hello");
        listener.close().await.unwrap();
    });

    let mut caller = caller.await.unwrap();
    caller
        .send((Instant::now(), Bytes::from("Hello")))
        .await
        .unwrap();
    sleep(Duration::from_secs(1)).await;
    caller.close().await.unwrap();
    t.await.unwrap();
}

#[tokio::test]
async fn allow_asymmetric_encrypted_caller_unencrypted_listener() {
    // SRTO_ENFORCEDENCRYPTION=false on both sides: a keyed caller may
    // connect to a keyless listener; the listener's (unencrypted) data is
    // received by the keyed caller
    let listener = SrtSocket::builder()
        .set(|o| o.encryption.key_negotiation = KeyNegotiation::AllowAsymmetric)
        .listen_on(":3013");

    let caller = SrtSocket::builder()
        .encryption(16, "password123")
        .set(|o| o.encryption.key_negotiation = KeyNegotiation::AllowAsymmetric)
        .call("127.0.0.1:3013", None);

    let t = spawn(async move {
        let mut listener = listener.await.unwrap();
        listener
            .send((Instant::now(), Bytes::from("Hello")))
            .await
            .unwrap();
        sleep(Duration::from_secs(1)).await;
        listener.close().await.unwrap();
    });

    let mut caller = caller.await.unwrap();
    let (_, by) = caller.try_next().await.unwrap().unwrap();
    assert_eq!(&by[..], b"Hello");
    caller.close().await.unwrap();
    t.await.unwrap();
}

#[tokio::test]
async fn bad_password_rendezvous() {
    let a = SrtSocket::builder()
        .local_port(5301)
        .encryption(16, "password1234")
        .rendezvous("127.0.0.1:5300");

    let b = SrtSocket::builder()
        .encryption(16, "password123")
        .local_port(5300)
        .rendezvous("127.0.0.1:5301");

    let result = select!(
        r = a => r,
        r = b => r
    );

    assert_matches!(result, Err(e) if e.kind() == io::ErrorKind::ConnectionRefused);
}
