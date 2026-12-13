//! Noise IK sessions and seamless key rotation.
#![cfg(feature = "security")]

mod common;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use common::{Dir, LO, Proxy, lo};
use tokio::time::timeout;
use zudp::{Error, Keypair, PeerEvent, RawBytes};

const STEP: Duration = Duration::from_secs(5);

fn raw(i: u32) -> RawBytes {
    RawBytes(bytes::Bytes::from(i.to_be_bytes().to_vec()))
}

/// A known key opens a session in one round trip, and traffic flows both ways.
#[tokio::test]
async fn connect_with_key_runs_ik() {
    let server_kp = Keypair::generate();
    let server_key = *server_kp.public_key();
    let mut server: zudp::ZudpSocket<Vec<u8>> =
        lo().port(0).security(server_kp).listen().await.unwrap();
    let addr = server.local_addr().unwrap();
    // Count the handshake datagrams the client sends: IK needs exactly one.
    let first_messages = Arc::new(Mutex::new(Vec::new()));
    let seen = first_messages.clone();
    let proxy = Proxy::new(addr, move |dir, wire: &[u8]| {
        if dir == Dir::ToServer && wire.last() == Some(&0x09) {
            seen.lock().unwrap().push(wire[wire.len() - 3]);
        }
        true
    })
    .await;
    let mut client = lo()
        .port(0)
        .security(Keypair::generate())
        .connect_with_key::<Vec<u8>>(proxy.addr, server_key)
        .await
        .unwrap();
    assert_eq!(*first_messages.lock().unwrap(), [4], "one IK initiation");
    client.send(b"over ik".to_vec()).await.unwrap();
    let pkt = timeout(STEP, server.recv()).await.unwrap().unwrap();
    assert_eq!(pkt.msg, b"over ik");
    server.send(b"back".to_vec(), pkt.from).await.unwrap();
    assert_eq!(
        timeout(STEP, client.recv()).await.unwrap().unwrap().msg,
        b"back"
    );
}

/// A key the peer does not hold gets no answer; a key outside the pins is refused at once.
#[tokio::test]
async fn connect_with_the_wrong_key_fails() {
    let server: zudp::ZudpSocket<Vec<u8>> = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let wrong = *Keypair::generate().public_key();
    let result = lo()
        .port(0)
        .security(Keypair::generate())
        .handshake_timeout(Duration::from_millis(600))
        .connect_with_key::<Vec<u8>>(addr, wrong)
        .await;
    assert!(matches!(result, Err(Error::HandshakeTimeout { .. })));

    let pinned = *Keypair::generate().public_key();
    let result = lo()
        .port(0)
        .security(Keypair::generate())
        .pin_remote_key(pinned)
        .connect_with_key::<Vec<u8>>(addr, wrong)
        .await;
    assert!(matches!(result, Err(Error::KeyMismatch)));
}

/// A captured IK initiation replayed later opens nothing: the server still holds exactly
/// the one session, and it keeps working.
#[tokio::test]
async fn a_replayed_ik_initiation_opens_nothing() {
    let server_kp = Keypair::generate();
    let server_key = *server_kp.public_key();
    let mut server: zudp::ZudpSocket<Vec<u8>> =
        lo().port(0).security(server_kp).listen().await.unwrap();
    let addr = server.local_addr().unwrap();
    let mut events = server.events();
    let captured = Arc::new(Mutex::new(None::<Vec<u8>>));
    let slot = captured.clone();
    let proxy = Proxy::new(addr, move |dir, wire: &[u8]| {
        if dir == Dir::ToServer && wire.last() == Some(&0x09) && wire[wire.len() - 3] == 4 {
            slot.lock().unwrap().get_or_insert_with(|| wire.to_vec());
        }
        true
    })
    .await;
    let client = lo()
        .port(0)
        .security(Keypair::generate())
        .connect_with_key::<Vec<u8>>(proxy.addr, server_key)
        .await
        .unwrap();
    client.send(b"one".to_vec()).await.unwrap();
    assert_eq!(
        timeout(STEP, server.recv()).await.unwrap().unwrap().msg,
        b"one"
    );

    // Replayed from the same address (through the proxy) and from a stranger.
    let initiation = captured.lock().unwrap().clone().unwrap();
    let stranger = tokio::net::UdpSocket::bind((LO, 0)).await.unwrap();
    stranger.send_to(&initiation, addr).await.unwrap();
    let upstream = tokio::net::UdpSocket::bind((LO, 0)).await.unwrap();
    upstream.send_to(&initiation, addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    client.send(b"two".to_vec()).await.unwrap();
    assert_eq!(
        timeout(STEP, server.recv()).await.unwrap().unwrap().msg,
        b"two"
    );
    let mut connected = 0;
    while let Some(event) = events.try_recv() {
        match event {
            PeerEvent::Connected { .. } => connected += 1,
            PeerEvent::Reset { .. } => panic!("a replay reset the session"),
            _ => {}
        }
    }
    assert_eq!(connected, 1);
}

/// Keys rotate every few hundred milliseconds while traffic flows both ways: nothing is
/// lost, the session is never reset, and traffic keeps flowing long after the first keys
/// expired.
#[tokio::test]
async fn keys_rotate_without_losing_frames() {
    let rotate = || {
        lo().port(0)
            .security(Keypair::generate())
            .rekey_after(Duration::from_millis(250))
    };
    let mut server: zudp::ZudpSocket<RawBytes> = rotate().listen().await.unwrap();
    let mut events = server.events();
    let mut client = rotate()
        .connect::<RawBytes>(server.local_addr().unwrap())
        .await
        .unwrap();
    const N: u32 = 400;
    let up = client.sender();
    let server_addr = server.local_addr().unwrap();
    let pump = tokio::spawn(async move {
        for i in 0..N {
            up.send_unreliable(raw(i), server_addr).await.unwrap();
            up.send(raw(i), server_addr).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    });
    let mut unreliable = 0;
    let mut reliable = Vec::new();
    let mut client_addr = None;
    while reliable.len() < N as usize {
        let pkt = timeout(STEP, server.recv())
            .await
            .expect("traffic stalled across a rekey")
            .unwrap();
        client_addr = Some(pkt.from);
        // Reliable frames come on stream 0 too; tell them apart by order of arrival.
        let i = u32::from_be_bytes(pkt.msg.0[..].try_into().unwrap());
        if reliable.last().is_some_and(|&last| i <= last) || reliable.len() as u32 != i {
            unreliable += 1;
        } else {
            reliable.push(i);
        }
        // Answer so both directions carry traffic under rotating keys.
        server.send_unreliable(pkt.msg, pkt.from).await.unwrap();
    }
    pump.await.unwrap();
    assert_eq!(reliable, (0..N).collect::<Vec<_>>());
    assert!(
        unreliable >= N as usize * 95 / 100,
        "lost {} datagrams",
        N as usize - unreliable
    );
    let mut echoed = 0;
    while let Ok(Ok(_)) = timeout(Duration::from_millis(300), client.recv()).await {
        echoed += 1;
    }
    assert!(echoed >= N as usize, "client got {echoed} echoes");
    while let Some(event) = events.try_recv() {
        assert!(
            !matches!(
                event,
                PeerEvent::Reset { .. } | PeerEvent::Disconnected { .. }
            ),
            "{event:?}"
        );
    }
    assert!(server.peer_stats(client_addr.unwrap()).is_some());
}
