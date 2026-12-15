//! Graceful close: a peer that removes us or goes away says so, inside the session, and
//! the other end drops the session at once instead of waiting for its peer timeout.
#![cfg(feature = "security")]

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use common::{LO, Proxy, drain, lo};
use parking_lot::Mutex;
use tokio::{net::UdpSocket, time::timeout};
use zudp::{CloseReason, DisconnectReason, Error, Keypair, PeerAddr, PeerEvent, PeerEvents};

type Socket = zudp::ZudpSocket<Vec<u8>>;

/// Far beyond every wait below, so only a close can end a session in time.
const PEER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a close may take to arrive.
const PROMPTLY: Duration = Duration::from_millis(500);

async fn secure() -> Socket {
    lo().port(0)
        .security(Keypair::generate())
        .peer_timeout(PEER_TIMEOUT)
        .listen()
        .await
        .unwrap()
}

async fn connected(events: &mut PeerEvents) -> PeerAddr {
    timeout(Duration::from_secs(2), async {
        loop {
            if let PeerEvent::Connected { addr, .. } = events.recv().await.unwrap() {
                return addr;
            }
        }
    })
    .await
    .expect("no Connected event")
}

async fn disconnected(
    events: &mut PeerEvents,
    within: Duration,
) -> Option<(PeerAddr, DisconnectReason)> {
    timeout(within, async {
        loop {
            if let PeerEvent::Disconnected { addr, reason } = events.recv().await.unwrap() {
                return (addr, reason);
            }
        }
    })
    .await
    .ok()
}

#[tokio::test]
async fn removing_a_peer_closes_its_session_on_the_other_side() {
    let server = secure().await;
    let mut server_events = server.events();
    let client = secure().await;
    let to_server = client.connect(server.local_addr().unwrap()).await.unwrap();
    let to_client = connected(&mut server_events).await;

    assert!(client.remove_peer(to_server));
    assert_eq!(
        disconnected(&mut server_events, PROMPTLY).await,
        Some((to_client, DisconnectReason::Closed(CloseReason::Removed)))
    );
    assert!(server.peer_stats(to_client).is_none(), "state left behind");
    assert!(matches!(
        server.send(b"late".to_vec(), to_client).await,
        Err(Error::NoSession { .. })
    ));
}

#[tokio::test]
async fn dropping_the_socket_closes_every_session() {
    let server = secure().await;
    let mut server_events = server.events();
    let client = secure().await;
    client.connect(server.local_addr().unwrap()).await.unwrap();
    let to_client = connected(&mut server_events).await;

    drop(client);
    assert_eq!(
        disconnected(&mut server_events, PROMPTLY).await,
        Some((to_client, DisconnectReason::Closed(CloseReason::Shutdown)))
    );
}

#[tokio::test]
async fn a_closed_conn_stops_receiving_with_the_reason() {
    let server = secure().await;
    let mut server_events = server.events();
    let mut conn = lo()
        .port(0)
        .security(Keypair::generate())
        .peer_timeout(PEER_TIMEOUT)
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    let to_client = connected(&mut server_events).await;

    assert!(server.remove_peer(to_client));
    let ended = timeout(PROMPTLY, conn.recv())
        .await
        .expect("recv kept waiting");
    assert!(matches!(
        ended,
        Err(Error::PeerClosed {
            reason: CloseReason::Removed,
            ..
        })
    ));
}

/// A conn whose own socket drops the session stops receiving instead of waiting forever.
#[tokio::test]
async fn a_conn_whose_peer_was_removed_stops_receiving() {
    let server = secure().await;
    let mut conn = lo()
        .port(0)
        .security(Keypair::generate())
        .peer_timeout(PEER_TIMEOUT)
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    let peer = conn.peer();

    assert!(conn.sender().remove_peer(peer));
    let ended = timeout(PROMPTLY, conn.recv())
        .await
        .expect("recv kept waiting");
    assert!(
        matches!(ended, Err(Error::PeerRemoved { peer: removed }) if removed == peer),
        "{ended:?}"
    );
}

/// A `Close` in plaintext, or one sealed under a key nobody holds, ends nothing.
#[tokio::test]
async fn forged_and_plaintext_closes_are_ignored() {
    let mut server = secure().await;
    let mut server_events = server.events();
    let server_addr = server.local_addr().unwrap();
    let index = Arc::new(Mutex::new(None::<[u8; 4]>));
    let seen = index.clone();
    let proxy = Proxy::new(server_addr, move |dir, wire| {
        // The server's session index, on the trailer of the Secure frames sent to it.
        if dir == common::Dir::ToServer && wire.last() == Some(&0x0A) && wire.len() >= 13 {
            let at = wire.len() - 5;
            *seen.lock() = wire[at..at + 4].try_into().ok();
        }
        true
    })
    .await;
    let client = lo()
        .port(0)
        .security(Keypair::generate())
        .peer_timeout(PEER_TIMEOUT)
        .connect::<Vec<u8>>(proxy.addr)
        .await
        .unwrap();
    connected(&mut server_events).await;
    client.send(b"first".to_vec()).await.unwrap();
    assert_eq!(
        drain(&mut server, Duration::from_millis(200)).await.len(),
        1
    );
    let index = index.lock().expect("no secure frame seen");

    // Plaintext, from the client's own address and from a stranger.
    let plaintext = [2u8, 0x15];
    proxy.inject_to_server(&plaintext).await;
    let stranger = UdpSocket::bind((LO, 0)).await.unwrap();
    stranger.send_to(&plaintext, server_addr).await.unwrap();
    // A Secure frame for the live session index whose tag cannot verify.
    let mut forged = vec![2u8, 0x15];
    forged.extend_from_slice(&[0xAB; 16]);
    forged.extend_from_slice(&1_000_000u64.to_be_bytes());
    forged.extend_from_slice(&index);
    forged.push(0x0A);
    proxy.inject_to_server(&forged).await;
    stranger.send_to(&forged, server_addr).await.unwrap();

    assert_eq!(
        disconnected(&mut server_events, Duration::from_millis(300)).await,
        None
    );
    assert!(server.engine_stats().dropped_unauthenticated >= 2);
    client.send(b"still here".to_vec()).await.unwrap();
    assert_eq!(
        drain(&mut server, Duration::from_millis(200)).await.len(),
        1
    );
}

/// The `Close` frames of an old session are bound to its keys and index: replayed once a
/// new session with the same peer exists, they end nothing.
#[tokio::test]
async fn a_close_from_an_old_session_does_not_end_a_new_one() {
    let mut server = secure().await;
    let mut server_events = server.events();
    let capture = Arc::new(AtomicBool::new(false));
    let captured = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let (on, log) = (capture.clone(), captured.clone());
    let proxy = Proxy::new(server.local_addr().unwrap(), move |dir, wire| {
        if dir == common::Dir::ToServer && on.load(Ordering::Relaxed) {
            // A sealed `Close` is 31 bytes; anything else still in flight (a Pong) passes.
            if wire.len() != 31 {
                return true;
            }
            log.lock().push(wire.to_vec());
            return false;
        }
        true
    })
    .await;
    let client = secure().await;
    let to_server = client.connect(proxy.addr).await.unwrap();
    let to_client = connected(&mut server_events).await;

    // The close notices of the first session never reach the server: keep them.
    capture.store(true, Ordering::Relaxed);
    assert!(client.remove_peer(to_server));
    tokio::time::sleep(Duration::from_millis(100)).await;
    capture.store(false, Ordering::Relaxed);
    let closes = captured.lock().clone();
    assert_eq!(closes.len(), 3, "one datagram per close copy");

    // They are genuine: the first one ends the first session.
    proxy.inject_to_server(&closes[0]).await;
    assert_eq!(
        disconnected(&mut server_events, PROMPTLY).await,
        Some((to_client, DisconnectReason::Closed(CloseReason::Removed)))
    );

    // A second session with the same peer, from the same address, then every old close
    // again (one of them a replay).
    let to_server = client.connect(proxy.addr).await.unwrap();
    assert_eq!(connected(&mut server_events).await, to_client);
    for close in &closes {
        proxy.inject_to_server(close).await;
    }
    assert_eq!(
        disconnected(&mut server_events, Duration::from_millis(300)).await,
        None,
        "an old close ended the new session"
    );
    client
        .send(b"new session".to_vec(), to_server)
        .await
        .unwrap();
    let got = drain(&mut server, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].from, to_client);
}

/// Without security there is no session to close: nothing is sent, and the remote only
/// notices by its peer timeout, as before.
#[tokio::test]
async fn plain_sockets_send_no_close() {
    let server: Socket = lo().port(0).listen().await.unwrap();
    let mut server_events = server.events();
    let client: Socket = lo().port(0).listen().await.unwrap();
    let to_server = client.connect(server.local_addr().unwrap()).await.unwrap();
    client.send(b"hi".to_vec(), to_server).await.unwrap();
    connected(&mut server_events).await;
    assert!(client.remove_peer(to_server));
    assert_eq!(
        disconnected(&mut server_events, Duration::from_millis(300)).await,
        None
    );
}

#[tokio::test]
async fn closing_the_socket_ends_every_session_on_both_sides() {
    let server = secure().await;
    let mut server_events = server.events();
    let mut clients = Vec::new();
    for _ in 0..3 {
        let client = secure().await;
        client.connect(server.local_addr().unwrap()).await.unwrap();
        connected(&mut server_events).await;
        clients.push(client);
    }
    let mut client_events: Vec<PeerEvents> = clients.iter().map(Socket::events).collect();

    server.close().await;
    for _ in 0..3 {
        assert!(matches!(
            disconnected(&mut server_events, PROMPTLY).await,
            Some((_, DisconnectReason::Removed))
        ));
    }
    for events in &mut client_events {
        assert!(matches!(
            disconnected(events, PROMPTLY).await,
            Some((_, DisconnectReason::Closed(CloseReason::Shutdown)))
        ));
    }
    // Nothing is left for the drop to tell.
    drop(server);
    for events in &mut client_events {
        assert_eq!(disconnected(events, PROMPTLY).await, None);
    }
}

#[test]
fn dropping_the_socket_outside_a_runtime_closes_its_sessions() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, client, mut client_events) = runtime.block_on(async {
        let server = secure().await;
        let mut server_events = server.events();
        let client = secure().await;
        let client_events = client.events();
        client.connect(server.local_addr().unwrap()).await.unwrap();
        connected(&mut server_events).await;
        (server, client, client_events)
    });
    // Dropped on this thread, outside the runtime: the notices go out at once.
    drop(server);
    let ended = runtime.block_on(disconnected(&mut client_events, PROMPTLY));
    assert!(matches!(
        ended,
        Some((_, DisconnectReason::Closed(CloseReason::Shutdown)))
    ));
    drop(client);
}
