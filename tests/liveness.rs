//! Dead peers are detected, reported and cleaned up; live idle peers are kept.

mod common;

use std::time::Duration;

use common::{LO, lo};
use tokio::time::timeout;
use zudp::{DisconnectReason, PeerEvent};

fn quick() -> zudp::Zudp {
    lo().keepalive_interval(Duration::from_millis(200))
        .peer_timeout(Duration::from_millis(700))
}

async fn next_event(events: &mut zudp::PeerEvents, wait: Duration) -> PeerEvent {
    timeout(wait, events.recv())
        .await
        .expect("no event in time")
        .unwrap()
}

#[tokio::test]
async fn dead_peer_times_out_and_is_reported() {
    let server: zudp::ZudpSocket<Vec<u8>> = quick().port(0).listen().await.unwrap();
    let mut events = server.events();
    let client_addr = {
        let client = quick()
            .port(0)
            .connect::<Vec<u8>>(server.local_addr().unwrap())
            .await
            .unwrap();
        client.send(b"hi".to_vec()).await.unwrap();
        let addr = client.local_addr().unwrap();
        let addr = std::net::SocketAddr::new(LO, addr.port());
        assert_eq!(
            next_event(&mut events, Duration::from_secs(1)).await,
            PeerEvent::Connected {
                addr: addr.into(),
                key: None
            }
        );
        addr
    };
    assert_eq!(
        next_event(&mut events, Duration::from_secs(3)).await,
        PeerEvent::Disconnected {
            addr: client_addr.into(),
            reason: DisconnectReason::TimedOut
        }
    );
    assert!(
        server.peer_stats(client_addr).is_none(),
        "state not cleaned up"
    );
}

#[tokio::test]
async fn conn_recv_fails_when_the_server_dies() {
    let server: zudp::ZudpSocket<Vec<u8>> = quick().port(0).listen().await.unwrap();
    let mut client = quick()
        .port(0)
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    drop(server);
    let result = timeout(Duration::from_secs(3), client.recv())
        .await
        .expect("recv never noticed the dead server");
    assert!(matches!(result, Err(zudp::Error::PeerTimeout { .. })));
}

#[tokio::test]
async fn idle_live_peers_are_kept() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = quick().port(0).listen().await.unwrap();
    let mut events = server.events();
    let client = quick()
        .port(0)
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    client.send(b"one".to_vec()).await.unwrap();
    timeout(Duration::from_secs(1), server.recv())
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    while let Some(event) = events.try_recv() {
        assert!(
            !matches!(event, PeerEvent::Disconnected { .. }),
            "live idle peer dropped: {event:?}"
        );
    }
    client.send(b"two".to_vec()).await.unwrap();
    let packet = timeout(Duration::from_secs(1), server.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(packet.msg, b"two");
}

#[tokio::test]
async fn remove_peer_drops_state_and_reports_it() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let mut events = server.events();
    let client = lo()
        .port(0)
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    client.send(b"x".to_vec()).await.unwrap();
    let from = timeout(Duration::from_secs(1), server.recv())
        .await
        .unwrap()
        .unwrap()
        .from;
    assert!(server.remove_peer(from));
    assert!(!server.remove_peer(from));
    let mut saw_removed = false;
    while let Some(event) = events.try_recv() {
        saw_removed |= event
            == PeerEvent::Disconnected {
                addr: from,
                reason: DisconnectReason::Removed,
            };
    }
    assert!(saw_removed);
    assert!(server.peer_stats(from).is_none());
}

#[cfg(feature = "security")]
#[tokio::test]
async fn secure_sessions_report_connected_and_reset_with_the_key() {
    use zudp::Keypair;

    let server: zudp::ZudpSocket<Vec<u8>> = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut events = server.events();
    let port = common::free_port();
    let addr = std::net::SocketAddr::new(LO, port);
    let first = Keypair::generate();
    {
        let crashed: zudp::ZudpSocket<Vec<u8>> = lo()
            .port(port)
            .security(first.clone())
            .listen()
            .await
            .unwrap();
        crashed.connect(server_addr).await.unwrap();
        // A crash, not a close: the server never hears that the session ended.
        crashed.debug_block_addr(server_addr, true);
    }
    assert_eq!(
        next_event(&mut events, Duration::from_secs(1)).await,
        PeerEvent::Connected {
            addr: addr.into(),
            key: Some(first.public)
        }
    );
    while std::net::UdpSocket::bind((LO, port)).is_err() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let second = Keypair::generate();
    let _conn = lo()
        .port(port)
        .security(second.clone())
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();
    assert_eq!(
        next_event(&mut events, Duration::from_secs(1)).await,
        PeerEvent::Reset {
            addr: addr.into(),
            key: Some(second.public)
        }
    );
}

/// A pair with keepalives and a peer timeout far beyond the tests, looking for dead paths.
async fn watched_pair() -> (
    zudp::ZudpSocket<Vec<u8>>,
    zudp::ZudpSocket<Vec<u8>>,
    std::net::SocketAddr,
) {
    let slow = || {
        lo().keepalive_interval(Duration::from_secs(60))
            .dead_path_after(Duration::from_millis(300))
            .port(0)
    };
    let server: zudp::ZudpSocket<Vec<u8>> = slow().listen().await.unwrap();
    let client: zudp::ZudpSocket<Vec<u8>> = slow().listen().await.unwrap();
    let addr = server.local_addr().unwrap();
    client.connect(addr).await.unwrap();
    (server, client, addr)
}

#[tokio::test]
async fn a_dead_path_with_traffic_is_noticed_long_before_the_timeout() {
    let (_server, client, addr) = watched_pair().await;
    let mut events = client.events();
    client.debug_block_addr(addr, true);
    client
        .send_unreliable(b"lost".to_vec(), addr)
        .await
        .unwrap();
    let event = next_event(&mut events, Duration::from_secs(2)).await;
    assert_eq!(
        event,
        PeerEvent::Disconnected {
            addr: addr.into(),
            reason: DisconnectReason::TimedOut
        }
    );
}

#[tokio::test]
async fn a_peer_that_only_listens_is_not_taken_for_dead() {
    let (_server, client, addr) = watched_pair().await;
    let mut events = client.events();
    for _ in 0..100 {
        client
            .send_unreliable(b"one way".to_vec(), addr)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    while let Some(event) = events.try_recv() {
        assert!(
            !matches!(event, PeerEvent::Disconnected { .. }),
            "{event:?}"
        );
    }
}

#[tokio::test]
async fn a_short_outage_is_sat_out() {
    let (_server, client, addr) = watched_pair().await;
    let mut events = client.events();
    client.debug_block_addr(addr, true);
    client
        .send_unreliable(b"lost".to_vec(), addr)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    client.debug_block_addr(addr, false);
    tokio::time::sleep(Duration::from_secs(1)).await;
    while let Some(event) = events.try_recv() {
        assert!(
            !matches!(event, PeerEvent::Disconnected { .. }),
            "{event:?}"
        );
    }
}
