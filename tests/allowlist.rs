//! The key allowlist: which static keys may hold a session, changed at runtime.
#![cfg(feature = "security")]

mod common;

use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::{Dir, Proxy, drain, lo};
use tokio::time::timeout;
use zudp::{
    CloseReason, DisconnectReason, Error, HandshakeMode, KeyPolicy, Keypair, PeerAddr, PeerEvent,
    PeerEvents,
};

type Socket = zudp::ZudpSocket<Vec<u8>>;

const PROMPTLY: Duration = Duration::from_millis(500);

fn restricted(keys: Keypair) -> zudp::Zudp {
    lo().port(0)
        .security(keys)
        .key_policy(KeyPolicy::AllowList)
        .peer_timeout(Duration::from_secs(30))
}

fn quick_client(keys: Keypair) -> zudp::Zudp {
    lo().port(0)
        .security(keys)
        .handshake_timeout(Duration::from_millis(600))
        .peer_timeout(Duration::from_secs(30))
}

async fn next_disconnect(events: &mut PeerEvents) -> Option<(PeerAddr, DisconnectReason)> {
    timeout(PROMPTLY, async {
        loop {
            if let PeerEvent::Disconnected { addr, reason } = events.recv().await.unwrap() {
                return (addr, reason);
            }
        }
    })
    .await
    .ok()
}

fn connected_events(events: &mut PeerEvents) -> usize {
    std::iter::from_fn(|| events.try_recv())
        .filter(|e| matches!(e, PeerEvent::Connected { .. } | PeerEvent::Reset { .. }))
        .count()
}

#[tokio::test]
async fn accept_any_stays_the_default() {
    let server: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    assert_eq!(server.allowed_keys(), None);
    assert!(matches!(server.allow_key([1; 32]), Err(Error::NoAllowlist)));
    assert!(matches!(
        server.revoke_key([1; 32]),
        Err(Error::NoAllowlist)
    ));
    assert!(matches!(
        server.set_allowed_keys([[1; 32]]),
        Err(Error::NoAllowlist)
    ));
    assert_eq!(
        server.allowed_keys(),
        None,
        "a failed allow restricted the socket"
    );
    quick_client(Keypair::generate())
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .expect("any key gets in");
}

#[tokio::test]
async fn a_key_allowed_at_runtime_gets_in_and_others_leave_nothing_behind() {
    let mut server: Socket = restricted(Keypair::generate()).listen().await.unwrap();
    let mut events = server.events();
    let addr = server.local_addr().unwrap();
    assert_eq!(server.allowed_keys(), Some(vec![]));
    let client_keys = Keypair::generate();

    let refused = quick_client(client_keys.clone())
        .connect::<Vec<u8>>(addr)
        .await;
    assert!(matches!(refused, Err(Error::HandshakeTimeout { .. })));
    assert_eq!(
        connected_events(&mut events),
        0,
        "a refused key got a session"
    );

    assert!(server.allow_key(client_keys.public).unwrap());
    assert!(!server.allow_key(client_keys.public).unwrap());
    let conn = quick_client(client_keys)
        .connect::<Vec<u8>>(addr)
        .await
        .unwrap();
    conn.send(b"allowed".to_vec()).await.unwrap();
    assert_eq!(
        drain(&mut server, Duration::from_millis(300)).await.len(),
        1
    );
}

/// On an IK-only socket an unknown key gets no reply bytes at all.
#[tokio::test]
async fn ik_only_sockets_answer_unknown_keys_with_silence() {
    let server_keys = Keypair::generate();
    let server: Socket = restricted(server_keys.clone())
        .handshake_mode(HandshakeMode::IkOnly)
        .listen()
        .await
        .unwrap();
    let replies = Arc::new(AtomicUsize::new(0));
    let counted = replies.clone();
    let proxy = Proxy::new(server.local_addr().unwrap(), move |dir, _| {
        if dir == Dir::ToClient {
            counted.fetch_add(1, Ordering::Relaxed);
        }
        true
    })
    .await;
    let stranger = quick_client(Keypair::generate())
        .connect_with_key::<Vec<u8>>(proxy.addr, server_keys.public)
        .await;
    assert!(matches!(stranger, Err(Error::HandshakeTimeout { .. })));
    assert_eq!(replies.load(Ordering::Relaxed), 0);

    let known = Keypair::generate();
    server.allow_key(known.public).unwrap();
    quick_client(known)
        .connect_with_key::<Vec<u8>>(proxy.addr, server_keys.public)
        .await
        .unwrap();
    assert!(replies.load(Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn revoking_a_key_ends_its_session_on_both_ends() {
    let server: Socket = restricted(Keypair::generate()).listen().await.unwrap();
    let mut server_events = server.events();
    let client_keys = Keypair::generate();
    server.allow_key(client_keys.public).unwrap();
    let client: Socket = quick_client(client_keys.clone()).listen().await.unwrap();
    let mut client_events = client.events();
    let to_server = client.connect(server.local_addr().unwrap()).await.unwrap();
    let to_client = PeerAddr::Direct(client.local_addr().unwrap());

    assert!(server.revoke_key(client_keys.public).unwrap());
    assert_eq!(
        next_disconnect(&mut server_events).await,
        Some((to_client, DisconnectReason::Removed))
    );
    assert_eq!(
        next_disconnect(&mut client_events).await,
        Some((to_server, DisconnectReason::Closed(CloseReason::Removed)))
    );
    assert!(server.peer_stats(to_client).is_none());
    assert!(!server.revoke_key(client_keys.public).unwrap());
    assert!(matches!(
        client.connect(server.local_addr().unwrap()).await,
        Err(Error::HandshakeTimeout { .. })
    ));
}

#[tokio::test]
async fn replacing_the_set_ends_only_the_keys_that_left() {
    let server: Socket = restricted(Keypair::generate()).listen().await.unwrap();
    let mut events = server.events();
    let addr = server.local_addr().unwrap();
    let (a, b, c) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    server.set_allowed_keys([a.public, b.public]).unwrap();
    let conn_a = quick_client(a.clone())
        .connect::<Vec<u8>>(addr)
        .await
        .unwrap();
    let conn_b = quick_client(b.clone())
        .connect::<Vec<u8>>(addr)
        .await
        .unwrap();
    let to_a = PeerAddr::Direct(conn_a.local_addr().unwrap());
    let to_b = PeerAddr::Direct(conn_b.local_addr().unwrap());

    server.set_allowed_keys([b.public, c.public]).unwrap();
    assert_eq!(
        next_disconnect(&mut events).await,
        Some((to_a, DisconnectReason::Removed))
    );
    assert_eq!(next_disconnect(&mut events).await, None, "b was ended too");
    assert!(server.peer_stats(to_b).is_some());
    let listed: HashSet<[u8; 32]> = server.allowed_keys().unwrap().into_iter().collect();
    assert_eq!(listed, HashSet::from([b.public, c.public]));
    quick_client(c).connect::<Vec<u8>>(addr).await.unwrap();
}

/// The initiator checks its own allowlist too: before an IK initiation, and as soon as XX
/// reveals the responder's key.
#[tokio::test]
async fn initiators_only_connect_to_allowed_keys() {
    let server_keys = Keypair::generate();
    let server: Socket = lo()
        .port(0)
        .security(server_keys.clone())
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let client: Socket = restricted(Keypair::generate()).listen().await.unwrap();
    assert!(matches!(
        client.connect_with_key(addr, server_keys.public).await,
        Err(Error::KeyMismatch)
    ));
    assert!(matches!(
        client.connect(addr).await,
        Err(Error::KeyMismatch)
    ));
    client.allow_key(server_keys.public).unwrap();
    client.connect(addr).await.unwrap();
}

/// Allowing and revoking a key while handshakes with it run neither panics nor leaves a
/// session with a revoked key behind.
#[tokio::test]
async fn churn_during_handshakes_leaves_no_revoked_session() {
    let server: Socket = restricted(Keypair::generate())
        .rate_limit(0.0)
        .handshake_load_limit(1_000_000.0)
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let key = Keypair::generate();
    let toggler = {
        let sender = server.sender();
        let public = key.public;
        tokio::spawn(async move {
            for i in 0..400u32 {
                if i % 2 == 0 {
                    sender.allow_key(public).unwrap();
                } else {
                    sender.revoke_key(public).unwrap();
                }
                tokio::time::sleep(Duration::from_micros(500)).await;
            }
        })
    };
    let mut clients = Vec::new();
    for _ in 0..20 {
        let attempt = lo()
            .port(0)
            .security(key.clone())
            .handshake_timeout(Duration::from_millis(300))
            .listen::<Vec<u8>>()
            .await
            .unwrap();
        let _ = attempt.connect(addr).await;
        clients.push(attempt);
    }
    toggler.await.unwrap();
    server.revoke_key(key.public).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    for client in &clients {
        let to_client = PeerAddr::Direct(client.local_addr().unwrap());
        assert_eq!(
            server.peer_remote_static_key(to_client),
            None,
            "a session with a revoked key survived"
        );
    }
}
