//! A socket keeps at most one session per remote static key, however many addresses it
//! dials the key at and whichever side opens first.
#![cfg(feature = "security")]

mod common;

use std::{net::SocketAddr, time::Duration};

use common::{Proxy, drain, lo};
use tokio::{task::JoinSet, time::timeout};
use zudp::{
    CloseReason, DisconnectReason, KeyPolicy, Keypair, PeerAddr, PeerEvent, PeerEvents, ZudpSocket,
};

type Socket = ZudpSocket<Vec<u8>>;

/// How many paths lead to the multi-homed peer in these tests.
const PATHS: usize = 8;

async fn secure(keys: &Keypair) -> Socket {
    lo().port(0)
        .security(keys.clone())
        .key_policy(KeyPolicy::AllowList)
        .peer_timeout(Duration::from_secs(30))
        .listen()
        .await
        .unwrap()
}

/// `PATHS` distinct addresses that all reach `target`, like the addresses of a multi-homed
/// host: each path has its own address on both ends.
async fn paths(target: SocketAddr, n: usize) -> Vec<Proxy> {
    let mut proxies = Vec::with_capacity(n);
    for _ in 0..n {
        proxies.push(Proxy::new(target, |_, _| true).await);
    }
    proxies
}

/// Every event queued within `quiet` of the last one.
async fn events_within(events: &mut PeerEvents, quiet: Duration) -> Vec<PeerEvent> {
    let mut out = Vec::new();
    while let Ok(Ok(event)) = timeout(quiet, events.recv()).await {
        out.push(event);
    }
    out
}

fn connected(events: &[PeerEvent]) -> Vec<PeerAddr> {
    events
        .iter()
        .filter_map(|e| match e {
            PeerEvent::Connected { addr, .. } | PeerEvent::Reset { addr, .. } => Some(*addr),
            _ => None,
        })
        .collect()
}

/// Dial `key` at every one of `targets` at once; every dial's result.
async fn dial_all(socket: &Socket, targets: &[SocketAddr], key: [u8; 32]) -> Vec<PeerAddr> {
    let mut dials = JoinSet::new();
    for &target in targets {
        let sender = socket.sender();
        dials.spawn(async move { sender.connect_with_key(target, key).await });
    }
    let mut handles = Vec::new();
    while let Some(result) = dials.join_next().await {
        handles.push(result.unwrap().expect("dial failed"));
    }
    handles
}

/// `count` numbered messages sent from `from` to `to`, all received by `at`: `reliable`
/// ones on stream 0, unreliable datagrams otherwise.
async fn delivered(from: &Socket, to: PeerAddr, at: &mut Socket, count: u16, reliable: bool) {
    for i in 0..count {
        let msg = i.to_be_bytes().to_vec();
        if reliable {
            from.send(msg, to).await.unwrap();
        } else {
            from.send_unreliable(msg, to).await.unwrap();
        }
    }
    let got = drain(at, Duration::from_millis(500)).await;
    let mut seen: Vec<u16> = got
        .iter()
        .filter(|p| p.msg.len() == 2)
        .map(|p| u16::from_be_bytes([p.msg[0], p.msg[1]]))
        .collect();
    seen.sort_unstable();
    seen.dedup();
    assert_eq!(
        seen.len(),
        usize::from(count),
        "lost {} of {count} (reliable: {reliable})",
        usize::from(count) - seen.len()
    );
}

#[tokio::test]
async fn concurrent_dials_of_one_key_at_many_addresses_make_one_session() {
    let (a_keys, b_keys) = (Keypair::generate(), Keypair::generate());
    let mut a = secure(&a_keys).await;
    let mut b = secure(&b_keys).await;
    a.allow_key(b_keys.public).unwrap();
    b.allow_key(a_keys.public).unwrap();
    let (mut a_events, mut b_events) = (a.events(), b.events());
    let proxies = paths(b.local_addr().unwrap(), PATHS).await;
    let targets: Vec<SocketAddr> = proxies.iter().map(|p| p.addr).collect();

    let handles = dial_all(&a, &targets, b_keys.public).await;
    let to_b = handles[0];
    assert!(
        handles.iter().all(|h| *h == to_b),
        "every dial must get the same session: {handles:?}"
    );
    // Data sent the moment the dials return arrives whole, both ways.
    delivered(&a, to_b, &mut b, 200, false).await;
    delivered(&a, to_b, &mut b, 200, true).await;
    let to_a = b
        .sender()
        .connect_with_key(a.local_addr().unwrap(), a_keys.public)
        .await
        .unwrap();
    delivered(&b, to_a, &mut a, 200, false).await;

    let quiet = Duration::from_millis(700);
    let (a_seen, b_seen) = (
        events_within(&mut a_events, quiet).await,
        events_within(&mut b_events, quiet).await,
    );
    assert_eq!(connected(&a_seen), vec![to_b], "dialer: {a_seen:?}");
    assert_eq!(connected(&b_seen).len(), 1, "dialed: {b_seen:?}");
    assert!(
        !a_seen.iter().chain(&b_seen).any(|e| matches!(
            e,
            PeerEvent::Disconnected { .. } | PeerEvent::Migrated { .. }
        )),
        "{a_seen:?} {b_seen:?}"
    );
    for target in &targets {
        let handle = PeerAddr::Direct(*target);
        if handle != to_b {
            assert_eq!(
                a.peer_remote_static_key(handle),
                None,
                "a second session at {target}"
            );
            assert!(
                a.peer_stats(handle).is_none(),
                "state left behind at {target}"
            );
        }
    }

    // Revoking the key at the dialed peer ends the one session on both ends, for good.
    assert!(b.revoke_key(a_keys.public).unwrap());
    let b_end = events_within(&mut b_events, quiet).await;
    let a_end = events_within(&mut a_events, quiet).await;
    assert_eq!(
        b_end,
        vec![PeerEvent::Disconnected {
            addr: to_a,
            reason: DisconnectReason::Removed
        }]
    );
    assert_eq!(
        a_end,
        vec![PeerEvent::Disconnected {
            addr: to_b,
            reason: DisconnectReason::Closed(CloseReason::Removed)
        }]
    );
    assert_eq!(a.peer_remote_static_key(to_b), None);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        events_within(&mut b_events, Duration::from_millis(200))
            .await
            .is_empty(),
        "a revoked key came back"
    );
}

/// A responder on the wildcard address answers every dial from the source its routing
/// picks (127.0.0.1 here), whichever of its addresses was dialed.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_reply_from_another_address_of_the_peer_completes_the_dial() {
    let (a_keys, b_keys) = (Keypair::generate(), Keypair::generate());
    let mut a = secure(&a_keys).await;
    let mut b: Socket = lo()
        .bind_ip("0.0.0.0".parse::<std::net::IpAddr>().unwrap())
        .port(0)
        .security(b_keys.clone())
        .key_policy(KeyPolicy::AllowList)
        .peer_timeout(Duration::from_secs(30))
        .listen()
        .await
        .unwrap();
    a.allow_key(b_keys.public).unwrap();
    b.allow_key(a_keys.public).unwrap();
    let port = b.local_addr().unwrap().port();
    let at = |host: u8| SocketAddr::from(([127, 0, 0, host], port));

    // One address the peer never answers from.
    let single = dial_all(&a, &[at(2)], b_keys.public).await;
    assert_eq!(single, vec![PeerAddr::Direct(at(1))]);
    delivered(&a, single[0], &mut b, 50, false).await;
    assert!(a.revoke_key(b_keys.public).unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    drain(&mut a, Duration::from_millis(50)).await;
    a.allow_key(b_keys.public).unwrap();

    // Many at once settle on one session.
    let mut a_events = a.events();
    let targets: Vec<SocketAddr> = (2..10).map(at).collect();
    let handles = dial_all(&a, &targets, b_keys.public).await;
    assert!(
        handles.iter().all(|h| *h == PeerAddr::Direct(at(1))),
        "{handles:?}"
    );
    delivered(&a, handles[0], &mut b, 200, false).await;
    delivered(&a, handles[0], &mut b, 200, true).await;
    let seen = events_within(&mut a_events, Duration::from_millis(500)).await;
    assert_eq!(connected(&seen).len(), 1, "{seen:?}");
}

/// Both ends dial each other at once, each at several addresses of the other: both settle
/// on one session, whichever key is larger.
#[tokio::test]
async fn simultaneous_open_from_both_sides_at_many_addresses_makes_one_session() {
    for round in 0..6 {
        let (a_keys, b_keys) = (Keypair::generate(), Keypair::generate());
        let mut a = secure(&a_keys).await;
        let mut b = secure(&b_keys).await;
        a.allow_key(b_keys.public).unwrap();
        b.allow_key(a_keys.public).unwrap();
        let (mut a_events, mut b_events) = (a.events(), b.events());
        let to_b_paths = paths(b.local_addr().unwrap(), PATHS / 2).await;
        let to_a_paths = paths(a.local_addr().unwrap(), PATHS / 2).await;
        let b_targets: Vec<SocketAddr> = to_b_paths.iter().map(|p| p.addr).collect();
        let a_targets: Vec<SocketAddr> = to_a_paths.iter().map(|p| p.addr).collect();

        let (a_handles, b_handles) = tokio::join!(
            dial_all(&a, &b_targets, b_keys.public),
            dial_all(&b, &a_targets, a_keys.public),
        );
        let (to_b, to_a) = (a_handles[0], b_handles[0]);
        assert!(
            a_handles.iter().all(|h| *h == to_b),
            "round {round}: {a_handles:?}"
        );
        assert!(
            b_handles.iter().all(|h| *h == to_a),
            "round {round}: {b_handles:?}"
        );
        delivered(&a, to_b, &mut b, 100, false).await;
        delivered(&b, to_a, &mut a, 100, false).await;
        delivered(&a, to_b, &mut b, 100, true).await;

        let quiet = Duration::from_millis(700);
        let (a_seen, b_seen) = (
            events_within(&mut a_events, quiet).await,
            events_within(&mut b_events, quiet).await,
        );
        assert_eq!(connected(&a_seen), vec![to_b], "round {round}: {a_seen:?}");
        assert_eq!(connected(&b_seen), vec![to_a], "round {round}: {b_seen:?}");
        assert!(
            !a_seen
                .iter()
                .chain(&b_seen)
                .any(|e| matches!(e, PeerEvent::Disconnected { .. })),
            "round {round}: {a_seen:?} {b_seen:?}"
        );
    }
}

/// Both ends dial each other's only address at once.
#[tokio::test]
async fn simultaneous_open_at_one_address_makes_one_session() {
    for round in 0..6 {
        let (a_keys, b_keys) = (Keypair::generate(), Keypair::generate());
        let mut a = secure(&a_keys).await;
        let mut b = secure(&b_keys).await;
        a.allow_key(b_keys.public).unwrap();
        b.allow_key(a_keys.public).unwrap();
        let (mut a_events, mut b_events) = (a.events(), b.events());
        let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
        let (to_b, to_a) = tokio::join!(
            a.connect_with_key(b_addr, b_keys.public),
            b.connect_with_key(a_addr, a_keys.public),
        );
        let (to_b, to_a) = (to_b.unwrap(), to_a.unwrap());
        assert_eq!(
            (to_b, to_a),
            (PeerAddr::Direct(b_addr), PeerAddr::Direct(a_addr))
        );
        delivered(&a, to_b, &mut b, 100, false).await;
        delivered(&b, to_a, &mut a, 100, false).await;
        let quiet = Duration::from_millis(500);
        let (a_seen, b_seen) = (
            events_within(&mut a_events, quiet).await,
            events_within(&mut b_events, quiet).await,
        );
        assert_eq!(connected(&a_seen), vec![to_b], "round {round}: {a_seen:?}");
        assert_eq!(connected(&b_seen), vec![to_a], "round {round}: {b_seen:?}");
    }
}

/// A peer that restarts and dials back from another address replaces its old session:
/// the old one ends at once instead of lingering until it times out.
#[tokio::test]
async fn a_restarted_peer_at_a_new_address_replaces_its_old_session() {
    let (a_keys, b_keys) = (Keypair::generate(), Keypair::generate());
    let a = secure(&a_keys).await;
    a.allow_key(b_keys.public).unwrap();
    let mut a_events = a.events();
    let a_addr = a.local_addr().unwrap();
    let b_addr = {
        let b = secure(&b_keys).await;
        b.allow_key(a_keys.public).unwrap();
        let to_a = b.connect_with_key(a_addr, a_keys.public).await.unwrap();
        b.send(b"first life".to_vec(), to_a).await.unwrap();
        let b_addr = b.local_addr().unwrap();
        // Gone without a word: no Close reaches `a`.
        b.debug_block_addr(a_addr, true);
        b_addr
    };
    let b = secure(&b_keys).await;
    b.allow_key(a_keys.public).unwrap();
    let new_b = b.local_addr().unwrap();
    assert_ne!(new_b, b_addr);
    let to_a = b.connect_with_key(a_addr, a_keys.public).await.unwrap();
    let seen = events_within(&mut a_events, Duration::from_millis(500)).await;
    assert!(
        seen.contains(&PeerEvent::Disconnected {
            addr: PeerAddr::Direct(b_addr),
            reason: DisconnectReason::Replaced
        }),
        "{seen:?}"
    );
    assert!(
        seen.contains(&PeerEvent::Connected {
            addr: PeerAddr::Direct(new_b),
            key: Some(b_keys.public)
        }),
        "{seen:?}"
    );
    assert_eq!(a.peer_remote_static_key(b_addr), None);
    delivered(&b, to_a, &mut { a }, 50, true).await;
}
