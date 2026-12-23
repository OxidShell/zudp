//! Relayed sessions: two clients of a relay node talk end to end through it, and punch
//! through to a direct path when they can.
#![cfg(feature = "relay")]

mod common;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::{Proxy, drain, lo};
use parking_lot::Mutex;
use tokio::time::timeout;
use zudp::{
    Error, Keypair, Path, PeerAddr, PeerEvent, PeerEvents, RelayLimits, RelayTap, Zudp, ZudpSocket,
};

type Socket = ZudpSocket<Vec<u8>>;

/// An open relay node on loopback: the socket, its address and its static key.
async fn relay(limits: RelayLimits) -> (Socket, SocketAddr, [u8; 32]) {
    let key = Keypair::generate();
    let socket: Socket = lo()
        .port(0)
        .security(key.clone())
        .relay_node(limits, |_: &[u8; 32], _: &[u8; 32]| true)
        .listen()
        .await
        .unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr, key.public)
}

/// A client socket already holding a session with the relay at `relay`, accepting the
/// relayed sessions it delivers.
async fn client(builder: Zudp, relay: SocketAddr) -> (Socket, [u8; 32]) {
    client_of(builder.accept_relayed_from(relay), relay).await
}

/// Like [`client`] without accepting inbound relayed sessions.
async fn client_of(builder: Zudp, relay: SocketAddr) -> (Socket, [u8; 32]) {
    let key = Keypair::generate();
    let socket: Socket = builder
        .port(0)
        .security(key.clone())
        .listen()
        .await
        .unwrap();
    socket.connect(relay).await.unwrap();
    (socket, key.public)
}

fn relayed(relay: SocketAddr, key: [u8; 32]) -> PeerAddr {
    PeerAddr::Relayed { relay, key }
}

async fn wait_for(
    events: &mut PeerEvents,
    within: Duration,
    mut pred: impl FnMut(&PeerEvent) -> bool,
) -> PeerEvent {
    timeout(within, async {
        loop {
            let event = events.recv().await.unwrap();
            if pred(&event) {
                return event;
            }
        }
    })
    .await
    .expect("expected event did not arrive")
}

/// A tap that passes everything through and records what it saw.
fn recording_tap() -> (RelayTap, Arc<Mutex<Vec<Bytes>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let tap: RelayTap = Arc::new(move |from, _to, inner: &Bytes| {
        log.lock().push(inner.clone());
        vec![(*from, inner.clone())]
    });
    (tap, seen)
}

#[tokio::test]
async fn relayed_session_carries_data_both_ways() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let mut b_events = b.events();

    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    assert_eq!(to_b, relayed(relay_addr, b_key));
    assert_eq!(a.peer_path(to_b), Some(Path::Relayed(relay_addr)));
    let connected = wait_for(&mut b_events, Duration::from_secs(1), |e| {
        matches!(e, PeerEvent::Connected { .. })
    })
    .await;
    assert_eq!(
        connected,
        PeerEvent::Connected {
            addr: relayed(relay_addr, a_key),
            key: Some(a_key)
        }
    );

    a.send(b"hello".to_vec(), to_b).await.unwrap();
    let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    a.send(big.clone(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(500)).await;
    assert_eq!(got.len(), 2, "lost relayed messages");
    assert_eq!(got[0].msg, b"hello");
    assert_eq!(got[1].msg, big, "fragmented message corrupted");
    assert_eq!(got[0].from, relayed(relay_addr, a_key));
    assert_eq!(b.peer_remote_static_key(got[0].from), Some(a_key));

    let mut a = a;
    b.send(b"back".to_vec(), got[0].from).await.unwrap();
    let reply = timeout(Duration::from_secs(1), a.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((reply.msg, reply.from), (b"back".to_vec(), to_b));
    assert!(relay.engine_stats().relay_forwarded_packets > 10);
}

#[tokio::test]
async fn relay_counts_traffic_per_client_key() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let mut b_events = b.events();
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    wait_for(&mut b_events, Duration::from_secs(1), |e| {
        matches!(e, PeerEvent::Connected { .. })
    })
    .await;
    // Handshake frames are relayed too; start counting from the data.
    let _ = relay.take_relay_key_traffic();
    for _ in 0..5 {
        a.send(vec![7; 300], to_b).await.unwrap();
    }
    let got = drain(&mut b, Duration::from_millis(500)).await;
    assert_eq!(got.len(), 5);

    let traffic = relay.take_relay_key_traffic();
    let of = |key: [u8; 32]| *traffic.iter().find(|entry| entry.key == key).unwrap();
    let (sent, received) = (of(a_key), of(b_key));
    assert!(sent.sent_packets >= 5, "{sent:?}");
    assert!(sent.sent_bytes >= 5 * 300, "{sent:?}");
    assert_eq!(sent.received_packets, received.sent_packets);
    assert_eq!(received.received_packets, sent.sent_packets);
    assert_eq!(received.received_bytes, sent.sent_bytes);
    let forwarded = relay.engine_stats().relay_forwarded_bytes;
    assert!(forwarded >= sent.sent_bytes + received.sent_bytes);
    // Taking starts the counts over.
    assert!(relay.take_relay_key_traffic().is_empty());
    assert_eq!(relay.engine_stats().relay_key_traffic_untracked, 0);
    // A socket that is no relay node has nothing to take.
    assert!(a.take_relay_key_traffic().is_empty());
}

#[tokio::test]
async fn relay_only_ever_sees_ciphertext() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (tap, seen) = recording_tap();
    relay.set_relay_tap(Some(tap));
    let (a, _) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();

    const MARKER: &[u8] = b"plaintext-marker-7f3a";
    a.send(MARKER.to_vec(), to_b).await.unwrap();
    a.send_unreliable(MARKER.to_vec(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(400)).await;
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|p| p.msg == MARKER));

    let seen = seen.lock();
    assert!(seen.len() > 5, "tap saw too little: {}", seen.len());
    assert!(
        !seen
            .iter()
            .any(|inner| inner.windows(MARKER.len()).any(|w| w == MARKER)),
        "relay forwarded plaintext"
    );
}

#[tokio::test]
async fn relay_cannot_attribute_data_to_another_key() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let (_c, c_key) = client(lo().punching(false), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    a.send(b"genuine".to_vec(), to_b).await.unwrap();
    assert_eq!(drain(&mut b, Duration::from_millis(300)).await.len(), 1);

    // From now on the relay claims A's frames come from C.
    let forge: RelayTap = Arc::new(move |from, _to, inner: &Bytes| {
        let claimed = if *from == a_key { c_key } else { *from };
        vec![(claimed, inner.clone())]
    });
    relay.set_relay_tap(Some(forge));
    for i in 0..5u8 {
        a.send(vec![i], to_b).await.unwrap();
        a.send_unreliable(vec![i], to_b).await.unwrap();
    }
    let got = drain(&mut b, Duration::from_millis(400)).await;
    assert!(got.is_empty(), "accepted forged frames: {got:?}");
    assert!(b.engine_stats().dropped_forged >= 10);
    assert!(b.peer_stats(relayed(relay_addr, c_key)).is_none());

    // A handshake the relay attributes to C never yields a session with C.
    let (d, _) = client(lo().handshake_timeout(Duration::from_secs(1)), relay_addr).await;
    let forge_all: RelayTap = Arc::new(move |_from, to, inner: &Bytes| {
        let claimed = if *to == b_key { c_key } else { *to };
        vec![(claimed, inner.clone())]
    });
    relay.set_relay_tap(Some(forge_all));
    assert!(d.connect_via(relay_addr, b_key).await.is_err());
    assert!(b.peer_stats(relayed(relay_addr, c_key)).is_none());
}

#[tokio::test]
async fn replayed_relayed_frames_are_delivered_once() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, _) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();

    let replays = Arc::new(AtomicUsize::new(0));
    let count = replays.clone();
    let duplicate: RelayTap = Arc::new(move |from, _to, inner: &Bytes| {
        count.fetch_add(1, Ordering::Relaxed);
        vec![(*from, inner.clone()), (*from, inner.clone())]
    });
    relay.set_relay_tap(Some(duplicate));
    for i in 0..5u8 {
        a.send_unreliable(vec![i], to_b).await.unwrap();
        a.send(vec![100 + i], to_b).await.unwrap();
    }
    let got = drain(&mut b, Duration::from_millis(400)).await;
    assert!(replays.load(Ordering::Relaxed) >= 10);
    let mut msgs: Vec<u8> = got.iter().map(|p| p.msg[0]).collect();
    msgs.sort_unstable();
    assert_eq!(msgs, vec![0, 1, 2, 3, 4, 100, 101, 102, 103, 104]);
}

#[tokio::test]
async fn offline_and_denied_targets_fail_fast_and_alike() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo(), relay_addr).await;
    let (_b, b_key) = client(lo(), relay_addr).await;
    relay.set_relay_policy(Some(Arc::new(move |from: &[u8; 32], to: &[u8; 32]| {
        !(*from == a_key && *to == b_key)
    })));

    let offline = Keypair::generate().public;
    for (target, why) in [(b_key, "denied"), (offline, "offline")] {
        let started = Instant::now();
        let result = a.connect_via(relay_addr, target).await;
        assert!(
            matches!(result, Err(Error::Unreachable { key }) if key == target),
            "{why}: {result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{why}: too slow"
        );
    }
    let stats = relay.engine_stats();
    assert!(stats.relay_unreachable >= 2);
    assert!(stats.relay_denied >= 1);

    // A node that is not a relay answers the same way.
    let plain: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let plain_addr = plain.local_addr().unwrap();
    a.connect(plain_addr).await.unwrap();
    let result = a.connect_via(plain_addr, b_key).await;
    assert!(
        matches!(result, Err(Error::Unreachable { .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn relay_limits_drop_and_count() {
    let limits = RelayLimits::default()
        .packet_rate(30.0, 30.0)
        .max_inner(600);
    let (relay, relay_addr, _) = relay(limits).await;
    let (a, _) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();

    a.send_unreliable(vec![7; 1_000], to_b).await.unwrap();
    assert!(drain(&mut b, Duration::from_millis(300)).await.is_empty());
    assert!(relay.engine_stats().relay_dropped_oversize >= 1);

    for i in 0..200u8 {
        a.send_unreliable(vec![i], to_b).await.unwrap();
    }
    let got = drain(&mut b, Duration::from_millis(300)).await;
    assert!(!got.is_empty() && got.len() < 100, "got {}", got.len());
    assert!(relay.engine_stats().relay_dropped_rate_limited >= 100);
}

#[tokio::test]
async fn punching_moves_to_direct_and_falls_back_to_the_relay() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let fast = || lo().keepalive_interval(Duration::from_millis(200));
    let (mut a, a_key) = client(fast(), relay_addr).await;
    let (mut b, b_key) = client(fast(), relay_addr).await;
    let b_addr = b.local_addr().unwrap();
    let mut a_events = a.events();
    let mut b_events = b.events();

    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_key);
    // Both applications approve the other side; only then is anything punched.
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    let punched = |addr: PeerAddr| move |e: &PeerEvent| matches!(e, PeerEvent::PathChanged { addr: a, path: Path::Direct(_) } if *a == addr);
    wait_for(&mut a_events, Duration::from_secs(2), punched(to_b)).await;
    wait_for(&mut b_events, Duration::from_secs(2), punched(to_a)).await;
    assert_eq!(a.peer_path(to_b), Some(Path::Direct(b_addr)));

    a.send(b"direct".to_vec(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].from, to_a, "the handle changed with the path");

    // Break the direct path; both sides fall back to the relay and keep the session.
    a.debug_block_addr(b_addr, true);
    let fell_back = |addr: PeerAddr| {
        move |e: &PeerEvent| {
            assert!(
                !matches!(e, PeerEvent::Reset { addr: a, .. } | PeerEvent::Disconnected { addr: a, .. } if *a == addr),
                "session lost: {e:?}"
            );
            *e == PeerEvent::PathChanged {
                addr,
                path: Path::Relayed(relay_addr),
            }
        }
    };
    wait_for(&mut a_events, Duration::from_secs(2), fell_back(to_b)).await;
    wait_for(&mut b_events, Duration::from_secs(2), fell_back(to_a)).await;

    a.send(b"via relay again".to_vec(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].msg, b"via relay again");
    b.send(b"and back".to_vec(), to_a).await.unwrap();
    let reply = timeout(Duration::from_secs(1), a.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((reply.msg, reply.from), (b"and back".to_vec(), to_b));
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        a.peer_stats(to_b).is_some(),
        "session timed out on the relay"
    );
    while let Some(event) = a_events.try_recv() {
        fell_back(to_b)(&event);
    }
}

/// Addresses the application names are probed without any introduction; dead ones and the
/// relay's own cost nothing, and the handle stays.
#[tokio::test]
async fn named_addresses_are_probed_without_an_introduction() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo(), relay_addr).await;
    let (mut b, b_key) = client(lo(), relay_addr).await;
    let b_addr = b.local_addr().unwrap();
    let mut a_events = a.events();
    let mut b_events = b.events();
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_key);

    let dead: SocketAddr = "127.0.0.1:9".parse().unwrap();
    a.probe_paths(to_b, &[relay_addr, dead]).unwrap();
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    assert_eq!(a.peer_path(to_b), Some(Path::Relayed(relay_addr)));

    a.probe_paths(to_b, &[dead, b_addr]).unwrap();
    let direct = |addr: PeerAddr| move |e: &PeerEvent| matches!(e, PeerEvent::PathChanged { addr: a, path: Path::Direct(_) } if *a == addr);
    wait_for(&mut a_events, Duration::from_secs(2), direct(to_b)).await;
    wait_for(&mut b_events, Duration::from_secs(2), direct(to_a)).await;
    assert_eq!(a.peer_path(to_b), Some(Path::Direct(b_addr)));
    a.send(b"direct".to_vec(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].from, to_a);

    assert!(matches!(
        a.probe_paths(PeerAddr::Direct(b_addr), &[b_addr]),
        Err(Error::NoSession { .. })
    ));
}

#[tokio::test]
async fn pinned_keys_apply_to_relayed_peers() {
    let (_relay, relay_addr, relay_key) = relay(RelayLimits::default()).await;
    let (_b, b_key) = client(lo(), relay_addr).await;

    let wrong = Keypair::generate().public;
    let (a, _) = client(
        lo().pin_remote_key(relay_key).pin_remote_key(wrong),
        relay_addr,
    )
    .await;
    let result = a.connect_via(relay_addr, b_key).await;
    assert!(matches!(result, Err(Error::KeyMismatch)), "{result:?}");

    let (a, _) = client(
        lo().pin_remote_key(relay_key).pin_remote_key(b_key),
        relay_addr,
    )
    .await;
    a.connect_via(relay_addr, b_key).await.unwrap();

    // The responder's pins count too: B only accepts the relay and someone else.
    let (_c, c_key) = client(
        lo().pin_remote_key(relay_key).pin_remote_key(wrong),
        relay_addr,
    )
    .await;
    let (a, _) = client(lo().handshake_timeout(Duration::from_secs(1)), relay_addr).await;
    let result = a.connect_via(relay_addr, c_key).await;
    assert!(
        matches!(result, Err(Error::HandshakeTimeout { .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn relays_must_be_accepted_to_open_sessions_toward_us() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, _) = client(
        lo().handshake_timeout(Duration::from_millis(600)),
        relay_addr,
    )
    .await;
    let (b, b_key) = client_of(lo(), relay_addr).await;
    let result = a.connect_via(relay_addr, b_key).await;
    assert!(
        matches!(result, Err(Error::HandshakeTimeout { .. })),
        "{result:?}"
    );
    assert!(b.engine_stats().dropped_relay_unaccepted >= 1);

    // Accepting the relay later lets the next attempt through.
    b.accept_relayed_from(relay_addr);
    a.connect_via(relay_addr, b_key).await.unwrap();
}

#[tokio::test]
async fn relayed_sessions_respect_the_peer_cap() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (b, b_key) = client(lo().max_peers(4), relay_addr).await;
    let mut clients = vec![];
    for _ in 0..4 {
        let (a, a_key) = client(lo(), relay_addr).await;
        a.connect_via(relay_addr, b_key).await.unwrap();
        clients.push((a, a_key));
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    // One relay may fill at most half of B's peer table; the relay session itself stays.
    assert!(
        b.peer_stats(relay_addr).is_some(),
        "the relay session was evicted"
    );
    let held = clients
        .iter()
        .filter(|(_, key)| b.peer_stats(relayed(relay_addr, *key)).is_some())
        .count();
    assert_eq!(held, 2, "relayed sessions held");
    let newest = clients.last().unwrap().1;
    assert!(
        b.peer_stats(relayed(relay_addr, newest)).is_some(),
        "evicted the newcomer"
    );
}

#[tokio::test]
async fn relayed_handshake_floods_do_not_starve_direct_handshakes() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, _) = client(
        lo().handshake_timeout(Duration::from_millis(500)),
        relay_addr,
    )
    .await;
    let (b, b_key) = client(lo().max_peers(8), relay_addr).await;
    // The relay turns every msg1 into hundreds of msg1s from made-up keys.
    let flood: RelayTap = Arc::new(move |from, _to, inner: &Bytes| {
        // First handshake messages: XX msg1 (step 1) or IK msg4 (step 4).
        let is_msg1 = inner.len() >= 3
            && inner[inner.len() - 1] == 0x09
            && matches!(inner[inner.len() - 3], 1 | 4);
        if !is_msg1 {
            return vec![(*from, inner.clone())];
        }
        (0..300u16)
            .map(|i| {
                let mut fake = [0u8; 32];
                fake[..2].copy_from_slice(&i.to_be_bytes());
                (fake, inner.clone())
            })
            .collect()
    });
    relay.set_relay_tap(Some(flood));
    let _ = a.connect_via(relay_addr, b_key).await;
    assert!(b.engine_stats().dropped_rate_limited >= 200);

    // A direct handshake to B still goes through.
    let b_addr = b.local_addr().unwrap();
    let d: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    timeout(Duration::from_secs(2), d.connect(b_addr))
        .await
        .expect("direct handshake starved")
        .unwrap();
}

#[tokio::test]
async fn nothing_is_punched_without_approval_and_without_a_policy_nothing_is_relayed() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let fast = || lo().keepalive_interval(Duration::from_millis(200));
    let (a, _) = client(fast(), relay_addr).await;
    let (_b, b_key) = client(fast(), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(a.peer_path(to_b), Some(Path::Relayed(relay_addr)));
    assert_eq!(relay.engine_stats().relay_introductions, 0);

    // A relay without a policy relays nothing — not even to a connected client.
    relay.set_relay_policy(None);
    let (c, _) = client(lo(), relay_addr).await;
    let result = c.connect_via(relay_addr, b_key).await;
    assert!(
        matches!(result, Err(Error::Unreachable { .. })),
        "{result:?}"
    );
}

#[tokio::test]
async fn a_spoofed_source_cannot_move_a_relayed_session() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, _) = client(lo(), relay_addr).await;
    let (mut b, b_key) = client(lo(), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    // Let the first frames of the session (A's ping under the new keys) go through.
    tokio::time::sleep(Duration::from_millis(100)).await;

    // The relay holds back one authenticated A→B frame...
    let held: Arc<Mutex<Option<Bytes>>> = Arc::default();
    let stash = held.clone();
    relay.set_relay_tap(Some(Arc::new(move |from, _to, inner: &Bytes| {
        let mut slot = stash.lock();
        if slot.is_none() && inner.last() == Some(&0x0A) {
            *slot = Some(inner.clone());
            return vec![];
        }
        vec![(*from, inner.clone())]
    })));
    a.send_unreliable(b"held back".to_vec(), to_b)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let frame = held.lock().take().expect("nothing held back");
    relay.set_relay_tap(None);

    // ...and delivers it to B straight from an address of its choosing.
    let spoofer = tokio::net::UdpSocket::bind((common::LO, 0)).await.unwrap();
    spoofer
        .send_to(&frame, b.local_addr().unwrap())
        .await
        .unwrap();
    let mut buf = [0u8; 2048];
    let challenge = timeout(Duration::from_millis(500), spoofer.recv_from(&mut buf)).await;
    assert!(challenge.is_ok(), "B did not challenge the new address");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let a_handle = drain(&mut b, Duration::from_millis(200))
        .await
        .first()
        .map(|p| p.from);
    let a_handle = a_handle.expect("the held-back frame itself is still authentic");
    assert_eq!(
        b.peer_path(a_handle),
        Some(Path::Relayed(relay_addr)),
        "path moved without validation"
    );
}

/// A pair of clients whose relayed session was punched to a direct path on both ends.
async fn punched_pair() -> (Socket, Socket, Socket, SocketAddr, PeerAddr, PeerAddr) {
    let (r, relay_addr, _) = relay(RelayLimits::default()).await;
    let fast = || lo().keepalive_interval(Duration::from_millis(200));
    let (a, a_key) = client(fast(), relay_addr).await;
    let (b, b_key) = client(fast(), relay_addr).await;
    let (mut a_events, mut b_events) = (a.events(), b.events());
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_key);
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    let direct = |e: &PeerEvent| {
        matches!(
            e,
            PeerEvent::PathChanged {
                path: Path::Direct(_),
                ..
            }
        )
    };
    wait_for(&mut a_events, Duration::from_secs(3), direct).await;
    wait_for(&mut b_events, Duration::from_secs(3), direct).await;
    (r, a, b, relay_addr, to_b, to_a)
}

/// A socket keeps one session per remote key: dialing a key through a relay while a
/// direct session with it exists (or the other way round) gets that session.
#[tokio::test]
async fn direct_and_relayed_dials_of_one_key_share_one_session() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo().punching(false), relay_addr).await;
    let (mut b, b_key) = client(lo().punching(false), relay_addr).await;
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    let (mut a_events, mut b_events) = (a.events(), b.events());
    let direct = a.connect_with_key(b_addr, b_key).await.unwrap();
    assert_eq!(direct, PeerAddr::Direct(b_addr));
    assert_eq!(a.connect_via(relay_addr, b_key).await.unwrap(), direct);
    // The other way round: B holds A's key on the direct session A opened.
    assert_eq!(
        b.connect_via(relay_addr, a_key).await.unwrap(),
        PeerAddr::Direct(a_addr)
    );
    a.send(b"over-direct".to_vec(), direct).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(400)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].from, a_addr);
    tokio::time::sleep(Duration::from_millis(300)).await;
    for events in [&mut a_events, &mut b_events] {
        let mut connected = 0;
        while let Some(event) = events.try_recv() {
            assert!(
                !matches!(
                    event,
                    PeerEvent::Migrated { .. }
                        | PeerEvent::Reset { .. }
                        | PeerEvent::Disconnected { .. }
                ),
                "{event:?}"
            );
            connected += usize::from(matches!(event, PeerEvent::Connected { .. }));
        }
        assert_eq!(connected, 1);
    }
    assert!(a.peer_stats(relayed(relay_addr, b_key)).is_none());
}

/// Dialing one key directly and through a relay at once ends in one session on both ends,
/// carrying data both ways; revoking the key ends it.
#[tokio::test]
async fn concurrent_direct_and_relayed_dials_of_one_key_make_one_session() {
    for round in 0..4 {
        let (_relay, relay_addr, relay_key) = relay(RelayLimits::default()).await;
        let (mut a, a_key) = client(lo().punching(false), relay_addr).await;
        let b_keys = Keypair::generate();
        let mut b: Socket = lo()
            .port(0)
            .security(b_keys.clone())
            .key_policy(zudp::KeyPolicy::AllowList)
            .accept_relayed_from(relay_addr)
            .punching(false)
            .listen()
            .await
            .unwrap();
        b.set_allowed_keys([relay_key, a_key]).unwrap();
        b.connect(relay_addr).await.unwrap();
        let (mut a_events, mut b_events) = (a.events(), b.events());
        let b_addr = b.local_addr().unwrap();
        let (direct, via) = tokio::join!(
            a.connect_with_key(b_addr, b_keys.public),
            a.connect_via(relay_addr, b_keys.public),
        );
        let (direct, via) = (direct.unwrap(), via.unwrap());
        assert_eq!(direct, via, "round {round}");
        a.send(b"to-b".to_vec(), direct).await.unwrap();
        let got = drain(&mut b, Duration::from_millis(400)).await;
        assert_eq!(got.len(), 1, "round {round}");
        let to_a = got[0].from;
        b.send(b"to-a".to_vec(), to_a).await.unwrap();
        let got = drain(&mut a, Duration::from_millis(400)).await;
        assert_eq!(got.len(), 1, "round {round}");
        assert_eq!(got[0].from, direct);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut sessions = 0i32;
        while let Some(event) = b_events.try_recv() {
            match event {
                PeerEvent::Connected { key, .. } if key != Some(relay_key) => sessions += 1,
                PeerEvent::Disconnected { .. } => sessions -= 1,
                _ => {}
            }
        }
        assert_eq!(sessions, 1, "round {round}");
        while let Some(event) = a_events.try_recv() {
            assert!(
                !matches!(event, PeerEvent::Disconnected { .. }),
                "round {round}: {event:?}"
            );
        }
        assert_eq!(b.peer_remote_static_key(to_a), Some(a_key));
        assert!(b.revoke_key(a_key).unwrap());
        let (addr, reason) = disconnected(&mut a_events).await;
        assert_eq!(addr, direct, "round {round}");
        assert_eq!(
            reason,
            zudp::DisconnectReason::Closed(zudp::CloseReason::Removed)
        );
        assert!(a.peer_remote_static_key(direct).is_none());
    }
}

#[tokio::test]
async fn loss_on_a_punched_path_recovers_without_the_relay() {
    let (_relay, a, mut b, relay_addr, to_b, to_a) = punched_pair().await;
    let b_addr = b.local_addr().unwrap();
    a.debug_block_addr(relay_addr, true);
    b.debug_block_addr(relay_addr, true);
    a.debug_block_addr(b_addr, true);
    a.send(b"m1".to_vec(), to_b).await.unwrap();
    a.debug_block_addr(b_addr, false);
    a.send(b"m2".to_vec(), to_b).await.unwrap();
    let got: Vec<Vec<u8>> = drain(&mut b, Duration::from_millis(800))
        .await
        .into_iter()
        .map(|p| p.msg)
        .collect();
    assert_eq!(
        got,
        vec![b"m1".to_vec(), b"m2".to_vec()],
        "stream stalled on the punched path"
    );
    // Keepalives and RTT keep working on the direct path alone.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(a.peer_srtt(to_b).is_some() && b.peer_stats(to_a).is_some());
}

#[tokio::test]
async fn a_one_way_direct_path_is_never_used() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let fast = || lo().keepalive_interval(Duration::from_millis(200));
    let (mut a, a_key) = client(fast(), relay_addr).await;
    let (mut b, b_key) = client(fast(), relay_addr).await;
    // A hears nothing B sends directly; A's probes still reach B.
    a.debug_drop_from(b.local_addr().unwrap(), true);
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_key);
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(a.peer_path(to_b), Some(Path::Relayed(relay_addr)));
    assert_eq!(b.peer_path(to_a), Some(Path::Relayed(relay_addr)));
    a.send(b"a->b".to_vec(), to_b).await.unwrap();
    b.send(b"b->a".to_vec(), to_a).await.unwrap();
    assert_eq!(drain(&mut b, Duration::from_millis(300)).await.len(), 1);
    assert_eq!(drain(&mut a, Duration::from_millis(300)).await.len(), 1);
}

#[tokio::test]
async fn relayed_fragments_fit_the_relay_whatever_the_mtu() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let jumbo = || lo().mtu(1_600).max_mtu(1_600).punching(false);
    let (a, _) = client(jumbo(), relay_addr).await;
    let (mut b, b_key) = client(jumbo(), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let big = vec![9u8; 20_000];
    a.send(big.clone(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(500)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].msg, big);
    assert_eq!(relay.engine_stats().relay_dropped_oversize, 0);
}

#[tokio::test]
async fn sending_to_a_relayed_peer_without_security_leaves_no_state() {
    let plain: Socket = lo().port(0).listen().await.unwrap();
    let ghost = relayed("127.0.0.1:9".parse().unwrap(), [3; 32]);
    let result = plain.send(b"x".to_vec(), ghost).await;
    assert!(matches!(result, Err(Error::NoSession { .. })), "{result:?}");
    assert!(plain.peer_stats(ghost).is_none());
}

#[tokio::test]
async fn a_relayed_reset_reports_the_path_back_on_the_relay() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let fast = || {
        lo().keepalive_interval(Duration::from_millis(200))
            .accept_relayed_from(relay_addr)
    };
    let a_keys = Keypair::generate();
    let a_client = || async {
        let a: Socket = fast()
            .port(0)
            .security(a_keys.clone())
            .listen()
            .await
            .unwrap();
        a.connect(relay_addr).await.unwrap();
        a
    };
    let a = a_client().await;
    let (b, b_key) = client(fast(), relay_addr).await;
    let mut b_events = b.events();
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_keys.public);
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    wait_for(&mut b_events, Duration::from_secs(3), |e| {
        matches!(
            e,
            PeerEvent::PathChanged {
                path: Path::Direct(_),
                ..
            }
        )
    })
    .await;

    // A crashes (nobody hears that its sessions ended), restarts with the same key and
    // opens a fresh session through the relay.
    a.debug_block_addr(relay_addr, true);
    a.debug_block_addr(b.local_addr().unwrap(), true);
    drop(a);
    let a = a_client().await;
    a.connect_via(relay_addr, b_key).await.unwrap();
    wait_for(&mut b_events, Duration::from_secs(2), |e| {
        *e == PeerEvent::PathChanged {
            addr: to_a,
            path: Path::Relayed(relay_addr),
        }
    })
    .await;
    wait_for(
        &mut b_events,
        Duration::from_secs(1),
        |e| matches!(e, PeerEvent::Reset { addr, .. } if *addr == to_a),
    )
    .await;
}

#[tokio::test]
async fn punching_validates_paths_with_a_long_round_trip() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo(), relay_addr).await;
    let (b, b_key) = client(lo(), relay_addr).await;
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    // 800 ms round trip on the direct path, far above the challenge retry interval.
    a.debug_delay_to(b_addr, Some(Duration::from_millis(400)));
    b.debug_delay_to(a_addr, Some(Duration::from_millis(400)));
    let (mut a_events, mut b_events) = (a.events(), b.events());
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_key);
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    let direct = |e: &PeerEvent| {
        matches!(
            e,
            PeerEvent::PathChanged {
                path: Path::Direct(_),
                ..
            }
        )
    };
    wait_for(&mut a_events, Duration::from_secs(6), direct).await;
    wait_for(&mut b_events, Duration::from_secs(6), direct).await;
    let started = Instant::now();
    let mut a = a;
    b.send(b"slow".to_vec(), to_a).await.unwrap();
    timeout(Duration::from_secs(3), a.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(350),
        "the delay hook did nothing"
    );
}

#[tokio::test]
async fn a_full_relay_makes_room_in_the_heaviest_source() {
    let key = Keypair::generate();
    let relay: Socket = lo()
        .port(0)
        .max_peers(4)
        .security(key)
        .relay_node(RelayLimits::default(), |_: &[u8; 32], _: &[u8; 32]| true)
        .listen()
        .await
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    // One long-lived client from its own address...
    let other_ip: std::net::IpAddr = "127.0.0.2".parse().unwrap();
    let (legit, _) = client_of(Zudp::default().bind_ip(other_ip), relay_addr).await;
    let legit_addr = legit.local_addr().unwrap();
    // ...then a stream of fresh sessions from a single other address.
    let mut flood = vec![];
    for _ in 0..8 {
        flood.push(client_of(lo(), relay_addr).await);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        relay.peer_stats(legit_addr).is_some(),
        "the long-lived client was evicted by the flood"
    );
    assert!(relay.engine_stats().relay_sessions_evicted >= 4);
}

#[tokio::test]
async fn session_unknown_reaches_a_punched_relayed_session() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a_keys, b_keys) = (Keypair::generate(), Keypair::generate());
    let a_port = common::free_port();
    let a_socket = || async {
        let a: Socket = lo()
            .port(a_port)
            .security(a_keys.clone())
            .accept_relayed_from(relay_addr)
            .listen()
            .await
            .unwrap();
        a.connect(relay_addr).await.unwrap();
        a
    };
    let a = a_socket().await;
    let b: Socket = lo()
        .port(0)
        .security(b_keys.clone())
        .listen()
        .await
        .unwrap();
    b.connect(relay_addr).await.unwrap();
    let mut b_events = b.events();
    // B opens a relayed session to A and punches it: it now answers from A's address.
    let to_a = b.connect_via(relay_addr, a_keys.public).await.unwrap();
    b.punch(to_a).unwrap();
    a.punch(relayed(relay_addr, b_keys.public)).unwrap();
    wait_for(
        &mut b_events,
        Duration::from_secs(3),
        |e| matches!(e, PeerEvent::PathChanged { addr, path: Path::Direct(_) } if *addr == to_a),
    )
    .await;

    // A crashes and restarts on the same port: B's relayed session is unknown to it now.
    a.debug_block_addr(relay_addr, true);
    a.debug_block_addr(b.local_addr().unwrap(), true);
    drop(a);
    while std::net::UdpSocket::bind((common::LO, a_port)).is_err() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let _a = a_socket().await;
    b.send(b"anyone?".to_vec(), to_a).await.unwrap();
    wait_for(
        &mut b_events,
        Duration::from_secs(3),
        |e| matches!(e, PeerEvent::Reset { addr, .. } if *addr == to_a),
    )
    .await;
}

/// The relay is slower than the direct path, so the delayed `PathResponse` is the newest
/// frame when it arrives, well after the challenge retry interval: it must still validate.
#[tokio::test]
async fn a_late_path_response_that_is_the_newest_frame_still_validates() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let (a, a_key) = client(lo(), relay_addr).await;
    let (b, b_key) = client(lo(), relay_addr).await;
    let (a_addr, b_addr) = (a.local_addr().unwrap(), b.local_addr().unwrap());
    a.debug_delay_to(b_addr, Some(Duration::from_millis(400)));
    b.debug_delay_to(a_addr, Some(Duration::from_millis(400)));
    a.debug_delay_to(relay_addr, Some(Duration::from_millis(600)));
    b.debug_delay_to(relay_addr, Some(Duration::from_millis(600)));
    let (mut a_events, mut b_events) = (a.events(), b.events());
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    let to_a = relayed(relay_addr, a_key);
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    let direct = |e: &PeerEvent| {
        matches!(
            e,
            PeerEvent::PathChanged {
                path: Path::Direct(_),
                ..
            }
        )
    };
    wait_for(&mut a_events, Duration::from_secs(8), direct).await;
    wait_for(&mut b_events, Duration::from_secs(8), direct).await;
}

async fn disconnected(events: &mut PeerEvents) -> (PeerAddr, zudp::DisconnectReason) {
    match wait_for(events, Duration::from_millis(500), |e| {
        matches!(e, PeerEvent::Disconnected { .. })
    })
    .await
    {
        PeerEvent::Disconnected { addr, reason } => (addr, reason),
        other => unreachable!("{other:?}"),
    }
}

/// A relayed peer that removes us, or goes away, closes the end-to-end session through
/// the relay: the other end learns it at once, not after its peer timeout.
#[tokio::test]
async fn relayed_sessions_are_closed_through_the_relay() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let slow = || lo().punching(false).peer_timeout(Duration::from_secs(30));
    let (a, a_key) = client(slow(), relay_addr).await;
    let (b, b_key) = client(slow(), relay_addr).await;
    let mut b_events = b.events();

    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    assert!(a.remove_peer(to_b));
    assert_eq!(
        disconnected(&mut b_events).await,
        (
            relayed(relay_addr, a_key),
            zudp::DisconnectReason::Closed(zudp::CloseReason::Removed)
        )
    );

    a.connect_via(relay_addr, b_key).await.unwrap();
    drop(a);
    assert_eq!(
        disconnected(&mut b_events).await,
        (
            relayed(relay_addr, a_key),
            zudp::DisconnectReason::Closed(zudp::CloseReason::Shutdown)
        )
    );
    // The relay session of B is untouched.
    assert!(b.peer_stats(relay_addr).is_some());
}

/// An IK-only client reaches its relay by key and is reached through it by key: relayed
/// sessions never needed XX.
#[tokio::test]
async fn ik_only_clients_relay_as_usual() {
    let (_relay, relay_addr, relay_key) = relay(RelayLimits::default()).await;
    let b_keys = Keypair::generate();
    let mut b: Socket = lo()
        .port(0)
        .security(b_keys.clone())
        .handshake_mode(zudp::HandshakeMode::IkOnly)
        .accept_relayed_from(relay_addr)
        .punching(false)
        .listen()
        .await
        .unwrap();
    assert!(matches!(
        b.connect(relay_addr).await,
        Err(Error::KeyRequired { .. })
    ));
    b.connect_with_key(relay_addr, relay_key).await.unwrap();
    let (a, a_key) = client(lo().punching(false), relay_addr).await;
    let to_b = a.connect_via(relay_addr, b_keys.public).await.unwrap();
    a.send(b"through the relay".to_vec(), to_b).await.unwrap();
    let got = drain(&mut b, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].from, relayed(relay_addr, a_key));
    assert_eq!(b.engine_stats().dropped_xx_initiations, 0);
}

/// Revoking a relayed peer's key ends its session at once, through the relay or over the
/// punched path, and leaves the relay session alone.
#[tokio::test]
async fn revoking_a_relayed_key_closes_its_session() {
    for punched in [false, true] {
        let (_relay, relay_addr, relay_key) = relay(RelayLimits::default()).await;
        let (a, a_key) = client(
            lo().punching(punched).peer_timeout(Duration::from_secs(30)),
            relay_addr,
        )
        .await;
        let b_keys = Keypair::generate();
        let b: Socket = lo()
            .port(0)
            .security(b_keys.clone())
            .key_policy(zudp::KeyPolicy::AllowList)
            .accept_relayed_from(relay_addr)
            .punching(punched)
            .peer_timeout(Duration::from_secs(30))
            .listen()
            .await
            .unwrap();
        b.set_allowed_keys([relay_key, a_key]).unwrap();
        b.connect(relay_addr).await.unwrap();
        let (mut a_events, mut b_events) = (a.events(), b.events());
        let to_b = a.connect_via(relay_addr, b_keys.public).await.unwrap();
        let to_a = relayed(relay_addr, a_key);
        if punched {
            a.punch(to_b).unwrap();
            b.punch(to_a).unwrap();
            wait_for(&mut b_events, Duration::from_secs(3), |e| {
                matches!(
                    e,
                    PeerEvent::PathChanged {
                        path: Path::Direct(_),
                        ..
                    }
                )
            })
            .await;
        }

        let expected = if punched {
            Path::Direct(a.local_addr().unwrap())
        } else {
            Path::Relayed(relay_addr)
        };
        assert_eq!(b.peer_path(to_a), Some(expected));
        assert!(b.revoke_key(a_key).unwrap());
        assert_eq!(
            disconnected(&mut b_events).await,
            (to_a, zudp::DisconnectReason::Removed)
        );
        assert_eq!(
            disconnected(&mut a_events).await,
            (
                to_b,
                zudp::DisconnectReason::Closed(zudp::CloseReason::Removed)
            ),
            "punched: {punched}"
        );
        assert!(
            b.peer_stats(relay_addr).is_some(),
            "the relay session ended too"
        );
    }
}

/// One relay client that may reach a victim replays its own relayed first message as fast
/// as its relay budget allows (modelled with the tap: copies claimed from its own key, so
/// the relay stays honest).  The victim's other relayed sessions keep rekeying.
#[tokio::test]
async fn a_relay_client_flooding_handshakes_does_not_starve_other_rekeys() {
    let (relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let cfg = || lo().punching(false).rekey_after(Duration::from_secs(2));
    let (l, l_key) = client(cfg(), relay_addr).await;
    let (mut v, v_key) = client(cfg(), relay_addr).await;
    let (m, m_key) = client(
        lo().punching(false)
            .handshake_timeout(Duration::from_millis(300)),
        relay_addr,
    )
    .await;
    let to_v = l.connect_via(relay_addr, v_key).await.unwrap();

    // First messages the flooder sent, by target.
    type Stored = Arc<Mutex<Vec<([u8; 32], Bytes)>>>;
    let stored: Stored = Arc::default();
    let st = stored.clone();
    let tap: RelayTap = Arc::new(move |from, to, inner: &Bytes| {
        let is_msg1 = inner.len() >= 3
            && inner[inner.len() - 1] == 0x09
            && matches!(inner[inner.len() - 3], 1 | 4);
        let mut out = Vec::new();
        if *from == m_key && is_msg1 {
            st.lock().push((*to, inner.clone()));
        }
        for (t, msg1) in st.lock().iter() {
            if t == to {
                out.extend((0..60).map(|_| (m_key, msg1.clone())));
            }
        }
        out.push((*from, inner.clone()));
        out
    });
    relay.set_relay_tap(Some(tap));
    let _ = m.connect_via(relay_addr, v_key).await;
    let _ = m.connect_via(relay_addr, l_key).await;
    // Past two key lifetimes (3 s each).
    tokio::time::sleep(Duration::from_secs(5)).await;
    l.send(b"after rekey".to_vec(), to_v).await.unwrap();
    let got = timeout(Duration::from_secs(2), v.recv())
        .await
        .expect("the session died")
        .unwrap();
    assert_eq!(got.msg, b"after rekey");
    assert!(
        v.engine_stats().dropped_rate_limited > 0,
        "the flood was not even charged"
    );
}

/// A client that moves onto the address of another, stale client session still counts
/// against its address's session cap.
#[tokio::test]
async fn a_session_moved_onto_a_stale_sessions_address_stays_counted() {
    let limits = RelayLimits::default().max_sessions_per_ipv4(2);
    let (relay, relay_addr, _) = relay(limits).await;
    let connect = async |via: &Proxy| {
        let socket: Socket = lo()
            .port(0)
            .security(Keypair::generate())
            .listen()
            .await
            .unwrap();
        socket.connect(via.addr).await.unwrap();
        socket
    };
    let a_path = Proxy::new(relay_addr, |_, _| true).await;
    let mut b_path = Proxy::new(relay_addr, |_, _| true).await;
    let _a = connect(&a_path).await;
    let b = connect(&b_path).await;
    // A goes silent and its address is free; B shows up there.
    let a_addr = a_path.upstream_addr().await;
    a_path.close().await;
    b_path.rebind_to(a_addr).await;
    for i in 0..10u8 {
        b.send(vec![i], b_path.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        wait_for_moved(&relay, a_addr).await,
        "B's session did not move onto A's address"
    );
    // B is the one session at 127.0.0.1 now: the second newcomer reaches the cap of two.
    let (_c, _) = client_of(lo(), relay_addr).await;
    assert_eq!(relay.engine_stats().relay_sessions_evicted, 0);
    let (_d, _) = client_of(lo(), relay_addr).await;
    assert_eq!(
        relay.engine_stats().relay_sessions_evicted,
        1,
        "the moved session was not counted"
    );
}

async fn wait_for_moved(relay: &Socket, addr: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if relay.peer_stats(addr).is_some_and(|s| s.rx_bytes >= 10) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[tokio::test]
async fn a_dead_direct_path_with_traffic_falls_back_long_before_the_timeout() {
    let (_relay, relay_addr, _) = relay(RelayLimits::default()).await;
    let watched = || {
        lo().keepalive_interval(Duration::from_secs(60))
            .dead_path_after(Duration::from_millis(300))
    };
    let (a, a_key) = client(watched(), relay_addr).await;
    let (b, b_key) = client(watched(), relay_addr).await;
    let mut events = a.events();
    let mut b_events = b.events();
    let to_a = relayed(relay_addr, a_key);
    let to_b = a.connect_via(relay_addr, b_key).await.unwrap();
    a.punch(to_b).unwrap();
    b.punch(to_a).unwrap();
    wait_for(
        &mut events,
        Duration::from_secs(2),
        |e| matches!(e, PeerEvent::PathChanged { addr, path: Path::Direct(_) } if *addr == to_b),
    )
    .await;

    wait_for(
        &mut b_events,
        Duration::from_secs(2),
        |e| matches!(e, PeerEvent::PathChanged { addr, path: Path::Direct(_) } if *addr == to_a),
    )
    .await;

    a.debug_block_addr(b.local_addr().unwrap(), true);
    a.send_unreliable(b"lost".to_vec(), to_b).await.unwrap();
    wait_for(&mut events, Duration::from_secs(2), |e| {
        assert!(!matches!(e, PeerEvent::Disconnected { .. }), "{e:?}");
        *e == PeerEvent::PathChanged {
            addr: to_b,
            path: Path::Relayed(relay_addr),
        }
    })
    .await;
    // The other end hears it through the relay and follows at once.
    wait_for(&mut b_events, Duration::from_secs(1), |e| {
        *e == PeerEvent::PathChanged {
            addr: to_a,
            path: Path::Relayed(relay_addr),
        }
    })
    .await;
}
