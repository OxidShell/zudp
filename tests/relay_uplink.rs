//! Relay nodes that share their clients: a frame for a client of another relay goes there
//! over the application's link, and both ends are introduced across relays.
#![cfg(feature = "relay")]

mod common;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use common::lo;
use tokio::{sync::mpsc, time::timeout};
use zudp::{
    Error, Keypair, Path, PeerAddr, PeerEvent, PeerEvents, RelayDelivery, RelayLimits, RelayUplink,
    Zudp, ZudpSender, ZudpSocket,
};

type Socket = ZudpSocket<Vec<u8>>;

/// How long a test waits for something that should happen.
const PATIENCE: Duration = Duration::from_secs(30);

/// What a relay hands over.
enum Handed {
    Frame([u8; 32], [u8; 32], Bytes),
    Intro([u8; 32], [u8; 32], SocketAddr),
}

/// An uplink that queues everything for the other relay.
struct Link {
    out: mpsc::UnboundedSender<Handed>,
    frames: Arc<AtomicUsize>,
}

impl RelayUplink for Link {
    fn forward(&self, from: &[u8; 32], to: &[u8; 32], inner: Bytes) -> bool {
        self.frames.fetch_add(1, Ordering::Relaxed);
        self.out.send(Handed::Frame(*from, *to, inner)).is_ok()
    }

    fn introduce(&self, from: &[u8; 32], to: &[u8; 32], observed: SocketAddr) {
        let _ = self.out.send(Handed::Intro(*from, *to, observed));
    }
}

struct Relay {
    socket: Socket,
    addr: SocketAddr,
    /// Frames it handed over.
    handed: Arc<AtomicUsize>,
}

async fn relay(limits: RelayLimits) -> Relay {
    let socket: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .relay_node(limits, |_: &[u8; 32], _: &[u8; 32]| true)
        .listen()
        .await
        .unwrap();
    let addr = socket.local_addr().unwrap();
    Relay {
        socket,
        addr,
        handed: Arc::default(),
    }
}

/// Carries what `from` hands over to `to`, answering for unreachable targets.
fn link(from: &Relay, to: &Relay) {
    let (out, mut queue) = mpsc::unbounded_channel();
    from.socket.set_relay_uplink(Some(Arc::new(Link {
        out,
        frames: from.handed.clone(),
    })));
    let (back, there): (ZudpSender, ZudpSender) = (from.socket.sender(), to.socket.sender());
    tokio::spawn(async move {
        while let Some(handed) = queue.recv().await {
            match handed {
                Handed::Frame(from, to, inner) => {
                    if there.relay_deliver(from, to, inner).await == RelayDelivery::Unreachable {
                        back.relay_unreachable(from, to).await;
                    }
                }
                Handed::Intro(from, to, observed) => {
                    there.relay_introduce(from, to, observed).await;
                }
            }
        }
    });
}

async fn two_relays(limits: RelayLimits) -> (Relay, Relay) {
    let (r1, r2) = (relay(limits.clone()).await, relay(limits).await);
    link(&r1, &r2);
    link(&r2, &r1);
    (r1, r2)
}

async fn client(builder: Zudp, relay: SocketAddr) -> (Socket, [u8; 32]) {
    let key = Keypair::generate();
    let socket: Socket = builder
        .port(0)
        .security(key.clone())
        .accept_relayed_from(relay)
        .listen()
        .await
        .unwrap();
    socket.connect(relay).await.unwrap();
    (socket, key.public)
}

async fn next(socket: &mut Socket) -> (Vec<u8>, PeerAddr) {
    let packet = timeout(PATIENCE, socket.recv()).await.unwrap().unwrap();
    (packet.msg, packet.from)
}

async fn moved(events: &mut PeerEvents) -> SocketAddr {
    timeout(PATIENCE, async {
        loop {
            if let PeerEvent::PathChanged {
                path: Path::Direct(at),
                ..
            } = events.recv().await.unwrap()
            {
                return at;
            }
        }
    })
    .await
    .expect("the session never moved to a direct path")
}

#[tokio::test]
async fn clients_of_two_relays_reach_each_other() {
    let (r1, r2) = two_relays(RelayLimits::default()).await;
    let (mut a, a_key) = client(lo().punching(false), r1.addr).await;
    let (mut b, b_key) = client(lo().punching(false), r2.addr).await;

    let to_b = a.connect_via(r1.addr, b_key).await.unwrap();
    // Each end names the other through its own relay.
    a.send(b"hello".to_vec(), to_b).await.unwrap();
    let (msg, from) = next(&mut b).await;
    assert_eq!(msg, b"hello");
    let to_a = PeerAddr::Relayed {
        relay: r2.addr,
        key: a_key,
    };
    assert_eq!(from, to_a);
    let big: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();
    b.send(big.clone(), to_a).await.unwrap();
    assert_eq!(next(&mut a).await, (big, to_b));

    // The relay a frame leaves counts its sender, the one it reaches its receiver.
    let (s1, s2) = (r1.socket.engine_stats(), r2.socket.engine_stats());
    assert!(s1.relay_handed_over_packets > 0 && s1.relay_taken_over_packets > 0);
    assert!(s2.relay_handed_over_bytes > 20_000, "{s2:?}");
    assert_eq!(s1.relay_forwarded_packets, s1.relay_taken_over_packets);
    let traffic = r1.socket.take_relay_key_traffic();
    assert_eq!(traffic.len(), 1, "{traffic:?}");
    assert_eq!(traffic[0].key, a_key);
    assert!(traffic[0].sent_bytes > 0 && traffic[0].received_bytes > 20_000);
}

#[tokio::test]
async fn a_client_of_no_relay_is_unreachable() {
    let (r1, r2) = two_relays(RelayLimits::default()).await;
    let (a, a_key) = client(lo(), r1.addr).await;
    let (_b, b_key) = client(lo(), r2.addr).await;
    let nobody = Keypair::generate().public;
    let refused = a.connect_via(r1.addr, nobody).await;
    assert!(
        matches!(refused, Err(Error::Unreachable { key }) if key == nobody),
        "{refused:?}"
    );
    // The second relay had no session for it either, and never handed it back.
    assert!(r1.handed.load(Ordering::Relaxed) >= 1);
    assert_eq!(r2.handed.load(Ordering::Relaxed), 0, "a frame went around");

    // What the policy denies never leaves the relay.
    let before = r1.handed.load(Ordering::Relaxed);
    r1.socket
        .set_relay_policy(Some(Arc::new(move |from: &[u8; 32], _: &[u8; 32]| {
            *from != a_key
        })));
    let denied = a.connect_via(r1.addr, b_key).await;
    assert!(
        matches!(denied, Err(Error::Unreachable { .. })),
        "{denied:?}"
    );
    assert_eq!(r1.handed.load(Ordering::Relaxed), before);

    // Without an uplink the other relay's clients are unreachable.
    r1.socket
        .set_relay_policy(Some(Arc::new(|_: &[u8; 32], _: &[u8; 32]| true)));
    r1.socket.set_relay_uplink(None);
    let alone = a.connect_via(r1.addr, b_key).await;
    assert!(matches!(alone, Err(Error::Unreachable { .. })), "{alone:?}");
}

#[tokio::test]
async fn introductions_cross_relays() {
    let (r1, r2) = two_relays(RelayLimits::default()).await;
    let (a, a_key) = client(lo(), r1.addr).await;
    let (b, b_key) = client(lo(), r2.addr).await;
    let (mut a_events, mut b_events) = (a.events(), b.events());
    let to_b = a.connect_via(r1.addr, b_key).await.unwrap();
    let to_a = PeerAddr::Relayed {
        relay: r2.addr,
        key: a_key,
    };
    timeout(PATIENCE, async {
        while b.peer_path(to_a).is_none() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();

    // One side asking learns nothing, and tells the other nothing.
    a.punch(to_b).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(a.peer_path(to_b), Some(Path::Relayed(r1.addr)));
    assert_eq!(r1.socket.engine_stats().relay_introductions, 0);
    assert_eq!(r2.socket.engine_stats().relay_introductions, 0);

    b.punch(to_a).unwrap();
    assert_eq!(moved(&mut a_events).await, b.local_addr().unwrap());
    assert_eq!(moved(&mut b_events).await, a.local_addr().unwrap());
    assert_eq!(r1.socket.engine_stats().relay_introductions, 1);
    assert_eq!(r2.socket.engine_stats().relay_introductions, 1);
}

#[tokio::test]
async fn a_relay_charges_what_others_hand_over() {
    let source = relay(RelayLimits::default()).await;
    let target = relay(RelayLimits::default().total_packet_rate(0.0, 30.0)).await;
    link(&source, &target);
    link(&target, &source);
    let (a, a_key) = client(lo(), source.addr).await;
    let (_b, b_key) = client(lo(), target.addr).await;
    let there = target.socket.sender();
    let frame = Bytes::from_static(&[0; 100]);
    let mut delivered = 0;
    for _ in 0..100 {
        match there.relay_deliver(a_key, b_key, frame.clone()).await {
            RelayDelivery::Delivered => delivered += 1,
            other => assert_eq!(other, RelayDelivery::Dropped),
        }
    }
    assert_eq!(delivered, 30);
    assert_eq!(target.socket.engine_stats().relay_dropped_rate_limited, 70);
    let oversize = Bytes::from(vec![0; 1_501]);
    assert_eq!(
        there.relay_deliver(a_key, b_key, oversize).await,
        RelayDelivery::Dropped
    );

    // A socket that is no relay node takes nothing.
    let plain = a.sender();
    assert_eq!(
        plain.relay_deliver(a_key, b_key, frame).await,
        RelayDelivery::Dropped
    );
}

#[tokio::test]
async fn a_relay_charges_what_it_hands_over() {
    let source = relay(RelayLimits::default().packet_rate(0.0, 60.0)).await;
    let target = relay(RelayLimits::default()).await;
    link(&source, &target);
    link(&target, &source);
    let (a, _) = client(lo().punching(false), source.addr).await;
    let (_b, b_key) = client(lo().punching(false), target.addr).await;
    let to_b = a.connect_via(source.addr, b_key).await.unwrap();
    let handed = || source.handed.load(Ordering::Relaxed);
    timeout(PATIENCE, async {
        while handed() < 60 {
            a.send_unreliable(vec![7; 100], to_b).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .unwrap();
    for _ in 0..50 {
        a.send_unreliable(vec![7; 100], to_b).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        handed(),
        60,
        "the sender's budget does not end at its relay"
    );
}

/// A message above the MTU leaves in one datagram, never as retransmitted fragments.
#[tokio::test]
async fn whole_datagrams_are_not_fragmented() {
    let key = Keypair::generate();
    let mut server: Socket = lo().port(0).security(key).listen().await.unwrap();
    let addr = server.local_addr().unwrap();
    let client: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    client.connect(addr).await.unwrap();
    let sizes = [10usize, 1_600, 1_600, 20];
    client
        .sender()
        .send_unreliable_whole(sizes.map(|len| vec![7u8; len]), addr)
        .await
        .unwrap();
    for len in sizes {
        assert_eq!(next(&mut server).await.0.len(), len);
    }
    // Lost for good while the path is broken: nothing brings it back.
    client.debug_block_addr(addr, true);
    client
        .sender()
        .send_unreliable_whole([vec![1u8; 1_600]], addr)
        .await
        .unwrap();
    client.debug_block_addr(addr, false);
    client.send_unreliable(vec![2u8; 5], addr).await.unwrap();
    assert_eq!(next(&mut server).await.0, vec![2; 5]);
    assert!(
        timeout(Duration::from_millis(500), server.recv())
            .await
            .is_err()
    );
}
