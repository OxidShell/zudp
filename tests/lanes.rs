//! Busy sessions spread their datagrams over several UDP flows, and only while the other
//! end sees them arrive.
#![cfg(feature = "security")]

mod common;

use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::lo;
use zudp::{Keypair, PeerEvent, RawBytes, ZudpSocket};

type Socket = ZudpSocket<RawBytes>;

const FLOWS: u8 = 32;
const LEN: usize = 1_200;

/// A receiver that knows nothing of its peer's lanes, and a sender with three.
async fn pair() -> (Socket, Socket, SocketAddr) {
    let receiver: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let sender: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .lanes(3, |payload| u64::from(payload[0]))
        .listen()
        .await
        .unwrap();
    let to = receiver.local_addr().unwrap();
    sender.connect(to).await.unwrap();
    (receiver, sender, to)
}

/// `[flow][number: u32 BE][padding]`, one per flow.
fn round(number: u32) -> Vec<RawBytes> {
    (0..FLOWS)
        .map(|flow| {
            let mut payload = vec![0; LEN];
            payload[0] = flow;
            payload[1..5].copy_from_slice(&number.to_be_bytes());
            RawBytes(Bytes::from(payload))
        })
        .collect()
}

/// Sends about 20 MB/s for `time`, reading what arrives; the numbers each flow received.
async fn busy(
    sender: &Socket,
    receiver: &mut Socket,
    to: SocketAddr,
    time: Duration,
) -> HashMap<u8, Vec<u32>> {
    let mut got: HashMap<u8, Vec<u32>> = HashMap::new();
    let started = Instant::now();
    let mut number = 0;
    while started.elapsed() < time {
        sender
            .send_unreliable_many(round(number), to)
            .await
            .unwrap();
        number += 1;
        while let Ok(packet) = tokio::time::timeout(Duration::from_millis(2), receiver.recv()).await
        {
            let payload = packet.unwrap().msg.0;
            let number = u32::from_be_bytes(payload[1..5].try_into().unwrap());
            got.entry(payload[0]).or_default().push(number);
        }
    }
    got
}

#[tokio::test]
async fn a_busy_session_spreads_and_each_flow_stays_in_order() {
    let (mut receiver, sender, to) = pair().await;
    let mut events = receiver.events();
    busy(&sender, &mut receiver, to, Duration::from_millis(1_500)).await;
    assert_eq!(sender.peer_lanes(to), 3);

    let got = busy(&sender, &mut receiver, to, Duration::from_secs(1)).await;
    assert_eq!(got.len(), usize::from(FLOWS));
    for (flow, numbers) in got {
        assert!(
            numbers.is_sorted_by(|a, b| a < b),
            "flow {flow} arrived out of order: {numbers:?}"
        );
        assert!(numbers.len() > 50, "flow {flow}: {}", numbers.len());
    }
    while let Some(event) = events.try_recv() {
        assert!(
            matches!(event, PeerEvent::Connected { .. }),
            "a lane was taken for a move: {event:?}"
        );
    }
}

#[tokio::test]
async fn a_quiet_session_opens_no_port() {
    let (_receiver, sender, to) = pair().await;
    for number in 0..20 {
        sender
            .send_unreliable_many(round(number), to)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(sender.peer_lanes(to), 0);
    assert!(sender.debug_lane_addrs().is_empty());
}

#[tokio::test]
async fn lanes_that_stop_arriving_give_their_flows_back() {
    let (mut receiver, sender, to) = pair().await;
    busy(&sender, &mut receiver, to, Duration::from_millis(1_500)).await;
    assert_eq!(sender.peer_lanes(to), 3);
    let blocked = |on| {
        for lane in sender.debug_lane_addrs() {
            receiver.debug_drop_from(SocketAddr::new(to.ip(), lane.port()), on);
        }
    };
    blocked(true);
    busy(&sender, &mut receiver, to, Duration::from_millis(2_500)).await;
    assert_eq!(sender.peer_lanes(to), 0);
    let got = busy(&sender, &mut receiver, to, Duration::from_millis(500)).await;
    assert_eq!(
        got.len(),
        usize::from(FLOWS),
        "a flow was left on a dead lane"
    );

    for lane in sender.debug_lane_addrs() {
        receiver.debug_drop_from(SocketAddr::new(to.ip(), lane.port()), false);
    }
    busy(&sender, &mut receiver, to, Duration::from_millis(1_500)).await;
    assert_eq!(
        sender.peer_lanes(to),
        3,
        "lanes that arrive again are used again"
    );
}

#[tokio::test]
async fn changing_the_socket_opens_other_ports() {
    let (mut receiver, sender, to) = pair().await;
    busy(&sender, &mut receiver, to, Duration::from_millis(1_500)).await;
    let before = sender.debug_lane_addrs();
    sender.configure_socket(|_| Ok(())).unwrap();
    busy(&sender, &mut receiver, to, Duration::from_millis(2_000)).await;
    let after = sender.debug_lane_addrs();
    assert_eq!((before.len(), after.len()), (3, 3));
    assert!(before.iter().all(|port| !after.contains(port)));
    assert_eq!(sender.peer_lanes(to), 3);
}
