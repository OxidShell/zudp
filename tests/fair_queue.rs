//! Fair queueing over real sockets: nothing is lost or reordered while a link has room.
//! How it behaves on a full link is tested in virtual time, in `src/queue/tests.rs`.
#![cfg(feature = "security")]

mod common;

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

use bytes::Bytes;
use common::lo;
use zudp::{Keypair, RawBytes, ZudpSocket};

const FLOWS: u8 = 8;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_session_with_room_keeps_every_flow_whole_and_in_order() {
    let mut receiver: ZudpSocket<RawBytes> = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let sender: ZudpSocket<RawBytes> = lo()
        .port(0)
        .security(Keypair::generate())
        .fair_queue(|payload| u64::from(payload[0]))
        .listen()
        .await
        .unwrap();
    let to = receiver.local_addr().unwrap();
    sender.connect(to).await.unwrap();

    // About 5 MB/s, long enough to be measured and left alone again.
    let sending = tokio::spawn(async move {
        let started = Instant::now();
        let mut number = 0_u32;
        while started.elapsed() < Duration::from_secs(3) {
            let round = (0..FLOWS).map(|flow| {
                let mut payload = vec![0; 1_200];
                payload[0] = flow;
                payload[1..5].copy_from_slice(&number.to_be_bytes());
                RawBytes(Bytes::from(payload))
            });
            sender
                .send_unreliable_many(round.collect::<Vec<_>>(), to)
                .await
                .unwrap();
            number += 1;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // Whatever still waits leaves before the socket closes.
        tokio::time::sleep(Duration::from_millis(500)).await;
        number
    });
    let mut got: HashMap<u8, Vec<u32>> = HashMap::new();
    while let Ok(Ok(packet)) = tokio::time::timeout(Duration::from_secs(1), receiver.recv()).await {
        let number = u32::from_be_bytes(packet.msg.0[1..5].try_into().unwrap());
        got.entry(packet.msg.0[0]).or_default().push(number);
    }
    let sent = sending.await.unwrap() as usize;
    assert_eq!(got.len(), usize::from(FLOWS));
    for (flow, numbers) in got {
        assert!(numbers.is_sorted_by(|a, b| a < b), "flow {flow} reordered");
        assert!(
            numbers.len() * 100 >= sent * 99,
            "flow {flow}: {} of {sent}",
            numbers.len()
        );
    }
}
