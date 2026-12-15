//! Flow control: senders stopped by the receiver's window, and how they resume.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use common::{Dir, Proxy, lo};
use tokio::time::timeout;

/// Type byte of a plaintext `Ack` frame.
const ACK: u8 = 0x16;

#[tokio::test(flavor = "multi_thread")]
async fn a_sender_resumes_when_every_early_window_update_is_lost() {
    const COUNT: u32 = 5_000;
    let mut server = lo()
        .port(0)
        .rate_limit(0.0)
        .listen::<Vec<u8>>()
        .await
        .unwrap();
    let drop_acks = Arc::new(AtomicBool::new(false));
    let proxy = Proxy::new(server.local_addr().unwrap(), {
        let drop_acks = drop_acks.clone();
        move |dir, wire| {
            !(dir == Dir::ToClient
                && drop_acks.load(Ordering::Relaxed)
                && wire.last() == Some(&ACK))
        }
    })
    .await;
    let client = lo()
        .port(0)
        .rate_limit(0.0)
        .connect::<Vec<u8>>(proxy.addr)
        .await
        .unwrap();
    let sender = tokio::spawn(async move {
        for i in 0..COUNT {
            client.send(i.to_be_bytes().to_vec()).await.unwrap();
        }
        client
    });
    // Nothing is read: the inbound queue and then the receive window fill up, and the
    // sender stops with everything it sent acknowledged.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!sender.is_finished(), "the window never closed");

    // The application reads what arrived, which reopens the window, while every
    // acknowledgement (window updates and their repeats) is lost for a second.
    drop_acks.store(true, Ordering::Relaxed);
    let mut next = 0u32;
    let take = |next: &mut u32, msg: &[u8]| {
        assert_eq!(u32::from_be_bytes(msg[..4].try_into().unwrap()), *next);
        *next += 1;
    };
    while let Ok(Ok(packet)) = timeout(Duration::from_millis(200), server.recv()).await {
        take(&mut next, &packet.msg);
    }
    assert!(next < COUNT, "the sender never waited");
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop_acks.store(false, Ordering::Relaxed);

    while next < COUNT {
        let packet = timeout(Duration::from_secs(5), server.recv())
            .await
            .unwrap_or_else(|_| panic!("stalled after {next} of {COUNT} messages"))
            .unwrap();
        take(&mut next, &packet.msg);
    }
    drop(sender.await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receive_budget_full_of_frames_behind_a_hole_still_takes_the_hole() {
    const COUNT: u32 = 600;
    let mut server = lo()
        .port(0)
        .rate_limit(0.0)
        .recv_buffer(64 * 1024)
        .listen::<Vec<u8>>()
        .await
        .unwrap();
    // The first two transmissions of the first frame are lost: what follows it fills
    // the receive budget while the hole waits for a retransmission.
    let first_lost = Arc::new(AtomicUsize::new(0));
    let proxy = Proxy::new(server.local_addr().unwrap(), {
        let first_lost = first_lost.clone();
        move |dir, wire| {
            let first = dir == Dir::ToServer
                && wire.len() > 11
                && wire.last() == Some(&0x01)
                && wire[wire.len() - 11..wire.len() - 3] == 1u64.to_be_bytes();
            !(first && first_lost.fetch_add(1, Ordering::Relaxed) < 2)
        }
    })
    .await;
    let client = lo()
        .port(0)
        .rate_limit(0.0)
        .connect::<Vec<u8>>(proxy.addr)
        .await
        .unwrap();
    let sender = tokio::spawn(async move {
        for i in 0..COUNT {
            let mut msg = vec![0u8; 1_000];
            msg[..4].copy_from_slice(&i.to_be_bytes());
            client.send(msg).await.unwrap();
        }
        client
    });
    for i in 0..COUNT {
        let packet = timeout(Duration::from_secs(5), server.recv())
            .await
            .unwrap_or_else(|_| panic!("stalled after {i} of {COUNT} messages"))
            .unwrap();
        assert_eq!(u32::from_be_bytes(packet.msg[..4].try_into().unwrap()), i);
    }
    assert!(first_lost.load(Ordering::Relaxed) > 2);
    drop(sender.await.unwrap());
}
