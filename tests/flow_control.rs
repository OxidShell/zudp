//! Flow control: senders stopped by the receiver's window, and how they resume.

mod common;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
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
