//! Flow control: senders stopped by the receiver's window, and how they resume.

mod common;

use std::{
    net::SocketAddr,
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

/// A path whose delay can change, losing `loss` percent of data frames to the server.
struct SlowPath {
    addr: SocketAddr,
    delay_ms: Arc<std::sync::atomic::AtomicU64>,
    data_frames: Arc<AtomicUsize>,
}

impl SlowPath {
    async fn new(server: SocketAddr, loss: u64) -> Self {
        use std::sync::atomic::AtomicU64;
        use tokio::net::UdpSocket;
        let front = Arc::new(UdpSocket::bind((common::LO, 0)).await.unwrap());
        let back = Arc::new(UdpSocket::bind((common::LO, 0)).await.unwrap());
        let client = Arc::new(tokio::sync::Mutex::new(None));
        let delay_ms = Arc::new(AtomicU64::new(0));
        let data_frames = Arc::new(AtomicUsize::new(0));
        let rng = Arc::new(AtomicU64::new(0x9e37_79b9_7f4a_7c15));
        let percent = move || {
            let mut x = rng.load(Ordering::Relaxed);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            rng.store(x, Ordering::Relaxed);
            x % 100
        };
        // One queue per direction keeps datagrams in order: the path delays, it does not
        // reorder.
        let delayed = |out: Arc<UdpSocket>| {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(
                tokio::time::Instant,
                SocketAddr,
                Vec<u8>,
            )>();
            tokio::spawn(async move {
                while let Some((due, to, data)) = rx.recv().await {
                    tokio::time::sleep_until(due).await;
                    let _ = out.send_to(&data, to).await;
                }
            });
            let delay_ms = delay_ms.clone();
            move |to: SocketAddr, data: Vec<u8>| {
                let due = tokio::time::Instant::now()
                    + Duration::from_millis(delay_ms.load(Ordering::Relaxed));
                let _ = tx.send((due, to, data));
            }
        };
        let to_server = delayed(back.clone());
        let to_client = delayed(front.clone());
        {
            let (front, client, data_frames) = (front.clone(), client.clone(), data_frames.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = front.recv_from(&mut buf).await {
                    *client.lock().await = Some(from);
                    if buf[n - 1] == 0x01 {
                        data_frames.fetch_add(1, Ordering::Relaxed);
                        if percent() < loss {
                            continue;
                        }
                    }
                    to_server(server, buf[..n].to_vec());
                }
            });
        }
        let addr = front.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, _)) = back.recv_from(&mut buf).await {
                if let Some(c) = *client.lock().await {
                    to_client(c, buf[..n].to_vec());
                }
            }
        });
        Self {
            addr,
            delay_ms,
            data_frames,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_path_slower_than_first_measured_does_not_multiply_retransmissions() {
    const COUNT: usize = 3_000;
    let mut server = lo()
        .port(0)
        .rate_limit(0.0)
        .listen::<Vec<u8>>()
        .await
        .unwrap();
    let path = SlowPath::new(server.local_addr().unwrap(), 10).await;
    let client = lo()
        .port(0)
        .rate_limit(0.0)
        .connect::<Vec<u8>>(path.addr)
        .await
        .unwrap();
    // The session measured a loopback round trip; the path then becomes 150 ms each way.
    tokio::time::sleep(Duration::from_millis(100)).await;
    path.delay_ms.store(150, Ordering::Relaxed);
    let sender = tokio::spawn(async move {
        for i in 0..COUNT {
            let mut msg = vec![0u8; 200];
            msg[..8].copy_from_slice(&(i as u64).to_be_bytes());
            client.send(msg).await.unwrap();
        }
        client
    });
    for i in 0..COUNT {
        let packet = timeout(Duration::from_secs(30), server.recv())
            .await
            .unwrap_or_else(|_| panic!("stalled after {i} of {COUNT} messages"))
            .unwrap();
        assert_eq!(packet.msg[..8], (i as u64).to_be_bytes());
    }
    let client = sender.await.unwrap();
    let sent = path.data_frames.load(Ordering::Relaxed);
    eprintln!(
        "{sent} data frames for {COUNT} messages, {:?} retransmitted",
        client.peer_stats().map(|s| s.retransmit_count)
    );
    // 10 % loss needs about 11 % more; a sender timing its retransmissions by the stale
    // loopback round trip resends each lost frame several times per real round trip.
    assert!(
        sent < COUNT * 5 / 4,
        "{sent} data frames for {COUNT} messages"
    );
}
