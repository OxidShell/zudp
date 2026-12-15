//! Reliable delivery over lossy, reordering paths.
#![cfg(feature = "security")]

mod common;

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use common::{LO, lo};
use tokio::{net::UdpSocket, sync::Mutex, time::timeout};
use zudp::Keypair;

type Socket = zudp::ZudpSocket<Vec<u8>>;

/// How the path between client and server treats a datagram.
#[derive(Clone, Copy)]
struct Path {
    /// Percent of datagrams lost, either way.
    loss: u64,
    /// Percent of datagrams held back a few milliseconds, so later ones overtake them.
    reorder: u64,
    seed: u64,
}

/// xorshift64*: deterministic per seed, so a failure replays.
struct Rng(AtomicU64);

impl Rng {
    fn percent(&self) -> u64 {
        let mut x = self.0.load(Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0.store(x, Ordering::Relaxed);
        x.wrapping_mul(0x2545_f491_4f6c_dd1d) % 100
    }
}

/// A UDP middlebox between one client and one server that loses and reorders datagrams.
/// `drop_to_server` can also drop datagrams by content.
struct LossyPath {
    addr: SocketAddr,
}

type Verdict = Arc<dyn Fn(&[u8]) -> bool + Send + Sync>;

impl LossyPath {
    async fn new(server: SocketAddr, path: Path, drop_to_server: Verdict) -> Self {
        let front = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let back = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let client = Arc::new(Mutex::new(None::<SocketAddr>));
        let rng = Arc::new(Rng(AtomicU64::new(path.seed | 1)));
        let forward = move |out: Arc<UdpSocket>, to: SocketAddr, data: Vec<u8>, rng: &Rng| {
            if rng.percent() < path.loss {
                return;
            }
            if rng.percent() < path.reorder {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(3)).await;
                    let _ = out.send_to(&data, to).await;
                });
            } else {
                tokio::spawn(async move {
                    let _ = out.send_to(&data, to).await;
                });
            }
        };
        {
            let (front, back, client, rng) =
                (front.clone(), back.clone(), client.clone(), rng.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = front.recv_from(&mut buf).await {
                    *client.lock().await = Some(from);
                    if drop_to_server(&buf[..n]) {
                        continue;
                    }
                    forward(back.clone(), server, buf[..n].to_vec(), &rng);
                }
            });
        }
        let addr = front.local_addr().unwrap();
        {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, _)) = back.recv_from(&mut buf).await {
                    let Some(c) = *client.lock().await else {
                        continue;
                    };
                    forward(front.clone(), c, buf[..n].to_vec(), &rng);
                }
            });
        }
        Self { addr }
    }
}

fn keep_all() -> Verdict {
    Arc::new(|_| false)
}

/// A secure session through a lossy path: (server, client).
async fn session(path: Path, drop_to_server: Verdict) -> (Socket, zudp::ZudpConn<Vec<u8>>) {
    let kp = Keypair::generate();
    let key = *kp.public_key();
    let server: Socket = lo().port(0).security(kp).listen().await.unwrap();
    let lossy = LossyPath::new(server.local_addr().unwrap(), path, drop_to_server).await;
    let client = lo()
        .port(0)
        .security(Keypair::generate())
        .handshake_timeout(Duration::from_secs(10))
        .connect_with_key::<Vec<u8>>(lossy.addr, key)
        .await
        .unwrap();
    (server, client)
}

/// Receive `count` messages, checking each against `expect(i)`; returns how long it took.
async fn receive(
    server: &mut Socket,
    count: usize,
    deadline: Duration,
    expect: impl Fn(usize, &[u8]),
) -> Duration {
    let start = Instant::now();
    for i in 0..count {
        let left = deadline.saturating_sub(start.elapsed());
        let packet = timeout(left, server.recv())
            .await
            .unwrap_or_else(|_| panic!("only {i} of {count} messages within {deadline:?}"))
            .unwrap();
        expect(i, &packet.msg);
    }
    start.elapsed()
}

fn message(i: usize, len: usize) -> Vec<u8> {
    let mut m = vec![0u8; len];
    m[..8].copy_from_slice(&(i as u64).to_be_bytes());
    if let Some(last) = m.last_mut() {
        *last = 0xa5;
    }
    m
}

fn check(i: usize, len: usize) -> impl Fn(usize, &[u8]) {
    move |got_i, msg| {
        assert_eq!(msg.len(), len);
        assert_eq!(msg[..8], (i + got_i).to_be_bytes(), "out of order");
        assert_eq!(msg.last(), Some(&0xa5));
    }
}

const LOSSES: [u64; 4] = [0, 2, 5, 10];
const DEADLINE: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_megabyte_messages_arrive_through_loss() {
    for (n, loss) in LOSSES.into_iter().enumerate() {
        let path = Path {
            loss,
            reorder: 5,
            seed: 0x1000 + n as u64,
        };
        let (mut server, client) = session(path, keep_all()).await;
        client.send(message(0, 1_000_000)).await.unwrap();
        let took = receive(&mut server, 1, DEADLINE, check(0, 1_000_000)).await;
        eprintln!("1 MB at {loss}% loss: {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn back_to_back_megabyte_messages_arrive_through_loss() {
    for (n, loss) in LOSSES.into_iter().enumerate() {
        let path = Path {
            loss,
            reorder: 5,
            seed: 0x2000 + n as u64,
        };
        let (mut server, client) = session(path, keep_all()).await;
        let sender = tokio::spawn(async move {
            for i in 0..4 {
                client.send(message(i, 1_000_000)).await.unwrap();
            }
            client
        });
        let took = receive(&mut server, 4, DEADLINE, check(0, 1_000_000)).await;
        drop(sender.await.unwrap());
        eprintln!("4 x 1 MB back to back at {loss}% loss: {took:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_of_small_messages_arrives_through_loss() {
    for (n, loss) in LOSSES.into_iter().enumerate() {
        let path = Path {
            loss,
            reorder: 5,
            seed: 0x3000 + n as u64,
        };
        let (mut server, client) = session(path, keep_all()).await;
        let sender = tokio::spawn(async move {
            for chunk in 0..20 {
                client
                    .send_many((0..1_000).map(|i| message(chunk * 1_000 + i, 1_200)))
                    .await
                    .unwrap();
            }
            client
        });
        let took = receive(&mut server, 20_000, DEADLINE, check(0, 1_200)).await;
        drop(sender.await.unwrap());
        eprintln!("20 000 x 1.2 kB at {loss}% loss: {took:?}");
    }
}

/// The last fragments of a message are lost, every time they are first sent: nothing
/// follows them to reveal the gap, so only the sender's retransmission timer recovers.
/// On a plain socket, so the path can read which fragment a datagram carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_tail_is_recovered() {
    // Fragment: [payload][msg_id u32][total u16][idx u16][seq u64][stream u16][0x05].
    let seen = Arc::new(std::sync::Mutex::new(std::collections::HashSet::new()));
    let tail: Verdict = {
        let seen = seen.clone();
        Arc::new(move |d: &[u8]| {
            let n = d.len();
            if n < 19 || d[n - 1] != 0x05 {
                return false;
            }
            let total = u16::from_be_bytes([d[n - 15], d[n - 14]]);
            let idx = u16::from_be_bytes([d[n - 13], d[n - 12]]);
            // The last 25 fragments, first copies only.
            idx + 25 >= total && seen.lock().unwrap().insert(idx)
        })
    };
    let mut server: Socket = lo().port(0).listen().await.unwrap();
    let path = Path {
        loss: 0,
        reorder: 0,
        seed: 7,
    };
    let lossy = LossyPath::new(server.local_addr().unwrap(), path, tail).await;
    let client = lo().port(0).connect::<Vec<u8>>(lossy.addr).await.unwrap();
    client.send(message(0, 1_000_000)).await.unwrap();
    let took = receive(&mut server, 1, DEADLINE, check(0, 1_000_000)).await;
    assert_eq!(seen.lock().unwrap().len(), 25, "the tail was not dropped");
    eprintln!("1 MB with its last 25 fragments lost: {took:?}");
}

/// Without security the same recovery holds on a plain socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plain_sockets_recover_from_loss_too() {
    let mut server: Socket = lo().port(0).listen().await.unwrap();
    let path = Path {
        loss: 5,
        reorder: 5,
        seed: 99,
    };
    let lossy = LossyPath::new(server.local_addr().unwrap(), path, keep_all()).await;
    let client = lo().port(0).connect::<Vec<u8>>(lossy.addr).await.unwrap();
    let sender = tokio::spawn(async move {
        for i in 0..2 {
            client.send(message(i, 500_000)).await.unwrap();
        }
        client
    });
    let took = receive(&mut server, 2, DEADLINE, check(0, 500_000)).await;
    drop(sender.await.unwrap());
    eprintln!("2 x 500 kB plain at 5% loss: {took:?}");
}

/// A receiver that stops reading holds the sender back instead of losing messages: the
/// sender waits for the window to open, and every message arrives once reading resumes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_backpressures_the_sender() {
    let path = Path {
        loss: 2,
        reorder: 0,
        seed: 42,
    };
    let (mut server, client) = session(path, keep_all()).await;
    let sender = tokio::spawn(async move {
        client
            .send_many((0..6_000).map(|i| message(i, 1_000)))
            .await
            .unwrap();
        client
    });
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(
        !sender.is_finished(),
        "6 000 frames cannot all be in flight while nobody reads"
    );
    receive(&mut server, 6_000, DEADLINE, check(0, 1_000)).await;
    drop(timeout(DEADLINE, sender).await.unwrap().unwrap());
}

/// A sender waiting for room gives up once its session is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_sender_fails_when_its_session_ends() {
    let path = Path {
        loss: 0,
        reorder: 0,
        seed: 1,
    };
    let (server, client) = session(path, keep_all()).await;
    let client = Arc::new(client);
    let sender = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .send_many((0..6_000).map(|i| message(i, 1_000)))
                .await
        })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!sender.is_finished());
    assert!(client.sender().remove_peer(client.peer()));
    let result = timeout(Duration::from_secs(2), sender)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(result, Err(zudp::Error::NoSession { .. })),
        "{result:?}"
    );
    drop(server);
}
