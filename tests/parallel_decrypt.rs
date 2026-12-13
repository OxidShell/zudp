//! Large receive batches are decrypted on several threads; what the application sees must
//! not change: every frame once, in arrival order, replays rejected.

use std::{
    net::SocketAddr,
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use parking_lot::Mutex;
use tokio::{net::UdpSocket, time::timeout};
use zudp::{Keypair, RawBytes};

mod common;
use common::{LO, lo};

const BATCHES: u32 = 8;
const PER_BATCH: u32 = 64;

/// Forwards between one client and one server.  While `hold` is set, datagrams to the
/// server are queued; [`HoldingProxy::release`] then sends each queued one twice, back
/// to back, so the server receives large batches full of exact duplicates.
struct HoldingProxy {
    addr: SocketAddr,
    hold: Arc<AtomicBool>,
    queue: Arc<Mutex<Vec<Vec<u8>>>>,
    back: Arc<UdpSocket>,
    server: SocketAddr,
}

impl HoldingProxy {
    async fn new(server: SocketAddr) -> Self {
        let front = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let back = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let client: Arc<Mutex<Option<SocketAddr>>> = Arc::default();
        let hold = Arc::new(AtomicBool::new(false));
        let queue: Arc<Mutex<Vec<Vec<u8>>>> = Arc::default();
        let addr = front.local_addr().unwrap();
        {
            let (front, back, client, hold, queue) = (
                front.clone(),
                back.clone(),
                client.clone(),
                hold.clone(),
                queue.clone(),
            );
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                loop {
                    let (n, from) = front.recv_from(&mut buf).await.unwrap();
                    *client.lock() = Some(from);
                    if hold.load(Ordering::SeqCst) {
                        queue.lock().push(buf[..n].to_vec());
                    } else {
                        back.send_to(&buf[..n], server).await.unwrap();
                    }
                }
            });
        }
        {
            let (front, back) = (front, back.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                loop {
                    let (n, _) = back.recv_from(&mut buf).await.unwrap();
                    let to = *client.lock();
                    if let Some(to) = to {
                        front.send_to(&buf[..n], to).await.unwrap();
                    }
                }
            });
        }
        Self {
            addr,
            hold,
            queue,
            back,
            server,
        }
    }

    async fn release(&self) {
        let queued = std::mem::take(&mut *self.queue.lock());
        for datagram in &queued {
            self.back.send_to(datagram, self.server).await.unwrap();
            self.back.send_to(datagram, self.server).await.unwrap();
        }
        self.hold.store(false, Ordering::SeqCst);
    }
}

/// One burst: datagrams of `len` bytes, AES-256-GCM offered or not, a server decrypting
/// on `threads` threads.
struct Burst {
    threads: usize,
    aes_gcm: bool,
    len: usize,
}

impl Burst {
    /// Send `BATCHES * PER_BATCH` numbered datagrams through a [`HoldingProxy`]; returns
    /// the numbers in the order the server received them and how many frames it
    /// decrypted in parallel.
    async fn run(self) -> (Vec<u32>, u64) {
        // Room for the largest datagrams in one frame each.
        let base = || lo().port(0).mtu(9_000).security(Keypair::generate());
        let mut server: zudp::ZudpSocket<RawBytes> = base()
            .aes_gcm(self.aes_gcm)
            .decrypt_threads(NonZeroUsize::new(self.threads).unwrap())
            .listen()
            .await
            .unwrap();
        let proxy = HoldingProxy::new(server.local_addr().unwrap()).await;
        let client = base().connect::<RawBytes>(proxy.addr).await.unwrap();
        proxy.hold.store(true, Ordering::SeqCst);
        for batch in 0..BATCHES {
            let msgs = (0..PER_BATCH).map(|i| {
                let mut payload = vec![0xa5u8; self.len];
                payload[..4].copy_from_slice(&(batch * PER_BATCH + i).to_be_bytes());
                RawBytes(payload.into())
            });
            client.send_unreliable_many(msgs).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        proxy.release().await;

        let mut got = Vec::new();
        while let Ok(Ok(packet)) = timeout(Duration::from_millis(500), server.recv()).await {
            let number = packet.msg.0.first_chunk::<4>().copied().unwrap();
            got.push(u32::from_be_bytes(number));
        }
        (got, server.engine_stats().decrypted_in_parallel)
    }
}

/// Every frame at most once and in the order sent.  A burst of large datagrams can
/// overflow the receive buffer, so losing some is allowed (they are unreliable), but at
/// least half must arrive.
fn assert_once_in_order(got: &[u32]) {
    assert!(
        got.windows(2).all(|pair| pair[0] < pair[1]),
        "duplicated or reordered: {got:?}"
    );
    let sent = usize::try_from(BATCHES * PER_BATCH).unwrap();
    assert!(
        got.len() * 2 >= sent,
        "only {} of {sent} arrived",
        got.len()
    );
}

/// Large ChaCha20-Poly1305 frames are worth sharing out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parallel_decryption_delivers_every_frame_once_in_order() {
    let (got, parallel) = Burst {
        threads: 4,
        aes_gcm: false,
        len: 8_000,
    }
    .run()
    .await;
    assert_once_in_order(&got);
    assert!(
        parallel > 0,
        "a burst of {} large datagrams should arrive in batches worth sharing out",
        2 * BATCHES * PER_BATCH
    );
}

/// A batch of small frames costs less to open than to hand to another thread.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cheap_batches_are_decrypted_inline() {
    let (got, parallel) = Burst {
        threads: 4,
        aes_gcm: true,
        len: 1_000,
    }
    .run()
    .await;
    assert_once_in_order(&got);
    assert_eq!(parallel, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_decrypt_thread_decrypts_inline() {
    let (got, parallel) = Burst {
        threads: 1,
        aes_gcm: false,
        len: 8_000,
    }
    .run()
    .await;
    assert_once_in_order(&got);
    assert_eq!(parallel, 0);
}
