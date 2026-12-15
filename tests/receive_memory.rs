//! What a peer with a session can make the receiver hold.  Each test measures this
//! process's resident memory, so they live alone in this file and run one at a time.
#![cfg(all(feature = "security", target_os = "linux"))]

mod common;

use std::{
    net::SocketAddr,
    time::{Duration, SystemTime},
};

use common::{LO, lo};
use snow::{HandshakeState, StatelessTransportState};
use tokio::{net::UdpSocket, sync::Mutex, time::timeout};
use zudp::{Keypair, WIRE_VERSION};

type Socket = zudp::ZudpSocket<Vec<u8>>;

/// One test at a time: they compare this process's resident memory.
static SERIAL: Mutex<()> = Mutex::const_new(());

const IK: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE: [u8; 5] = [b'z', b'u', b'd', b'p', WIRE_VERSION];

fn mac1(responder: &[u8; 32], message: &[u8]) -> [u8; 16] {
    let mut material = b"zudp/5 mac1".to_vec();
    material.extend_from_slice(responder);
    let tag = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &material),
        message,
    );
    tag.as_ref()[..16].try_into().unwrap()
}

fn now_nanos() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    )
    .unwrap()
}

fn ik_initiation(
    kp: &Keypair,
    server_key: &[u8; 32],
    index: u32,
    ts: u64,
) -> (HandshakeState, Vec<u8>) {
    let mut hs = snow::Builder::new(IK.parse().unwrap())
        .local_private_key(&kp.private)
        .remote_public_key(server_key)
        .prologue(&PROLOGUE)
        .build_initiator()
        .unwrap();
    let mut payload = index.to_be_bytes().to_vec();
    payload.push(0);
    payload.extend_from_slice(&ts.to_be_bytes());
    payload.extend_from_slice(&0u32.to_be_bytes());
    let mut buf = vec![0u8; 512];
    let n = hs.write_message(&payload, &mut buf).unwrap();
    let mut wire = buf[..n].to_vec();
    wire.extend_from_slice(&mac1(server_key, &buf[..n]));
    wire.extend_from_slice(&[4, WIRE_VERSION, 0x09]);
    (hs, wire)
}

fn seal(t: &StatelessTransportState, nonce: u64, index: u32, inner: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; inner.len() + 64];
    let n = t.write_message(nonce, inner, &mut out).unwrap();
    out.truncate(n);
    out.extend_from_slice(&nonce.to_be_bytes());
    out.extend_from_slice(&index.to_be_bytes());
    out.push(0x0A);
    out
}

struct Raw {
    sock: UdpSocket,
    t: StatelessTransportState,
    remote_index: u32,
    nonce: u64,
    server: SocketAddr,
}

impl Raw {
    async fn connect(server: SocketAddr, server_key: &[u8; 32]) -> Self {
        let sock = UdpSocket::bind((LO, 0)).await.unwrap();
        let (mut hs, wire) =
            ik_initiation(&Keypair::generate(), server_key, 0x4141_4141, now_nanos());
        sock.send_to(&wire, server).await.unwrap();
        let mut buf = vec![0u8; 65_536];
        let reply = loop {
            let (n, _) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
                .await
                .expect("IK reply")
                .unwrap();
            if buf[n - 1] == 0x09 {
                break buf[..n].to_vec();
            }
        };
        let mut pl = vec![0u8; 512];
        hs.read_message(&reply[..reply.len() - 3], &mut pl).unwrap();
        let remote_index = u32::from_be_bytes(pl[..4].try_into().unwrap());
        let mut raw = Self {
            sock,
            t: hs.into_stateless_transport_mode().unwrap(),
            remote_index,
            nonce: 0,
            server,
        };
        let mut ping = 1u64.to_be_bytes().to_vec();
        ping.extend_from_slice(&7u64.to_be_bytes());
        ping.push(0x03);
        raw.send(&ping).await;
        raw
    }

    async fn send(&mut self, inner: &[u8]) {
        let w = seal(&self.t, self.nonce, self.remote_index, inner);
        self.nonce += 1;
        self.sock.send_to(&w, self.server).await.unwrap();
    }
}

fn fragment(payload: &[u8], msg_id: u32, total: u16, idx: u16, seq: u64, stream: u16) -> Vec<u8> {
    let mut w = payload.to_vec();
    w.extend_from_slice(&msg_id.to_be_bytes());
    w.extend_from_slice(&total.to_be_bytes());
    w.extend_from_slice(&idx.to_be_bytes());
    w.extend_from_slice(&seq.to_be_bytes());
    w.extend_from_slice(&stream.to_be_bytes());
    w.push(0x05);
    w
}

fn rss_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap()
        .parse()
        .unwrap()
}

fn stream_frame(payload: &[u8], seq: u64, stream_id: u16) -> Vec<u8> {
    let mut w = payload.to_vec();
    w.extend_from_slice(&seq.to_be_bytes());
    w.extend_from_slice(&stream_id.to_be_bytes());
    w.push(0x01);
    w
}

/// Send `frames` in a session, pacing so the receiver's socket buffer never overflows.
async fn flood(peer: &mut Raw, frames: impl Iterator<Item = Vec<u8>>) -> u64 {
    let mut sent = 0u64;
    for f in frames {
        peer.send(&f).await;
        sent += 1;
        if sent.is_multiple_of(128) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    sent
}

async fn server(budget: usize) -> (Socket, SocketAddr, [u8; 32]) {
    let keys = Keypair::generate();
    let server: Socket = lo()
        .port(0)
        .security(keys.clone())
        .recv_buffer(budget)
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    (server, addr, keys.public)
}

/// Empty fragments announcing 1 024-fragment messages, 64 per stream on 256 streams: each
/// opens an assembly, which costs memory whatever its payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_fragments_stay_within_the_receive_budget() {
    let _serial = SERIAL.lock().await;
    let (_server, addr, key) = server(64 << 10).await;
    let mut peer = Raw::connect(addr, &key).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = rss_kib();
    let frames = (0..256u16).flat_map(|stream| {
        (1..=64u64).map(move |seq| {
            let msg_id = u32::from(stream) * 64 + u32::try_from(seq).unwrap();
            fragment(b"", msg_id, 1024, 0, seq, stream)
        })
    });
    let sent = flood(&mut peer, frames).await;
    let grown = rss_kib().saturating_sub(before);
    eprintln!("{sent} empty fragments: +{grown} KiB");
    assert!(grown < 16 << 10, "{grown} KiB held past a 64 KiB budget");
}

/// Empty frames held behind a hole on many streams.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_frames_behind_a_hole_stay_within_the_receive_budget() {
    let _serial = SERIAL.lock().await;
    let (_server, addr, key) = server(64 << 10).await;
    let mut peer = Raw::connect(addr, &key).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = rss_kib();
    let frames =
        (0..128u16).flat_map(|stream| (2..=1024u64).map(move |seq| stream_frame(b"", seq, stream)));
    let sent = flood(&mut peer, frames).await;
    let grown = rss_kib().saturating_sub(before);
    eprintln!("{sent} empty frames behind a hole: +{grown} KiB");
    assert!(grown < 16 << 10, "{grown} KiB held past a 64 KiB budget");
}

/// Many sessions, each within its own budget, stay within the socket's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_sessions_stay_within_the_socket_budget() {
    let _serial = SERIAL.lock().await;
    let keys = Keypair::generate();
    let _server: Socket = lo()
        .port(0)
        .security(keys.clone())
        .recv_buffer(8 << 20)
        .recv_buffer_total(4 << 20)
        .listen()
        .await
        .unwrap();
    let addr = _server.local_addr().unwrap();
    let mut peers = Vec::new();
    for _ in 0..8 {
        peers.push(Raw::connect(addr, &keys.public).await);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = rss_kib();
    let filler = vec![0xee; 1_000];
    for peer in &mut peers {
        // 2 MB each behind a hole at 1: 16 MB in all against a 4 MiB socket budget.
        let frames = (0..2u16).flat_map(|stream| {
            let filler = filler.clone();
            (2..=1024u64).map(move |seq| stream_frame(&filler, seq, stream))
        });
        flood(peer, frames).await;
    }
    let grown = rss_kib().saturating_sub(before);
    eprintln!("8 sessions x 2 MB behind holes: +{grown} KiB");
    assert!(
        grown < 12 << 10,
        "{grown} KiB held past a 4 MiB socket budget"
    );
}
