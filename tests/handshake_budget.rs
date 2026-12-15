//! What handshake frames from strangers, spoofed or not, can cost a socket.
#![cfg(feature = "security")]

mod common;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use common::{LO, lo};
use tokio::{net::UdpSocket, time::timeout};
use zudp::{Keypair, WIRE_VERSION};

type Socket = zudp::ZudpSocket<Vec<u8>>;

/// A well-formed XX first message with a fresh pseudo-random ephemeral key.
fn xx_msg1() -> Vec<u8> {
    static STATE: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let mut msg: Vec<u8> = (0..32)
        .map(|_| {
            let x = STATE.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
            ((x ^ (x >> 29)).wrapping_mul(0xbf58_476d_1ce4_e5b9) >> 56) as u8
        })
        .collect();
    msg.extend_from_slice(&[0, 0, 0, 1, 0]);
    msg.extend_from_slice(&[1, WIRE_VERSION, 0x09]);
    msg
}

/// Count the datagrams of each handshake-related kind that came back to `socks`:
/// (handshake replies, cookie replies).
async fn replies(socks: &[UdpSocket]) -> (usize, usize) {
    let (mut msg2, mut cookies) = (0, 0);
    let mut buf = [0u8; 2048];
    for s in socks {
        while let Ok(Ok((n, _))) = timeout(Duration::from_millis(2), s.recv_from(&mut buf)).await {
            match buf[n - 1] {
                0x09 => msg2 += 1,
                0x14 => cookies += 1,
                _ => {}
            }
        }
    }
    (msg2, cookies)
}

async fn sockets_on(ip: u8, count: usize) -> Vec<UdpSocket> {
    let mut socks = Vec::new();
    for _ in 0..count {
        socks.push(
            UdpSocket::bind((IpAddr::V4(Ipv4Addr::new(127, 0, 0, ip)), 0))
                .await
                .unwrap(),
        );
    }
    socks
}

/// One source network holds few half-open states, however many ports it uses.
#[tokio::test]
async fn one_network_holds_few_half_open_handshakes() {
    let server: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let socks = sockets_on(2, 64).await;
    for _ in 0..4 {
        for s in &socks {
            s.send_to(&xx_msg1(), addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(700)).await;
    }
    let (msg2, _) = replies(&socks).await;
    assert!(msg2 <= 16, "{msg2} half-open handshakes for one network");
}

/// Once half-open states fill half the table, a first message without a cookie gets a
/// cookie request instead of state, and a genuine client still connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crowded_half_open_table_asks_for_cookies() {
    let server: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .max_peers(256)
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let mut socks = Vec::new();
    for ip in 2..20u8 {
        socks.extend(sockets_on(ip, 16).await);
    }
    for s in &socks {
        s.send_to(&xx_msg1(), addr).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (msg2, cookies) = replies(&socks).await;
    assert!(
        msg2 <= 128 + 16,
        "{msg2} half-open states in a 256-peer table"
    );
    assert!(cookies > 0, "no cookie asked of a crowd ({msg2} answered)");
    lo().port(0)
        .security(Keypair::generate())
        .connect::<Vec<u8>>(addr)
        .await
        .expect("a genuine XX client gets through with its cookie");
}

/// A spoofer that knows a session's address and sends junk ending in the handshake type
/// byte from it cannot starve the session's rekeys: junk costs no budget, and well-formed
/// handshake frames are only budgeted per source under load.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn spoofed_handshake_noise_does_not_starve_rekeys() {
    let server_kp = Keypair::generate();
    let server_key = *server_kp.public_key();
    let rekey = Duration::from_millis(2000);
    let mut server: Socket = lo()
        .port(0)
        .security(server_kp)
        .rekey_after(rekey)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    // `back` is the client's address as the server sees it; the spoofer sends from it.
    let front = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
    let back = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
    let client_addr = Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
    {
        let (front, back, client_addr) = (front.clone(), back.clone(), client_addr.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, from)) = front.recv_from(&mut buf).await {
                *client_addr.lock().await = Some(from);
                let _ = back.send_to(&buf[..n], server_addr).await;
            }
        });
    }
    {
        let (front, back, client_addr) = (front.clone(), back.clone(), client_addr.clone());
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_536];
            while let Ok((n, _)) = back.recv_from(&mut buf).await {
                if let Some(c) = *client_addr.lock().await {
                    let _ = front.send_to(&buf[..n], c).await;
                }
            }
        });
    }
    let client = lo()
        .port(0)
        .security(Keypair::generate())
        .rekey_after(rekey)
        .connect_with_key::<Vec<u8>>(front.local_addr().unwrap(), server_key)
        .await
        .unwrap();
    {
        let back = back.clone();
        tokio::spawn(async move {
            let mut junk = vec![0u8; 40];
            junk.push(0x09);
            let msg1 = xx_msg1();
            loop {
                for _ in 0..10 {
                    let _ = back.send_to(&junk, server_addr).await;
                }
                let _ = back.send_to(&msg1, server_addr).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    }
    // Several key lifetimes (3 s each).
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(8) {
        client.send(b"tick".to_vec()).await.unwrap();
        let got = timeout(Duration::from_millis(500), server.recv())
            .await
            .expect("the session died")
            .unwrap();
        assert_eq!(got.msg, b"tick");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Someone filling a network's half-open handshakes (spoofing its address, or sharing it)
/// cannot lock out a genuine XX client from there: it proves its address with a cookie
/// and takes the oldest unfinished slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_network_still_admits_a_client_that_proves_its_address() {
    let server: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    let socks = sockets_on(1, 16).await;
    for s in &socks {
        s.send_to(&xx_msg1(), addr).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let (msg2, _) = replies(&socks).await;
    assert_eq!(msg2, 16, "the network's half-open slots are not full");
    lo().port(0)
        .security(Keypair::generate())
        .handshake_timeout(Duration::from_secs(2))
        .connect::<Vec<u8>>(addr)
        .await
        .expect("a genuine client was locked out by half-open handshakes");
}
