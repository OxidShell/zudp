use std::collections::HashMap;
use std::{net::IpAddr, net::Ipv4Addr, time::Duration};

use tokio::time::timeout;
use zudp::{Fragmentation, Zudp};

mod common;

const RECV_TIMEOUT: Duration = Duration::from_secs(5);
const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

macro_rules! recv {
    ($socket:expr) => {
        timeout(RECV_TIMEOUT, $socket.recv())
            .await
            .expect("recv timed out")
            .expect("recv error")
    };
}

fn lo() -> Zudp {
    Zudp::default().bind_ip(LOOPBACK)
}

#[tokio::test]
async fn small_reliable_message() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();

    let msg = b"hello world".to_vec();
    client.send(msg.clone()).await.unwrap();

    let pkt = recv!(server);
    assert_eq!(pkt.msg, msg);
    assert_eq!(pkt.stream, 0);
}

#[tokio::test]
async fn echo_roundtrip() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let mut client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();

    tokio::spawn(async move {
        let pkt = timeout(RECV_TIMEOUT, server.recv()).await.unwrap().unwrap();
        let mut echoed = pkt.msg.clone();
        echoed.extend_from_slice(b"_ack");
        server.send(echoed, pkt.from).await.unwrap();
    });

    client.send(b"ping".to_vec()).await.unwrap();
    let reply = recv!(client);
    assert_eq!(reply.msg, b"ping_ack".to_vec());
}

#[tokio::test]
async fn fragmented_message() {
    // Tiny MTU forces fragmentation of the 2 KiB payload.
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).mtu(200).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = lo()
        .port(0)
        .mtu(200)
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();

    let big = vec![0xABu8; 2000];
    client.send(big.clone()).await.unwrap();

    let pkt = recv!(server);
    assert_eq!(pkt.msg, big);
}

async fn discovered_mtu(conn: &zudp::ZudpConn<Vec<u8>>) -> usize {
    timeout(Duration::from_secs(6), async {
        loop {
            if let Some(mtu) = conn.effective_mtu() {
                return mtu;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("mtu discovery timed out")
}

#[tokio::test]
async fn mtu_discovery_defaults_to_a_safe_non_jumbo_ceiling() {
    // Loopback has no real link MTU limit, so every probe up to 9000 bytes
    // succeeds — exactly the condition that used to let discovery settle on
    // a jumbo frame size that a real network path can't actually sustain.
    // The default ceiling has to hold even here.
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let client = lo()
        .port(0)
        .fragmentation(Fragmentation::DontFragment)
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();
    client.send(b"hi".to_vec()).await.unwrap();
    recv!(server);

    let mtu = discovered_mtu(&client).await;
    assert!(
        mtu <= 1472,
        "discovery has to stay at or under the safe default ceiling, got {mtu}"
    );
}

/// With fragmentation allowed nothing is probed: the configured MTU is the MTU.
#[tokio::test]
async fn fragmentation_allowed_runs_no_mtu_discovery() {
    let probes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let proxy = {
        let probes = probes.clone();
        // An MtuProbe is the only frame padded far past a Ping.
        common::Proxy::new(server.local_addr().unwrap(), move |_, wire| {
            if wire.len() > 600 {
                probes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            true
        })
        .await
    };
    let client = lo().port(0).connect::<Vec<u8>>(proxy.addr).await.unwrap();
    client.send(b"hi".to_vec()).await.unwrap();
    recv!(server);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(client.effective_mtu(), None);
    assert_eq!(probes.load(std::sync::atomic::Ordering::Relaxed), 0);
}

#[tokio::test]
async fn max_mtu_lets_discovery_go_past_the_default_ceiling() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).max_mtu(9000).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let client = lo()
        .port(0)
        .max_mtu(9000)
        .fragmentation(Fragmentation::DontFragment)
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();
    client.send(b"hi".to_vec()).await.unwrap();
    recv!(server);

    let mtu = discovered_mtu(&client).await;
    assert!(
        mtu > 1472,
        "max_mtu(9000) should let discovery go past the default ceiling, got {mtu}"
    );
}

#[tokio::test]
async fn multi_stream() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();

    client.send_stream(b"s0".to_vec(), 0).await.unwrap();
    client.send_stream(b"s1".to_vec(), 1).await.unwrap();

    let pkt1 = recv!(server);
    let pkt2 = recv!(server);

    let mut by_stream: HashMap<u16, Vec<u8>> = HashMap::new();
    for pkt in [pkt1, pkt2] {
        by_stream.insert(pkt.stream, pkt.msg);
    }
    assert_eq!(by_stream[&0], b"s0".to_vec());
    assert_eq!(by_stream[&1], b"s1".to_vec());
}

#[tokio::test]
async fn unreliable_datagram() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();

    client
        .send_unreliable(b"fire and forget".to_vec())
        .await
        .unwrap();

    let pkt = recv!(server);
    assert_eq!(pkt.msg, b"fire and forget".to_vec());
}

#[tokio::test]
async fn multiple_messages_in_order() {
    let mut server: zudp::ZudpSocket<u64> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = lo().port(0).connect::<u64>(server_addr).await.unwrap();

    for i in 0u64..5 {
        client.send(i).await.unwrap();
    }

    for expected in 0u64..5 {
        let pkt = recv!(server);
        assert_eq!(pkt.msg, expected, "out-of-order delivery on stream 0");
    }
}

#[cfg(feature = "security")]
#[tokio::test]
async fn key_pinning_correct_key_allowed() {
    use zudp::Keypair;

    let server_kp = Keypair::generate();
    let client_kp = Keypair::generate();

    let mut server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .security(server_kp.clone())
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .security(client_kp)
        // Several pins: any of them is accepted.
        .pin_remote_key(*Keypair::generate().public_key())
        .pin_remote_key(*server_kp.public_key())
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();

    client.send(b"pinned ok".to_vec()).await.unwrap();
    let pkt = recv!(server);
    assert_eq!(pkt.msg, b"pinned ok".to_vec());
}

#[cfg(feature = "security")]
#[tokio::test]
async fn key_pinning_wrong_key_rejected() {
    use zudp::Keypair;

    let server_kp = Keypair::generate();
    let client_kp = Keypair::generate();
    let wrong_kp = Keypair::generate();

    let server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .security(server_kp)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    // msg2 carries the server's static key, so the client aborts as soon as it arrives.
    let result = timeout(
        Duration::from_secs(2),
        Zudp::default()
            .bind_ip(LOOPBACK)
            .port(0)
            .security(client_kp)
            .pin_remote_key(*wrong_kp.public_key())
            .connect::<Vec<u8>>(server_addr),
    )
    .await;

    assert!(
        matches!(result, Ok(Err(zudp::Error::KeyMismatch))),
        "connect() should fail with KeyMismatch"
    );
}

#[cfg(feature = "security")]
#[tokio::test]
async fn key_pinning_none_allows_any() {
    use zudp::Keypair;

    let server_kp = Keypair::generate();
    let client_kp = Keypair::generate();

    let mut server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .security(server_kp)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    // No pin_remote_key — any valid peer should be accepted.
    let client = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .security(client_kp)
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();

    client.send(b"no pin ok".to_vec()).await.unwrap();
    let pkt = recv!(server);
    assert_eq!(pkt.msg, b"no pin ok".to_vec());
}

/// Plaintext `Datagram` frames carrying an encoded `vec![0u8]`, from a socket that never
/// opened a session: nobody has vouched for its traffic.
async fn unestablished_flood(server: std::net::SocketAddr, count: usize) {
    let raw = tokio::net::UdpSocket::bind((LOOPBACK, 0)).await.unwrap();
    for _ in 0..count {
        raw.send_to(&[1, 0, 0x00], server).await.unwrap();
    }
}

#[tokio::test]
async fn rate_limit_throttled() {
    // max_pps=10 → burst=max(10/5,1)=2 tokens initially.
    // Sending 10 packets instantly should let through at most burst (2) + ~0 refill.
    let mut server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .rate_limit(10.0)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    unestablished_flood(server_addr, 10).await;

    // Collect what arrives within a short window.
    let mut received = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while let Ok(Ok(_)) = tokio::time::timeout_at(deadline, server.recv()).await {
        received += 1;
    }

    // Rate limiter drops most packets; at most burst+small-refill worth should arrive.
    assert!(
        received >= 1,
        "at least the burst should get through, got {received}"
    );
    assert!(
        received <= 5,
        "rate limiter should have throttled most, got {received}"
    );
}

/// The per-IP budget is for traffic nobody vouched for: a peer that opened a session is
/// never throttled, whatever its rate.
#[tokio::test]
async fn established_peer_is_not_rate_limited() {
    let mut server: zudp::ZudpSocket<Vec<u8>> =
        lo().port(0).rate_limit(10.0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    // The first message makes sure the server has seen the client's Ping.
    client.send(vec![0]).await.unwrap();
    recv!(server);

    for i in 0..200u8 {
        client.send(vec![i]).await.unwrap();
    }
    for _ in 0..200 {
        recv!(server);
    }
    assert_eq!(server.engine_stats().dropped_rate_limited, 0);
}

#[tokio::test]
async fn peer_table_cap() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .max_peers(2)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    let c1 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    let c2 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    let c3 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();

    c1.send(vec![1]).await.unwrap();
    c2.send(vec![2]).await.unwrap();
    c3.send(vec![3]).await.unwrap();

    // At least 2 messages should arrive (from the 2 tracked peers).
    let pkt1 = recv!(server);
    let pkt2 = recv!(server);
    assert!(!pkt1.msg.is_empty());
    assert!(!pkt2.msg.is_empty());
}

#[tokio::test]
async fn peer_stats_tracks_rx_and_tx_bytes() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();

    let client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    let client_addr = client.local_addr().unwrap();

    let payload = vec![0xAAu8; 256];
    client.send(payload.clone()).await.unwrap();
    let _ = recv!(server);

    // Server must have recorded non-zero rx_bytes from the client.
    // (rx_bytes tracks encoded payload bytes, not raw message size.)
    let srv = server
        .peer_stats(client_addr)
        .expect("client should be in server peer table");
    assert!(
        srv.rx_bytes > 0,
        "server rx_bytes should be non-zero, got {}",
        srv.rx_bytes
    );

    // Client must have recorded non-zero tx_bytes to the server.
    // (tx_bytes tracks plain-frame bytes including stream header overhead.)
    let cli = client
        .peer_stats()
        .expect("server should be in client peer table");
    assert!(
        cli.tx_bytes > 0,
        "client tx_bytes should be non-zero, got {}",
        cli.tx_bytes
    );
}

#[tokio::test]
async fn engine_stats_rate_limited_counter_increments() {
    // max_pps=1 → burst=max(0.2,1)=1 token; firing 20 packets instantly saturates it quickly.
    let server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .rate_limit(1.0)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    unestablished_flood(server_addr, 20).await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    let stats = server.engine_stats();
    assert!(
        stats.dropped_rate_limited >= 1,
        "dropped_rate_limited should be non-zero under burst, got {}",
        stats.dropped_rate_limited
    );
}

#[tokio::test]
async fn engine_stats_peer_cap_counter_increments() {
    // max_peers=1: a second distinct peer causes an LRU eviction and increments the counter.
    let server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .max_peers(1)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    let c1 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    c1.send(vec![1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let c2 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    c2.send(vec![2]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let stats = server.engine_stats();
    assert!(
        stats.dropped_peer_cap >= 1,
        "dropped_peer_cap should increment on LRU eviction, got {}",
        stats.dropped_peer_cap
    );
}

#[tokio::test]
async fn lru_eviction_keeps_most_recently_active_peer() {
    // max_peers=1: when c2 arrives it evicts c1 (c1 is LRU at that moment).
    let server: zudp::ZudpSocket<Vec<u8>> = Zudp::default()
        .bind_ip(LOOPBACK)
        .port(0)
        .max_peers(1)
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();

    let c1 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    let c2 = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();
    let c1_addr = c1.local_addr().unwrap();
    let c2_addr = c2.local_addr().unwrap();

    // c1 sends first — gets inserted into the table.
    c1.send(vec![1]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    // c2 sends — c1 is the only (and thus least-recently-seen) peer, so c1 is evicted.
    c2.send(vec![2]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;

    assert!(
        server.peer_stats(c1_addr).is_none(),
        "c1 should have been evicted as the LRU peer"
    );
    assert!(
        server.peer_stats(c2_addr).is_some(),
        "c2 should be in the peer table after evicting c1"
    );
}

/// Bulk request/response with default config: each ~60 KB message must be
/// delivered promptly, without waiting on an application-level retry.
#[tokio::test]
async fn bulk_request_response_does_not_stall() {
    let mut server: zudp::ZudpSocket<Vec<u8>> = lo().port(0).listen().await.unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut client = lo().port(0).connect::<Vec<u8>>(server_addr).await.unwrap();

    tokio::spawn(async move {
        while let Ok(pkt) = server.recv().await {
            server.send(vec![0xAC], pkt.from).await.unwrap();
        }
    });

    for round in 0..60u8 {
        client.send(vec![round; 60_000]).await.unwrap();
        let ack = timeout(Duration::from_secs(2), client.recv())
            .await
            .unwrap_or_else(|_| panic!("round {round}: no ack within 2 s"))
            .unwrap();
        assert_eq!(ack.msg, vec![0xAC]);
    }
}

/// A tunnel-shaped peer: one task sends through a `ZudpSender` while another drains
/// `recv_many`, in both directions at once, over a secure session.
#[cfg(feature = "security")]
#[tokio::test]
async fn full_duplex_split_tasks_over_a_secure_session() {
    use zudp::{Keypair, RawBytes};

    const N: u32 = 2_000;
    let mut server: zudp::ZudpSocket<RawBytes> = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    let mut client = lo()
        .port(0)
        .security(Keypair::generate())
        .connect::<RawBytes>(server_addr)
        .await
        .unwrap();
    let client_addr = client.peer();

    let to_server = client.sender();
    let pump_up = tokio::spawn(async move {
        for i in 0..N {
            let msg = RawBytes(bytes::Bytes::from(i.to_be_bytes().to_vec()));
            to_server.send_unreliable(msg, server_addr).await.unwrap();
            if i % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });
    // The server learns the client's address from the first datagram, then answers.
    let mut batch = Vec::new();
    timeout(RECV_TIMEOUT, server.recv_many(&mut batch, 64))
        .await
        .unwrap()
        .unwrap();
    let back = batch[0].from;
    let to_client = server.sender();
    let pump_down = tokio::spawn(async move {
        for i in 0..N {
            let msg = RawBytes(bytes::Bytes::from(i.to_be_bytes().to_vec()));
            to_client.send_unreliable(msg, back).await.unwrap();
            if i % 64 == 0 {
                tokio::task::yield_now().await;
            }
        }
    });
    let drain_server = tokio::spawn(async move {
        let mut got = batch.len();
        while got < N as usize / 2 {
            batch.clear();
            match timeout(Duration::from_secs(2), server.recv_many(&mut batch, 64)).await {
                Ok(Ok(n)) => got += n,
                _ => break,
            }
        }
        got
    });
    let mut got = 0;
    let mut batch = Vec::new();
    while got < N as usize / 2 {
        batch.clear();
        match timeout(Duration::from_secs(2), client.recv_many(&mut batch, 64)).await {
            Ok(Ok(n)) => got += n,
            _ => break,
        }
        assert!(
            batch
                .iter()
                .all(|p| p.msg.0.len() == 4 && p.from == client_addr)
        );
    }
    pump_up.await.unwrap();
    pump_down.await.unwrap();
    // Loopback with a 4 MiB socket buffer should lose nothing, but only half is required
    // so a loaded CI host does not flake.
    assert!(got >= N as usize / 2, "client got {got}");
    assert!(drain_server.await.unwrap() >= N as usize / 2);
}

/// A batch arrives whole and in order: runs of equal sizes (segmented sends), sizes that
/// change mid-batch, and a message above the MTU that is fragmented on its own.
async fn batch_roundtrip(secure: bool) {
    use zudp::RawBytes;

    let server = lo().port(0).mtu(1200);
    let client = lo().port(0).mtu(1200);
    #[cfg(feature = "security")]
    let (server, client) = if secure {
        (
            server.security(zudp::Keypair::generate()),
            client.security(zudp::Keypair::generate()),
        )
    } else {
        (server, client)
    };
    #[cfg(not(feature = "security"))]
    let _ = secure;
    let mut server: zudp::ZudpSocket<RawBytes> = server.listen().await.unwrap();
    let conn = client
        .connect::<RawBytes>(server.local_addr().unwrap())
        .await
        .unwrap();
    let sizes: Vec<usize> = (0..100)
        .map(|i| match i {
            0..40 => 1000,
            40 => 300,
            41..60 => 1000,
            60 => 5000,
            61..80 => 64,
            _ => 1 + i,
        })
        .collect();
    let msgs: Vec<RawBytes> = sizes
        .iter()
        .enumerate()
        .map(|(i, &len)| RawBytes(bytes::Bytes::from(vec![i as u8; len])))
        .collect();
    conn.send_unreliable_many(msgs.clone()).await.unwrap();
    let mut got = Vec::new();
    while got.len() < msgs.len() {
        let pkt = recv!(server);
        got.push(pkt.msg);
    }
    // The fragmented message travels reliably and may overtake or trail its neighbours.
    let big = got.iter().position(|m| m.0.len() == 5000).unwrap();
    let big_msg = got.remove(big);
    assert_eq!(big_msg, msgs[60]);
    let mut expected = msgs;
    expected.remove(60);
    assert_eq!(got, expected);
}

#[tokio::test]
async fn send_unreliable_many_plain() {
    batch_roundtrip(false).await;
}

#[cfg(feature = "security")]
#[tokio::test]
async fn send_unreliable_many_secure() {
    batch_roundtrip(true).await;
}

/// Both ends with AES in hardware run AES-256-GCM; one end without it, or with it turned
/// off, makes the session ChaCha20-Poly1305.  Traffic flows either way.
#[cfg(feature = "security")]
#[tokio::test]
async fn cipher_is_negotiated() {
    use zudp::{Cipher, Keypair};

    for (server_aes, client_aes) in [(true, true), (true, false), (false, true)] {
        let mut server: zudp::ZudpSocket<Vec<u8>> = lo()
            .port(0)
            .security(Keypair::generate())
            .aes_gcm(server_aes)
            .listen()
            .await
            .unwrap();
        let mut client = lo()
            .port(0)
            .security(Keypair::generate())
            .aes_gcm(client_aes)
            .connect::<Vec<u8>>(server.local_addr().unwrap())
            .await
            .unwrap();
        client.send(b"hi".to_vec()).await.unwrap();
        let pkt = recv!(server);
        server.send(b"back".to_vec(), pkt.from).await.unwrap();
        assert_eq!(recv!(client).msg, b"back");
        let cipher = server.peer_cipher(pkt.from);
        if server_aes && client_aes {
            // AES-256-GCM on a CPU with AES instructions, ChaCha20-Poly1305 otherwise.
            assert!(cipher.is_some());
        } else {
            assert_eq!(cipher, Some(Cipher::ChaCha20Poly1305));
        }
        assert_eq!(client.peer_cipher(), cipher);
    }
}

/// `send_many` delivers every message reliably and in order, a fragmented one included,
/// and a batch larger than one segmented send.
async fn reliable_batch_roundtrip(secure: bool) {
    use zudp::RawBytes;

    let server = lo().port(0);
    let client = lo().port(0);
    #[cfg(feature = "security")]
    let (server, client) = if secure {
        (
            server.security(zudp::Keypair::generate()),
            client.security(zudp::Keypair::generate()),
        )
    } else {
        (server, client)
    };
    #[cfg(not(feature = "security"))]
    let _ = secure;
    let mut server: zudp::ZudpSocket<RawBytes> = server.listen().await.unwrap();
    let conn = client
        .connect::<RawBytes>(server.local_addr().unwrap())
        .await
        .unwrap();
    let msgs: Vec<RawBytes> = (0..300usize)
        .map(|i| {
            let len = match i {
                150 => 200_000,
                _ => 1 + i % 1200,
            };
            RawBytes(bytes::Bytes::from(vec![(i % 251) as u8; len]))
        })
        .collect();
    conn.send_many(msgs.clone()).await.unwrap();
    let mut got = Vec::new();
    while got.len() < msgs.len() {
        got.push(recv!(server).msg);
    }
    assert_eq!(got, msgs);
}

#[tokio::test]
async fn send_many_plain() {
    reliable_batch_roundtrip(false).await;
}

#[cfg(feature = "security")]
#[tokio::test]
async fn send_many_secure() {
    reliable_batch_roundtrip(true).await;
}
