//! IK-only responders: silent to anyone who does not already hold their static key.
#![cfg(feature = "security")]

mod common;

use std::{net::SocketAddr, time::Duration};

use common::{LO, drain, free_port, lo};
use tokio::{net::UdpSocket, time::timeout};
use zudp::{Error, HandshakeMode, Keypair, PeerEvent};

type Socket = zudp::ZudpSocket<Vec<u8>>;

const NOISE_XX: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

fn ik_only(keypair: Keypair) -> zudp::Zudp {
    lo().port(0)
        .security(keypair)
        .handshake_mode(HandshakeMode::IkOnly)
}

/// A valid XX first message, as any scanner could send.
fn xx_msg1() -> Vec<u8> {
    let mut hs = snow::Builder::new(NOISE_XX.parse().unwrap())
        .local_private_key(&Keypair::generate().private)
        .build_initiator()
        .unwrap();
    let mut buf = vec![0u8; 1024];
    let n = hs.write_message(&[0, 0, 0, 7, 0], &mut buf).unwrap();
    let mut wire = buf[..n].to_vec();
    wire.extend_from_slice(&[1, zudp::WIRE_VERSION, 0x09]);
    wire
}

#[tokio::test]
async fn xx_initiations_get_no_answer_at_all() {
    // A load limit of 0 would answer every initiation with a cookie: still nothing.
    for load_limit in [1_000.0, 0.0] {
        let server: Socket = ik_only(Keypair::generate())
            .handshake_load_limit(load_limit)
            .listen()
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let scanner = UdpSocket::bind((LO, 0)).await.unwrap();
        let msg1 = xx_msg1();
        for _ in 0..3 {
            scanner.send_to(&msg1, addr).await.unwrap();
        }
        let mut reply = vec![0u8; 2048];
        assert!(
            timeout(Duration::from_millis(400), scanner.recv_from(&mut reply))
                .await
                .is_err(),
            "an IK-only socket answered XX (load limit {load_limit})"
        );
        assert_eq!(server.engine_stats().dropped_xx_initiations, 3);
    }
}

#[tokio::test]
async fn an_xx_initiator_times_out_and_an_ik_initiator_gets_in() {
    let server_keys = Keypair::generate();
    let mut server: Socket = ik_only(server_keys.clone()).listen().await.unwrap();
    let addr = server.local_addr().unwrap();

    let xx = lo()
        .port(0)
        .security(Keypair::generate())
        .handshake_timeout(Duration::from_millis(600))
        .connect::<Vec<u8>>(addr)
        .await;
    assert!(matches!(xx, Err(Error::HandshakeTimeout { .. })));
    assert!(server.engine_stats().dropped_xx_initiations >= 1);

    let ik = lo()
        .port(0)
        .security(Keypair::generate())
        .connect_with_key::<Vec<u8>>(addr, server_keys.public)
        .await
        .unwrap();
    ik.send(b"knows the key".to_vec()).await.unwrap();
    let got = drain(&mut server, Duration::from_millis(300)).await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].msg, b"knows the key");
}

#[tokio::test]
async fn pinned_keys_still_decide_who_gets_in() {
    let server_keys = Keypair::generate();
    let (trusted, stranger) = (Keypair::generate(), Keypair::generate());
    let mut server: Socket = ik_only(server_keys.clone())
        .pin_remote_key(trusted.public)
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();

    // Knowing the responder's key is not enough without a pinned key of our own.
    let refused = lo()
        .port(0)
        .security(stranger)
        .handshake_timeout(Duration::from_millis(600))
        .connect_with_key::<Vec<u8>>(addr, server_keys.public)
        .await;
    assert!(matches!(refused, Err(Error::HandshakeTimeout { .. })));

    let conn = lo()
        .port(0)
        .security(trusted)
        .connect_with_key::<Vec<u8>>(addr, server_keys.public)
        .await
        .unwrap();
    conn.send(b"pinned".to_vec()).await.unwrap();
    assert_eq!(
        drain(&mut server, Duration::from_millis(300)).await.len(),
        1
    );
}

#[tokio::test]
async fn an_ik_only_socket_never_starts_xx() {
    let target: Socket = lo()
        .port(0)
        .security(Keypair::generate())
        .listen()
        .await
        .unwrap();
    let addr = target.local_addr().unwrap();
    let socket: Socket = ik_only(Keypair::generate()).listen().await.unwrap();
    let started = std::time::Instant::now();
    assert!(matches!(
        socket.connect(addr).await,
        Err(Error::KeyRequired { peer }) if peer == addr
    ));
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "it tried anyway"
    );
    assert!(socket.peer_stats(addr).is_none(), "state left behind");
    assert!(matches!(
        ik_only(Keypair::generate()).connect::<Vec<u8>>(addr).await,
        Err(Error::KeyRequired { .. })
    ));
}

/// A session opened with IK is re-opened with IK when the responder lost it: an IK-only
/// responder that crashed and restarted with its key gets its peers back.
#[tokio::test]
async fn a_restarted_ik_only_responder_is_reached_again_with_ik() {
    let port = free_port();
    let addr = SocketAddr::new(LO, port);
    let server_keys = Keypair::generate();
    let first: Socket = ik_only(server_keys.clone())
        .port(port)
        .listen()
        .await
        .unwrap();
    let client_side = lo()
        .port(0)
        .security(Keypair::generate())
        .keepalive_interval(Duration::from_millis(200));
    let client: Socket = client_side.listen().await.unwrap();
    client
        .connect_with_key(addr, server_keys.public)
        .await
        .unwrap();
    let mut events = client.events();
    // A crash: no close reaches the client.
    first.debug_block_addr(client.local_addr().unwrap(), true);
    drop(first);
    while std::net::UdpSocket::bind((LO, port)).is_err() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut second: Socket = ik_only(server_keys.clone())
        .port(port)
        .listen()
        .await
        .unwrap();
    client.send(b"lost".to_vec(), addr).await.unwrap();
    // An IK-only responder tells strangers nothing, not even that their session is gone:
    // the client finds out by its peer timeout.
    timeout(Duration::from_secs(3), async {
        loop {
            if let PeerEvent::Disconnected { addr: a, .. } = events.recv().await.unwrap() {
                assert_eq!(a, zudp::PeerAddr::Direct(addr));
                return;
            }
        }
    })
    .await
    .expect("the client never noticed");
    client
        .connect_with_key(addr, server_keys.public)
        .await
        .unwrap();
    client.send(b"again".to_vec(), addr).await.unwrap();
    let got = drain(&mut second, Duration::from_millis(500)).await;
    assert!(got.iter().any(|p| p.msg == b"again"));
    assert_eq!(second.engine_stats().dropped_xx_initiations, 0);
}
