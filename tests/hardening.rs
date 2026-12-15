//! Hostile input: peers and off-path senders that do not follow the protocol.
//!
//! These tests speak the wire format by hand (plain UDP plus `snow`), so they can send what
//! a well-behaved zudp socket never would.

mod common;

use std::{net::SocketAddr, time::Duration};

use common::{LO, lo};
use tokio::{net::UdpSocket, time::timeout};

type Socket = zudp::ZudpSocket<Vec<u8>>;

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

/// The socket still serves a fresh peer end to end.
async fn still_serves(
    server: &mut Socket,
    connect: impl AsyncFnOnce(SocketAddr) -> zudp::ZudpConn<Vec<u8>>,
) {
    let addr = server.local_addr().unwrap();
    let conn = connect(addr).await;
    conn.send(b"still here".to_vec()).await.unwrap();
    loop {
        let pkt = timeout(Duration::from_secs(2), server.recv())
            .await
            .expect("socket stopped serving")
            .expect("engine stopped");
        if pkt.msg == b"still here" {
            return;
        }
    }
}

#[tokio::test]
async fn conflicting_fragment_totals_on_a_plain_socket_are_dropped() {
    let mut server: Socket = lo().port(0).listen().await.unwrap();
    let addr = server.local_addr().unwrap();
    let raw = UdpSocket::bind((LO, 0)).await.unwrap();
    raw.send_to(&fragment(b"aa", 7, 2, 0, 1, 0), addr)
        .await
        .unwrap();
    raw.send_to(&fragment(b"bb", 7, 1000, 500, 2, 0), addr)
        .await
        .unwrap();
    still_serves(&mut server, async |addr| {
        lo().port(0).connect::<Vec<u8>>(addr).await.unwrap()
    })
    .await;
}

/// Incomplete messages are counted once against the peer's limit of open assemblies: a
/// peer with half of them open still gets its next fragmented message through.
#[tokio::test]
async fn open_assemblies_are_counted_once_per_peer() {
    let mut server: Socket = lo().port(0).listen().await.unwrap();
    let addr = server.local_addr().unwrap();
    let raw = UdpSocket::bind((LO, 0)).await.unwrap();
    // 128 messages left incomplete over two streams (64 per stream at most).
    for stream in 1..=2u16 {
        for i in 0..64u32 {
            let seq = u64::from(i) + 1;
            let wire = fragment(b"x", u32::from(stream) << 16 | i, 2, 0, seq, stream);
            raw.send_to(&wire, addr).await.unwrap();
        }
    }
    // `Vec<u8>` on the wire: its length, then its bytes.
    raw.send_to(&fragment(b"\x05he", 9, 2, 0, 1, 3), addr)
        .await
        .unwrap();
    raw.send_to(&fragment(b"llo", 9, 2, 1, 2, 3), addr)
        .await
        .unwrap();
    let pkt = timeout(Duration::from_secs(2), server.recv())
        .await
        .expect("a fragmented message was refused an assembly")
        .unwrap();
    assert_eq!(pkt.msg, b"hello");
}

#[cfg(feature = "security")]
mod secure {
    use super::*;

    use std::time::SystemTime;

    use snow::{HandshakeState, StatelessTransportState};
    use zudp::{Keypair, WIRE_VERSION};

    const IK: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

    /// The Noise prologue every zudp handshake uses.
    pub(super) const PROLOGUE: [u8; 5] = [b'z', b'u', b'd', b'p', WIRE_VERSION];

    /// The MAC an IK initiation ends with, keyed by the responder's static key.
    pub(super) fn mac1(responder: &[u8; 32], message: &[u8]) -> [u8; 16] {
        let mut material = b"zudp/5 mac1".to_vec();
        material.extend_from_slice(responder);
        let tag = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &material),
            message,
        );
        tag.as_ref()[..16].try_into().unwrap()
    }

    pub(super) fn now_nanos() -> u64 {
        u64::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
        )
        .unwrap()
    }

    /// An IK initiation (step 4) from `kp` to `server_key`, as wire bytes.
    pub(super) fn ik_initiation(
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

    /// Read a handshake reply into `hs`; returns the remote's session index.
    pub(super) fn read_reply(hs: &mut HandshakeState, wire: &[u8]) -> u32 {
        assert_eq!(wire.last(), Some(&0x09), "not a handshake frame");
        let mut buf = vec![0u8; 512];
        let n = hs.read_message(&wire[..wire.len() - 3], &mut buf).unwrap();
        assert!(n >= 5);
        u32::from_be_bytes(buf[..4].try_into().unwrap())
    }

    pub(super) fn seal(
        t: &StatelessTransportState,
        nonce: u64,
        index: u32,
        inner: &[u8],
    ) -> Vec<u8> {
        let mut out = vec![0u8; inner.len() + 64];
        let n = t.write_message(nonce, inner, &mut out).unwrap();
        out.truncate(n);
        out.extend_from_slice(&nonce.to_be_bytes());
        out.extend_from_slice(&index.to_be_bytes());
        out.push(0x0A);
        out
    }

    /// A session opened by hand with an accept-any socket.
    pub(super) struct Raw {
        pub sock: UdpSocket,
        t: StatelessTransportState,
        remote_index: u32,
        nonce: u64,
        server: SocketAddr,
    }

    impl Raw {
        /// The handshake and a first frame under the new keys, as every IK initiator does.
        pub async fn connect(server: SocketAddr, server_key: &[u8; 32]) -> Self {
            let mut raw = Self::open(server, server_key).await;
            let mut ping = 1u64.to_be_bytes().to_vec();
            ping.extend_from_slice(&7u64.to_be_bytes());
            ping.push(0x03);
            raw.send(&ping).await;
            raw
        }

        /// The handshake alone.
        pub async fn open(server: SocketAddr, server_key: &[u8; 32]) -> Self {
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
            let remote_index = read_reply(&mut hs, &reply);
            Self {
                sock,
                t: hs.into_stateless_transport_mode().unwrap(),
                remote_index,
                nonce: 0,
                server,
            }
        }

        pub fn sealed(&mut self, inner: &[u8]) -> Vec<u8> {
            let w = seal(&self.t, self.nonce, self.remote_index, inner);
            self.nonce += 1;
            w
        }

        pub async fn send(&mut self, inner: &[u8]) {
            let w = self.sealed(inner);
            self.sock.send_to(&w, self.server).await.unwrap();
        }
    }

    #[tokio::test]
    async fn conflicting_fragment_totals_in_a_session_are_dropped() {
        let keys = Keypair::generate();
        let mut server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut peer = Raw::connect(addr, &keys.public).await;
        peer.send(&fragment(b"aa", 7, 2, 0, 1, 0)).await;
        peer.send(&fragment(b"bb", 7, 1000, 500, 2, 0)).await;
        let server_key = keys.public;
        still_serves(&mut server, async move |addr| {
            lo().port(0)
                .security(Keypair::generate())
                .connect_with_key::<Vec<u8>>(addr, server_key)
                .await
                .unwrap()
        })
        .await;
    }
}

#[cfg(feature = "security")]
/// A UDP middlebox between one client and one server that rewrites each datagram into
/// whatever its hooks return (in order), standing for an attacker who can send from either
/// side's address.
struct Middlebox {
    addr: SocketAddr,
}

#[cfg(feature = "security")]
type Hook = std::sync::Arc<dyn Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync>;

#[cfg(feature = "security")]
impl Middlebox {
    async fn new(
        server: SocketAddr,
        to_server: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static,
        to_client: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + Sync + 'static,
    ) -> Self {
        let (to_server, to_client): (Hook, Hook) = (
            std::sync::Arc::new(to_server),
            std::sync::Arc::new(to_client),
        );
        let front = std::sync::Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let back = std::sync::Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let client = std::sync::Arc::new(tokio::sync::Mutex::new(None::<SocketAddr>));
        {
            let (front, back, client) = (front.clone(), back.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, from)) = front.recv_from(&mut buf).await {
                    *client.lock().await = Some(from);
                    for d in to_server(&buf[..n]) {
                        let _ = back.send_to(&d, server).await;
                    }
                }
            });
        }
        {
            let (front, back, client) = (front.clone(), back.clone(), client.clone());
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65_536];
                while let Ok((n, _)) = back.recv_from(&mut buf).await {
                    let Some(c) = *client.lock().await else {
                        continue;
                    };
                    for d in to_client(&buf[..n]) {
                        let _ = front.send_to(&d, c).await;
                    }
                }
            });
        }
        Self {
            addr: front.local_addr().unwrap(),
        }
    }
}

#[cfg(feature = "security")]
fn is_handshake_step(d: &[u8], step: u8) -> bool {
    d.len() > 3 && d[d.len() - 1] == 0x09 && d[d.len() - 3] & 0x7f == step
}

#[cfg(feature = "security")]
mod handshakes {
    use std::sync::Arc;

    use super::{secure::*, *};
    use zudp::{Keypair, PeerAddr, WIRE_VERSION};

    const XX: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

    /// Garbage shaped like a handshake reply of `step`.
    fn forged_reply(step: u8) -> Vec<u8> {
        let mut w = vec![0x5a; 96];
        w.extend_from_slice(&[step, WIRE_VERSION, 0x09]);
        w
    }

    /// A well-formed XX first message from a fresh key.
    fn xx_msg1() -> Vec<u8> {
        let mut hs = snow::Builder::new(XX.parse().unwrap())
            .local_private_key(&Keypair::generate().private)
            .prologue(&PROLOGUE)
            .build_initiator()
            .unwrap();
        let mut buf = vec![0u8; 512];
        let n = hs.write_message(&[0, 0, 0, 9, 0], &mut buf).unwrap();
        let mut w = buf[..n].to_vec();
        w.extend_from_slice(&[1, WIRE_VERSION, 0x09]);
        w
    }

    #[tokio::test]
    async fn forged_replies_do_not_derail_a_handshake() {
        for ik in [false, true] {
            let keys = Keypair::generate();
            let server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
            // Every genuine reply is preceded by a forged one "from the server".
            let mb = Middlebox::new(
                server.local_addr().unwrap(),
                |d| vec![d.to_vec()],
                |d| {
                    if is_handshake_step(d, 2) || is_handshake_step(d, 5) {
                        vec![forged_reply(d[d.len() - 3] & 0x7f), d.to_vec()]
                    } else {
                        vec![d.to_vec()]
                    }
                },
            )
            .await;
            let client = lo()
                .port(0)
                .security(Keypair::generate())
                .handshake_timeout(Duration::from_secs(2));
            let conn = if ik {
                client
                    .connect_with_key::<Vec<u8>>(mb.addr, keys.public)
                    .await
            } else {
                client.connect::<Vec<u8>>(mb.addr).await
            };
            assert!(conn.is_ok(), "ik={ik}: {:?}", conn.err());
        }
    }

    #[tokio::test]
    async fn a_forged_first_message_does_not_displace_a_half_open_handshake() {
        let server: Socket = lo()
            .port(0)
            .security(Keypair::generate())
            .listen()
            .await
            .unwrap();
        // Right behind each genuine XX msg1, another one "from the client".
        let mb = Middlebox::new(
            server.local_addr().unwrap(),
            |d| {
                if is_handshake_step(d, 1) {
                    vec![d.to_vec(), xx_msg1()]
                } else {
                    vec![d.to_vec()]
                }
            },
            |d| vec![d.to_vec()],
        )
        .await;
        let conn = lo()
            .port(0)
            .security(Keypair::generate())
            .handshake_timeout(Duration::from_secs(2))
            .connect::<Vec<u8>>(mb.addr)
            .await;
        assert!(conn.is_ok(), "{:?}", conn.err());
    }

    #[tokio::test]
    async fn connect_with_key_never_settles_for_another_key() {
        let mut victim: Socket = lo()
            .port(0)
            .security(Keypair::generate())
            .listen()
            .await
            .unwrap();
        let victim_addr = victim.local_addr().unwrap();
        // The dialed address belongs to someone who sees the victim's traffic but does not
        // hold the key the victim asked for.
        let target = Arc::new(UdpSocket::bind((LO, 0)).await.unwrap());
        let target_addr = target.local_addr().unwrap();
        let target_key = Keypair::generate().public;
        let dialer = {
            let victim = victim.sender();
            tokio::spawn(async move { victim.connect_with_key(target_addr, target_key).await })
        };
        let mut buf = vec![0u8; 65_536];
        let (n, _) = target.recv_from(&mut buf).await.unwrap();
        assert!(is_handshake_step(&buf[..n], 4));
        let theirs: [u8; 32] = buf[..32].try_into().unwrap();

        // An XX first message whose ephemeral key wins the simultaneous-open tie.
        let attacker = Keypair::generate();
        let (mut hs, msg1) = loop {
            let mut hs = snow::Builder::new(XX.parse().unwrap())
                .local_private_key(&attacker.private)
                .prologue(&PROLOGUE)
                .build_initiator()
                .unwrap();
            let mut out = vec![0u8; 512];
            let n = hs.write_message(&[0, 0, 0x13, 0x37, 0], &mut out).unwrap();
            if out[..32] > theirs[..] {
                let mut w = out[..n].to_vec();
                w.extend_from_slice(&[1, WIRE_VERSION, 0x09]);
                break (hs, w);
            }
        };
        target.send_to(&msg1, victim_addr).await.unwrap();
        let msg2 = loop {
            let (n, _) = target.recv_from(&mut buf).await.unwrap();
            if is_handshake_step(&buf[..n], 2) {
                break buf[..n].to_vec();
            }
        };
        let victim_index = read_reply(&mut hs, &msg2);
        let mut out = vec![0u8; 512];
        let n = hs.write_message(&[], &mut out).unwrap();
        let mut msg3 = out[..n].to_vec();
        msg3.extend_from_slice(&[3, WIRE_VERSION, 0x09]);
        target.send_to(&msg3, victim_addr).await.unwrap();
        let t = hs.into_stateless_transport_mode().unwrap();

        let result = timeout(Duration::from_secs(8), dialer)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_err(), "connect_with_key settled for another key");

        // Whatever the attacker's own session carries is attributed to its own key, never
        // to the one the victim dialed.
        let mut datagram = zudp::Encode::encode_to_bytes(&b"hi".to_vec()).unwrap();
        datagram.push(0x00);
        target
            .send_to(&seal(&t, 0, victim_index, &datagram), victim_addr)
            .await
            .unwrap();
        if let Ok(Ok(pkt)) = timeout(Duration::from_millis(300), victim.recv()).await {
            assert_ne!(
                victim.peer_remote_static_key(pkt.from),
                Some(target_key),
                "a message was attributed to the dialed key"
            );
        }
        assert_ne!(
            victim.peer_remote_static_key(PeerAddr::Direct(target_addr)),
            Some(target_key)
        );
    }
}

#[cfg(feature = "security")]
mod sessions {
    use super::{secure::*, *};
    use common::Proxy;
    use zudp::{DisconnectReason, Keypair, PeerAddr, PeerEvent};

    #[tokio::test]
    async fn an_ik_initiation_from_a_peers_address_leaves_its_session_alone() {
        let keys = Keypair::generate();
        let mut server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
        let mut events = server.events();
        let proxy = Proxy::new(server.local_addr().unwrap(), |_, _| true).await;
        let victim_keys = Keypair::generate();
        let victim = lo()
            .port(0)
            .security(victim_keys.clone())
            .connect_with_key::<Vec<u8>>(proxy.addr, keys.public)
            .await
            .unwrap();
        let victim_addr = PeerAddr::Direct(proxy.upstream_addr().await);
        victim.send(b"one".to_vec()).await.unwrap();
        assert_eq!(server.recv().await.unwrap().msg, b"one");
        while events.try_recv().is_some() {}

        // One datagram from the victim's address, sealed with someone else's key.
        let (_, wire) = ik_initiation(&Keypair::generate(), &keys.public, 0x0bad_cafe, now_nanos());
        proxy.inject_to_server(&wire).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            server.peer_remote_static_key(victim_addr),
            Some(victim_keys.public)
        );
        let disturbed = std::iter::from_fn(|| events.try_recv())
            .find(|e| matches!(e, PeerEvent::Reset { .. } | PeerEvent::Disconnected { .. }));
        assert!(disturbed.is_none(), "{disturbed:?}");
        victim.send(b"two".to_vec()).await.unwrap();
        let pkt = timeout(Duration::from_secs(1), server.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((pkt.from, pkt.msg), (victim_addr, b"two".to_vec()));
    }

    #[tokio::test]
    async fn one_way_ik_initiations_evict_nobody() {
        let keys = Keypair::generate();
        let server: Socket = lo()
            .port(0)
            .security(keys.clone())
            .max_peers(16)
            .listen()
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let mut events = server.events();
        let legit = lo()
            .port(0)
            .security(Keypair::generate())
            .connect_with_key::<Vec<u8>>(addr, keys.public)
            .await
            .unwrap();
        let legit_addr = PeerAddr::Direct(legit.local_addr().unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
        while events.try_recv().is_some() {}
        // 32 sources (spoofed, on the internet), one datagram each; answers go nowhere.
        for host in 10..42u8 {
            let sock = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 1, host), 0))
                .await
                .unwrap();
            let (_, w) = ik_initiation(&Keypair::generate(), &keys.public, 5, now_nanos());
            sock.send_to(&w, addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let evicted = std::iter::from_fn(|| events.try_recv()).any(|e| {
            matches!(
                e,
                PeerEvent::Disconnected {
                    reason: DisconnectReason::Evicted,
                    ..
                }
            )
        });
        assert!(!evicted, "a peer was evicted");
        assert!(server.peer_remote_static_key(legit_addr).is_some());
    }

    #[tokio::test]
    async fn an_ik_session_becomes_a_peer_with_its_first_frame() {
        let keys = Keypair::generate();
        let mut server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut events = server.events();
        let mut raw = Raw::open(addr, &keys.public).await;
        let raw_addr = PeerAddr::Direct(raw.sock.local_addr().unwrap());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(events.try_recv().is_none(), "announced before any frame");
        assert!(server.peer_remote_static_key(raw_addr).is_none());
        let mut datagram = zudp::Encode::encode_to_bytes(&b"first".to_vec()).unwrap();
        datagram.push(0x00);
        raw.send(&datagram).await;
        let pkt = timeout(Duration::from_secs(1), server.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!((pkt.from, pkt.msg), (raw_addr, b"first".to_vec()));
        assert!(
            matches!(events.try_recv(), Some(PeerEvent::Connected { addr, .. }) if addr == raw_addr)
        );
    }
}

#[cfg(feature = "security")]
mod reflection {
    use super::{secure::*, *};
    use std::time::Instant;
    use zudp::Keypair;

    fn ping(echo: u64) -> Vec<u8> {
        let mut w = echo.to_be_bytes().to_vec();
        w.extend_from_slice(&7u64.to_be_bytes());
        w.push(0x03);
        w
    }

    fn nack(seqs: &[u64]) -> Vec<u8> {
        let mut w = Vec::new();
        for seq in seqs {
            w.extend_from_slice(&seq.to_be_bytes());
        }
        w.extend_from_slice(&0u16.to_be_bytes());
        w.push(0x02);
        w
    }

    async fn count_for(sock: &UdpSocket, wait: Duration) -> (usize, usize) {
        let (mut datagrams, mut bytes) = (0, 0);
        let mut buf = vec![0u8; 65_536];
        let end = Instant::now() + wait;
        while let Ok(Ok((len, _))) = timeout(
            end.saturating_duration_since(Instant::now()),
            sock.recv_from(&mut buf),
        )
        .await
        {
            datagrams += 1;
            bytes += len;
        }
        (datagrams, bytes)
    }

    #[tokio::test]
    async fn a_session_cannot_aim_the_server_at_another_address() {
        let keys = Keypair::generate();
        let server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut peer = Raw::connect(addr, &keys.public).await;
        let peer_addr = peer.sock.local_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        server.send(vec![0x55; 1_300], peer_addr).await.unwrap();

        // Frames of the session sent "from" another host (a forged source address).
        let victim = UdpSocket::bind((LO, 0)).await.unwrap();
        let p = peer.sealed(&ping(1));
        victim.send_to(&p, addr).await.unwrap();
        let n = peer.sealed(&nack(&[1; 128]));
        victim.send_to(&n, addr).await.unwrap();
        let (datagrams, bytes) = count_for(&victim, Duration::from_secs(1)).await;
        // At most a path challenge or two, each smaller than what provoked it.
        assert!(
            datagrams <= 2 && bytes <= p.len() + n.len(),
            "{datagrams} datagrams, {bytes} B sent to an unvalidated address"
        );
    }

    #[tokio::test]
    async fn repeated_nacks_retransmit_a_frame_once_per_round_trip() {
        let keys = Keypair::generate();
        let server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut peer = Raw::connect(addr, &keys.public).await;
        let peer_addr = peer.sock.local_addr().unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut buf = vec![0u8; 65_536];
        // Drain the confirmation traffic, then get one reliable frame.
        let _ = count_for(&peer.sock, Duration::from_millis(100)).await;
        server.send(vec![0x55; 1_300], peer_addr).await.unwrap();
        let _ = timeout(Duration::from_secs(1), peer.sock.recv_from(&mut buf)).await;
        // 128 copies of the same seq, oversized NACKs and a burst of repeats.
        peer.send(&nack(&[1; 128])).await;
        peer.send(&nack(&[1; 1_000])).await;
        for _ in 0..20 {
            peer.send(&nack(&[1])).await;
        }
        let (datagrams, _) = count_for(&peer.sock, Duration::from_millis(500)).await;
        assert!(datagrams <= 8, "{datagrams} datagrams for one lost frame");
    }
}

#[cfg(feature = "security")]
mod receive_budget {
    use super::{secure::*, *};
    use zudp::Keypair;

    fn stream(payload: &[u8], seq: u64, stream_id: u16) -> Vec<u8> {
        let mut w = zudp::Encode::encode_to_bytes(&payload.to_vec()).unwrap();
        w.extend_from_slice(&seq.to_be_bytes());
        w.extend_from_slice(&stream_id.to_be_bytes());
        w.push(0x01);
        w
    }

    async fn delivered(server: &mut Socket) -> Vec<Vec<u8>> {
        let mut out = vec![];
        while let Ok(Ok(p)) = timeout(Duration::from_millis(300), server.recv()).await {
            out.push(p.msg);
        }
        out
    }

    #[tokio::test]
    async fn a_peer_cannot_open_receive_state_on_every_stream() {
        let keys = Keypair::generate();
        let mut server: Socket = lo()
            .port(0)
            .security(keys.clone())
            .max_recv_streams(64)
            .listen()
            .await
            .unwrap();
        let mut peer = Raw::connect(server.local_addr().unwrap(), &keys.public).await;
        // Out-of-order frames on many streams, each leaving receive state behind.
        for stream_id in 1..200u16 {
            peer.send(&stream(b"held", 2, stream_id)).await;
        }
        peer.send(&stream(b"in cap", 1, 1)).await;
        peer.send(&stream(b"over cap", 1, 150)).await;
        let got = delivered(&mut server).await;
        assert!(got.contains(&b"in cap".to_vec()), "{got:?}");
        assert!(
            !got.contains(&b"over cap".to_vec()),
            "a stream past the cap was served"
        );
    }

    #[tokio::test]
    async fn held_frames_stop_at_the_receive_budget() {
        let keys = Keypair::generate();
        let mut server: Socket = lo()
            .port(0)
            .security(keys.clone())
            .recv_buffer(64 << 10)
            .listen()
            .await
            .unwrap();
        let mut peer = Raw::connect(server.local_addr().unwrap(), &keys.public).await;
        // 400 kB behind a gap at seq 1.
        let filler = vec![0xee; 1_000];
        for seq in 2..402u64 {
            peer.send(&stream(&filler, seq, 0)).await;
        }
        peer.send(&stream(b"head", 1, 0)).await;
        let got = delivered(&mut server).await;
        assert_eq!(got.first().map(Vec::as_slice), Some(&b"head"[..]));
        assert!(
            got.len() <= 66,
            "{} frames held past a 64 kB budget",
            got.len()
        );
    }
}

#[cfg(feature = "security")]
mod ik_replay {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use super::{secure::*, *};
    use common::{Dir, Proxy};
    use zudp::{HandshakeMode, Keypair, PeerAddr, PeerEvent};

    #[tokio::test]
    async fn a_replayed_initiation_stays_unanswered_after_the_table_is_flooded() {
        let keys = Keypair::generate();
        let server: Socket = lo()
            .port(0)
            .security(keys.clone())
            .handshake_mode(HandshakeMode::IkOnly)
            .max_peers(32) // the IK table holds max(2 * max_peers, 64) = 64 keys
            .listen()
            .await
            .unwrap();
        let mut events = server.events();
        let captured: Arc<Mutex<Option<Vec<u8>>>> = Arc::default();
        let responses = Arc::new(AtomicUsize::new(0));
        let proxy = {
            let (captured, responses) = (captured.clone(), responses.clone());
            Proxy::new(server.local_addr().unwrap(), move |dir, d| {
                match dir {
                    Dir::ToServer if is_handshake_step(d, 4) => {
                        captured.lock().unwrap().get_or_insert_with(|| d.to_vec());
                    }
                    Dir::ToClient if is_handshake_step(d, 5) => {
                        responses.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {}
                }
                true
            })
            .await
        };
        let victim_keys = Keypair::generate();
        let victim = lo()
            .port(0)
            .security(victim_keys.clone())
            .connect_with_key::<Vec<u8>>(proxy.addr, keys.public)
            .await
            .unwrap();
        victim.send(b"up".to_vec()).await.unwrap();
        let victim_addr = PeerAddr::Direct(proxy.upstream_addr().await);
        let initiation = captured.lock().unwrap().clone().expect("captured");

        // Push the victim's key out of the table with 64 fresh keys from 4 sources.
        for host in 2..6u8 {
            let sock = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, host), 0))
                .await
                .unwrap();
            for _ in 0..16 {
                let (_, w) = ik_initiation(&Keypair::generate(), &keys.public, 9, now_nanos());
                sock.send_to(&w, server.local_addr().unwrap())
                    .await
                    .unwrap();
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        while events.try_recv().is_some() {}
        let answered = responses.load(Ordering::Relaxed);

        proxy.inject_to_server(&initiation).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            responses.load(Ordering::Relaxed),
            answered,
            "the replay was answered"
        );
        let disturbed = std::iter::from_fn(|| events.try_recv())
            .find(|e| matches!(e, PeerEvent::Reset { addr, .. } | PeerEvent::Disconnected { addr, .. } if *addr == victim_addr));
        assert!(disturbed.is_none(), "{disturbed:?}");
        assert_eq!(
            server.peer_remote_static_key(victim_addr),
            Some(victim_keys.public)
        );
    }
}

#[cfg(feature = "security")]
mod silence {
    use super::{secure::*, *};
    use zudp::{HandshakeMode, Keypair, WIRE_VERSION};

    async fn answered(to: SocketAddr, datagram: &[u8]) -> Option<Vec<u8>> {
        let sock = UdpSocket::bind((LO, 0)).await.unwrap();
        sock.send_to(datagram, to).await.unwrap();
        let mut buf = vec![0u8; 2_048];
        let (n, _) = timeout(Duration::from_millis(400), sock.recv_from(&mut buf))
            .await
            .ok()?
            .ok()?;
        Some(buf[..n].to_vec())
    }

    #[tokio::test]
    async fn ik_initiations_without_a_valid_mac_get_nothing_back_even_under_load() {
        let keys = Keypair::generate();
        // A load limit of 0 answers every unproven initiation with a cookie.
        let server: Socket = lo()
            .port(0)
            .security(keys.clone())
            .handshake_load_limit(0.0)
            .listen()
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let (_, good) = ik_initiation(&Keypair::generate(), &keys.public, 3, now_nanos());
        let mut bad = good.clone();
        let at = bad.len() - 4;
        bad[at] ^= 1;
        assert!(
            answered(addr, &bad).await.is_none(),
            "a wrong MAC was answered"
        );
        // A MAC under another key: the sender does not know ours.
        let (_, other) = ik_initiation(
            &Keypair::generate(),
            &Keypair::generate().public,
            3,
            now_nanos(),
        );
        assert!(answered(addr, &other).await.is_none());
        let reply = answered(addr, &good)
            .await
            .expect("a valid MAC earns a cookie");
        assert_eq!(reply.last(), Some(&0x14));
    }

    #[tokio::test]
    async fn the_prologue_binds_the_wire_version() {
        let keys = Keypair::generate();
        let server: Socket = lo().port(0).security(keys.clone()).listen().await.unwrap();
        // A well-formed IK initiation of a transcript without the prologue.
        let mut hs = snow::Builder::new("Noise_IK_25519_ChaChaPoly_BLAKE2s".parse().unwrap())
            .local_private_key(&Keypair::generate().private)
            .remote_public_key(&keys.public)
            .build_initiator()
            .unwrap();
        let mut payload = 3u32.to_be_bytes().to_vec();
        payload.push(0);
        payload.extend_from_slice(&now_nanos().to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        let mut buf = vec![0u8; 512];
        let n = hs.write_message(&payload, &mut buf).unwrap();
        let mut wire = buf[..n].to_vec();
        wire.extend_from_slice(&mac1(&keys.public, &buf[..n]));
        wire.extend_from_slice(&[4, WIRE_VERSION, 0x09]);
        assert!(
            answered(server.local_addr().unwrap(), &wire)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_ik_only_socket_says_nothing_to_strangers() {
        let server: Socket = lo()
            .port(0)
            .security(Keypair::generate())
            .handshake_mode(HandshakeMode::IkOnly)
            .listen()
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        assert!(
            answered(addr, &[0, 1, 0x0B]).await.is_none(),
            "MtuProbe answered"
        );
        let mut secure = vec![0u8; 32];
        secure.extend_from_slice(&0u64.to_be_bytes());
        secure.extend_from_slice(&0xdead_beefu32.to_be_bytes());
        secure.push(0x0A);
        assert!(
            answered(addr, &secure).await.is_none(),
            "SessionUnknown sent"
        );
    }
}

mod probes {
    use super::*;

    async fn answers(to: SocketAddr, datagram: &[u8], times: usize) -> usize {
        let sock = UdpSocket::bind((LO, 0)).await.unwrap();
        for _ in 0..times {
            sock.send_to(datagram, to).await.unwrap();
        }
        let mut n = 0;
        let mut buf = [0u8; 64];
        while timeout(Duration::from_millis(300), sock.recv_from(&mut buf))
            .await
            .is_ok()
        {
            n += 1;
        }
        n
    }

    #[tokio::test]
    async fn mtu_probes_are_answered_within_a_budget() {
        let server: Socket = lo().port(0).listen().await.unwrap();
        let got = answers(server.local_addr().unwrap(), &[0, 1, 0x0B], 200).await;
        assert!((1..=20).contains(&got), "{got} acks for 200 probes");
    }

    #[cfg(feature = "security")]
    #[tokio::test]
    async fn a_secured_socket_ignores_plaintext_mtu_acks() {
        let server: Socket = lo()
            .port(0)
            .security(zudp::Keypair::generate())
            .listen()
            .await
            .unwrap();
        let _ = answers(server.local_addr().unwrap(), &[0, 1, 0x0C], 1).await;
        assert_eq!(server.engine_stats().dropped_unauthenticated, 1);
    }
}

#[tokio::test]
async fn a_conn_learns_its_session_ended_however_many_events_follow() {
    let server: Socket = lo().port(0).listen().await.unwrap();
    let mut conn = lo()
        .port(0)
        .peer_timeout(Duration::from_millis(300))
        .connect::<Vec<u8>>(server.local_addr().unwrap())
        .await
        .unwrap();
    let conn_addr = conn.local_addr().unwrap();
    drop(server);
    tokio::time::sleep(Duration::from_millis(800)).await;
    // More lifecycle events than the event channel holds, after the end of the session.
    for host in 2..8u8 {
        for _ in 0..100 {
            let sock = UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 3, host), 0))
                .await
                .unwrap();
            sock.send_to(&[0x00], conn_addr).await.unwrap();
        }
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ended = timeout(Duration::from_secs(1), conn.recv()).await;
    assert!(
        matches!(ended, Ok(Err(zudp::Error::PeerTimeout { .. }))),
        "{ended:?}"
    );
}

#[cfg(feature = "discovery")]
#[tokio::test]
async fn an_advertiser_answers_one_source_within_a_budget() {
    let port = common::free_port();
    let _ad = zudp::Discovery::advertise(
        zudp::DiscoveryConfig::new("hardening", 7000).discovery_port(port),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let sock = UdpSocket::bind((LO, 0)).await.unwrap();
    let mut probe = zudp::AppId::from("hardening").raw().to_be_bytes().to_vec();
    probe.extend_from_slice(&2u16.to_be_bytes());
    probe.push(0x07);
    for _ in 0..200 {
        sock.send_to(&probe, (LO, port)).await.unwrap();
    }
    let mut beacons = 0;
    let mut buf = [0u8; 512];
    while timeout(Duration::from_millis(300), sock.recv_from(&mut buf))
        .await
        .is_ok()
    {
        beacons += 1;
    }
    assert!(
        (1..=12).contains(&beacons),
        "{beacons} beacons for 200 probes"
    );
}

#[cfg(feature = "security")]
#[tokio::test]
async fn many_sessions_behind_one_address_keep_rekeying() {
    let keys = zudp::Keypair::generate();
    let mut server: Socket = lo()
        .port(0)
        .security(keys.clone())
        .rekey_after(Duration::from_millis(400))
        .listen()
        .await
        .unwrap();
    let addr = server.local_addr().unwrap();
    // 20 sessions from one IPv4 address: the whole handshake budget of that network.
    let mut clients = Vec::new();
    for _ in 0..20 {
        clients.push(
            lo().port(0)
                .security(zudp::Keypair::generate())
                .rekey_after(Duration::from_millis(400))
                .connect_with_key::<Vec<u8>>(addr, keys.public)
                .await
                .unwrap(),
        );
    }
    // Several rekeys each, far beyond 20 handshakes per second from that address.
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (i, client) in clients.iter().enumerate() {
        client.send(vec![u8::try_from(i).unwrap()]).await.unwrap();
    }
    let mut got = std::collections::HashSet::new();
    while let Ok(Ok(p)) = timeout(Duration::from_millis(500), server.recv()).await {
        got.insert(p.msg[0]);
    }
    assert_eq!(got.len(), 20, "sessions lost while rekeying: {got:?}");
}
