//! Hostile input: peers and off-path senders that do not follow the protocol.
//!
//! These tests speak the wire format by hand (plain UDP plus `snow`), so they can send what
//! a well-behaved zudp socket never would.

mod common;

use std::{
    net::SocketAddr,
    time::{Duration, SystemTime},
};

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

#[cfg(feature = "security")]
mod secure {
    use super::*;

    use snow::{HandshakeState, StatelessTransportState};
    use zudp::{Keypair, WIRE_VERSION};

    const IK: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";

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
            .build_initiator()
            .unwrap();
        let mut payload = index.to_be_bytes().to_vec();
        payload.push(0);
        payload.extend_from_slice(&ts.to_be_bytes());
        payload.extend_from_slice(&0u32.to_be_bytes());
        let mut buf = vec![0u8; 512];
        let n = hs.write_message(&payload, &mut buf).unwrap();
        let mut wire = buf[..n].to_vec();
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
        pub async fn connect(server: SocketAddr, server_key: &[u8; 32]) -> Self {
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
