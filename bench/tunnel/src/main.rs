//! Minimal L3 tunnel: TUN device <-> UDP transport, to measure transport overhead.
//!
//! Linux only. Usage: ztun <tun-name> <mode> listen <port> | connect <addr:port>
//! Modes: raw, zudp, zudp-secure, zudp-reliable, zudp-secure-reliable

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    net::SocketAddr,
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
};

use std::sync::Arc;

use bytes::Bytes;
use tokio::{io::unix::AsyncFd, net::UdpSocket, sync::watch};
use zudp::{Keypair, RawBytes, Zudp};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

const BUF: usize = 2048;
/// Packets taken from the transport per wake-up.
const BATCH: usize = 64;
/// zudp fragmentation threshold: above the 1380-byte TUN MTU plus Secure framing.
const ZUDP_MTU: usize = 1452;

struct Tun(AsyncFd<File>);

impl Tun {
    fn open(name: &str) -> io::Result<Self> {
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
        #[repr(C)]
        struct IfReq {
            name: [u8; libc::IFNAMSIZ],
            flags: libc::c_short,
            _pad: [u8; 22],
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;
        let mut req = IfReq { name: [0; libc::IFNAMSIZ], flags: 0, _pad: [0; 22] };
        let n = name.len().min(libc::IFNAMSIZ - 1);
        req.name[..n].copy_from_slice(&name.as_bytes()[..n]);
        req.flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        // SAFETY: fd is a valid open /dev/net/tun; req is a correctly laid out ifreq
        // that lives for the duration of the call.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(AsyncFd::new(file)?))
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.0.readable().await?;
            if let Ok(res) = guard.try_io(|f| (&*f.get_ref()).read(buf)) {
                return res;
            }
        }
    }

    /// Read one packet, waiting for it, then whatever else is already queued, up to
    /// `max` packets in all.
    async fn recv_many(&self, out: &mut Vec<Bytes>, max: usize) -> io::Result<()> {
        let mut buf = [0u8; BUF];
        let n = self.recv(&mut buf).await?;
        out.push(Bytes::copy_from_slice(&buf[..n]));
        while out.len() < max {
            match self.0.try_io(tokio::io::Interest::READABLE, |f| (&*f).read(&mut buf)) {
                Ok(n) => out.push(Bytes::copy_from_slice(&buf[..n])),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn send(&self, buf: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = self.0.writable().await?;
            if let Ok(res) = guard.try_io(|f| (&*f.get_ref()).write(buf)) {
                return res.map(drop);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Role {
    Listen(u16),
    Connect(SocketAddr),
}

#[derive(Clone, Copy)]
struct ZudpMode {
    secure: bool,
    reliable: bool,
}

async fn run_raw(tun: Tun, role: Role) -> Result<(), BoxError> {
    let (sock, peer) = match role {
        Role::Listen(port) => (UdpSocket::bind(("0.0.0.0", port)).await?, None),
        Role::Connect(addr) => {
            let s = UdpSocket::bind("0.0.0.0:0").await?;
            s.send_to(&[], addr).await?;
            (s, Some(addr))
        }
    };
    let (tun, sock) = (Arc::new(tun), Arc::new(sock));
    let (peer_tx, mut peer_rx) = watch::channel(peer);
    let up = {
        let (tun, sock) = (tun.clone(), sock.clone());
        tokio::spawn(async move {
            let mut buf = [0u8; BUF];
            let Ok(peer) = peer_rx.wait_for(Option::is_some).await.map(|p| p.expect("some")) else {
                return Ok::<_, BoxError>(());
            };
            loop {
                let n = tun.recv(&mut buf).await?;
                sock.send_to(&buf[..n], peer).await?;
            }
        })
    };
    let mut net = [0u8; BUF];
    loop {
        let (n, from) = sock.recv_from(&mut net).await?;
        if peer_tx.borrow().is_none() {
            peer_tx.send_replace(Some(from));
        }
        if n > 0 {
            tun.send(&net[..n]).await?;
        }
        if up.is_finished() {
            return up.await?;
        }
    }
}

async fn run_zudp(tun: Tun, role: Role, mode: ZudpMode) -> Result<(), BoxError> {
    let mut builder = Zudp::default().mtu(ZUDP_MTU);
    if mode.secure {
        builder = builder.security(Keypair::generate());
    }
    let (mut socket, peer) = match role {
        Role::Listen(port) => (builder.port(port).listen::<RawBytes>().await?, None),
        Role::Connect(addr) => {
            let socket = builder.port(0).listen::<RawBytes>().await?;
            let peer = socket.connect(addr).await?;
            socket.send(RawBytes(Bytes::new()), peer).await?;
            (socket, Some(peer))
        }
    };
    let tun = Arc::new(tun);
    let (peer_tx, mut peer_rx) = watch::channel(peer);
    let sender = socket.sender();
    let up = {
        let tun = tun.clone();
        tokio::spawn(async move {
            let Ok(peer) = peer_rx.wait_for(Option::is_some).await.map(|p| p.expect("some")) else {
                return Ok::<_, BoxError>(());
            };
            let mut packets = Vec::with_capacity(BATCH);
            loop {
                packets.clear();
                tun.recv_many(&mut packets, BATCH).await?;
                if mode.reliable {
                    for packet in packets.drain(..) {
                        sender.send(RawBytes(packet), peer).await?;
                    }
                } else {
                    sender
                        .send_unreliable_many(packets.drain(..).map(RawBytes), peer)
                        .await?;
                }
            }
        })
    };
    let mut batch = Vec::with_capacity(BATCH);
    loop {
        batch.clear();
        socket.recv_many(&mut batch, BATCH).await?;
        for pkt in &batch {
            if peer_tx.borrow().is_none() {
                peer_tx.send_replace(Some(pkt.from));
            }
            if !pkt.msg.0.is_empty() {
                tun.send(&pkt.msg.0).await?;
            }
        }
        if up.is_finished() {
            return up.await?;
        }
    }
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().collect();
    let [_, name, mode, verb, target] = args.as_slice() else {
        return Err("usage: ztun <tun> <mode> listen <port>|connect <addr>".into());
    };
    let role = match verb.as_str() {
        "listen" => Role::Listen(target.parse()?),
        "connect" => Role::Connect(target.parse()?),
        other => return Err(format!("unknown verb {other}").into()),
    };
    let tun = Tun::open(name)?;
    match mode.as_str() {
        "raw" => run_raw(tun, role).await,
        "zudp" => run_zudp(tun, role, ZudpMode { secure: false, reliable: false }).await,
        "zudp-secure" => run_zudp(tun, role, ZudpMode { secure: true, reliable: false }).await,
        "zudp-reliable" => run_zudp(tun, role, ZudpMode { secure: false, reliable: true }).await,
        "zudp-secure-reliable" => run_zudp(tun, role, ZudpMode { secure: true, reliable: true }).await,
        other => Err(format!("unknown mode {other}").into()),
    }
}
