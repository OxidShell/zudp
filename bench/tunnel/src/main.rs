//! Minimal L3 tunnel: TUN device <-> UDP transport, to measure transport overhead.
//!
//! Linux only. Usage: ztun <tun-name> <mode> listen <port> | connect <addr:port>
//! Modes: raw, zudp, zudp-secure, zudp-reliable, zudp-secure-reliable
//!
//! `ZTUN_QUEUES` (default 1) opens the TUN device multi-queue: the kernel spreads flows
//! over the queues and each one is read and sent by its own task, so the sending side
//! uses that many cores.  Every mode gets the same queues.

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
    /// Open `queues` queues of the device `name` (multi-queue when more than one).
    fn open_queues(name: &str, queues: usize) -> io::Result<Vec<Self>> {
        (0..queues.max(1)).map(|_| Self::open(name, queues > 1)).collect()
    }

    fn open(name: &str, multi_queue: bool) -> io::Result<Self> {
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
        let multi = if multi_queue { libc::IFF_MULTI_QUEUE } else { 0 };
        req.flags = (libc::IFF_TUN | libc::IFF_NO_PI | multi) as libc::c_short;
        // SAFETY: fd is a valid open /dev/net/tun; req is a correctly laid out ifreq
        // that lives for the duration of the call.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut req) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `file` owns the open /dev/net/tun descriptor; the AsyncFd takes
        // ownership of it and nothing else closes or replaces it.
        Ok(Self(unsafe { AsyncFd::register(file) }?))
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

async fn run_raw(mut queues: Vec<Tun>, role: Role) -> Result<(), BoxError> {
    let (sock, peer) = match role {
        Role::Listen(port) => (UdpSocket::bind(("0.0.0.0", port)).await?, None),
        Role::Connect(addr) => {
            let s = UdpSocket::bind("0.0.0.0:0").await?;
            s.send_to(&[], addr).await?;
            (s, Some(addr))
        }
    };
    let tun = Arc::new(queues.remove(0));
    let sock = Arc::new(sock);
    let (peer_tx, peer_rx) = watch::channel(peer);
    let mut up = tokio::task::JoinSet::new();
    for queue in std::iter::once(tun.clone()).chain(queues.into_iter().map(Arc::new)) {
        let (sock, mut peer_rx) = (sock.clone(), peer_rx.clone());
        up.spawn(async move {
            let mut buf = [0u8; BUF];
            let Ok(peer) = peer_rx.wait_for(Option::is_some).await.map(|p| p.expect("some")) else {
                return Ok::<_, BoxError>(());
            };
            loop {
                let n = queue.recv(&mut buf).await?;
                sock.send_to(&buf[..n], peer).await?;
            }
        });
    }
    drop(peer_rx);
    let mut net = [0u8; BUF];
    loop {
        let (n, from) = sock.recv_from(&mut net).await?;
        if peer_tx.borrow().is_none() {
            peer_tx.send_replace(Some(from));
        }
        if n > 0 {
            tun.send(&net[..n]).await?;
        }
        if let Some(done) = up.try_join_next() {
            return done?;
        }
    }
}

async fn run_zudp(queues: Vec<Tun>, role: Role, mode: ZudpMode) -> Result<(), BoxError> {
    let mut builder = Zudp::default().mtu(ZUDP_MTU);
    if mode.secure {
        builder = builder.security(Keypair::generate());
        // ZTUN_AES=0 keeps sessions on ChaCha20-Poly1305 even where AES-GCM is fast.
        if std::env::var("ZTUN_AES").is_ok_and(|v| v == "0") {
            builder = builder.aes_gcm(false);
        }
        let threads = std::env::var("ZTUN_DECRYPT_THREADS").ok().and_then(|t| t.parse().ok());
        if let Some(threads) = threads {
            builder = builder.decrypt_threads(threads);
        }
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
    let queues: Vec<Arc<Tun>> = queues.into_iter().map(Arc::new).collect();
    let (peer_tx, peer_rx) = watch::channel(peer);
    let mut up = tokio::task::JoinSet::new();
    for queue in queues.iter().cloned() {
        let (sender, mut peer_rx) = (socket.sender(), peer_rx.clone());
        up.spawn(async move {
            let Ok(peer) = peer_rx.wait_for(Option::is_some).await.map(|p| p.expect("some")) else {
                return Ok::<_, BoxError>(());
            };
            let mut packets = Vec::with_capacity(BATCH);
            loop {
                packets.clear();
                queue.recv_many(&mut packets, BATCH).await?;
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
        });
    }
    drop(peer_rx);
    // One writer per queue; a flow always goes to the same one, so it stays in order.
    let writers: Vec<_> = queues
        .iter()
        .cloned()
        .map(|queue| {
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<Bytes>>(64);
            up.spawn(async move {
                while let Some(packets) = rx.recv().await {
                    for packet in packets {
                        queue.send(&packet).await?;
                    }
                }
                Ok(())
            });
            tx
        })
        .collect();
    let mut batch = Vec::with_capacity(BATCH);
    let mut per_queue: Vec<Vec<Bytes>> = vec![Vec::new(); writers.len()];
    loop {
        batch.clear();
        socket.recv_many(&mut batch, BATCH).await?;
        for pkt in batch.drain(..) {
            if peer_tx.borrow().is_none() {
                peer_tx.send_replace(Some(pkt.from));
            }
            if !pkt.msg.0.is_empty() {
                per_queue[flow_hash(&pkt.msg.0) % writers.len()].push(pkt.msg.0);
            }
        }
        for (writer, packets) in writers.iter().zip(per_queue.iter_mut()) {
            if !packets.is_empty() && writer.send(std::mem::take(packets)).await.is_err() {
                break;
            }
        }
        if let Some(done) = up.try_join_next() {
            return done?;
        }
    }
}

/// Hash of an IPv4/IPv6 packet's addresses and ports (when TCP/UDP), so every packet of a
/// flow maps to the same queue.
fn flow_hash(packet: &[u8]) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 24 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            packet[12..20].hash(&mut h);
            packet.get(ihl..ihl + 4).hash(&mut h);
        }
        Some(6) if packet.len() >= 44 => packet[8..44].hash(&mut h),
        _ => {}
    }
    h.finish() as usize
}

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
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
    let queues = std::env::var("ZTUN_QUEUES").ok().and_then(|q| q.parse().ok()).unwrap_or(1);
    let tun = Tun::open_queues(name, queues)?;
    match mode.as_str() {
        "raw" => run_raw(tun, role).await,
        "zudp" => run_zudp(tun, role, ZudpMode { secure: false, reliable: false }).await,
        "zudp-secure" => run_zudp(tun, role, ZudpMode { secure: true, reliable: false }).await,
        "zudp-reliable" => run_zudp(tun, role, ZudpMode { secure: false, reliable: true }).await,
        "zudp-secure-reliable" => run_zudp(tun, role, ZudpMode { secure: true, reliable: true }).await,
        other => Err(format!("unknown mode {other}").into()),
    }
}
