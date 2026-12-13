use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::BytesMut;
use parking_lot::RwLock;
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::{io::Interest, net::UdpSocket};

/// Largest datagram a receive can return.
const RECV_BUF_LEN: usize = 65_536;

/// Size of one receive arena.  Datagrams are copied back to back into it and handed out
/// as slices of the same allocation, so a datagram costs a fraction of an allocation
/// instead of one of its own; an arena is freed once every datagram in it is.
const RECV_ARENA_LEN: usize = 4 * RECV_BUF_LEN;

/// Receive buffers filled per system call (`recvmmsg` where available).  With UDP GRO each
/// one may hold up to 64 KiB of coalesced datagrams from one sender.
const RECV_SLOTS: usize = if quinn_udp::BATCH_SIZE < 16 {
    quinn_udp::BATCH_SIZE
} else {
    16
};

/// Largest payload one segmented send may carry: the UDP length field is 16 bits.
const MAX_SEGMENTED_BYTES: usize = 64_000;

/// Socket-level send and receive buffer sizes (4 MB each).
const SOCK_BUF_SIZE: usize = 4 * 1024 * 1024;

/// Thin wrapper around a tokio [`UdpSocket`] with OS-level buffer tuning applied at bind time.
///
/// Cloning is cheap: both copies share the same underlying file descriptor via [`Arc`].
#[derive(Clone)]
pub struct RawSocket {
    inner: Arc<UdpSocket>,
    /// Batched and segmented I/O: `recvmmsg` + GRO and `sendmsg` + GSO on Linux, the
    /// platform equivalents elsewhere, one datagram per call where there are none.
    state: Arc<UdpSocketState>,
    blocked: Arc<Blocklist>,
}

/// Reusable receive buffers for [`RawSocket::recv_batch`], owned by the receive loop.
pub struct RecvBuffers {
    /// [`RECV_SLOTS`] slots of [`RECV_BUF_LEN`] bytes, filled by one system call.
    slots: Box<[u8]>,
    meta: [RecvMeta; RECV_SLOTS],
    arena: Arena,
}

impl Default for RecvBuffers {
    fn default() -> Self {
        Self {
            slots: vec![0; RECV_SLOTS * RECV_BUF_LEN].into_boxed_slice(),
            meta: [RecvMeta::default(); RECV_SLOTS],
            arena: Arena(BytesMut::new()),
        }
    }
}

/// Where received datagrams are copied to be handed out.
struct Arena(BytesMut);

impl Arena {
    /// A copy of `datagram` the caller owns, carved out of the current arena.
    fn copy_of(&mut self, datagram: &[u8]) -> BytesMut {
        if self.0.capacity() < datagram.len() {
            self.0 = BytesMut::with_capacity(RECV_ARENA_LEN.max(datagram.len()));
        }
        self.0.extend_from_slice(datagram);
        self.0.split()
    }
}

/// A fault injected for one remote address (tests only).
#[derive(Clone, Copy)]
pub enum Fault {
    /// Datagrams from it are lost, and to it unless `inbound_only`.
    Lost { inbound_only: bool },
    /// Datagrams to it leave this long late.
    Delayed(std::time::Duration),
}

/// Fault injection for tests, per remote address.
#[derive(Default)]
struct Blocklist {
    /// Fast path: `false` while the map is empty, so normal traffic never takes the lock.
    any: AtomicBool,
    addrs: RwLock<HashMap<SocketAddr, Fault>>,
}

impl Blocklist {
    fn fault(&self, addr: SocketAddr) -> Option<Fault> {
        if !self.any.load(Ordering::Relaxed) {
            return None;
        }
        self.addrs.read().get(&addr).copied()
    }

    fn drops(&self, addr: SocketAddr, outgoing: bool) -> bool {
        matches!(
            self.fault(addr),
            Some(Fault::Lost { inbound_only }) if !(outgoing && inbound_only)
        )
    }
}

impl RawSocket {
    /// Bind a data socket.
    ///
    /// The port is held exclusively: with `SO_REUSEPORT` / `SO_REUSEADDR` a second socket
    /// on the same port (a restarted process while the old one lingers) silently receives
    /// part of the traffic, so neither is set, and Windows gets `SO_EXCLUSIVEADDRUSE`.
    // Async signature kept for API consistency; no await needed at bind time.
    #[allow(clippy::unused_async)]
    pub async fn bind(addr: SocketAddr) -> Result<Self, crate::Error> {
        let sock = socket2::Socket::new(
            socket2::Domain::for_address(addr),
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )?;
        #[cfg(windows)]
        win::exclusive_addr_use(&sock)?;
        sock.set_send_buffer_size(SOCK_BUF_SIZE)?;
        sock.set_recv_buffer_size(SOCK_BUF_SIZE)?;
        sock.set_nonblocking(true)?;
        sock.bind(&socket2::SockAddr::from(addr))?;
        #[cfg(windows)]
        win::disable_udp_connreset(&sock)?;
        let std_sock: std::net::UdpSocket = sock.into();
        let state = UdpSocketState::new((&std_sock).into())?;
        Ok(Self {
            inner: Arc::new(UdpSocket::from_std(std_sock)?),
            state: Arc::new(state),
            blocked: Arc::default(),
        })
    }

    /// Share `other`'s blocklist, so a rebound socket keeps the injected faults.
    pub fn adopt_blocklist(&mut self, other: &RawSocket) {
        self.blocked = other.blocked.clone();
    }

    /// Start or stop losing datagrams from `addr`, and to it unless `inbound_only`.
    pub fn set_blocked(&self, addr: SocketAddr, blocked: bool, inbound_only: bool) {
        self.set_fault(addr, blocked.then_some(Fault::Lost { inbound_only }));
    }

    /// Inject `fault` for `addr`, or clear it.
    pub fn set_fault(&self, addr: SocketAddr, fault: Option<Fault>) {
        let mut addrs = self.blocked.addrs.write();
        match fault {
            Some(fault) => addrs.insert(addr, fault),
            None => addrs.remove(&addr),
        };
        self.blocked.any.store(!addrs.is_empty(), Ordering::Relaxed);
    }

    #[inline]
    pub async fn send_to(&self, data: &[u8], addr: SocketAddr) -> Result<(), crate::Error> {
        self.send_segments(data, data.len().max(1), addr).await
    }

    /// Send `contents` to `addr` as datagrams of `segment_size` bytes each (the last one may
    /// be shorter), in as few system calls as the platform allows: one per up to 64
    /// segments with UDP GSO, one per datagram without.
    ///
    /// A datagram larger than the path allows is dropped, as the network would.
    pub async fn send_segments(
        &self,
        contents: &[u8],
        segment_size: usize,
        addr: SocketAddr,
    ) -> Result<(), crate::Error> {
        let segment_size = segment_size.max(1);
        match self.blocked.fault(addr) {
            Some(Fault::Lost {
                inbound_only: false,
            }) => return Ok(()),
            Some(Fault::Delayed(delay)) => {
                let (sock, data) = (self.clone(), contents.to_vec());
                tokio::spawn(async move {
                    tokio::time::sleep(delay).await;
                    for datagram in data.chunks(segment_size) {
                        let _ = sock.send_one(datagram, None, addr).await;
                    }
                });
                return Ok(());
            }
            Some(Fault::Lost { inbound_only: true }) | None => {}
        }
        let per_call = self
            .state
            .max_gso_segments()
            .min(MAX_SEGMENTED_BYTES / segment_size)
            .max(1);
        for group in contents.chunks(per_call * segment_size) {
            let segments = (group.len() > segment_size).then_some(segment_size);
            if self.send_one(group, segments, addr).await? {
                continue;
            }
            // Segmentation offload failed on this path and is now off: one by one.
            for datagram in group.chunks(segment_size) {
                self.send_one(datagram, None, addr).await?;
            }
        }
        Ok(())
    }

    /// One `sendmsg`.  `Ok(false)` when a segmented send failed because the device cannot
    /// segment; the caller resends the datagrams one by one.
    async fn send_one(
        &self,
        contents: &[u8],
        segment_size: Option<usize>,
        destination: SocketAddr,
    ) -> Result<bool, crate::Error> {
        let transmit = Transmit {
            destination,
            ecn: None,
            contents,
            segment_size,
            src_ip: None,
        };
        // `async_io` waits for readiness, retries on `WouldBlock` and charges the task's
        // cooperative budget, so a sender that never blocks still lets others run.
        let sent = self
            .inner
            .async_io(Interest::WRITABLE, || {
                self.state.try_send((&*self.inner).into(), &transmit)
            })
            .await;
        match sent {
            Ok(()) => Ok(true),
            Err(e) if quinn_udp::is_msg_size_err(&e) => {
                tracing::debug!(target: "zudp::socket", %destination, len = contents.len(), "datagram larger than the path allows — dropped");
                Ok(true)
            }
            Err(_) if segment_size.is_some() && self.state.max_gso_segments() == 1 => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Receive every datagram that is ready, at least one, appending each with its sender
    /// to `out`: several per system call where the platform batches receives (`recvmmsg`)
    /// or coalesces them (UDP GRO).
    pub async fn recv_batch(
        &self,
        bufs: &mut RecvBuffers,
        out: &mut Vec<(BytesMut, SocketAddr)>,
    ) -> Result<(), std::io::Error> {
        let RecvBuffers { slots, meta, arena } = bufs;
        loop {
            let received = self.inner.async_io(Interest::READABLE, || {
                let mut chunks = slots.chunks_mut(RECV_BUF_LEN);
                let mut iovs: [std::io::IoSliceMut<'_>; RECV_SLOTS] = std::array::from_fn(|_| {
                    std::io::IoSliceMut::new(
                        chunks
                            .next()
                            .expect("invariant: slots hold RECV_SLOTS chunks"),
                    )
                });
                self.state.recv((&*self.inner).into(), &mut iovs, meta)
            });
            let count = received.await?;
            let before = out.len();
            for (slot, info) in slots.chunks(RECV_BUF_LEN).zip(meta.iter()).take(count) {
                if self.blocked.drops(info.addr, false) {
                    continue;
                }
                let filled = slot.get(..info.len).unwrap_or(slot);
                for datagram in filled.chunks(info.stride.max(1)) {
                    out.push((arena.copy_of(datagram), info.addr));
                }
            }
            if out.len() > before {
                return Ok(());
            }
        }
    }

    pub fn local_addr(&self) -> Result<SocketAddr, crate::Error> {
        Ok(self.inner.local_addr()?)
    }
}

/// `true` for receive errors that say something about one remote, not about our socket.
///
/// An ICMP port-unreachable from a peer that went away surfaces as `ConnectionReset` on
/// Windows and `ConnectionRefused` on some platforms; the socket itself is still fine.
pub fn is_transient_recv_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::ConnectionReset
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionAborted
            | ErrorKind::Interrupted
            | ErrorKind::WouldBlock
            | ErrorKind::TimedOut
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::NetworkDown
    )
}

#[cfg(windows)]
pub(crate) mod win {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        SIO_UDP_CONNRESET, SO_EXCLUSIVEADDRUSE, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAIoctl,
        setsockopt,
    };

    #[allow(clippy::cast_possible_truncation)]
    fn raw(sock: &socket2::Socket) -> SOCKET {
        // A Windows SOCKET is pointer-sized; `as_raw_socket` widens it to u64.
        sock.as_raw_socket() as SOCKET
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    /// Refuse to share the port with any other socket.
    pub fn exclusive_addr_use(sock: &socket2::Socket) -> std::io::Result<()> {
        let on: i32 = 1;
        // SAFETY: `on` outlives the call and the length matches its size.
        let rc = unsafe {
            setsockopt(
                raw(sock),
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                (&raw const on).cast(),
                size_of::<i32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    #[allow(clippy::cast_possible_truncation)]
    /// Stop Windows from reporting ICMP port-unreachable as `WSAECONNRESET` on `recv_from`.
    ///
    /// Without this, one peer going away makes every later receive on the shared socket
    /// fail until something else is received.
    pub fn disable_udp_connreset(sock: &socket2::Socket) -> std::io::Result<()> {
        let off: u32 = 0;
        let mut returned: u32 = 0;
        // SAFETY: the in-buffer is a live u32, no out-buffer, synchronous (no OVERLAPPED).
        let rc = unsafe {
            WSAIoctl(
                raw(sock),
                SIO_UDP_CONNRESET,
                (&raw const off).cast(),
                size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &raw mut returned,
                std::ptr::null_mut(),
                None,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}
