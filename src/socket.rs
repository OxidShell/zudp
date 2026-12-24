use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::BytesMut;
use parking_lot::RwLock;
use quinn_udp::{RecvMeta, Transmit, UdpSocketState};
use tokio::{io::Interest, net::UdpSocket};

/// Most receive slots one system call can fill.
const MAX_RECV_SLOTS: usize = quinn_udp::BATCH_SIZE;

/// Slot size from which UDP GRO stays on: a coalesced receive is up to 64 KiB.
const GRO_SLOT_LEN: usize = 65_536;

/// Smallest receive slot: the IPv6 minimum MTU.
const MIN_SLOT_LEN: usize = 1_280;

/// The receive buffers of one socket: how many datagrams (or GRO trains) one system call
/// takes, how large each may be, and the arenas received datagrams are copied into.
///
/// Set with [`Zudp::recv_buffers`](crate::Zudp::recv_buffers).  The default suits a
/// desktop or server data plane: 16 slots of 64 KiB (1 MiB, touched only as traffic fills
/// it) with UDP GRO on Linux, and 256 KiB arenas.  Memory-limited processes, such as an iOS
/// packet tunnel extension, can use [`RecvBufferSizes::compact`]: 4 slots of 2 KiB and
/// 32 KiB arenas, about 40 KiB, at the cost of one datagram per slot (no GRO) and more
/// system calls under load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecvBufferSizes {
    /// Slots filled per system call (`recvmmsg` where available); at most
    /// `quinn_udp::BATCH_SIZE` (32 on Linux, 1 where there is no batched receive).
    pub slots: usize,
    /// Bytes per slot, from 1 280 to 65 536.  It must hold the largest datagram a peer
    /// sends (its MTU); a longer one is cut short and dropped.  Below 65 536, UDP GRO is
    /// turned off, as a coalesced receive could not fit.
    pub slot_size: usize,
    /// Bytes per arena.  Received datagrams are copied back to back into an arena and
    /// handed out as slices of it, so a datagram costs a fraction of an allocation; an
    /// arena is freed once every datagram carved out of it is, so a message the
    /// application holds keeps its arena alive.
    pub arena_size: usize,
}

impl Default for RecvBufferSizes {
    fn default() -> Self {
        Self {
            slots: 16,
            slot_size: GRO_SLOT_LEN,
            arena_size: 4 * GRO_SLOT_LEN,
        }
    }
}

impl RecvBufferSizes {
    /// Small buffers for memory-limited processes: 4 slots of 2 KiB, 32 KiB arenas.
    #[must_use]
    pub const fn compact() -> Self {
        Self {
            slots: 4,
            slot_size: 2_048,
            arena_size: 32 * 1_024,
        }
    }

    /// The sizes in their valid ranges.
    pub(crate) fn clamped(self) -> Self {
        Self {
            slots: self.slots.clamp(1, MAX_RECV_SLOTS),
            slot_size: self.slot_size.clamp(MIN_SLOT_LEN, GRO_SLOT_LEN),
            arena_size: self.arena_size.max(1),
        }
    }

    /// Whether receives may coalesce datagrams (UDP GRO).
    pub(crate) fn gro(self) -> bool {
        self.slot_size >= GRO_SLOT_LEN
    }
}

/// Largest payload one segmented send may carry: the UDP length field is 16 bits.
const MAX_SEGMENTED_BYTES: usize = 64_000;

/// Socket-level send and receive buffer sizes (4 MB each).
const SOCK_BUF_SIZE: usize = 4 * 1024 * 1024;

/// Whether IP may fragment a datagram larger than the path MTU, or must drop it.
///
/// Set with [`Zudp::fragmentation`](crate::Zudp::fragmentation).  The default,
/// [`Allowed`](Self::Allowed), suits a tunnel: like WireGuard, the outer datagram of an
/// inner packet that does not fit the path is fragmented by IP and reassembled by the
/// peer's kernel instead of vanishing.  [`DontFragment`](Self::DontFragment) makes path
/// MTU discovery exact at the cost of losing whatever is larger than the path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Fragmentation {
    /// Datagrams leave without the IP "don't fragment" bit and are fragmented locally or
    /// by routers when larger than the path allows (IPv6: by the sender only, as IPv6
    /// routers never fragment).  Path MTU discovery then finds the largest size the path
    /// delivers, fragmented or not, so it settles on its ceiling on most paths.
    #[default]
    Allowed,
    /// Datagrams carry the "don't fragment" bit and are never fragmented locally: one
    /// larger than the local interface is dropped by the sender, one larger than a link
    /// further on by that router.  Path MTU discovery then measures the real path MTU.
    DontFragment,
}

impl Fragmentation {
    /// Apply this policy to a socket bound to `local`.
    ///
    /// Overrides what `quinn_udp::UdpSocketState::new` set (it always forbids
    /// fragmentation, and only sets the options once, at creation), so it must run after
    /// it.  Options a platform does not know are skipped.
    fn apply(self, sock: &socket2::Socket, local: SocketAddr) -> std::io::Result<()> {
        let ipv6 = local.is_ipv6();
        let dont_fragment = self == Self::DontFragment;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            // PROBE sets DF but ignores the kernel's cached path MTU, so a probe above a
            // stale estimate still leaves; DONT clears DF and fragments locally.
            let (v4, v6) = if dont_fragment {
                (libc::IP_PMTUDISC_PROBE, libc::IPV6_PMTUDISC_PROBE)
            } else {
                (libc::IP_PMTUDISC_DONT, libc::IPV6_PMTUDISC_DONT)
            };
            // A dual-stack IPv6 socket also sends IPv4 datagrams, to v4-mapped peers, and
            // Linux takes the IPv4 option on it.
            if !ipv6 || !sock.only_v6()? {
                unix::set_int(sock, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, v4)?;
            }
            if ipv6 {
                unix::set_int(sock, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, v6)?;
            }
        }
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "tvos",
            target_os = "visionos",
            target_os = "watchos",
            target_os = "freebsd"
        ))]
        if !ipv6 {
            unix::set_int(
                sock,
                libc::IPPROTO_IP,
                libc::IP_DONTFRAG,
                libc::c_int::from(dont_fragment),
            )?;
        }
        #[cfg(all(unix, not(target_os = "redox")))]
        if ipv6 {
            unix::set_int(
                sock,
                libc::IPPROTO_IPV6,
                libc::IPV6_DONTFRAG,
                libc::c_int::from(dont_fragment),
            )?;
        }
        #[cfg(windows)]
        win::set_dont_fragment(sock, !ipv6 || !sock.only_v6()?, ipv6, dont_fragment)?;
        Ok(())
    }
}

/// A data socket handed to the application, to set socket options zudp does not manage.
///
/// Borrow its descriptor with `AsFd` on Unix or `AsSocket` on Windows, for instance through
/// `socket2::SockRef::from(&handle)`.  Given to a [`Zudp::configure_socket`] hook and to
/// [`ZudpSocket::configure_socket`](crate::ZudpSocket::configure_socket).
///
/// [`Zudp::configure_socket`]: crate::Zudp::configure_socket
#[derive(Debug)]
pub struct SocketHandle<'a> {
    socket: &'a socket2::Socket,
    local: SocketAddr,
}

impl SocketHandle<'_> {
    /// The address the socket is bound to.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for SocketHandle<'_> {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.socket.as_fd()
    }
}

#[cfg(windows)]
impl std::os::windows::io::AsSocket for SocketHandle<'_> {
    fn as_socket(&self) -> std::os::windows::io::BorrowedSocket<'_> {
        self.socket.as_socket()
    }
}

/// What [`Zudp::configure_socket`](crate::Zudp::configure_socket) runs on every data
/// socket.
#[derive(Clone)]
pub(crate) struct SocketHook(Arc<HookFn>);

type HookFn = dyn Fn(&SocketHandle<'_>) -> std::io::Result<()> + Send + Sync;

impl SocketHook {
    pub(crate) fn new(
        hook: impl Fn(&SocketHandle<'_>) -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(hook))
    }

    fn run(&self, socket: &socket2::Socket) -> std::io::Result<()> {
        let local = socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::AddrNotAvailable))?;
        (self.0)(&SocketHandle { socket, local })
    }
}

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
    /// Bound to every address of both families: IPv4 remotes are v4-mapped on the wire of
    /// the system call and plain IPv4 everywhere else, so a remote has one address.
    dual_stack: bool,
}

/// `addr`, as IPv4 when it is an IPv4 address in IPv6 clothes.
pub fn plain(addr: SocketAddr) -> SocketAddr {
    match addr.ip().to_canonical() {
        ip @ IpAddr::V4(_) => SocketAddr::new(ip, addr.port()),
        // Whole, with its scope.
        IpAddr::V6(_) => addr,
    }
}

/// Reusable receive buffers for [`RawSocket::recv_batch`], owned by the receive loop.
pub struct RecvBuffers {
    /// `count` slots of `slot_len` bytes, filled by one system call.
    slots: Box<[u8]>,
    slot_len: usize,
    count: usize,
    meta: [RecvMeta; MAX_RECV_SLOTS],
    arena: Arena,
}

impl RecvBuffers {
    pub fn new(sizes: RecvBufferSizes) -> Self {
        let sizes = sizes.clamped();
        Self {
            slots: vec![0; sizes.slots * sizes.slot_size].into_boxed_slice(),
            slot_len: sizes.slot_size,
            count: sizes.slots,
            meta: [RecvMeta::default(); MAX_RECV_SLOTS],
            arena: Arena {
                buf: BytesMut::new(),
                len: sizes.arena_size,
            },
        }
    }
}

/// Where received datagrams are copied to be handed out.
struct Arena {
    buf: BytesMut,
    /// Bytes of each new arena.
    len: usize,
}

impl Arena {
    /// A copy of `datagram` the caller owns, carved out of the current arena.
    fn copy_of(&mut self, datagram: &[u8]) -> BytesMut {
        if self.buf.capacity() < datagram.len() {
            self.buf = BytesMut::with_capacity(self.len.max(datagram.len()));
        }
        self.buf.extend_from_slice(datagram);
        self.buf.split()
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
    ///
    /// `fragmentation` decides whether IP may fragment datagrams larger than the path.
    /// `hook` runs last, once the socket is bound and zudp's own options are set, so the
    /// options it sets win.
    ///
    /// The unspecified IPv6 address takes both families, whatever the system's default:
    /// IPv4 remotes are sent to and seen as plain IPv4 addresses.
    pub async fn bind(
        addr: SocketAddr,
        fragmentation: Fragmentation,
        gro: bool,
        hook: Option<&SocketHook>,
    ) -> Result<Self, crate::Error> {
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
        let dual_stack = addr.is_ipv6() && addr.ip().is_unspecified();
        if dual_stack {
            sock.set_only_v6(false)?;
        }
        sock.bind(&socket2::SockAddr::from(addr))?;
        #[cfg(windows)]
        win::disable_udp_connreset(&sock)?;
        let std_sock: std::net::UdpSocket = sock.into();
        let state = UdpSocketState::new((&std_sock).into())?;
        let std_sock = {
            let sock = socket2::Socket::from(std_sock);
            fragmentation.apply(&sock, addr)?;
            // Turned on by `UdpSocketState::new` where the kernel has it; a slot smaller
            // than a coalesced receive needs it off.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            if !gro {
                unix::set_int(&sock, libc::SOL_UDP, libc::UDP_GRO, 0)?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            let _ = gro;
            if let Some(hook) = hook {
                hook.run(&sock)?;
            }
            std::net::UdpSocket::from(sock)
        };
        Ok(Self {
            inner: Arc::new(UdpSocket::from_std(std_sock)?),
            state: Arc::new(state),
            blocked: Arc::default(),
            dual_stack,
        })
    }

    /// `addr` as this socket's system calls take it.
    #[inline]
    fn on_the_wire(&self, addr: SocketAddr) -> SocketAddr {
        match addr {
            SocketAddr::V4(v4) if self.dual_stack => {
                SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
            }
            SocketAddr::V4(_) | SocketAddr::V6(_) => addr,
        }
    }

    /// The remote a system call names `addr`.
    #[inline]
    fn remote(&self, addr: SocketAddr) -> SocketAddr {
        if self.dual_stack { plain(addr) } else { addr }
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

    /// Send one datagram now if the socket can take it, without waiting: for best-effort
    /// notices sent where nothing can be awaited (a handle being dropped).  `false` when it
    /// was not sent.
    #[cfg(feature = "security")]
    pub fn try_send_to(&self, data: &[u8], addr: SocketAddr) -> bool {
        if self.blocked.drops(addr, true) {
            return true;
        }
        let transmit = Transmit {
            destination: self.on_the_wire(addr),
            ecn: None,
            contents: data,
            segment_size: None,
            src_ip: None,
        };
        self.inner
            .try_io(Interest::WRITABLE, || {
                self.state.try_send((&*self.inner).into(), &transmit)
            })
            .is_ok()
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
            destination: self.on_the_wire(destination),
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
        let RecvBuffers {
            slots,
            slot_len,
            count,
            meta,
            arena,
        } = bufs;
        let (slot_len, count) = (*slot_len, *count);
        loop {
            let received = self.inner.async_io(Interest::READABLE, || {
                let mut chunks = slots.chunks_mut(slot_len);
                let mut iovs: [std::io::IoSliceMut<'_>; MAX_RECV_SLOTS] =
                    std::array::from_fn(|_| {
                        std::io::IoSliceMut::new(chunks.next().unwrap_or_default())
                    });
                let (iovs, meta) = (&mut iovs[..count], &mut meta[..count]);
                self.state.recv((&*self.inner).into(), iovs, meta)
            });
            let received = received.await?;
            let before = out.len();
            for (slot, info) in slots.chunks(slot_len).zip(meta.iter()).take(received) {
                let from = self.remote(info.addr);
                if self.blocked.drops(from, false) {
                    continue;
                }
                let filled = slot.get(..info.len).unwrap_or(slot);
                for datagram in filled.chunks(info.stride.max(1)) {
                    out.push((arena.copy_of(datagram), from));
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

    /// Run `f` on this socket, to set options on it after the fact.
    pub fn configure<R>(
        &self,
        f: impl FnOnce(&SocketHandle<'_>) -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        let socket = socket2::SockRef::from(&*self.inner);
        let local = self.inner.local_addr()?;
        f(&SocketHandle {
            socket: &socket,
            local,
        })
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

#[cfg(unix)]
mod unix {
    use std::os::fd::AsRawFd;

    #[allow(clippy::cast_possible_truncation)]
    const INT_LEN: libc::socklen_t = size_of::<libc::c_int>() as libc::socklen_t;

    /// Set an integer socket option; an option the platform does not know is skipped.
    pub(super) fn set_int(
        sock: &socket2::Socket,
        level: libc::c_int,
        name: libc::c_int,
        value: libc::c_int,
    ) -> std::io::Result<()> {
        // SAFETY: the descriptor is open for the whole call, `value` outlives it and
        // `INT_LEN` is its size.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                name,
                (&raw const value).cast(),
                INT_LEN,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOPROTOOPT) {
            tracing::debug!(target: "zudp::socket", level, name, "socket option not supported — skipped");
            return Ok(());
        }
        Err(err)
    }

    /// Read an integer socket option.
    #[cfg(all(test, any(target_os = "linux", target_os = "android")))]
    pub(super) fn get_int(
        sock: &impl AsRawFd,
        level: libc::c_int,
        name: libc::c_int,
    ) -> std::io::Result<libc::c_int> {
        let mut value: libc::c_int = 0;
        let mut len = INT_LEN;
        // SAFETY: the descriptor is open for the whole call; `value` and `len` outlive it
        // and `len` holds the size of `value`.
        let rc = unsafe {
            libc::getsockopt(
                sock.as_raw_fd(),
                level,
                name,
                (&raw mut value).cast(),
                &raw mut len,
            )
        };
        if rc == 0 {
            Ok(value)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

#[cfg(windows)]
pub(crate) mod win {
    use std::os::windows::io::AsRawSocket;

    use windows_sys::Win32::Networking::WinSock::{
        IP_DONTFRAGMENT, IPPROTO_IP, IPPROTO_IPV6, IPV6_DONTFRAG, SIO_UDP_CONNRESET,
        SO_EXCLUSIVEADDRUSE, SOCKET, SOCKET_ERROR, SOL_SOCKET, WSAIoctl, setsockopt,
    };

    #[allow(clippy::cast_possible_truncation)]
    fn raw(sock: &socket2::Socket) -> SOCKET {
        // A Windows SOCKET is pointer-sized; `as_raw_socket` widens it to u64.
        sock.as_raw_socket() as SOCKET
    }

    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    fn set_int(sock: &socket2::Socket, level: i32, name: i32, value: i32) -> std::io::Result<()> {
        // SAFETY: `value` outlives the call and the length matches its size.
        let rc = unsafe {
            setsockopt(
                raw(sock),
                level,
                name,
                (&raw const value).cast(),
                size_of::<i32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Set or clear the "don't fragment" bit for the IPv4 and IPv6 datagrams this socket
    /// sends.
    pub fn set_dont_fragment(
        sock: &socket2::Socket,
        ipv4: bool,
        ipv6: bool,
        on: bool,
    ) -> std::io::Result<()> {
        let value = i32::from(on);
        if ipv4 {
            set_int(sock, IPPROTO_IP, IP_DONTFRAGMENT, value)?;
        }
        if ipv6 {
            set_int(sock, IPPROTO_IPV6, IPV6_DONTFRAG, value)?;
        }
        Ok(())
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

#[cfg(all(test, any(target_os = "linux", target_os = "android")))]
mod tests {
    use std::{net::SocketAddr, time::Duration};

    use super::{Fragmentation, RawSocket, RecvBufferSizes, RecvBuffers, unix};

    async fn bound(ip: &str, fragmentation: Fragmentation) -> RawSocket {
        let addr: SocketAddr = format!("{ip}:0").parse().unwrap();
        RawSocket::bind(addr, fragmentation, true, None)
            .await
            .unwrap()
    }

    fn option(sock: &RawSocket, level: libc::c_int, name: libc::c_int) -> libc::c_int {
        unix::get_int(&*sock.inner, level, name).unwrap()
    }

    #[tokio::test]
    async fn fragmentation_is_allowed_by_default() {
        assert_eq!(Fragmentation::default(), Fragmentation::Allowed);
        let v4 = bound("127.0.0.1", Fragmentation::default()).await;
        assert_eq!(
            option(&v4, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            libc::IP_PMTUDISC_DONT
        );
        let v6 = bound("[::1]", Fragmentation::default()).await;
        assert_eq!(
            option(&v6, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
            libc::IPV6_PMTUDISC_DONT
        );
        assert_eq!(option(&v6, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG), 0);
    }

    #[tokio::test]
    async fn dont_fragment_sets_df_and_ignores_the_cached_path_mtu() {
        let v4 = bound("127.0.0.1", Fragmentation::DontFragment).await;
        assert_eq!(
            option(&v4, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER),
            libc::IP_PMTUDISC_PROBE
        );
        let v6 = bound("[::1]", Fragmentation::DontFragment).await;
        assert_eq!(
            option(&v6, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER),
            libc::IPV6_PMTUDISC_PROBE
        );
        assert_eq!(option(&v6, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG), 1);
    }

    /// Whether a datagram of `len` bytes crosses loopback with this policy.
    async fn crosses(len: usize, fragmentation: Fragmentation) -> bool {
        let tx = bound("127.0.0.1", fragmentation).await;
        let rx = bound("127.0.0.1", Fragmentation::default()).await;
        tx.send_to(&vec![0x5a; len], rx.local_addr().unwrap())
            .await
            .unwrap();
        let mut bufs = RecvBuffers::new(RecvBufferSizes::default());
        let mut out = Vec::new();
        tokio::time::timeout(
            Duration::from_millis(300),
            rx.recv_batch(&mut bufs, &mut out),
        )
        .await
        .is_ok_and(|received| received.is_ok() && out.first().is_some_and(|(d, _)| d.len() == len))
    }

    /// One socket reaches remotes of both families and names each by its plain address.
    #[tokio::test]
    async fn the_unspecified_ipv6_address_takes_both_families() {
        let both = bound("[::]", Fragmentation::default()).await;
        let port = both.local_addr().unwrap().port();
        let mut bufs = RecvBuffers::new(RecvBufferSizes::default());
        for ip in ["127.0.0.1", "[::1]"] {
            let one = bound(ip, Fragmentation::default()).await;
            let at = one.local_addr().unwrap();
            one.send_to(b"in", SocketAddr::new(at.ip(), port))
                .await
                .unwrap();
            let mut out = Vec::new();
            both.recv_batch(&mut bufs, &mut out).await.unwrap();
            let (_, from) = out.pop().unwrap();
            assert_eq!(from, at);
            both.send_to(b"out", from).await.unwrap();
            one.recv_batch(&mut bufs, &mut out).await.unwrap();
            assert_eq!(&out[0].0[..], b"out");
        }
    }

    /// Compact buffers turn UDP GRO off and still take several datagrams per call, each
    /// whole.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn compact_buffers_receive_without_gro() {
        let sizes = RecvBufferSizes::compact();
        assert!(!sizes.gro());
        let rx = RawSocket::bind(
            "127.0.0.1:0".parse().unwrap(),
            Fragmentation::default(),
            sizes.gro(),
            None,
        )
        .await
        .unwrap();
        assert_eq!(option(&rx, libc::SOL_UDP, libc::UDP_GRO), 0);
        let tx = bound("127.0.0.1", Fragmentation::default()).await;
        let to = rx.local_addr().unwrap();
        for len in [1_200, 1_200, 700] {
            tx.send_to(&vec![0x5a; len], to).await.unwrap();
        }
        let mut bufs = RecvBuffers::new(sizes);
        let mut out = Vec::new();
        while out.len() < 3 {
            tokio::time::timeout(Duration::from_secs(1), rx.recv_batch(&mut bufs, &mut out))
                .await
                .unwrap()
                .unwrap();
        }
        let lens: Vec<usize> = out.iter().map(|(d, _)| d.len()).collect();
        assert_eq!(lens, [1_200, 1_200, 700]);
    }

    /// Needs a loopback MTU below 4 000 bytes, so it runs in its own network namespace:
    /// `unshare -rn sh -c 'ip link set lo mtu 1280 up && cargo test -- --ignored'`.
    #[tokio::test]
    #[ignore = "needs the loopback MTU lowered in a network namespace"]
    async fn datagrams_above_the_path_mtu_cross_unless_dont_fragment() {
        assert!(
            !crosses(4_000, Fragmentation::DontFragment).await,
            "4 000 bytes crossed with DF set: lower the loopback MTU first"
        );
        assert!(crosses(4_000, Fragmentation::Allowed).await);
        assert!(crosses(1_200, Fragmentation::DontFragment).await);
    }
}
