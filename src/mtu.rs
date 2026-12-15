use std::{net::SocketAddr, sync::Weak, time::Duration};

use tokio::sync::oneshot;

use crate::{PeerAddr, engine::EngineInner, frame::Frame};

/// Minimum guaranteed IPv4 MTU (RFC 791).
const MTU_MIN: usize = 576;
/// Ceiling the binary search won't cross unless [`Zudp::max_mtu`] raises it.
///
/// Standard non-jumbo Ethernet (1500 B link MTU minus 20 B IPv4 + 8 B UDP
/// headers), not the 9000 B a jumbo frame would allow. Discovery only runs
/// with [`Fragmentation::DontFragment`](crate::Fragmentation). Even with DF set, a
/// middlebox that clears it can still fragment and reassemble a probe above
/// the real path MTU in that one 200 ms window — which doesn't mean it'll keep
/// working once these packets compete with real traffic. 1472 never needs
/// fragmentation on a standard link, so that failure mode goes away for
/// everyone who hasn't said otherwise.
///
/// [`Zudp::max_mtu`]: crate::Zudp::max_mtu
pub(crate) const DEFAULT_MTU_CEILING: usize = 1472;
/// Absolute cap regardless of [`Zudp::max_mtu`] — covers jumbo Ethernet.
///
/// [`Zudp::max_mtu`]: crate::Zudp::max_mtu
const MTU_ABSOLUTE_MAX: usize = 9000;
/// Per-probe timeout.  200 ms is enough for any reasonable LAN/WAN path.
const PROBE_TIMEOUT: Duration = Duration::from_millis(200);
/// Maximum outstanding `MtuProbe` frames per peer.  Prevents unbounded `probe_acks` growth.
const MAX_CONCURRENT_PROBES: usize = 8;

/// Discover the path MTU toward `peer_addr` via PLPMTUD binary search.
///
/// Runs a quick check at `initial_mtu` first — fast-paths the common case where
/// the configured default is exactly right — then binary-searches the rest of
/// `[MTU_MIN, max_mtu]` (`max_mtu` itself clamped to [`MTU_ABSOLUTE_MAX`]; see
/// [`Zudp::max_mtu`](crate::Zudp::max_mtu) for raising it past the default
/// [`DEFAULT_MTU_CEILING`]). Each step waits up to [`PROBE_TIMEOUT`] for a
/// [`Frame::MtuAck`].
///
/// Returns the largest packet size (bytes) that was successfully acknowledged, or `None`
/// when no probe was acknowledged at all: an unreachable peer says nothing about the path,
/// so the caller keeps its configured MTU instead of falling back to the minimum.
/// Worst case: ~10 probes × 200 ms ≈ 2 s at the default ceiling; typical: 1–7 probes.
pub async fn probe(
    inner: &Weak<EngineInner>,
    peer_addr: SocketAddr,
    initial_mtu: usize,
    max_mtu: usize,
) -> Option<usize> {
    let max_mtu = max_mtu.clamp(MTU_MIN, MTU_ABSOLUTE_MAX);
    let initial_mtu = initial_mtu.clamp(MTU_MIN, max_mtu);
    let mut lo = MTU_MIN;
    let mut hi = max_mtu;
    let mut best = None;

    if probe_once(inner, peer_addr, initial_mtu).await {
        best = Some(initial_mtu);
        lo = initial_mtu + 1;
    } else {
        hi = initial_mtu.saturating_sub(1);
    }

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        if probe_once(inner, peer_addr, mid).await {
            best = Some(mid);
            lo = mid + 1;
        } else {
            hi = mid.saturating_sub(1);
        }
    }

    best
}

async fn probe_once(inner: &Weak<EngineInner>, peer_addr: SocketAddr, size: usize) -> bool {
    if size < 3 {
        return false;
    }
    // Only hold the engine while sending, so a probe never keeps a closed socket bound.
    let Some(inner) = inner.upgrade() else {
        return false;
    };
    let (tx, rx) = oneshot::channel::<()>();

    let Some(peer) = inner
        .peers
        .get(&PeerAddr::Direct(peer_addr))
        .map(|r| r.value().clone())
    else {
        return false;
    };
    // Unpredictable, so an ack cannot be forged for a probe nobody saw.
    let probe_id = {
        let mut acks = peer.probe_acks.lock();
        if acks.len() >= MAX_CONCURRENT_PROBES {
            return false;
        }
        let probe_id = loop {
            let Ok(random) = crate::peer::random_u64() else {
                return false;
            };
            // Any 16 of the random bits will do.
            let [a, b, ..] = random.to_le_bytes();
            let id = u16::from_le_bytes([a, b]);
            if !acks.contains_key(&id) {
                break id;
            }
        };
        acks.insert(probe_id, tx);
        probe_id
    };

    let padding = size - 3;
    let wire = Frame::MtuProbe { probe_id, padding }.encode();
    if inner.get_socket().send_to(&wire, peer_addr).await.is_err() {
        peer.probe_acks.lock().remove(&probe_id);
        return false;
    }

    drop(inner);
    let ok = tokio::time::timeout(PROBE_TIMEOUT, rx).await.is_ok();
    if !ok {
        peer.probe_acks.lock().remove(&probe_id);
    }
    ok
}
