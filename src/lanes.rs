//! Lanes: a busy session's unreliable datagrams spread over several UDP flows.
//!
//! Networks treat a UDP flow (addresses and ports) as one unit: routers send all of it down
//! one of several links, policers cap it, network cards hand it to one core.  A sender with
//! lanes opens extra local ports and sends part of its datagrams from them, all to the
//! address the session already uses.  The receiver keeps nothing about them: what arrives
//! on a lane says so inside the encrypted frame, so its source address never counts as the
//! peer having moved.
//!
//! A lane carries data only while the remote keeps confirming it ([`Frame::LaneOpen`],
//! answered by [`Frame::LaneAck`] over the session's own path).  A remote that does not know
//! lanes ignores both, and a NAT or firewall that lets only the known port through never
//! shows them to it: either way everything stays on the session's own flow.

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use parking_lot::{Mutex, RwLock};

use crate::{
    engine::{self, EngineInner},
    frame::Frame,
    peer::PeerState,
    socket::RawSocket,
};

/// Extra flows a socket may open.
pub(crate) const MAX_LANES: usize = 15;
/// Sending rate from which a session is worth spreading.
const BUSY_BYTES_PER_SEC: u128 = 4_000_000;
/// Period the sending rate is measured over.
const MEASURE: Duration = Duration::from_millis(250);
/// Interval between the frames that open a lane and keep it open.
const OPEN_EVERY: Duration = Duration::from_millis(500);
/// How long a lane carries data after its last confirmation: three unanswered openings.
const CONFIRMED_FOR: Duration = Duration::from_millis(1_600);
/// Lanes close once the session was not busy for this long.
const QUIET_AFTER: Duration = Duration::from_secs(10);
/// How long a remote that confirms no lane is asked.
const GIVE_UP_AFTER: Duration = Duration::from_secs(5);
/// When it is asked again.
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(60);

/// Names the flow a payload belongs to; see [`crate::Zudp::lanes`].
pub(crate) type FlowOf = Arc<dyn Fn(&[u8]) -> u64 + Send + Sync>;

/// The lane settings of a socket.
#[derive(Clone)]
pub(crate) struct LaneConfig {
    pub count: usize,
    pub flow_of: FlowOf,
}

/// The extra local ports of a socket, shared by its sessions.  Opened when the first
/// session gets busy.
#[derive(Default)]
pub(crate) struct LaneSockets(RwLock<Arc<[RawSocket]>>);

impl LaneSockets {
    /// The sockets, opened now if they are not.
    async fn open(
        &self,
        engine: &EngineInner,
        count: usize,
    ) -> Result<Arc<[RawSocket]>, crate::Error> {
        let open = self.0.read().clone();
        if !open.is_empty() {
            return Ok(open);
        }
        let main = engine.get_socket();
        let mut sockets = Vec::with_capacity(count);
        for _ in 0..count {
            let mut socket = RawSocket::bind(
                SocketAddr::new(main.local_addr()?.ip(), 0),
                engine.config.fragmentation,
                false,
                engine.config.socket_hook.as_ref(),
            )
            .await?;
            socket.adopt_blocklist(&main);
            sockets.push(socket);
        }
        let mut open = self.0.write();
        if open.is_empty() {
            *open = sockets.into();
        }
        Ok(open.clone())
    }

    /// Closes them; busy sessions open new ones.
    pub fn close(&self) {
        *self.0.write() = Arc::default();
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        let sockets = self.0.read().clone();
        sockets.iter().filter_map(|s| s.local_addr().ok()).collect()
    }
}

/// The lanes of one session that carry data now.
pub(crate) struct LiveLanes {
    to: SocketAddr,
    /// By lane number; `None` for one the remote does not confirm.
    sockets: Vec<Option<RawSocket>>,
}

impl LiveLanes {
    /// The lane of `flow`: 0 for the session's own flow, which also carries what belongs
    /// to a lane that is not open.  A flow keeps its place when other lanes come and go.
    pub fn lane_of(&self, flow: u64) -> usize {
        // Spreads flow numbers that differ only in a few bits.
        let mixed = flow.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        let lane = usize::try_from(mixed % (self.sockets.len() as u64 + 1)).unwrap_or(0);
        if self.socket(lane).is_some() { lane } else { 0 }
    }

    /// The socket of lane `lane`, from 1.
    pub fn socket(&self, lane: usize) -> Option<&RawSocket> {
        self.sockets.get(lane.checked_sub(1)?)?.as_ref()
    }

    pub fn count(&self) -> usize {
        self.sockets.iter().flatten().count()
    }
}

/// What a session knows about its own lanes.
#[derive(Default)]
pub(crate) struct PeerLanes(Mutex<State>);

#[derive(Default)]
struct State {
    /// Start of the current measurement and the bytes sent since.
    measuring: Option<(Instant, u64)>,
    busy_at: Option<Instant>,
    /// A task keeps the lanes of this session.
    kept: bool,
    ask_again_at: Option<Instant>,
    /// Names the current openings: a confirmation of earlier ones (another path) is void.
    token: u64,
    confirmed: [Option<Instant>; MAX_LANES],
    live: Option<Arc<LiveLanes>>,
}

impl PeerLanes {
    /// The lanes data to `to` may take.
    pub fn live(&self, to: SocketAddr) -> Option<Arc<LiveLanes>> {
        self.0.lock().live.clone().filter(|live| live.to == to)
    }

    pub fn count(&self) -> usize {
        self.0.lock().live.as_ref().map_or(0, |live| live.count())
    }

    /// `bytes` were sent; `true` when the session just became worth spreading and nobody
    /// keeps its lanes yet: the caller must start [`keep`].
    fn sent(&self, bytes: usize) -> bool {
        let now = Instant::now();
        let mut state = self.0.lock();
        let (since, total) = state.measuring.unwrap_or((now, 0));
        let total = total + bytes as u64;
        let elapsed = now - since;
        if elapsed < MEASURE {
            state.measuring = Some((since, total));
            return false;
        }
        state.measuring = Some((now, 0));
        if u128::from(total) * 1_000 < BUSY_BYTES_PER_SEC * elapsed.as_millis() {
            return false;
        }
        state.busy_at = Some(now);
        if state.kept || state.ask_again_at.is_some_and(|at| now < at) {
            return false;
        }
        state.kept = true;
        true
    }

    /// The remote confirmed `lane` of the openings named `token`.
    pub fn confirmed(&self, token: u64, lane: u8) {
        let mut state = self.0.lock();
        if state.kept
            && state.token == token
            && let Some(at) = state.confirmed.get_mut(usize::from(lane))
        {
            *at = Some(Instant::now());
        }
    }

    /// The path changed or the sockets did: nothing confirmed holds any more.
    fn restart(&self, token: u64) {
        let mut state = self.0.lock();
        state.token = token;
        state.confirmed = [None; MAX_LANES];
        state.live = None;
    }

    /// Puts data on the lanes of `sockets` confirmed lately; how many there are.
    fn refresh(&self, to: SocketAddr, sockets: &[RawSocket]) -> usize {
        let mut state = self.0.lock();
        let live = LiveLanes {
            to,
            sockets: sockets
                .iter()
                .zip(state.confirmed)
                .map(|(socket, at)| {
                    at.is_some_and(|at| at.elapsed() < CONFIRMED_FOR)
                        .then(|| socket.clone())
                })
                .collect(),
        };
        let count = live.count();
        state.live = (count > 0).then(|| Arc::new(live));
        count
    }

    fn quiet(&self) -> bool {
        self.0
            .lock()
            .busy_at
            .is_none_or(|at| at.elapsed() >= QUIET_AFTER)
    }

    fn stop(&self, ask_again_at: Option<Instant>) {
        let mut state = self.0.lock();
        state.kept = false;
        state.live = None;
        state.ask_again_at = ask_again_at;
    }
}

/// `bytes` of datagrams were sent to `peer`: opens lanes for it once that is a lot.
pub(crate) fn sent(engine: &Arc<EngineInner>, peer: &Arc<PeerState>, bytes: usize) {
    let Some(config) = &engine.config.lanes else {
        return;
    };
    if peer.lanes.sent(bytes) {
        tokio::spawn(keep(Arc::downgrade(engine), peer.clone(), config.count));
    }
}

/// Opens the lanes of a busy session and keeps them open until it is quiet or gone.
async fn keep(engine: std::sync::Weak<EngineInner>, peer: Arc<PeerState>, count: usize) {
    let mut path: Option<(SocketAddr, Arc<[RawSocket]>)> = None;
    let mut token = 0;
    let mut last_confirmed = Instant::now();
    let ask_again_at = loop {
        let Some(engine) = engine.upgrade().filter(|e| e.is_current(&peer)) else {
            break None;
        };
        if peer.lanes.quiet() {
            break None;
        }
        // Through a relay there is one flow, the relay's.
        let Some(to) = engine.direct_destination(&peer) else {
            break None;
        };
        let sockets = match engine.lane_sockets.open(&engine, count).await {
            Ok(sockets) => sockets,
            Err(error) => {
                tracing::debug!(target: "zudp::lanes", "no sockets for lanes: {error}");
                break Some(Instant::now() + ASK_AGAIN_AFTER);
            }
        };
        if path
            .as_ref()
            .is_none_or(|(at, of)| *at != to || !Arc::ptr_eq(of, &sockets))
        {
            let Ok(fresh) = crate::peer::random_u64() else {
                break None;
            };
            token = fresh;
            peer.lanes.restart(token);
            path = Some((to, sockets.clone()));
            last_confirmed = Instant::now();
        }
        if peer.lanes.refresh(to, &sockets) > 0 {
            last_confirmed = Instant::now();
        } else if last_confirmed.elapsed() >= GIVE_UP_AFTER {
            break Some(Instant::now() + ASK_AGAIN_AFTER);
        }
        for (lane, socket) in (0u8..).zip(sockets.iter()) {
            let open = Frame::LaneOpen { token, lane }.encode();
            if let Some(wire) = engine::seal(&engine, &peer, &open)
                && let Err(error) = socket.send_to(&wire, to).await
            {
                tracing::debug!(target: "zudp::lanes", lane, "lane not opened: {error}");
            }
        }
        // With every flow on a lane the session's own port would fall silent, and NATs and
        // the remote's idea of the path live on what it sends.
        if let Some(ping) = engine::ping_for(&engine, &peer) {
            engine.send_to_peer(&peer, ping, "ping").await;
        }
        drop(engine);
        tokio::time::sleep(OPEN_EVERY).await;
    };
    peer.lanes.stop(ask_again_at);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addr() -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], 9))
    }

    async fn socket() -> RawSocket {
        RawSocket::bind(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            crate::Fragmentation::Allowed,
            false,
            None,
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_flow_keeps_its_lane_when_another_closes() {
        let all = LiveLanes {
            to: addr(),
            sockets: vec![
                Some(socket().await),
                Some(socket().await),
                Some(socket().await),
            ],
        };
        let mut fewer = LiveLanes {
            to: addr(),
            sockets: all.sockets.clone(),
        };
        fewer.sockets[1] = None;
        let mut used = [0; 4];
        for flow in 0..400 {
            let (before, after) = (all.lane_of(flow), fewer.lane_of(flow));
            used[before] += 1;
            assert_eq!(after, if before == 2 { 0 } else { before });
        }
        assert!(used.iter().all(|flows| *flows > 60), "{used:?}");
    }

    #[test]
    fn only_a_busy_session_asks_for_lanes_and_only_once() {
        let lanes = PeerLanes::default();
        assert!(!lanes.sent(1_000_000_000), "nothing measured yet");
        std::thread::sleep(MEASURE + Duration::from_millis(10));
        assert!(lanes.sent(1));
        std::thread::sleep(MEASURE + Duration::from_millis(10));
        assert!(!lanes.sent(1_000_000_000), "lanes kept already");
        lanes.stop(None);
        std::thread::sleep(MEASURE + Duration::from_millis(10));
        assert!(!lanes.sent(1_000), "quiet");
    }

    #[test]
    fn a_confirmation_of_earlier_openings_is_void() {
        let lanes = PeerLanes::default();
        lanes.0.lock().kept = true;
        lanes.restart(7);
        lanes.confirmed(6, 0);
        lanes.confirmed(7, 200);
        assert!(lanes.0.lock().confirmed.iter().all(Option::is_none));
        lanes.confirmed(7, 0);
        assert!(lanes.0.lock().confirmed[0].is_some());
    }
}
