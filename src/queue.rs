//! Fair queueing: the queue of a full link kept on this side of it, one per flow.
//!
//! A link slower than its senders grows a queue in some router, and every packet waits in
//! it.  While a session is busy it is measured how long datagrams take to arrive and how
//! many do ([`Frame::QueueProbe`], answered by [`Frame::QueueReply`]).  Once they arrive
//! later than they could, the session leaves slightly slower than the link takes it, so the
//! router's queue empties and what has to wait waits here, where flows take turns.  A flow
//! below its share of the link never waits.
//!
//! Slowing down empties the queue only when this session filled it.  When it does not,
//! somebody else is filling the link and would just take what is given up: the session goes
//! back to sending as it comes, and tries again later.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::{
    engine::{self, EngineInner},
    frame::Frame,
    peer::PeerState,
};

/// Sending rate from which a session is measured, in bytes per second.
const BUSY: f64 = 125_000.0;
/// Period the sending rate is measured over.
const MEASURE: Duration = Duration::from_millis(100);
/// A session below [`BUSY`] this long is left alone again.
const QUIET_AFTER: Duration = Duration::from_secs(2);
/// Interval between probes while nothing waits anywhere, and once something does.
const PROBE_CALM: Duration = Duration::from_millis(100);
const PROBE_FULL: Duration = Duration::from_millis(20);
/// Delay on the way that counts as a queue: more than the jitter of most radios.
const FULL: Duration = Duration::from_millis(5);
/// Delay below which the queue counts as empty.
const EMPTY: Duration = Duration::from_millis(1);
/// How long the shortest delay is remembered, in two halves.
const BASE_FOR: Duration = Duration::from_secs(30);
/// While draining, a shortest delay that fell this much lately was not the shortest yet.
const FALLING: i64 = 500;
const SETTLED: Duration = Duration::from_millis(80);
/// How often a link that was perhaps full since before the first probe is emptied to see.
const LOOK_AGAIN: Duration = Duration::from_secs(30);
/// Part of what the session got from a full link that it keeps when it empties the queue;
/// with less, the queue is someone else's.
const KEPT: f64 = 0.6;
/// Seconds without a queue after which the link is this session's to manage.
const PROVEN: f64 = 5.0;
/// Slowdowns in a row that may fail to shrink the queue before it counts as someone else's.
const FAILED_BRAKES: u32 = 4;
/// The same when no delay ever told of a queue.
const BLIND_BRAKES: u32 = 2;
/// Pause before trying again after that, doubling up to the longest.
const YIELD_MIN: Duration = Duration::from_secs(2);
const YIELD_MAX: Duration = Duration::from_secs(30);
/// A remote that answers no probe for this long does not know them.
const UNANSWERED: Duration = Duration::from_secs(2);
const ASK_AGAIN_AFTER: Duration = Duration::from_secs(60);
/// How often waiting datagrams leave.
const TURN: Duration = Duration::from_millis(1);
/// What one flow sends per turn, and may send at once when it was quiet.
const QUANTUM: f64 = 3_000.0;
/// `CoDel`: a flow whose datagrams wait longer than this for a whole interval loses some,
/// ever more often, until its sender slows down.
const WAIT_TARGET: Duration = Duration::from_millis(10);
const WAIT_INTERVAL: Duration = Duration::from_millis(100);
/// Longest wait of any datagram; a sender that never slows down loses the rest.
const WAIT_MAX: Duration = Duration::from_millis(100);
/// Bytes one session may hold.
const MAX_HELD: usize = 4 << 20;
/// Flows remembered at once; more share the last ones' turns.
const MAX_FLOWS: usize = 1_024;

/// One flow's datagrams that wait for their turn.
struct Flow {
    waiting: VecDeque<(Instant, BytesMut)>,
    /// Bytes it may send without waiting.
    allowance: f64,
    refilled: Instant,
    deficit: f64,
    /// Its last datagrams left in the current turn and may still be on their way to the
    /// socket: what follows must not overtake them.
    leaving: bool,
    late_since: Option<Instant>,
    drops: u32,
    next_drop: Instant,
}

impl Flow {
    fn new(now: Instant) -> Self {
        Self {
            waiting: VecDeque::new(),
            allowance: QUANTUM,
            refilled: now,
            deficit: 0.0,
            leaving: false,
            late_since: None,
            drops: 0,
            next_drop: now,
        }
    }

    /// Whether the datagram that waited since `since` is to be lost instead of sent.
    fn drops(&mut self, now: Instant, since: Instant) -> bool {
        let waited = now.saturating_duration_since(since);
        if waited > WAIT_MAX {
            return true;
        }
        if waited < WAIT_TARGET || self.waiting.is_empty() {
            self.late_since = None;
            self.drops = 0;
            return false;
        }
        let late = *self.late_since.get_or_insert(now);
        if now.saturating_duration_since(late) < WAIT_INTERVAL
            || (self.drops > 0 && now < self.next_drop)
        {
            return false;
        }
        self.drops += 1;
        self.next_drop = now + WAIT_INTERVAL.div_f64(f64::from(self.drops).sqrt());
        true
    }
}

/// What a probe told, on its return.
#[derive(Clone, Copy)]
struct Reply {
    arrived: u64,
    received: u64,
    /// Arrival minus departure, by two clocks: only differences mean something.
    delay: i64,
}

/// How the session leaves.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Pace {
    /// As it comes.
    Free,
    /// Below what the link takes, to empty its queue.
    Draining {
        rate: f64,
        /// What the link took while it had a queue.
        link: f64,
        /// Queue when the rate was last lowered.
        queued: Duration,
        failed: u32,
        /// No delay ever told of a queue: this finds out whether there is one.
        blind: bool,
    },
    /// About what the link takes, a little faster as time passes without a queue.
    Steady { rate: f64, since: Instant },
}

impl Pace {
    /// Slower than `link`, what the link takes now: empties a tenth of a second of queue in
    /// half a second, or in a second when it is short.
    fn lower(link: f64, queued: Duration, failed: u32, deep: bool) -> Self {
        Self::Draining {
            rate: (link * if deep { 0.8 } else { 0.92 }).max(BUSY / 2.0),
            link,
            queued,
            failed,
            blind: false,
        }
    }

    fn set_blind(&mut self, on: bool) {
        if let Self::Draining { blind, .. } = self {
            *blind = on;
        }
    }
}

pub(crate) struct State {
    pace: Pace,
    flows: HashMap<u64, Flow>,
    /// Flows with datagrams waiting, in turn.
    turns: VecDeque<u64>,
    held: usize,
    /// Flows that sent something lately: the link is shared between them.
    active: usize,
    /// Bytes that may leave now; below zero when flows that need not wait took more.
    credit: f64,
    credited: Instant,
    replies: VecDeque<Reply>,
    /// Shortest delay of this half and of the one before.
    base: (i64, i64),
    base_since: Instant,
    /// The shortest delay when it last fell by more than [`FALLING`], and when.
    fell: (i64, Instant),
    looked: Option<Instant>,
    /// Bytes per second the session got from the full link before it slowed down.
    share: f64,
    changed: Instant,
    /// No slowing down before this: someone else fills the link.
    yield_until: Option<Instant>,
    yield_for: Duration,
    measuring: Option<(Instant, usize)>,
    busy_at: Option<Instant>,
    kept: bool,
    ask_again_at: Option<Instant>,
}

impl State {
    fn new(now: Instant) -> Self {
        Self {
            pace: Pace::Free,
            flows: HashMap::new(),
            turns: VecDeque::new(),
            held: 0,
            active: 0,
            credit: 0.0,
            credited: now,
            replies: VecDeque::new(),
            base: (i64::MAX, i64::MAX),
            base_since: now,
            fell: (i64::MAX, now),
            looked: None,
            share: 0.0,
            changed: now,
            yield_until: None,
            yield_for: YIELD_MIN,
            measuring: None,
            busy_at: None,
            kept: false,
            ask_again_at: None,
        }
    }

    fn rate(&self) -> Option<f64> {
        match self.pace {
            Pace::Free => None,
            Pace::Draining { rate, .. } | Pace::Steady { rate, .. } => Some(rate),
        }
    }

    fn holds(&self) -> bool {
        self.rate().is_some() || !self.turns.is_empty()
    }

    /// `payload` of `flow` is to be sent: given back when it may leave at once, kept when
    /// it has to wait.
    #[allow(clippy::cast_precision_loss)] // sizes of datagrams
    fn offer(&mut self, now: Instant, flow: u64, payload: BytesMut) -> Option<BytesMut> {
        if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&flow) {
            self.flows.retain(|_, flow| {
                !flow.waiting.is_empty()
                    || now.saturating_duration_since(flow.refilled) < WAIT_INTERVAL
            });
        }
        let key = if self.flows.len() >= MAX_FLOWS && !self.flows.contains_key(&flow) {
            flow % MAX_FLOWS as u64
        } else {
            flow
        };
        let rate = self.rate();
        let share = rate.map(|rate| rate / self.active.max(1) as f64);
        let len = payload.len() as f64;
        let flow = self.flows.entry(key).or_insert_with(|| Flow::new(now));
        if flow.waiting.is_empty() && !flow.leaving {
            let Some(share) = share else {
                return Some(payload);
            };
            let idle = now.saturating_duration_since(flow.refilled).as_secs_f64();
            flow.refilled = now;
            flow.allowance = (flow.allowance + share * idle).min(QUANTUM);
            if flow.allowance >= len {
                flow.allowance -= len;
                self.credit -= len;
                return Some(payload);
            }
        }
        if self.held + payload.len() > MAX_HELD {
            return None;
        }
        self.held += payload.len();
        if flow.waiting.is_empty() {
            flow.deficit = 0.0;
            self.turns.push_back(key);
        }
        flow.waiting.push_back((now, payload));
        None
    }

    /// The datagrams that leave in this turn, in order.
    #[allow(clippy::cast_precision_loss)] // sizes of datagrams
    fn turn(&mut self, now: Instant) -> Vec<BytesMut> {
        self.active = self
            .flows
            .values()
            .filter(|flow| {
                !flow.waiting.is_empty()
                    || now.saturating_duration_since(flow.refilled) < WAIT_INTERVAL
            })
            .count();
        let since = now.saturating_duration_since(self.credited).as_secs_f64();
        self.credited = now;
        let free = match self.rate() {
            // Two milliseconds' worth at most: a burst is a queue too.
            Some(rate) => {
                self.credit = (self.credit + rate * since).min((rate * 0.002).max(QUANTUM));
                false
            }
            None => {
                self.credit = 0.0;
                true
            }
        };
        let mut out = Vec::new();
        while (free || self.credit > 0.0)
            && let Some(key) = self.turns.pop_front()
        {
            let Some(flow) = self.flows.get_mut(&key) else {
                continue;
            };
            flow.deficit += QUANTUM;
            while (free || self.credit > 0.0)
                && let Some((_, next)) = flow.waiting.front()
                && flow.deficit >= next.len() as f64
                && let Some((at, payload)) = flow.waiting.pop_front()
            {
                self.held -= payload.len();
                if !free && flow.drops(now, at) {
                    continue;
                }
                flow.deficit -= payload.len() as f64;
                flow.leaving = true;
                self.credit -= payload.len() as f64;
                out.push(payload);
            }
            if !flow.waiting.is_empty() {
                if flow.deficit >= QUANTUM {
                    // Interrupted before it used its turn.
                    flow.deficit -= QUANTUM;
                    self.turns.push_front(key);
                } else {
                    self.turns.push_back(key);
                }
            }
        }
        out
    }

    /// The datagrams of the last turn are on the wire: later ones may follow directly.
    /// `false` when more are to leave at once.
    fn turned(&mut self) -> bool {
        for flow in self.flows.values_mut() {
            flow.leaving = false;
        }
        self.rate().is_some() || self.turns.is_empty()
    }

    /// Bytes per second that arrived lately.
    #[allow(clippy::cast_precision_loss)] // far below 2^52
    fn arriving(&self) -> Option<f64> {
        let (first, last) = (self.replies.front()?, self.replies.back()?);
        let time = last.arrived.checked_sub(first.arrived)? as f64 / 1e6;
        (time > 0.01).then(|| last.received.saturating_sub(first.received) as f64 / time)
    }

    /// A probe that left `rtt` ago arrived with `delay` when the remote had `received`
    /// bytes of this session.  `idle` is the shortest round trip ever seen on this path.
    fn replied(&mut self, now: Instant, rtt: Duration, idle: Option<Duration>, reply: Reply) {
        if self
            .replies
            .back()
            .is_some_and(|last| last.arrived >= reply.arrived)
        {
            return;
        }
        if now.saturating_duration_since(self.base_since) > BASE_FOR / 2 {
            self.base = (i64::MAX, self.base.0);
            self.base_since = now;
        }
        self.base.0 = self.base.0.min(reply.delay);
        if self.base.0 < self.fell.0.saturating_sub(FALLING) {
            self.fell = (self.base.0, now);
        }
        self.replies.push_back(reply);
        // The rate over about a tenth of a second, whatever the interval between probes.
        while self.replies.len() > 3
            && self
                .replies
                .get(1)
                .is_some_and(|second| reply.arrived - second.arrived > 80_000)
        {
            self.replies.pop_front();
        }
        // Left before the last change: says nothing about it.
        if now.checked_sub(rtt).is_none_or(|left| left < self.changed) {
            return;
        }
        // The shorter of the last two: one late datagram is no queue.
        let base = self.base.0.min(self.base.1);
        let queued = self
            .replies
            .iter()
            .rev()
            .take(2)
            .map(|reply| reply.delay - base)
            .min()
            .and_then(|micros| u64::try_from(micros).ok())
            .map_or(Duration::ZERO, Duration::from_micros);
        self.adjust(now, rtt, idle, queued);
    }

    fn adjust(&mut self, now: Instant, rtt: Duration, idle: Option<Duration>, queued: Duration) {
        let Some(arriving) = self.arriving() else {
            return;
        };
        let deep = queued > FULL * 3;
        // The link may have been full since before the first probe: then every delay looks
        // like the shortest, and only the round trip tells.
        let unseen = idle.is_none_or(|idle| rtt > idle + FULL)
            && self
                .looked
                .is_none_or(|at| now.saturating_duration_since(at) > LOOK_AGAIN);
        let before = self.pace;
        match self.pace {
            // What arrives counts only once it was measured for long enough.
            Pace::Free if self.replies.len() < 3 => {}
            Pace::Free => {
                if (queued > FULL || unseen) && self.yield_until.is_none_or(|until| now >= until) {
                    self.looked = Some(now);
                    self.share = arriving;
                    self.pace = Pace::lower(arriving, queued, 0, deep || unseen);
                    self.pace.set_blind(queued <= FULL);
                }
            }
            Pace::Draining {
                rate,
                link,
                queued: then,
                failed,
                blind,
            } => {
                let falling = now.saturating_duration_since(self.fell.1) < SETTLED;
                if queued < EMPTY && !falling && !blind {
                    self.pace = Pace::Steady {
                        rate: link * 0.97,
                        since: now,
                    };
                } else if now.saturating_duration_since(self.changed)
                    > (rtt * 2).max(PROBE_FULL * 4)
                {
                    if falling || self.fell.1 > self.changed || queued < then.mul_f64(0.9) {
                        // It works: go on, and look again in a while.
                        self.pace = Pace::Draining {
                            rate,
                            link,
                            queued,
                            failed: 0,
                            blind: false,
                        };
                        self.changed = now;
                    } else if blind && failed + 1 >= BLIND_BRAKES {
                        // No shorter delay to be had: empty already, or not up to us.
                        self.pace = Pace::Free;
                    } else if failed + 1 >= FAILED_BRAKES {
                        self.give_way(now);
                    } else {
                        self.pace = Pace::lower(arriving, queued, failed + 1, deep || blind);
                        self.pace.set_blind(blind);
                    }
                }
            }
            Pace::Steady { rate, since } => {
                let calm = now.saturating_duration_since(since).as_secs_f64();
                if calm > PROVEN {
                    self.yield_for = YIELD_MIN;
                    self.share = self.share.max(rate);
                }
                if !self.turns.is_empty() && arriving < rate * KEPT {
                    // Lost on the way, though this session left room: others took it.
                    self.give_way(now);
                } else if queued > FULL {
                    // A short measurement that came out low is no reason to brake harder.
                    let link = if deep {
                        arriving
                    } else {
                        arriving.max(rate * 0.9)
                    };
                    self.pace = Pace::lower(link, queued, 0, deep);
                } else if self.turns.is_empty() && arriving < rate * 0.75 && calm > 2.0 {
                    // The link is not what limits the session any more.
                    self.pace = Pace::Free;
                } else if queued < FULL / 2 {
                    // Slowly near the rate that was right a moment ago, faster later on.
                    let faster = 1.0 + (0.001 * (1.0 + calm).powi(2)).min(0.03);
                    // Not further than what is really sent, or the first burst fills it.
                    let rate = (rate * faster).min((arriving * 1.5).max(rate));
                    self.pace = Pace::Steady { rate, since };
                    return;
                }
            }
        }
        // Emptying the queue cost too much of what the session had: others took it.
        if let Pace::Draining { link, .. } = self.pace
            && link < self.share * KEPT
        {
            self.give_way(now);
        }
        if self.pace != before {
            self.changed = now;
            tracing::debug!(
                target: "zudp::queue",
                ?queued,
                ?rtt,
                arriving,
                share = self.share,
                held = self.held,
                pace = ?self.pace,
                "pace changed",
            );
        }
    }

    /// Someone else fills the link: send as it comes for a while.
    fn give_way(&mut self, now: Instant) {
        self.pace = Pace::Free;
        self.yield_until = Some(now + self.yield_for);
        self.yield_for = (self.yield_for * 2).min(YIELD_MAX);
    }

    /// `bytes` were handed over; `true` when somebody has to start measuring.
    #[allow(clippy::cast_precision_loss)] // bytes of a tenth of a second
    fn sent(&mut self, now: Instant, bytes: usize) -> bool {
        let (since, total) = self.measuring.unwrap_or((now, 0));
        let (total, time) = (total + bytes, now.saturating_duration_since(since));
        if time < MEASURE {
            self.measuring = Some((since, total));
            return false;
        }
        self.measuring = Some((now, 0));
        if (total as f64) < BUSY * time.as_secs_f64() {
            return false;
        }
        self.busy_at = Some(now);
        if self.kept || self.ask_again_at.is_some_and(|at| now < at) {
            return false;
        }
        self.kept = true;
        true
    }

    fn probe_every(&self) -> Duration {
        match self.pace {
            Pace::Free => PROBE_CALM,
            Pace::Draining { .. } | Pace::Steady { .. } => PROBE_FULL,
        }
    }

    fn quiet(&self, now: Instant) -> bool {
        self.turns.is_empty()
            && self
                .busy_at
                .is_none_or(|at| now.saturating_duration_since(at) > QUIET_AFTER)
    }
}

/// The queues of one session.
pub(crate) struct PeerQueue {
    /// Datagrams have to ask before they leave.
    holds: AtomicBool,
    /// Shortest round trip seen on this path in microseconds, with or without traffic.
    idle: AtomicU64,
    /// Datagrams start to wait: somebody has to let them leave.
    waits: Notify,
    state: Mutex<State>,
}

impl Default for PeerQueue {
    fn default() -> Self {
        Self {
            holds: AtomicBool::new(false),
            idle: AtomicU64::new(u64::MAX),
            waits: Notify::new(),
            state: Mutex::new(State::new(Instant::now())),
        }
    }
}

impl PeerQueue {
    pub fn holds(&self) -> bool {
        self.holds.load(Ordering::Acquire)
    }

    /// See [`State::offer`].
    pub fn offer(&self, flow: u64, payload: BytesMut) -> Option<BytesMut> {
        self.state.lock().offer(Instant::now(), flow, payload)
    }

    /// A round trip of this path.
    pub fn on_rtt(&self, micros: u64) {
        self.idle.fetch_min(micros, Ordering::Relaxed);
    }

    /// The remote answered a probe that left at `sent`.
    pub fn replied(&self, sent: u64, arrived: u64, received: u64) {
        let Some(rtt) = crate::peer::micros_now().checked_sub(sent) else {
            return;
        };
        self.on_rtt(rtt);
        let idle = Some(Duration::from_micros(self.idle.load(Ordering::Relaxed)));
        let mut state = self.state.lock();
        if state.kept {
            let reply = Reply {
                arrived,
                received,
                delay: arrived.wrapping_sub(sent).cast_signed(),
            };
            state.replied(Instant::now(), Duration::from_micros(rtt), idle, reply);
            if !self.holds.swap(state.holds(), Ordering::AcqRel) && state.holds() {
                self.waits.notify_one();
            }
        }
    }
}

/// `bytes` of datagrams were handed over for `peer`: starts measuring once that is a lot.
pub(crate) fn sent(engine: &Arc<EngineInner>, peer: &Arc<PeerState>, bytes: usize) {
    if engine.config.fair_queue.is_some() && peer.queue.state.lock().sent(Instant::now(), bytes) {
        tokio::spawn(keep(Arc::downgrade(engine), peer.clone()));
    }
}

/// Measures a busy session and lets its waiting datagrams leave, until it is quiet or gone.
async fn keep(engine: Weak<EngineInner>, peer: Arc<PeerState>) {
    let started = Instant::now();
    let mut probed: Option<Instant> = None;
    let mut path = None;
    loop {
        let Some(engine) = engine.upgrade().filter(|e| e.is_current(&peer)) else {
            return;
        };
        let now = Instant::now();
        let to = engine.direct_destination(&peer);
        let (leaving, probe, wait) = {
            let mut state = peer.queue.state.lock();
            if path.is_some_and(|path| path != to) {
                // Another path: what was measured belongs to the old one.
                let fresh = State::new(now);
                state.pace = fresh.pace;
                state.replies.clear();
                state.base = fresh.base;
                state.yield_until = None;
                state.fell = fresh.fell;
                state.looked = None;
                peer.queue.idle.store(u64::MAX, Ordering::Relaxed);
            }
            path = Some(to);
            let unanswered =
                state.replies.is_empty() && now.saturating_duration_since(started) > UNANSWERED;
            let done = unanswered || state.quiet(now);
            if done {
                state.pace = Pace::Free;
                state.ask_again_at = unanswered.then(|| now + ASK_AGAIN_AFTER);
            }
            let leaving = state.turn(now);
            peer.queue.holds.store(state.holds(), Ordering::Release);
            let probe = !done && probed.is_none_or(|at| now - at >= state.probe_every());
            let wait = if state.holds() { TURN } else { PROBE_FULL };
            (leaving, probe, (!done).then_some(wait))
        };
        if !leaving.is_empty() {
            crate::send_queued(&engine, &peer, leaving).await;
            loop {
                let leaving = {
                    let mut state = peer.queue.state.lock();
                    let turned = state.turned();
                    peer.queue.holds.store(state.holds(), Ordering::Release);
                    if turned {
                        break;
                    }
                    state.turn(Instant::now())
                };
                crate::send_queued(&engine, &peer, leaving).await;
            }
        }
        let Some(wait) = wait else {
            let mut state = peer.queue.state.lock();
            if state.turns.is_empty() {
                *state = State {
                    ask_again_at: state.ask_again_at,
                    ..State::new(now)
                };
                return;
            }
            continue;
        };
        if probe {
            probed = Some(now);
            let frame = Frame::QueueProbe {
                sent: crate::peer::micros_now(),
            };
            if let Some(wire) = engine::seal(&engine, &peer, &frame.encode()) {
                engine.send_to_peer(&peer, wire, "queue probe").await;
            }
        }
        drop(engine);
        let _ = tokio::time::timeout(wait, peer.queue.waits.notified()).await;
    }
}

#[cfg(test)]
mod tests;
