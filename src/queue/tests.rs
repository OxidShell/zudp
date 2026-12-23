//! The queue against a simulated link: one FIFO of limited size, in virtual time.

use super::*;

const STEP: Duration = Duration::from_micros(100);
const PACKET: usize = 1_250;

struct Link {
    /// Bytes per second.
    rate: f64,
    /// Longest queue, in seconds.
    room: f64,
    delay: Duration,
    /// Bytes per second of somebody else.
    others: f64,
}

struct Outcome {
    /// Megabits per second of the bulk flow that arrived.
    bulk: f64,
    /// Waits of the small flow in milliseconds, sorted; a lost one waits forever.
    small: Vec<f64>,
}

impl Outcome {
    fn small_at(&self, part: f64) -> f64 {
        self.small[(self.small.len() as f64 * part) as usize]
    }
}

/// `offered` bytes per second of bulk and a 1 000-byte packet every 10 ms for `time`; the
/// second half is reported.
fn run(link: &Link, offered: f64, time: Duration, managed: bool) -> Outcome {
    run_flows(link, offered, 1, time, managed)
}

/// [`run`] with the bulk spread evenly over `flows`.
fn run_flows(link: &Link, offered: f64, flows: u64, time: Duration, managed: bool) -> Outcome {
    let start = Instant::now();
    let micros = |at: Instant| u64::try_from((at - start).as_micros()).unwrap();
    let mut state = State::new(start);
    state.kept = true;
    // Full from the start: what was sent before anybody measured.
    let (mut now, mut backlog, mut received) = (start, link.room * link.rate, 0_u64);
    let (mut due_bulk, mut due_other) = (0.0, 0.0);
    let (mut next_small, mut next_turn, mut next_probe) = (start, start, start);
    // (when it is back, when it left, when it arrived, bytes received by then)
    let mut probes: VecDeque<(Instant, Instant, Instant, u64)> = VecDeque::new();
    let mut arrivals: VecDeque<(Instant, usize)> = VecDeque::new();
    let mut bulk_flow = 0;
    let (mut small_sent, mut random) = (0, 0x9E37_79B9_7F4A_7C15_u64);
    let mut out = Outcome {
        bulk: 0.0,
        small: Vec::new(),
    };
    while now - start < time {
        now += STEP;
        let counted = now - start > time / 2;
        backlog = (backlog - link.rate * STEP.as_secs_f64()).max(0.0);
        due_other += link.others * STEP.as_secs_f64();
        let mut leaving = Vec::new();
        due_bulk += offered * STEP.as_secs_f64();
        while due_bulk >= PACKET as f64 {
            due_bulk -= PACKET as f64;
            state.sent(now, PACKET);
            bulk_flow = (bulk_flow + 1) % flows;
            leaving.extend(state.offer(now, 3 + bulk_flow, BytesMut::zeroed(PACKET)));
        }
        if now >= next_small {
            next_small += Duration::from_millis(10);
            small_sent += usize::from(counted);
            let mut packet = BytesMut::zeroed(1_000);
            packet[..8].copy_from_slice(&micros(now).to_be_bytes());
            leaving.extend(state.offer(now, 2, packet));
        }
        if now >= next_turn {
            next_turn += TURN;
            leaving.extend(state.turn(now));
            while !state.turned() {
                leaving.extend(state.turn(now));
            }
        }
        // Whoever comes first finds room: at random, the same in every run.
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        let others_first = random % 2 == 0;
        let mut others = |backlog: &mut f64| {
            while due_other >= PACKET as f64 {
                due_other -= PACKET as f64;
                if *backlog + PACKET as f64 <= link.room * link.rate {
                    *backlog += PACKET as f64;
                }
            }
        };
        if others_first {
            others(&mut backlog);
        }
        for packet in leaving {
            if backlog + packet.len() as f64 > link.room * link.rate {
                continue;
            }
            backlog += packet.len() as f64;
            let arrives = now + link.delay + Duration::from_secs_f64(backlog / link.rate);
            arrivals.push_back((arrives, packet.len()));
            if packet.len() == 1_000 {
                let since = u64::from_be_bytes(packet[..8].try_into().unwrap());
                if start + Duration::from_micros(since) > start + time / 2 {
                    let waited = micros(arrives - link.delay) - since;
                    out.small.push(waited as f64 / 1e3);
                }
            } else if counted {
                out.bulk += packet.len() as f64 * 8.0 / 1e6 / (time / 2).as_secs_f64();
            }
        }
        others(&mut backlog);
        while arrivals.front().is_some_and(|(at, _)| *at <= now) {
            received += arrivals.pop_front().unwrap().1 as u64;
        }
        if managed && now >= next_probe {
            next_probe = now + state.probe_every();
            let arrives = now + link.delay + Duration::from_secs_f64(backlog / link.rate);
            probes.push_back((arrives + link.delay, now, arrives, 0));
        }
        for probe in &mut probes {
            if probe.3 == 0 && probe.2 <= now {
                probe.3 = received.max(1);
            }
        }
        while probes.front().is_some_and(|(back, ..)| *back <= now) {
            let (_, left, arrived, received) = probes.pop_front().unwrap();
            let reply = Reply {
                arrived: micros(arrived),
                received,
                // The remote's clock is an hour behind.
                delay: micros(arrived).cast_signed() - micros(left).cast_signed() - 3_600_000_000,
            };
            state.replied(now, now - left, Some(link.delay * 2), reply);
        }
    }
    out.small
        .resize(small_sent.max(out.small.len()), f64::INFINITY);
    out.small.sort_by(f64::total_cmp);
    out
}

fn mbit(rate: f64) -> f64 {
    rate * 1e6 / 8.0
}

fn link(rate: f64) -> Link {
    Link {
        rate: mbit(rate),
        room: 0.1,
        delay: Duration::from_millis(10),
        others: 0.0,
    }
}

const TIME: Duration = Duration::from_secs(20);

#[test]
fn a_full_link_keeps_small_flows_fast_and_stays_used() {
    for rate in [5.0, 20.0, 200.0] {
        let link = link(rate);
        let before = run(&link, mbit(rate * 1.5), TIME, false);
        assert!(before.small_at(0.5) > 90.0, "{}", before.small_at(0.5));
        let after = run(&link, mbit(rate * 1.5), TIME, true);
        eprintln!(
            "{rate} Mbit/s: p50 {:.2} p99 {:.2} ms, bulk {:.1}",
            after.small_at(0.5),
            after.small_at(0.99),
            after.bulk
        );
        // One packet takes 2 ms at 5 Mbit/s.
        assert!(after.small_at(0.5) < 6.0, "{}", after.small_at(0.5));
        assert!(after.small_at(0.99) < 15.0, "{}", after.small_at(0.99));
        // The small flow takes 0.8 Mbit/s of it.
        assert!(after.bulk > (rate - 0.8) * 0.85, "{}", after.bulk);
    }
}

#[test]
fn a_link_that_was_already_full_is_emptied_soon() {
    let after = run(&link(20.0), mbit(60.0), Duration::from_secs(4), true);
    eprintln!("first seconds: p50 {:.2} ms", after.small_at(0.5));
    assert!(after.small_at(0.5) < 5.0, "{}", after.small_at(0.5));
}

#[test]
fn many_even_flows_do_not_slip_past_the_queue() {
    for rate in [20.0, 200.0] {
        let after = run_flows(&link(rate), mbit(rate * 1.2), 8, TIME, true);
        eprintln!(
            "8 flows, {rate} Mbit/s: p50 {:.2} p99 {:.2} ms, bulk {:.1}",
            after.small_at(0.5),
            after.small_at(0.99),
            after.bulk
        );
        assert!(after.small_at(0.5) < 5.0, "{}", after.small_at(0.5));
        assert!(after.bulk > (rate - 0.8) * 0.85, "{}", after.bulk);
    }
}

#[test]
fn a_long_path_is_managed_too() {
    let mut link = link(50.0);
    link.delay = Duration::from_millis(80);
    let after = run(&link, mbit(75.0), TIME, true);
    eprintln!(
        "160 ms: p50 {:.2} p99 {:.2} ms, bulk {:.1}",
        after.small_at(0.5),
        after.small_at(0.99),
        after.bulk
    );
    assert!(after.small_at(0.5) < 10.0, "{}", after.small_at(0.5));
    assert!(after.bulk > 40.0, "{}", after.bulk);
}

#[test]
fn traffic_from_elsewhere_that_leaves_room_is_given_its_part() {
    let mut link = link(200.0);
    link.others = mbit(100.0);
    let after = run(&link, mbit(150.0), TIME, true);
    eprintln!(
        "beside 100: p50 {:.2} p99 {:.2} ms, bulk {:.1}",
        after.small_at(0.5),
        after.small_at(0.99),
        after.bulk
    );
    assert!(after.small_at(0.5) < 8.0, "{}", after.small_at(0.5));
    assert!(after.bulk > 80.0, "{}", after.bulk);
}

#[test]
fn a_link_someone_else_fills_is_not_left_to_them() {
    let mut link = link(200.0);
    link.others = mbit(180.0);
    let before = run(&link, mbit(150.0), TIME, false);
    let after = run(&link, mbit(150.0), TIME, true);
    eprintln!("beside 180: bulk {:.1} -> {:.1}", before.bulk, after.bulk);
    assert!(after.bulk > before.bulk * 0.8, "{}", after.bulk);
}

#[test]
fn a_link_with_room_is_left_alone() {
    let after = run(&link(200.0), mbit(150.0), TIME, true);
    assert!(after.bulk > 149.0, "{}", after.bulk);
    assert!(after.small_at(0.99) < 1.0, "{}", after.small_at(0.99));
}

#[test]
fn waiting_flows_take_turns_and_keep_their_order() {
    let mut now = Instant::now();
    let mut state = State::new(now);
    state.pace = Pace::Steady {
        rate: 1_000_000.0,
        since: now,
    };
    let numbered = |flow: u8, n: u32| {
        let mut payload = BytesMut::zeroed(1_000);
        payload[0] = flow;
        payload[1..5].copy_from_slice(&n.to_be_bytes());
        payload
    };
    let mut left: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
    let mut note = |payload: BytesMut| {
        let n = u32::from_be_bytes(payload[1..5].try_into().unwrap());
        left[usize::from(payload[0])].push(n);
    };
    // The first flow sends four times as much.
    for n in 0..200 {
        now += Duration::from_millis(1);
        for k in 0..4 {
            state.offer(now, 0, numbered(0, n * 4 + k)).map(&mut note);
        }
        state.offer(now, 1, numbered(1, n)).map(&mut note);
        state.turn(now).into_iter().for_each(&mut note);
        state.turned();
    }
    for flow in &left {
        assert!(flow.is_sorted_by(|a, b| a < b), "{flow:?}");
    }
    let (greedy, modest) = (left[0].len(), left[1].len());
    assert!(modest > 80 && greedy < modest * 3 / 2, "{greedy} {modest}");
}
