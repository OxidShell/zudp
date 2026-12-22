//! A socket whose receiving half is gone while its senders live on keeps the runtime
//! free: what peers keep sending is dropped instead of retried in a busy loop.
#![cfg(target_os = "linux")]

mod common;

use std::{
    sync::mpsc,
    time::{Duration, Instant},
};

use common::lo;

/// Messages a peer sends after the receiver went.
const MESSAGES: usize = 3_000;
/// Ticks the runtime must run on time once the peer stopped sending.
const TICKS: u32 = 50;
const TICK: Duration = Duration::from_millis(10);

/// Runs on a runtime of its own so a spinning engine shows up as a missed deadline here
/// rather than as a test that never ends.
async fn send_to_a_dropped_receiver() -> Outcome {
    let server = lo()
        .port(0)
        .rate_limit(0.0)
        .listen::<Vec<u8>>()
        .await
        .unwrap();
    let server_addr = server.local_addr().unwrap();
    let client = lo()
        .port(0)
        .rate_limit(0.0)
        .connect::<Vec<u8>>(server_addr)
        .await
        .unwrap();
    client.send(vec![0]).await.unwrap();
    // The receiving half goes; a sender keeps the socket and its engine alive.
    let sender = server.sender();
    drop(server);

    // More than the receive window holds: only acknowledged frames let the peer go on.
    let mut sent = 0;
    let sending = async {
        while sent < MESSAGES && client.send(vec![1; 1_000]).await.is_ok() {
            sent += 1;
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(5), sending).await;

    // Nothing arrives any more: the engine should be idle.
    let started = Instant::now();
    let cpu_before = thread_cpu();
    for _ in 0..TICKS {
        tokio::time::sleep(TICK).await;
    }
    let cpu = thread_cpu().saturating_sub(cpu_before);
    let elapsed = started.elapsed();
    drop((client, sender));
    Outcome { elapsed, cpu, sent }
}

struct Outcome {
    elapsed: Duration,
    /// CPU time of the runtime's thread while it ticked.
    cpu: Duration,
    sent: usize,
}

/// CPU time the calling thread has used, from `/proc/thread-self/stat` (user plus
/// system, in clock ticks of 10 ms).
fn thread_cpu() -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
    // Fields after the command name, which is in parentheses and may hold spaces.
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    let fields: Vec<&str> = rest.split(' ').collect();
    // utime and stime are fields 14 and 15 of the whole line, 12 and 13 here.
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    Duration::from_millis(ticks * 10)
}

#[test]
fn a_dropped_receiver_does_not_spin_the_engine() {
    let (done_tx, done_rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("dropped-receiver".into())
        .spawn(move || {
            // One thread runs every task, so its CPU time is the engine's too.
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let outcome = runtime.block_on(send_to_a_dropped_receiver());
            // Dropping a runtime whose tasks spin would hang as well: leak it.
            std::mem::forget(runtime);
            let _ = done_tx.send(outcome);
        })
        .unwrap();
    let Outcome { elapsed, cpu, sent } = done_rx
        .recv_timeout(Duration::from_secs(20))
        .expect("the runtime froze after the receiver was dropped");
    assert!(
        elapsed < TICK * TICKS * 4,
        "timers ran late after the receiver was dropped: {elapsed:?} for {TICKS} ticks of {TICK:?}"
    );
    assert!(
        cpu < elapsed / 2,
        "the engine spun after the receiver was dropped: {cpu:?} of CPU in {elapsed:?}"
    );
    // Dropped frames are still acknowledged, so the peer is not held by its window.
    assert!(
        sent == MESSAGES,
        "the peer stopped sending to a socket without a receiver after {sent} messages"
    );
}
