//! How much a session with lanes carries over a network that limits each UDP flow:
//!
//! ```text
//! lanes recv <bind ip>
//! lanes send <bind ip> <receiver ip> <lanes> <seconds> [flows] [Mbit/s]
//! ```
//!
//! `flows` (default 64) are the application's own; the rate offered is unlimited unless
//! given.  The receiver prints what arrived.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use bytes::Bytes;
use zudp::{Keypair, RawBytes, Zudp, ZudpSocket};

const PORT: u16 = 7979;
const LEN: usize = 1_300;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let arg = |i: usize| {
        args.get(i)
            .map(String::as_str)
            .ok_or_else(|| anyhow::anyhow!("see the head of examples/lanes.rs"))
    };
    let bind: IpAddr = arg(2)?.parse()?;
    let zudp = Zudp::default().bind_ip(bind).security(Keypair::generate());
    if arg(1)? == "recv" {
        let mut socket: ZudpSocket<RawBytes> = zudp.port(PORT).listen().await?;
        let mut packets = Vec::new();
        let (mut since, mut bytes) = (Instant::now(), 0);
        loop {
            packets.clear();
            socket.recv_many(&mut packets, 1_024).await?;
            bytes += packets.iter().map(|p| p.msg.0.len()).sum::<usize>();
            let elapsed = since.elapsed();
            if elapsed >= Duration::from_secs(1) {
                #[expect(clippy::cast_precision_loss, reason = "a printed rate")]
                let mbps = bytes as f64 * 8.0 / 1e6 / elapsed.as_secs_f64();
                println!("{mbps:.0} Mbit/s");
                (since, bytes) = (Instant::now(), 0);
            }
        }
    }
    let to = SocketAddr::new(arg(3)?.parse()?, PORT);
    let flows: usize = args.get(6).map_or(Ok(64), |flows| flows.parse())?;
    let socket: ZudpSocket<RawBytes> = zudp
        .port(0)
        .lanes(arg(4)?.parse()?, |payload| u64::from(payload[0]))
        .listen()
        .await?;
    socket.connect(to).await?;
    let round: Vec<RawBytes> = (0u8..64)
        .map(|n| {
            let mut payload = vec![0; LEN];
            payload[0] = n % u8::try_from(flows.clamp(1, 64)).unwrap_or(64);
            RawBytes(Bytes::from(payload))
        })
        .collect();
    let mbps: u64 = args.get(7).map_or(Ok(0), |rate| rate.parse())?;
    let bits = u64::try_from(64 * LEN * 8)?;
    let mut pace = tokio::time::interval(Duration::from_nanos(
        (bits * 1_000).checked_div(mbps).unwrap_or(1).max(1),
    ));
    let end = Instant::now() + Duration::from_secs(arg(5)?.parse()?);
    while Instant::now() < end {
        if mbps > 0 {
            pace.tick().await;
        }
        socket.send_unreliable_many(round.clone(), to).await?;
    }
    eprintln!("lanes open at the end: {}", socket.peer_lanes(to));
    Ok(())
}
