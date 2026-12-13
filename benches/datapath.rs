//! The secure datagram path: sealing and opening one datagram, and moving batches of
//! tunnel-sized datagrams through a pair of sockets on loopback.
//!
//! `cargo bench --features bench-internals --bench datapath`

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use zudp::{Cipher, Keypair, RawBytes, Zudp, bench_support::Session};

/// A full-size IP packet inside a 1380-byte tunnel.
const PACKET: usize = 1380;

fn ciphers() -> Vec<(&'static str, Cipher)> {
    let mut all = vec![("chacha20poly1305", Cipher::ChaCha20Poly1305)];
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    let hardware_aes = std::is_x86_feature_detected!("aes");
    #[cfg(target_arch = "aarch64")]
    let hardware_aes = std::arch::is_aarch64_feature_detected!("aes");
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    let hardware_aes = false;
    if hardware_aes {
        all.push(("aes256gcm", Cipher::Aes256Gcm));
    }
    all
}

fn bench_seal_open(c: &mut Criterion) {
    let mut g = c.benchmark_group("datagram");
    for (name, cipher) in ciphers() {
        for size in [64, PACKET] {
            let session = Session::new(cipher);
            let payload = vec![0xA5u8; size];
            g.throughput(Throughput::Bytes(size as u64));
            g.bench_function(format!("seal_{name}_{size}B"), |b| {
                b.iter(|| session.seal_datagram(std::hint::black_box(&payload)));
            });
            g.bench_function(format!("open_{name}_{size}B"), |b| {
                b.iter_batched(
                    || session.seal_datagram(&payload),
                    |wire| session.open_datagram(wire).expect("authentic"),
                    BatchSize::SmallInput,
                );
            });
        }
    }
    g.finish();
}

/// One batch of 64 tunnel packets sent with `send_unreliable_many` and drained with
/// `recv_many`, over a secure session on loopback.
fn bench_loopback_batches(c: &mut Criterion) {
    const BATCH: usize = 64;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let mut g = c.benchmark_group("secure_loopback");
    for (name, aes) in [("chacha20poly1305", false), ("negotiated", true)] {
        let (client, mut server) = rt.block_on(async {
            let server: zudp::ZudpSocket<RawBytes> = Zudp::default()
                .bind_ip([127, 0, 0, 1].into())
                .security(Keypair::generate())
                .aes_gcm(aes)
                .listen()
                .await
                .unwrap();
            let client = Zudp::default()
                .bind_ip([127, 0, 0, 1].into())
                .security(Keypair::generate())
                .aes_gcm(aes)
                .connect::<RawBytes>(server.local_addr().unwrap())
                .await
                .unwrap();
            (client, server)
        });
        let packets: Vec<RawBytes> = (0..BATCH)
            .map(|_| RawBytes(bytes::Bytes::from(vec![0x5Au8; PACKET])))
            .collect();
        let mut received = Vec::with_capacity(BATCH);
        g.throughput(Throughput::Bytes((BATCH * PACKET) as u64));
        g.bench_function(format!("batch_64x{PACKET}B_{name}"), |b| {
            b.iter(|| {
                rt.block_on(async {
                    client
                        .send_unreliable_many(packets.iter().cloned())
                        .await
                        .unwrap();
                    let mut got = 0;
                    // Loopback may drop under pressure; a short wait bounds the iteration.
                    while got < BATCH {
                        received.clear();
                        match tokio::time::timeout(
                            std::time::Duration::from_millis(50),
                            server.recv_many(&mut received, BATCH),
                        )
                        .await
                        {
                            Ok(Ok(n)) => got += n,
                            _ => break,
                        }
                    }
                });
            });
        });
    }
    g.finish();
}

criterion_group!(benches, bench_seal_open, bench_loopback_batches);
criterion_main!(benches);
