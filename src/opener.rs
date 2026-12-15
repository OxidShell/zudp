//! Opening the `Secure` frames of one receive batch on several cores.
//!
//! The receive loop handles datagrams one at a time, in arrival order, and that order is
//! what streams, migrations and the replay window see.  Only the AEAD work, which needs
//! nothing but the session key, runs ahead of it: a large batch is split into chunks
//! opened at once on a small thread pool, and the loop then takes the opened frames in
//! their original order, checking each nonce against the replay window as it goes.  So
//! nothing is reordered, and a frame counts as received exactly as if it had been opened
//! inline.

use std::{net::SocketAddr, num::NonZeroUsize, sync::atomic::Ordering, time::Instant};

use bytes::BytesMut;

use crate::{
    Cipher,
    engine::{EngineInner, Received, Session},
    frame::{SECURE_TRAILER, secure_trailer},
};

/// Smallest batch considered for parallel opening.  Below it the receive loop opens each
/// frame inline as it handles it, so light traffic never waits for a hand-off.
const PARALLEL_MIN: usize = 16;

/// Least AEAD work, in nanoseconds, worth handing to one more thread.  Waking a pool
/// thread costs a few microseconds and it spins a while before sleeping again, so a
/// share below this costs more CPU than it saves.  A batch of 64 full-size AES-256-GCM
/// frames (about 13 µs) stays inline; the same in ChaCha20-Poly1305 (about 37 µs) is
/// shared by three threads.
const MIN_NS_PER_THREAD: u64 = 10_000;

/// Rough time to open a frame of `len` bytes with `cipher` on one current x86 core, from
/// the `datapath` benchmark (1380 B: AES-256-GCM 175–205 ns, ChaCha20-Poly1305 580 ns;
/// 64 B: 110 and 205 ns).
fn open_cost_ns(cipher: Cipher, len: usize) -> u64 {
    let len = u64::try_from(len).unwrap_or(u64::MAX);
    match cipher {
        Cipher::Aes256Gcm => 100 + len / 12,
        Cipher::ChaCha20Poly1305 => 170 + len * 3 / 10,
    }
}

/// A `Secure` frame that authenticated under the key of the batch's session in `slot`
/// (see [`BatchOpener::session`]), opened ahead of the receive loop.  Its nonce is not
/// yet checked against the replay window.
pub(crate) struct Opened {
    pub slot: usize,
    pub index: u32,
    pub nonce: u64,
    pub plain: BytesMut,
}

/// Opens the `Secure` frames of large receive batches on up to `threads` threads: the
/// calling one and a pool of `threads - 1` named `zudp-open-N`.
pub(crate) struct BatchOpener {
    /// `None` with one thread, or when the pool could not be started.
    pool: Option<rayon::ThreadPool>,
    threads: usize,
    /// The sessions the current batch's frames name, looked up once per batch on the
    /// receive loop's thread: the pool threads only read them, so no reference count or
    /// session table entry is touched from another core per frame.
    sessions: Vec<(u32, Session)>,
}

impl BatchOpener {
    pub(crate) fn new(threads: NonZeroUsize) -> Self {
        let threads = threads.get();
        if threads == 1 {
            return Self {
                pool: None,
                threads,
                sessions: Vec::new(),
            };
        }
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads - 1)
            .thread_name(|i| format!("zudp-open-{i}"))
            .build();
        match pool {
            Ok(pool) => Self {
                pool: Some(pool),
                threads,
                sessions: Vec::new(),
            },
            Err(e) => {
                tracing::warn!(target: "zudp::engine", "no threads for parallel decryption, opening inline: {e}");
                Self {
                    pool: None,
                    threads: 1,
                    sessions: Vec::new(),
                }
            }
        }
    }

    /// The session an [`Opened`] frame of the last batch authenticated under.
    pub(crate) fn session(&self, slot: usize) -> Option<&Session> {
        self.sessions.get(slot).map(|(_, session)| session)
    }

    /// Open every `Secure` frame of a known session in `batch`, in place, when the batch is
    /// worth sharing out; otherwise leave it for the receive loop to open inline.
    ///
    /// The work is estimated from the batch's size and the cipher of its first `Secure`
    /// frame's session (a batch nearly always comes from one session), and each thread
    /// gets at least [`MIN_NS_PER_THREAD`] of it.  Blocks the calling thread until every
    /// chunk is open: a batch takes tens of microseconds, and the receive loop could not
    /// go on without it anyway.  Key lifetimes are checked against `now`, read once for
    /// the batch.
    pub(crate) fn open(
        &mut self,
        inner: &EngineInner,
        batch: &mut [(Received, SocketAddr)],
        now: Instant,
    ) {
        self.sessions.clear();
        let Some(pool) = &self.pool else { return };
        if batch.len() < PARALLEL_MIN {
            return;
        }
        let mut last = None;
        for (received, _) in batch.iter() {
            let Received::Raw(data) = received else {
                continue;
            };
            let Some((index, _)) = secure_trailer(data) else {
                continue;
            };
            if last == Some(index) || self.sessions.iter().any(|(known, _)| *known == index) {
                continue;
            }
            last = Some(index);
            let Some(session) = inner.by_index.get(&index).map(|r| r.value().clone()) else {
                continue;
            };
            // The receive loop drops these without opening them; leave that to it.
            if !inner.config.punching && session.peer.addr().is_relayed() {
                continue;
            }
            self.sessions.push((index, session));
        }
        let Some((_, first)) = self.sessions.first() else {
            return;
        };
        let cipher = first.channel.cipher();
        let work: u64 = batch
            .iter()
            .map(|(received, _)| match received {
                Received::Raw(data) => open_cost_ns(cipher, data.len()),
                Received::Opened(_) | Received::Forged => 0,
            })
            .sum();
        let threads = usize::try_from(work / MIN_NS_PER_THREAD)
            .unwrap_or(usize::MAX)
            .min(self.threads);
        if threads < 2 {
            return;
        }
        let sessions = self.sessions.as_slice();
        let mut chunks = batch.chunks_mut(batch.len().div_ceil(threads));
        let Some(own) = chunks.next() else { return };
        pool.in_place_scope(|scope| {
            for chunk in chunks {
                scope.spawn(move |_| open_all(inner, sessions, chunk, now));
            }
            open_all(inner, sessions, own, now);
        });
    }
}

fn open_all(
    inner: &EngineInner,
    sessions: &[(u32, Session)],
    chunk: &mut [(Received, SocketAddr)],
    now: Instant,
) {
    let mut opened = 0;
    for (received, _) in chunk {
        if open_one(sessions, received, now) {
            opened += 1;
        }
    }
    inner
        .decrypted_in_parallel
        .fetch_add(opened, Ordering::Relaxed);
}

/// Replace a raw `Secure` frame of one of the batch's `sessions` by what opening it gave.
/// Anything else stays raw, so the receive loop handles it exactly as before, unknown
/// sessions and malformed frames included.  `true` when it ran the AEAD.
fn open_one(sessions: &[(u32, Session)], received: &mut Received, now: Instant) -> bool {
    let Received::Raw(data) = received else {
        return false;
    };
    let Some((index, nonce)) = secure_trailer(data) else {
        return false;
    };
    let Some(slot) = sessions.iter().position(|(known, _)| *known == index) else {
        return false;
    };
    let Some((_, session)) = sessions.get(slot) else {
        return false;
    };
    let mut sealed = std::mem::take(data);
    sealed.truncate(sealed.len() - SECURE_TRAILER);
    *received = match session
        .channel
        .authenticate_in_place(now, nonce, &mut sealed)
    {
        Some(len) => {
            sealed.truncate(len);
            Received::Opened(Opened {
                slot,
                index,
                nonce,
                plain: sealed,
            })
        }
        None => {
            tracing::debug!(target: "zudp::engine", "secure frame did not authenticate");
            Received::Forged
        }
    };
    true
}
