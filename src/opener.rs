//! Opening the `Secure` frames of one receive batch on several cores.
//!
//! The receive loop handles datagrams one at a time, in arrival order, and that order is
//! what streams, migrations and the replay window see.  Only the AEAD work, which needs
//! nothing but the session key, runs ahead of it: a large batch is split into chunks
//! opened at once on a small thread pool, and the loop then takes the opened frames in
//! their original order, checking each nonce against the replay window as it goes.  So
//! nothing is reordered, and a frame counts as received exactly as if it had been opened
//! inline.

use std::{net::SocketAddr, num::NonZeroUsize, sync::atomic::Ordering};

use bytes::BytesMut;

use crate::{
    engine::{EngineInner, Received, Session},
    frame::{SECURE_TRAILER, secure_trailer},
};

/// Smallest batch opened in parallel.  Below it the receive loop opens each frame inline
/// as it handles it, so light traffic never waits for a hand-off to another thread.
const PARALLEL_MIN: usize = 16;

/// Fewest frames worth handing to one thread: waking a thread costs about as much as
/// opening a few full-size frames.
const MIN_PER_THREAD: usize = 8;

/// A `Secure` frame that authenticated under `session`'s key, opened ahead of the receive
/// loop.  Its nonce is not yet checked against the replay window.
pub(crate) struct Opened {
    pub session: Session,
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
}

impl BatchOpener {
    pub(crate) fn new(threads: NonZeroUsize) -> Self {
        let threads = threads.get();
        if threads == 1 {
            return Self {
                pool: None,
                threads,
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
            },
            Err(e) => {
                tracing::warn!(target: "zudp::engine", "no threads for parallel decryption, opening inline: {e}");
                Self {
                    pool: None,
                    threads: 1,
                }
            }
        }
    }

    /// Open every `Secure` frame of a known session in `batch`, in place, when the batch is
    /// large enough to share out; otherwise leave it for the receive loop to open inline.
    ///
    /// Blocks the calling thread until every chunk is open: a batch takes tens of
    /// microseconds, and the receive loop could not go on without it anyway.
    pub(crate) fn open(&self, inner: &EngineInner, batch: &mut [(Received, SocketAddr)]) {
        let Some(pool) = &self.pool else { return };
        if batch.len() < PARALLEL_MIN {
            return;
        }
        let threads = self.threads.min(batch.len() / MIN_PER_THREAD);
        let mut chunks = batch.chunks_mut(batch.len().div_ceil(threads));
        let Some(own) = chunks.next() else { return };
        pool.in_place_scope(|scope| {
            for chunk in chunks {
                scope.spawn(move |_| open_all(inner, chunk));
            }
            open_all(inner, own);
        });
    }
}

fn open_all(inner: &EngineInner, chunk: &mut [(Received, SocketAddr)]) {
    let mut opened = 0;
    for (received, _) in chunk {
        if open_one(inner, received) {
            opened += 1;
        }
    }
    inner
        .decrypted_in_parallel
        .fetch_add(opened, Ordering::Relaxed);
}

/// Replace a raw `Secure` frame of a known session by what opening it gave.  Anything
/// else stays raw, so the receive loop handles it exactly as before, unknown sessions and
/// malformed frames included.  `true` when it ran the AEAD.
fn open_one(inner: &EngineInner, received: &mut Received) -> bool {
    let Received::Raw(data) = received else {
        return false;
    };
    let Some((index, nonce)) = secure_trailer(data) else {
        return false;
    };
    let Some(session) = inner.by_index.get(&index).map(|r| r.value().clone()) else {
        return false;
    };
    // The receive loop drops these without opening them; leave that to it.
    if session.peer.addr().is_relayed() && !inner.config.punching {
        return false;
    }
    let mut sealed = std::mem::take(data);
    sealed.truncate(sealed.len() - SECURE_TRAILER);
    *received = match session.channel.authenticate_in_place(nonce, &mut sealed) {
        Some(len) => {
            sealed.truncate(len);
            Received::Opened(Opened {
                session,
                index,
                nonce,
                plain: sealed,
            })
        }
        None => {
            tracing::debug!(target: "zudp::engine", peer = %session.peer.addr(), "secure frame did not authenticate");
            Received::Forged
        }
    };
    true
}
