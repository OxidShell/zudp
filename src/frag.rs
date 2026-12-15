use std::{
    collections::{BTreeMap, HashMap},
    time::Instant,
};

use bytes::{Bytes, BytesMut};

/// Maximum fragments per message on the **send** side (`frag_idx` is a `u16`).
pub const MAX_FRAGMENTS: usize = u16::MAX as usize;

/// Maximum `frag_total` accepted on the **receive** side: 1 024 fragments × 1 400 B MTU
/// ≈ 1.4 MB, the largest message a receiver reassembles.
const MAX_FRAG_RECV: u16 = 1_024;

/// Maximum number of incomplete assemblies tracked simultaneously per `(peer, stream)`.
///
/// Bounds memory under a flood of distinct `msg_id` values without reassembly.
const MAX_CONCURRENT_ASSEMBLIES: usize = 64;

/// What an assembly costs beyond its pieces: its map entry and bookkeeping.  Pieces are
/// kept in a sorted map of their own, so an assembly costs what has arrived, never what
/// its sender announced.
pub(crate) const ASSEMBLY_COST: usize = 128;

/// What one held piece costs beyond its payload.
pub(crate) const PIECE_COST: usize = 64;

// A fragment is charged `FRAGMENT_COST` while it waits in the receive buffer, which must
// cover what it costs once it moves here, opening an assembly or not.
const _: () = assert!(ASSEMBLY_COST + PIECE_COST <= crate::peer::FRAGMENT_COST);

struct Assembly {
    total: u16,
    /// The pieces received so far, by `frag_idx`.
    pieces: BTreeMap<u16, Bytes>,
    started_at: Instant,
}

impl Assembly {
    fn cost(&self) -> usize {
        ASSEMBLY_COST
            + self
                .pieces
                .values()
                .map(|p| p.len() + PIECE_COST)
                .sum::<usize>()
    }
}

/// Reassembles fragmented messages from individual `Fragment` frames.
#[derive(Default)]
pub struct FragAssembler {
    in_flight: HashMap<u32, Assembly>,
    /// Memory charged for incomplete assemblies: pieces and bookkeeping.
    held: usize,
}

impl FragAssembler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert one fragment; returns the reassembled message when all pieces have arrived.
    ///
    /// Returns `None` without inserting if `frag_total` exceeds [`MAX_FRAG_RECV`], if the
    /// concurrent assembly cap ([`MAX_CONCURRENT_ASSEMBLIES`]) would be exceeded, or if
    /// the fragment would open an assembly while `may_open` is `false` (the peer has as
    /// many open as it may).
    #[must_use]
    pub fn insert(
        &mut self,
        msg_id: u32,
        frag_idx: u16,
        frag_total: u16,
        payload: Bytes,
        may_open: bool,
    ) -> Option<Bytes> {
        if frag_total == 0 || frag_total > MAX_FRAG_RECV || frag_idx >= frag_total {
            tracing::debug!(
                target: "zudp::frag",
                msg_id, frag_idx, frag_total, max = MAX_FRAG_RECV,
                "fragment index or total out of range — dropping"
            );
            return None;
        }

        let is_new = !self.in_flight.contains_key(&msg_id);
        if is_new && (self.in_flight.len() >= MAX_CONCURRENT_ASSEMBLIES || !may_open) {
            tracing::debug!(
                target: "zudp::frag",
                msg_id, cap = MAX_CONCURRENT_ASSEMBLIES,
                "assembly cap reached — dropping fragment"
            );
            return None;
        }

        let assembly = self.in_flight.entry(msg_id).or_insert_with(|| Assembly {
            total: frag_total,
            pieces: BTreeMap::new(),
            started_at: Instant::now(),
        });
        if is_new {
            self.held += ASSEMBLY_COST;
        }

        // Every fragment of a message names the same total; one that disagrees belongs to
        // nothing we can reassemble.
        if assembly.total != frag_total {
            tracing::debug!(
                target: "zudp::frag",
                msg_id, frag_total, expected = assembly.total,
                "fragment total differs from the message's — dropping"
            );
            return None;
        }
        // A copy of its own: a held slice would pin the whole receive buffer it came in.
        self.held += payload.len() + PIECE_COST;
        if let Some(old) = assembly
            .pieces
            .insert(frag_idx, Bytes::copy_from_slice(&payload))
        {
            self.held -= old.len() + PIECE_COST;
        }

        if assembly.pieces.len() < usize::from(assembly.total) {
            return None;
        }

        let assembly = self.in_flight.remove(&msg_id)?;
        self.held -= assembly.cost();
        // Pre-size the output buffer to avoid reallocs during concat.
        let total_bytes: usize = assembly.pieces.values().map(Bytes::len).sum();
        let mut out = BytesMut::with_capacity(total_bytes);
        for piece in assembly.pieces.into_values() {
            out.extend_from_slice(&piece);
        }
        Some(out.freeze())
    }

    /// Discard incomplete assemblies that have been in-flight longer than `max_age`.
    pub fn prune(&mut self, max_age: std::time::Duration) {
        let Some(cutoff) = Instant::now().checked_sub(max_age) else {
            return;
        };
        let held = &mut self.held;
        self.in_flight.retain(|_, a| {
            let keep = a.started_at > cutoff;
            if !keep {
                *held -= a.cost();
            }
            keep
        });
    }

    /// Memory charged for incomplete assemblies.
    #[must_use]
    pub fn held(&self) -> usize {
        self.held
    }

    /// Incomplete assemblies.
    #[must_use]
    pub fn open(&self) -> usize {
        self.in_flight.len()
    }
}

/// Split `data` into chunks of at most `mtu` bytes.
///
/// Each chunk is a zero-copy [`Bytes`] slice of the original buffer.
/// Returns `Err` if more than `u16::MAX` fragments would be required.
pub fn fragment(data: &Bytes, mtu: usize) -> Result<Vec<Bytes>, crate::Error> {
    let total = data.len().div_ceil(mtu);
    if total > MAX_FRAGMENTS {
        return Err(crate::Error::MessageTooLarge {
            got: total,
            max: MAX_FRAGMENTS,
        });
    }
    let chunks = (0..total)
        .map(|i| data.slice(i * mtu..((i + 1) * mtu).min(data.len())))
        .collect();
    Ok(chunks)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;

    use super::*;

    #[test]
    fn single_fragment_completes_immediately() {
        let mut fa = FragAssembler::new();
        let data = Bytes::from_static(b"hello");
        let result = fa.insert(0, 0, 1, data.clone(), true);
        assert_eq!(result.unwrap(), data);
        assert!(
            fa.in_flight.is_empty(),
            "completed assembly must be removed"
        );
    }

    #[test]
    fn out_of_order_fragments_reassemble_correctly() {
        let mut fa = FragAssembler::new();
        let a = Bytes::from_static(b"hello");
        let b = Bytes::from_static(b" world");
        // frag 1 arrives before frag 0.
        assert!(fa.insert(1, 1, 2, b, true).is_none());
        let result = fa.insert(1, 0, 2, a, true);
        assert_eq!(result.unwrap(), Bytes::from_static(b"hello world"));
    }

    #[test]
    fn fragment_bomb_above_max_rejected() {
        let mut fa = FragAssembler::new();
        let result = fa.insert(99, 0, MAX_FRAG_RECV + 1, Bytes::from_static(b"evil"), true);
        assert!(
            result.is_none(),
            "frag_total > MAX_FRAG_RECV must be rejected"
        );
        assert!(
            fa.in_flight.is_empty(),
            "no slot should be allocated for rejected frames"
        );
    }

    #[test]
    fn fragment_zero_total_rejected() {
        let mut fa = FragAssembler::new();
        let result = fa.insert(0, 0, 0, Bytes::from_static(b"bad"), true);
        assert!(result.is_none());
        assert!(fa.in_flight.is_empty());
    }

    #[test]
    fn frag_idx_out_of_bounds_rejected() {
        let mut fa = FragAssembler::new();
        // frag_idx == frag_total is invalid (must be < frag_total).
        let result = fa.insert(0, 3, 3, Bytes::from_static(b"bad"), true);
        assert!(result.is_none());
    }

    #[test]
    #[allow(clippy::cast_possible_truncation)]
    fn concurrent_assembly_cap_enforced() {
        let mut fa = FragAssembler::new();
        // Fill exactly MAX_CONCURRENT_ASSEMBLIES incomplete assemblies.
        for id in 0..(MAX_CONCURRENT_ASSEMBLIES as u32) {
            let result = fa.insert(id, 0, 2, Bytes::from_static(b"x"), true);
            assert!(
                result.is_none(),
                "incomplete assembly should not complete on frag 0"
            );
        }
        assert_eq!(fa.in_flight.len(), MAX_CONCURRENT_ASSEMBLIES);

        // One more distinct msg_id must be rejected.
        #[allow(clippy::cast_possible_truncation)]
        let overflow_id = MAX_CONCURRENT_ASSEMBLIES as u32;
        let result = fa.insert(overflow_id, 0, 2, Bytes::from_static(b"overflow"), true);
        assert!(result.is_none(), "assembly beyond cap must be rejected");
        assert_eq!(
            fa.in_flight.len(),
            MAX_CONCURRENT_ASSEMBLIES,
            "cap must not be exceeded"
        );
    }

    #[test]
    fn duplicate_fragment_does_not_double_count() {
        let mut fa = FragAssembler::new();
        let piece = Bytes::from_static(b"chunk");
        let _ = fa.insert(1, 0, 2, piece.clone(), true);
        let _ = fa.insert(1, 0, 2, piece.clone(), true); // duplicate of frag 0
        // Assembly should still be waiting for frag 1 — received must be 1, not 2.
        let asm = fa.in_flight.get(&1).expect("assembly should be in flight");
        assert_eq!(
            asm.pieces.len(),
            1,
            "duplicate must not increment received count"
        );
    }

    #[test]
    fn prune_keeps_fresh_assemblies() {
        let mut fa = FragAssembler::new();
        let _ = fa.insert(0, 0, 2, Bytes::from_static(b"piece0"), true);
        fa.prune(Duration::from_hours(1)); // huge max_age — nothing should be pruned
        assert_eq!(fa.in_flight.len(), 1, "fresh assembly must survive prune");
    }

    #[test]
    fn prune_removes_stale_assemblies() {
        let mut fa = FragAssembler::new();
        let _ = fa.insert(0, 0, 2, Bytes::from_static(b"piece0"), true);
        // Sleep past the max_age threshold so the assembly is considered stale.
        std::thread::sleep(Duration::from_millis(5));
        fa.prune(Duration::from_millis(1));
        assert_eq!(
            fa.in_flight.len(),
            0,
            "stale assembly must be removed by prune"
        );
    }

    proptest::proptest! {
        /// Any sequence of fragments, however inconsistent, never panics, and whatever
        /// completes is exactly the concatenation of one message's pieces.
        #[test]
        fn arbitrary_fragments_never_panic(
            frames in proptest::collection::vec(
                (0u32..4, 0u16..40, 0u16..40, proptest::collection::vec(proptest::num::u8::ANY, 0..8)),
                0..200,
            )
        ) {
            let mut fa = FragAssembler::new();
            for (msg_id, idx, total, data) in frames {
                if let Some(out) = fa.insert(msg_id, idx, total, Bytes::from(data), true) {
                    proptest::prop_assert!(out.len() <= usize::from(total) * 8);
                }
                // What is charged is exactly what is held.
                let held: usize = fa.in_flight.values().map(Assembly::cost).sum();
                proptest::prop_assert_eq!(fa.held(), held);
            }
            proptest::prop_assert!(fa.in_flight.len() <= MAX_CONCURRENT_ASSEMBLIES);
            fa.prune(std::time::Duration::ZERO);
            proptest::prop_assert_eq!((fa.held(), fa.open()), (0, 0));
        }

        /// Fragments of one message in any order reassemble to the original.
        #[test]
        fn shuffled_fragments_reassemble(
            chunks in proptest::collection::vec(proptest::collection::vec(proptest::num::u8::ANY, 1..16), 1..50),
            seed in proptest::num::u64::ANY,
        ) {
            let total = u16::try_from(chunks.len()).unwrap();
            let mut order: Vec<u16> = (0..total).collect();
            // A deterministic shuffle from the seed.
            let mut state = seed | 1;
            for i in (1..order.len()).rev() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let j = usize::try_from(state % (i as u64 + 1)).unwrap();
                order.swap(i, j);
            }
            let mut fa = FragAssembler::new();
            let mut out = None;
            for idx in order {
                let piece = Bytes::from(chunks[usize::from(idx)].clone());
                if let Some(done) = fa.insert(9, idx, total, piece, true) {
                    out = Some(done);
                }
            }
            proptest::prop_assert_eq!(out.unwrap().to_vec(), chunks.concat());
        }
    }

    #[test]
    fn a_fragment_with_another_total_is_dropped() {
        let mut fa = FragAssembler::new();
        assert!(
            fa.insert(7, 0, 2, Bytes::from_static(b"aa"), true)
                .is_none()
        );
        assert!(
            fa.insert(7, 500, 1000, Bytes::from_static(b"bb"), true)
                .is_none()
        );
        assert!(
            fa.insert(7, 1, 1, Bytes::from_static(b"cc"), true)
                .is_none()
        );
        assert_eq!(
            fa.insert(7, 1, 2, Bytes::from_static(b"dd"), true).unwrap(),
            Bytes::from_static(b"aadd")
        );
    }
}
