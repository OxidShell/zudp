//! Sessions a remote opened with one Noise IK message that it has not used yet.
//!
//! An IK initiation is a single datagram: the responder can derive the session at once,
//! but nothing proves the initiator receives at the address the datagram claims to come
//! from.  Until a frame sealed under the new keys arrives (which needs the response we
//! sent there), the session lives here: it opens frames, but it is not a peer.  It takes
//! no slot of the peer table, evicts nobody and replaces no live session at its address.
//! Entries are capped per source network and in total, and the oldest go first.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{handshake::Waiters, rate::network_of, security::SecureChannel};

/// Unconfirmed sessions kept per source network (an IPv4 address or IPv6 /64): enough for
/// a crowd behind one NAT reconnecting at once.
const PER_NETWORK: usize = 32;

/// One session waiting for its first frame.
pub(crate) struct Entry {
    /// Where the initiation came from, and where the session is installed once confirmed.
    pub addr: SocketAddr,
    pub channel: Arc<SecureChannel>,
    pub key: [u8; 32],
    /// Timestamp of the initiation that opened it.
    pub timestamp: Option<u64>,
    /// Our own dials that this session settles.
    pub waiters: Waiters,
    created: Instant,
    network: IpAddr,
}

impl Entry {
    #[must_use]
    pub(crate) fn new(
        addr: SocketAddr,
        channel: Arc<SecureChannel>,
        key: [u8; 32],
        timestamp: Option<u64>,
        waiters: Waiters,
    ) -> Self {
        Self {
            addr,
            channel,
            key,
            timestamp,
            waiters,
            created: Instant::now(),
            network: network_of(addr.ip()),
        }
    }

    /// When the initiation that opened it arrived.
    #[must_use]
    pub(crate) fn created(&self) -> Instant {
        self.created
    }
}

/// The unconfirmed sessions of one socket, by our session index.
pub(crate) struct Unconfirmed {
    entries: HashMap<u32, Entry>,
    total: usize,
}

impl Unconfirmed {
    /// Keep at most `total` sessions (at least one network's worth).
    #[must_use]
    pub(crate) fn with_capacity(total: usize) -> Self {
        Self {
            entries: HashMap::new(),
            total: total.max(PER_NETWORK),
        }
    }

    /// Hold `entry` under its session index.  Returns the indexes of the sessions that made
    /// room: the oldest of its own network when that network is at its cap, otherwise the
    /// oldest overall when the table is full.
    pub(crate) fn insert(&mut self, entry: Entry) -> Vec<u32> {
        let mut evicted = Vec::new();
        let network = entry.network;
        if self
            .entries
            .values()
            .filter(|e| e.network == network)
            .count()
            >= PER_NETWORK
            && let Some(index) = self.oldest(|e| e.network == network)
        {
            self.entries.remove(&index);
            evicted.push(index);
        }
        if self.entries.len() >= self.total
            && let Some(index) = self.oldest(|_| true)
        {
            self.entries.remove(&index);
            evicted.push(index);
        }
        self.entries.insert(entry.channel.local_index(), entry);
        evicted
    }

    fn oldest(&self, pred: impl Fn(&Entry) -> bool) -> Option<u32> {
        self.entries
            .iter()
            .filter(|(_, e)| pred(e))
            .min_by_key(|(_, e)| e.created)
            .map(|(index, _)| *index)
    }

    /// `true` while `channel` is an unconfirmed session held here.
    pub(crate) fn holds(&self, channel: &Arc<SecureChannel>) -> bool {
        self.entries
            .get(&channel.local_index())
            .is_some_and(|e| Arc::ptr_eq(&e.channel, channel))
    }

    /// `true` while a session the remote with `key` opened waits for its first frame.
    pub(crate) fn holds_key(&self, key: &[u8; 32]) -> bool {
        self.entries.values().any(|e| &e.key == key)
    }

    /// The session with our index `index`, now confirmed.
    pub(crate) fn take(&mut self, index: u32) -> Option<Entry> {
        self.entries.remove(&index)
    }

    /// Drop sessions older than `max_age`; returns their indexes.
    pub(crate) fn expire(&mut self, max_age: Duration) -> Vec<u32> {
        let old: Vec<u32> = self
            .entries
            .iter()
            .filter(|(_, e)| e.created.elapsed() >= max_age)
            .map(|(index, _)| *index)
            .collect();
        for index in &old {
            self.entries.remove(index);
        }
        old
    }

    /// Drop every session with `key`; returns their indexes.
    pub(crate) fn remove_key(&mut self, key: &[u8; 32]) -> Vec<u32> {
        let doomed: Vec<u32> = self
            .entries
            .iter()
            .filter(|(_, e)| &e.key == key)
            .map(|(index, _)| *index)
            .collect();
        for index in &doomed {
            self.entries.remove(index);
        }
        doomed
    }
}
