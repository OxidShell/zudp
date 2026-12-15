//! Peer lifecycle notifications.

use tokio::sync::broadcast;

use crate::{Error, Path, PeerAddr};

/// Events buffered per subscriber before the oldest are dropped.
pub(crate) const EVENT_CAPACITY: usize = 256;

/// Something happened to a remote peer.
///
/// Subscribe with [`ZudpSocket::events`](crate::ZudpSocket::events),
/// [`ZudpConn::events`](crate::ZudpConn::events) or
/// [`ZudpSender::events`](crate::ZudpSender::events).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerEvent {
    /// A new session with `addr` exists: the Noise handshake finished, or (without
    /// security) the first frame arrived from that address.  A session a remote opened with
    /// one IK message is announced once its first frame arrived, which proves the remote
    /// receives at `addr`.  `key` is the remote's static public key when security is on.
    Connected {
        addr: PeerAddr,
        key: Option<[u8; 32]>,
    },
    /// The remote at `addr` restarted or re-handshook; all per-peer state was discarded and a
    /// fresh session replaced it.  Anything in flight on the old session is gone.
    Reset {
        addr: PeerAddr,
        key: Option<[u8; 32]>,
    },
    /// The same session is now reachable at `to` (NAT rebinding, Wi-Fi switch, new IP).
    /// With security, only once `to` answered a path challenge sent there.
    /// Only direct peers migrate; a relayed peer keeps its handle and reports
    /// [`PathChanged`](Self::PathChanged) instead.
    Migrated { from: PeerAddr, to: PeerAddr },
    /// The relayed peer `addr` now exchanges traffic over `path`: hole punching moved it to
    /// a direct path, or a silent direct path fell back to the relay.  Same session, same
    /// handle; nothing is lost.
    PathChanged { addr: PeerAddr, path: Path },
    /// The peer at `addr` is gone and its state was dropped.
    Disconnected {
        addr: PeerAddr,
        reason: DisconnectReason,
    },
}

/// Why a [`PeerEvent::Disconnected`] was emitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    /// Nothing was received for the configured peer timeout.
    TimedOut,
    /// [`remove_peer`](crate::ZudpSocket::remove_peer) was called.
    Removed,
    /// The peer table was full and this was the least recently seen peer.
    Evicted,
    /// The relay node reported the relayed peer unreachable (it left the relay, or the
    /// relay no longer lets us reach it) and there was no direct path to fall back on.
    Unreachable,
    /// The remote ended the session on purpose and said why.  Only a secure session can be
    /// closed: the notice is authenticated inside it, so nobody else can end it.
    Closed(CloseReason),
    /// A newer session with the same remote static key took over (a socket keeps one
    /// session per remote key): the remote restarted, or opened its session at another
    /// address or path.  The new session is announced with
    /// [`PeerEvent::Connected`] (or [`PeerEvent::Reset`]) under its own handle.
    Replaced,
}

/// Why the remote closed a session; carried by [`DisconnectReason::Closed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CloseReason {
    /// The remote application removed us
    /// ([`remove_peer`](crate::ZudpSocket::remove_peer)).
    Removed,
    /// The remote socket was closed (its last handle was dropped).
    Shutdown,
    /// The remote keeps another session with us (it holds one per static key): the one
    /// closed lost to a session opened at the same time over another address or path.
    Replaced,
    /// A reason this version does not know, by its wire code.
    Other(u8),
}

impl CloseReason {
    const REMOVED: u8 = 1;
    const SHUTDOWN: u8 = 2;
    const REPLACED: u8 = 3;

    /// The code this reason travels as in a `Close` frame.
    #[cfg_attr(
        not(feature = "security"),
        allow(
            dead_code,
            reason = "only secure sessions are closed; tests use it anyway"
        )
    )]
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Removed => Self::REMOVED,
            Self::Shutdown => Self::SHUTDOWN,
            Self::Replaced => Self::REPLACED,
            Self::Other(code) => code,
        }
    }
}

impl From<u8> for CloseReason {
    fn from(code: u8) -> Self {
        match code {
            Self::REMOVED => Self::Removed,
            Self::SHUTDOWN => Self::Shutdown,
            Self::REPLACED => Self::Replaced,
            other => Self::Other(other),
        }
    }
}

/// A subscription to [`PeerEvent`]s.
///
/// Each subscriber sees every event emitted after it subscribed.  A subscriber that falls
/// more than 256 events behind skips the oldest ones (logged as a warning).
pub struct PeerEvents {
    pub(crate) rx: broadcast::Receiver<PeerEvent>,
}

impl PeerEvents {
    /// Wait for the next event.
    ///
    /// # Errors
    /// [`Error::EngineStopped`] once the socket is gone.
    pub async fn recv(&mut self) -> Result<PeerEvent, Error> {
        loop {
            match self.rx.recv().await {
                Ok(event) => return Ok(event),
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(target: "zudp", skipped, "peer event subscriber lagged");
                }
                Err(broadcast::error::RecvError::Closed) => {
                    return Err(Error::EngineStopped {
                        reason: "socket closed".into(),
                    });
                }
            }
        }
    }

    /// The next event if one is already queued.
    #[must_use]
    pub fn try_recv(&mut self) -> Option<PeerEvent> {
        loop {
            match self.rx.try_recv() {
                Ok(event) => return Some(event),
                Err(broadcast::error::TryRecvError::Lagged(_)) => {}
                Err(_) => return None,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::CloseReason;

    #[test]
    fn close_reasons_keep_their_codes() {
        for reason in [
            CloseReason::Removed,
            CloseReason::Shutdown,
            CloseReason::Replaced,
            CloseReason::Other(0),
        ] {
            assert_eq!(CloseReason::from(reason.code()), reason);
        }
        assert_eq!(CloseReason::from(200), CloseReason::Other(200));
    }
}
