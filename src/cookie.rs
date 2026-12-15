//! Proof of return routability for handshakes under load, after WireGuard's cookies.
//!
//! While initiations arrive faster than [`crate::Zudp::handshake_load_limit`] allows, a
//! responder answers one that carries no valid cookie MAC with a `CookieReply` instead of
//! doing any key exchange.  The cookie is a MAC of the initiator's address under a secret
//! that rotates every two minutes, so it costs the responder no state and is only useful
//! from that address: a flood from spoofed sources never gets past it.  The initiator
//! resends the same initiation with a MAC of it keyed by the cookie.

use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use crate::crypto::{hmac, rand::SystemRandom};

/// Bytes of a cookie and of a cookie MAC.
pub(crate) const COOKIE_LEN: usize = 16;

/// How long a secret mints cookies; cookies of the previous one are still accepted.
const SECRET_LIFETIME: Duration = Duration::from_secs(120);

/// The rotating secrets cookies are minted from.
pub(crate) struct CookieJar {
    current: hmac::Key,
    previous: Option<hmac::Key>,
    rotated: Instant,
    rng: SystemRandom,
}

impl CookieJar {
    /// A jar with a fresh secret.
    ///
    /// # Errors
    /// [`Error::Random`](crate::Error::Random) when no secret can be drawn.
    pub(crate) fn new() -> Result<Self, crate::Error> {
        let rng = SystemRandom::new();
        Ok(Self {
            current: fresh_key(&rng).ok_or(crate::Error::Random)?,
            previous: None,
            rotated: Instant::now(),
            rng,
        })
    }
}

fn fresh_key(rng: &SystemRandom) -> Option<hmac::Key> {
    hmac::Key::generate(hmac::HMAC_SHA256, rng).ok()
}

/// `addr` as the bytes a cookie covers: the IP address, then the port.
fn addr_bytes(addr: SocketAddr) -> ([u8; 18], usize) {
    let mut out = [0u8; 18];
    let len = match addr.ip() {
        IpAddr::V4(ip) => {
            out[..4].copy_from_slice(&ip.octets());
            4
        }
        IpAddr::V6(ip) => {
            out[..16].copy_from_slice(&ip.octets());
            16
        }
    };
    out[len..len + 2].copy_from_slice(&addr.port().to_be_bytes());
    (out, len + 2)
}

fn truncated(tag: &hmac::Tag) -> [u8; COOKIE_LEN] {
    let mut out = [0u8; COOKIE_LEN];
    out.copy_from_slice(&tag.as_ref()[..COOKIE_LEN]);
    out
}

/// MAC of a first handshake message under `cookie`.
pub(crate) fn mac(cookie: &[u8; COOKIE_LEN], message: &[u8]) -> [u8; COOKIE_LEN] {
    truncated(&hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, cookie),
        message,
    ))
}

/// The key of the MAC that ends every IK initiation: derived from the responder's static
/// public key, so only a party that already holds that key can make a responder spend a
/// Diffie-Hellman, a cookie or any answer at all on it (WireGuard's `mac1`).
pub(crate) struct Mac1Key(hmac::Key);

impl Mac1Key {
    #[must_use]
    pub(crate) fn new(responder: &[u8; 32]) -> Self {
        let mut material = [0u8; MAC1_LABEL.len() + 32];
        material[..MAC1_LABEL.len()].copy_from_slice(MAC1_LABEL);
        material[MAC1_LABEL.len()..].copy_from_slice(responder);
        Self(hmac::Key::new(hmac::HMAC_SHA256, &material))
    }

    /// The MAC of `message`.
    #[must_use]
    pub(crate) fn sign(&self, message: &[u8]) -> [u8; COOKIE_LEN] {
        truncated(&hmac::sign(&self.0, message))
    }

    /// `message` followed by its MAC under this key: `Some(message)` when the MAC is right.
    #[must_use]
    pub(crate) fn open<'a>(&self, signed: &'a [u8]) -> Option<&'a [u8]> {
        let at = signed.len().checked_sub(COOKIE_LEN)?;
        let (message, tag) = signed.split_at(at);
        let tag: &[u8; COOKIE_LEN] = tag.try_into().ok()?;
        equal(&self.sign(message), tag).then_some(message)
    }
}

/// Domain separation for [`Mac1Key`].
const MAC1_LABEL: &[u8] = b"zudp/5 mac1";

/// Compare two MACs in constant time.
fn equal(a: &[u8; COOKIE_LEN], b: &[u8; COOKIE_LEN]) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

impl CookieJar {
    fn rotate_if_due(&mut self) {
        if self.rotated.elapsed() >= SECRET_LIFETIME {
            // Should the generator fail, the current secret keeps minting until it works.
            let Some(next) = fresh_key(&self.rng) else {
                tracing::warn!(target: "zudp::cookie", "no fresh cookie secret — keeping the current one");
                return;
            };
            self.previous = Some(std::mem::replace(&mut self.current, next));
            self.rotated = Instant::now();
        }
    }

    fn cookie_with(key: &hmac::Key, addr: SocketAddr) -> [u8; COOKIE_LEN] {
        let (bytes, len) = addr_bytes(addr);
        truncated(&hmac::sign(key, &bytes[..len]))
    }

    /// The cookie for `addr` under the current secret.
    pub(crate) fn cookie_for(&mut self, addr: SocketAddr) -> [u8; COOKIE_LEN] {
        self.rotate_if_due();
        Self::cookie_with(&self.current, addr)
    }

    /// `true` when `message_mac` is the MAC of `message` under a cookie we minted for
    /// `addr` with the current or the previous secret.
    pub(crate) fn verify(
        &mut self,
        addr: SocketAddr,
        message: &[u8],
        message_mac: &[u8; COOKIE_LEN],
    ) -> bool {
        self.rotate_if_due();
        [Some(&self.current), self.previous.as_ref()]
            .into_iter()
            .flatten()
            .any(|key| equal(&mac(&Self::cookie_with(key, addr), message), message_mac))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cookie_only_vouches_for_its_address_and_message() {
        let mut jar = CookieJar::new().unwrap();
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let b: SocketAddr = "192.0.2.1:4001".parse().unwrap();
        let cookie = jar.cookie_for(a);
        let tag = mac(&cookie, b"initiation");
        assert!(jar.verify(a, b"initiation", &tag));
        assert!(!jar.verify(b, b"initiation", &tag), "another port");
        assert!(!jar.verify(a, b"another initiation", &tag));
        let v6: SocketAddr = "[2001:db8::1]:4000".parse().unwrap();
        assert!(!jar.verify(v6, b"initiation", &tag));
    }

    #[test]
    fn cookies_of_the_previous_secret_still_count() {
        let mut jar = CookieJar::new().unwrap();
        let a: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        let tag = mac(&jar.cookie_for(a), b"m");
        jar.rotated -= SECRET_LIFETIME;
        assert!(jar.verify(a, b"m", &tag), "one rotation back");
        jar.rotated -= SECRET_LIFETIME;
        assert!(!jar.verify(a, b"m", &tag), "two rotations back");
    }
}
