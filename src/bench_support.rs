//! Hooks for the `datapath` benchmark: the sealing and opening of one datagram exactly as
//! the send and receive paths do it, without sockets.  Not a stable API.

use bytes::{BufMut, BytesMut};

use crate::{
    frame::{self, Frame},
    security::{Cipher, Keypair, SecureChannel, build_initiator, build_responder},
};

/// Both ends of one session.
pub struct Session {
    sender: SecureChannel,
    receiver: SecureChannel,
}

impl Session {
    /// A session negotiated by a real Noise XX handshake, using `cipher`.
    ///
    /// # Panics
    /// When the in-memory handshake fails, which it cannot.
    #[must_use]
    pub fn new(cipher: Cipher) -> Self {
        let (a, b) = (Keypair::generate(), Keypair::generate());
        let mut init = build_initiator(&a).expect("initiator");
        let mut resp = build_responder(&b).expect("responder");
        let (mut buf, mut scratch) = ([0u8; 256], [0u8; 256]);
        let n = init.write_message(&[], &mut buf).expect("msg1");
        resp.read_message(&buf[..n], &mut scratch).expect("msg1");
        let n = resp.write_message(&[], &mut buf).expect("msg2");
        init.read_message(&buf[..n], &mut scratch).expect("msg2");
        let n = init.write_message(&[], &mut buf).expect("msg3");
        resp.read_message(&buf[..n], &mut scratch).expect("msg3");
        let lifetime = std::time::Duration::from_secs(3600);
        Self {
            sender: SecureChannel::from_handshake(&mut init, 1, 2, cipher, lifetime)
                .expect("split"),
            receiver: SecureChannel::from_handshake(&mut resp, 2, 1, cipher, lifetime)
                .expect("split"),
        }
    }

    /// Frame `payload` as a Datagram and seal it, as `send_unreliable` does.
    ///
    /// # Panics
    /// When the key is used up, which a benchmark never reaches.
    #[must_use]
    pub fn seal_datagram(&self, payload: &[u8]) -> BytesMut {
        let mut buf = BytesMut::with_capacity(payload.len() + frame::DATAGRAM_OVERHEAD);
        buf.extend_from_slice(payload);
        buf.put_u8(frame::TYPE_DATAGRAM);
        let (nonce, tag) = self.sender.seal_in_place(&mut buf).expect("fresh key");
        buf.extend_from_slice(&tag);
        frame::put_secure_trailer(&mut buf, nonce, self.sender.remote_index());
        buf
    }

    /// Open a sealed Datagram and return its payload length, as the receive path does.
    /// `None` when it does not authenticate or was seen before.
    #[must_use]
    pub fn open_datagram(&self, wire: BytesMut) -> Option<usize> {
        let Ok(Frame::Secure {
            nonce,
            mut ciphertext,
            ..
        }) = Frame::decode(wire)
        else {
            return None;
        };
        let len =
            self.receiver
                .open_in_place_at(std::time::Instant::now(), nonce, &mut ciphertext)?;
        ciphertext.truncate(len);
        match Frame::decode(ciphertext) {
            Ok(Frame::Datagram(payload)) => Some(payload.len()),
            _ => None,
        }
    }
}
