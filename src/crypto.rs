//! The cryptographic backend behind sealing, opening, cookies, randomness and the
//! handshakes' Diffie-Hellman.
//!
//! ring by default; AWS-LC with the `aws-lc-rs` feature, which takes precedence when both
//! are compiled (as `--all-features` does), so a build always uses exactly one.  aws-lc-rs
//! mirrors ring's `aead`, `hmac` and `rand` APIs, so the rest of the crate is written once
//! against these re-exports.  Both implement the same standard algorithms, so the wire
//! format does not depend on the backend; `security` tests pin it with known answers.
//!
//! The Noise handshakes run on snow.  By default its X25519 is curve25519-dalek's; with
//! `aws-lc-rs` it is AWS-LC's, about twice as fast on x86-64 and aarch64, and every other
//! primitive stays snow's own.

#[cfg(feature = "aws-lc-rs")]
pub(crate) use aws_lc_rs::{aead, hmac, rand};
#[cfg(not(feature = "aws-lc-rs"))]
pub(crate) use ring::{aead, hmac, rand};

// `security` always brings ring in, so a build that selects AWS-LC still compiles it.
#[cfg(feature = "aws-lc-rs")]
use ring as _;

/// Builds the handshake state machines: snow's own primitives, with AWS-LC's X25519 when
/// the `aws-lc-rs` feature is on.
pub(crate) fn noise_builder(params: snow::params::NoiseParams) -> snow::Builder<'static> {
    #[cfg(feature = "aws-lc-rs")]
    {
        snow::Builder::with_resolver(
            params,
            Box::new(snow::resolvers::FallbackResolver::new(
                Box::new(aws_x25519::Resolver),
                Box::new(snow::resolvers::DefaultResolver),
            )),
        )
    }
    #[cfg(not(feature = "aws-lc-rs"))]
    {
        snow::Builder::new(params)
    }
}

/// AWS-LC's X25519 behind snow's `Dh` interface.
#[cfg(feature = "aws-lc-rs")]
mod aws_x25519 {
    use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey, X25519};
    use snow::{
        params::{CipherChoice, DHChoice, HashChoice},
        resolvers::CryptoResolver,
        types::{Cipher, Dh, Hash, Random},
    };
    use zeroize::Zeroize;

    /// Resolves X25519 only; the fallback resolver supplies everything else.
    pub(super) struct Resolver;

    impl CryptoResolver for Resolver {
        fn resolve_rng(&self) -> Option<Box<dyn Random>> {
            None
        }

        fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
            match choice {
                DHChoice::Curve25519 => Some(Box::<X25519Dh>::default()),
                DHChoice::Ed448 => None,
            }
        }

        fn resolve_hash(&self, _choice: &HashChoice) -> Option<Box<dyn Hash>> {
            None
        }

        fn resolve_cipher(&self, _choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
            None
        }
    }

    /// One X25519 key of a handshake, static or ephemeral.
    #[derive(Default)]
    struct X25519Dh {
        /// The key as given: snow reads it back for the handshake's static key.
        private: [u8; 32],
        public: [u8; 32],
        /// `None` until a key is set or generated.
        key: Option<PrivateKey>,
    }

    impl Drop for X25519Dh {
        fn drop(&mut self) {
            self.private.zeroize();
        }
    }

    impl Dh for X25519Dh {
        fn name(&self) -> &'static str {
            "25519"
        }

        fn pub_len(&self) -> usize {
            32
        }

        fn priv_len(&self) -> usize {
            32
        }

        fn set(&mut self, privkey: &[u8]) {
            self.key = None;
            self.public = [0; 32];
            let Some(bytes) = privkey.get(..32) else {
                return;
            };
            self.private.copy_from_slice(bytes);
            // X25519 clamps the scalar itself (RFC 7748), as curve25519-dalek does.
            let Ok(key) = PrivateKey::from_private_key(&X25519, &self.private) else {
                return;
            };
            let Ok(public) = key.compute_public_key() else {
                return;
            };
            self.public.copy_from_slice(public.as_ref());
            self.key = Some(key);
        }

        fn generate(&mut self, rng: &mut dyn Random) {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            self.set(&bytes);
            bytes.zeroize();
        }

        fn pubkey(&self) -> &[u8] {
            &self.public
        }

        fn privkey(&self) -> &[u8] {
            &self.private
        }

        /// Fails on a public key of small order, whose shared secret is all zeros (AWS-LC
        /// refuses it), so such a key never completes a handshake.
        fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
            let (Some(key), Some(peer), Some(out)) =
                (&self.key, pubkey.get(..32), out.get_mut(..32))
            else {
                return Err(snow::Error::Dh);
            };
            agreement::agree(
                key,
                UnparsedPublicKey::new(&X25519, peer),
                snow::Error::Dh,
                |shared| {
                    out.copy_from_slice(shared);
                    Ok(())
                },
            )
        }
    }

    #[cfg(test)]
    mod tests {
        use snow::types::Dh;

        use super::X25519Dh;

        /// Same public keys and shared secrets as curve25519-dalek, unclamped scalars
        /// included, so either backend talks to the other.
        #[test]
        fn matches_curve25519_dalek() {
            for seed in 0u8..32 {
                let a: [u8; 32] =
                    std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(i as u8 * 7));
                let b: [u8; 32] =
                    std::array::from_fn(|i| seed.wrapping_add(101).wrapping_mul(i as u8 | 1));
                let mut ours = X25519Dh::default();
                ours.set(&a);
                let dalek_public = curve25519_dalek::MontgomeryPoint::mul_base_clamped(a);
                assert_eq!(ours.pubkey(), dalek_public.as_bytes());
                let peer_public = curve25519_dalek::MontgomeryPoint::mul_base_clamped(b);
                let mut shared = [0u8; 32];
                ours.dh(peer_public.as_bytes(), &mut shared).unwrap();
                assert_eq!(shared, peer_public.mul_clamped(a).to_bytes());
            }
        }

        /// A small-order public key gives an all-zero secret: refused.
        #[test]
        fn small_order_keys_are_refused() {
            let mut ours = X25519Dh::default();
            ours.set(&[9; 32]);
            let mut shared = [0u8; 32];
            assert!(ours.dh(&[0; 32], &mut shared).is_err());
            let mut one = [0u8; 32];
            one[0] = 1;
            assert!(ours.dh(&one, &mut shared).is_err());
        }
    }
}
