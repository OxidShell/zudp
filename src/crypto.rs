//! The cryptographic backend behind sealing, opening, cookies and randomness.
//!
//! ring by default; AWS-LC with the `aws-lc-rs` feature, which takes precedence when both
//! are compiled (as `--all-features` does), so a build always uses exactly one.  aws-lc-rs
//! mirrors ring's `aead`, `hmac` and `rand` APIs, so the rest of the crate is written once
//! against these re-exports.  Both implement the same standard algorithms, so the wire
//! format does not depend on the backend; `security` tests pin it with known answers.

#[cfg(feature = "aws-lc-rs")]
pub(crate) use aws_lc_rs::{aead, hmac, rand};
#[cfg(not(feature = "aws-lc-rs"))]
pub(crate) use ring::{aead, hmac, rand};

// `security` always brings ring in, so a build that selects AWS-LC still compiles it.
#[cfg(feature = "aws-lc-rs")]
use ring as _;
