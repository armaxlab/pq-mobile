//! Error type shared by all schemes.

use core::fmt;

/// Errors returned by signature and KEM operations.
///
/// A signature that does not verify is an error rather than a `false`, so a
/// caller cannot ignore it by accident. A ciphertext of the right length never
/// is: ML-KEM answers one it did not produce with an unrelated shared secret.
///
/// New variants may be added in a minor release, hence `non_exhaustive`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An input had the wrong length for this scheme.
    BadLength {
        /// What the scheme required.
        expected: usize,
        /// What the caller provided.
        got: usize,
    },
    /// A context string exceeded the scheme's maximum length (e.g. 255 bytes for FIPS 204).
    ContextTooLong {
        /// Maximum permitted context length in bytes.
        max: usize,
        /// Length the caller provided.
        got: usize,
    },
    /// A public key was malformed.
    InvalidPublicKey,
    /// A signature was malformed (not the same as "valid but wrong").
    MalformedSignature,
    /// Signing failed (e.g. backend rejection sampling did not converge).
    SigningFailed,
    /// Signature verification completed and the signature did not verify.
    VerificationFailed,
    /// The provided randomness source failed.
    Rng,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadLength { expected, got } => {
                write!(f, "bad length: expected {expected} bytes, got {got}")
            }
            Error::ContextTooLong { max, got } => {
                write!(f, "context too long: max {max} bytes, got {got}")
            }
            Error::InvalidPublicKey => f.write_str("invalid public key"),
            Error::MalformedSignature => f.write_str("malformed signature"),
            Error::SigningFailed => f.write_str("signing failed"),
            Error::VerificationFailed => f.write_str("signature verification failed"),
            Error::Rng => f.write_str("randomness source failed"),
        }
    }
}

// Gated on `std` so the trait impl appears only for callers who opted into the
// standard library; `no_std` users get the inherent `Display` and nothing else.
// (The crate's MSRV is 1.89, so `core::error::Error` would also be available —
// switching to it is a deliberate API change, tracked in the roadmap.)
#[cfg(feature = "std")]
impl std::error::Error for Error {}
