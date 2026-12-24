//! The 1.0 API, written out so that changing it fails to compile.
//!
//! Everything here is a promise to callers. If a change to this crate needs a
//! change to an existing line of this file, that change is a new major version.
//! Adding lines for new items is fine.

#![cfg(all(feature = "mldsa", feature = "mlkem"))]

use pq_mobile_core::{
    CryptoRng, Error, KemScheme, MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme, MlKem1024Scheme,
    MlKem512Scheme, MlKem768Scheme, SigScheme,
};

type Bytes = Result<Vec<u8>, Error>;
type Pair = Result<(Vec<u8>, Vec<u8>), Error>;
type Verify = fn(&[u8], &[u8], &[u8], &[u8]) -> Result<(), Error>;
type SignDeterministic = fn(&[u8], &[u8], &[u8]) -> Bytes;

/// Also shows that a caller's own randomness source needs one method only.
struct Rng;

impl CryptoRng for Rng {
    fn fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Error> {
        Err(Error::Rng)
    }
}

fn signature<S: SigScheme>(name: &str, public_key: usize, signature: usize) {
    let _: fn(&mut Rng) -> Pair = S::keypair::<Rng>;
    let _: fn(&mut Rng, &[u8], &[u8], &[u8]) -> Bytes = S::sign::<Rng>;
    let _: Verify = S::verify;
    assert_eq!(S::NAME, name);
    assert_eq!(
        (S::PUBLIC_KEY_LEN, S::SECRET_KEY_LEN, S::SIGNATURE_MAX_LEN),
        (public_key, 32, signature)
    );
}

fn kem<K: KemScheme>(name: &str, public_key: usize, ciphertext: usize) {
    let _: fn(&mut Rng) -> Pair = K::keypair::<Rng>;
    let _: fn(&mut Rng, &[u8]) -> Pair = K::encapsulate::<Rng>;
    let _: fn(&[u8], &[u8]) -> Bytes = K::decapsulate;
    assert_eq!(K::NAME, name);
    assert_eq!(
        (K::PUBLIC_KEY_LEN, K::SECRET_KEY_LEN, K::CIPHERTEXT_LEN),
        (public_key, 64, ciphertext)
    );
    assert_eq!(K::SHARED_SECRET_LEN, 32);
}

#[test]
fn signature_schemes() {
    signature::<MlDsa44Scheme>("ML-DSA-44", 1312, 2420);
    signature::<MlDsa65Scheme>("ML-DSA-65", 1952, 3309);
    signature::<MlDsa87Scheme>("ML-DSA-87", 2592, 4627);

    let _: [fn(&[u8]) -> Bytes; 3] = [
        MlDsa44Scheme::public_key,
        MlDsa65Scheme::public_key,
        MlDsa87Scheme::public_key,
    ];
    let _: [SignDeterministic; 3] = [
        MlDsa44Scheme::sign_deterministic,
        MlDsa65Scheme::sign_deterministic,
        MlDsa87Scheme::sign_deterministic,
    ];
}

#[test]
fn kem_schemes() {
    kem::<MlKem512Scheme>("ML-KEM-512", 800, 768);
    kem::<MlKem768Scheme>("ML-KEM-768", 1184, 1088);
    kem::<MlKem1024Scheme>("ML-KEM-1024", 1568, 1568);
}

#[test]
fn errors() {
    fn is_an_error<E: Clone + Eq + std::fmt::Debug + std::fmt::Display + Send + Sync>(_: &E) {}
    let all = [
        Error::BadLength {
            expected: 32,
            got: 7,
        },
        Error::ContextTooLong { max: 255, got: 256 },
        Error::InvalidPublicKey,
        Error::MalformedSignature,
        Error::SigningFailed,
        Error::VerificationFailed,
        Error::Rng,
    ];
    all.iter().for_each(is_an_error);

    // A randomness failure reaches the caller as it is.
    assert_eq!(MlDsa65Scheme::keypair(&mut Rng), Err(Error::Rng));
    assert_eq!(MlKem768Scheme::keypair(&mut Rng), Err(Error::Rng));
}
