// The crate page is the README. Its example needs both features, so other
// configurations get a short text instead and can still run their doctests.
#![cfg_attr(
    all(feature = "mldsa-65", feature = "mlkem-768"),
    doc = include_str!("../README.md")
)]
#![cfg_attr(
    not(all(feature = "mldsa-65", feature = "mlkem-768")),
    doc = "ML-DSA (FIPS 204) signatures and ML-KEM (FIPS 203) key encapsulation for mobile.\n\n\
           Each parameter set has its own feature flag. With none enabled, the crate is the\n\
           traits alone and has no dependencies."
)]
#![no_std]
// This crate handles secret key material; it contains no `unsafe` and the
// compiler now enforces that, so a reviewer does not have to grep for it.
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![warn(rust_2018_idioms)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod error;
mod kem;
mod rng;
mod sig;

#[cfg(any(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
mod mldsa;
#[cfg(any(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
mod mlkem;

pub use error::Error;
pub use kem::KemScheme;
pub use rng::CryptoRng;
pub use sig::SigScheme;

#[cfg(feature = "mldsa-44")]
pub use mldsa::MlDsa44Scheme;
#[cfg(feature = "mldsa-65")]
pub use mldsa::MlDsa65Scheme;
#[cfg(feature = "mldsa-87")]
pub use mldsa::MlDsa87Scheme;
#[cfg(feature = "mlkem-1024")]
pub use mlkem::MlKem1024Scheme;
#[cfg(feature = "mlkem-512")]
pub use mlkem::MlKem512Scheme;
#[cfg(feature = "mlkem-768")]
pub use mlkem::MlKem768Scheme;
