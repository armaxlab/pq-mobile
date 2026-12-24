//! # pq-mobile-core
//!
//! Core post-quantum **signature** and **KEM** abstractions for mobile.
//!
//! It defines the unified traits, error type, and a minimal RNG abstraction,
//! and implements two schemes behind feature flags:
//!
//! - `mldsa-44`, `mldsa-65`, `mldsa-87` — **ML-DSA** (FIPS 204)
//! - `mlkem-512`, `mlkem-768`, `mlkem-1024` — **ML-KEM** (FIPS 203)
//!
//! `mldsa` and `mlkem` are umbrellas for all three sets of their scheme. Each
//! parameter set is its own flag because each monomorphises its own copy of the
//! lattice arithmetic, so a caller who signs with one set should not carry the
//! code for the others.
//!
//! | Scheme | Category | Public key | Secret key | Signature or ciphertext |
//! |---|---|---:|---:|---:|
//! | `MlDsa44Scheme` | 2 | 1312 B | 32 B | 2420 B |
//! | `MlDsa65Scheme` | 3 | 1952 B | 32 B | 3309 B |
//! | `MlDsa87Scheme` | 5 | 2592 B | 32 B | 4627 B |
//! | `MlKem512Scheme` | 1 | 800 B | 64 B | 768 B |
//! | `MlKem768Scheme` | 3 | 1184 B | 64 B | 1088 B |
//! | `MlKem1024Scheme` | 5 | 1568 B | 64 B | 1568 B |
//!
//! Category 3 (ML-DSA-65, ML-KEM-768) is the default to reach for. The other
//! sets exist because this library targets devices and policies the OS APIs do
//! not cover: category 1 and 2 for the tightest size budgets, category 5 where
//! a policy demands it.
//!
//! A secret key is the seed that FIPS 203 and 204 derive the pair from, not the
//! expanded key. It is returned as a plain `Vec<u8>`, and clearing it is up to
//! the caller. Shared secrets are 32 bytes for every ML-KEM set.
//!
//! With no features enabled the crate is the traits alone and pulls in no
//! dependencies. Further schemes (SLH-DSA, Falcon) arrive behind their own
//! flags, each gated on NIST Known-Answer Tests (KAT) before being considered
//! done.
//!
//! ## Invariants
//!
//! - **Constant-time** on all operations that touch secret material.
//! - **Signing mode is explicit**: [`SigScheme::sign`] is the hedged variant
//!   where the standard defines one — the conservative default against fault
//!   injection. A deterministic variant is offered only as a named method
//!   (`MlDsa65Scheme::sign_deterministic`), so a caller cannot get
//!   reproducible-but-fault-exposed signatures by accident. Schemes with a
//!   floating-point mode (e.g. Falcon) will expose no such mode at all.
//! - **No home-grown standardized primitives**: implementations follow
//!   FIPS 203/204/205. Self-written NTT / Keccak-NEON must pass the same KATs.
//! - `no_std` + `alloc`, so the core can run on constrained targets.
//!
//! ## Stability
//!
//! From 1.0 on this crate follows semantic versioning: names, signatures, feature
//! flags and byte formats change only in a new major version. A minor release may
//! add schemes, [`Error`] variants, trait methods with a default body, and raise
//! the minimum Rust version. The `ml-dsa` and `ml-kem` crates underneath are not
//! part of the public API.
//!
//! ## Review status
//!
//! Neither this crate nor the RustCrypto crates it wraps have been independently
//! audited. `SECURITY.md` in the repository lists what has been tested.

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

// Compiles the README example.
#[cfg(all(doctest, feature = "mldsa-65", feature = "mlkem-768"))]
#[doc = include_str!("../README.md")]
struct Readme;
