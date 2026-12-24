# pq-mobile-core

ML-DSA (FIPS 204) signatures and ML-KEM (FIPS 203) key encapsulation behind one
byte-oriented, `no_std` API. It wraps the RustCrypto `ml-dsa` and `ml-kem` crates
and is the core that the [pq-mobile](https://github.com/armaxlab/pq-mobile) Kotlin
and Swift bindings are built on.

```toml
[dependencies]
pq-mobile-core = { version = "1", features = ["mldsa-65", "mlkem-768"] }
getrandom = "0.4"
```

```rust
use pq_mobile_core::{CryptoRng, Error};
use pq_mobile_core::{KemScheme, MlKem768Scheme};
use pq_mobile_core::{MlDsa65Scheme, SigScheme};

/// Randomness from the operating system.
struct OsRng;

impl CryptoRng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(dest).map_err(|_| Error::Rng)
    }
}

fn main() -> Result<(), Error> {
    // Sign and verify. The context string may be empty, but both sides must
    // use the same one.
    let (public_key, secret_key) = MlDsa65Scheme::keypair(&mut OsRng)?;
    let (msg, ctx) = (b"message", b"context");
    let signature = MlDsa65Scheme::sign(&mut OsRng, &secret_key, msg, ctx)?;
    MlDsa65Scheme::verify(&public_key, msg, ctx, &signature)?;

    // Agree on a shared secret with whoever holds the ML-KEM key.
    let (public_key, secret_key) = MlKem768Scheme::keypair(&mut OsRng)?;
    let (ciphertext, sent) = MlKem768Scheme::encapsulate(&mut OsRng, &public_key)?;
    let received = MlKem768Scheme::decapsulate(&secret_key, &ciphertext)?;
    assert_eq!(sent, received);
    Ok(())
}
```

## Parameter sets

| Feature | Type | Category | Public key | Secret key | Signature or ciphertext |
|---|---|---:|---:|---:|---:|
| `mldsa-44` | `MlDsa44Scheme` | 2 | 1312 B | 32 B | 2420 B |
| `mldsa-65` | `MlDsa65Scheme` | 3 | 1952 B | 32 B | 3309 B |
| `mldsa-87` | `MlDsa87Scheme` | 5 | 2592 B | 32 B | 4627 B |
| `mlkem-512` | `MlKem512Scheme` | 1 | 800 B | 64 B | 768 B |
| `mlkem-768` | `MlKem768Scheme` | 3 | 1184 B | 64 B | 1088 B |
| `mlkem-1024` | `MlKem1024Scheme` | 5 | 1568 B | 64 B | 1568 B |

Use category 3 unless you have a reason not to: 1 and 2 are for tight size budgets,
5 for policies that ask for it. No set is on by default, so a build carries only what
it names, and with none the crate is the traits alone, without dependencies. `mldsa`
turns on all three ML-DSA sets and `mlkem` all three ML-KEM sets. The `std` feature only
adds `std::error::Error` for `Error`.

## What to know

- **Secret keys are seeds**, the short form that FIPS 203 and 204 derive the key pair
  from. They are returned as a plain `Vec<u8>` that you clear yourself, for example
  with the `zeroize` crate.
- **Signing is hedged** with fresh randomness, the FIPS 204 default.
  `sign_deterministic` is there for protocols that need the same bytes every time; it is
  more exposed to fault attacks on a device that an attacker can hold.
- **A wrong ciphertext is not an error.** ML-KEM answers one of the right length with an
  unrelated shared secret, so the two sides find out when they use it.
- **Timing.** ML-KEM encapsulation and decapsulation were compared instruction by
  instruction on `arm64`, and neither the instructions nor the memory addresses
  depended on the secret. ML-DSA signing takes a varying time: it retries until a
  candidate passes, and its design does not count the number of attempts as secret. What
  was measured, and what was not, is in
  [CONSTANT_TIME.md](https://github.com/armaxlab/pq-mobile/blob/main/docs/CONSTANT_TIME.md).
- **Conformance.** Key generation, signing, verification, encapsulation and
  decapsulation reproduce the NIST ACVP vectors for every parameter set.

## Stability

From 1.0 on, names, signatures, feature flags and byte formats change only in a new major
version. A minor release may add schemes, `Error` variants and trait methods with a
default body, and raise the minimum Rust version. The `ml-dsa` and `ml-kem` crates
underneath are not part of the public API.

## Review status

Neither this crate nor the crates it wraps have been independently audited.
[SECURITY.md](https://github.com/armaxlab/pq-mobile/blob/main/SECURITY.md) lists what has
been tested and what has not.

Licensed under MIT or Apache-2.0, at your option.
