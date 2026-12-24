# pq-mobile-core

ML-DSA (FIPS 204) signatures and ML-KEM (FIPS 203) key encapsulation behind one
byte-oriented, `no_std` API. It wraps the RustCrypto `ml-dsa` and `ml-kem` crates
and is the core that the pq-mobile Kotlin and Swift bindings are built on.

```toml
[dependencies]
pq-mobile-core = { version = "1", features = ["mldsa-65", "mlkem-768"] }
```

```rust
use pq_mobile_core::{CryptoRng, Error, KemScheme, MlDsa65Scheme, MlKem768Scheme, SigScheme};

fn demo<R: CryptoRng>(rng: &mut R) -> Result<(), Error> {
    let (public_key, secret_key) = MlDsa65Scheme::keypair(rng)?;
    let signature = MlDsa65Scheme::sign(rng, &secret_key, b"message", b"context")?;
    MlDsa65Scheme::verify(&public_key, b"message", b"context", &signature)?;

    let (public_key, secret_key) = MlKem768Scheme::keypair(rng)?;
    let (ciphertext, sent) = MlKem768Scheme::encapsulate(rng, &public_key)?;
    let received = MlKem768Scheme::decapsulate(&secret_key, &ciphertext)?;
    assert_eq!(sent, received);
    Ok(())
}
```

`CryptoRng` has one method, `fill_bytes`; connect it to your platform's secure
randomness source.

- **Features.** `mldsa-44`, `mldsa-65`, `mldsa-87`, `mlkem-512`, `mlkem-768` and
  `mlkem-1024` each add one parameter set, `mldsa` and `mlkem` add all three. None
  is on by default. `std` only adds `std::error::Error` for `Error`.
- **Signing is hedged** with fresh randomness. `sign_deterministic` is there for
  protocols that need the same bytes every time.
- **Secret keys are seeds**, 32 bytes for ML-DSA and 64 for ML-KEM, returned as a
  plain `Vec<u8>` that you clear yourself.
- **Conformance.** Key generation, signing, verification, encapsulation and
  decapsulation are checked against the NIST ACVP vectors for all six sets.
- **Stability.** Semantic versioning from 1.0 on.

Neither this crate nor the crates it wraps have been independently audited.
[SECURITY.md](https://github.com/armaxlab/pq-mobile/blob/main/SECURITY.md) lists what
has been tested and what has not.

Licensed under MIT or Apache-2.0, at your option.
