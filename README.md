# pq-mobile

Post-quantum signatures and KEM for mobile — a chain-agnostic, cross-platform
library with a dependency-light Rust core, built so constrained devices can
sign and verify with NIST post-quantum schemes.

> **Scope: phase 1 (core schemes + Android FFI).** The `no_std` core defines
> unified traits and wraps **ML-DSA** (FIPS 204) and **ML-KEM** (FIPS 203)
> behind per-parameter-set feature flags — **every parameter set of both**
> (ML-DSA-44/65/87, ML-KEM-512/768/1024), with category 3 the default to reach
> for and each set individually droppable at build time — using the vetted
> RustCrypto crates
> (hedged signing by default, deterministic as an explicit opt-in; 32/64-byte
> seeds as the secret-key form). A UniFFI
> surface (`pq-mobile-ffi`) generates Kotlin bindings, and the library
> cross-compiles to Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`). Conformance
> is checked by an in-tree KAT harness (LAMPS key generation plus NIST ACVP
> vectors for every operation, replayed for **all six parameter sets**) on top
> of the upstream crates' own KATs.
> Swift bindings and an XCFramework for Apple platforms are built and tested on
> an iOS Simulator, and a sample app has run on an iPhone.
> SLH-DSA, signature compression, Flutter bindings, and the full device
> benchmark matrix come later.

> **Status: 1.0, stable API.** All six parameter sets reproduce the NIST ACVP
> vectors for key generation, signing, verification, encapsulation and
> decapsulation, byte for byte. On an ARM phone, ML-KEM encapsulation
> and decapsulation ran the same instructions for every secret tried. The bindings are tested on Android and iOS.
>
> Like the RustCrypto crates it builds on, pq-mobile has not had an independent
> security audit. [`SECURITY.md`](SECURITY.md) lists what has been tested and what
> has not.

A technical report — design decisions and their rationale, conformance testing,
measured benchmarks, limitations and the open design questions — is in
[`docs/REPORT.md`](docs/REPORT.md).

## Why

OS-native ML-DSA is arriving (Android 17 Keystore, iOS 26 CryptoKit), but only
for ML-DSA, only on recent OS versions, and without signature compression,
SLH-DSA, deterministic Falcon, or battery/thermal-aware scheduling. pq-mobile
targets the rest: older devices, schemes outside the OS APIs, size reduction
(Merkle Tree Ladder Mode, half-aggregation), and chain-agnostic portability.

## Layout

```
crates/
  pq-mobile-core/     # no_std + alloc core: traits, error, rng, ML-DSA / ML-KEM
  pq-mobile-ffi/      # UniFFI surface + generated Kotlin bindings (cdylib)
  pq-mobile-bench/    # single-thread timing harness (host or Android via adb)
  pq-mobile-trace/    # exact constant-time check by single-stepping (aarch64)
  pq-mobile-solana/   # experimental: ML-DSA-44 signer for Solana v2 transactions
                      # (SIMD-0759), test networks only
  pq-mobile-solana-ffi/  # its own UniFFI surface and Kotlin bindings (cdylib)
android/
  pq-mobile/          # Android library (AAR): bindings + .so for 3 ABIs + JNA
  sample/             # minimal R8-minified app that self-checks the AAR
  pq-mobile-solana/   # the same for the experimental Solana surface, unpublished
  solana-demo/        # test-network Solana wallet with an ML-DSA-44 key
  solana-demo-dapp/   # app without keys that asks such a wallet for a transfer
apple/                # Swift bindings, XCFramework build, simulator tests,
                      # and a sample app for running on a real iPhone
Package.swift         # SwiftPM manifest (must sit at the repository root)
```

Planned crates (see roadmap): `pq-mobile-compression`, `pq-mobile-schedule`,
`pq-mobile-cache`, plus Flutter bindings.

### Apple platforms

The Swift surface is generated from the same UniFFI definitions as the Kotlin
one and linked through an XCFramework built from the Rust static library. CI
builds the three Apple targets and runs the boundary tests — including the
ACVP signature-verification vectors — on an iOS Simulator. The sample app, which
replays the same vectors, has also run on an iPhone (Apple A15, iOS 27). Keys live
in app memory rather than the Secure Enclave. CI also publishes an unsigned `.ipa` of the sample app, which
can be re-signed with a free Apple ID and sideloaded to take measurements on
real hardware. See [`apple/README.md`](apple/README.md).

## Build & test

```sh
# Core only, no features: traits alone, zero dependencies.
cargo build -p pq-mobile-core --no-default-features
cargo test  -p pq-mobile-core --no-default-features   # trait-shape smoke tests

# Real ML-DSA / ML-KEM functional tests and KATs.
cargo test --features mldsa,mlkem
cargo clippy --workspace --all-targets --features mldsa,mlkem -- -D warnings
cargo fmt --all --check
```

### Choosing parameter sets

Each FIPS parameter set is its own feature, because each one monomorphises its
own copy of the lattice arithmetic. Link only what the application calls:

| Feature | Scheme |
|---|---|
| `mldsa-44`, `mldsa-65`, `mldsa-87` | ML-DSA (FIPS 204), category 2 / 3 / 5 |
| `mlkem-512`, `mlkem-768`, `mlkem-1024` | ML-KEM (FIPS 203), category 1 / 3 / 5 |
| `mldsa`, `mlkem` | umbrellas: every set of that scheme |

Measured on `arm64-v8a` (release, LTO, stripped, NDK r26b): the default build
carrying all six sets is 994,944 B; `mldsa-65,mlkem-768` is 639,488 B;
`mldsa-65` alone is 517,784 B. Full numbers and method in
[`docs/REPORT.md`](docs/REPORT.md) §5.4.

```sh
cargo build -p pq-mobile-ffi --no-default-features --features mldsa-65,mlkem-768
```

A trimmed build exports only the functions for the sets it contains, so it
needs its own regenerated bindings; the files committed under
`crates/pq-mobile-ffi/bindings/` describe the default build.

Note that a bare `cargo test` at the workspace root is *not* the feature-free
build: `pq-mobile-bench` depends on the core with `mldsa,mlkem`, and Cargo's
feature unification turns those on for the whole workspace. Use the
`-p pq-mobile-core --no-default-features` form above to exercise the
dependency-free path.

The `no_std` claim is checked against a target that has no `std` at all, which a
host build cannot do:

```sh
rustup target add thumbv7em-none-eabihf
cargo build -p pq-mobile-core --no-default-features --target thumbv7em-none-eabihf
cargo build -p pq-mobile-core --no-default-features --features mldsa,mlkem \
    --target thumbv7em-none-eabihf
cargo build -p pq-mobile-solana --target thumbv7em-none-eabihf
```

Minimum supported Rust version is **1.89**, set by the transitive `keccak`
dependency rather than by this code. CI runs every check above, plus the MSRV
build and the three-ABI Android cross-compile.

The core is `#![no_std]` (uses `alloc`); the `std` feature only adds a
`std::error::Error` impl.

## Using it on Android

The `android/` Gradle build packages everything an app needs into one AAR:
the generated Kotlin bindings, `libpq_mobile_ffi.so` for `arm64-v8a`,
`armeabi-v7a` and `x86_64` (cross-compiled from this checkout by cargo-ndk
during the build), the JNA dependency, and consumer R8 rules. `minSdk` is 21.

Build it (needs JDK 17, the Android SDK with NDK r26b, the three Android Rust
targets and `cargo-ndk`, as in [`crates/pq-mobile-ffi/bindings`](crates/pq-mobile-ffi/bindings/README.md)):

```sh
cd android
./gradlew :pq-mobile:assembleRelease            # -> pq-mobile/build/outputs/aar/
./gradlew :pq-mobile:publishReleasePublicationToBuildRepository
                                                # -> pq-mobile/build/repo (Maven layout)
./gradlew :pq-mobile:connectedDebugAndroidTest  # JNI tests, needs a device/emulator
```

Each GitHub release carries this Maven layout (AAR, POM, sources) as
`io.github.armaxlab:pq-mobile-android` in that release's version; it is not on
Maven Central. Unzip it into a local directory and add that directory as a Maven
repository, or build it yourself as above (or with `publishToMavenLocal`).
Then:

```kotlin
import uniffi.pq_mobile_ffi.*

val keys = mldsa65Keypair()                       // pk 1952 B, sk = 32 B seed
val sig = mldsa65Sign(keys.secretKey, msg, ctx)   // hedged; ctx <= 255 B
check(mldsa65Verify(keys.publicKey, msg, ctx, sig))
keys.secretKey.fill(0)                            // secret keys are yours to clear

val kem = mlkem768Keypair()                       // pk 1184 B, sk = 64 B seed
val enc = mlkem768Encapsulate(kem.publicKey)      // ciphertext 1088 B, secret 32 B
val ss = mlkem768Decapsulate(kem.secretKey, enc.ciphertext)
```

Every call is synchronous CPU work: run it off the main thread. Through JNI
each call costs roughly 0.2–2.6 ms on a mid-range phone (see
[`docs/REPORT.md`](docs/REPORT.md) §5.6), and a thrown `PqException` alone
costs about 0.4 ms, so check input lengths before calling in hot paths.
`mldsa65Verify` returns `false` for a well-formed signature that does not
verify and throws `PqException` only for malformed input, so check the result,
not only for exceptions. `android/sample` is a complete minimal consumer.

## Stability

From 1.0 on, pq-mobile follows semantic versioning:

- **Frozen until 2.0:** the names, arguments and results of the ML-DSA and ML-KEM
  functions in Rust, Kotlin and Swift, the feature names, and the byte formats of
  keys, signatures and ciphertexts. A key stored by 1.0 keeps working.
- **A minor release may add** schemes, functions and error cases, and raise the
  minimum Rust version. Give every `when` or `switch` over the error type a default
  branch.
- **Not covered:** `pq-mobile-solana`, `pq-mobile-solana-ffi` and the demo apps, which
  follow a proposal that can still change; and the bench and trace tools.

## Design invariants

- No branch, memory address or division depends on a secret, except where the
  algorithm itself requires it: ML-DSA signing time varies by design, through
  rejection sampling. For ML-KEM encapsulation and decapsulation, `pq-mobile-trace`
  checks this on a real ARM core and finds no difference between secrets
  ([`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md)).
- **Signing mode is never implicit.** `SigScheme::sign` is the hedged variant
  where the standard defines one (FIPS 204's own default), because
  deterministic lattice signing is what fault-injection attacks target and a
  phone is a device the attacker can hold. A deterministic variant exists for
  protocols that need reproducible bytes, but only as a method you name
  (`MlDsa65Scheme::sign_deterministic`). Schemes with a floating-point mode
  (e.g. Falcon) will expose no such mode at all.
- Standardized primitives follow FIPS 203 and 204; any self-written NTT or
  Keccak-NEON must pass the same KATs.

## License

Copyright 2026 armaxlab.

Dual-licensed under **MIT OR Apache-2.0**; both `LICENSE-MIT` and
`LICENSE-APACHE` are included. You may use this software under either license.
`LICENSE-APACHE` is the unmodified license text: the `[yyyy] [name of copyright
owner]` line in its appendix is the template for per-file notices, not a field
left blank.
