# Security policy

## Status of this library

pq-mobile 1.0 has a stable API. Every operation of every parameter set it offers
reproduces the NIST ACVP vectors, and on `arm64-v8a` ML-KEM encapsulation and
decapsulation ran the same instructions for every secret tried. What that does and
does not establish:

- **The output is checked against NIST, byte for byte.** ACVP vectors for key
  generation, signing in both modes, verification, encapsulation, decapsulation and
  key checks are replayed for all six parameter sets through the public API. That is
  evidence of functional correctness, not of resistance to side-channel or fault
  attacks, and it is not a CAVP or CMVP certificate.
- **Constant-time behaviour is tested, not proven.** ML-KEM decapsulation and
  encapsulation execute the same instructions on the same memory addresses whatever
  the secret, compared exactly over 576 runs of the `arm64-v8a` build on a Snapdragon
  680. Key generation and the inside of ML-DSA signing have not been compared that way,
  and ML-DSA signing is variable-time by design (rejection sampling). Power and EM side
  channels are untested. See [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md).
- **The implementations are not independently audited.** The core wraps the
  RustCrypto [`ml-dsa`] and [`ml-kem`] crates. Neither they nor this wrapper have had
  a third-party security review, and both upstream crates say so themselves: *"The
  implementation contained in this crate has never been independently audited! USE AT
  YOUR OWN RISK!"* A wrapper cannot promise more assurance than what it wraps. An
  internal review of this repository's code and dependencies is in
  [`docs/SECURITY_REVIEW.md`](docs/SECURITY_REVIEW.md); it is not a substitute. See
  [External review](#external-review) for how this project handles that.

[`ml-dsa`]: https://crates.io/crates/ml-dsa
[`ml-kem`]: https://crates.io/crates/ml-kem

## Choosing whether it fits

Whether this evidence is enough depends on what you protect, and that decision is
yours. Three things that help:

- **Combine it with a classical algorithm** where the protocol allows it: ML-KEM next
  to X25519, ML-DSA next to Ed25519, so that an attacker has to break both. This is
  common practice for post-quantum deployments and does not depend on this library
  being right.
- **Look elsewhere if you need a certificate.** A policy that asks for an audited or
  FIPS 140 validated module is not met here.
- **Handle the keys yourself.** They live in your application's memory and are yours to
  clear; see [Permanent properties of the design](#permanent-properties-of-the-design).

The experimental Solana crates (`pq-mobile-solana`, `pq-mobile-solana-ffi`) are not part
of 1.0. They follow SIMD-0759, which is not active on mainnet and may still change, so
they are for test networks.

## What had to happen before 1.0

Earlier versions of this file opened with a warning not to use the library for
anything of value, and listed five conditions for removing it. This is how each was
closed, all on 24 December 2026:

- **Conformance of signing and encapsulation.** ACVP `sigGen`, deterministic and
  hedged, and `encapDecap` are replayed for every parameter set through the public API,
  byte for byte.
- **`armeabi-v7a` on hardware.** The core tests, with the NIST vectors, and the JNI
  boundary tests pass in 32-bit mode on a Snapdragon 680
  ([raw output](docs/results/armeabi-v7a-snapdragon-680-2026-12-24.txt)). That
  processor is 64-bit; a phone with a 32-bit-only one has not been tried.
- **Apple ARM64 code on hardware.** The sample app passes its self-check and the ACVP
  sigVer vectors for ML-DSA-65 on an Apple A15 with iOS 27.0.1
  ([timings](docs/results/timing-apple-a15-2026-12-24.txt)).
- **A reproducible verdict on ML-KEM decapsulation.** Timing it on a phone gave a
  different answer in every session. Comparing its exact instruction and address trace
  does not, and finds no dependence on the secret
  ([method and limits](docs/CONSTANT_TIME.md#exact-traces-24-december-2026)).
- **A frozen API.** The Rust surface is pinned by `tests/public_api.rs` and the Kotlin
  and Swift surfaces by the committed bindings, which CI compares on every change. The
  condition also asked for the crates to be published; that can only follow the release
  this text belongs to.

The missing audit was never on that list, because this project cannot close it. It
would change if the RustCrypto crates are independently audited, or if pq-mobile
adopts a formally verified stack such as libcrux or HACL\*. Neither is promised; the
trade-off is open question 1 in [`docs/REPORT.md`](docs/REPORT.md) §6.

## External review

pq-mobile is independent, unfunded work by one person. There is no budget for a
commercial audit, and saying one is planned would be a promise this project
cannot keep. What it can do is keep the claims honest and make review cheap for
anyone willing to do it:

- The wrapper is small and open to inspection: about 470 lines of code each in the
  core and the FFI layer, `#![forbid(unsafe_code)]` in both, and 117 packages pinned in
  `Cargo.lock`. The KAT harness and its vectors are tracked in the repository,
  and the two constant-time harnesses ship with their raw output in
  [`docs/CONSTANT_TIME.md`](docs/CONSTANT_TIME.md), including the timing results
  that did not reproduce.
- Review from an individual, a university group, a student project, or a vendor
  doing it as practice is as welcome here as a paid engagement, and partial
  review of one file or one claim is worth more than none.
- Design objections belong in a public issue, not the private channel: an
  argument that a decision in [`docs/REPORT.md`](docs/REPORT.md) is wrong is as
  useful as a bug, and §6 of that report lists the questions still open.
- Reviewers are credited in `CHANGELOG.md` unless they ask not to be.

Until such a review exists, this file will keep saying that there has not been one.

## Reporting a vulnerability

Please report privately, **not** through a public issue or pull request:

- Open a draft advisory through GitHub's private vulnerability reporting on this
  repository (Security → Report a vulnerability). This is the preferred route:
  it keeps the report, the discussion and the fix in one place.

Please include what you need to make the problem reproducible: affected version
or commit, target platform, and a test case if you have one. If the finding is
in one of the wrapped upstream crates rather than in this wrapper, say so — it
will need to go to the RustCrypto maintainers as well, and we will coordinate.

We will acknowledge a report and say whether we can reproduce it. This project is
maintained by one person, so please do not expect a same-day response. If you plan
to disclose publicly, tell us your intended date and we will work to it rather than
ask you to wait indefinitely.

## What is in scope

- Anything in this repository: the core wrappers, the KAT harness, the UniFFI
  surface, the benchmark harness, and the build configuration.
- Incorrect or misleading security claims in the documentation. A README that
  overstates what has been proven is a real defect, and we would rather hear it
  from you than from a user who trusted it.

## Known limitations you do not need to report

These are already understood and recorded; a report is welcome if you can show
the impact is worse than described, but the facts below are not news. The first
group describes how this library is built and will not change with maturity, the
second where testing so far has been narrow.

### Permanent properties of the design

These follow from the architecture.

- **Secret keys are not wiped by this library once they leave it.** Keys are
  returned as plain `Vec<u8>` in seed form (32 B for ML-DSA-65, 64 B for
  ML-KEM-768). Internally we zeroize, on a best-effort basis, our own copies of
  seeds, shared secrets and pre-drawn randomness, incoming FFI `secret_key`
  buffers, and the backends zeroize their expanded keys on drop. Best effort:
  `ml-kem` takes the seed by value, and the compiler may copy or spill values
  where `zeroize` cannot reach them. The `Vec` handed to the
  caller, and every copy a platform binding makes of it, such as a Kotlin
  `ByteArray`, is the caller's to clear. Over the UniFFI boundary that copy is
  unavoidable today. Treat secret keys as hot memory and clear them yourself.
  This is the contract, not a defect awaiting a fix: a byte-oriented FFI
  surface is what makes the core portable, and the cost is that lifetime
  management past the boundary belongs to the caller.
- **Keys live in application memory, not in secure hardware.** This is an
  in-process implementation. It offers nothing equivalent to the Secure
  Enclave, StrongBox, or biometric gating, and it never will; an application
  that needs keys which never enter its own address space needs a platform
  API, not this library. The boundary between the two is open question 3 in
  [`docs/REPORT.md`](docs/REPORT.md) §6.
- Only ML-DSA and ML-KEM are offered; no other post-quantum scheme is. Every
  NIST parameter set of those two is available, each behind its own build
  feature, so an application links only the sets it calls.
- `SigScheme::sign` is the hedged (randomized) mode, FIPS 204's default. The
  deterministic mode is reachable as `MlDsa65Scheme::sign_deterministic`; it is
  more exposed to fault-injection attacks and is offered only for protocols
  that require reproducible signature bytes.

### Where testing has been narrow

- **The FFI boundary is tested on one phone and an emulator.** The Android AAR
  (`android/`) is exercised end to end by instrumented tests that load the
  `.so` from an APK and cross JNI through the generated bindings (including the
  NIST ACVP sigVer vectors), and by an R8-minified sample app. Both pass on a
  Snapdragon 680 phone (arm64-v8a, Android 13) and, in CI, on an x86_64 Android 14
  emulator. The instrumented tests also pass as `armeabi-v7a` on that phone. One
  phone is not a device matrix.
- **The Apple boundary has run only in part on a physical device.** The XCFramework is
  built in CI and the Swift boundary tests, which mirror the Android ones case
  for case, pass on an iOS Simulator. That simulator is **x86_64**: the
  `aarch64-apple-ios` slice has run on one Apple A15 device through the sample
  app, which covers ML-DSA-65 and ML-KEM-768 and not the whole suite.
