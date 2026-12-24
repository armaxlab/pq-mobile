# pq-mobile-ffi

The [UniFFI](https://mozilla.github.io/uniffi-rs/) surface of
[pq-mobile](https://github.com/armaxlab/pq-mobile): ML-DSA (FIPS 204) and ML-KEM
(FIPS 203) as flat functions over byte arrays, from which the Kotlin and Swift bindings
are generated. Randomness comes from the operating system.

- **Android or iOS app:** use the ready-made AAR or XCFramework from the
  [releases](https://github.com/armaxlab/pq-mobile/releases).
- **Rust code:** use [`pq-mobile-core`](https://crates.io/crates/pq-mobile-core).
- **A native library of your own**, for example with a single parameter set or next to
  other UniFFI crates: use this crate.

```toml
[dependencies]
pq-mobile-ffi = { version = "1", default-features = false, features = ["mldsa-65"] }
```

```rust,ignore
// In your cdylib or staticlib, exports the functions of the sets you chose.
pq_mobile_ffi::uniffi_reexport_scaffolding!();
```

Then generate the bindings from that library with `uniffi-bindgen`. The bindings in the
pq-mobile repository describe a build with every set and do not fit a smaller one.

## Functions

Each function is named after its parameter set: `mldsa44_*`, `mldsa65_*`, `mldsa87_*`,
`mlkem512_*`, `mlkem768_*` and `mlkem1024_*`. Each set has a Cargo feature (`mldsa-44` to
`mlkem-1024`), and all are on by default. Use `mldsa65_*` and `mlkem768_*` unless you have a
reason not to.

Secret keys are seeds, 32 bytes for ML-DSA and 64 for ML-KEM. The copy you receive is
yours to clear.

`mldsa65_verify` and its siblings return `false` for a signature that does not verify and
an error only for malformed input, so check the result and not only the error.

## Status

From 1.0 on, names, arguments, results and byte formats change only in a new major
version. A minor release may add functions and `PqError` cases.

Neither this crate nor the crates it wraps have been independently audited.
[SECURITY.md](https://github.com/armaxlab/pq-mobile/blob/main/SECURITY.md) lists what has
been tested and what has not.

Licensed under MIT or Apache-2.0, at your option.
