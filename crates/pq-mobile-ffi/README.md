# pq-mobile-ffi

The UniFFI surface of [pq-mobile](https://github.com/armaxlab/pq-mobile): ML-DSA
(FIPS 204) and ML-KEM (FIPS 203) as flat functions such as `mldsa65_sign` and
`mlkem768_decapsulate`, from which the Kotlin and Swift bindings are generated.

You need this crate to build a native library of your own, for example one that
carries a single parameter set:

```toml
[dependencies]
pq-mobile-ffi = { version = "1", default-features = false, features = ["mldsa-65"] }
```

```rust,ignore
// In your cdylib or staticlib, exports the functions of the sets you chose.
pq_mobile_ffi::uniffi_reexport_scaffolding!();
```

For an Android or iOS app, use the ready-made AAR or XCFramework from the
[releases](https://github.com/armaxlab/pq-mobile/releases). For Rust code, use
`pq-mobile-core`. Randomness comes from the operating system.

Neither this crate nor the crates it wraps have been independently audited.
[SECURITY.md](https://github.com/armaxlab/pq-mobile/blob/main/SECURITY.md) lists what
has been tested and what has not.

Licensed under MIT or Apache-2.0, at your option.
