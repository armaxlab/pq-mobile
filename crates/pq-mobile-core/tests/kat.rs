//! Known-Answer Tests against external, authoritative vectors.
//!
//! These check our wrapper's **key generation + public-key encoding** against
//! the published example key pairs from the IETF LAMPS working group
//! (`lamps-wg/dilithium-certificates`) for ML-DSA, and the matching `ml-kem`
//! crate example pair for ML-KEM. Each pair is a fixed seed and the public key
//! it must derive to, so passing proves our seed -> public-key path is
//! byte-for-byte correct against an outside source — not just self-consistent.
//!
//! On top of those, the NIST ACVP `keyGen` and `sigVer` vectors are replayed
//! for **every** parameter set of both schemes, not just category 3: 25 keyGen
//! cases each for ML-DSA-44/65/87 and ML-KEM-512/768/1024, and 15 sigVer cases
//! each for the three ML-DSA sets.
//!
//! The outputs are pinned as well, through the public API: ACVP `sigGen` in
//! both the deterministic and the hedged mode, and ACVP `encapDecap` with its
//! implicit rejection and encapsulation key check cases. These need the seeds
//! that NIST's `tr1` revision of the files added.
//!
//! Vectors live in `tests/vectors/` (see that folder's README for provenance).

#![cfg(any(
    feature = "mldsa-44",
    feature = "mldsa-65",
    feature = "mldsa-87",
    feature = "mlkem-512",
    feature = "mlkem-768",
    feature = "mlkem-1024"
))]

use pq_mobile_core::{CryptoRng, Error};

/// An RNG that replays a fixed byte string, for deterministic key generation
/// from a known seed. Panics (via slice bounds) if more bytes are requested
/// than the vector provides — which would mean the wrapper consumed randomness
/// in an unexpected way.
struct FixedRng<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> FixedRng<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
}

impl CryptoRng for FixedRng<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        let end = self.pos + dest.len();
        dest.copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(())
    }
}

/// Decode a hex field from a vector line. `"-"` denotes an empty byte string.
#[allow(dead_code)]
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    assert!(s.len().is_multiple_of(2), "odd-length hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

/// Iterate non-comment, non-empty lines of a vector file.
#[allow(dead_code)]
fn lines(data: &str) -> impl Iterator<Item = &str> {
    data.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

#[cfg(feature = "mldsa-65")]
#[test]
fn ml_dsa_65_keygen_kat() {
    use pq_mobile_core::{MlDsa65Scheme, SigScheme};

    let seed = include_bytes!("vectors/ml-dsa-65.seed");
    let expect_pk = include_bytes!("vectors/ml-dsa-65.pk");

    let (pk, sk) = MlDsa65Scheme::keypair(&mut FixedRng::new(seed)).unwrap();
    assert_eq!(&sk[..], &seed[..], "secret key must be the 32-byte seed");
    assert_eq!(
        &pk[..],
        &expect_pk[..],
        "ML-DSA-65 keyGen public key mismatch vs LAMPS vector"
    );
}

#[cfg(feature = "mlkem-768")]
#[test]
fn ml_kem_768_keygen_kat() {
    use pq_mobile_core::{KemScheme, MlKem768Scheme};

    let seed = include_bytes!("vectors/ml-kem-768.seed");
    let expect_ek = include_bytes!("vectors/ml-kem-768.ek");

    let (pk, sk) = MlKem768Scheme::keypair(&mut FixedRng::new(seed)).unwrap();
    assert_eq!(&sk[..], &seed[..], "secret key must be the 64-byte seed");
    assert_eq!(
        &pk[..],
        &expect_ek[..],
        "ML-KEM-768 keyGen encapsulation key mismatch vs example vector"
    );
}

// ---- NIST ACVP vectors (usnistgov/ACVP-Server) ----
//
// One generic helper per operation, instantiated for every parameter set. The
// point of a KAT is that it is the same check against an outside source, so
// running three copies of hand-written code would be three chances to make the
// check weaker for one set without noticing.

/// Replay an ACVP `keyGen` file through a signature scheme: `SEED PK` per line.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
fn sig_keygen_acvp<S: pq_mobile_core::SigScheme>(data: &str) {
    let mut n = 0;
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let seed = unhex(it.next().expect("seed field"));
        let expect_pk = unhex(it.next().expect("pk field"));
        let (pk, sk) = S::keypair(&mut FixedRng::new(&seed)).unwrap();
        assert_eq!(sk, seed, "{}: secret key must be the seed", S::NAME);
        assert_eq!(pk, expect_pk, "{} ACVP keyGen pk mismatch", S::NAME);
        n += 1;
    }
    assert!(
        n >= 25,
        "{}: expected the full ACVP keyGen set, got {n}",
        S::NAME
    );
}

/// Replay an ACVP `keyGen` file through a KEM: `SEED(d||z) EK` per line.
#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
fn kem_keygen_acvp<S: pq_mobile_core::KemScheme>(data: &str) {
    let mut n = 0;
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let seed = unhex(it.next().expect("seed field")); // d || z
        let expect_ek = unhex(it.next().expect("ek field"));
        let (ek, sk) = S::keypair(&mut FixedRng::new(&seed)).unwrap();
        assert_eq!(sk, seed, "{}: secret key must be the seed", S::NAME);
        assert_eq!(ek, expect_ek, "{} ACVP keyGen ek mismatch", S::NAME);
        n += 1;
    }
    assert!(
        n >= 25,
        "{}: expected the full ACVP keyGen set, got {n}",
        S::NAME
    );
}

/// Replay an ACVP `sigVer` file: `FLAG PK MSG CTX SIG` per line. The verdict
/// must match NIST's for every case, and the file must contain both verdicts —
/// a file of nothing but rejects would pass a wrapper that never verifies
/// anything at all.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
fn sig_sigver_acvp<S: pq_mobile_core::SigScheme>(data: &str) {
    let (mut pass, mut fail) = (0, 0);
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let flag = it.next().expect("flag field");
        let pk = unhex(it.next().expect("pk field"));
        let msg = unhex(it.next().expect("msg field"));
        let ctx = unhex(it.next().expect("ctx field"));
        let sig = unhex(it.next().expect("sig field"));

        let got = S::verify(&pk, &msg, &ctx, &sig).is_ok();
        let expect = flag == "1";
        assert_eq!(got, expect, "{} ACVP sigVer verdict mismatch", S::NAME);
        if expect {
            pass += 1;
        } else {
            fail += 1;
        }
    }
    assert!(
        pass > 0 && fail > 0,
        "{}: want both accept and reject cases (pass={pass}, fail={fail})",
        S::NAME
    );
}

#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_keygen_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    sig_keygen_acvp::<MlDsa44Scheme>(include_str!("vectors/acvp/ml-dsa-44-keygen.txt"));
    sig_keygen_acvp::<MlDsa65Scheme>(include_str!("vectors/acvp/ml-dsa-65-keygen.txt"));
    sig_keygen_acvp::<MlDsa87Scheme>(include_str!("vectors/acvp/ml-dsa-87-keygen.txt"));
}

/// `public_key` must agree with the same outside source as `keypair`: it is a
/// second route from seed to public key, and callers use it to restore keys.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_public_key_from_seed_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    type PublicKey = fn(&[u8]) -> Result<Vec<u8>, Error>;
    let sets: [(&str, PublicKey, &str); 3] = [
        (
            "ML-DSA-44",
            MlDsa44Scheme::public_key,
            include_str!("vectors/acvp/ml-dsa-44-keygen.txt"),
        ),
        (
            "ML-DSA-65",
            MlDsa65Scheme::public_key,
            include_str!("vectors/acvp/ml-dsa-65-keygen.txt"),
        ),
        (
            "ML-DSA-87",
            MlDsa87Scheme::public_key,
            include_str!("vectors/acvp/ml-dsa-87-keygen.txt"),
        ),
    ];
    for (name, public_key, data) in sets {
        let mut n = 0;
        for line in lines(data) {
            let (seed, expect_pk) = line.split_once(' ').expect("SEED PK");
            assert_eq!(
                public_key(&unhex(seed)).unwrap(),
                unhex(expect_pk),
                "{name} ACVP keyGen vector {n}"
            );
            n += 1;
        }
        assert!(n >= 25, "{name}: expected the full keyGen set, got {n}");
    }
}

#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
#[test]
fn ml_kem_keygen_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlKem1024Scheme, MlKem512Scheme, MlKem768Scheme};

    kem_keygen_acvp::<MlKem512Scheme>(include_str!("vectors/acvp/ml-kem-512-keygen.txt"));
    kem_keygen_acvp::<MlKem768Scheme>(include_str!("vectors/acvp/ml-kem-768-keygen.txt"));
    kem_keygen_acvp::<MlKem1024Scheme>(include_str!("vectors/acvp/ml-kem-1024-keygen.txt"));
}

#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_sigver_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    sig_sigver_acvp::<MlDsa44Scheme>(include_str!("vectors/acvp/ml-dsa-44-sigver.txt"));
    sig_sigver_acvp::<MlDsa65Scheme>(include_str!("vectors/acvp/ml-dsa-65-sigver.txt"));
    sig_sigver_acvp::<MlDsa87Scheme>(include_str!("vectors/acvp/ml-dsa-87-sigver.txt"));
}

/// `sign_deterministic` of a scheme: `(seed, msg, ctx)`.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
type DetSigner = fn(&[u8], &[u8], &[u8]) -> Result<Vec<u8>, Error>;

/// Replay an ACVP `sigGen` file: `RND SEED MSG CTX SIG` per line, byte for byte.
/// An empty `RND` is the deterministic mode; otherwise it is the randomness the
/// hedged mode must draw, all of it and nothing more.
#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
fn sig_siggen_acvp<S: pq_mobile_core::SigScheme>(sign_deterministic: DetSigner, data: &str) {
    let (mut deterministic, mut hedged) = (0, 0);
    for line in lines(data) {
        let mut it = line.split_whitespace();
        let rnd = unhex(it.next().expect("rnd field"));
        let seed = unhex(it.next().expect("seed field"));
        let msg = unhex(it.next().expect("msg field"));
        let ctx = unhex(it.next().expect("ctx field"));
        let expect = unhex(it.next().expect("sig field"));

        let got = if rnd.is_empty() {
            deterministic += 1;
            sign_deterministic(&seed, &msg, &ctx).unwrap()
        } else {
            hedged += 1;
            let mut rng = FixedRng::new(&rnd);
            let sig = S::sign(&mut rng, &seed, &msg, &ctx).unwrap();
            assert_eq!(rng.pos, rnd.len(), "{}: unused randomness", S::NAME);
            sig
        };
        assert!(got == expect, "{} ACVP sigGen mismatch", S::NAME);
    }
    assert_eq!(
        (deterministic, hedged),
        (15, 15),
        "{}: expected the full ACVP sigGen groups",
        S::NAME
    );
}

/// Replay the three ACVP `encapDecap` files of a KEM.
#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
fn kem_encap_decap_acvp<S: pq_mobile_core::KemScheme>(encap: &str, decap: &str, ek_check: &str) {
    // `EK M CT SS`: `M` is the randomness encapsulation must draw.
    let mut n = 0;
    for line in lines(encap) {
        let f: Vec<Vec<u8>> = line.split_whitespace().map(unhex).collect();
        let [ek, m, ct, ss] = &f[..] else {
            panic!("{}: want 4 encapsulation fields", S::NAME)
        };
        let mut rng = FixedRng::new(m);
        let (got_ct, got_ss) = S::encapsulate(&mut rng, ek).unwrap();
        assert_eq!(rng.pos, m.len(), "{}: unused randomness", S::NAME);
        assert!(&got_ct == ct, "{} ACVP ciphertext mismatch", S::NAME);
        assert_eq!(&got_ss, ss, "{} ACVP encapsulated secret", S::NAME);
        n += 1;
    }
    assert_eq!(n, 25, "{}: expected the full encapsulation group", S::NAME);

    // `FLAG SEED CT SS`: for a rejected ciphertext (flag 0), `SS` is the
    // implicit rejection secret, so it has to match there too.
    let (mut valid, mut rejected) = (0, 0);
    for line in lines(decap) {
        let mut it = line.split_whitespace();
        let flag = it.next().expect("flag field");
        let seed = unhex(it.next().expect("seed field"));
        let ct = unhex(it.next().expect("ct field"));
        let ss = unhex(it.next().expect("ss field"));
        assert_eq!(
            S::decapsulate(&seed, &ct).unwrap(),
            ss,
            "{} ACVP decapsulated secret (flag {flag})",
            S::NAME
        );
        if flag == "1" {
            valid += 1;
        } else {
            rejected += 1;
        }
    }
    assert_eq!(
        (valid, rejected),
        (5, 10),
        "{}: expected the full decapsulation group",
        S::NAME
    );

    // `FLAG EK`: keys with coefficients out of range must be refused.
    let (mut accepted, mut refused) = (0, 0);
    for line in lines(ek_check) {
        let (flag, ek) = line.split_once(' ').expect("FLAG EK");
        let got = S::encapsulate(&mut FixedRng::new(&[7; 32]), &unhex(ek));
        if flag == "1" {
            assert!(got.is_ok(), "{}: refused a valid key", S::NAME);
            accepted += 1;
        } else {
            assert_eq!(got.unwrap_err(), Error::InvalidPublicKey, "{}", S::NAME);
            refused += 1;
        }
    }
    assert_eq!(
        (accepted, refused),
        (5, 5),
        "{}: expected the full key check group",
        S::NAME
    );
}

#[cfg(all(feature = "mldsa-44", feature = "mldsa-65", feature = "mldsa-87"))]
#[test]
fn ml_dsa_siggen_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlDsa44Scheme, MlDsa65Scheme, MlDsa87Scheme};

    sig_siggen_acvp::<MlDsa44Scheme>(
        MlDsa44Scheme::sign_deterministic,
        include_str!("vectors/acvp/ml-dsa-44-siggen.txt"),
    );
    sig_siggen_acvp::<MlDsa65Scheme>(
        MlDsa65Scheme::sign_deterministic,
        include_str!("vectors/acvp/ml-dsa-65-siggen.txt"),
    );
    sig_siggen_acvp::<MlDsa87Scheme>(
        MlDsa87Scheme::sign_deterministic,
        include_str!("vectors/acvp/ml-dsa-87-siggen.txt"),
    );
}

#[cfg(all(feature = "mlkem-512", feature = "mlkem-768", feature = "mlkem-1024"))]
#[test]
fn ml_kem_encap_decap_acvp_all_parameter_sets() {
    use pq_mobile_core::{MlKem1024Scheme, MlKem512Scheme, MlKem768Scheme};

    kem_encap_decap_acvp::<MlKem512Scheme>(
        include_str!("vectors/acvp/ml-kem-512-encap.txt"),
        include_str!("vectors/acvp/ml-kem-512-decap.txt"),
        include_str!("vectors/acvp/ml-kem-512-ekcheck.txt"),
    );
    kem_encap_decap_acvp::<MlKem768Scheme>(
        include_str!("vectors/acvp/ml-kem-768-encap.txt"),
        include_str!("vectors/acvp/ml-kem-768-decap.txt"),
        include_str!("vectors/acvp/ml-kem-768-ekcheck.txt"),
    );
    kem_encap_decap_acvp::<MlKem1024Scheme>(
        include_str!("vectors/acvp/ml-kem-1024-encap.txt"),
        include_str!("vectors/acvp/ml-kem-1024-decap.txt"),
        include_str!("vectors/acvp/ml-kem-1024-ekcheck.txt"),
    );
}
