//! The operations under test, their secret inputs, and the controls.

use std::collections::HashMap;
use std::hint::black_box;
use std::process::ExitCode;

use ml_kem::kem::{Ciphertext, Decapsulate};
#[allow(deprecated)] // see `decaps_key!`
use ml_kem::ExpandedKeyEncoding;
use ml_kem::{DecapsulationKey, MlKem1024, MlKem512, MlKem768};
use pq_mobile_core::{
    CryptoRng, Error, KemScheme, MlKem1024Scheme, MlKem512Scheme, MlKem768Scheme,
};

use crate::decode::{decode, Exposed};
use crate::tracer::{trace, End, Step};

/// SplitMix64: reproducible test inputs, not a CSPRNG.
struct TestRng(u64);

impl CryptoRng for TestRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        for chunk in dest.chunks_mut(8) {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes()[..chunk.len()]);
        }
        Ok(())
    }
}

impl TestRng {
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        self.fill_bytes(&mut v).unwrap();
        v
    }
}

/// Hands the traced input to encapsulation as its message `m`.
struct FixedRng<'a>(&'a [u8]);

impl CryptoRng for FixedRng<'_> {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Error> {
        dest.copy_from_slice(&self.0[..dest.len()]);
        Ok(())
    }
}

type Op = Box<dyn Fn(&[u8])>;

struct Case {
    op: Op,
    inputs: Vec<Vec<u8>>,
}

/// What a test has to show for the run to count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// Same trace for every input.
    Same,
    /// The traces differ first in this way; anything else means the tool is
    /// blind to that kind of leak.
    Differs(Kind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    ControlFlow,
    Address,
    Division,
}

const TESTS: &[(&str, Expect)] = &[
    ("control-null", Expect::Same),
    ("control-branch", Expect::Differs(Kind::ControlFlow)),
    ("control-lookup", Expect::Differs(Kind::Address)),
    ("control-divide", Expect::Differs(Kind::Division)),
    ("decaps-ct-512", Expect::Same),
    ("decaps-ct-768", Expect::Same),
    ("decaps-ct-1024", Expect::Same),
    ("decaps-key-512", Expect::Same),
    ("decaps-key-768", Expect::Same),
    ("decaps-key-1024", Expect::Same),
    ("encaps-m-512", Expect::Same),
    ("encaps-m-768", Expect::Same),
    ("encaps-m-1024", Expect::Same),
];

/// One key, many ciphertexts, through the public pq-mobile API. Cycles through
/// valid ones (each hides a different secret `m`), valid ones with one bit
/// flipped, uniformly random ones (both take implicit rejection), and constant
/// bytes that push every coefficient to one end of its range.
fn decaps_ct<S: KemScheme>(rng: &mut TestRng, n: usize) -> Case {
    let (pk, sk) = S::keypair(rng).unwrap();
    let inputs = (0..n)
        .map(|i| {
            let mut ct = S::encapsulate(rng, &pk).unwrap().0;
            match i % 4 {
                1 => {
                    let r = rng.bytes(4);
                    let at = u16::from_le_bytes([r[0], r[1]]) as usize % ct.len();
                    ct[at] ^= 1 << (r[2] & 7);
                }
                2 => ct = rng.bytes(ct.len()),
                3 => ct.fill([0x00, 0xFF, 0x55, 0xAA][i / 4 % 4]),
                _ => {}
            }
            ct
        })
        .collect();
    let op = move |ct: &[u8]| {
        black_box(S::decapsulate(black_box(&sk), black_box(ct)).unwrap());
    };
    Case {
        op: Box::new(op),
        inputs,
    }
}

/// One public key, one ciphertext, many secret keys: the secret vector `s` and
/// the rejection secret `z` change while the public half stays the same. Key
/// generation cannot express this (one seed fixes both halves, and expanding
/// the public matrix legitimately depends on its public seed), so this case
/// edits the FIPS 203 expanded form, `s || ek || H(ek) || z`.
macro_rules! decaps_key {
    ($params:ty, $scheme:ty, $rng:expr, $n:expr) => {{
        let rng: &mut TestRng = $rng;
        let expanded = |seed: &[u8]| {
            let seed: [u8; 64] = seed.try_into().unwrap();
            #[allow(deprecated)]
            let bytes = DecapsulationKey::<$params>::from_seed(seed.into()).to_expanded_bytes();
            bytes[..].to_vec()
        };
        let (pk, sk) = <$scheme>::keypair(rng).unwrap();
        let ct = <$scheme>::encapsulate(rng, &pk).unwrap().0;
        let ct = Ciphertext::<$params>::try_from(&ct[..]).unwrap();
        let own = expanded(&sk);
        let secret_len = <$scheme>::PUBLIC_KEY_LEN - 32;
        let inputs = (0..$n)
            .map(|i| {
                let mut key = own.clone();
                if i > 0 {
                    let other = expanded(&rng.bytes(64));
                    key[..secret_len].copy_from_slice(&other[..secret_len]);
                    let z = key.len() - 32;
                    key[z..].copy_from_slice(&other[z..]);
                }
                key
            })
            .collect();
        let op = move |key: &[u8]| {
            #[allow(deprecated)]
            let dk = DecapsulationKey::<$params>::from_expanded(key.try_into().unwrap()).unwrap();
            black_box(dk.decapsulate(black_box(&ct)));
        };
        Case {
            op: Box::new(op),
            inputs,
        }
    }};
}

/// One public key, many messages `m`, the secret the shared key comes from.
fn encaps_m<S: KemScheme>(rng: &mut TestRng, n: usize) -> Case {
    let (pk, _) = S::keypair(rng).unwrap();
    let inputs = (0..n)
        .map(|i| match i {
            1 => vec![0x00; 32],
            2 => vec![0xFF; 32],
            _ => rng.bytes(32),
        })
        .collect();
    let op = move |m: &[u8]| {
        black_box(S::encapsulate(&mut FixedRng(m), black_box(&pk)).unwrap());
    };
    Case {
        op: Box::new(op),
        inputs,
    }
}

/// Decapsulation followed by a deliberate mistake on the shared secret.
fn control(rng: &mut TestRng, n: usize, mistake: fn(&[u8])) -> Case {
    let (pk, sk) = MlKem768Scheme::keypair(rng).unwrap();
    let inputs = (0..n)
        .map(|_| MlKem768Scheme::encapsulate(rng, &pk).unwrap().0)
        .collect();
    let op = move |ct: &[u8]| {
        let ss = MlKem768Scheme::decapsulate(black_box(&sk), black_box(ct)).unwrap();
        mistake(black_box(&ss));
    };
    Case {
        op: Box::new(op),
        inputs,
    }
}

fn leak_branch(ss: &[u8]) {
    // A data-dependent loop length: the classic early-exit compare.
    let mut i = 0;
    while i < ss.len() && black_box(ss[i]) & 1 == 0 {
        i += 1;
    }
    black_box(i);
}

fn leak_lookup(ss: &[u8]) {
    static TABLE: [u8; 256] = [7; 256];
    black_box(black_box(&TABLE)[ss[0] as usize]);
}

fn leak_divide(ss: &[u8]) {
    let x = u32::from_le_bytes([ss[0], ss[1], ss[2], ss[3]]);
    black_box(black_box(x) / black_box(3329));
}

fn build(name: &str, n: usize, seed: u64) -> Case {
    let rng = &mut TestRng(seed);
    match name {
        "control-null" => {
            let mut case = decaps_ct::<MlKem768Scheme>(rng, n);
            let first = case.inputs[0].clone();
            case.inputs.fill(first);
            case
        }
        "control-branch" => control(rng, n, leak_branch),
        "control-lookup" => control(rng, n, leak_lookup),
        "control-divide" => control(rng, n, leak_divide),
        "decaps-ct-512" => decaps_ct::<MlKem512Scheme>(rng, n),
        "decaps-ct-768" => decaps_ct::<MlKem768Scheme>(rng, n),
        "decaps-ct-1024" => decaps_ct::<MlKem1024Scheme>(rng, n),
        "decaps-key-512" => decaps_key!(MlKem512, MlKem512Scheme, rng, n),
        "decaps-key-768" => decaps_key!(MlKem768, MlKem768Scheme, rng, n),
        "decaps-key-1024" => decaps_key!(MlKem1024, MlKem1024Scheme, rng, n),
        "encaps-m-512" => encaps_m::<MlKem512Scheme>(rng, n),
        "encaps-m-768" => encaps_m::<MlKem768Scheme>(rng, n),
        "encaps-m-1024" => encaps_m::<MlKem1024Scheme>(rng, n),
        _ => unreachable!("names come from TESTS"),
    }
}

/// `address` as `module+offset`, for `llvm-addr2line` on an unstripped build.
fn locate(address: u64) -> String {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let mut bases: HashMap<&str, u64> = HashMap::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let range = fields.next().unwrap_or_default();
        let Some(path) = fields.nth(4) else { continue };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let parse = |s| u64::from_str_radix(s, 16).unwrap_or(0);
        let base = *bases.entry(path).or_insert(parse(start));
        if (parse(start)..parse(end)).contains(&address) {
            let file = path.rsplit('/').next().unwrap_or(path);
            return format!("{file}+{:#x}", address - base);
        }
    }
    format!("{address:#x}")
}

struct Difference {
    input: usize,
    step: usize,
    kind: Kind,
    at: u64,
}

struct Outcome {
    reference: Vec<Step>,
    /// First difference of every input whose trace is not the reference.
    differences: Vec<Difference>,
    /// Runs repeated because the kernel slipped a step.
    repeated: usize,
}

/// A slip hits roughly one run in ten on the phone this was written on; this
/// many in one test means single-stepping does not work here.
const MAX_REPEATS: usize = 200;

fn run_case(case: &Case) -> std::io::Result<Outcome> {
    let mut code = HashMap::new();
    // One untraced call, so that lazy initialisation such as CPU feature
    // detection has happened before the first fork.
    (case.op)(&case.inputs[0]);

    let mut reference: Vec<Step> = Vec::new();
    let mut differences = Vec::new();
    let mut repeated = 0;
    for (input, bytes) in case.inputs.iter().enumerate() {
        let (step, difference) = loop {
            let mut step = 0;
            let mut difference = None;
            if input == 0 {
                reference.clear();
            }
            let end = trace(&*case.op, bytes, &mut code, |now| {
                if input == 0 {
                    reference.push(now);
                    return true;
                }
                let kind = match reference.get(step) {
                    Some(then) if *then == now => {
                        step += 1;
                        return true;
                    }
                    Some(then) if then.pc == now.pc => match decode(now.insn) {
                        Exposed::Divide(..) => Kind::Division,
                        _ => Kind::Address,
                    },
                    _ => Kind::ControlFlow,
                };
                // For control flow the culprit is the instruction before.
                let at = match kind {
                    Kind::ControlFlow if step > 0 => reference[step - 1].pc,
                    _ => now.pc,
                };
                difference = Some(Difference {
                    input,
                    step,
                    kind,
                    at,
                });
                false
            })?;
            if end == End::Done {
                break (step, difference);
            }
            repeated += 1;
            if repeated > MAX_REPEATS {
                return Err(std::io::Error::other("too many slipped steps"));
            }
        };
        if input > 0 && difference.is_none() && step != reference.len() {
            return Err(std::io::Error::other("trace ended early"));
        }
        differences.extend(difference);
    }
    Ok(Outcome {
        reference,
        differences,
        repeated,
    })
}

pub fn run() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let which = args.next().unwrap_or_else(|| "all".into());
    let parsed = (
        args.next().map_or(Ok(8), |s| s.parse::<usize>()),
        args.next().map_or(Ok(1), |s| s.parse::<u64>()),
    );
    let selected: Vec<_> = TESTS
        .iter()
        .filter(|(name, _)| which == "all" || which == *name)
        .collect();
    let (Ok(n @ 2..), Ok(seed)) = parsed else {
        eprintln!("usage: pq-mobile-trace <test|all> [inputs >= 2] [seed]");
        return ExitCode::from(2);
    };
    if selected.is_empty() {
        eprintln!("unknown test {which}; one of:");
        TESTS.iter().for_each(|(name, _)| eprintln!("  {name}"));
        return ExitCode::from(2);
    }

    let (mut leaked, mut unusable) = (false, false);
    for (name, expect) in selected {
        let outcome = match run_case(&build(name, n, seed)) {
            Ok(outcome) => outcome,
            Err(e) => {
                println!("{name:<16} ERROR {e}");
                unusable = true;
                continue;
            }
        };
        let count = |f: fn(Exposed) -> bool| {
            outcome
                .reference
                .iter()
                .filter(|s| f(decode(s.insn)))
                .count()
        };
        let verdict = match (expect, outcome.differences.first()) {
            (Expect::Same, None) => "ok: identical traces",
            (Expect::Same, Some(_)) => {
                // A null control that differs means the tool is broken, not
                // that anything leaks.
                if name.starts_with("control") {
                    unusable = true;
                } else {
                    leaked = true;
                }
                "FAIL: trace depends on the input"
            }
            (Expect::Differs(kind), Some(d)) if d.kind == *kind => "ok: planted leak found",
            (Expect::Differs(_), _) => {
                unusable = true;
                "FAIL: planted leak missed"
            }
        };
        println!(
            "{name:<16} inputs={n} seed={seed} instructions={} memory={} divisions={} repeated={} differing={}  {verdict}",
            outcome.reference.len(),
            count(|e| matches!(e, Exposed::Base(_) | Exposed::BaseIndex(..))),
            count(|e| matches!(e, Exposed::Divide(..))),
            outcome.repeated,
            outcome.differences.len(),
        );
        for d in outcome.differences.iter().take(4) {
            println!(
                "    input {} differs at step {}: {:?} at {}",
                d.input,
                d.step,
                d.kind,
                locate(d.at)
            );
        }
    }
    ExitCode::from(if unusable { 2 } else { u8::from(leaked) })
}
