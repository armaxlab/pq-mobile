//! Exact constant-time check for ML-KEM on aarch64.
//!
//! `pq-mobile-ct` measures time and asks whether two distributions differ. On
//! a phone that answer moves between sessions, because caches, predictors and
//! the scheduler contribute more than the effect being looked for. This tool
//! measures no time at all. It runs an operation one instruction at a time
//! under `ptrace` and records what the constant-time programming model says an
//! observer may learn:
//!
//! - the address of every instruction executed (all control flow),
//! - the base and index register of every load, store and prefetch (all
//!   memory addresses),
//! - both operands of every integer division (variable latency, KyberSlash).
//!
//! Two runs that differ only in a secret must give the same trace, element for
//! element. The comparison is exact, so there is no threshold, no noise, and
//! the same binary gives the same answer every time.
//!
//! Every input runs in a child forked from the same parent, so the address
//! space, stack depth and heap state are identical and addresses compare
//! directly. The child allocates from a private bump arena.
//!
//! What a pass does not show: instructions other than division whose latency
//! depends on their operands, power and EM leakage, speculative execution, and
//! inputs that were not run. It speaks for the machine code in this binary.
//!
//! Usage: `pq-mobile-trace <test|all> [inputs] [seed]`. Exit status: 0 pass, 1 a
//! trace depends on the secret, 2 a control failed or the run was unusable.

#![cfg_attr(
    not(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    )),
    allow(dead_code)
)]

mod decode;

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
mod cases;
#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "linux", target_os = "android")
))]
mod tracer;

fn main() -> std::process::ExitCode {
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    ))]
    return cases::run();

    #[cfg(not(all(
        target_arch = "aarch64",
        any(target_os = "linux", target_os = "android")
    )))]
    {
        eprintln!("pq-mobile-trace runs on aarch64 Linux and Android only");
        std::process::ExitCode::from(2)
    }
}
