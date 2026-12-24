//! Forks a child per input, single-steps it, and records its trace.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::decode::{decode, next_pc, Exposed};

const ARENA_LEN: usize = 1 << 20;

/// Page-aligned storage the child allocates from.
#[repr(C, align(4096))]
struct Arena(UnsafeCell<[u8; ARENA_LEN]>);
// SAFETY: only a forked child touches it, and that child has one thread.
unsafe impl Sync for Arena {}

static ARENA: Arena = Arena(UnsafeCell::new([0; ARENA_LEN]));
static NEXT: AtomicUsize = AtomicUsize::new(0);
static IN_CHILD: AtomicBool = AtomicBool::new(false);

/// Where the child places its input: page-aligned, because `memcpy` picks its
/// path by alignment.
static INPUT: Arena = Arena(UnsafeCell::new([0; ARENA_LEN]));

/// The system allocator in the parent, a bump arena in the child. The system
/// allocator takes locks with load/store-exclusive loops, which cannot be
/// single-stepped, and its addresses depend on earlier allocations.
struct TraceAlloc;

// SAFETY: outside the child everything is forwarded to `System`. Inside it,
// each block is a fresh aligned range of ARENA, or null when it is used up.
unsafe impl GlobalAlloc for TraceAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if !IN_CHILD.load(Ordering::Relaxed) {
            return System.alloc(layout);
        }
        let start = NEXT
            .load(Ordering::Relaxed)
            .next_multiple_of(layout.align());
        let end = start + layout.size();
        if end > ARENA_LEN || layout.align() > 4096 {
            return std::ptr::null_mut();
        }
        NEXT.store(end, Ordering::Relaxed);
        ARENA.0.get().cast::<u8>().add(start)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if !IN_CHILD.load(Ordering::Relaxed) {
            System.dealloc(ptr, layout);
        }
    }
}

#[global_allocator]
static ALLOC: TraceAlloc = TraceAlloc;

/// One executed instruction: its address and the register values it exposes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub pc: u64,
    pub insn: u32,
    pub exposed: [u64; 2],
}

/// `struct user_pt_regs` of the arm64 kernel ABI.
#[repr(C)]
#[derive(Default)]
struct Regs {
    x: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

const NT_PRSTATUS: usize = 1;

/// How a trace ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The operation returned, or `visit` asked to stop.
    Done,
    /// The kernel ran two instructions in one step, so the trace has a gap.
    /// It says nothing about the program and has to be repeated.
    Slipped,
}

/// The trace covers what runs between these two calls. Their addresses mark
/// the start and the end; different bodies keep the linker from merging them.
#[inline(never)]
extern "C" fn begin() {
    std::hint::black_box(1);
}

#[inline(never)]
extern "C" fn finish() {
    std::hint::black_box(2);
}

/// Runs `op(input)` in a forked child and calls `visit` for every instruction
/// it executes. `visit` returns false to stop early.
pub fn trace(
    op: &dyn Fn(&[u8]),
    input: &[u8],
    code: &mut HashMap<u64, u32>,
    mut visit: impl FnMut(Step) -> bool,
) -> io::Result<End> {
    assert!(input.len() <= ARENA_LEN);
    // SAFETY: this process is single-threaded, so the child may run any code.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    if pid == 0 {
        // SAFETY: the child has one thread and nothing else refers to INPUT.
        let input = unsafe {
            let slot = INPUT.0.get().cast::<u8>();
            slot.copy_from_nonoverlapping(input.as_ptr(), input.len());
            std::slice::from_raw_parts(slot, input.len())
        };
        IN_CHILD.store(true, Ordering::Relaxed);
        // SAFETY: plain system calls; the parent waits for the stop.
        unsafe {
            libc::ptrace(libc::PTRACE_TRACEME, 0, 0usize, 0usize);
            libc::raise(libc::SIGSTOP);
            begin();
            op(input);
            finish();
            libc::_exit(0);
        }
    }

    let result = follow(pid, code, &mut visit);
    // SAFETY: `pid` is our own child, not yet reaped.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    result
}

/// Waits for the next stop and returns its signal.
fn wait_stop(pid: libc::pid_t) -> io::Result<i32> {
    let mut status = 0;
    // SAFETY: `status` is a valid out-pointer.
    if unsafe { libc::waitpid(pid, &mut status, 0) } != pid {
        return Err(io::Error::last_os_error());
    }
    if !libc::WIFSTOPPED(status) {
        return Err(io::Error::other("child ended before the operation did"));
    }
    Ok(libc::WSTOPSIG(status))
}

fn follow(
    pid: libc::pid_t,
    code: &mut HashMap<u64, u32>,
    visit: &mut dyn FnMut(Step) -> bool,
) -> io::Result<End> {
    if wait_stop(pid)? != libc::SIGSTOP {
        return Err(io::Error::other("child did not reach the start marker"));
    }
    let mut regs = Regs::default();
    let mut expected = None;
    let (begin, finish) = (begin as *const () as u64, finish as *const () as u64);
    let mut started = false;
    loop {
        let mut iov = libc::iovec {
            iov_base: std::ptr::from_mut(&mut regs).cast(),
            iov_len: size_of::<Regs>(),
        };
        // SAFETY: `iov` describes `regs`, which has the kernel's layout.
        if unsafe { libc::ptrace(libc::PTRACE_GETREGSET, pid, NT_PRSTATUS, &mut iov) } < 0 {
            return Err(io::Error::last_os_error());
        }

        if expected.is_some_and(|pc| pc != regs.pc) {
            return Ok(End::Slipped);
        }

        started |= regs.pc == begin;
        if regs.pc == finish {
            // Without a start, the slipped step was the one onto `begin`.
            return Ok(if started { End::Done } else { End::Slipped });
        }

        let insn = match code.get(&regs.pc) {
            Some(insn) => *insn,
            None => {
                let insn = peek(pid, regs.pc)?;
                code.insert(regs.pc, insn);
                insn
            }
        };
        let base = |r: u8| if r == 31 { regs.sp } else { regs.x[r as usize] };
        let value = |r: u8| if r == 31 { 0 } else { regs.x[r as usize] };
        let exposed = match decode(insn) {
            _ if !started => [0, 0],
            Exposed::Nothing => [0, 0],
            Exposed::Base(n) => [base(n), 0],
            Exposed::BaseIndex(n, m) => [base(n), value(m)],
            Exposed::Divide(n, m) => [value(n), value(m)],
            Exposed::Unsupported(what) => {
                return Err(io::Error::other(format!(
                    "{what} at {:#x} cannot be traced",
                    regs.pc
                )))
            }
        };
        if started
            && !visit(Step {
                pc: regs.pc,
                insn,
                exposed,
            })
        {
            return Ok(End::Done);
        }

        // Before `begin` the child is still returning from `raise`, where every
        // system call adds a stop of its own.
        if started {
            expected = next_pc(insn, regs.pc, value, (regs.pstate >> 28) as u32);
        }

        // SAFETY: `pid` is stopped and traced by us.
        if unsafe { libc::ptrace(libc::PTRACE_SINGLESTEP, pid, 0usize, 0usize) } < 0 {
            return Err(io::Error::last_os_error());
        }
        match wait_stop(pid)? {
            libc::SIGTRAP => {}
            other => return Err(io::Error::other(format!("child got signal {other}"))),
        }
    }
}

/// Reads one instruction. Goes through ptrace rather than our own memory,
/// because Android maps some system libraries execute-only.
fn peek(pid: libc::pid_t, pc: u64) -> io::Result<u32> {
    let aligned = pc & !7;
    let mut word = 0u64;
    // The raw system call stores the word; the libc wrapper returns it and
    // makes -1 ambiguous.
    // SAFETY: `word` is a valid out-pointer for one long.
    let r = unsafe {
        libc::syscall(
            libc::SYS_ptrace,
            libc::PTRACE_PEEKTEXT as usize,
            pid as usize,
            aligned as usize,
            std::ptr::from_mut(&mut word),
        )
    };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((word >> ((pc & 4) * 8)) as u32)
}
