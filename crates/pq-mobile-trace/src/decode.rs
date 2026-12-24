//! The part of the A64 instruction set the trace needs to understand: which
//! registers form a memory address, and which feed a division.
//!
//! Encodings are from the Arm Architecture Reference Manual, "A64 instruction
//! set encoding".

/// What an instruction exposes besides its own address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exposed {
    /// Nothing further: arithmetic, branches, PC-relative loads.
    Nothing,
    /// A memory access through this base register.
    Base(u8),
    /// A memory access through base plus index register.
    BaseIndex(u8, u8),
    /// An integer division of these two registers. Its latency depends on the
    /// operand values on most cores, the KyberSlash class of leak.
    Divide(u8, u8),
    /// Something the trace cannot follow, with its name. The run fails rather
    /// than leave a gap in what was checked.
    Unsupported(&'static str),
}

/// Classifies one instruction word. Register 31 means SP as a base and the
/// zero register everywhere else.
pub fn decode(insn: u32) -> Exposed {
    let reg = |shift: u32| ((insn >> shift) & 31) as u8;
    let (rt, rn, rm) = (reg(0), reg(5), reg(16));

    // UDIV / SDIV, 32 and 64 bit.
    if insn & 0x7FE0_F800 == 0x1AC0_0800 {
        return Exposed::Divide(rn, rm);
    }
    if insn & 0xFFE0_001F == 0xD400_0001 {
        return Exposed::Unsupported("system call");
    }
    // SVE and SME: op0 = 0010 and 0000 with bit 31 set. Their memory operands
    // are not decoded here.
    if insn & 0x1E00_0000 == 0x0400_0000 || insn & 0x9E00_0000 == 0x8000_0000 {
        return Exposed::Unsupported("SVE or SME instruction");
    }
    // DC ZVA, Xt: zeroes a cache block at the address in Xt.
    if insn & 0xFFFF_FFE0 == 0xD50B_7420 {
        return Exposed::Base(rt);
    }
    // Loads and stores: op0 = x1x0 (bits 28..25), SIMD and prefetch included.
    if insn & 0x0A00_0000 != 0x0800_0000 {
        return Exposed::Nothing;
    }
    // LDXR/STXR and the pair and acquire/release forms. A debug exception
    // clears the monitor, so their retry loops never finish when stepped.
    if insn & 0x3F80_0000 == 0x0800_0000 {
        return Exposed::Unsupported("load/store-exclusive");
    }
    // CPY* and SET* (FEAT_MOPS): two addresses and a length.
    if insn & 0x3B20_0C00 == 0x1900_0400 {
        return Exposed::Unsupported("memory copy instruction");
    }
    // LDR (literal): PC-relative, so the instruction address already fixes it.
    if insn & 0x3B00_0000 == 0x1800_0000 {
        return Exposed::Nothing;
    }
    // Register offset: size 111 V 00 opc 1 Rm option S 10 Rn Rt.
    if insn & 0x3B20_0C00 == 0x3820_0800 {
        return Exposed::BaseIndex(rn, rm);
    }
    // Every other form is base plus immediate, or updates the base register,
    // which then shows up at its next use.
    Exposed::Base(rn)
}

/// The address the next instruction must have, or `None` for the
/// pointer-authenticating branches, whose target is not a plain register.
///
/// `x` reads a register with 31 as zero; `nzcv` is PSTATE bits 31..28. The
/// tracer checks every step against this, because kernels occasionally run two
/// instructions in one step.
pub fn next_pc(insn: u32, pc: u64, x: impl Fn(u8) -> u64, nzcv: u32) -> Option<u64> {
    let reg = |shift: u32| x(((insn >> shift) & 31) as u8);
    // A signed word offset of `bits` bits starting at bit `low`.
    let target = |low: u32, bits: u32| {
        let field = ((insn >> low) << (32 - bits)) as i32 >> (32 - bits);
        pc.wrapping_add_signed(i64::from(field) * 4)
    };
    let when = |taken: bool, to: u64| Some(if taken { to } else { pc.wrapping_add(4) });
    let inverted = insn & (1 << 24) != 0;

    if insn & 0x7C00_0000 == 0x1400_0000 {
        return Some(target(0, 26)); // B, BL
    }
    if insn & 0xFF00_0000 == 0x5400_0000 {
        return when(holds(insn & 15, nzcv), target(5, 19)); // B.cond
    }
    if insn & 0x7E00_0000 == 0x3400_0000 {
        let mask = if insn >> 31 == 1 {
            u64::MAX
        } else {
            0xFFFF_FFFF
        };
        return when((reg(0) & mask == 0) != inverted, target(5, 19)); // CBZ, CBNZ
    }
    if insn & 0x7E00_0000 == 0x3600_0000 {
        let bit = ((insn >> 31) << 5) | ((insn >> 19) & 31);
        return when((reg(0) >> bit & 1 == 0) != inverted, target(5, 14)); // TBZ, TBNZ
    }
    if insn & 0xFF9F_FC1F == 0xD61F_0000 {
        return Some(reg(5)); // BR, BLR, RET
    }
    if insn & 0xFE00_0000 == 0xD600_0000 {
        return None;
    }
    Some(pc.wrapping_add(4))
}

/// Whether condition code `cond` holds for these flags.
fn holds(cond: u32, nzcv: u32) -> bool {
    let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
    let base = match cond >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => return true, // AL and NV both mean always
    };
    base != (cond & 1 == 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Words as printed by `llvm-mc -triple=aarch64 -show-encoding`.
    #[test]
    fn addresses() {
        assert_eq!(decode(0xF940_0420), Exposed::Base(1)); // ldr x0, [x1, #8]
        assert_eq!(decode(0xA9BF_7BFD), Exposed::Base(31)); // stp x29, x30, [sp, #-16]!
        assert_eq!(decode(0x3862_6820), Exposed::BaseIndex(1, 2)); // ldrb w0, [x1, x2]
        assert_eq!(decode(0x3CE2_6820), Exposed::BaseIndex(1, 2)); // ldr q0, [x1, x2]
        assert_eq!(decode(0x4C40_7020), Exposed::Base(1)); // ld1 { v0.16b }, [x1]
        assert_eq!(decode(0x5800_0040), Exposed::Nothing); // ldr x0, #8
        assert_eq!(decode(0xD50B_7423), Exposed::Base(3)); // dc zva, x3
    }

    #[test]
    fn division() {
        assert_eq!(decode(0x1AC2_0820), Exposed::Divide(1, 2)); // udiv w0, w1, w2
        assert_eq!(decode(0x9AC2_0C20), Exposed::Divide(1, 2)); // sdiv x0, x1, x2
        assert_eq!(decode(0x1AC2_2020), Exposed::Nothing); // lsl w0, w1, w2
    }

    #[test]
    fn everything_else() {
        assert_eq!(decode(0x88DF_FC20), Exposed::Base(1)); // ldar w0, [x1]
        assert_eq!(decode(0x8B02_0020), Exposed::Nothing); // add x0, x1, x2
        assert_eq!(decode(0x1A82_0020), Exposed::Nothing); // csel w0, w1, w2, eq
        assert_eq!(decode(0x4E22_8420), Exposed::Nothing); // add v0.16b, v1.16b, v2.16b
        assert_eq!(decode(0x5400_0040), Exposed::Nothing); // b.eq #8
        assert_eq!(decode(0xD65F_03C0), Exposed::Nothing); // ret
    }

    #[test]
    fn unsupported() {
        for insn in [
            0x885F_FC20, // ldaxr w0, [x1]
            0xD400_0001, // svc #0
            0xA540_A020, // ld1w { z0.s }, p0/z, [x1]
            0x1901_0440, // cpyfp [x0]!, [x1]!, x2!
        ] {
            assert!(matches!(decode(insn), Exposed::Unsupported(_)), "{insn:#x}");
        }
    }

    #[test]
    fn successors() {
        let zero = |_| 0;
        let at = |insn, nzcv| next_pc(insn, 0x1000, zero, nzcv);
        assert_eq!(at(0x8B02_0020, 0), Some(0x1004)); // add
        assert_eq!(at(0x1400_0002, 0), Some(0x1008)); // b #8
        assert_eq!(at(0x97FF_FFFF, 0), Some(0x0FFC)); // bl #-4
        assert_eq!(at(0x5400_0040, 4), Some(0x1008)); // b.eq #8, Z set
        assert_eq!(at(0x5400_0040, 0), Some(0x1004)); // b.eq #8, Z clear
        assert_eq!(at(0x54FF_FFE1, 0), Some(0x0FFC)); // b.ne #-4, Z clear
        assert_eq!(at(0x5400_0048, 2), Some(0x1008)); // b.hi #8, C and not Z
        assert_eq!(at(0x5400_0048, 6), Some(0x1004)); // b.hi #8, C and Z
        assert_eq!(at(0x5400_004B, 8), Some(0x1008)); // b.lt #8, N != V
        assert_eq!(at(0x5400_004C, 9), Some(0x1008)); // b.gt #8, N == V
        assert_eq!(at(0xB400_0040, 0), Some(0x1008)); // cbz x0, #8
        assert_eq!(at(0xB500_0040, 0), Some(0x1004)); // cbnz x0, #8
        assert_eq!(at(0xD65F_0BFF, 0), None); // retaa

        // The 32-bit form ignores the upper half of the register.
        let high = |_| 1u64 << 32;
        assert_eq!(next_pc(0x3400_0040, 0, high, 0), Some(8)); // cbz w0, #8
        assert_eq!(next_pc(0xB400_0040, 0, high, 0), Some(4)); // cbz x0, #8
        assert_eq!(next_pc(0xB700_0040, 0, high, 0), Some(8)); // tbnz x0, #32, #8
        assert_eq!(next_pc(0xB600_0040, 0, high, 0), Some(4)); // tbz x0, #32, #8

        let lr = |r| if r == 30 { 0x4000 } else { 0 };
        assert_eq!(next_pc(0xD65F_03C0, 0, lr, 0), Some(0x4000)); // ret
        assert_eq!(next_pc(0xD63F_03C0, 0, lr, 0), Some(0x4000)); // blr x30
    }
}
