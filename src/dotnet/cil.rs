//! CIL (ECMA-335 Partition III) disassembler.
//!
//! Decodes a method body into `IL_XXXX: mnemonic operands` lines. Metadata
//! tokens are resolved against the assembly: methods and fields show their
//! owning type, type references show their full name, and `ldstr` decodes the
//! #US user-string heap. Unknown opcodes report an explicit error instead of
//! silently misreading the stream.
//!
//! The opcode table is generated from the Mono.Cecil opcode definitions
//! (ECMA-335 conformant); 191 one-byte and 28 two-byte opcodes are covered.

use crate::dotnet::parser::{Cell, DotnetAssembly, MethodBody};
use crate::error::{QuarryError, Result, err};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    InlineNone,
    ShortInlineI,
    InlineI,
    InlineI8,
    ShortInlineR,
    InlineR,
    ShortInlineBrTarget,
    InlineBrTarget,
    InlineSwitch,
    ShortInlineArg,
    InlineArg,
    ShortInlineVar,
    InlineVar,
    InlineMethod,
    InlineField,
    InlineType,
    InlineSig,
    InlineTok,
    InlineString,
}

fn one_byte_opcode(byte: u8) -> Option<(&'static str, Operand)> {
    match byte {
        0x00 => Some(("nop", Operand::InlineNone)),
        0x01 => Some(("break", Operand::InlineNone)),
        0x02 => Some(("ldarg.0", Operand::InlineNone)),
        0x03 => Some(("ldarg.1", Operand::InlineNone)),
        0x04 => Some(("ldarg.2", Operand::InlineNone)),
        0x05 => Some(("ldarg.3", Operand::InlineNone)),
        0x06 => Some(("ldloc.0", Operand::InlineNone)),
        0x07 => Some(("ldloc.1", Operand::InlineNone)),
        0x08 => Some(("ldloc.2", Operand::InlineNone)),
        0x09 => Some(("ldloc.3", Operand::InlineNone)),
        0x0a => Some(("stloc.0", Operand::InlineNone)),
        0x0b => Some(("stloc.1", Operand::InlineNone)),
        0x0c => Some(("stloc.2", Operand::InlineNone)),
        0x0d => Some(("stloc.3", Operand::InlineNone)),
        0x0e => Some(("ldarg.s", Operand::ShortInlineArg)),
        0x0f => Some(("ldarga.s", Operand::ShortInlineArg)),
        0x10 => Some(("starg.s", Operand::ShortInlineArg)),
        0x11 => Some(("ldloc.s", Operand::ShortInlineVar)),
        0x12 => Some(("ldloca.s", Operand::ShortInlineVar)),
        0x13 => Some(("stloc.s", Operand::ShortInlineVar)),
        0x14 => Some(("ldnull", Operand::InlineNone)),
        0x15 => Some(("ldc.i4.m1", Operand::InlineNone)),
        0x16 => Some(("ldc.i4.0", Operand::InlineNone)),
        0x17 => Some(("ldc.i4.1", Operand::InlineNone)),
        0x18 => Some(("ldc.i4.2", Operand::InlineNone)),
        0x19 => Some(("ldc.i4.3", Operand::InlineNone)),
        0x1a => Some(("ldc.i4.4", Operand::InlineNone)),
        0x1b => Some(("ldc.i4.5", Operand::InlineNone)),
        0x1c => Some(("ldc.i4.6", Operand::InlineNone)),
        0x1d => Some(("ldc.i4.7", Operand::InlineNone)),
        0x1e => Some(("ldc.i4.8", Operand::InlineNone)),
        0x1f => Some(("ldc.i4.s", Operand::ShortInlineI)),
        0x20 => Some(("ldc.i4", Operand::InlineI)),
        0x21 => Some(("ldc.i8", Operand::InlineI8)),
        0x22 => Some(("ldc.r4", Operand::ShortInlineR)),
        0x23 => Some(("ldc.r8", Operand::InlineR)),
        0x25 => Some(("dup", Operand::InlineNone)),
        0x26 => Some(("pop", Operand::InlineNone)),
        0x27 => Some(("jmp", Operand::InlineMethod)),
        0x28 => Some(("call", Operand::InlineMethod)),
        0x29 => Some(("calli", Operand::InlineSig)),
        0x2a => Some(("ret", Operand::InlineNone)),
        0x2b => Some(("br.s", Operand::ShortInlineBrTarget)),
        0x2c => Some(("brfalse.s", Operand::ShortInlineBrTarget)),
        0x2d => Some(("brtrue.s", Operand::ShortInlineBrTarget)),
        0x2e => Some(("beq.s", Operand::ShortInlineBrTarget)),
        0x2f => Some(("bge.s", Operand::ShortInlineBrTarget)),
        0x30 => Some(("bgt.s", Operand::ShortInlineBrTarget)),
        0x31 => Some(("ble.s", Operand::ShortInlineBrTarget)),
        0x32 => Some(("blt.s", Operand::ShortInlineBrTarget)),
        0x33 => Some(("bne.un.s", Operand::ShortInlineBrTarget)),
        0x34 => Some(("bge.un.s", Operand::ShortInlineBrTarget)),
        0x35 => Some(("bgt.un.s", Operand::ShortInlineBrTarget)),
        0x36 => Some(("ble.un.s", Operand::ShortInlineBrTarget)),
        0x37 => Some(("blt.un.s", Operand::ShortInlineBrTarget)),
        0x38 => Some(("br", Operand::InlineBrTarget)),
        0x39 => Some(("brfalse", Operand::InlineBrTarget)),
        0x3a => Some(("brtrue", Operand::InlineBrTarget)),
        0x3b => Some(("beq", Operand::InlineBrTarget)),
        0x3c => Some(("bge", Operand::InlineBrTarget)),
        0x3d => Some(("bgt", Operand::InlineBrTarget)),
        0x3e => Some(("ble", Operand::InlineBrTarget)),
        0x3f => Some(("blt", Operand::InlineBrTarget)),
        0x40 => Some(("bne.un", Operand::InlineBrTarget)),
        0x41 => Some(("bge.un", Operand::InlineBrTarget)),
        0x42 => Some(("bgt.un", Operand::InlineBrTarget)),
        0x43 => Some(("ble.un", Operand::InlineBrTarget)),
        0x44 => Some(("blt.un", Operand::InlineBrTarget)),
        0x45 => Some(("switch", Operand::InlineSwitch)),
        0x46 => Some(("ldind.i1", Operand::InlineNone)),
        0x47 => Some(("ldind.u1", Operand::InlineNone)),
        0x48 => Some(("ldind.i2", Operand::InlineNone)),
        0x49 => Some(("ldind.u2", Operand::InlineNone)),
        0x4a => Some(("ldind.i4", Operand::InlineNone)),
        0x4b => Some(("ldind.u4", Operand::InlineNone)),
        0x4c => Some(("ldind.i8", Operand::InlineNone)),
        0x4d => Some(("ldind.i", Operand::InlineNone)),
        0x4e => Some(("ldind.r4", Operand::InlineNone)),
        0x4f => Some(("ldind.r8", Operand::InlineNone)),
        0x50 => Some(("ldind.ref", Operand::InlineNone)),
        0x51 => Some(("stind.ref", Operand::InlineNone)),
        0x52 => Some(("stind.i1", Operand::InlineNone)),
        0x53 => Some(("stind.i2", Operand::InlineNone)),
        0x54 => Some(("stind.i4", Operand::InlineNone)),
        0x55 => Some(("stind.i8", Operand::InlineNone)),
        0x56 => Some(("stind.r4", Operand::InlineNone)),
        0x57 => Some(("stind.r8", Operand::InlineNone)),
        0x58 => Some(("add", Operand::InlineNone)),
        0x59 => Some(("sub", Operand::InlineNone)),
        0x5a => Some(("mul", Operand::InlineNone)),
        0x5b => Some(("div", Operand::InlineNone)),
        0x5c => Some(("div.un", Operand::InlineNone)),
        0x5d => Some(("rem", Operand::InlineNone)),
        0x5e => Some(("rem.un", Operand::InlineNone)),
        0x5f => Some(("and", Operand::InlineNone)),
        0x60 => Some(("or", Operand::InlineNone)),
        0x61 => Some(("xor", Operand::InlineNone)),
        0x62 => Some(("shl", Operand::InlineNone)),
        0x63 => Some(("shr", Operand::InlineNone)),
        0x64 => Some(("shr.un", Operand::InlineNone)),
        0x65 => Some(("neg", Operand::InlineNone)),
        0x66 => Some(("not", Operand::InlineNone)),
        0x67 => Some(("conv.i1", Operand::InlineNone)),
        0x68 => Some(("conv.i2", Operand::InlineNone)),
        0x69 => Some(("conv.i4", Operand::InlineNone)),
        0x6a => Some(("conv.i8", Operand::InlineNone)),
        0x6b => Some(("conv.r4", Operand::InlineNone)),
        0x6c => Some(("conv.r8", Operand::InlineNone)),
        0x6d => Some(("conv.u4", Operand::InlineNone)),
        0x6e => Some(("conv.u8", Operand::InlineNone)),
        0x6f => Some(("callvirt", Operand::InlineMethod)),
        0x70 => Some(("cpobj", Operand::InlineType)),
        0x71 => Some(("ldobj", Operand::InlineType)),
        0x72 => Some(("ldstr", Operand::InlineString)),
        0x73 => Some(("newobj", Operand::InlineMethod)),
        0x74 => Some(("castclass", Operand::InlineType)),
        0x75 => Some(("isinst", Operand::InlineType)),
        0x76 => Some(("conv.r.un", Operand::InlineNone)),
        0x79 => Some(("unbox", Operand::InlineType)),
        0x7a => Some(("throw", Operand::InlineNone)),
        0x7b => Some(("ldfld", Operand::InlineField)),
        0x7c => Some(("ldflda", Operand::InlineField)),
        0x7d => Some(("stfld", Operand::InlineField)),
        0x7e => Some(("ldsfld", Operand::InlineField)),
        0x7f => Some(("ldsflda", Operand::InlineField)),
        0x80 => Some(("stsfld", Operand::InlineField)),
        0x81 => Some(("stobj", Operand::InlineType)),
        0x82 => Some(("conv.ovf.i1.un", Operand::InlineNone)),
        0x83 => Some(("conv.ovf.i2.un", Operand::InlineNone)),
        0x84 => Some(("conv.ovf.i4.un", Operand::InlineNone)),
        0x85 => Some(("conv.ovf.i8.un", Operand::InlineNone)),
        0x86 => Some(("conv.ovf.u1.un", Operand::InlineNone)),
        0x87 => Some(("conv.ovf.u2.un", Operand::InlineNone)),
        0x88 => Some(("conv.ovf.u4.un", Operand::InlineNone)),
        0x89 => Some(("conv.ovf.u8.un", Operand::InlineNone)),
        0x8a => Some(("conv.ovf.i.un", Operand::InlineNone)),
        0x8b => Some(("conv.ovf.u.un", Operand::InlineNone)),
        0x8c => Some(("box", Operand::InlineType)),
        0x8d => Some(("newarr", Operand::InlineType)),
        0x8e => Some(("ldlen", Operand::InlineNone)),
        0x8f => Some(("ldelema", Operand::InlineType)),
        0x90 => Some(("ldelem.i1", Operand::InlineNone)),
        0x91 => Some(("ldelem.u1", Operand::InlineNone)),
        0x92 => Some(("ldelem.i2", Operand::InlineNone)),
        0x93 => Some(("ldelem.u2", Operand::InlineNone)),
        0x94 => Some(("ldelem.i4", Operand::InlineNone)),
        0x95 => Some(("ldelem.u4", Operand::InlineNone)),
        0x96 => Some(("ldelem.i8", Operand::InlineNone)),
        0x97 => Some(("ldelem.i", Operand::InlineNone)),
        0x98 => Some(("ldelem.r4", Operand::InlineNone)),
        0x99 => Some(("ldelem.r8", Operand::InlineNone)),
        0x9a => Some(("ldelem.ref", Operand::InlineNone)),
        0x9b => Some(("stelem.i", Operand::InlineNone)),
        0x9c => Some(("stelem.i1", Operand::InlineNone)),
        0x9d => Some(("stelem.i2", Operand::InlineNone)),
        0x9e => Some(("stelem.i4", Operand::InlineNone)),
        0x9f => Some(("stelem.i8", Operand::InlineNone)),
        0xa0 => Some(("stelem.r4", Operand::InlineNone)),
        0xa1 => Some(("stelem.r8", Operand::InlineNone)),
        0xa2 => Some(("stelem.ref", Operand::InlineNone)),
        // ECMA-335 Table III.1: 0xA3/0xA4 are plain `ldelem`/`stelem` (the
        // ".any" suffix belongs to unbox.any only); dotnet/runtime's
        // opcode.def and ikdasm agree.
        0xa3 => Some(("ldelem", Operand::InlineType)),
        0xa4 => Some(("stelem", Operand::InlineType)),
        0xa5 => Some(("unbox.any", Operand::InlineType)),
        0xb3 => Some(("conv.ovf.i1", Operand::InlineNone)),
        0xb4 => Some(("conv.ovf.u1", Operand::InlineNone)),
        0xb5 => Some(("conv.ovf.i2", Operand::InlineNone)),
        0xb6 => Some(("conv.ovf.u2", Operand::InlineNone)),
        0xb7 => Some(("conv.ovf.i4", Operand::InlineNone)),
        0xb8 => Some(("conv.ovf.u4", Operand::InlineNone)),
        0xb9 => Some(("conv.ovf.i8", Operand::InlineNone)),
        0xba => Some(("conv.ovf.u8", Operand::InlineNone)),
        0xc2 => Some(("refanyval", Operand::InlineType)),
        0xc3 => Some(("ckfinite", Operand::InlineNone)),
        0xc6 => Some(("mkrefany", Operand::InlineType)),
        0xd0 => Some(("ldtoken", Operand::InlineTok)),
        0xd1 => Some(("conv.u2", Operand::InlineNone)),
        0xd2 => Some(("conv.u1", Operand::InlineNone)),
        0xd3 => Some(("conv.i", Operand::InlineNone)),
        0xd4 => Some(("conv.ovf.i", Operand::InlineNone)),
        0xd5 => Some(("conv.ovf.u", Operand::InlineNone)),
        0xd6 => Some(("add.ovf", Operand::InlineNone)),
        0xd7 => Some(("add.ovf.un", Operand::InlineNone)),
        0xd8 => Some(("mul.ovf", Operand::InlineNone)),
        0xd9 => Some(("mul.ovf.un", Operand::InlineNone)),
        0xda => Some(("sub.ovf", Operand::InlineNone)),
        0xdb => Some(("sub.ovf.un", Operand::InlineNone)),
        0xdc => Some(("endfinally", Operand::InlineNone)),
        0xdd => Some(("leave", Operand::InlineBrTarget)),
        0xde => Some(("leave.s", Operand::ShortInlineBrTarget)),
        0xdf => Some(("stind.i", Operand::InlineNone)),
        0xe0 => Some(("conv.u", Operand::InlineNone)),
        _ => None,
    }
}

fn two_byte_opcode(byte: u8) -> Option<(&'static str, Operand)> {
    match byte {
        0x00 => Some(("arglist", Operand::InlineNone)),
        0x01 => Some(("ceq", Operand::InlineNone)),
        0x02 => Some(("cgt", Operand::InlineNone)),
        0x03 => Some(("cgt.un", Operand::InlineNone)),
        0x04 => Some(("clt", Operand::InlineNone)),
        0x05 => Some(("clt.un", Operand::InlineNone)),
        0x06 => Some(("ldftn", Operand::InlineMethod)),
        0x07 => Some(("ldvirtftn", Operand::InlineMethod)),
        0x09 => Some(("ldarg", Operand::InlineArg)),
        0x0a => Some(("ldarga", Operand::InlineArg)),
        0x0b => Some(("starg", Operand::InlineArg)),
        0x0c => Some(("ldloc", Operand::InlineVar)),
        0x0d => Some(("ldloca", Operand::InlineVar)),
        0x0e => Some(("stloc", Operand::InlineVar)),
        0x0f => Some(("localloc", Operand::InlineNone)),
        0x11 => Some(("endfilter", Operand::InlineNone)),
        0x12 => Some(("unaligned.", Operand::ShortInlineI)),
        0x13 => Some(("volatile.", Operand::InlineNone)),
        0x14 => Some(("tail.", Operand::InlineNone)),
        0x15 => Some(("initobj", Operand::InlineType)),
        0x16 => Some(("constrained.", Operand::InlineType)),
        0x17 => Some(("cpblk", Operand::InlineNone)),
        0x18 => Some(("initblk", Operand::InlineNone)),
        0x19 => Some(("no.", Operand::ShortInlineI)),
        0x1a => Some(("rethrow", Operand::InlineNone)),
        0x1c => Some(("sizeof", Operand::InlineType)),
        0x1d => Some(("refanytype", Operand::InlineNone)),
        0x1e => Some(("readonly.", Operand::InlineNone)),
        _ => None,
    }
}

/// Decode one method body into `output`.
pub fn decode_method(
    assembly: &DotnetAssembly,
    body: &MethodBody<'_>,
    output: &mut String,
) -> Result<()> {
    let mut pc = 0usize;
    while pc < body.code.len() {
        let il_offset = pc;
        let first = body.code[pc];
        pc += 1;
        let (name, operand) = if first == 0xFE {
            let second = *body.code.get(pc).ok_or_else(|| {
                QuarryError(format!(
                    "two-byte opcode at IL_{il_offset:04X} is truncated"
                ))
            })?;
            pc += 1;
            two_byte_opcode(second).ok_or_else(|| {
                QuarryError(format!(
                    "unknown two-byte opcode 0xFE{second:02X} at IL_{il_offset:04X}"
                ))
            })?
        } else {
            one_byte_opcode(first).ok_or_else(|| {
                QuarryError(format!("unknown opcode {first:#04X} at IL_{il_offset:04X}"))
            })?
        };
        let (text, next_pc) = render_operand(assembly, body.code, operand, il_offset, pc)?;
        let _ = writeln!(output, "IL_{il_offset:04X}: {name}{text}");
        pc = next_pc;
    }
    Ok(())
}

fn render_operand(
    assembly: &DotnetAssembly,
    code: &[u8],
    operand: Operand,
    il_offset: usize,
    pc: usize,
) -> Result<(String, usize)> {
    match operand {
        Operand::InlineNone => Ok((String::new(), pc)),
        Operand::ShortInlineI => {
            let value = *code
                .get(pc)
                .ok_or_else(|| QuarryError("truncated i1 operand".into()))?
                as i8;
            Ok((format!(" {value}"), pc + 1))
        }
        Operand::InlineI => {
            let value = read_i32(code, pc)?;
            Ok((format!(" {value}"), pc + 4))
        }
        Operand::InlineI8 => {
            let value = read_i64(code, pc)?;
            Ok((format!(" {value}"), pc + 8))
        }
        Operand::ShortInlineR => {
            let bits = read_u32(code, pc)?;
            let value = f32::from_bits(bits);
            Ok((format!(" {value}"), pc + 4))
        }
        Operand::InlineR => {
            let bits = read_u64(code, pc)?;
            let value = f64::from_bits(bits);
            Ok((format!(" {value}"), pc + 8))
        }
        Operand::ShortInlineBrTarget => {
            let delta = *code
                .get(pc)
                .ok_or_else(|| QuarryError("truncated branch operand".into()))?
                as i8;
            // Target is relative to the instruction after the whole branch
            // instruction: opcode byte plus the 1-byte operand.
            let target = il_offset as i64 + 2 + i64::from(delta);
            Ok((format!(" IL_{target:04X}"), pc + 1))
        }
        Operand::InlineBrTarget => {
            let delta = read_i32(code, pc)?;
            let target = il_offset as i64 + 5 + i64::from(delta);
            Ok((format!(" IL_{target:04X}"), pc + 4))
        }
        Operand::InlineSwitch => {
            // ECMA-335 III.1.5 stores the switch target count as a plain
            // uint32 — both Microsoft's csc and Mono emit it uncompressed
            // (verified byte-for-byte against ikdasm on mscorlib and
            // Newtonsoft.Json). A compressed read desynchronizes the stream.
            let count = read_u32(code, pc)?;
            let target_bytes = (count as u64)
                .checked_mul(4)
                .filter(|bytes| *bytes <= (code.len() - pc - 4) as u64)
                .ok_or_else(|| {
                    QuarryError(format!(
                        "switch target count {count} exceeds the method body"
                    ))
                })?;
            // Every delta is relative to the end of the whole switch
            // instruction: opcode + u32 count + the target table.
            let instruction_end = il_offset + 5 + 4 * count as usize;
            let mut cursor = pc + 4;
            let mut targets = Vec::with_capacity(target_bytes as usize);
            for _ in 0..count {
                let delta = read_i32(code, cursor)?;
                cursor += 4;
                targets.push(instruction_end as i64 + i64::from(delta));
            }
            let list = targets
                .iter()
                .map(|target| format!("IL_{target:04X}"))
                .collect::<Vec<_>>()
                .join(" ");
            Ok((format!(" ({list})"), cursor))
        }
        Operand::ShortInlineArg | Operand::ShortInlineVar => {
            let value = *code
                .get(pc)
                .ok_or_else(|| QuarryError("truncated 1-byte index".into()))?;
            Ok((format!(" {value}"), pc + 1))
        }
        Operand::InlineArg | Operand::InlineVar => {
            let value = read_u16(code, pc)?;
            Ok((format!(" {value}"), pc + 2))
        }
        Operand::InlineMethod => {
            let token = read_u32(code, pc)?;
            Ok((format!(" {}", resolve_method(assembly, token)), pc + 4))
        }
        Operand::InlineField => {
            let token = read_u32(code, pc)?;
            Ok((format!(" {}", resolve_field(assembly, token)), pc + 4))
        }
        Operand::InlineType | Operand::InlineSig | Operand::InlineTok => {
            let token = read_u32(code, pc)?;
            Ok((format!(" {}", resolve_token(assembly, token)), pc + 4))
        }
        Operand::InlineString => {
            let token = read_u32(code, pc)?;
            let offset = token & 0x00FF_FFFF;
            match assembly.user_string(offset) {
                Ok(text) => Ok((format!(" \"{}\"", escape_string(&text)), pc + 4)),
                Err(_) => Ok((format!(" 0x{token:08X}"), pc + 4)),
            }
        }
    }
}

/// One resolved call site found while walking a method body.
#[derive(Debug, Clone)]
pub struct CallEdge {
    /// Mnemonic of the call instruction (`call`, `callvirt`, `newobj`, …).
    pub opcode: &'static str,
    /// `methoddef`, `memberref`, `methodspec`, `typespec`, or `other`.
    pub callee_kind: &'static str,
    /// MethodDef row (0-based) when `callee_kind == "methoddef"`, else
    /// [`u32::MAX`].
    pub callee_method_idx: u32,
    /// MemberRef row (0-based) when `callee_kind == "memberref"`, else
    /// [`u32::MAX`].
    pub callee_memberref_idx: u32,
    /// Human-readable callee (`Owner::name`).
    pub callee: String,
}

const NO_ROW: u32 = u32::MAX;

/// Walk a method body and collect every call-family instruction with its
/// resolved callee. Mirrors [`decode_method`]'s traversal but keeps only the
/// `InlineMethod` operands, so it never pays for rendering the rest.
pub fn collect_call_edges(
    assembly: &DotnetAssembly,
    body: &MethodBody<'_>,
) -> Result<Vec<CallEdge>> {
    let code = body.code;
    let mut edges = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let first = code[pc];
        pc += 1;
        let (name, operand) = if first == 0xFE {
            let second = *code
                .get(pc)
                .ok_or_else(|| QuarryError("two-byte opcode is truncated".into()))?;
            pc += 1;
            two_byte_opcode(second)
                .ok_or_else(|| QuarryError(format!("unknown two-byte opcode 0xFE{second:02X}")))?
        } else {
            one_byte_opcode(first)
                .ok_or_else(|| QuarryError(format!("unknown opcode {first:#04X}")))?
        };
        if operand == Operand::InlineMethod {
            let token = read_u32(code, pc)?;
            edges.push(resolve_callee(assembly, token, name));
            pc += 4;
        } else {
            pc += operand_size(code, operand, pc)?;
        }
    }
    Ok(edges)
}

/// Byte width of an operand, mirroring [`render_operand`] without rendering.
fn operand_size(code: &[u8], operand: Operand, pc: usize) -> Result<usize> {
    Ok(match operand {
        Operand::InlineNone => 0,
        Operand::ShortInlineI
        | Operand::ShortInlineBrTarget
        | Operand::ShortInlineArg
        | Operand::ShortInlineVar => 1,
        Operand::InlineI
        | Operand::ShortInlineR
        | Operand::InlineBrTarget
        | Operand::InlineArg
        | Operand::InlineVar
        | Operand::InlineMethod
        | Operand::InlineField
        | Operand::InlineType
        | Operand::InlineSig
        | Operand::InlineTok
        | Operand::InlineString => 4,
        Operand::InlineI8 | Operand::InlineR => 8,
        Operand::InlineSwitch => {
            // Plain uint32 count, like [`Operand::InlineSwitch`] rendering.
            let count = read_u32(code, pc)?;
            let target_bytes = (count as u64)
                .checked_mul(4)
                .filter(|bytes| *bytes <= (code.len() - pc - 4) as u64)
                .ok_or_else(|| {
                    QuarryError(format!(
                        "switch target count {count} exceeds the method body"
                    ))
                })?;
            4 + target_bytes as usize
        }
    })
}

/// Resolve a call token to a [`CallEdge`], keeping the table row for the
/// MethodDef / MemberRef cases so callers can join back to metadata.
fn resolve_callee(assembly: &DotnetAssembly, token: u32, mnemonic: &'static str) -> CallEdge {
    let table = token >> 24;
    let row = (token & 0x00FF_FFFF) as usize;
    match table {
        0x06 if row > 0 => CallEdge {
            opcode: mnemonic,
            callee_kind: "methoddef",
            callee_method_idx: (row - 1) as u32,
            callee_memberref_idx: NO_ROW,
            callee: resolve_method(assembly, token),
        },
        0x0A if row > 0 => CallEdge {
            opcode: mnemonic,
            callee_kind: "memberref",
            callee_method_idx: NO_ROW,
            callee_memberref_idx: (row - 1) as u32,
            callee: resolve_method(assembly, token),
        },
        // MethodSpec is a generic instantiation: its Method column is a
        // MethodDefOrRef coded index. Resolve through to the underlying
        // method so the edge still joins, while `callee_kind` records that
        // the call went through a spec.
        0x2B if row > 0 => {
            let mut edge = CallEdge {
                opcode: mnemonic,
                callee_kind: "methodspec",
                callee_method_idx: NO_ROW,
                callee_memberref_idx: NO_ROW,
                callee: format!("methodspec[{}]", row - 1),
            };
            if let Some(Cell::Coded(_, tag, index)) = assembly
                .table(0x2B)
                .get(row - 1)
                .and_then(|cells| cells.first())
                && *index > 0
            {
                let token = match *tag {
                    0 => Some((0x06u32 << 24) | *index),
                    1 => Some((0x0Au32 << 24) | *index),
                    _ => None,
                };
                if let Some(token) = token {
                    edge.callee = resolve_method(assembly, token);
                    if *tag == 0 {
                        edge.callee_method_idx = *index - 1;
                    } else {
                        edge.callee_memberref_idx = *index - 1;
                    }
                }
            }
            edge
        }
        0x1B if row > 0 => CallEdge {
            opcode: mnemonic,
            callee_kind: "typespec",
            callee_method_idx: NO_ROW,
            callee_memberref_idx: NO_ROW,
            callee: crate::dotnet::signature::typespec_signature(assembly, row)
                .unwrap_or_else(|_| format!("typespec[{row}]")),
        },
        _ => CallEdge {
            opcode: mnemonic,
            callee_kind: "other",
            callee_method_idx: NO_ROW,
            callee_memberref_idx: NO_ROW,
            callee: format!("0x{token:08X}"),
        },
    }
}

/// `Type::method` for a MethodDef token; the owning type comes from the
/// TypeDef MethodList ranges.
fn resolve_method(assembly: &DotnetAssembly, token: u32) -> String {
    let table = token >> 24;
    let row = (token & 0x00FF_FFFF) as usize;
    if row == 0 {
        return format!("0x{token:08X}");
    }
    match table {
        0x06 => {
            let cells = match assembly.table(0x06).get(row - 1) {
                Some(cells) => cells,
                None => return format!("0x{token:08X}"),
            };
            let name = cell_string(assembly, cells.get(3));
            let owner = assembly
                .method_owner(row - 1)
                .map(|typedef| {
                    let (namespace, name) = assembly.typedef_name(typedef);
                    full_name(&namespace, &name)
                })
                .unwrap_or_else(|| "?".to_string());
            format!("{owner}::{name}")
        }
        0x0A => {
            let cells = match assembly.table(0x0A).get(row - 1) {
                Some(cells) => cells,
                None => return format!("0x{token:08X}"),
            };
            let name = cell_string(assembly, cells.get(1));
            let class = resolve_coded(assembly, cells.first());
            format!("{class}::{name}")
        }
        // MethodSpec is a generic instantiation: render through to the
        // underlying MethodDef/MemberRef so call sites show the real callee,
        // mirroring `collect_call_edges`.
        0x2B => {
            if let Some(Cell::Coded(_, tag, index)) = assembly
                .table(0x2B)
                .get(row - 1)
                .and_then(|cells| cells.first())
                && *index > 0
            {
                let underlying = match *tag {
                    0 => Some((0x06u32 << 24) | *index),
                    1 => Some((0x0Au32 << 24) | *index),
                    _ => None,
                };
                if let Some(underlying) = underlying {
                    return resolve_method(assembly, underlying);
                }
            }
            format!("methodspec[{}]", row - 1)
        }
        _ => format!("0x{token:08X}"),
    }
}

fn resolve_field(assembly: &DotnetAssembly, token: u32) -> String {
    let table = token >> 24;
    let row = (token & 0x00FF_FFFF) as usize;
    if row == 0 {
        return format!("0x{token:08X}");
    }
    match table {
        // MemberRef field references resolve like method refs.
        0x0A if row <= assembly.table(0x0A).len() => {
            let cells = &assembly.table(0x0A)[row - 1];
            let name = cell_string(assembly, cells.get(1));
            let class = resolve_coded(assembly, cells.first());
            format!("{class}::{name}")
        }
        0x04 => {
            let cells = match assembly.table(0x04).get(row - 1) {
                Some(cells) => cells,
                None => return format!("0x{token:08X}"),
            };
            let name = cell_string(assembly, cells.get(1));
            let owner = assembly
                .field_owner(row - 1)
                .map(|typedef| {
                    let (namespace, name) = assembly.typedef_name(typedef);
                    full_name(&namespace, &name)
                })
                .unwrap_or_else(|| "?".to_string());
            format!("{owner}::{name}")
        }
        _ => format!("0x{token:08X}"),
    }
}

fn resolve_token(assembly: &DotnetAssembly, token: u32) -> String {
    let table = token >> 24;
    let row = (token & 0x00FF_FFFF) as usize;
    match table {
        0x02 if row > 0 => {
            let (namespace, name) = assembly.typedef_name(row - 1);
            full_name(&namespace, &name)
        }
        0x01 if row > 0 => {
            let cells = match assembly.table(0x01).get(row - 1) {
                Some(cells) => cells,
                None => return format!("0x{token:08X}"),
            };
            let name = cell_string(assembly, cells.get(1));
            let namespace = cell_string(assembly, cells.get(2));
            full_name(&namespace, &name)
        }
        0x1B if row > 0 => crate::dotnet::signature::typespec_signature(assembly, row)
            .unwrap_or_else(|_| format!("typespec[{row}]")),
        0x11 if row > 0 => format!("sig[{}]", row - 1),
        0x06 if row > 0 => resolve_method(assembly, token),
        0x0A if row > 0 => resolve_method(assembly, token),
        _ => format!("0x{token:08X}"),
    }
}

/// Display a coded index (used for MemberRef.Class and TypeDef.Extends).
/// Coded index values are 1-based row numbers; 0 means no reference.
fn resolve_coded(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Coded(_, tag, index)) if *index > 0 => {
            let row = (*index - 1) as usize;
            match *tag {
                0 => {
                    let (namespace, name) = assembly.typedef_name(row);
                    full_name(&namespace, &name)
                }
                1 => {
                    let cells = match assembly.table(0x01).get(row) {
                        Some(cells) => cells,
                        None => return "?".to_string(),
                    };
                    let name = cell_string(assembly, cells.get(1));
                    let namespace = cell_string(assembly, cells.get(2));
                    full_name(&namespace, &name)
                }
                2 => {
                    let cells = match assembly.table(0x1A).get(row) {
                        Some(cells) => cells,
                        None => return "?".to_string(),
                    };
                    format!("[module: {}]", cell_string(assembly, cells.first()))
                }
                3 => format!("method[{}]", row + 1),
                4 => crate::dotnet::signature::typespec_signature(assembly, row + 1)
                    .unwrap_or_else(|_| format!("typespec[{}]", row + 1)),
                other => format!("coded{other}[{index}]"),
            }
        }
        Some(Cell::Coded(..)) => "?".to_string(),
        Some(other) => cell_display(assembly, other),
        None => "?".to_string(),
    }
}

fn cell_string(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Str(index)) => assembly.string(*index).unwrap_or_default().to_string(),
        _ => String::new(),
    }
}

fn cell_display(assembly: &DotnetAssembly, cell: &Cell) -> String {
    match cell {
        Cell::Str(index) => assembly.string(*index).unwrap_or_default().to_string(),
        other => format!("{other:?}"),
    }
}

fn full_name(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}.{name}")
    }
}

fn escape_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if (ch as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", ch as u32);
            }
            ch => out.push(ch),
        }
    }
    out
}

fn read_u16(code: &[u8], pc: usize) -> Result<u16> {
    if pc + 2 > code.len() {
        return err("truncated u16 operand");
    }
    Ok(u16::from_le_bytes([code[pc], code[pc + 1]]))
}

fn read_u32(code: &[u8], pc: usize) -> Result<u32> {
    if pc + 4 > code.len() {
        return err("truncated u32 operand");
    }
    Ok(u32::from_le_bytes(code[pc..pc + 4].try_into().unwrap()))
}

fn read_u64(code: &[u8], pc: usize) -> Result<u64> {
    if pc + 8 > code.len() {
        return err("truncated u64 operand");
    }
    let mut buffer = [0u8; 8];
    buffer.copy_from_slice(&code[pc..pc + 8]);
    Ok(u64::from_le_bytes(buffer))
}

fn read_i32(code: &[u8], pc: usize) -> Result<i32> {
    Ok(read_u32(code, pc)? as i32)
}

fn read_i64(code: &[u8], pc: usize) -> Result<i64> {
    Ok(read_u64(code, pc)? as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_lookup_covers_common_opcodes() {
        assert_eq!(one_byte_opcode(0x00), Some(("nop", Operand::InlineNone)));
        assert_eq!(one_byte_opcode(0x28), Some(("call", Operand::InlineMethod)));
        assert_eq!(
            one_byte_opcode(0x72),
            Some(("ldstr", Operand::InlineString))
        );
        assert_eq!(one_byte_opcode(0x2a), Some(("ret", Operand::InlineNone)));
        assert_eq!(
            two_byte_opcode(0x06),
            Some(("ldftn", Operand::InlineMethod))
        );
        assert_eq!(two_byte_opcode(0x01), Some(("ceq", Operand::InlineNone)));
        assert_eq!(one_byte_opcode(0xff), None);
        assert_eq!(two_byte_opcode(0x1f), None);
    }

    #[test]
    fn escape_string_handles_quotes_and_control() {
        assert_eq!(escape_string("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    }

    /// Real .NET assemblies come from the bench corpus via the environment:
    /// `QUARRY_BENCH_INPUTS` (holds `dotnet/mscorlib.dll`, a Mono build) and
    /// `QUARRY_BENCH_NEWTONSOFT` (a Microsoft-built assembly). Without them
    /// the corpus tests skip cleanly.
    fn corpus_assemblies() -> Vec<std::path::PathBuf> {
        let mut paths = Vec::new();
        if let Ok(inputs) = std::env::var("QUARRY_BENCH_INPUTS") {
            paths.push(std::path::PathBuf::from(inputs).join("dotnet/mscorlib.dll"));
        }
        if let Ok(newtonsoft) = std::env::var("QUARRY_BENCH_NEWTONSOFT") {
            paths.push(std::path::PathBuf::from(newtonsoft));
        }
        paths.retain(|path| path.exists());
        paths
    }

    /// Regression: the switch target count is a plain uint32, not a
    /// compressed integer — a compressed read desynchronizes the stream at
    /// the first switch. Ground truth verified instruction-for-instruction
    /// against ikdasm for this Mono-built method (fixed corpus file): the
    /// first switch carries five targets and the method holds 644
    /// instructions.
    #[test]
    fn decodes_switch_targets_as_plain_uint32_counts() {
        let paths = corpus_assemblies();
        let path = paths
            .iter()
            .find(|path| path.ends_with("mscorlib.dll"))
            .cloned();
        let Some(path) = path else {
            eprintln!("skipping: no mscorlib corpus (set QUARRY_BENCH_INPUTS)");
            return;
        };
        let bytes = std::fs::read(&path).unwrap();
        let assembly = crate::dotnet::parser::DotnetAssembly::parse(&bytes).unwrap();
        let row = crate::dotnet::find_method(&assembly, "Tokenizer.GetTokens").unwrap();
        let body = assembly.method_body(&bytes, row).unwrap();
        let mut out = String::new();
        decode_method(&assembly, &body, &mut out).unwrap();
        assert!(
            out.contains("IL_0419: switch (IL_0026 IL_0477 IL_062F IL_062F IL_0026)"),
            "switch targets differ from the ikdasm ground truth:\n{out}"
        );
        assert_eq!(
            out.lines().count(),
            644,
            "instruction count differs from the ikdasm-verified stream"
        );
    }

    /// A MemberRef whose Class is a TypeSpec must render the decoded type,
    /// not a bare row reference. Ground truth from ikdasm:
    /// Number::NumberToStringFormat calls ReadOnlySpan<char>::get_Length.
    #[test]
    fn decodes_typespec_class_in_memberrefs() {
        let paths = corpus_assemblies();
        let Some(path) = paths
            .iter()
            .find(|path| path.ends_with("mscorlib.dll"))
            .cloned()
        else {
            eprintln!("skipping: no mscorlib corpus (set QUARRY_BENCH_INPUTS)");
            return;
        };
        let bytes = std::fs::read(&path).unwrap();
        let assembly = crate::dotnet::parser::DotnetAssembly::parse(&bytes).unwrap();
        let row = crate::dotnet::find_method(&assembly, "Number.NumberToStringFormat").unwrap();
        let body = assembly.method_body(&bytes, row).unwrap();
        let mut out = String::new();
        decode_method(&assembly, &body, &mut out).unwrap();
        assert!(
            out.contains("valuetype System.ReadOnlySpan`1<char>::get_Length"),
            "typespec class not decoded to its type name:\n{}",
            out.lines()
                .filter(|line| line.contains("IL_0140"))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// Every method body of every real assembly must decode without hitting
    /// an unknown opcode; this exercises the full opcode table. Both corpus
    /// assemblies are switch-heavy, so a stream desynchronization would
    /// almost surely surface as an unknown-opcode error here.
    #[test]
    fn decodes_every_method_body_of_real_assemblies() {
        let paths = corpus_assemblies();
        if paths.is_empty() {
            eprintln!(
                "skipping: no real-assembly corpus (set QUARRY_BENCH_INPUTS / QUARRY_BENCH_NEWTONSOFT)"
            );
            return;
        }
        let mut total = 0usize;
        let mut switches = 0usize;
        for path in &paths {
            let bytes = std::fs::read(path).unwrap();
            let assembly = crate::dotnet::parser::DotnetAssembly::parse(&bytes).unwrap();
            let mut decoded = 0usize;
            let mut instructions = 0usize;
            for (row, cells) in assembly.table(0x06).iter().enumerate() {
                let Some(crate::dotnet::parser::Cell::U4(rva)) = cells.first() else {
                    continue;
                };
                if *rva == 0 {
                    continue;
                }
                let body = assembly
                    .method_body(&bytes, row)
                    .unwrap_or_else(|e| panic!("{} method {row}: {e}", path.display()));
                let mut out = String::new();
                decode_method(&assembly, &body, &mut out).unwrap_or_else(|e| {
                    panic!("{} method {row} at RVA {rva:#x}: {e}", path.display())
                });
                switches += out.matches("switch (").count();
                instructions += out.lines().count();
                decoded += 1;
            }
            eprintln!(
                "{}: decoded {decoded} method bodies, {instructions} instructions",
                path.display()
            );
            total += decoded;
        }
        assert!(total > 1000, "expected a large corpus, decoded {total}");
        assert!(
            switches > 50,
            "expected a switch-heavy corpus, decoded {switches} switches"
        );
    }
}
