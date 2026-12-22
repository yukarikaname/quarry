//! Dalvik-to-smali rendering for methods retained by an Android dataset.

use crate::android::dex::{
    Code, DecodedCode, Dex, EncodedMethod, Instruction, Reference, decode_code,
};
use crate::error::{QuarryError, Result, err};
use std::collections::BTreeSet;

pub fn decode_method(bytes: &[u8], dex: &Dex, method_idx: u32) -> Result<String> {
    for class in &dex.classes {
        if let Some(method) = class
            .methods
            .iter()
            .find(|method| method.method_idx == method_idx)
        {
            return render_method(bytes, dex, method);
        }
    }
    err(format!(
        "method index {method_idx} is not declared in this DEX"
    ))
}

pub fn find_method(dex: &Dex, descriptor: &str) -> Result<u32> {
    (0..dex.methods.len() as u32)
        .find(|idx| dex.method_descriptor(*idx).is_ok_and(|d| d == descriptor))
        .ok_or_else(|| QuarryError(format!("method not found: {descriptor}")))
}

fn render_method(bytes: &[u8], dex: &Dex, method: &EncodedMethod) -> Result<String> {
    let descriptor = dex.method_descriptor(method.method_idx)?;
    let signature = descriptor
        .split_once("->")
        .map(|(_, s)| s)
        .unwrap_or(&descriptor);
    let access = access_flags(method.access_flags);
    let mut output = format!(".method {access}{signature}\n");
    if let Some(code) = &method.code {
        let decoded = decode_code(bytes, code)?;
        output.push_str(&format!("    .registers {}\n\n", code.registers_size));
        let payloads = switch_payloads(&decoded)?;
        let mut labels = decoded
            .instructions
            .iter()
            .filter_map(|instruction| branch_target(&decoded, instruction))
            .chain(
                payloads
                    .iter()
                    .flat_map(|(_, targets)| targets.iter().copied()),
            )
            .collect::<BTreeSet<_>>();
        for item in &code.try_items {
            labels.insert(item.start_addr as usize);
            labels.insert((item.start_addr + item.insn_count) as usize);
        }
        for arm in &code.catch_arms {
            labels.insert(arm.addr as usize);
        }
        for instruction in &decoded.instructions {
            if labels.contains(&instruction.pc) {
                output.push_str(&format!("    :label_{:04x}\n", instruction.pc));
            }
            output.push_str("    ");
            output.push_str(&render_instruction(dex, &decoded, instruction)?);
            output.push('\n');
        }
        for (block, _) in &payloads {
            output.push_str(block);
        }
        for clause in catch_clauses(code, |type_idx| {
            dex.type_descriptor(type_idx).map(String::from)
        })? {
            output.push_str(&format!("    {clause}\n"));
        }
    }
    // The oracle emits one blank line after the closing directive.
    output.push_str(".end method\n\n");
    Ok(output)
}

/// Inline payload blocks (switch data, fill-array data) rendered after the
/// instruction stream, plus their resolved branch-target addresses.
fn switch_payloads(decoded: &DecodedCode) -> Result<Vec<(String, Vec<usize>)>> {
    let mut blocks = Vec::new();
    for instruction in &decoded.instructions {
        let at = match instruction.opcode {
            0x26 | 0x2b | 0x2c => instruction.pc,
            _ => continue,
        };
        let units = &decoded.units;
        let payload = (at as i64 + wide_u32(units, at + 1) as i32 as i64) as usize;
        if payload >= units.len() {
            return err(format!("payload offset out of bounds at code unit {at}"));
        }
        // Match the oracle's label suffix: zero for fill-array-data, the
        // referencing pc for packed/sparse switches.
        let suffix = if instruction.opcode == 0x26 { 0 } else { at };
        let mut block = format!("    :payload_{payload:04x}_{suffix:04x}\n");
        let mut targets = Vec::new();
        // Layout (dexsql-oracle verified): every payload carries a two-unit
        // type word (0x0100/0x0200/0x0300) then a u16 count; packed adds an
        // i32 ident, sparse carries explicit i32 keys.
        match instruction.opcode {
            0x2b => {
                if payload + 4 > units.len() {
                    return err(format!("truncated packed-switch payload at {payload}"));
                }
                let size = units[payload + 1] as usize;
                if payload + 4 + size * 2 > units.len() {
                    return err(format!("truncated packed-switch targets at {payload}"));
                }
                let ident = wide_u32(units, payload + 2) as i32;
                block += &format!("    .packed-switch {}\n", hex_signed(ident as i64));
                for index in 0..size {
                    let offset = wide_u32(units, payload + 4 + index * 2) as i32;
                    if let Ok(target) = usize::try_from(at as i64 + offset as i64) {
                        block += &format!("        :label_{target:04x}\n");
                        targets.push(target);
                    }
                }
                block += "    .end packed-switch\n";
            }
            0x2c => {
                if payload + 2 > units.len() {
                    return err(format!("truncated sparse-switch payload at {payload}"));
                }
                let size = units[payload + 1] as usize;
                if payload + 2 + size * 4 > units.len() {
                    return err(format!("truncated sparse-switch entries at {payload}"));
                }
                block += "    .sparse-switch\n";
                for index in 0..size {
                    let key = wide_u32(units, payload + 2 + index * 2) as i32;
                    let offset = wide_u32(units, payload + 2 + size * 2 + index * 2) as i32;
                    if let Ok(target) = usize::try_from(at as i64 + offset as i64) {
                        block += &format!(
                            "        {} -> :label_{target:04x}\n",
                            hex_signed(key as i64)
                        );
                        targets.push(target);
                    }
                }
                block += "    .end sparse-switch\n";
            }
            _ => {
                if payload + 4 > units.len() {
                    return err(format!("truncated fill-array-data payload at {payload}"));
                }
                let element_width = units[payload + 1] as usize;
                let size = wide_u32(units, payload + 2) as usize;
                let data_bytes = size.saturating_mul(element_width);
                if (payload + 4) * 2 + data_bytes > units.len() * 2 {
                    return err(format!("truncated fill-array-data at {payload}"));
                }
                let suffix = match element_width {
                    1 => "b",
                    2 => "s",
                    8 => "l",
                    _ => "",
                };
                block += &format!("    .array-data {element_width}\n");
                let data_byte = (payload + 4) * 2;
                for index in 0..size {
                    let value =
                        payload_item(units, data_byte + index * element_width, element_width);
                    block += &format!("        {value:#x}{suffix}\n");
                }
                block += "    .end array-data\n";
            }
        }
        blocks.push((block, targets));
    }
    Ok(blocks)
}

/// Little-endian item of up to 8 bytes from the unit stream at a byte offset.
fn payload_item(units: &[u16], byte_at: usize, width: usize) -> u64 {
    let mut value = 0u64;
    for byte in 0..width.min(8) {
        let at = byte_at + byte;
        let byte_value = match units.get(at / 2) {
            Some(unit) => (unit >> ((at % 2) * 8)) & 0xff,
            None => 0,
        };
        value |= (byte_value as u64) << (byte * 8);
    }
    value
}

/// `.catch` / `.catchall` clauses, one per catch arm, in try-region order.
fn catch_clauses(
    code: &Code,
    type_descriptor: impl Fn(u32) -> Result<String>,
) -> Result<Vec<String>> {
    let mut clauses = Vec::new();
    for item in &code.try_items {
        let end = item.start_addr + item.insn_count;
        let range = format!("{{:label_{:04x} .. :label_{end:04x}}}", item.start_addr);
        for arm in code
            .catch_arms
            .iter()
            .filter(|arm| arm.handler_off == item.handler_off)
        {
            let handler = format!(":label_{:04x}", arm.addr);
            if arm.catch_all {
                clauses.push(format!(".catchall {range} {handler}"));
            } else {
                let type_idx = arm
                    .type_idx
                    .ok_or_else(|| QuarryError("catch arm missing type".into()))?;
                clauses.push(format!(
                    ".catch {} {range} {handler}",
                    type_descriptor(type_idx)?
                ));
            }
        }
    }
    Ok(clauses)
}

fn access_flags(flags: u32) -> String {
    let values = [
        (0x0001, "public"),
        (0x0002, "private"),
        (0x0004, "protected"),
        (0x0008, "static"),
        (0x0010, "final"),
        (0x0020, "synchronized"),
        (0x0040, "bridge"),
        (0x0080, "varargs"),
        (0x0100, "native"),
        (0x0400, "abstract"),
        (0x0800, "strictfp"),
        (0x1000, "synthetic"),
        (0x10000, "constructor"),
        (0x20000, "declared-synchronized"),
    ];
    let mut output = values
        .into_iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| format!("{name} "))
        .collect::<String>();
    if output.is_empty() {
        output.push_str("package-private ");
    }
    output
}

fn render_instruction(
    dex: &Dex,
    decoded: &DecodedCode,
    instruction: &Instruction,
) -> Result<String> {
    let pc = instruction.pc;
    let units = &decoded.units[pc..pc + instruction.width];
    let op = instruction.opcode;
    let name = if (0xb0..=0xcf).contains(&op) {
        format!("{}/2addr", opcode_name(op))
    } else {
        opcode_name(op).to_string()
    };
    let aa = (units[0] >> 8) as usize;
    let a = aa & 0x0f;
    let b = aa >> 4;
    let reference = instruction.references.first();
    let operand = match op {
        0x00 => return Ok("nop".into()),
        0x0e => String::new(),
        0x01 | 0x04 | 0x07 => format!("v{a}, v{b}"),
        // array-length packs both registers into one unit (12x-style).
        0x21 => format!("v{a}, v{b}"),
        0x0a..=0x0d | 0x0f..=0x11 | 0x1d | 0x1e | 0x27 => {
            format!("v{aa}")
        }
        0x02 | 0x05 | 0x08 => format!("v{aa}, v{}", units[1]),
        0x03 | 0x06 | 0x09 => format!("v{}, v{}", units[1], units[2]),
        0x12 => format!(
            "v{}, {}",
            a,
            hex_signed(instruction.number.as_ref().unwrap().long_value)
        ),
        // Int constants and the narrow const-wide variants carry no suffix;
        // the oracle appends `L` only to the full-width const-wide literal.
        0x13 | 0x14 | 0x15 | 0x16 | 0x17 | 0x19 => format!(
            "v{aa}, {}",
            hex_signed(instruction.number.as_ref().unwrap().long_value)
        ),
        0x18 => format!(
            "v{aa}, {}L",
            hex_signed(instruction.number.as_ref().unwrap().long_value)
        ),
        0x1a | 0x1b | 0x1c | 0x1f | 0x22 | 0xfe | 0xff => {
            format!("v{aa}, {}", ref_text(dex, reference)?)
        }
        0x20 | 0x23 | 0x52..=0x5f => format!("v{a}, v{b}, {}", ref_text(dex, reference)?),
        0x60..=0x6d => format!("v{aa}, {}", ref_text(dex, reference)?),
        0x24 | 0x6e..=0x72 | 0xfa | 0xfc => {
            format!("{}, {}", registers_35c(units), ref_text(dex, reference)?)
        }
        0x25 | 0x74..=0x78 | 0xfb | 0xfd => {
            format!("{}, {}", registers_3rc(units), ref_text(dex, reference)?)
        }
        0x26 | 0x2b | 0x2c => {
            let payload = pc as i64 + wide_u32(units, 1) as i32 as i64;
            // The oracle labels fill-array-data payloads with a zero suffix;
            // packed/sparse switches carry the referencing instruction's pc.
            let suffix = if op == 0x26 { 0 } else { pc };
            format!("v{aa}, :payload_{payload:04x}_{suffix:04x}")
        }
        0x28 => return Ok(format!("goto :label_{:04x}", pc as i64 + aa as i8 as i64)),
        0x29 => {
            return Ok(format!(
                "goto/16 :label_{:04x}",
                pc as i64 + units[1] as i16 as i64
            ));
        }
        0x2a => {
            return Ok(format!(
                "goto/32 :label_{:04x}",
                pc as i64 + wide_u32(units, 1) as i32 as i64
            ));
        }
        0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => {
            format!("v{aa}, v{}, v{}", units[1] & 0xff, units[1] >> 8)
        }
        0x32..=0x37 => format!(
            "v{a}, v{b}, :label_{:04x}",
            pc as i64 + units[1] as i16 as i64
        ),
        0x38..=0x3d => format!("v{aa}, :label_{:04x}", pc as i64 + units[1] as i16 as i64),
        0x7b..=0x8f | 0xb0..=0xcf => format!("v{a}, v{b}"),
        0xd0..=0xd7 => format!(
            "v{a}, v{b}, {}",
            hex_signed(instruction.number.as_ref().unwrap().long_value)
        ),
        0xd8..=0xe2 => format!(
            "v{aa}, v{}, {}",
            units[1] & 0xff,
            hex_signed(instruction.number.as_ref().unwrap().long_value)
        ),
        _ => {
            return Ok(format!(
                "op_{op:02x} # raw units: {}",
                units
                    .iter()
                    .map(|u| format!("{u:04x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
        }
    };
    if name.is_empty() {
        Ok(operand)
    } else if operand.is_empty() {
        Ok(name)
    } else {
        Ok(format!("{name} {operand}"))
    }
}

fn branch_target(decoded: &DecodedCode, instruction: &Instruction) -> Option<usize> {
    let pc = instruction.pc;
    let units = &decoded.units[pc..pc + instruction.width];
    let target = match instruction.opcode {
        0x28 => pc as i64 + (units[0] >> 8) as i8 as i64,
        0x29 | 0x32..=0x3d => pc as i64 + units[1] as i16 as i64,
        0x2a => pc as i64 + wide_u32(units, 1) as i32 as i64,
        _ => return None,
    };
    usize::try_from(target)
        .ok()
        .filter(|target| *target < decoded.units.len())
}

fn ref_text(dex: &Dex, reference: Option<&Reference>) -> Result<String> {
    let reference =
        reference.ok_or_else(|| QuarryError("instruction has no reference operand".into()))?;
    match reference.kind {
        "string" => Ok(quote_smali(dex.string(reference.index)?)),
        "type" => Ok(dex.type_descriptor(reference.index)?.into()),
        "method" => dex.method_descriptor(reference.index),
        "field" => dex.field_descriptor(reference.index),
        "proto" => {
            let proto = dex.proto(reference.index)?;
            let params = proto
                .parameters
                .iter()
                .map(|idx| dex.type_descriptor(*idx))
                .collect::<Result<Vec<_>>>()?
                .join("");
            Ok(format!(
                "({params}){}",
                dex.type_descriptor(proto.return_type_idx)?
            ))
        }
        other => Ok(format!("{other}@{}", reference.index)),
    }
}

fn registers_35c(units: &[u16]) -> String {
    let count = (units[0] >> 12) as usize;
    let g = (units[0] >> 8) & 0xf;
    let packed = units[2];
    let candidates = [
        packed & 0xf,
        (packed >> 4) & 0xf,
        (packed >> 8) & 0xf,
        (packed >> 12) & 0xf,
        g,
    ];
    format!(
        "{{{}}}",
        candidates[..count.min(5)]
            .iter()
            .map(|r| format!("v{r}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn registers_3rc(units: &[u16]) -> String {
    let count = (units[0] >> 8) as usize;
    let start = units[2] as usize;
    if count == 0 {
        "{}".into()
    } else {
        format!("{{v{start} .. v{}}}", start + count - 1)
    }
}

fn wide_u32(units: &[u16], at: usize) -> u32 {
    units[at] as u32 | ((units[at + 1] as u32) << 16)
}

/// Oracle hex convention: `0x…` for non-negative values, `-0x…` for
/// negative ones. Rust's `{:#x}` emits two's complement for signed types,
/// which does not match the oracle.
fn hex_signed(value: i64) -> String {
    if value < 0 {
        format!("-0x{:x}", value.unsigned_abs())
    } else {
        format!("{value:#x}")
    }
}

fn quote_smali(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            // The oracle escapes every non-ASCII code point as \uXXXX
            // (lowercase), emitting surrogate pairs above U+FFFF.
            ch if (ch as u32) < 0x80 => out.push(ch),
            ch => {
                let cp = ch as u32;
                if cp < 0x10000 {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    let shifted = cp - 0x10000;
                    out.push_str(&format!(
                        "\\u{:04x}\\u{:04x}",
                        0xd800 + (shifted >> 10),
                        0xdc00 + (shifted & 0x3ff)
                    ));
                }
            }
        }
    }
    out.push('"');
    out
}

fn opcode_name(opcode: u8) -> &'static str {
    const NAMES: &[(u8, &str)] = &[
        (0x01, "move"),
        (0x02, "move/from16"),
        (0x03, "move/16"),
        (0x04, "move-wide"),
        (0x05, "move-wide/from16"),
        (0x06, "move-wide/16"),
        (0x07, "move-object"),
        (0x08, "move-object/from16"),
        (0x09, "move-object/16"),
        (0x0a, "move-result"),
        (0x0b, "move-result-wide"),
        (0x0c, "move-result-object"),
        (0x0d, "move-exception"),
        (0x0e, "return-void"),
        (0x0f, "return"),
        (0x10, "return-wide"),
        (0x11, "return-object"),
        (0x12, "const/4"),
        (0x13, "const/16"),
        (0x14, "const"),
        (0x15, "const/high16"),
        (0x16, "const-wide/16"),
        (0x17, "const-wide/32"),
        (0x18, "const-wide"),
        (0x19, "const-wide/high16"),
        (0x1a, "const-string"),
        (0x1b, "const-string/jumbo"),
        (0x1c, "const-class"),
        (0x1d, "monitor-enter"),
        (0x1e, "monitor-exit"),
        (0x1f, "check-cast"),
        (0x20, "instance-of"),
        (0x21, "array-length"),
        (0x22, "new-instance"),
        (0x23, "new-array"),
        (0x24, "filled-new-array"),
        (0x25, "filled-new-array/range"),
        (0x26, "fill-array-data"),
        (0x27, "throw"),
        (0x2b, "packed-switch"),
        (0x2c, "sparse-switch"),
        (0x2d, "cmpl-float"),
        (0x2e, "cmpg-float"),
        (0x2f, "cmpl-double"),
        (0x30, "cmpg-double"),
        (0x31, "cmp-long"),
        (0x32, "if-eq"),
        (0x33, "if-ne"),
        (0x34, "if-lt"),
        (0x35, "if-ge"),
        (0x36, "if-gt"),
        (0x37, "if-le"),
        (0x38, "if-eqz"),
        (0x39, "if-nez"),
        (0x3a, "if-ltz"),
        (0x3b, "if-gez"),
        (0x3c, "if-gtz"),
        (0x3d, "if-lez"),
        (0x44, "aget"),
        (0x45, "aget-wide"),
        (0x46, "aget-object"),
        (0x47, "aget-boolean"),
        (0x48, "aget-byte"),
        (0x49, "aget-char"),
        (0x4a, "aget-short"),
        (0x4b, "aput"),
        (0x4c, "aput-wide"),
        (0x4d, "aput-object"),
        (0x4e, "aput-boolean"),
        (0x4f, "aput-byte"),
        (0x50, "aput-char"),
        (0x51, "aput-short"),
        (0x52, "iget"),
        (0x53, "iget-wide"),
        (0x54, "iget-object"),
        (0x55, "iget-boolean"),
        (0x56, "iget-byte"),
        (0x57, "iget-char"),
        (0x58, "iget-short"),
        (0x59, "iput"),
        (0x5a, "iput-wide"),
        (0x5b, "iput-object"),
        (0x5c, "iput-boolean"),
        (0x5d, "iput-byte"),
        (0x5e, "iput-char"),
        (0x5f, "iput-short"),
        (0x60, "sget"),
        (0x61, "sget-wide"),
        (0x62, "sget-object"),
        (0x63, "sget-boolean"),
        (0x64, "sget-byte"),
        (0x65, "sget-char"),
        (0x66, "sget-short"),
        (0x67, "sput"),
        (0x68, "sput-wide"),
        (0x69, "sput-object"),
        (0x6a, "sput-boolean"),
        (0x6b, "sput-byte"),
        (0x6c, "sput-char"),
        (0x6d, "sput-short"),
        (0x6e, "invoke-virtual"),
        (0x6f, "invoke-super"),
        (0x70, "invoke-direct"),
        (0x71, "invoke-static"),
        (0x72, "invoke-interface"),
        (0x74, "invoke-virtual/range"),
        (0x75, "invoke-super/range"),
        (0x76, "invoke-direct/range"),
        (0x77, "invoke-static/range"),
        (0x78, "invoke-interface/range"),
        (0xfa, "invoke-polymorphic"),
        (0xfb, "invoke-polymorphic/range"),
        (0xfc, "invoke-custom"),
        (0xfd, "invoke-custom/range"),
        (0xfe, "const-method-handle"),
        (0xff, "const-method-type"),
    ];
    if let Some((_, name)) = NAMES.iter().find(|(op, _)| *op == opcode) {
        return name;
    }
    const UNARY: &[&str] = &[
        "neg-int",
        "not-int",
        "neg-long",
        "not-long",
        "neg-float",
        "neg-double",
        "int-to-long",
        "int-to-float",
        "int-to-double",
        "long-to-int",
        "long-to-float",
        "long-to-double",
        "float-to-int",
        "float-to-long",
        "float-to-double",
        "double-to-int",
        "double-to-long",
        "double-to-float",
        "int-to-byte",
        "int-to-char",
        "int-to-short",
    ];
    const ARITH: &[&str] = &[
        "add-int",
        "sub-int",
        "mul-int",
        "div-int",
        "rem-int",
        "and-int",
        "or-int",
        "xor-int",
        "shl-int",
        "shr-int",
        "ushr-int",
        "add-long",
        "sub-long",
        "mul-long",
        "div-long",
        "rem-long",
        "and-long",
        "or-long",
        "xor-long",
        "shl-long",
        "shr-long",
        "ushr-long",
        "add-float",
        "sub-float",
        "mul-float",
        "div-float",
        "rem-float",
        "add-double",
        "sub-double",
        "mul-double",
        "div-double",
        "rem-double",
    ];
    const LIT16: &[&str] = &[
        "add-int/lit16",
        "sub-int/lit16",
        "mul-int/lit16",
        "div-int/lit16",
        "rem-int/lit16",
        "and-int/lit16",
        "or-int/lit16",
        "xor-int/lit16",
    ];
    const LIT8: &[&str] = &[
        "add-int/lit8",
        "sub-int/lit8",
        "mul-int/lit8",
        "div-int/lit8",
        "rem-int/lit8",
        "and-int/lit8",
        "or-int/lit8",
        "xor-int/lit8",
        "shl-int/lit8",
        "shr-int/lit8",
        "ushr-int/lit8",
    ];
    match opcode {
        0x7b..=0x8f => UNARY[(opcode - 0x7b) as usize],
        0x90..=0xaf => ARITH[(opcode - 0x90) as usize],
        0xb0..=0xcf => ARITH[(opcode - 0xb0) as usize],
        0xd0..=0xd7 => LIT16[(opcode - 0xd0) as usize],
        0xd8..=0xe2 => LIT8[(opcode - 0xd8) as usize],
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::android::dex::{CatchArm, TryItem};

    #[test]
    fn decodes_fixture_method_as_smali() {
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/minimal.dex",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let dex = Dex::parse(&bytes).unwrap();
        let method = find_method(&dex, "LExample;->foo()V").unwrap();
        let text = decode_method(&bytes, &dex, method).unwrap();
        assert!(text.contains(".method public foo()V"), "{text}");
        assert!(text.contains("const-string v0, \"hello\""), "{text}");
        assert!(
            text.contains("invoke-static {}, LExample;->bar()V"),
            "{text}"
        );
        // No trailing space after operand-less instructions, and the method
        // ends with the oracle's blank line after `.end method`.
        assert!(text.contains("\n    return-void\n"), "{text}");
        assert!(text.ends_with(".end method\n\n"), "{text}");
    }

    #[test]
    fn renders_signed_values_as_oracle_hex() {
        assert_eq!(hex_signed(-1), "-0x1");
        assert_eq!(hex_signed(0), "0x0");
        assert_eq!(hex_signed(29), "0x1d");
        assert_eq!(hex_signed(-0x7404ceea), "-0x7404ceea");
        assert_eq!(hex_signed(0x10100b3), "0x10100b3");
    }

    #[test]
    fn renders_payload_blocks_and_catch_clauses() {
        // Synthetic packed-switch method: switch at pc 0 (3 units), payload
        // at 3 (marker 0x0100, size 2, ident 1, targets +5/+9), trailing
        // move-result at 11.
        let units: Vec<u16> = vec![
            0x002b, 0x0003, 0x0000, 0x0100, 0x0002, 0x0001, 0x0000, 0x0005, 0x0000, 0x0009, 0x0000,
            0x0e0e,
        ];
        let decoded = DecodedCode {
            units: units.clone(),
            instructions: vec![
                Instruction {
                    pc: 0,
                    width: 3,
                    opcode: 0x2b,
                    references: Vec::new(),
                    number: None,
                },
                Instruction {
                    pc: 11,
                    width: 1,
                    opcode: 0x0e,
                    references: Vec::new(),
                    number: None,
                },
            ],
        };
        let payloads = switch_payloads(&decoded).unwrap();
        assert_eq!(payloads.len(), 1);
        assert!(
            payloads[0].0.contains(":payload_0003_0000"),
            "{}",
            payloads[0].0
        );
        assert!(
            payloads[0].0.contains(".packed-switch 0x1"),
            "{}",
            payloads[0].0
        );
        assert!(payloads[0].0.contains(":label_0005"), "{}", payloads[0].0);
        assert!(payloads[0].0.contains(":label_0009"), "{}", payloads[0].0);
        assert_eq!(payloads[0].1, vec![5, 9]);

        // One try region [1, 3) whose handler carries a typed arm + catch-all.
        let code = Code {
            code_off: 0,
            registers_size: 2,
            ins_size: 0,
            outs_size: 0,
            tries_size: 0,
            debug_info_off: 0,
            insns_size: units.len() as u32,
            insns_off: 16,
            tries_off: None,
            handlers_off: None,
            try_items: vec![TryItem {
                start_addr: 1,
                insn_count: 2,
                handler_off: 1,
            }],
            catch_arms: vec![
                CatchArm {
                    handler_idx: 0,
                    handler_off: 1,
                    ordinal: 0,
                    type_idx: Some(7),
                    addr: 5,
                    catch_all: false,
                },
                CatchArm {
                    handler_idx: 0,
                    handler_off: 1,
                    ordinal: 1,
                    type_idx: None,
                    addr: 6,
                    catch_all: true,
                },
            ],
        };
        let clauses = catch_clauses(&code, |_| Ok("Ljava/io/IOException;".into())).unwrap();
        assert_eq!(
            clauses,
            vec![
                ".catch Ljava/io/IOException; {:label_0001 .. :label_0003} :label_0005".to_string(),
                ".catchall {:label_0001 .. :label_0003} :label_0006".to_string(),
            ]
        );
    }

    #[test]
    fn renders_fill_array_data_with_zero_label_suffix() {
        // fill-array-data at pc 0 (3 units), payload at 3: marker 0x0300,
        // element_width 2, size 2, items 1 and 2. The oracle labels fill
        // payloads with a zero suffix instead of the instruction pc.
        let units: Vec<u16> = vec![
            0x0026, 0x0003, 0x0000, 0x0300, 0x0002, 0x0002, 0x0000, 0x0001, 0x0002,
        ];
        let decoded = DecodedCode {
            units: units.clone(),
            instructions: vec![Instruction {
                pc: 0,
                width: 3,
                opcode: 0x26,
                references: Vec::new(),
                number: None,
            }],
        };
        let payloads = switch_payloads(&decoded).unwrap();
        assert_eq!(payloads.len(), 1);
        assert!(
            payloads[0].0.contains(":payload_0003_0000"),
            "{}",
            payloads[0].0
        );
        assert!(payloads[0].0.contains(".array-data 2"), "{}", payloads[0].0);
        assert!(payloads[0].0.contains("0x1s"), "{}", payloads[0].0);
        assert!(payloads[0].0.contains("0x2s"), "{}", payloads[0].0);
    }
}
