//! javap-style JVM bytecode rendering.

use crate::error::{QuarryError, Result};
use crate::jvm::parser::{ClassFile, CpEntry, JvmInstruction, JvmMethod, primitive_array_type};

pub fn find_method(class: &ClassFile, descriptor: &str) -> Result<usize> {
    class
        .methods
        .iter()
        .position(|method| {
            class
                .method_descriptor(class.this_class, method.name_index, method.descriptor_index)
                .is_ok_and(|d| d == descriptor)
        })
        .ok_or_else(|| QuarryError(format!("JVM method not found: {descriptor}")))
}

pub fn decode_method(class: &ClassFile, method_idx: usize) -> Result<String> {
    let method = class
        .methods
        .get(method_idx)
        .ok_or_else(|| QuarryError(format!("JVM method index {method_idx} out of range")))?;
    render_method(class, method)
}

fn render_method(class: &ClassFile, method: &JvmMethod) -> Result<String> {
    let descriptor = format!(
        "{}{}",
        class.utf8(method.name_index)?,
        class.utf8(method.descriptor_index)?
    );
    let mut output = format!(
        ".method {}{}\n",
        access_flags(method.access_flags),
        descriptor
    );
    if let Some(code) = &method.code {
        output.push_str(&format!(
            "    // max_stack={}, max_locals={}, exceptions={}\n",
            code.max_stack, code.max_locals, code.exception_count
        ));
        for instruction in &code.instructions {
            output.push_str(&format!(
                "    {:>4}: {}\n",
                instruction.pc,
                render_instruction(class, instruction, &code.bytes)?
            ));
        }
    }
    output.push_str(".end method\n");
    Ok(output)
}

fn access_flags(flags: u16) -> String {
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
        (0x0800, "strict"),
        (0x1000, "synthetic"),
    ];
    let output = values
        .into_iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| format!("{name} "))
        .collect::<String>();
    if output.is_empty() {
        "package-private ".into()
    } else {
        output
    }
}

fn render_instruction(
    class: &ClassFile,
    instruction: &JvmInstruction,
    bytes: &[u8],
) -> Result<String> {
    let pc = instruction.pc;
    debug_assert!(pc + instruction.width <= bytes.len());
    let op = instruction.opcode;
    let name = opcode_name(op);
    let operand = match op {
        0x10 => format!("{}", bytes[pc + 1] as i8),
        0x11 => format!("{}", i16::from_be_bytes([bytes[pc + 1], bytes[pc + 2]])),
        0x12 => format!(
            "#{} // {}",
            bytes[pc + 1],
            cp_comment(class, bytes[pc + 1] as u16)?
        ),
        0x13 | 0x14 => {
            let index = be_u16(bytes, pc + 1);
            format!("#{index} // {}", cp_comment(class, index)?)
        }
        0x15..=0x19 | 0x36..=0x3a | 0xa9 => format!("{}", bytes[pc + 1]),
        0x84 => format!("{}, {}", bytes[pc + 1], bytes[pc + 2] as i8),
        0x99..=0xa8 | 0xc6 | 0xc7 => format!("{}", pc as i64 + be_i16(bytes, pc + 1) as i64),
        0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => {
            let index = be_u16(bytes, pc + 1);
            format!("#{index} // {}", cp_comment(class, index)?)
        }
        0xb9 => {
            let index = be_u16(bytes, pc + 1);
            format!(
                "#{index}, {} // {}",
                bytes[pc + 3],
                cp_comment(class, index)?
            )
        }
        0xba => {
            let index = be_u16(bytes, pc + 1);
            format!("#{index} // {}", cp_comment(class, index)?)
        }
        0xbc => primitive_array_type(bytes[pc + 1] as u16).into(),
        0xc5 => {
            let index = be_u16(bytes, pc + 1);
            format!(
                "#{index}, {} // {}",
                bytes[pc + 3],
                cp_comment(class, index)?
            )
        }
        0xc8 | 0xc9 => format!("{}", pc as i64 + be_i32(bytes, pc + 1)? as i64),
        0xc4 => {
            let nested = bytes[pc + 1];
            if nested == 0x84 {
                format!(
                    "{} {}, {}",
                    opcode_name(nested),
                    bytes[pc + 2],
                    i16::from_be_bytes([bytes[pc + 3], bytes[pc + 4]])
                )
            } else {
                format!("{} {}", opcode_name(nested), be_u16(bytes, pc + 2))
            }
        }
        0xaa => switch_text(bytes, pc, true)?,
        0xab => switch_text(bytes, pc, false)?,
        _ => String::new(),
    };
    Ok(if operand.is_empty() {
        name.into()
    } else {
        format!("{name} {operand}")
    })
}

fn cp_comment(class: &ClassFile, index: u16) -> Result<String> {
    Ok(match class.cp(index)? {
        CpEntry::Utf8(value) => format!("Utf8 {value}"),
        CpEntry::Integer(value) => value.to_string(),
        CpEntry::Float(value) => value.to_string(),
        CpEntry::Long(value) => format!("{value}l"),
        CpEntry::Double(value) => value.to_string(),
        CpEntry::Class(_) => format!("Class {}", class.class_internal_name(index)?),
        CpEntry::StringRef(_) => format!("String {}", class.string_constant(index)?),
        CpEntry::MemberRef { tag, .. } => {
            let kind = if *tag == 9 { "Field" } else { "Method" };
            let (owner, name, descriptor) = class.member(index)?;
            format!("{kind} {owner}.{name}:{descriptor}")
        }
        CpEntry::NameAndType { .. } => {
            let (name, descriptor) = class.name_and_type(index)?;
            format!("NameAndType {name}:{descriptor}")
        }
        CpEntry::MethodHandle {
            kind,
            reference_index,
        } => format!("MethodHandle kind={kind} ref=#{reference_index}"),
        CpEntry::MethodType(descriptor) => format!("MethodType {}", class.utf8(*descriptor)?),
        CpEntry::Dynamic {
            bootstrap_index, ..
        } => {
            let (_, name, descriptor) = class.member(index)?;
            format!("Dynamic bootstrap={bootstrap_index} {name}:{descriptor}")
        }
        CpEntry::Module(name) | CpEntry::Package(name) => class.utf8(*name)?.into(),
        CpEntry::Empty => "Empty".into(),
    })
}

fn switch_text(bytes: &[u8], pc: usize, table: bool) -> Result<String> {
    let padding = (4 - ((pc + 1) % 4)) % 4;
    let at = pc + 1 + padding;
    let default = pc as i64 + be_i32(bytes, at)? as i64;
    if table {
        let low = be_i32(bytes, at + 4)?;
        let high = be_i32(bytes, at + 8)?;
        let mut entries = Vec::new();
        for key in low..=high {
            let offset = at + 12 + ((key - low) as usize) * 4;
            entries.push(format!(
                "{key}:{}",
                pc as i64 + be_i32(bytes, offset)? as i64
            ));
        }
        Ok(format!("{{ {} default:{default} }}", entries.join(", ")))
    } else {
        let count = be_i32(bytes, at + 4)? as usize;
        let mut entries = Vec::new();
        for i in 0..count {
            let offset = at + 8 + i * 8;
            let key = be_i32(bytes, offset)?;
            let target = pc as i64 + be_i32(bytes, offset + 4)? as i64;
            entries.push(format!("{key}:{target}"));
        }
        Ok(format!("{{ {} default:{default} }}", entries.join(", ")))
    }
}

fn be_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}
fn be_i16(bytes: &[u8], at: usize) -> i16 {
    i16::from_be_bytes([bytes[at], bytes[at + 1]])
}
fn be_i32(bytes: &[u8], at: usize) -> Result<i32> {
    Ok(i32::from_be_bytes(
        bytes
            .get(at..at + 4)
            .ok_or_else(|| QuarryError("truncated JVM operand".into()))?
            .try_into()
            .unwrap(),
    ))
}

fn opcode_name(opcode: u8) -> &'static str {
    const NAMES: &[(u8, &str)] = &[
        (0x00, "nop"),
        (0x01, "aconst_null"),
        (0x02, "iconst_m1"),
        (0x03, "iconst_0"),
        (0x04, "iconst_1"),
        (0x05, "iconst_2"),
        (0x06, "iconst_3"),
        (0x07, "iconst_4"),
        (0x08, "iconst_5"),
        (0x09, "lconst_0"),
        (0x0a, "lconst_1"),
        (0x0b, "fconst_0"),
        (0x0c, "fconst_1"),
        (0x0d, "fconst_2"),
        (0x0e, "dconst_0"),
        (0x0f, "dconst_1"),
        (0x10, "bipush"),
        (0x11, "sipush"),
        (0x12, "ldc"),
        (0x13, "ldc_w"),
        (0x14, "ldc2_w"),
        (0x15, "iload"),
        (0x16, "lload"),
        (0x17, "fload"),
        (0x18, "dload"),
        (0x19, "aload"),
        (0x1a, "iload_0"),
        (0x1b, "iload_1"),
        (0x1c, "iload_2"),
        (0x1d, "iload_3"),
        (0x1e, "lload_0"),
        (0x1f, "lload_1"),
        (0x20, "lload_2"),
        (0x21, "lload_3"),
        (0x22, "fload_0"),
        (0x23, "fload_1"),
        (0x24, "fload_2"),
        (0x25, "fload_3"),
        (0x26, "dload_0"),
        (0x27, "dload_1"),
        (0x28, "dload_2"),
        (0x29, "dload_3"),
        (0x2a, "aload_0"),
        (0x2b, "aload_1"),
        (0x2c, "aload_2"),
        (0x2d, "aload_3"),
        (0x2e, "iaload"),
        (0x2f, "laload"),
        (0x30, "faload"),
        (0x31, "daload"),
        (0x32, "aaload"),
        (0x33, "baload"),
        (0x34, "caload"),
        (0x35, "saload"),
        (0x36, "istore"),
        (0x37, "lstore"),
        (0x38, "fstore"),
        (0x39, "dstore"),
        (0x3a, "astore"),
        (0x3b, "istore_0"),
        (0x3c, "istore_1"),
        (0x3d, "istore_2"),
        (0x3e, "istore_3"),
        (0x3f, "lstore_0"),
        (0x40, "lstore_1"),
        (0x41, "lstore_2"),
        (0x42, "lstore_3"),
        (0x43, "fstore_0"),
        (0x44, "fstore_1"),
        (0x45, "fstore_2"),
        (0x46, "fstore_3"),
        (0x47, "dstore_0"),
        (0x48, "dstore_1"),
        (0x49, "dstore_2"),
        (0x4a, "dstore_3"),
        (0x4b, "astore_0"),
        (0x4c, "astore_1"),
        (0x4d, "astore_2"),
        (0x4e, "astore_3"),
        (0x4f, "iastore"),
        (0x50, "lastore"),
        (0x51, "fastore"),
        (0x52, "dastore"),
        (0x53, "aastore"),
        (0x54, "bastore"),
        (0x55, "castore"),
        (0x56, "sastore"),
        (0x57, "pop"),
        (0x58, "pop2"),
        (0x59, "dup"),
        (0x5a, "dup_x1"),
        (0x5b, "dup_x2"),
        (0x5c, "dup2"),
        (0x5d, "dup2_x1"),
        (0x5e, "dup2_x2"),
        (0x5f, "swap"),
        (0x60, "iadd"),
        (0x61, "ladd"),
        (0x62, "fadd"),
        (0x63, "dadd"),
        (0x64, "isub"),
        (0x65, "lsub"),
        (0x66, "fsub"),
        (0x67, "dsub"),
        (0x68, "imul"),
        (0x69, "lmul"),
        (0x6a, "fmul"),
        (0x6b, "dmul"),
        (0x6c, "idiv"),
        (0x6d, "ldiv"),
        (0x6e, "fdiv"),
        (0x6f, "ddiv"),
        (0x70, "irem"),
        (0x71, "lrem"),
        (0x72, "frem"),
        (0x73, "drem"),
        (0x74, "ineg"),
        (0x75, "lneg"),
        (0x76, "fneg"),
        (0x77, "dneg"),
        (0x78, "ishl"),
        (0x79, "lshl"),
        (0x7a, "ishr"),
        (0x7b, "lshr"),
        (0x7c, "iushr"),
        (0x7d, "lushr"),
        (0x7e, "iand"),
        (0x7f, "land"),
        (0x80, "ior"),
        (0x81, "lor"),
        (0x82, "ixor"),
        (0x83, "lxor"),
        (0x84, "iinc"),
        (0x85, "i2l"),
        (0x86, "i2f"),
        (0x87, "i2d"),
        (0x88, "l2i"),
        (0x89, "l2f"),
        (0x8a, "l2d"),
        (0x8b, "f2i"),
        (0x8c, "f2l"),
        (0x8d, "f2d"),
        (0x8e, "d2i"),
        (0x8f, "d2l"),
        (0x90, "d2f"),
        (0x91, "i2b"),
        (0x92, "i2c"),
        (0x93, "i2s"),
        (0x94, "lcmp"),
        (0x95, "fcmpl"),
        (0x96, "fcmpg"),
        (0x97, "dcmpl"),
        (0x98, "dcmpg"),
        (0x99, "ifeq"),
        (0x9a, "ifne"),
        (0x9b, "iflt"),
        (0x9c, "ifge"),
        (0x9d, "ifgt"),
        (0x9e, "ifle"),
        (0x9f, "if_icmpeq"),
        (0xa0, "if_icmpne"),
        (0xa1, "if_icmplt"),
        (0xa2, "if_icmpge"),
        (0xa3, "if_icmpgt"),
        (0xa4, "if_icmple"),
        (0xa5, "if_acmpeq"),
        (0xa6, "if_acmpne"),
        (0xa7, "goto"),
        (0xa8, "jsr"),
        (0xa9, "ret"),
        (0xaa, "tableswitch"),
        (0xab, "lookupswitch"),
        (0xac, "ireturn"),
        (0xad, "lreturn"),
        (0xae, "freturn"),
        (0xaf, "dreturn"),
        (0xb0, "areturn"),
        (0xb1, "return"),
        (0xb2, "getstatic"),
        (0xb3, "putstatic"),
        (0xb4, "getfield"),
        (0xb5, "putfield"),
        (0xb6, "invokevirtual"),
        (0xb7, "invokespecial"),
        (0xb8, "invokestatic"),
        (0xb9, "invokeinterface"),
        (0xba, "invokedynamic"),
        (0xbb, "new"),
        (0xbc, "newarray"),
        (0xbd, "anewarray"),
        (0xbe, "arraylength"),
        (0xbf, "athrow"),
        (0xc0, "checkcast"),
        (0xc1, "instanceof"),
        (0xc2, "monitorenter"),
        (0xc3, "monitorexit"),
        (0xc4, "wide"),
        (0xc5, "multianewarray"),
        (0xc6, "ifnull"),
        (0xc7, "ifnonnull"),
        (0xc8, "goto_w"),
        (0xc9, "jsr_w"),
        (0xca, "breakpoint"),
        (0xfe, "impdep1"),
        (0xff, "impdep2"),
    ];
    NAMES
        .iter()
        .find(|(op, _)| *op == opcode)
        .map_or("opcode_unknown", |(_, name)| name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_real_class_fixture() {
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/Example.class",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let class = ClassFile::parse(&bytes).unwrap();
        let method = find_method(&class, "LExample;->foo()V").unwrap();
        let text = decode_method(&class, method).unwrap();
        assert!(
            text.contains("getstatic #17 // Field Ljava/lang/System;.out:Ljava/io/PrintStream;"),
            "{text}"
        );
        assert!(text.contains("ldc #19 // String hello"), "{text}");
        assert!(
            text.contains(
                "invokevirtual #25 // Method Ljava/io/PrintStream;.println:(Ljava/lang/String;)V"
            ),
            "{text}"
        );
        assert!(
            text.contains("invokestatic #27 // Method LExample;.bar:()V"),
            "{text}"
        );
        assert!(text.contains("return"), "{text}");
    }
}
