//! CPython wordcode decoding and dis-style rendering.

use crate::error::{QuarryError, Result, err};
use crate::python::opcodes::{self, info};
use crate::python::parser::{CodeObject, Instruction, MarshalValue, Number, Reference};

/// The wordcode table for a code object's CPython version. Opcode numbers,
/// HAVE_ARGUMENT/EXTENDED_ARG and inline-cache counts all shift between
/// versions, so a missing table is an explicit error, never a guess.
fn table_for(code: &CodeObject) -> Result<&'static opcodes::VersionTable> {
    opcodes::table(code.version.0, code.version.1).ok_or_else(|| {
        QuarryError(format!(
            "no opcode table for Python {}.{}",
            code.version.0, code.version.1
        ))
    })
}

pub fn decode_instructions(code: &CodeObject) -> Result<Vec<Instruction>> {
    let table = table_for(code)?;
    let bytes = &code.bytecode;
    if bytes.len() % 2 != 0 {
        return err("CPython wordcode length is odd");
    }
    let mut output = Vec::new();
    let mut pc = 0usize;
    let mut extended = 0u32;
    let mut last_global = None;
    let mut last_code_const = None;
    while pc < bytes.len() {
        let opcode = bytes[pc];
        let raw_arg = bytes[pc + 1];
        let (op_name, cache_entries) = info(table, opcode).ok_or_else(|| {
            QuarryError(format!(
                "unknown CPython opcode {opcode} for Python {}.{} at pc {pc}",
                code.version.0, code.version.1
            ))
        })?;
        let is_extended = opcode == table.extended_arg;
        if is_extended {
            extended = (extended << 8) | raw_arg as u32;
        }
        let arg = extended | raw_arg as u32;
        if !is_extended {
            extended = 0;
        }
        let width = 2 + 2 * cache_entries as usize;
        if pc + width > bytes.len() {
            return err(format!("truncated CPython inline cache at pc {pc}"));
        }
        let mut references = Vec::new();
        let mut number = None;
        match op_name {
            "LOAD_CONST" | "RETURN_CONST" => {
                references.push(Reference {
                    kind: "const",
                    index: arg,
                    name: None,
                });
                if let Some(value) = code.consts.get(arg as usize) {
                    match value {
                        MarshalValue::Int(value) => {
                            number = Some(Number {
                                kind: "int",
                                long_value: *value,
                                double_value: Some(*value as f64),
                            })
                        }
                        MarshalValue::Float(value) => {
                            number = Some(Number {
                                kind: "float",
                                long_value: value.to_bits() as i64,
                                double_value: Some(*value),
                            })
                        }
                        MarshalValue::Code(_) => last_code_const = Some(arg),
                        _ => {}
                    }
                }
            }
            "LOAD_SMALL_INT" => {
                number = Some(Number {
                    kind: "int",
                    long_value: arg as i64,
                    double_value: Some(arg as f64),
                })
            }
            "LOAD_GLOBAL" => {
                // 3.11+ packs a "push NULL" flag into the low oparg bit.
                let index = if code.version >= (3, 11) {
                    arg >> 1
                } else {
                    arg
                };
                let name = code.names.get(index as usize).cloned();
                last_global = name.clone();
                references.push(Reference {
                    kind: "global",
                    index,
                    name,
                });
            }
            "LOAD_NAME" | "STORE_NAME" | "DELETE_NAME" | "LOAD_ATTR" | "STORE_ATTR"
            | "LOAD_METHOD" | "IMPORT_NAME" | "IMPORT_FROM" | "STORE_GLOBAL" | "DELETE_GLOBAL" => {
                references.push(Reference {
                    kind: "name",
                    index: arg,
                    name: code.names.get(arg as usize).cloned(),
                });
            }
            "LOAD_FAST"
            | "STORE_FAST"
            | "DELETE_FAST"
            | "LOAD_DEREF"
            | "STORE_DEREF"
            | "LOAD_CLOSURE"
            | "LOAD_FAST_BORROW"
            | "LOAD_FAST_BORROW_LOAD_FAST_BORROW" => {
                let names = if code.localsplusnames.is_empty() {
                    &code.varnames
                } else {
                    &code.localsplusnames
                };
                references.push(Reference {
                    kind: "local",
                    index: arg,
                    name: names.get(arg as usize).cloned(),
                });
            }
            "CALL" | "CALL_FUNCTION" | "CALL_METHOD" | "CALL_KW" | "CALL_FUNCTION_EX"
            | "INSTRUMENTED_CALL" => {
                // <=3.10 packs the positional-argument count into the low
                // byte of CALL_FUNCTION's oparg (the high byte is the
                // keyword count); 3.11+ CALL carries a plain count.
                let index = if op_name == "CALL_FUNCTION" && code.version < (3, 11) {
                    arg & 0xff
                } else {
                    arg
                };
                references.push(Reference {
                    kind: "call",
                    index,
                    name: last_global.take(),
                });
            }
            "MAKE_FUNCTION" => {
                if let Some(index) = last_code_const.take() {
                    references.push(Reference {
                        kind: "make_function",
                        index,
                        name: None,
                    });
                }
            }
            "JUMP_ABSOLUTE"
            | "POP_JUMP_IF_TRUE"
            | "POP_JUMP_IF_FALSE"
            | "POP_JUMP_IF_NONE"
            | "POP_JUMP_IF_NOT_NONE"
            | "JUMP_IF_TRUE_OR_POP"
            | "JUMP_IF_FALSE_OR_POP"
            | "JUMP_IF_NOT_EXC_MATCH" => {
                references.push(Reference {
                    kind: "label",
                    index: arg * 2,
                    name: None,
                });
            }
            "JUMP_FORWARD" | "FOR_ITER" | "SEND" => {
                references.push(Reference {
                    kind: "label",
                    index: (pc as i64 + 2 + arg as i64 * 2) as u32,
                    name: None,
                });
            }
            "JUMP_BACKWARD" | "JUMP_BACKWARD_NO_INTERRUPT" => {
                references.push(Reference {
                    kind: "label",
                    index: (pc as i64 + 2 - arg as i64 * 2).max(0) as u32,
                    name: None,
                });
            }
            _ => {}
        }
        output.push(Instruction {
            pc,
            width,
            opcode,
            raw_arg,
            arg,
            references,
            number,
        });
        pc += width;
    }
    Ok(output)
}

pub fn find_code<'a>(code: &'a CodeObject, name: &str) -> Option<&'a CodeObject> {
    if code.name == name || code.qualname == name {
        return Some(code);
    }
    code.consts.iter().find_map(|value| match value {
        MarshalValue::Code(code) => find_code(code, name),
        _ => None,
    })
}

pub fn decode_code(code: &CodeObject) -> Result<String> {
    let mut output = format!(
        "# code {} {} argcount={} stacksize={} firstlineno={}\n",
        code.qualname, code.filename, code.argcount, code.stacksize, code.firstlineno
    );
    for instruction in decode_instructions(code)? {
        debug_assert!(instruction.pc + instruction.width <= code.bytecode.len());
        output.push_str(&format!(
            "{:>4}: {:<36} {}\n",
            instruction.pc,
            op_name(code.version, instruction.opcode),
            argrepr(code, &instruction)?
        ));
    }
    Ok(output)
}

pub fn argrepr(code: &CodeObject, instruction: &Instruction) -> Result<String> {
    let table = table_for(code)?;
    let mut parts = Vec::new();
    if instruction.opcode >= table.have_argument
        && (instruction.raw_arg != 0 || instruction.arg != 0)
    {
        parts.push(instruction.arg.to_string());
    }
    for reference in &instruction.references {
        if let Some(name) = &reference.name {
            parts.push(format!("({name})"));
        } else {
            match reference.kind {
                "const" => {
                    if let Some(value) = code.consts.get(reference.index as usize) {
                        parts.push(format!("({})", value_repr(value)));
                    }
                }
                "label" => parts.push(format!("(to {})", reference.index)),
                "make_function" => parts.push("(make_function)".into()),
                "call" => parts.push("(dynamic)".into()),
                _ => {}
            }
        }
    }
    if let Some(number) = &instruction.number {
        if instruction.opcode != 0 {
            // The constant repr and LOAD_SMALL_INT's numeric arg already
            // show the value; do not duplicate it.
            let has_const_ref = instruction.references.iter().any(|r| r.kind == "const");
            let is_small_int =
                info(table, instruction.opcode).is_some_and(|info| info.0 == "LOAD_SMALL_INT");
            if !has_const_ref && !is_small_int {
                parts.push(format!("({})", number.long_value));
            }
        }
    }
    Ok(parts.join(" "))
}

pub fn op_name(version: (u8, u8), opcode: u8) -> &'static str {
    opcodes::table(version.0, version.1)
        .and_then(|table| info(table, opcode))
        .map_or("UNKNOWN_OPCODE", |info| info.0)
}

pub fn value_repr(value: &MarshalValue) -> String {
    match value {
        MarshalValue::Null => "null".into(),
        MarshalValue::Bool(value) => value.to_string(),
        MarshalValue::Int(value) => value.to_string(),
        MarshalValue::Float(value) => value.to_string(),
        MarshalValue::String(value) => format!("'{value}'"),
        MarshalValue::Bytes(bytes) => format!("bytes[{}]", bytes.len()),
        MarshalValue::Tuple(values) => format!("tuple[{}]", values.len()),
        MarshalValue::List(values) => format!("list[{}]", values.len()),
        MarshalValue::Dict(values) => format!("dict[{}]", values.len()),
        MarshalValue::Set(values) => format!("set[{}]", values.len()),
        MarshalValue::Slice(start, stop, step) => format!(
            "slice({}, {}, {})",
            value_repr(start),
            value_repr(stop),
            value_repr(step)
        ),
        MarshalValue::Code(code) => format!("<code {}>", code.qualname),
        MarshalValue::Ref(index) => format!("ref[{index}]"),
        MarshalValue::Other(value) => value.clone(),
    }
}
