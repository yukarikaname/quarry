//! CPython wordcode decoding and dis-style rendering.

use crate::error::{QuarryError, Result, err};
use crate::python::opcodes::{EXTENDED_ARG, HAVE_ARGUMENT, info};
use crate::python::parser::{CodeObject, Instruction, Layout, MarshalValue, Number, Reference};

pub fn decode_instructions(code: &CodeObject) -> Result<Vec<Instruction>> {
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
        let (_, cache_entries) = info(opcode)
            .ok_or_else(|| QuarryError(format!("unknown CPython opcode {opcode} at pc {pc}")))?;
        let is_extended = opcode == EXTENDED_ARG;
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
        let op_name = info(opcode).unwrap().0;
        match op_name {
            "LOAD_CONST" => {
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
                let index = if code.nlocals.is_none() {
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
                references.push(Reference {
                    kind: "call",
                    index: arg,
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
            op_name(instruction.opcode),
            argrepr(code, &instruction)?
        ));
    }
    Ok(output)
}

pub fn argrepr(code: &CodeObject, instruction: &Instruction) -> Result<String> {
    let mut parts = Vec::new();
    if instruction.opcode >= HAVE_ARGUMENT && (instruction.raw_arg != 0 || instruction.arg != 0) {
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
            // LOAD_SMALL_INT already has its numeric arg above; do not duplicate.
            if info(instruction.opcode).unwrap().0 != "LOAD_SMALL_INT" {
                parts.push(format!("({})", number.long_value));
            }
        }
    }
    Ok(parts.join(" "))
}

pub fn op_name(opcode: u8) -> &'static str {
    info(opcode).map_or("UNKNOWN_OPCODE", |info| info.0)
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

#[allow(dead_code)]
fn _layout_name(layout: Layout) -> &'static str {
    layout.name()
}
