//! SPIR-V binary instruction-stream parser.

use crate::error::{Result, err};

#[derive(Debug)]
pub struct Instruction {
    pub index: usize,
    pub word_offset: usize,
    pub opcode: u16,
    pub word_count: u16,
    /// Start of this instruction's operands inside [`SpirvModule::words`].
    pub operand_offset: usize,
    pub result_type_id: Option<u32>,
    pub result_id: Option<u32>,
}

#[derive(Debug)]
pub struct Function {
    pub id: u32,
    pub return_type_id: u32,
    pub control: u32,
    pub function_type_id: u32,
    pub first_instruction: usize,
    pub last_instruction: usize,
}

#[derive(Debug)]
pub struct EntryPoint {
    pub execution_model: u32,
    pub function_id: u32,
    pub name: String,
    pub interface_ids: Vec<u32>,
}

#[derive(Debug)]
pub struct SpirvModule {
    pub version_major: u8,
    pub version_minor: u8,
    pub generator: u32,
    pub bound: u32,
    /// Every 32-bit word of the module, header included. Instruction operands
    /// are slices into this buffer, so parsing performs no per-instruction
    /// allocation.
    pub words: Vec<u32>,
    pub instructions: Vec<Instruction>,
    pub functions: Vec<Function>,
    pub entry_points: Vec<EntryPoint>,
    pub names: Vec<(u32, String)>,
}

impl SpirvModule {
    /// Operand words of `instruction` (everything after the opcode word).
    #[inline]
    pub fn operands(&self, instruction: &Instruction) -> &[u32] {
        &self.words
            [instruction.operand_offset..instruction.word_offset + instruction.word_count as usize]
    }
}

impl SpirvModule {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 20 || bytes.len() % 4 != 0 {
            return err("SPIR-V input must contain a header and complete 32-bit words");
        }
        let words = bytes
            .chunks_exact(4)
            .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
            .collect::<Vec<_>>();
        if words[0] != 0x0723_0203 {
            return err("input is not little-endian SPIR-V");
        }
        let version = words[1];
        let bound = words[3];
        let mut module = Self {
            version_major: ((version >> 16) & 0xff) as u8,
            version_minor: ((version >> 8) & 0xff) as u8,
            generator: words[2],
            bound,
            words,
            instructions: vec![],
            functions: vec![],
            entry_points: vec![],
            names: vec![],
        };
        let mut offset = 5usize;
        let mut current_function: Option<usize> = None;
        while offset < module.words.len() {
            let first = module.words[offset];
            let word_count = (first >> 16) as usize;
            let opcode = (first & 0xffff) as u16;
            if word_count == 0 || offset + word_count > module.words.len() {
                return err(format!(
                    "invalid SPIR-V instruction at word {offset}: word_count={word_count}"
                ));
            }
            let operand_offset = offset + 1;
            let operands = &module.words[operand_offset..offset + word_count];
            let (result_type_id, result_id) = result_ids(opcode, operands);
            let index = module.instructions.len();
            module.instructions.push(Instruction {
                index,
                word_offset: offset,
                opcode,
                word_count: word_count as u16,
                operand_offset,
                result_type_id,
                result_id,
            });
            match opcode {
                5 => {
                    if operands.len() >= 2 {
                        module
                            .names
                            .push((operands[0], parse_string(&operands[1..])));
                    }
                }
                15 => {
                    if operands.len() >= 3 {
                        module.entry_points.push(EntryPoint {
                            execution_model: operands[0],
                            function_id: operands[1],
                            name: parse_string(&operands[2..]),
                            interface_ids: entry_interface(operands),
                        });
                    }
                }
                54 => {
                    if operands.len() >= 4 {
                        module.functions.push(Function {
                            id: operands[1],
                            return_type_id: operands[0],
                            control: operands[2],
                            function_type_id: operands[3],
                            first_instruction: index,
                            last_instruction: index,
                        });
                        current_function = Some(module.functions.len() - 1);
                    }
                }
                56 => {
                    if let Some(function) = current_function.take() {
                        module.functions[function].last_instruction = index;
                    }
                }
                _ => {}
            }
            offset += word_count;
        }
        Ok(module)
    }

    pub fn function_name(&self, id: u32) -> String {
        self.names
            .iter()
            .find(|(target, _)| *target == id)
            .map(|(_, name)| name.clone())
            .unwrap_or_else(|| format!("%{id}"))
    }

    pub fn function(&self, id: u32) -> Option<&Function> {
        self.functions.iter().find(|function| function.id == id)
    }
}

fn result_ids(opcode: u16, operands: &[u32]) -> (Option<u32>, Option<u32>) {
    match opcode {
        // Types and labels have a result id but no result type id.
        19..=39 | 248 => (None, operands.first().copied()),
        // Constants and most data-producing instructions have both.
        40..=61 | 64..=245 => {
            if operands.len() >= 2 {
                (Some(operands[0]), Some(operands[1]))
            } else {
                (None, None)
            }
        }
        _ => (None, None),
    }
}

fn parse_string(words: &[u32]) -> String {
    let mut bytes = Vec::new();
    for word in words {
        for byte in word.to_le_bytes() {
            if byte == 0 {
                return String::from_utf8_lossy(&bytes).into_owned();
            }
            bytes.push(byte);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn entry_interface(operands: &[u32]) -> Vec<u32> {
    // The null-terminated name ends on a word boundary. Everything after it
    // is an interface id.
    let mut name_done = false;
    let mut ids = Vec::new();
    for (index, word) in operands.iter().enumerate().skip(2) {
        if !name_done {
            if word.to_le_bytes().contains(&0) {
                name_done = true;
            }
        } else {
            ids.push(*word);
        }
        let _ = index;
    }
    ids
}

pub fn opcode_summary(module: &SpirvModule, function: &Function) -> (u32, String) {
    let instructions = &module.instructions[function.first_instruction..=function.last_instruction];
    (
        instructions.len() as u32,
        instructions
            .iter()
            .map(|i| format!("{:02X}", i.opcode))
            .collect::<Vec<_>>()
            .join(" "),
    )
}
