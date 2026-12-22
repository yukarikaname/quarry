//! WebAssembly MVP module parser with code references and constants.

use crate::error::{QuarryError, Result, err};

#[derive(Debug)]
pub struct FuncType {
    pub params: Vec<u8>,
    pub results: Vec<u8>,
}

#[derive(Debug)]
pub struct Import {
    pub module: String,
    pub name: String,
    pub kind: u8,
    pub type_idx: u32,
}

#[derive(Debug)]
pub struct Export {
    pub name: String,
    pub kind: u8,
    pub index: u32,
}

#[derive(Debug)]
pub struct Function {
    pub type_idx: u32,
    pub export_names: Vec<String>,
    pub code: Option<CodeBody>,
}

#[derive(Debug)]
pub struct CodeBody {
    pub body_off: usize,
    pub code_size: u32,
    pub local_count: u32,
    pub bytes: Vec<u8>,
    pub instructions: Vec<Instruction>,
}

#[derive(Debug)]
pub struct Instruction {
    pub pc: usize,
    pub width: usize,
    pub opcode: u8,
    pub references: Vec<Reference>,
    pub number: Option<Number>,
}

#[derive(Debug)]
pub struct Reference {
    pub kind: &'static str,
    pub index: u32,
}

#[derive(Debug)]
pub struct Number {
    pub kind: &'static str,
    pub long_value: i64,
    pub double_value: Option<f64>,
}

#[derive(Debug)]
pub struct Global {
    pub value_type: u8,
    pub mutable: bool,
    pub init_expr: Vec<u8>,
}

#[derive(Debug)]
pub struct WasmModule {
    pub types: Vec<FuncType>,
    pub imports: Vec<Import>,
    pub functions: Vec<Function>,
    pub exports: Vec<Export>,
    pub globals: Vec<Global>,
    pub start: Option<u32>,
}

impl WasmModule {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
            return err("input is not a WebAssembly module");
        }
        if u32::from_le_bytes(bytes[4..8].try_into().unwrap()) != 1 {
            return err("only WebAssembly binary version 1 is supported");
        }
        let mut module = Self {
            types: vec![],
            imports: vec![],
            functions: vec![],
            exports: vec![],
            globals: vec![],
            start: None,
        };
        let mut function_types = Vec::new();
        let mut r = Reader::new(bytes, 8);
        while r.remaining() > 0 {
            let section = r.u8()?;
            let size = r.uleb()? as usize;
            let mut s = r.sub(size)?;
            match section {
                0 => {
                    let _ = s.take(s.remaining())?;
                }
                1 => {
                    for _ in 0..s.uleb()? {
                        if s.u8()? != 0x60 {
                            return err("expected WebAssembly functype 0x60");
                        }
                        let params = (0..s.uleb()?).map(|_| s.u8()).collect::<Result<Vec<_>>>()?;
                        let results = (0..s.uleb()?).map(|_| s.u8()).collect::<Result<Vec<_>>>()?;
                        module.types.push(FuncType { params, results });
                    }
                }
                2 => {
                    for _ in 0..s.uleb()? {
                        let module_name = s.name()?;
                        let name = s.name()?;
                        let kind = s.u8()?;
                        let type_idx = match kind {
                            0 => s.uleb()?,
                            1 => {
                                s.u8()?;
                                s.u8()?;
                                0
                            }
                            2 => {
                                limits(&mut s)?;
                                0
                            }
                            3 => {
                                s.u8()?;
                                s.u8()?;
                                0
                            }
                            other => return err(format!("unsupported import kind {other}")),
                        };
                        module.imports.push(Import {
                            module: module_name,
                            name,
                            kind,
                            type_idx,
                        });
                    }
                }
                3 => {
                    function_types = (0..s.uleb()?)
                        .map(|_| s.uleb())
                        .collect::<Result<Vec<_>>>()?
                }
                4 | 5 => {
                    let _ = s.take(s.remaining())?;
                }
                6 => {
                    for _ in 0..s.uleb()? {
                        let value_type = s.u8()?;
                        let mutable = s.u8()? != 0;
                        let init_expr = read_expr(&mut s)?;
                        module.globals.push(Global {
                            value_type,
                            mutable,
                            init_expr,
                        });
                    }
                }
                7 => {
                    for _ in 0..s.uleb()? {
                        let name = s.name()?;
                        let kind = s.u8()?;
                        let index = s.uleb()?;
                        module.exports.push(Export { name, kind, index });
                    }
                }
                8 => module.start = Some(s.uleb()?),
                9 | 11 | 12 => {
                    let _ = s.take(s.remaining())?;
                }
                10 => {
                    let imported_functions = module
                        .imports
                        .iter()
                        .filter(|import| import.kind == 0)
                        .count() as u32;
                    let code_bodies = (0..s.uleb()?)
                        .map(|_| parse_code(&mut s))
                        .collect::<Result<Vec<_>>>()?;
                    if code_bodies.len() != function_types.len() {
                        return err(format!(
                            "function/code count mismatch: {} types, {} bodies",
                            function_types.len(),
                            code_bodies.len()
                        ));
                    }
                    for (index, (type_idx, code)) in
                        function_types.iter().zip(code_bodies).enumerate()
                    {
                        let function_idx = imported_functions + index as u32;
                        let export_names = module
                            .exports
                            .iter()
                            .filter(|e| e.kind == 0 && e.index == function_idx)
                            .map(|e| e.name.clone())
                            .collect();
                        module.functions.push(Function {
                            type_idx: *type_idx,
                            export_names,
                            code: Some(code),
                        });
                    }
                }
                other => return err(format!("unsupported WebAssembly section id {other}")),
            }
        }
        Ok(module)
    }

    pub fn function_name(&self, index: u32) -> String {
        let imported = self
            .imports
            .iter()
            .filter(|import| import.kind == 0)
            .collect::<Vec<_>>();
        if let Some(import) = imported.get(index as usize) {
            return format!("{}.{}", import.module, import.name);
        }
        self.functions
            .get(index as usize - imported.len())
            .map_or_else(
                || format!("func[{index}]"),
                |function| {
                    function
                        .export_names
                        .first()
                        .cloned()
                        .unwrap_or_else(|| format!("func[{index}]"))
                },
            )
    }

    pub fn function(&self, index: u32) -> Option<&Function> {
        let imported = self
            .imports
            .iter()
            .filter(|import| import.kind == 0)
            .count();
        self.functions.get(index as usize - imported)
    }
}

fn parse_code(r: &mut Reader<'_>) -> Result<CodeBody> {
    let size = r.uleb()?;
    let body_off = r.position;
    let mut body = r.sub(size as usize)?;
    let declaration_count = body.uleb()?;
    let mut local_count = 0u32;
    for _ in 0..declaration_count {
        local_count = local_count
            .checked_add(body.uleb()?)
            .ok_or_else(|| QuarryError("WASM local count overflow".into()))?;
        body.u8()?;
    }
    let bytes = body.take(body.remaining())?.to_vec();
    let instructions = decode_instructions(&bytes)?;
    Ok(CodeBody {
        body_off,
        code_size: size,
        local_count,
        bytes,
        instructions,
    })
}

fn read_expr(r: &mut Reader<'_>) -> Result<Vec<u8>> {
    let start = r.position;
    loop {
        let op = r.u8()?;
        if op == 0x0b {
            break;
        }
        match op {
            0x41 | 0x42 => {
                r.sleb()?;
            }
            0x43 => {
                r.take(4)?;
            }
            0x44 => {
                r.take(8)?;
            }
            0x23 | 0xd2 => {
                r.uleb()?;
            }
            other => return err(format!("unsupported global init opcode 0x{other:02x}")),
        }
    }
    Ok(r.bytes[start..r.position].to_vec())
}

/// Cheap section scan for the lazy row count: the defined-function count
/// (function section) plus the imported-function count (import entries whose
/// kind is func). Walks section headers only — no types, code, or
/// instructions are decoded.
pub fn function_counts(bytes: &[u8]) -> Result<(u32, u32)> {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
        return err("input is not a WebAssembly module");
    }
    let mut r = Reader::new(bytes, 8);
    let mut defined = 0u32;
    let mut imported = 0u32;
    while r.remaining() > 0 {
        let section = r.u8()?;
        let size = r.uleb()? as usize;
        let mut s = r.sub(size)?;
        match section {
            2 => {
                for _ in 0..s.uleb()? {
                    s.name()?;
                    s.name()?;
                    match s.u8()? {
                        0 => {
                            s.uleb()?;
                            imported += 1;
                        }
                        1 | 3 => {
                            s.u8()?;
                            s.u8()?;
                        }
                        2 => {
                            let flags = s.u8()?;
                            s.uleb()?;
                            if flags & 1 != 0 {
                                s.uleb()?;
                            }
                        }
                        other => return err(format!("unsupported import kind {other}")),
                    }
                }
            }
            3 => defined = s.uleb()?,
            _ => {}
        }
    }
    Ok((defined, imported))
}

fn limits(r: &mut Reader<'_>) -> Result<()> {
    let flags = r.u8()?;
    r.uleb()?;
    if flags & 1 != 0 {
        r.uleb()?;
    }
    Ok(())
}

fn decode_instructions(bytes: &[u8]) -> Result<Vec<Instruction>> {
    let mut output = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let opcode = bytes[pc];
        let mut references = Vec::new();
        let mut number = None;
        let mut width = 1usize;
        match opcode {
            0x02..=0x04 => {
                if bytes
                    .get(pc + 1)
                    .is_some_and(|b| *b == 0x40 || matches!(*b, 0x7b..=0x7f | 0x70 | 0x6f))
                {
                    width = 2;
                } else {
                    let mut r = Reader::new(bytes, pc + 1);
                    r.sleb()?;
                    width = 1 + r.position - (pc + 1);
                }
            }
            0x0c | 0x0d => {
                let mut r = Reader::new(bytes, pc + 1);
                references.push(Reference {
                    kind: "label",
                    index: r.uleb()?,
                });
                width = 1 + r.position - (pc + 1);
            }
            0x0e => {
                let mut r = Reader::new(bytes, pc + 1);
                let count = r.uleb()?;
                for _ in 0..=count {
                    references.push(Reference {
                        kind: "label",
                        index: r.uleb()?,
                    });
                }
                width = 1 + r.position - (pc + 1);
            }
            0x10 | 0x12 | 0xd2 => {
                let mut r = Reader::new(bytes, pc + 1);
                references.push(Reference {
                    kind: "function",
                    index: r.uleb()?,
                });
                width = 1 + r.position - (pc + 1);
            }
            0x11 | 0x13 => {
                let mut r = Reader::new(bytes, pc + 1);
                references.push(Reference {
                    kind: "type",
                    index: r.uleb()?,
                });
                references.push(Reference {
                    kind: "table",
                    index: r.uleb()?,
                });
                width = 1 + r.position - (pc + 1);
            }
            0x14 | 0x15 => {
                let mut r = Reader::new(bytes, pc + 1);
                references.push(Reference {
                    kind: "type",
                    index: r.uleb()?,
                });
                width = 1 + r.position - (pc + 1);
            }
            0x1c => {
                let mut r = Reader::new(bytes, pc + 1);
                for _ in 0..r.uleb()? {
                    r.u8()?;
                }
                width = 1 + r.position - (pc + 1);
            }
            0x20..=0x24 => {
                let mut r = Reader::new(bytes, pc + 1);
                references.push(Reference {
                    kind: if opcode <= 0x22 { "local" } else { "global" },
                    index: r.uleb()?,
                });
                width = 1 + r.position - (pc + 1);
            }
            0x28..=0x3e => {
                let mut r = Reader::new(bytes, pc + 1);
                r.uleb()?;
                r.uleb()?;
                width = 1 + r.position - (pc + 1);
            }
            0x3f | 0x40 => width = 2,
            0x41 | 0x42 => {
                let mut r = Reader::new(bytes, pc + 1);
                let value = r.sleb()?;
                number = Some(Number {
                    kind: if opcode == 0x41 { "i32" } else { "i64" },
                    long_value: value,
                    double_value: Some(value as f64),
                });
                width = 1 + r.position - (pc + 1);
            }
            0x43 => {
                let value = f32::from_le_bytes(bytes[pc + 1..pc + 5].try_into().unwrap());
                number = Some(Number {
                    kind: "f32",
                    long_value: value.to_bits() as i64,
                    double_value: Some(value as f64),
                });
                width = 5;
            }
            0x44 => {
                let value = f64::from_le_bytes(bytes[pc + 1..pc + 9].try_into().unwrap());
                number = Some(Number {
                    kind: "f64",
                    long_value: value.to_bits() as i64,
                    double_value: Some(value),
                });
                width = 9;
            }
            0xd0 => {
                let mut r = Reader::new(bytes, pc + 1);
                r.sleb()?;
                width = 1 + r.position - (pc + 1);
            }
            0xfc => {
                let mut r = Reader::new(bytes, pc + 1);
                let sub = r.uleb()?;
                match sub {
                    0..=7 | 9 | 11 | 15..=17 => {}
                    8 | 10 | 12 | 14 => {
                        r.uleb()?;
                        r.uleb()?;
                    }
                    13 => {
                        r.uleb()?;
                    }
                    other => return err(format!("unsupported 0xfc sub-opcode {other}")),
                }
                width = 1 + r.position - (pc + 1);
            }
            0xfd => {
                let mut r = Reader::new(bytes, pc + 1);
                let sub = r.uleb()?;
                // Sub-opcodes carrying immediates, derived from wabt's
                // assembler: memarg loads/stores (0x00-0x0b, 0x5c-0x5d),
                // memarg+lane (0x54-0x5b), lane index (0x15-0x22), and the
                // two 16-byte immediates (v128.const, i8x16.shuffle). Every
                // other 0xfd sub-opcode is bare.
                match sub {
                    0x00..=0x0b | 0x5c | 0x5d => {
                        r.uleb()?;
                        r.uleb()?;
                    }
                    0x54..=0x5b => {
                        r.uleb()?;
                        r.uleb()?;
                        r.u8()?;
                    }
                    0x15..=0x22 => {
                        r.u8()?;
                    }
                    0x0c | 0x0d => {
                        r.take(16)?;
                    }
                    _ => {}
                }
                width = 1 + r.position - (pc + 1);
            }
            0xfe => {
                let mut r = Reader::new(bytes, pc + 1);
                let sub = r.uleb()?;
                // Atomic loads, stores and read-modify-write ops (sub-opcodes
                // 0x10-0x4e, table derived from wabt) all carry a memarg.
                // notify/wait/fence sit outside that range and are not decoded
                // yet — reject them explicitly rather than mis-walk the stream.
                if (0x10..=0x4e).contains(&sub) {
                    r.uleb()?;
                    r.uleb()?;
                } else {
                    return err(format!(
                        "unsupported atomic (0xfe) sub-opcode {sub:#04x}; only atomic load/store/rmw are decoded"
                    ));
                }
                width = 1 + r.position - (pc + 1);
            }
            _ => {}
        }
        if pc + width > bytes.len() {
            return err(format!(
                "truncated WebAssembly opcode 0x{opcode:02x} at pc {pc}"
            ));
        }
        output.push(Instruction {
            pc,
            width,
            opcode,
            references,
            number,
        });
        pc += width;
    }
    Ok(output)
}

pub fn opcode_summary(code: Option<&CodeBody>) -> (u32, String) {
    match code {
        Some(code) => (
            code.instructions.len() as u32,
            code.instructions
                .iter()
                .map(|i| format!("{:02X}", i.opcode))
                .collect::<Vec<_>>()
                .join(" "),
        ),
        None => (0, String::new()),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], position: usize) -> Self {
        Self { bytes, position }
    }
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.position)
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| QuarryError("WASM offset overflow".into()))?;
        let data = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| QuarryError(format!("truncated WASM at 0x{:x}", self.position)))?;
        self.position = end;
        Ok(data)
    }
    fn sub(&mut self, len: usize) -> Result<Reader<'a>> {
        Ok(Reader::new(self.take(len)?, 0))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn uleb(&mut self) -> Result<u32> {
        let mut value = 0u32;
        for shift in (0..=28).step_by(7) {
            let byte = self.u8()?;
            value |= ((byte & 0x7f) as u32) << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        err("invalid WASM ULEB128")
    }
    fn sleb(&mut self) -> Result<i64> {
        let mut result = 0i64;
        let mut shift = 0;
        loop {
            let byte = self.u8()?;
            result |= ((byte & 0x7f) as i64) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    result |= -1i64 << shift;
                }
                return Ok(result);
            }
            if shift >= 64 {
                return err("invalid WASM SLEB128");
            }
        }
    }
    fn name(&mut self) -> Result<String> {
        let len = self.uleb()? as usize;
        Ok(std::str::from_utf8(self.take(len)?)
            .map_err(|_| QuarryError("invalid UTF-8 WASM name".into()))?
            .into())
    }
}
