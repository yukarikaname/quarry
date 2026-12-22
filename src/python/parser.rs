//! CPython .pyc header, marshal values and code-object parsing.

use crate::error::{QuarryError, Result, err};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    Modern311Plus,
    Legacy310AndBelow,
}

impl Layout {
    pub fn name(self) -> &'static str {
        match self {
            Self::Modern311Plus => "3.11+",
            Self::Legacy310AndBelow => "<=3.10",
        }
    }
}

/// Map a pyc magic number (the leading u16 of the header) to a CPython
/// (major, minor). 3.9 and 3.10 each shipped a single magic; from 3.11 on,
/// every series starts at 2900 + 50*minor (the rule documented in CPython's
/// `importlib._bootstrap_external`). Magics outside the covered range are
/// rejected explicitly rather than guessed at.
pub fn version_from_magic(magic: u16) -> Option<(u8, u8)> {
    match magic {
        3425 => Some((3, 9)),
        3439 => Some((3, 10)),
        3450..=3699 => Some((3, ((magic - 2900) / 50) as u8)),
        _ => None,
    }
}

#[derive(Clone, Debug)]
pub enum MarshalValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    Bytes(Vec<u8>),
    Tuple(Vec<MarshalValue>),
    List(Vec<MarshalValue>),
    Dict(Vec<(MarshalValue, MarshalValue)>),
    Set(Vec<MarshalValue>),
    Slice(Box<MarshalValue>, Box<MarshalValue>, Box<MarshalValue>),
    Code(Box<CodeObject>),
    Ref(u32),
    Other(String),
}

#[derive(Clone, Debug)]
pub struct CodeObject {
    /// The CPython (major, minor) that compiled this code object; selects
    /// the wordcode table for disassembly.
    pub version: (u8, u8),
    pub argcount: u32,
    pub posonlyargcount: u32,
    pub kwonlyargcount: u32,
    pub nlocals: Option<u32>,
    pub stacksize: u32,
    pub flags: u32,
    pub bytecode: Vec<u8>,
    pub consts: Vec<MarshalValue>,
    pub names: Vec<String>,
    pub localsplusnames: Vec<String>,
    pub localspluskinds: Vec<u8>,
    pub varnames: Vec<String>,
    pub freevars: Vec<String>,
    pub cellvars: Vec<String>,
    pub filename: String,
    pub name: String,
    pub qualname: String,
    pub firstlineno: u32,
    pub linetable: Vec<u8>,
    pub exceptiontable: Vec<u8>,
}

#[derive(Debug)]
pub struct PycFile {
    pub magic: u32,
    pub flags: u32,
    pub layout: Layout,
    pub code: CodeObject,
}

impl PycFile {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 16 {
            return err("PYC file is shorter than its 16-byte header");
        }
        if bytes[2] != 0x0d || bytes[3] != 0x0a {
            return err("not a CPython .pyc file (magic trailer is not CR LF)");
        }
        let magic = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let magic16 = u16::from_le_bytes(bytes[..2].try_into().unwrap());
        let flags = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let version = version_from_magic(magic16).ok_or_else(|| {
            QuarryError(format!(
                "unsupported CPython pyc magic {magic16} (quarry covers 3.9 through 3.15)"
            ))
        })?;
        let layout = if version >= (3, 11) {
            Layout::Modern311Plus
        } else {
            Layout::Legacy310AndBelow
        };
        let payload = &bytes[16..];
        let mut reader = Reader::new(payload, version, layout);
        match reader.value() {
            Ok(MarshalValue::Code(code)) if reader.position == payload.len() => Ok(Self {
                magic,
                flags,
                layout,
                code: *code,
            }),
            Ok(_) => err(format!(
                "{} layout: trailing bytes after the code object, or the root value is not code",
                layout.name()
            )),
            Err(error) => err(format!("{} layout: {error}", layout.name())),
        }
    }
}

#[derive(Debug)]
pub struct Instruction {
    pub pc: usize,
    pub width: usize,
    pub opcode: u8,
    pub raw_arg: u8,
    pub arg: u32,
    pub references: Vec<Reference>,
    pub number: Option<Number>,
}

#[derive(Debug)]
pub struct Reference {
    pub kind: &'static str,
    pub index: u32,
    pub name: Option<String>,
}

#[derive(Debug)]
pub struct Number {
    pub kind: &'static str,
    pub long_value: i64,
    pub double_value: Option<f64>,
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
    version: (u8, u8),
    layout: Layout,
    depth: usize,
    references: Vec<MarshalValue>,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], version: (u8, u8), layout: Layout) -> Self {
        Self {
            bytes,
            position: 0,
            version,
            layout,
            depth: 0,
            references: Vec::new(),
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| QuarryError("marshal offset overflow".into()))?;
        let data = self.bytes.get(self.position..end).ok_or_else(|| {
            QuarryError(format!("truncated marshal value at 0x{:x}", self.position))
        })?;
        self.position = end;
        Ok(data)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn string(&mut self, len: usize) -> Result<String> {
        Ok(std::str::from_utf8(self.take(len)?)
            .map_err(|_| QuarryError("invalid UTF-8 marshal string".into()))?
            .into())
    }

    fn string_tuple(&mut self) -> Result<Vec<String>> {
        match self.resolved()? {
            MarshalValue::Tuple(values) => values
                .into_iter()
                .map(|value| match value {
                    MarshalValue::String(value) => Ok(value),
                    MarshalValue::Ref(index) => match self.references.get(index as usize) {
                        Some(MarshalValue::String(value)) => Ok(value.clone()),
                        _ => Ok(format!("ref[{index}]")),
                    },
                    other => err(format!("expected string tuple member, got {other:?}")),
                })
                .collect(),
            other => err(format!("expected string tuple, got {other:?}")),
        }
    }

    fn value(&mut self) -> Result<MarshalValue> {
        if self.depth > 128 {
            return err("marshal nesting exceeds 128 levels");
        }
        self.depth += 1;
        let result = self.value_inner();
        self.depth -= 1;
        result
    }

    fn value_inner(&mut self) -> Result<MarshalValue> {
        let type_byte = self.u8()?;
        let flagged = type_byte & 0x80 != 0;
        let ref_index = if flagged {
            let index = self.references.len();
            self.references.push(MarshalValue::Null);
            Some(index)
        } else {
            None
        };
        let tag = type_byte & 0x7f;
        if std::env::var_os("QUARRY_DEBUG_MARSHAL").is_some() && self.position > 0x1000 {
            eprintln!(
                "marshal value tag=0x{tag:02x} offset=0x{:x}",
                self.position - 1
            );
        }
        let value = match tag {
            b'0' => MarshalValue::Null,
            b'N' => MarshalValue::Other("None".into()),
            b'F' => MarshalValue::Bool(false),
            b'T' => MarshalValue::Bool(true),
            b'.' => MarshalValue::Other("Ellipsis".into()),
            b'S' => MarshalValue::Other("StopIteration".into()),
            b'i' => MarshalValue::Int(self.u32()? as i32 as i64),
            b'I' => MarshalValue::Int(self.u64()? as i64),
            b'g' => MarshalValue::Float(f64::from_bits(self.u64()?)),
            b'f' => {
                let len = self.u8()? as usize;
                let text = self.string(len)?;
                MarshalValue::Float(
                    text.parse()
                        .map_err(|_| QuarryError("invalid marshal float".into()))?,
                )
            }
            b'l' => {
                let count = self.u32()? as i32;
                let mut value = 0i128;
                for i in 0..count.unsigned_abs() {
                    let digit = u16::from_le_bytes(self.take(2)?.try_into().unwrap()) as i128;
                    value |= digit << (15 * i);
                }
                let signed = if count < 0 { -value } else { value };
                MarshalValue::Int(i64::try_from(signed).unwrap_or(if signed < 0 {
                    i64::MIN
                } else {
                    i64::MAX
                }))
            }
            b's' => {
                let len = self.u32()? as usize;
                MarshalValue::Bytes(self.take(len)?.to_vec())
            }
            b't' | b'R' | b'r' => {
                let index = self.u32()?;
                MarshalValue::Ref(index)
            }
            b'u' | b'a' | b'A' => {
                let len = self.u32()? as usize;
                MarshalValue::String(self.string(len)?)
            }
            b'z' | b'Z' => {
                let len = self.u8()? as usize;
                MarshalValue::String(self.string(len)?)
            }
            b'(' => {
                let count = self.u32()? as usize;
                MarshalValue::Tuple(
                    (0..count)
                        .map(|_| self.value())
                        .collect::<Result<Vec<_>>>()?,
                )
            }
            b')' => {
                let count = self.u8()? as usize;
                MarshalValue::Tuple(
                    (0..count)
                        .map(|_| self.value())
                        .collect::<Result<Vec<_>>>()?,
                )
            }
            b'[' => {
                let count = self.u32()? as usize;
                MarshalValue::List(
                    (0..count)
                        .map(|_| self.value())
                        .collect::<Result<Vec<_>>>()?,
                )
            }
            b'{' => {
                let mut values = Vec::new();
                while self.peek() != Some(b'0') {
                    let key = self.value()?;
                    let value = self.value()?;
                    values.push((key, value));
                }
                self.u8()?;
                MarshalValue::Dict(values)
            }
            b'<' | b'>' => {
                let count = self.u32()? as usize;
                MarshalValue::Set(
                    (0..count)
                        .map(|_| self.value())
                        .collect::<Result<Vec<_>>>()?,
                )
            }
            b':' => {
                // TYPE_SLICE: start, stop, step, each a full marshal object.
                let start = self.value()?;
                let stop = self.value()?;
                let step = self.value()?;
                MarshalValue::Slice(Box::new(start), Box::new(stop), Box::new(step))
            }
            b'c' => MarshalValue::Code(Box::new(self.code()?)),
            b'x' => {
                let real = f64::from_bits(self.u64()?);
                let imag = f64::from_bits(self.u64()?);
                MarshalValue::Other(format!("complex({real},{imag})"))
            }
            b'y' => {
                let real = f32::from_bits(self.u32()?);
                let imag = f32::from_bits(self.u32()?);
                MarshalValue::Other(format!("complex32({real},{imag})"))
            }
            other => {
                return err(format!(
                    "unsupported marshal type 0x{other:02x} at offset 0x{:x}",
                    self.position - 1
                ));
            }
        };
        if let Some(index) = ref_index {
            self.references[index] = value.clone();
        }
        Ok(value)
    }

    fn debug(&mut self, stage: &str) -> Result<()> {
        if std::env::var_os("QUARRY_DEBUG_MARSHAL").is_some() {
            eprintln!(
                "marshal {stage} offset=0x{:x} next=0x{:02x?}",
                self.position,
                self.bytes.get(self.position..self.position + 8)
            );
        }
        Ok(())
    }

    fn resolved(&mut self) -> Result<MarshalValue> {
        let mut value = self.value()?;
        for _ in 0..4 {
            if let MarshalValue::Ref(index) = value {
                value = self
                    .references
                    .get(index as usize)
                    .cloned()
                    .unwrap_or(MarshalValue::Ref(index));
            } else {
                break;
            }
        }
        Ok(value)
    }

    fn code(&mut self) -> Result<CodeObject> {
        self.debug("code")?;
        let argcount = self.u32()?;
        let posonlyargcount = self.u32()?;
        let kwonlyargcount = self.u32()?;
        let nlocals = if self.layout == Layout::Legacy310AndBelow {
            Some(self.u32()?)
        } else {
            None
        };
        let stacksize = self.u32()?;
        let flags = self.u32()?;
        let bytecode = match self.resolved()? {
            MarshalValue::Bytes(bytes) => bytes,
            other => return err(format!("code object bytecode is not bytes: {other:?}")),
        };
        self.debug("bytecode")?;
        let consts = match self.resolved()? {
            MarshalValue::Tuple(values) => values,
            other => return err(format!("code object consts is not a tuple: {other:?}")),
        };
        self.debug("consts")?;
        let names = self.string_tuple()?;
        self.debug("names")?;
        let (localsplusnames, localspluskinds, varnames, freevars, cellvars) =
            if self.layout == Layout::Modern311Plus {
                let names = self.string_tuple()?;
                let kinds = match self.resolved()? {
                    MarshalValue::Bytes(bytes) => bytes,
                    other => return err(format!("localspluskinds is not bytes: {other:?}")),
                };
                (names, kinds, Vec::new(), Vec::new(), Vec::new())
            } else {
                let varnames = self.string_tuple()?;
                let freevars = self.string_tuple()?;
                let cellvars = self.string_tuple()?;
                (Vec::new(), Vec::new(), varnames, freevars, cellvars)
            };
        self.debug("locals")?;
        let filename = match self.resolved()? {
            MarshalValue::String(value) => value,
            other => return err(format!("filename is not string: {other:?}")),
        };
        let name = match self.resolved()? {
            MarshalValue::String(value) => value,
            other => return err(format!("name is not string: {other:?}")),
        };
        // 3.11 added co_qualname to the marshal stream; before that the code
        // object has no qualname, so fall back to the plain name.
        let qualname = if self.layout == Layout::Legacy310AndBelow {
            name.clone()
        } else {
            match self.resolved()? {
                MarshalValue::String(value) => value,
                MarshalValue::Ref(index) => match self.references.get(index as usize) {
                    Some(MarshalValue::String(value)) => value.clone(),
                    _ => format!("ref[{index}]"),
                },
                other => return err(format!("qualname is not string: {other:?}")),
            }
        };
        self.debug("metadata")?;
        let firstlineno = self.u32()?;
        let linetable = match self.resolved()? {
            MarshalValue::Bytes(bytes) => bytes,
            other => return err(format!("linetable is not bytes: {other:?}")),
        };
        let exceptiontable = if self.layout == Layout::Modern311Plus {
            match self.resolved()? {
                MarshalValue::Bytes(bytes) => bytes,
                other => return err(format!("exceptiontable is not bytes: {other:?}")),
            }
        } else {
            Vec::new()
        };
        Ok(CodeObject {
            version: self.version,
            argcount,
            posonlyargcount,
            kwonlyargcount,
            nlocals,
            stacksize,
            flags,
            bytecode,
            consts,
            names,
            localsplusnames,
            localspluskinds,
            varnames,
            freevars,
            cellvars,
            filename,
            name,
            qualname,
            firstlineno,
            linetable,
            exceptiontable,
        })
    }
}

pub fn opcode_summary(code: &CodeObject) -> (u32, String) {
    let instructions = &code.bytecode;
    let count = instructions.len() / 2;
    (
        count as u32,
        instructions
            .chunks_exact(2)
            .map(|pair| format!("{:02X}", pair[0]))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_slice_constants() {
        // TYPE_SLICE ':' followed by start, stop, step as marshal objects:
        // None, small int 2, None. Real 3.15 stdlib bytecode (argparse.pyc)
        // carries slice constants this way.
        let bytes = [b':', b'N', b'i', 2, 0, 0, 0, b'N'];
        let mut reader = Reader::new(&bytes, (3, 15), Layout::Modern311Plus);
        let value = reader.value().unwrap();
        match value {
            MarshalValue::Slice(start, stop, step) => {
                assert!(matches!(*start, MarshalValue::Other(ref s) if s == "None"));
                assert!(matches!(*stop, MarshalValue::Int(2)));
                assert!(matches!(*step, MarshalValue::Other(ref s) if s == "None"));
            }
            other => panic!("expected slice, got {other:?}"),
        }
    }

    #[test]
    fn parses_cpython_315_nested_code_objects() {
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/example.pyc",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let file = PycFile::parse(&bytes).unwrap();
        assert_eq!(file.layout, Layout::Modern311Plus);
        assert_eq!(file.code.name, "<module>");
        assert_eq!(file.code.consts.len(), 2);
        let code_objects = file
            .code
            .consts
            .iter()
            .filter_map(|value| match value {
                MarshalValue::Code(code) => Some(code),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(code_objects.len(), 2);
        assert_eq!(code_objects[1].name, "main");
        assert_eq!(code_objects[1].bytecode.len(), 66);
        assert_eq!(code_objects[1].names, ["print", "square"]);
    }

    #[test]
    fn version_from_magic_covers_known_series() {
        // One shipped magic per series for 3.9/3.10; 2900 + 50*minor starts
        // every 3.11+ series (the rule from CPython's importlib bootstrap).
        assert_eq!(version_from_magic(3425), Some((3, 9)));
        assert_eq!(version_from_magic(3439), Some((3, 10)));
        assert_eq!(version_from_magic(3495), Some((3, 11)));
        assert_eq!(version_from_magic(3531), Some((3, 12)));
        assert_eq!(version_from_magic(3571), Some((3, 13)));
        assert_eq!(version_from_magic(3627), Some((3, 14)));
        assert_eq!(version_from_magic(3666), Some((3, 15)));
        assert_eq!(version_from_magic(3450), Some((3, 11)));
        assert_eq!(version_from_magic(3699), Some((3, 15)));
        // Outside the covered range: explicit rejection, never a guess.
        assert_eq!(version_from_magic(3394), None); // 3.7
        assert_eq!(version_from_magic(3413), None); // 3.8
        assert_eq!(version_from_magic(3700), None); // 3.16, no table yet
    }

    #[test]
    fn parses_every_supported_python_version() {
        let fixtures = [
            ("example39.pyc", (3, 9), Layout::Legacy310AndBelow),
            ("example310.pyc", (3, 10), Layout::Legacy310AndBelow),
            ("example311.pyc", (3, 11), Layout::Modern311Plus),
            ("example312.pyc", (3, 12), Layout::Modern311Plus),
            ("example313.pyc", (3, 13), Layout::Modern311Plus),
            ("example314.pyc", (3, 14), Layout::Modern311Plus),
            ("example.pyc", (3, 15), Layout::Modern311Plus),
        ];
        for (name, version, layout) in fixtures {
            let bytes = std::fs::read(format!(
                "{}/tests/fixtures/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap_or_else(|error| panic!("{name}: {error}"));
            let file = PycFile::parse(&bytes).unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(file.code.version, version, "{name}");
            assert_eq!(file.layout, layout, "{name}");
            assert_eq!(file.code.name, "<module>", "{name}");
            // Full instruction decode must succeed for every supported version.
            let instructions = crate::python::dis::decode_instructions(&file.code)
                .unwrap_or_else(|error| panic!("{name} decode: {error}"));
            assert!(!instructions.is_empty(), "{name} decoded no instructions");
        }
    }

    #[test]
    fn legacy_layout_falls_back_qualname_to_name() {
        // 3.9/3.10 marshal has no qualname; the parser must fall back to the
        // plain name instead of desynchronizing the stream.
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/example39.pyc",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let file = PycFile::parse(&bytes).unwrap();
        fn walk(code: &CodeObject) {
            assert_eq!(code.qualname, code.name, "qualname of {}", code.name);
            for value in &code.consts {
                if let MarshalValue::Code(child) = value {
                    walk(child);
                }
            }
        }
        walk(&file.code);
    }
}
