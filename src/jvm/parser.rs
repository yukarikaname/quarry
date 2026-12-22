//! JVM .class parser (Java 1.0 through current class-file layouts).

use crate::error::{QuarryError, Result, err};

#[derive(Clone, Debug)]
pub enum CpEntry {
    Empty,
    Utf8(String),
    Integer(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    StringRef(u16),
    MemberRef {
        tag: u8,
        class_index: u16,
        name_and_type_index: u16,
    },
    NameAndType {
        name_index: u16,
        descriptor_index: u16,
    },
    MethodHandle {
        kind: u8,
        reference_index: u16,
    },
    MethodType(u16),
    Dynamic {
        tag: u8,
        bootstrap_index: u16,
        name_and_type_index: u16,
    },
    Module(u16),
    Package(u16),
}

impl CpEntry {
    pub fn tag(&self) -> u8 {
        match self {
            Self::Empty => 0,
            Self::Utf8(_) => 1,
            Self::Integer(_) => 3,
            Self::Float(_) => 4,
            Self::Long(_) => 5,
            Self::Double(_) => 6,
            Self::Class(_) => 7,
            Self::StringRef(_) => 8,
            Self::MemberRef { tag, .. } => *tag,
            Self::NameAndType { .. } => 12,
            Self::MethodHandle { .. } => 15,
            Self::MethodType(_) => 16,
            Self::Dynamic { tag, .. } => *tag,
            Self::Module(_) => 19,
            Self::Package(_) => 20,
        }
    }

    pub fn tag_name(&self) -> &'static str {
        match self.tag() {
            1 => "Utf8",
            3 => "Integer",
            4 => "Float",
            5 => "Long",
            6 => "Double",
            7 => "Class",
            8 => "String",
            9 => "Fieldref",
            10 => "Methodref",
            11 => "InterfaceMethodref",
            12 => "NameAndType",
            15 => "MethodHandle",
            16 => "MethodType",
            17 => "Dynamic",
            18 => "InvokeDynamic",
            19 => "Module",
            20 => "Package",
            _ => "Empty",
        }
    }
}

#[derive(Debug)]
pub struct JvmField {
    pub access_flags: u16,
    pub name_index: u16,
    pub descriptor_index: u16,
}

#[derive(Debug)]
pub struct JvmMethod {
    pub access_flags: u16,
    pub name_index: u16,
    pub descriptor_index: u16,
    pub code: Option<JvmCode>,
}

#[derive(Debug)]
pub struct JvmCode {
    pub max_stack: u16,
    pub max_locals: u16,
    pub bytes: Vec<u8>,
    pub exception_count: u16,
    pub instructions: Vec<JvmInstruction>,
}

#[derive(Debug)]
pub struct JvmInstruction {
    pub pc: usize,
    pub width: usize,
    pub opcode: u8,
    pub references: Vec<JvmReference>,
    pub number: Option<JvmNumber>,
}

#[derive(Debug)]
pub struct JvmReference {
    pub kind: &'static str,
    pub cp_idx: u16,
    pub using_type: Option<&'static str>,
}

#[derive(Debug)]
pub struct JvmNumber {
    pub kind: &'static str,
    pub long_value: i64,
    pub double_value: Option<f64>,
}

#[derive(Debug)]
pub struct ClassFile {
    pub minor: u16,
    pub major: u16,
    pub constant_pool: Vec<CpEntry>,
    pub access_flags: u16,
    pub this_class: u16,
    pub super_class: u16,
    pub interfaces: Vec<u16>,
    pub fields: Vec<JvmField>,
    pub methods: Vec<JvmMethod>,
    pub source_file: Option<String>,
}

impl ClassFile {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_with_code(bytes, true)
    }

    pub fn parse_with_code(bytes: &[u8], prepare_code: bool) -> Result<Self> {
        let mut r = Reader::new(bytes);
        if r.u4()? != 0xcafe_babe {
            return err("input is not a JVM .class file");
        }
        let minor = r.u2()?;
        let major = r.u2()?;
        let count = r.u2()? as usize;
        if count == 0 {
            return err("JVM constant_pool_count is zero");
        }
        let mut constant_pool = Vec::with_capacity(count);
        constant_pool.push(CpEntry::Empty);
        let mut index = 1usize;
        while index < count {
            let tag = r.u1()?;
            let entry = match tag {
                1 => {
                    let len = r.u2()? as usize;
                    CpEntry::Utf8(decode_mutf8(r.take(len)?))
                }
                3 => CpEntry::Integer(r.u4()? as i32),
                4 => CpEntry::Float(f32::from_bits(r.u4()?)),
                5 => CpEntry::Long(r.u8()? as i64),
                6 => CpEntry::Double(f64::from_bits(r.u8()?)),
                7 => CpEntry::Class(r.u2()?),
                8 => CpEntry::StringRef(r.u2()?),
                9..=11 => CpEntry::MemberRef {
                    tag,
                    class_index: r.u2()?,
                    name_and_type_index: r.u2()?,
                },
                12 => CpEntry::NameAndType {
                    name_index: r.u2()?,
                    descriptor_index: r.u2()?,
                },
                15 => CpEntry::MethodHandle {
                    kind: r.u1()?,
                    reference_index: r.u2()?,
                },
                16 => CpEntry::MethodType(r.u2()?),
                17 | 18 => CpEntry::Dynamic {
                    tag,
                    bootstrap_index: r.u2()?,
                    name_and_type_index: r.u2()?,
                },
                19 => CpEntry::Module(r.u2()?),
                20 => CpEntry::Package(r.u2()?),
                other => {
                    return err(format!(
                        "unsupported JVM constant-pool tag {other} at index {index}"
                    ));
                }
            };
            constant_pool.push(entry);
            if matches!(tag, 5 | 6) {
                constant_pool.push(CpEntry::Empty);
                index += 1;
            }
            index += 1;
        }
        let access_flags = r.u2()?;
        let this_class = r.u2()?;
        let super_class = r.u2()?;
        let interfaces = (0..r.u2()?).map(|_| r.u2()).collect::<Result<Vec<_>>>()?;
        let fields = (0..r.u2()?)
            .map(|_| parse_field(&mut r))
            .collect::<Result<Vec<_>>>()?;
        let methods = (0..r.u2()?)
            .map(|_| parse_method(&mut r, &constant_pool, prepare_code))
            .collect::<Result<Vec<_>>>()?;
        let mut source_file = None;
        for _ in 0..r.u2()? {
            let name_index = r.u2()?;
            let len = r.u4()? as usize;
            let data = r.take(len)?;
            if cp_utf8(&constant_pool, name_index)? == "SourceFile" && len == 2 {
                let source_index = u16::from_be_bytes([data[0], data[1]]);
                source_file = Some(cp_utf8(&constant_pool, source_index)?.to_string());
            }
        }
        Ok(Self {
            minor,
            major,
            constant_pool,
            access_flags,
            this_class,
            super_class,
            interfaces,
            fields,
            methods,
            source_file,
        })
    }

    pub fn utf8(&self, index: u16) -> Result<&str> {
        cp_utf8(&self.constant_pool, index)
    }

    pub fn class_internal_name(&self, class_index: u16) -> Result<&str> {
        match self.cp(class_index)? {
            CpEntry::Class(name_index) => self.utf8(*name_index),
            _ => err(format!(
                "constant-pool index {class_index} is not a Class entry"
            )),
        }
    }

    pub fn class_descriptor(&self, class_index: u16) -> Result<String> {
        let name = self.class_internal_name(class_index)?;
        Ok(if name.starts_with('[') {
            name.into()
        } else {
            format!("L{name};")
        })
    }

    pub fn this_descriptor(&self) -> Result<String> {
        self.class_descriptor(self.this_class)
    }

    pub fn name_and_type(&self, index: u16) -> Result<(&str, &str)> {
        match self.cp(index)? {
            CpEntry::NameAndType {
                name_index,
                descriptor_index,
            } => Ok((self.utf8(*name_index)?, self.utf8(*descriptor_index)?)),
            _ => err(format!("constant-pool index {index} is not NameAndType")),
        }
    }

    pub fn member(&self, index: u16) -> Result<(String, String, String)> {
        match self.cp(index)? {
            CpEntry::MemberRef {
                class_index,
                name_and_type_index,
                ..
            } => {
                let class = self.class_descriptor(*class_index)?;
                let (name, descriptor) = self.name_and_type(*name_and_type_index)?;
                Ok((class, name.into(), descriptor.into()))
            }
            CpEntry::Dynamic {
                name_and_type_index,
                ..
            } => {
                let (name, descriptor) = self.name_and_type(*name_and_type_index)?;
                Ok((String::new(), name.into(), descriptor.into()))
            }
            _ => err(format!(
                "constant-pool index {index} is not a member reference"
            )),
        }
    }

    pub fn method_descriptor(
        &self,
        class_index: u16,
        name_index: u16,
        descriptor_index: u16,
    ) -> Result<String> {
        Ok(format!(
            "{}->{}{}",
            self.class_descriptor(class_index)?,
            self.utf8(name_index)?,
            self.utf8(descriptor_index)?
        ))
    }

    pub fn field_descriptor(
        &self,
        class_index: u16,
        name_index: u16,
        descriptor_index: u16,
    ) -> Result<String> {
        Ok(format!(
            "{}->{}:{}",
            self.class_descriptor(class_index)?,
            self.utf8(name_index)?,
            self.utf8(descriptor_index)?
        ))
    }

    pub fn string_constant(&self, index: u16) -> Result<&str> {
        match self.cp(index)? {
            CpEntry::StringRef(utf8_index) => self.utf8(*utf8_index),
            _ => err(format!(
                "constant-pool index {index} is not a String constant"
            )),
        }
    }

    pub fn cp(&self, index: u16) -> Result<&CpEntry> {
        self.constant_pool
            .get(index as usize)
            .ok_or_else(|| QuarryError(format!("constant-pool index {index} out of range")))
    }
}

fn cp_utf8(pool: &[CpEntry], index: u16) -> Result<&str> {
    match pool.get(index as usize) {
        Some(CpEntry::Utf8(value)) => Ok(value),
        _ => err(format!("constant-pool index {index} is not Utf8")),
    }
}

fn parse_field(r: &mut Reader<'_>) -> Result<JvmField> {
    let field = JvmField {
        access_flags: r.u2()?,
        name_index: r.u2()?,
        descriptor_index: r.u2()?,
    };
    skip_attributes(r)?;
    Ok(field)
}

fn parse_method(r: &mut Reader<'_>, pool: &[CpEntry], prepare_code: bool) -> Result<JvmMethod> {
    let access_flags = r.u2()?;
    let name_index = r.u2()?;
    let descriptor_index = r.u2()?;
    let mut code = None;
    for _ in 0..r.u2()? {
        let attribute_name = r.u2()?;
        let len = r.u4()? as usize;
        if prepare_code && cp_utf8(pool, attribute_name)? == "Code" {
            code = Some(parse_code(&mut r.slice(len)?)?);
        } else {
            r.take(len)?;
        }
    }
    Ok(JvmMethod {
        access_flags,
        name_index,
        descriptor_index,
        code,
    })
}

fn parse_code(r: &mut Reader<'_>) -> Result<JvmCode> {
    let max_stack = r.u2()?;
    let max_locals = r.u2()?;
    let code_length = r.u4()? as usize;
    let bytes = r.take(code_length)?.to_vec();
    let exception_count = r.u2()?;
    r.take(exception_count as usize * 8)?;
    skip_attributes(r)?;
    let instructions = decode_instructions(&bytes)?;
    Ok(JvmCode {
        max_stack,
        max_locals,
        bytes,
        exception_count,
        instructions,
    })
}

fn skip_attributes(r: &mut Reader<'_>) -> Result<()> {
    for _ in 0..r.u2()? {
        r.u2()?;
        let len = r.u4()? as usize;
        r.take(len)?;
    }
    Ok(())
}

fn decode_instructions(bytes: &[u8]) -> Result<Vec<JvmInstruction>> {
    let mut output = Vec::new();
    let mut pc = 0usize;
    while pc < bytes.len() {
        let opcode = bytes[pc];
        let width = instruction_width(bytes, pc)?;
        if pc + width > bytes.len() {
            return err(format!("truncated JVM opcode 0x{opcode:02x} at pc {pc}"));
        }
        let mut references = Vec::new();
        let mut number = None;
        match opcode {
            0x10 => number = Some(make_number("byte", bytes[pc + 1] as i8 as i64)),
            0x11 => {
                number = Some(make_number(
                    "short",
                    i16::from_be_bytes([bytes[pc + 1], bytes[pc + 2]]) as i64,
                ))
            }
            0x12 => add_cp_reference(
                bytes,
                pc + 1,
                bytes[pc + 1] as u16,
                &mut references,
                &mut number,
            )?,
            0x13 | 0x14 => add_cp_reference(
                bytes,
                pc + 1,
                u16::from_be_bytes([bytes[pc + 1], bytes[pc + 2]]),
                &mut references,
                &mut number,
            )?,
            0xb2 | 0xb4 => references.push(JvmReference {
                kind: "field",
                cp_idx: be_u16(bytes, pc + 1),
                using_type: Some("get"),
            }),
            0xb3 | 0xb5 => references.push(JvmReference {
                kind: "field",
                cp_idx: be_u16(bytes, pc + 1),
                using_type: Some("put"),
            }),
            0xb6..=0xb9 => references.push(JvmReference {
                kind: "method",
                cp_idx: be_u16(bytes, pc + 1),
                using_type: None,
            }),
            0xba => references.push(JvmReference {
                kind: "dynamic",
                cp_idx: be_u16(bytes, pc + 1),
                using_type: None,
            }),
            0xbb | 0xbd | 0xc0 | 0xc1 | 0xc5 => references.push(JvmReference {
                kind: "type",
                cp_idx: be_u16(bytes, pc + 1),
                using_type: None,
            }),
            0xbc => references.push(JvmReference {
                kind: "primitive_type",
                cp_idx: bytes[pc + 1] as u16,
                using_type: None,
            }),
            _ => {}
        }
        output.push(JvmInstruction {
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

fn add_cp_reference(
    bytes: &[u8],
    at: usize,
    cp_idx: u16,
    references: &mut Vec<JvmReference>,
    number: &mut Option<JvmNumber>,
) -> Result<()> {
    let _ = at;
    references.push(JvmReference {
        kind: "constant",
        cp_idx,
        using_type: None,
    });
    // The loader resolves constant tags. ldc numbers are also surfaced here
    // where the raw operand is available; cp numeric values are resolved later.
    let _ = number;
    let _ = bytes;
    Ok(())
}

fn make_number(kind: &'static str, value: i64) -> JvmNumber {
    JvmNumber {
        kind,
        long_value: value,
        double_value: (!matches!(kind, "byte" | "short")).then_some(value as f64),
    }
}

fn instruction_width(bytes: &[u8], pc: usize) -> Result<usize> {
    let opcode = bytes[pc];
    Ok(match opcode {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 2,
        0x11
        | 0x13
        | 0x14
        | 0x84
        | 0x99..=0xa8
        | 0xb2..=0xb8
        | 0xbb
        | 0xbd
        | 0xc0
        | 0xc1
        | 0xc6
        | 0xc7 => 3,
        0xb9 | 0xba | 0xc8 | 0xc9 => 5,
        0xc5 => 4,
        0xc4 => {
            let nested = *bytes
                .get(pc + 1)
                .ok_or_else(|| QuarryError("truncated wide instruction".into()))?;
            if nested == 0x84 { 6 } else { 4 }
        }
        0xaa => {
            let padding = (4 - ((pc + 1) % 4)) % 4;
            let at = pc + 1 + padding;
            let low = be_i32(bytes, at + 4)?;
            let high = be_i32(bytes, at + 8)?;
            let count = high
                .checked_sub(low)
                .and_then(|n| n.checked_add(1))
                .ok_or_else(|| QuarryError("invalid tableswitch range".into()))?
                as usize;
            1 + padding + 12 + count * 4
        }
        0xab => {
            let padding = (4 - ((pc + 1) % 4)) % 4;
            let at = pc + 1 + padding;
            let count = be_i32(bytes, at + 4)? as usize;
            1 + padding + 8 + count * 8
        }
        _ => 1,
    })
}

fn be_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

fn be_i32(bytes: &[u8], at: usize) -> Result<i32> {
    let data = bytes
        .get(at..at + 4)
        .ok_or_else(|| QuarryError("truncated switch operand".into()))?;
    Ok(i32::from_be_bytes(data.try_into().unwrap()))
}

pub fn primitive_array_type(code: u16) -> &'static str {
    match code {
        4 => "Z",
        5 => "C",
        6 => "F",
        7 => "D",
        8 => "B",
        9 => "S",
        10 => "I",
        11 => "J",
        _ => "?",
    }
}

pub fn opcode_summary(code: Option<&JvmCode>) -> (u32, String) {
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

fn decode_mutf8(bytes: &[u8]) -> String {
    // Class files use the same basic MUTF-8 representation as DEX for NUL and
    // supplementary characters. Invalid sequences are replaced, not trusted.
    let mut units = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let first = bytes[i];
        if first & 0x80 == 0 {
            units.push(first as u16);
            i += 1;
        } else if first & 0xe0 == 0xc0 && i + 1 < bytes.len() && bytes[i + 1] & 0xc0 == 0x80 {
            units.push((((first & 0x1f) as u16) << 6) | (bytes[i + 1] & 0x3f) as u16);
            i += 2;
        } else if first & 0xf0 == 0xe0
            && i + 2 < bytes.len()
            && bytes[i + 1] & 0xc0 == 0x80
            && bytes[i + 2] & 0xc0 == 0x80
        {
            units.push(
                (((first & 0x0f) as u16) << 12)
                    | (((bytes[i + 1] & 0x3f) as u16) << 6)
                    | (bytes[i + 2] & 0x3f) as u16,
            );
            i += 3;
        } else {
            units.push(0xfffd);
            i += 1;
        }
    }
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(len)
            .ok_or_else(|| QuarryError("class-file offset overflow".into()))?;
        let data = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| QuarryError(format!("truncated class file at 0x{:x}", self.position)))?;
        self.position = end;
        Ok(data)
    }

    fn u1(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u2(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u4(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn slice(&mut self, len: usize) -> Result<Reader<'a>> {
        Ok(Reader {
            bytes: self.take(len)?,
            position: 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn widths_include_variable_and_wide_instructions() {
        assert_eq!(instruction_width(&[0xb8, 0, 1], 0).unwrap(), 3);
        assert_eq!(instruction_width(&[0xb9, 0, 1, 1, 0], 0).unwrap(), 5);
        assert_eq!(instruction_width(&[0xc4, 0x15, 0, 1], 0).unwrap(), 4);
        assert_eq!(instruction_width(&[0xc4, 0x84, 1, 0, 0, 1], 0).unwrap(), 6);
        assert_eq!(
            instruction_width(&[0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 0).unwrap(),
            20
        );
    }
}
