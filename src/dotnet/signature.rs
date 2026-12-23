//! ECMA-335 signature blob decoder.
//!
//! Renders the `Blob` heaps behind `MethodDef.Signature`, `FieldDef.Signature`
//! and `MemberRef.Signature` into readable type signatures so agents can query
//! them as text instead of raw hex. Element types and the signature grammar
//! follow ECMA-335 II.23.1.16 (element types) and II.23.2.1 (MethodDefSig).
//!
//! The rendered form is the type signature only — `rettype(param, ...)` for
//! methods and `type` for fields. The member name lives in its own column, so
//! it is not repeated here.
//!
//! Coded indexes inside signature blobs store their `(row << 2) | tag` value
//! as a compressed integer (II.23.2), unlike metadata table columns which use
//! fixed-width 2/4-byte indexes. Verified byte-for-byte against Mono- and
//! Microsoft-compiled assemblies.

use crate::dotnet::parser::{Cell, DotnetAssembly, compressed_u32};
use crate::error::{Result, err};

/// Decode a `MethodDef.Signature` / method-reference signature blob.
pub fn method_signature(assembly: &DotnetAssembly, blob: &[u8]) -> Result<String> {
    if blob.is_empty() {
        return err("empty method signature blob");
    }
    let mut s = Sig::new(blob, assembly);
    let first = s.u8()?;
    s.method_body(first)
}

/// Decode a `MemberRef.Signature` blob. A leading `FIELD` (0x06) marker means
/// a field reference; anything else is a method-reference (call-site)
/// signature, which shares the MethodDefSig layout.
pub fn memberref_signature(assembly: &DotnetAssembly, blob: &[u8]) -> Result<String> {
    if blob.is_empty() {
        return err("empty memberref signature blob");
    }
    if blob[0] == 0x06 {
        field_signature(assembly, blob)
    } else {
        method_signature(assembly, blob)
    }
}

/// Decode a `StandAloneSig` local-variable signature blob. The blob starts
/// with the `LOCAL_SIG` (0x07) header byte — the signature-kind marker every
/// signature blob carries (ECMA-335 II.23.2 / II.23.2.6) — followed by a
/// compressed count and that many local types.
pub fn local_variables(assembly: &DotnetAssembly, blob: &[u8]) -> Result<Vec<String>> {
    let mut s = Sig::new(blob, assembly);
    let header = s.u8()?;
    if header != 0x07 {
        return err("standalone signature blob is not a LocalVarSig (missing 0x07 header)");
    }
    let count = s.cint()? as usize;
    let mut out = Vec::with_capacity(count.min(64));
    for _ in 0..count {
        out.push(s.type_name()?);
    }
    Ok(out)
}

/// Decode a `FieldDef.Signature` blob (a `FIELD` element type).
pub fn field_signature(assembly: &DotnetAssembly, blob: &[u8]) -> Result<String> {
    if blob.is_empty() {
        return err("empty field signature blob");
    }
    let mut s = Sig::new(blob, assembly);
    s.u8()?; // FIELD marker
    s.type_name()
}

/// Decode a `TypeSpec.Signature` blob into its type name (ECMA-335
/// II.23.2.6: the blob is a bare `Type` production). `row` is the 1-based
/// TypeSpec row number — the basis every `typespec[N]` rendering uses.
pub fn typespec_signature(assembly: &DotnetAssembly, row: usize) -> Result<String> {
    typespec_signature_at(assembly, row, 1)
}

/// [`typespec_signature`] with the nesting depth already spent by the
/// caller; nested TypeSpecs keep accumulating so corrupt chains terminate.
fn typespec_signature_at(assembly: &DotnetAssembly, row: usize, depth: usize) -> Result<String> {
    if row == 0 {
        return err("typespec row 0 is out of range");
    }
    let Some(cells) = assembly.table(0x1B).get(row - 1) else {
        return err(format!("typespec row {row} is out of range"));
    };
    let Some(Cell::Blob(index)) = cells.first() else {
        return err(format!("typespec row {row} has no signature blob"));
    };
    let blob = assembly.blob(*index)?;
    let mut s = Sig::new(blob, assembly);
    s.depth = depth;
    s.type_name()
}

/// A cursor over one signature blob with access to the owning assembly for
/// resolving type references.
struct Sig<'a> {
    bytes: &'a [u8],
    pos: usize,
    a: &'a DotnetAssembly,
    /// Nested TypeSpec expansion depth; caps recursion on corrupt or
    /// adversarial chains.
    depth: usize,
}

impl<'a> Sig<'a> {
    fn new(bytes: &'a [u8], a: &'a DotnetAssembly) -> Self {
        Self {
            bytes,
            pos: 0,
            a,
            depth: 0,
        }
    }

    fn u8(&mut self) -> Result<u8> {
        match self.bytes.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                Ok(b)
            }
            None => err("signature blob ran past its end"),
        }
    }

    /// Compressed unsigned integer (ECMA-335 II.23.2).
    fn cint(&mut self) -> Result<u32> {
        compressed_u32(self.bytes, &mut self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// MethodDefSig / MethodRefSig body after the first (flags) byte.
    fn method_body(&mut self, first: u8) -> Result<String> {
        if first & 0x10 != 0 {
            self.cint()?; // GENERIC: GenParamCount
        }
        let param_count = self.cint()? as usize;
        let ret = self.type_name()?;
        let vararg = first & 0x07 == 0x05;
        let mut params = Vec::with_capacity(param_count);
        for _ in 0..param_count {
            // A vararg parameter list carries a SENTINEL (0x41) marker; it
            // is not a type, so render it as "..." and keep going.
            if vararg && self.peek() == Some(0x41) {
                self.pos += 1;
                params.push("...".to_string());
                continue;
            }
            params.push(self.type_name()?);
        }
        Ok(format!("{}({})", ret, params.join(", ")))
    }

    /// Decode one `Type` production (ECMA-335 II.23.2.12) recursively.
    fn type_name(&mut self) -> Result<String> {
        let et = self.u8()?;
        match et {
            0x01 => Ok("void".into()),
            0x02 => Ok("bool".into()),
            0x03 => Ok("char".into()),
            0x04 => Ok("int8".into()),
            0x05 => Ok("unsigned int8".into()),
            0x06 => Ok("int16".into()),
            0x07 => Ok("unsigned int16".into()),
            0x08 => Ok("int32".into()),
            0x09 => Ok("unsigned int32".into()),
            0x0A => Ok("int64".into()),
            0x0B => Ok("unsigned int64".into()),
            0x0C => Ok("float32".into()),
            0x0D => Ok("float64".into()),
            0x0E => Ok("string".into()),
            0x0F => {
                let t = self.type_name()?;
                Ok(format!("{t}*"))
            } // PTR
            0x10 => {
                let t = self.type_name()?;
                Ok(format!("{t}&"))
            } // BYREF
            0x11 => {
                let n = self.type_def_or_ref()?;
                Ok(format!("valuetype {n}"))
            }
            0x12 => {
                let n = self.type_def_or_ref()?;
                Ok(format!("class {n}"))
            }
            0x13 => Ok(format!("!{}", self.cint()?)), // VAR (type generic parameter)
            0x14 => {
                // ARRAY: element type + ArrayShape (rank, sizes, lower bounds)
                let elem = self.type_name()?;
                let rank = self.cint()?;
                let num_sizes = self.cint()?;
                for _ in 0..num_sizes {
                    self.cint()?;
                }
                let num_lo = self.cint()?;
                for _ in 0..num_lo {
                    self.cint()?;
                }
                if rank == 1 {
                    Ok(format!("{elem}[]"))
                } else {
                    Ok(format!("{elem}[{}]", ",".repeat(rank as usize - 1)))
                }
            }
            0x15 => {
                // GENERICINST: (CLASS | VALUETYPE) token + arg count + args
                let kind = self.u8()?;
                let n = self.type_def_or_ref()?;
                let argc = self.cint()?;
                let mut args = Vec::with_capacity(argc as usize);
                for _ in 0..argc {
                    args.push(self.type_name()?);
                }
                let prefix = if kind == 0x11 { "valuetype " } else { "" };
                Ok(format!("{prefix}{n}<{}>", args.join(", ")))
            }
            0x16 => Ok("typedref".into()),            // TYPEDBYREF
            0x18 => Ok("native int".into()),          // I (IntPtr)
            0x19 => Ok("unsigned native int".into()), // U (UIntPtr)
            0x1B => {
                // FNPTR: a full method signature follows.
                let f = self.u8()?;
                let inner = self.method_body(f)?;
                Ok(format!("fnptr {inner}"))
            }
            0x1C => Ok("object".into()), // OBJECT
            0x1D => {
                let elem = self.type_name()?;
                Ok(format!("{elem}[]"))
            } // SZARRAY
            0x1E => Ok(format!("!!{}", self.cint()?)), // MVAR (method generic parameter)
            0x1F | 0x20 => {
                // CMOD_REQD / CMOD_OPT: skip the modifier token, decode the
                // modified type that follows.
                self.cint()?;
                self.type_name()
            }
            0x45 => {
                let t = self.type_name()?;
                Ok(format!("pinned {t}"))
            } // PINNED (local variable)
            other => err(format!("unsupported signature element type {other:#04x}")),
        }
    }

    /// Resolve a TypeDefOrRefOrSpec coded index to a display name. The value
    /// is a compressed integer: `(row << 2) | tag`, tag 0=TypeDef 1=TypeRef
    /// 2=TypeSpec.
    fn type_def_or_ref(&mut self) -> Result<String> {
        let raw = self.cint()?;
        let tag = raw & 0x3;
        let row = (raw >> 2) as usize;
        match tag {
            0 => {
                if row == 0 {
                    return Ok(format!("0x{raw:08X}"));
                }
                let (ns, name) = self.a.typedef_name(row - 1);
                Ok(full_name(&ns, &name))
            }
            1 => {
                let cells = match row.checked_sub(1).and_then(|i| self.a.table(0x01).get(i)) {
                    Some(cells) => cells,
                    None => return Ok(format!("0x{raw:08X}")),
                };
                let name = string_cell(self.a, cells.get(1));
                let ns = string_cell(self.a, cells.get(2));
                Ok(full_name(&ns, &name))
            }
            2 => {
                if row == 0 {
                    Ok(format!("0x{raw:08X}"))
                } else if self.depth >= 8 {
                    // Typespec chains nested this deep are corrupt or
                    // adversarial; stop expanding instead of recursing.
                    Ok(format!("typespec[{row}]"))
                } else {
                    Ok(typespec_signature_at(self.a, row, self.depth + 1)
                        .unwrap_or_else(|_| format!("typespec[{row}]")))
                }
            }
            _ => Ok(format!("0x{raw:08X}")),
        }
    }
}

fn string_cell(assembly: &DotnetAssembly, cell: Option<&Cell>) -> String {
    match cell {
        Some(Cell::Str(index)) => assembly.string(*index).unwrap_or_default().to_string(),
        _ => String::new(),
    }
}

fn full_name(namespace: &str, name: &str) -> String {
    if namespace.is_empty() {
        name.to_string()
    } else {
        format!("{namespace}.{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_minimal_dll_signatures() {
        // minimal.dll: Add(int32,int32)->int32 etc., blobs read through the
        // real parser so blob heaps and tables are exercised together.
        let bytes = std::fs::read(format!(
            "{}/tests/fixtures/minimal.dll",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let assembly = DotnetAssembly::parse(&bytes).unwrap();
        let expected = [
            "int32(int32, int32)",
            "int32(int32)",
            "string()",
            "int32(int32, int32)",
        ];
        for (row, want) in expected.iter().enumerate() {
            let cells = &assembly.table(0x06)[row];
            let Cell::Blob(index) = cells[4] else {
                panic!("row {row} has no signature blob");
            };
            let blob = assembly.blob(index).unwrap();
            let got = method_signature(&assembly, blob).unwrap();
            assert_eq!(&got, want, "method row {row}");
        }
    }
}
