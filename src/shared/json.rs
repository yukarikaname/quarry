//! Minimal, dependency-free JSON parser/serializer for the MCP transport.

use crate::error::{QuarryError, Result, err};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<Json>),
    Object(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(value) => Some(*value),
            _ => None,
        }
    }

    pub fn as_usize(&self) -> Option<usize> {
        match self {
            Self::Number(value) => value.parse().ok(),
            _ => None,
        }
    }

    pub fn object(entries: impl IntoIterator<Item = (impl Into<String>, Json)>) -> Self {
        Self::Object(
            entries
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect(),
        )
    }

    pub fn stringify(&self) -> String {
        let mut output = String::new();
        self.write(&mut output);
        output
    }

    fn write(&self, output: &mut String) {
        match self {
            Self::Null => output.push_str("null"),
            Self::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
            Self::Number(value) => output.push_str(value),
            Self::String(value) => output.push_str(&crate::shared::output::quote_json(value)),
            Self::Array(values) => {
                output.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    value.write(output);
                }
                output.push(']');
            }
            Self::Object(map) => {
                output.push('{');
                for (index, (key, value)) in map.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    output.push_str(&crate::shared::output::quote_json(key));
                    output.push(':');
                    value.write(output);
                }
                output.push('}');
            }
        }
    }
}

pub fn parse(input: &str) -> Result<Json> {
    let mut parser = Parser {
        bytes: input.as_bytes(),
        position: 0,
        depth: 0,
    };
    let value = parser.value()?;
    parser.whitespace();
    if parser.position != parser.bytes.len() {
        return err(format!(
            "unexpected JSON trailing data at byte {}",
            parser.position
        ));
    }
    Ok(value)
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl Parser<'_> {
    fn whitespace(&mut self) {
        while self
            .bytes
            .get(self.position)
            .is_some_and(|b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.position += 1;
        }
    }

    fn value(&mut self) -> Result<Json> {
        self.whitespace();
        if self.depth > 128 {
            return err("JSON nesting exceeds 128 levels");
        }
        match self.bytes.get(self.position).copied() {
            Some(b'n') => {
                self.literal(b"null")?;
                Ok(Json::Null)
            }
            Some(b't') => {
                self.literal(b"true")?;
                Ok(Json::Bool(true))
            }
            Some(b'f') => {
                self.literal(b"false")?;
                Ok(Json::Bool(false))
            }
            Some(b'"') => Ok(Json::String(self.string()?)),
            Some(b'[') => {
                self.depth += 1;
                self.position += 1;
                let mut values = Vec::new();
                self.whitespace();
                if self.bytes.get(self.position) == Some(&b']') {
                    self.position += 1;
                    self.depth -= 1;
                    return Ok(Json::Array(values));
                }
                loop {
                    values.push(self.value()?);
                    self.whitespace();
                    match self.bytes.get(self.position) {
                        Some(b',') => self.position += 1,
                        Some(b']') => {
                            self.position += 1;
                            break;
                        }
                        _ => return err(format!("expected ',' or ']' at byte {}", self.position)),
                    }
                }
                self.depth -= 1;
                Ok(Json::Array(values))
            }
            Some(b'{') => {
                self.depth += 1;
                self.position += 1;
                let mut map = BTreeMap::new();
                self.whitespace();
                if self.bytes.get(self.position) == Some(&b'}') {
                    self.position += 1;
                    self.depth -= 1;
                    return Ok(Json::Object(map));
                }
                loop {
                    self.whitespace();
                    let key = self.string()?;
                    self.whitespace();
                    if self.bytes.get(self.position) != Some(&b':') {
                        return err(format!("expected ':' at byte {}", self.position));
                    }
                    self.position += 1;
                    let value = self.value()?;
                    map.insert(key, value);
                    self.whitespace();
                    match self.bytes.get(self.position) {
                        Some(b',') => self.position += 1,
                        Some(b'}') => {
                            self.position += 1;
                            break;
                        }
                        _ => return err(format!("expected ',' or '}}' at byte {}", self.position)),
                    }
                }
                self.depth -= 1;
                Ok(Json::Object(map))
            }
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(other) => err(format!(
                "unexpected JSON byte 0x{other:02x} at {}",
                self.position
            )),
            None => err("unexpected end of JSON input"),
        }
    }

    fn literal(&mut self, expected: &[u8]) -> Result<()> {
        if self
            .bytes
            .get(self.position..self.position + expected.len())
            == Some(expected)
        {
            self.position += expected.len();
            Ok(())
        } else {
            err(format!("invalid JSON literal at byte {}", self.position))
        }
    }

    fn string(&mut self) -> Result<String> {
        if self.bytes.get(self.position) != Some(&b'"') {
            return err(format!("expected JSON string at byte {}", self.position));
        }
        self.position += 1;
        let mut output = String::new();
        while let Some(byte) = self.bytes.get(self.position).copied() {
            self.position += 1;
            match byte {
                b'"' => return Ok(output),
                b'\\' => {
                    let escape = self
                        .bytes
                        .get(self.position)
                        .copied()
                        .ok_or_else(|| QuarryError("truncated JSON escape".into()))?;
                    self.position += 1;
                    match escape {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{0008}'),
                        b'f' => output.push('\u{000c}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            if (0xd800..0xdc00).contains(&first) {
                                if self.bytes.get(self.position..self.position + 2) != Some(b"\\u")
                                {
                                    output.push(char::REPLACEMENT_CHARACTER);
                                    continue;
                                }
                                self.position += 2;
                                let second = self.hex4()?;
                                let code = 0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00);
                                output.push(
                                    char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER),
                                );
                            } else {
                                output.push(
                                    char::from_u32(first).unwrap_or(char::REPLACEMENT_CHARACTER),
                                );
                            }
                        }
                        _ => {
                            return err(format!(
                                "invalid JSON escape at byte {}",
                                self.position - 1
                            ));
                        }
                    }
                }
                b if b < 0x20 => return err("unescaped control character in JSON string"),
                b if b < 0x80 => output.push(b as char),
                _ => {
                    self.position -= 1;
                    let tail = std::str::from_utf8(&self.bytes[self.position..])
                        .map_err(|_| QuarryError("invalid UTF-8 in JSON string".into()))?;
                    let ch = tail
                        .chars()
                        .next()
                        .ok_or_else(|| QuarryError("invalid UTF-8 in JSON string".into()))?;
                    output.push(ch);
                    self.position += ch.len_utf8();
                }
            }
        }
        err("unterminated JSON string")
    }

    fn hex4(&mut self) -> Result<u32> {
        let bytes = self
            .bytes
            .get(self.position..self.position + 4)
            .ok_or_else(|| QuarryError("truncated JSON unicode escape".into()))?;
        self.position += 4;
        let text =
            std::str::from_utf8(bytes).map_err(|_| QuarryError("invalid unicode escape".into()))?;
        u32::from_str_radix(text, 16).map_err(|_| QuarryError("invalid unicode escape".into()))
    }

    fn number(&mut self) -> Result<Json> {
        let start = self.position;
        while self
            .bytes
            .get(self.position)
            .is_some_and(|b| matches!(b, b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'))
        {
            self.position += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.position])
            .map_err(|_| QuarryError("invalid JSON number".into()))?;
        text.parse::<f64>()
            .map_err(|_| QuarryError(format!("invalid JSON number '{text}'")))?;
        Ok(Json::Number(text.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_nested_json_and_escapes() {
        let value = parse(r#"{"a":[1,true,null,"x\n\ud83d\ude00"],"b":-2.5e2}"#).unwrap();
        assert_eq!(value.get("a").unwrap().as_array().unwrap().len(), 4);
        assert_eq!(
            value.get("a").unwrap().as_array().unwrap()[3].as_str(),
            Some("x\n😀")
        );
        assert_eq!(value.get("b").unwrap().as_usize(), None);
        assert!(parse(&value.stringify()).is_ok());
    }

    #[test]
    fn rejects_trailing_data() {
        assert!(parse("true false").is_err());
    }
}
