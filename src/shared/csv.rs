use crate::error::{QuarryError, Result, err};
use crate::shared::sqlite::{Connection, inserter};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ColumnType {
    Integer,
    Real,
    Text,
}

impl ColumnType {
    pub fn sql(self) -> &'static str {
        match self {
            Self::Integer => "INTEGER",
            Self::Real => "REAL",
            Self::Text => "TEXT",
        }
    }

    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Text, _) | (_, Self::Text) => Self::Text,
            (Self::Real, _) | (_, Self::Real) => Self::Real,
            _ => Self::Integer,
        }
    }
}

pub fn parse(input: &str, delimiter: char) -> Result<Vec<Vec<String>>> {
    if !delimiter.is_ascii() {
        return err("CSV delimiter must be ASCII");
    }
    let delimiter = delimiter as u8;
    let bytes = input.as_bytes();
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = Vec::new();
    let mut quoted = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let byte = bytes[i];
        if quoted {
            if byte == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    field.push(b'"');
                    i += 2;
                } else {
                    quoted = false;
                    i += 1;
                }
            } else {
                field.push(byte);
                i += 1;
            }
            continue;
        }
        match byte {
            b'"' if field.is_empty() => {
                quoted = true;
                i += 1;
            }
            b if b == delimiter => {
                row.push(String::from_utf8_lossy(&field).into_owned());
                field.clear();
                i += 1;
            }
            b'\n' => {
                row.push(String::from_utf8_lossy(&field).into_owned());
                field.clear();
                rows.push(std::mem::take(&mut row));
                i += 1;
            }
            b'\r' => {
                row.push(String::from_utf8_lossy(&field).into_owned());
                field.clear();
                rows.push(std::mem::take(&mut row));
                i += if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
            }
            _ => {
                field.push(byte);
                i += 1;
            }
        }
    }
    if quoted {
        return err("unterminated quoted CSV field");
    }
    if !field.is_empty() || !row.is_empty() || bytes.last() == Some(&delimiter) {
        row.push(String::from_utf8_lossy(&field).into_owned());
        rows.push(row);
    }
    if rows.iter().any(|r| r.len() != rows[0].len()) {
        return err("CSV rows have different column counts");
    }
    Ok(rows)
}

pub fn encode_row(fields: &[String], delimiter: char) -> String {
    let encoded = fields
        .iter()
        .map(|field| {
            if field.contains(delimiter) || field.contains(['"', '\n', '\r']) {
                format!("\"{}\"", field.replace('"', "\"\""))
            } else {
                field.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(&delimiter.to_string());
    encoded + "\n"
}

fn infer(values: &[String]) -> ColumnType {
    let mut kind = ColumnType::Integer;
    let mut saw_value = false;
    for value in values.iter().filter(|v| !v.trim().is_empty()) {
        saw_value = true;
        let current = if value.trim().parse::<i64>().is_ok() {
            ColumnType::Integer
        } else if value.trim().parse::<f64>().is_ok() {
            ColumnType::Real
        } else {
            ColumnType::Text
        };
        kind = kind.merge(current);
    }
    if saw_value { kind } else { ColumnType::Text }
}

fn unique_names(header: &[String]) -> Vec<String> {
    let mut output = Vec::new();
    for (i, raw) in header.iter().enumerate() {
        let base = {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                format!("column{}", i + 1)
            } else {
                trimmed.to_string()
            }
        };
        let mut name = base.clone();
        let mut suffix = 2;
        while output
            .iter()
            .any(|existing: &String| existing.eq_ignore_ascii_case(&name))
        {
            name = format!("{base}_{suffix}");
            suffix += 1;
        }
        output.push(name);
    }
    output
}

pub fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

#[derive(Debug)]
pub struct ImportReport {
    pub table: String,
    pub columns: Vec<(String, ColumnType)>,
    pub rows: usize,
}

pub fn import(
    connection: &Connection,
    table: &str,
    input: &str,
    delimiter: char,
    header: bool,
) -> Result<ImportReport> {
    if table.trim().is_empty() {
        return err("table name cannot be empty");
    }
    let mut rows = parse(input, delimiter)?;
    if rows.is_empty() {
        return err("CSV has no rows");
    }
    let names = if header {
        unique_names(&rows.remove(0))
    } else {
        (0..rows[0].len())
            .map(|i| format!("column{}", i + 1))
            .collect()
    };
    if rows.is_empty() {
        return err("CSV has a header but no data rows");
    }
    let types: Vec<ColumnType> = (0..names.len())
        .map(|column| {
            let values = rows
                .iter()
                .map(|row| row[column].clone())
                .collect::<Vec<_>>();
            infer(&values)
        })
        .collect();
    let definitions = names
        .iter()
        .zip(&types)
        .map(|(name, kind)| format!("{} {}", quote_identifier(name), kind.sql()))
        .collect::<Vec<_>>()
        .join(",");
    connection.execute("BEGIN IMMEDIATE")?;
    let result = (|| {
        connection.execute(&format!(
            "CREATE TABLE {} ({definitions})",
            quote_identifier(table)
        ))?;
        let column_names = names
            .iter()
            .map(|name| quote_identifier(name))
            .collect::<Vec<_>>();
        let column_refs = column_names.iter().map(String::as_str).collect::<Vec<_>>();
        let mut insert = inserter(connection, &quote_identifier(table), &column_refs)?;
        for row in &rows {
            for (column, value) in row.iter().enumerate() {
                match types[column] {
                    ColumnType::Integer if !value.trim().is_empty() => {
                        let number = value.trim().parse::<i64>().map_err(|_| {
                            QuarryError(format!("invalid integer '{value}' in CSV row"))
                        })?;
                        insert.bind_i64(column + 1, number)?;
                    }
                    ColumnType::Real if !value.trim().is_empty() => {
                        let number = value.trim().parse::<f64>().map_err(|_| {
                            QuarryError(format!("invalid real '{value}' in CSV row"))
                        })?;
                        insert.bind_f64(column + 1, number)?;
                    }
                    _ => insert.bind_text(column + 1, value)?,
                }
            }
            if insert.step()? {
                return err("unexpected row returned by CSV INSERT");
            }
            insert.reset()?;
        }
        connection.execute("COMMIT")?;
        Ok(ImportReport {
            table: table.to_string(),
            columns: names.into_iter().zip(types).collect(),
            rows: rows.len(),
        })
    })();
    if result.is_err() {
        let _ = connection.execute("ROLLBACK");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quotes_crlf_and_empty_fields() {
        let rows = parse("a,b,c\r\n1,\"x,y\",\r\n2,\"say \"\"hi\"\"\",z", ',').unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1], ["1", "x,y", ""]);
        assert_eq!(rows[2][1], "say \"hi\"");
    }

    #[test]
    fn infers_numeric_columns() {
        assert_eq!(
            infer(&["1".into(), "-2".into(), "".into()]),
            ColumnType::Integer
        );
        assert_eq!(infer(&["1".into(), "2.5".into()]), ColumnType::Real);
        assert_eq!(infer(&["1".into(), "x".into()]), ColumnType::Text);
    }

    #[test]
    fn imports_real_sqlite_table() {
        let db = Connection::memory().unwrap();
        let report = import(
            &db,
            "people",
            "name,age,score\nAlice,42,9.5\nBob,7,8\n",
            ',',
            true,
        )
        .unwrap();
        assert_eq!(report.rows, 2);
        let result = db
            .query_batch("select name, age + 1 from people order by age desc", 0, 10)
            .unwrap();
        assert_eq!(result[0].rows.len(), 2);
        assert!(
            matches!(&result[0].rows[0][0], crate::shared::sqlite::Value::Text(name) if name == "Alice")
        );
        assert!(matches!(
            result[0].rows[0][1],
            crate::shared::sqlite::Value::Int64(43)
        ));
    }
}
