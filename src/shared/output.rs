use crate::shared::sqlite::{QueryStatement, Value};
use std::fmt::Write as _;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Json,
    JsonLines,
    Table,
    Csv,
}

impl Format {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "json" => Some(Self::Json),
            "jsonl" | "jsonlines" => Some(Self::JsonLines),
            "table" | "text" => Some(Self::Table),
            "csv" => Some(Self::Csv),
            _ => None,
        }
    }
}

pub fn value_json(value: &Value) -> String {
    match value {
        Value::Null => "{\"type\":\"null\",\"value\":null}".into(),
        Value::Int64(number) => format!("{{\"type\":\"int64\",\"value\":\"{number}\"}}"),
        Value::Float64(number) => format!("{{\"type\":\"float64\",\"value\":{number}}}"),
        Value::Text(text) => format!("{{\"type\":\"utf8\",\"value\":{}}}", quote_json(text)),
        Value::Blob(hex) => format!("{{\"type\":\"binary\",\"value\":\"{hex}\"}}"),
        // Arena references never reach query results; xColumn resolves them.
        Value::Ref(offset, len) => {
            format!("{{\"type\":\"error\",\"value\":\"unresolved arena ref {offset}+{len}\"}}")
        }
    }
}

pub fn quote_json(text: &str) -> String {
    let mut out = String::from("\"");
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::Int64(number) => number.to_string(),
        Value::Float64(number) => number.to_string(),
        Value::Text(text) => text.clone(),
        Value::Blob(hex) => hex.clone(),
        Value::Ref(offset, len) => format!("<arena ref {offset}+{len}>"),
    }
}

pub fn render(database: &str, statements: &[QueryStatement], format: Format) -> String {
    match format {
        Format::Json => render_json(database, statements),
        Format::JsonLines => statements
            .iter()
            .flat_map(|statement| statement.rows.iter().map(move |row| (statement, row)))
            .map(|(statement, row)| {
                let fields = statement
                    .columns
                    .iter()
                    .zip(row)
                    .map(|(column, value)| {
                        format!(
                            "{}:{}",
                            quote_json(&column.name),
                            match value {
                                Value::Null => "null".into(),
                                Value::Int64(v) => v.to_string(),
                                Value::Float64(v) => v.to_string(),
                                Value::Text(v) => quote_json(v),
                                Value::Blob(v) => quote_json(v),
                                Value::Ref(offset, len) =>
                                    quote_json(&format!("<arena ref {offset}+{len}>")),
                            }
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!("{{{fields}}}\n")
            })
            .collect(),
        Format::Table => statements
            .iter()
            .enumerate()
            .map(|(index, statement)| render_table(statement, index))
            .collect(),
        Format::Csv => statements
            .iter()
            .map(|statement| {
                let mut out = crate::shared::csv::encode_row(
                    &statement
                        .columns
                        .iter()
                        .map(|c| c.name.clone())
                        .collect::<Vec<_>>(),
                    ',',
                );
                for row in &statement.rows {
                    out.push_str(&crate::shared::csv::encode_row(
                        &row.iter().map(scalar_text).collect::<Vec<_>>(),
                        ',',
                    ));
                }
                out
            })
            .collect(),
    }
}

fn render_json(database: &str, statements: &[QueryStatement]) -> String {
    let mut out = format!("{{\"database\":{},\"statements\":[", quote_json(database));
    for (index, statement) in statements.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"statement_index\":{index},\"kind\":\"{}\",\"columns\":[",
            if statement.columns.is_empty() {
                "execute"
            } else {
                "query"
            }
        ));
        for (column_index, column) in statement.columns.iter().enumerate() {
            if column_index > 0 {
                out.push(',');
            }
            out.push_str(&format!(
                "{{\"name\":{},\"data_type\":{}}}",
                quote_json(&column.name),
                quote_json(&column.data_type)
            ));
        }
        out.push_str("],\"rows\":[");
        for (row_index, row) in statement.rows.iter().enumerate() {
            if row_index > 0 {
                out.push(',');
            }
            out.push('[');
            for (value_index, value) in row.iter().enumerate() {
                if value_index > 0 {
                    out.push(',');
                }
                out.push_str(&value_json(value));
            }
            out.push(']');
        }
        out.push_str(&format!(
            "],\"total_rows\":{},\"next_offset\":{}}}",
            statement.total_rows,
            statement
                .next_offset
                .map_or_else(|| "null".into(), |v| v.to_string())
        ));
    }
    out.push_str("]}\n");
    out
}

fn render_table(statement: &QueryStatement, index: usize) -> String {
    if statement.columns.is_empty() {
        return format!(
            "-- statement {index}: executed, {} row(s) affected or returned\n",
            statement.total_rows
        );
    }
    let mut widths = statement
        .columns
        .iter()
        .map(|c| c.name.len())
        .collect::<Vec<_>>();
    let rows = statement
        .rows
        .iter()
        .map(|row| row.iter().map(scalar_text).collect::<Vec<_>>())
        .collect::<Vec<_>>();
    for row in &rows {
        for (i, value) in row.iter().enumerate() {
            widths[i] = widths[i].max(value.len());
        }
    }
    let mut out = format!(
        "-- statement {index}: {} of {} row(s)\n",
        statement.rows.len(),
        statement.total_rows
    );
    for (i, column) in statement.columns.iter().enumerate() {
        let _ = write!(out, "{:<width$} | ", column.name, width = widths[i]);
    }
    out.push('\n');
    for width in &widths {
        out.push_str(&"-".repeat(*width));
        out.push_str("-+-");
    }
    out.push('\n');
    for row in rows {
        for (i, value) in row.iter().enumerate() {
            let _ = write!(out, "{:<width$} | ", value, width = widths[i]);
        }
        out.push('\n');
    }
    out
}
