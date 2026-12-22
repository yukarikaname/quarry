use crate::android::dex::Dex;
use crate::error::{Result, err};
use crate::jvm::parser::ClassFile;
use crate::python::parser::PycFile;
use crate::shared::archive::{DexInput, JvmInput};
use crate::shared::sqlite::{Connection, QueryStatement};
use crate::spirv::parser::SpirvModule;
use crate::wasm::parser::WasmModule;
use std::path::{Path, PathBuf};

pub struct Database {
    pub connection: Connection,
    pub path: Option<PathBuf>,
    pub android: Option<Vec<Dex>>,
    pub jvm: Option<Vec<ClassFile>>,
    pub android_source: Option<Vec<DexInput>>,
    pub jvm_source: Option<Vec<JvmInput>>,
    pub wasm: Option<Vec<WasmModule>>,
    pub spirv: Option<Vec<SpirvModule>>,
    pub python: Option<Vec<PycFile>>,
    pub dotnet: Option<Vec<crate::dotnet::parser::DotnetAssembly>>,
    pub dotnet_source: Option<Vec<crate::dotnet::parser::DotnetInput>>,
}

impl Database {
    pub fn open(path: Option<&Path>, read_only: bool) -> Result<Self> {
        let connection = match path {
            Some(path) => Connection::open(path, read_only)?,
            None => Connection::memory()?,
        };
        Ok(Self {
            connection,
            path: path.map(Path::to_path_buf),
            android: None,
            jvm: None,
            android_source: None,
            jvm_source: None,
            wasm: None,
            spirv: None,
            python: None,
            dotnet: None,
            dotnet_source: None,
        })
    }

    pub fn name(&self) -> String {
        self.path
            .as_ref()
            .map_or_else(|| ":memory:".into(), |p| p.display().to_string())
    }

    pub fn query(&self, sql: &str, offset: usize, limit: usize) -> Result<Vec<QueryStatement>> {
        self.connection.query_batch(sql, offset, limit)
    }

    pub fn tables(&self) -> Result<Vec<String>> {
        let result = self.query("select name from sqlite_schema where type in ('table','view') and name not like 'sqlite_%' union all select name from sqlite_temp_schema where type in ('table','view') order by 1", 0, 10000)?;
        let Some(statement) = result.first() else {
            return Ok(Vec::new());
        };
        Ok(statement
            .rows
            .iter()
            .map(|row| match &row[0] {
                crate::shared::sqlite::Value::Text(name) => name.clone(),
                _ => String::new(),
            })
            .collect())
    }

    pub fn schema_sql(&self, table: Option<&str>) -> Result<Vec<String>> {
        let sql = match table {
            Some(table) => format!("select sql from sqlite_schema where name = '{}' union all select sql from sqlite_temp_schema where name = '{}'", quote_literal(table), quote_literal(table)),
            None => "select sql from sqlite_schema where sql is not null union all select sql from sqlite_temp_schema where sql is not null".into(),
        };
        let result = self.query(&sql, 0, 10000)?;
        let Some(statement) = result.first() else {
            return Ok(Vec::new());
        };
        Ok(statement
            .rows
            .iter()
            .filter_map(|row| match &row[0] {
                crate::shared::sqlite::Value::Text(sql) => Some(sql.clone()),
                _ => None,
            })
            .collect())
    }

    pub fn describe(&self, table: &str) -> Result<QueryStatement> {
        if table.trim().is_empty() {
            return err("table name cannot be empty");
        }
        let sql = format!(
            "select cid, name, type, \"notnull\", dflt_value, pk from pragma_table_xinfo('{}')",
            quote_literal(table)
        );
        let mut result = self.query(&sql, 0, 10000)?;
        let statement = result
            .pop()
            .ok_or_else(|| crate::error::QuarryError("describe produced no result".into()))?;
        if statement.rows.is_empty() {
            return err(format!("table or view '{table}' does not exist"));
        }
        Ok(statement)
    }
}

fn quote_literal(value: &str) -> String {
    value.replace('\'', "''")
}
