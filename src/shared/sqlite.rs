//! Small safe-ish SQLite wrapper using the platform SQLite library.
//! Keeping this FFI local avoids a crates.io dependency and gives full SQL.

use crate::error::{QuarryError, Result, err};
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::path::Path;
use std::sync::Arc;

#[allow(non_camel_case_types)]
pub enum sqlite3 {}
#[allow(non_camel_case_types)]
pub enum sqlite3_stmt {}

pub const SQLITE_OK: c_int = 0;
pub const SQLITE_ROW: c_int = 100;
pub const SQLITE_DONE: c_int = 101;
const SQLITE_OPEN_READONLY: c_int = 0x0000_0001;
const SQLITE_OPEN_READWRITE: c_int = 0x0000_0002;
const SQLITE_OPEN_CREATE: c_int = 0x0000_0004;
const SQLITE_INTEGER: c_int = 1;
const SQLITE_FLOAT: c_int = 2;
const SQLITE_TEXT: c_int = 3;
const SQLITE_BLOB: c_int = 4;
const SQLITE_NULL: c_int = 5;

// SQLite's destructor parameter is an ABI function pointer. The special
// SQLITE_TRANSIENT sentinel (-1) asks SQLite to copy bound bytes immediately.
type Destructor = *mut c_void;
const SQLITE_TRANSIENT: Destructor = -1isize as *mut c_void;

#[link(name = "sqlite3")]
unsafe extern "C" {
    fn sqlite3_open(filename: *const c_char, db: *mut *mut sqlite3) -> c_int;
    fn sqlite3_open_v2(
        filename: *const c_char,
        db: *mut *mut sqlite3,
        flags: c_int,
        vfs: *const c_char,
    ) -> c_int;
    fn sqlite3_close_v2(db: *mut sqlite3) -> c_int;
    fn sqlite3_errmsg(db: *mut sqlite3) -> *const c_char;
    fn sqlite3_busy_timeout(db: *mut sqlite3, ms: c_int) -> c_int;
    fn sqlite3_exec(
        db: *mut sqlite3,
        sql: *const c_char,
        callback: *mut c_void,
        arg: *mut c_void,
        error: *mut *mut c_char,
    ) -> c_int;
    fn sqlite3_prepare_v2(
        db: *mut sqlite3,
        sql: *const c_char,
        len: c_int,
        stmt: *mut *mut sqlite3_stmt,
        tail: *mut *const c_char,
    ) -> c_int;
    fn sqlite3_finalize(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_step(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_reset(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_clear_bindings(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_bind_int64(stmt: *mut sqlite3_stmt, index: c_int, value: i64) -> c_int;
    fn sqlite3_bind_null(stmt: *mut sqlite3_stmt, index: c_int) -> c_int;
    fn sqlite3_bind_double(stmt: *mut sqlite3_stmt, index: c_int, value: f64) -> c_int;
    fn sqlite3_bind_text(
        stmt: *mut sqlite3_stmt,
        index: c_int,
        value: *const c_char,
        len: c_int,
        destructor: Destructor,
    ) -> c_int;
    fn sqlite3_column_count(stmt: *mut sqlite3_stmt) -> c_int;
    fn sqlite3_column_name(stmt: *mut sqlite3_stmt, index: c_int) -> *const c_char;
    fn sqlite3_column_decltype(stmt: *mut sqlite3_stmt, index: c_int) -> *const c_char;
    fn sqlite3_column_type(stmt: *mut sqlite3_stmt, index: c_int) -> c_int;
    fn sqlite3_column_int64(stmt: *mut sqlite3_stmt, index: c_int) -> i64;
    fn sqlite3_column_double(stmt: *mut sqlite3_stmt, index: c_int) -> f64;
    fn sqlite3_column_text(stmt: *mut sqlite3_stmt, index: c_int) -> *const u8;
    fn sqlite3_column_blob(stmt: *mut sqlite3_stmt, index: c_int) -> *const u8;
    fn sqlite3_column_bytes(stmt: *mut sqlite3_stmt, index: c_int) -> c_int;
}

pub struct Connection {
    db: *mut sqlite3,
    vtabs: Arc<std::sync::Mutex<crate::shared::vtab::Registry>>,
}

impl Connection {
    pub fn memory() -> Result<Self> {
        let name = CString::new(":memory:")?;
        let mut db = std::ptr::null_mut();
        // SAFETY: name is NUL-terminated and db points to writable storage.
        let rc = unsafe { sqlite3_open(name.as_ptr(), &mut db) };
        if rc != SQLITE_OK || db.is_null() {
            return err(format!("sqlite3_open failed with status {rc}"));
        }
        // SAFETY: db is a successfully opened SQLite connection.
        unsafe { sqlite3_busy_timeout(db, 5000) };
        let vtabs = Arc::new(std::sync::Mutex::new(
            crate::shared::vtab::Registry::default(),
        ));
        crate::shared::vtab::register_module(db, &vtabs)?;
        Ok(Self { db, vtabs })
    }

    /// Registry of in-memory virtual tables backed by this connection.
    pub fn vtabs(&self) -> &Arc<std::sync::Mutex<crate::shared::vtab::Registry>> {
        &self.vtabs
    }

    pub fn open(path: &Path, read_only: bool) -> Result<Self> {
        let text = path.to_str().ok_or_else(|| {
            QuarryError(format!(
                "database path is not valid UTF-8: {}",
                path.display()
            ))
        })?;
        let name = CString::new(text)?;
        let mut db = std::ptr::null_mut();
        let flags = if read_only {
            SQLITE_OPEN_READONLY
        } else {
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE
        };
        // SAFETY: path is NUL-terminated, vfs is null, and db is writable storage.
        let rc = unsafe { sqlite3_open_v2(name.as_ptr(), &mut db, flags, std::ptr::null()) };
        if rc != SQLITE_OK || db.is_null() {
            if !db.is_null() {
                // SAFETY: close a partially opened handle before returning the error.
                unsafe { sqlite3_close_v2(db) };
            }
            return err(format!(
                "cannot open database {}: SQLite status {rc}",
                path.display()
            ));
        }
        // SAFETY: db is a successfully opened SQLite connection.
        unsafe { sqlite3_busy_timeout(db, 5000) };
        let vtabs = Arc::new(std::sync::Mutex::new(
            crate::shared::vtab::Registry::default(),
        ));
        crate::shared::vtab::register_module(db, &vtabs)?;
        Ok(Self { db, vtabs })
    }

    pub fn version() -> String {
        let result = Self::memory().and_then(|db| db.query_batch("select sqlite_version()", 0, 1));
        match result {
            Ok(statements) => match statements
                .first()
                .and_then(|s| s.rows.first())
                .and_then(|r| r.first())
            {
                Some(Value::Text(version)) => version.clone(),
                _ => "unknown".into(),
            },
            Err(error) => format!("unavailable: {error}"),
        }
    }

    fn error(&self, context: &str, rc: c_int) -> QuarryError {
        // SAFETY: sqlite3_errmsg returns a connection-owned NUL-terminated string.
        let message = unsafe {
            let ptr = sqlite3_errmsg(self.db);
            if ptr.is_null() {
                format!("status {rc}")
            } else {
                CStr::from_ptr(ptr).to_string_lossy().into_owned()
            }
        };
        QuarryError(format!("{context}: {message}"))
    }

    /// Tune a disposable in-memory database for a single large transaction.
    pub fn configure_bulk_load(&self) -> Result<()> {
        self.execute(
            "PRAGMA journal_mode=OFF; \
             PRAGMA synchronous=OFF; \
             PRAGMA temp_store=MEMORY; \
             PRAGMA locking_mode=EXCLUSIVE;",
        )
    }

    pub fn execute(&self, sql: &str) -> Result<()> {
        let sql = CString::new(sql)?;
        // SAFETY: SQL is NUL-terminated; callbacks are unused.
        let rc = unsafe {
            sqlite3_exec(
                self.db,
                sql.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc == SQLITE_OK {
            Ok(())
        } else {
            if std::env::var_os("QUARRY_SQL_TRACE").is_some() {
                eprintln!("sqlite3_exec failed ({rc}): {}", sql.to_string_lossy());
            }
            Err(self.error("sqlite3_exec", rc))
        }
    }

    pub fn prepare(&self, sql: &str) -> Result<Statement> {
        let sql = CString::new(sql)?;
        let mut stmt = std::ptr::null_mut();
        // SAFETY: pointers are valid; SQLite creates a statement owned by us.
        let rc = unsafe {
            sqlite3_prepare_v2(self.db, sql.as_ptr(), -1, &mut stmt, std::ptr::null_mut())
        };
        if rc != SQLITE_OK {
            return Err(self.error("sqlite3_prepare_v2", rc));
        }
        if stmt.is_null() {
            return err("SQL did not contain a statement");
        }
        Ok(Statement { stmt, db: self.db })
    }

    pub fn query_batch(
        &self,
        sql: &str,
        offset: usize,
        limit: usize,
    ) -> Result<Vec<QueryStatement>> {
        let sql = CString::new(sql)?;
        let mut current = sql.as_ptr();
        let mut output = Vec::new();
        for _ in 0..16 {
            // SAFETY: current initially points into sql and subsequently to tail within it.
            if unsafe { *current } == 0 {
                break;
            }
            let mut raw = std::ptr::null_mut();
            let mut tail = std::ptr::null();
            // SAFETY: prepare reads current through its NUL terminator and returns tail.
            let rc = unsafe { sqlite3_prepare_v2(self.db, current, -1, &mut raw, &mut tail) };
            if rc != SQLITE_OK {
                return Err(self.error("sqlite3_prepare_v2", rc));
            }
            if raw.is_null() {
                if tail.is_null() || tail == current {
                    break;
                }
                current = tail;
                continue;
            }
            let mut statement = Statement {
                stmt: raw,
                db: self.db,
            };
            output.push(statement.collect(offset, limit)?);
            if tail.is_null() || tail == current {
                break;
            }
            current = tail;
        }
        Ok(output)
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // SAFETY: this connection is no longer used after drop.
        unsafe { sqlite3_close_v2(self.db) };
    }
}

pub struct Statement {
    stmt: *mut sqlite3_stmt,
    db: *mut sqlite3,
}

impl Statement {
    pub fn bind_null(&mut self, index: usize) -> Result<()> {
        // SAFETY: statement is live.
        let rc = unsafe { sqlite3_bind_null(self.stmt, index as c_int) };
        if rc == SQLITE_OK {
            Ok(())
        } else {
            err(format!("sqlite3_bind_null failed: {rc}"))
        }
    }

    pub fn bind_i64(&mut self, index: usize, value: i64) -> Result<()> {
        // SAFETY: statement is live.
        let rc = unsafe { sqlite3_bind_int64(self.stmt, index as c_int, value) };
        if rc == SQLITE_OK {
            Ok(())
        } else {
            err(format!("sqlite3_bind_int64 failed: {rc}"))
        }
    }

    pub fn bind_f64(&mut self, index: usize, value: f64) -> Result<()> {
        // SAFETY: statement is live.
        let rc = unsafe { sqlite3_bind_double(self.stmt, index as c_int, value) };
        if rc == SQLITE_OK {
            Ok(())
        } else {
            err(format!("sqlite3_bind_double failed: {rc}"))
        }
    }

    pub fn bind_text(&mut self, index: usize, value: &str) -> Result<()> {
        // SAFETY: SQLITE_TRANSIENT makes SQLite copy the bytes before return.
        let rc = unsafe {
            sqlite3_bind_text(
                self.stmt,
                index as c_int,
                value.as_ptr().cast(),
                value.len() as c_int,
                SQLITE_TRANSIENT,
            )
        };
        if rc == SQLITE_OK {
            Ok(())
        } else {
            err(format!("sqlite3_bind_text failed: {rc}"))
        }
    }

    pub fn step(&mut self) -> Result<bool> {
        // SAFETY: statement is live.
        let rc = unsafe { sqlite3_step(self.stmt) };
        match rc {
            SQLITE_ROW => Ok(true),
            SQLITE_DONE => Ok(false),
            _ => {
                // SAFETY: db is the parent connection and remains alive with the statement.
                let message = unsafe {
                    let ptr = sqlite3_errmsg(self.db);
                    if ptr.is_null() {
                        format!("status {rc}")
                    } else {
                        CStr::from_ptr(ptr).to_string_lossy().into_owned()
                    }
                };
                err(format!("sqlite3_step failed: {message}"))
            }
        }
    }

    pub fn reset(&mut self) -> Result<()> {
        // SAFETY: statement is live.
        unsafe {
            sqlite3_reset(self.stmt);
            sqlite3_clear_bindings(self.stmt);
        };
        Ok(())
    }

    fn column_text(&self, index: usize) -> String {
        // SAFETY: index is below column_count and SQLite owns returned bytes.
        unsafe {
            let ptr = sqlite3_column_text(self.stmt, index as c_int);
            let len = sqlite3_column_bytes(self.stmt, index as c_int) as usize;
            if ptr.is_null() {
                String::new()
            } else {
                String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len)).into_owned()
            }
        }
    }

    fn collect(&mut self, offset: usize, limit: usize) -> Result<QueryStatement> {
        // SAFETY: statement is live and column count is stable after prepare.
        let count = unsafe { sqlite3_column_count(self.stmt) } as usize;
        let mut columns = Vec::with_capacity(count);
        for i in 0..count {
            let name = unsafe {
                let ptr = sqlite3_column_name(self.stmt, i as c_int);
                if ptr.is_null() {
                    format!("column{}", i + 1)
                } else {
                    CStr::from_ptr(ptr).to_string_lossy().into_owned()
                }
            };
            let data_type = unsafe {
                let ptr = sqlite3_column_decltype(self.stmt, i as c_int);
                if ptr.is_null() {
                    "Dynamic".to_string()
                } else {
                    CStr::from_ptr(ptr).to_string_lossy().into_owned()
                }
            };
            columns.push(Column { name, data_type });
        }
        let mut rows = Vec::new();
        let mut total_rows = 0usize;
        while self.step()? {
            let row_number = total_rows;
            total_rows += 1;
            if row_number < offset || rows.len() >= limit {
                continue;
            }
            let mut row = Vec::with_capacity(count);
            for i in 0..count {
                // SAFETY: current row and column index are valid.
                let kind = unsafe { sqlite3_column_type(self.stmt, i as c_int) };
                let value = match kind {
                    SQLITE_INTEGER => {
                        Value::Int64(unsafe { sqlite3_column_int64(self.stmt, i as c_int) })
                    }
                    SQLITE_FLOAT => {
                        Value::Float64(unsafe { sqlite3_column_double(self.stmt, i as c_int) })
                    }
                    SQLITE_TEXT => Value::Text(self.column_text(i)),
                    SQLITE_BLOB => {
                        let bytes = unsafe {
                            let ptr = sqlite3_column_blob(self.stmt, i as c_int);
                            let len = sqlite3_column_bytes(self.stmt, i as c_int) as usize;
                            if ptr.is_null() {
                                &[][..]
                            } else {
                                std::slice::from_raw_parts(ptr, len)
                            }
                        };
                        Value::Blob(bytes.iter().map(|b| format!("{b:02X}")).collect())
                    }
                    SQLITE_NULL => Value::Null,
                    other => return err(format!("unknown SQLite value type {other}")),
                };
                row.push(value);
            }
            rows.push(row);
        }
        let next_offset = (offset + rows.len() < total_rows).then_some(offset + rows.len());
        Ok(QueryStatement {
            columns,
            rows,
            total_rows,
            next_offset,
        })
    }
}

impl Drop for Statement {
    fn drop(&mut self) {
        // SAFETY: this statement is finalized exactly once.
        unsafe { sqlite3_finalize(self.stmt) };
    }
}

#[derive(Debug)]
pub struct Column {
    pub name: String,
    pub data_type: String,
}

#[derive(Debug)]
pub enum Value {
    Null,
    Int64(i64),
    Float64(f64),
    Text(String),
    Blob(String),
    /// Offset and length into a virtual-table text arena. Only produced by
    /// the columnar loader; xColumn resolves it before results cross the FFI
    /// boundary, so query results never contain this variant.
    Ref(u32, u32),
}

#[derive(Debug)]
pub struct QueryStatement {
    pub columns: Vec<Column>,
    pub rows: Vec<Vec<Value>>,
    pub total_rows: usize,
    pub next_offset: Option<usize>,
}

pub fn inserter(connection: &Connection, table: &str, columns: &[&str]) -> Result<Statement> {
    let placeholders = (1..=columns.len())
        .map(|i| format!("?{i}"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "INSERT INTO {table} ({}) VALUES ({placeholders})",
        columns.join(",")
    );
    connection.prepare(&sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_queries_and_multiple_statements() {
        let db = Connection::memory().unwrap();
        db.execute("create table item(name text, value integer); insert into item values('a', 3), ('b', 5)").unwrap();
        let result = db
            .query_batch(
                "select name, value + 1 as next from item order by name; select count(*) from item",
                0,
                10,
            )
            .unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(result[0].rows.len(), 2);
        assert!(matches!(result[0].rows[0][1], Value::Int64(4)));
        assert!(matches!(result[1].rows[0][0], Value::Int64(2)));
    }
}
