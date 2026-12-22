//! In-memory columnar storage exposed to SQLite through a virtual table module.
//!
//! The DEX loader builds every table as column vectors and registers them as
//! read-only virtual tables, so opening a dataset costs parse time only:
//! queries scan the vectors directly instead of inserting rows one by one.
//! Row storage remains available for the persistent cache, which materializes
//! the vectors into real tables before `VACUUM INTO`.

use crate::error::{QuarryError, Result, err};
use crate::shared::sqlite::{Connection, Statement, Value, sqlite3};
use std::collections::HashMap;
use std::ffi::{CString, c_char, c_int, c_void};
use std::sync::{Arc, Mutex, OnceLock};

const SQLITE_ERROR: c_int = 1;
const SQLITE_TRANSIENT: *mut c_void = -1isize as *mut c_void;

/// Something that accepts row bindings. Both prepared SQLite statements and
/// the columnar [`VecBuilder`] implement it, so loader code binds cells
/// identically for either storage backend.
pub trait Sink {
    fn bind_null(&mut self, index: usize) -> Result<()>;
    fn bind_i64(&mut self, index: usize, value: i64) -> Result<()>;
    fn bind_f64(&mut self, index: usize, value: f64) -> Result<()>;
    fn bind_text(&mut self, index: usize, value: &str) -> Result<()>;
    fn end_row(&mut self) -> Result<()>;
}

/// Lets existing `helper(&mut sink, ..)` call sites work with both owned
/// sinks and `&mut` reborrowed from a struct field. The double deref keeps
/// method resolution on the inner type instead of re-selecting this impl.
impl<T: Sink + ?Sized> Sink for &mut T {
    fn bind_null(&mut self, index: usize) -> Result<()> {
        (**self).bind_null(index)
    }
    fn bind_i64(&mut self, index: usize, value: i64) -> Result<()> {
        (**self).bind_i64(index, value)
    }
    fn bind_f64(&mut self, index: usize, value: f64) -> Result<()> {
        (**self).bind_f64(index, value)
    }
    fn bind_text(&mut self, index: usize, value: &str) -> Result<()> {
        (**self).bind_text(index, value)
    }
    fn end_row(&mut self) -> Result<()> {
        (**self).end_row()
    }
}

// ---------------------------------------------------------------------------
// Column-binding helpers
// ---------------------------------------------------------------------------
//
// Every format loader binds cells through these; they are generic over the
// [`Sink`] backend, so prepared statements (real-table loaders) and column
// vectors (virtual-table loaders) bind identically. Previously each loader
// carried its own private copy of the same handful of functions.

/// Bind a `u32` column value.
pub fn u<S: Sink>(s: &mut S, index: usize, value: u32) -> Result<()> {
    s.bind_i64(index, value as i64)
}

/// Bind a `u64` column value.
pub fn wide<S: Sink>(s: &mut S, index: usize, value: u64) -> Result<()> {
    s.bind_i64(index, value as i64)
}

/// Bind a text column value.
pub fn text<S: Sink>(s: &mut S, index: usize, value: &str) -> Result<()> {
    s.bind_text(index, value)
}

/// Bind `Some` as a value, `None` as SQL NULL.
pub fn optional_u<S: Sink>(s: &mut S, index: usize, value: Option<u32>) -> Result<()> {
    match value {
        Some(value) => u(s, index, value),
        None => s.bind_null(index),
    }
}

/// Bind `Some` as text, `None` as SQL NULL.
pub fn optional_text<S: Sink>(s: &mut S, index: usize, value: Option<&str>) -> Result<()> {
    match value {
        Some(value) => s.bind_text(index, value),
        None => s.bind_null(index),
    }
}

/// Bind `Some` as an integer, `None` as SQL NULL.
pub fn optional_i64<S: Sink>(s: &mut S, index: usize, value: Option<i64>) -> Result<()> {
    match value {
        Some(value) => s.bind_i64(index, value),
        None => s.bind_null(index),
    }
}

/// Bind `Some` as a float, `None` as SQL NULL.
pub fn optional_f64<S: Sink>(s: &mut S, index: usize, value: Option<f64>) -> Result<()> {
    match value {
        Some(value) => s.bind_f64(index, value),
        None => s.bind_null(index),
    }
}

/// Finish one row: steps a statement or counts a vector row.
pub fn row<S: Sink>(s: &mut S) -> Result<()> {
    s.end_row()
}

impl Sink for Statement {
    fn bind_null(&mut self, index: usize) -> Result<()> {
        Statement::bind_null(self, index)
    }
    fn bind_i64(&mut self, index: usize, value: i64) -> Result<()> {
        Statement::bind_i64(self, index, value)
    }
    fn bind_f64(&mut self, index: usize, value: f64) -> Result<()> {
        Statement::bind_f64(self, index, value)
    }
    fn bind_text(&mut self, index: usize, value: &str) -> Result<()> {
        Statement::bind_text(self, index, value)
    }
    fn end_row(&mut self) -> Result<()> {
        if self.step()? {
            return err("unexpected row returned by INSERT");
        }
        self.reset()
    }
}

/// Column-major row builder. Every bound cell is pushed into the column vector
/// for its index; [`Sink::end_row`] only counts the row, so building N rows
/// performs no per-row allocation. Text cells go into a byte arena as
/// [`Value::Ref`] offsets instead of per-cell `String` allocations.
pub struct VecBuilder {
    columns: Vec<Vec<Value>>,
    /// One byte arena per source chunk. Ref offsets are local to their
    /// chunk's arena, so merging chunks never rewrites a single cell.
    arenas: Vec<Vec<u8>>,
    /// First row index of each arena; always starts with 0.
    chunk_row_starts: Vec<usize>,
    rows: usize,
}

/// A finished builder ready for registration.
pub struct BuiltTable {
    pub data: Vec<Vec<Value>>,
    pub arenas: Vec<Vec<u8>>,
    pub chunk_row_starts: Vec<usize>,
    pub row_count: usize,
}

impl VecBuilder {
    pub fn new(column_count: usize) -> Self {
        Self {
            columns: (0..column_count).map(|_| Vec::new()).collect(),
            arenas: vec![Vec::new()],
            chunk_row_starts: vec![0],
            rows: 0,
        }
    }

    /// Splice another chunk's builder into this one: columns are appended
    /// (buffer splice where possible) and arenas stay separate. `other` may
    /// itself be a merged builder carrying several arenas, so every one of
    /// its chunk starts is rebased onto this builder's current row count —
    /// pushing a single start here would desynchronize `arenas` from
    /// `chunk_row_starts` and fail the registration bookkeeping check.
    pub fn merge_from(&mut self, mut other: VecBuilder) {
        debug_assert_eq!(self.columns.len(), other.columns.len());
        let base = self.rows;
        for (column, other_column) in self.columns.iter_mut().zip(other.columns.iter_mut()) {
            column.append(other_column);
        }
        self.chunk_row_starts
            .extend(other.chunk_row_starts.iter().map(|start| base + *start));
        self.arenas.append(&mut other.arenas);
        self.rows += other.rows;
    }

    /// Validate that every column received the same number of cells.
    pub fn finish(self) -> Result<BuiltTable> {
        let rows = self.rows;
        if self.columns.iter().any(|column| column.len() != rows) {
            return err("vtab builder received a ragged row");
        }
        Ok(BuiltTable {
            data: self.columns,
            arenas: self.arenas,
            chunk_row_starts: self.chunk_row_starts,
            row_count: rows,
        })
    }
}

impl Sink for VecBuilder {
    fn bind_null(&mut self, index: usize) -> Result<()> {
        self.columns[index - 1].push(Value::Null);
        Ok(())
    }
    fn bind_i64(&mut self, index: usize, value: i64) -> Result<()> {
        self.columns[index - 1].push(Value::Int64(value));
        Ok(())
    }
    fn bind_f64(&mut self, index: usize, value: f64) -> Result<()> {
        self.columns[index - 1].push(Value::Float64(value));
        Ok(())
    }
    fn bind_text(&mut self, index: usize, value: &str) -> Result<()> {
        let arena = self.arenas.last_mut().expect("builder owns an arena");
        let offset = arena.len();
        let len = value.len();
        match offset.checked_add(len) {
            Some(end) if end <= u32::MAX as usize => {}
            _ => return err("vtab text arena exceeds 4 GiB"),
        }
        arena.extend_from_slice(value.as_bytes());
        self.columns[index - 1].push(Value::Ref(offset as u32, len as u32));
        Ok(())
    }
    fn end_row(&mut self) -> Result<()> {
        self.rows += 1;
        Ok(())
    }
}

/// One registered table: declared columns, column-major cell data, and the
/// per-chunk text arenas that `Value::Ref` offsets point into.
pub struct TableData {
    /// `(declared column name, declared SQL type)` in column order.
    pub columns: Vec<(String, String)>,
    pub data: Vec<Vec<Value>>,
    pub arenas: Vec<Vec<u8>>,
    pub chunk_row_starts: Vec<usize>,
    pub row_count: usize,
}

/// What a registered table name resolves to: built data, or a handle that
/// builds on first cell access.
#[derive(Clone)]
pub enum TableRef {
    Materialized(Arc<TableData>),
    Lazy(Arc<LazyTable>),
}

impl TableRef {
    /// Declared columns — available without materializing a lazy table.
    pub fn columns(&self) -> &[(String, String)] {
        match self {
            TableRef::Materialized(table) => &table.columns,
            TableRef::Lazy(table) => &table.columns,
        }
    }
}

/// A table that is not built yet: a cheap row count when the format can
/// derive one without building, plus a shared memoized recipe. Scans that
/// never read a cell (`count(*)` and friends) are answered from the row
/// count alone; the first [`x_column`] builds the data once for every table
/// of the dataset.
pub struct LazyTable {
    columns: Vec<(String, String)>,
    row_count: Option<usize>,
    build: Arc<SharedBuild>,
    index: usize,
}

/// One memoized build shared by every lazy table: the recipe runs the full
/// parse-and-build pipeline at most once, no matter how many tables or
/// cursors ask for it.
pub struct SharedBuild {
    recipe: Box<dyn Fn() -> Result<Vec<Arc<TableData>>> + Send + Sync>,
    built: OnceLock<std::result::Result<Arc<Vec<Arc<TableData>>>, String>>,
}

impl SharedBuild {
    pub fn new(recipe: Box<dyn Fn() -> Result<Vec<Arc<TableData>>> + Send + Sync>) -> Arc<Self> {
        Arc::new(Self {
            recipe,
            built: OnceLock::new(),
        })
    }

    fn ensure(&self) -> Result<Arc<Vec<Arc<TableData>>>> {
        if let Some(cached) = self.built.get() {
            return cached.clone().map_err(QuarryError);
        }
        let result = (self.recipe)()
            .map(Arc::new)
            .map_err(|error| error.to_string());
        let _ = self.built.set(result.clone());
        result.map_err(QuarryError)
    }
}

#[derive(Default)]
pub struct Registry {
    tables: HashMap<String, TableRef>,
}

impl Registry {
    pub fn get(&self, name: &str) -> Option<TableRef> {
        self.tables.get(name).cloned()
    }

    fn insert(&mut self, name: &str, table: TableRef) {
        self.tables.insert(name.into(), table);
    }
}

/// Maps a schema type name the same way the row-store loaders do, so column
/// affinities stay identical whether a table is a vtab or a real table.
fn storage_type(data_type: &str) -> String {
    if data_type.starts_with("Utf8") {
        "TEXT".to_string()
    } else {
        data_type.to_string()
    }
}

fn parse_columns(columns: &[&str]) -> Vec<(String, String)> {
    columns
        .iter()
        .map(|column| {
            let (name, data_type) = column.rsplit_once(' ').expect("vtab column has a type");
            (name.to_string(), storage_type(data_type))
        })
        .collect()
}

/// Register a finished builder as a virtual table on `connection`.
pub fn register_table(
    connection: &Connection,
    name: &str,
    columns: &[&str],
    built: BuiltTable,
) -> Result<()> {
    let table = built_table(columns, built)?;
    connection
        .vtabs()
        .lock()
        .map_err(|_| QuarryError("vtab registry is poisoned".into()))?
        .insert(name, TableRef::Materialized(table));
    declare_virtual_table(connection, name)
}

/// Finish a builder into registered data shape without touching a registry
/// — the lazy recipe path collects these directly.
pub fn built_table(columns: &[&str], built: BuiltTable) -> Result<Arc<TableData>> {
    let columns = parse_columns(columns);
    if built.arenas.len() != built.chunk_row_starts.len() || built.chunk_row_starts.is_empty() {
        return err("vtab arena/chunk bookkeeping mismatch");
    }
    if built
        .data
        .iter()
        .any(|column| column.len() != built.row_count)
    {
        return err("vtab columns have differing lengths");
    }
    Ok(Arc::new(TableData {
        columns,
        data: built.data,
        arenas: built.arenas,
        chunk_row_starts: built.chunk_row_starts,
        row_count: built.row_count,
    }))
}

/// Register a table whose cells are not built yet: the row count (when the
/// format can derive one cheaply) answers scans; the shared recipe builds
/// the data on first cell access.
pub fn register_lazy_table(
    connection: &Connection,
    name: &str,
    columns: &[&str],
    row_count: Option<usize>,
    build: Arc<SharedBuild>,
    index: usize,
) -> Result<()> {
    let table = Arc::new(LazyTable {
        columns: parse_columns(columns),
        row_count,
        build,
        index,
    });
    connection
        .vtabs()
        .lock()
        .map_err(|_| QuarryError("vtab registry is poisoned".into()))?
        .insert(name, TableRef::Lazy(table));
    declare_virtual_table(connection, name)
}

/// Virtual tables cannot declare columns inline; x_connect calls
/// sqlite3_declare_vtab with the stored column list instead.
fn declare_virtual_table(connection: &Connection, name: &str) -> Result<()> {
    connection.execute(&format!(
        "CREATE VIRTUAL TABLE {name} USING {MODULE_NAME}('{name}')"
    ))
}

// ---------------------------------------------------------------------------
// SQLite virtual table module FFI
// ---------------------------------------------------------------------------

#[allow(non_camel_case_types)]
enum Sqlite3Context {}
#[allow(non_camel_case_types)]
enum Sqlite3Value {}

#[repr(C)]
struct Sqlite3Vtab {
    p_module: *const Sqlite3Module,
    n_ref: c_int,
    z_error_msg: *mut c_char,
}

#[repr(C)]
struct Sqlite3VtabCursor {
    p_vtab: *mut Sqlite3Vtab,
}

/// Virtual table handle: the required `sqlite3_vtab` prefix followed by the
/// registered table. The `Arc`s keep the data alive independently of the
/// registry map; lazy tables build on first cell access.
#[repr(C)]
struct Vtab {
    base: Sqlite3Vtab,
    table: TableRef,
}

#[repr(C)]
struct Cursor {
    base: Sqlite3VtabCursor,
    pos: usize,
    /// Scan length, resolved once by x_filter: a known lazy count answers
    /// without building, and the per-row x_eof reads this field instead of
    /// re-entering the build on every call.
    row_count: usize,
}

/// Prefix mirror of `sqlite3_index_info` (field order verified against the
/// system sqlite3.h). Only the output fields are written.
#[repr(C)]
struct IndexInfo {
    n_constraint: c_int,
    a_constraint: *mut c_void,
    n_order_by: c_int,
    a_order_by: *mut c_void,
    a_constraint_usage: *mut c_void,
    idx_num: c_int,
    idx_str: *mut c_char,
    need_to_free_idx_str: c_int,
    order_by_consumed: c_int,
    estimated_cost: f64,
    estimated_rows: i64,
    idx_flags: c_int,
    col_used: u64,
}

#[repr(C)]
struct Sqlite3Module {
    version: c_int,
    x_create: Option<
        unsafe extern "C" fn(
            *mut sqlite3,
            *mut c_void,
            c_int,
            *const *const c_char,
            *mut *mut Sqlite3Vtab,
            *mut *mut c_char,
        ) -> c_int,
    >,
    x_connect: Option<
        unsafe extern "C" fn(
            *mut sqlite3,
            *mut c_void,
            c_int,
            *const *const c_char,
            *mut *mut Sqlite3Vtab,
            *mut *mut c_char,
        ) -> c_int,
    >,
    x_best_index: Option<unsafe extern "C" fn(*mut Sqlite3Vtab, *mut IndexInfo) -> c_int>,
    x_disconnect: Option<unsafe extern "C" fn(*mut Sqlite3Vtab) -> c_int>,
    x_destroy: Option<unsafe extern "C" fn(*mut Sqlite3Vtab) -> c_int>,
    x_open: Option<unsafe extern "C" fn(*mut Sqlite3Vtab, *mut *mut Sqlite3VtabCursor) -> c_int>,
    x_close: Option<unsafe extern "C" fn(*mut Sqlite3VtabCursor) -> c_int>,
    x_filter: Option<
        unsafe extern "C" fn(
            *mut Sqlite3VtabCursor,
            c_int,
            *const c_char,
            c_int,
            *mut *mut Sqlite3Value,
        ) -> c_int,
    >,
    x_next: Option<unsafe extern "C" fn(*mut Sqlite3VtabCursor) -> c_int>,
    x_eof: Option<unsafe extern "C" fn(*mut Sqlite3VtabCursor) -> c_int>,
    x_column:
        Option<unsafe extern "C" fn(*mut Sqlite3VtabCursor, *mut Sqlite3Context, c_int) -> c_int>,
    x_rowid: Option<unsafe extern "C" fn(*mut Sqlite3VtabCursor, *mut i64) -> c_int>,
    x_update: Option<
        unsafe extern "C" fn(*mut Sqlite3Vtab, c_int, *mut *mut Sqlite3Value, *mut i64) -> c_int,
    >,
    x_begin: Option<unsafe extern "C" fn(*mut Sqlite3Vtab) -> c_int>,
    x_sync: Option<unsafe extern "C" fn(*mut Sqlite3Vtab) -> c_int>,
    x_commit: Option<unsafe extern "C" fn(*mut Sqlite3Vtab) -> c_int>,
    x_rollback: Option<unsafe extern "C" fn(*mut Sqlite3Vtab) -> c_int>,
    x_find_function: Option<
        unsafe extern "C" fn(
            *mut Sqlite3Vtab,
            c_int,
            *const c_char,
            *mut usize,
            *mut *mut c_void,
        ) -> c_int,
    >,
    x_rename: Option<unsafe extern "C" fn(*mut Sqlite3Vtab, *const c_char) -> c_int>,
    x_savepoint: Option<unsafe extern "C" fn(*mut Sqlite3Vtab, c_int) -> c_int>,
    x_release: Option<unsafe extern "C" fn(*mut Sqlite3Vtab, c_int) -> c_int>,
    x_rollback_to: Option<unsafe extern "C" fn(*mut Sqlite3Vtab, *const c_char) -> c_int>,
    x_shadow_name: Option<unsafe extern "C" fn(*const c_char) -> c_int>,
    x_integrity:
        Option<unsafe extern "C" fn(*mut Sqlite3Vtab, *const c_char, *mut *mut c_char) -> c_int>,
}

unsafe extern "C" {
    fn sqlite3_create_module_v2(
        db: *mut sqlite3,
        z_name: *const c_char,
        p_module: *const Sqlite3Module,
        p_client_data: *mut c_void,
        x_destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    ) -> c_int;
    fn sqlite3_result_null(p_context: *mut Sqlite3Context);
    fn sqlite3_result_int64(p_context: *mut Sqlite3Context, value: i64);
    fn sqlite3_result_double(p_context: *mut Sqlite3Context, value: f64);
    fn sqlite3_result_text(
        p_context: *mut Sqlite3Context,
        text: *const c_char,
        length: c_int,
        destructor: *mut c_void,
    );
    fn sqlite3_result_error(p_context: *mut Sqlite3Context, error: *const c_char, length: c_int);
    fn sqlite3_declare_vtab(db: *mut sqlite3, z_sql: *const c_char) -> c_int;
}

const MODULE_NAME: &str = "quarry_rows";

static MODULE: Sqlite3Module = Sqlite3Module {
    version: 1,
    x_create: Some(x_connect),
    x_connect: Some(x_connect),
    x_best_index: Some(x_best_index),
    x_disconnect: Some(x_disconnect),
    x_destroy: Some(x_destroy),
    x_open: Some(x_open),
    x_close: Some(x_close),
    x_filter: Some(x_filter),
    x_next: Some(x_next),
    x_eof: Some(x_eof),
    x_column: Some(x_column),
    x_rowid: Some(x_rowid),
    x_update: None,
    x_begin: None,
    x_sync: None,
    x_commit: None,
    x_rollback: None,
    x_find_function: None,
    x_rename: None,
    x_savepoint: None,
    x_release: None,
    x_rollback_to: None,
    x_shadow_name: None,
    x_integrity: None,
};

/// Register the module on a freshly opened connection. `client_data` points
/// at the connection-owned registry, which outlives the connection because
/// SQLite closes the connection before Rust drops the field.
pub fn register_module(db: *mut sqlite3, vtabs: &Arc<Mutex<Registry>>) -> Result<()> {
    let name = CString::new(MODULE_NAME)?;
    // SAFETY: db is a live connection; the static module and the registry
    // pointer stay valid for the connection lifetime.
    let rc = unsafe {
        sqlite3_create_module_v2(
            db,
            name.as_ptr(),
            &MODULE,
            Arc::as_ptr(vtabs).cast_mut().cast::<c_void>(),
            None,
        )
    };
    if rc != crate::shared::sqlite::SQLITE_OK {
        return err(format!("sqlite3_create_module_v2 failed with status {rc}"));
    }
    Ok(())
}

/// `xCreate` and `xConnect`: look the registered table up by name and hand
/// SQLite a handle holding an `Arc` to its data.
unsafe extern "C" fn x_connect(
    db: *mut sqlite3,
    client_data: *mut c_void,
    argc: c_int,
    argv: *const *const c_char,
    pp_vtab: *mut *mut Sqlite3Vtab,
    _pz_err: *mut *mut c_char,
) -> c_int {
    if argc < 3 || argv.is_null() || pp_vtab.is_null() || client_data.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: argv[0] is the module name, argv[1] the schema, and argv[2]
    // the NUL-terminated table name from the USING clause; client_data
    // points at the connection registry.
    let name = unsafe { std::ffi::CStr::from_ptr(*argv.add(2)) }
        .to_string_lossy()
        .into_owned();
    let registry: &Mutex<Registry> =
        match unsafe { (client_data as *const Mutex<Registry>).as_ref() } {
            Some(registry) => registry,
            None => return SQLITE_ERROR,
        };
    let Ok(guard) = registry.lock() else {
        return SQLITE_ERROR;
    };
    let Some(table) = guard.get(&name) else {
        return SQLITE_ERROR;
    };
    drop(guard);
    let vtab = Box::new(Vtab {
        base: Sqlite3Vtab {
            p_module: &MODULE,
            n_ref: 0,
            z_error_msg: std::ptr::null_mut(),
        },
        table,
    });
    // Declare the column list; CREATE VIRTUAL TABLE has no inline syntax.
    // Lazy tables declare from their stored column list — no build.
    let declared = vtab
        .table
        .columns()
        .iter()
        .map(|(column, data_type)| format!("{column} {data_type}"))
        .collect::<Vec<_>>()
        .join(",");
    let Ok(schema) = CString::new(format!("CREATE TABLE x({declared})")) else {
        return SQLITE_ERROR;
    };
    // SAFETY: db is the live connection and schema is NUL-terminated.
    let rc = unsafe { sqlite3_declare_vtab(db, schema.as_ptr()) };
    if rc != 0 {
        return SQLITE_ERROR;
    }
    // SAFETY: pp_vtab points to writable storage owned by SQLite.
    unsafe { *pp_vtab = Box::into_raw(vtab).cast::<Sqlite3Vtab>() };
    0
}

unsafe extern "C" fn x_best_index(_vtab: *mut Sqlite3Vtab, info: *mut IndexInfo) -> c_int {
    if info.is_null() {
        return SQLITE_ERROR;
    }
    // Full scan; no constraint is pushed down, so the SQLite core applies
    // WHERE clauses itself after xColumn.
    // SAFETY: info points to SQLite's index info for this call.
    unsafe {
        (*info).a_constraint_usage = std::ptr::null_mut();
        (*info).idx_num = 0;
        (*info).idx_str = std::ptr::null_mut();
        (*info).need_to_free_idx_str = 0;
        (*info).order_by_consumed = 0;
        (*info).estimated_cost = 0.0;
        (*info).estimated_rows = -1;
        (*info).idx_flags = 0;
    }
    0
}

unsafe extern "C" fn x_disconnect(vtab: *mut Sqlite3Vtab) -> c_int {
    if !vtab.is_null() {
        // SAFETY: the handle was allocated as Box<Vtab> in x_connect and its
        // first field is the sqlite3_vtab prefix SQLite hands back.
        drop(unsafe { Box::from_raw(vtab.cast::<Vtab>()) });
    }
    0
}

unsafe extern "C" fn x_destroy(_vtab: *mut Sqlite3Vtab) -> c_int {
    // Data lives in the connection registry, not in the handle.
    0
}

unsafe extern "C" fn x_open(
    vtab: *mut Sqlite3Vtab,
    pp_cursor: *mut *mut Sqlite3VtabCursor,
) -> c_int {
    if pp_cursor.is_null() {
        return SQLITE_ERROR;
    }
    let cursor = Box::new(Cursor {
        base: Sqlite3VtabCursor { p_vtab: vtab },
        pos: 0,
        row_count: 0,
    });
    // SAFETY: pp_cursor points to writable storage owned by SQLite.
    unsafe { *pp_cursor = Box::into_raw(cursor).cast::<Sqlite3VtabCursor>() };
    0
}

unsafe extern "C" fn x_close(cursor: *mut Sqlite3VtabCursor) -> c_int {
    if !cursor.is_null() {
        // SAFETY: cursors are allocated as Box<Cursor> in x_open.
        drop(unsafe { Box::from_raw(cursor.cast::<Cursor>()) });
    }
    0
}

unsafe extern "C" fn x_filter(
    cursor: *mut Sqlite3VtabCursor,
    _idx_num: c_int,
    _idx_str: *const c_char,
    _argc: c_int,
    _argv: *mut *mut Sqlite3Value,
) -> c_int {
    if cursor.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: cursor points to a live Box<Cursor> for this scan.
    unsafe {
        let cursor = &mut *cursor.cast::<Cursor>();
        cursor.pos = 0;
        // Resolve the scan length once. A lazy table without a known row
        // count builds here: the count is the scan's answer, and x_eof's
        // boolean return cannot carry an error code — a failed recipe has
        // to fail the query at x_filter instead of looking like an empty
        // scan.
        let vtab = &*cursor.base.p_vtab.cast::<Vtab>();
        cursor.row_count = match &vtab.table {
            TableRef::Materialized(table) => table.row_count,
            TableRef::Lazy(lazy) => match lazy.row_count {
                Some(count) => count,
                None => match lazy.build.ensure() {
                    Ok(tables) => tables[lazy.index].row_count,
                    Err(_) => return SQLITE_ERROR,
                },
            },
        };
    }
    0
}

unsafe extern "C" fn x_next(cursor: *mut Sqlite3VtabCursor) -> c_int {
    if cursor.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: cursor points to a live Box<Cursor> for this scan.
    unsafe { (*cursor.cast::<Cursor>()).pos += 1 };
    0
}

unsafe extern "C" fn x_eof(cursor: *mut Sqlite3VtabCursor) -> c_int {
    if cursor.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: cursor points to a live Box<Cursor> for this scan; x_filter
    // resolved its row count before any row was touched.
    let (pos, row_count) = unsafe {
        let cursor = &*cursor.cast::<Cursor>();
        (cursor.pos, cursor.row_count)
    };
    i32::from(pos >= row_count) as c_int
}

unsafe extern "C" fn x_column(
    cursor: *mut Sqlite3VtabCursor,
    context: *mut Sqlite3Context,
    column: c_int,
) -> c_int {
    if cursor.is_null() || context.is_null() || column < 0 {
        return SQLITE_ERROR;
    }
    // SAFETY: cursor, its vtab handle, and the SQLite result context are live
    // for this callback; the column index is within the declared schema.
    unsafe {
        let cursor = &*cursor.cast::<Cursor>();
        let vtab = &*(cursor.base.p_vtab.cast::<Vtab>());
        let column = column as usize;
        // Resolve the table data, materializing a lazy table on first cell
        // access; `built` keeps the materialized Arcs alive for the borrow.
        let built;
        let data: &TableData = match &vtab.table {
            TableRef::Materialized(table) => table,
            TableRef::Lazy(lazy) => match lazy.build.ensure() {
                Ok(tables) => {
                    built = tables;
                    &built[lazy.index]
                }
                Err(error) => {
                    let message = CString::new(error.to_string()).unwrap_or_default();
                    sqlite3_result_error(context, message.as_ptr(), -1);
                    return SQLITE_ERROR;
                }
            },
        };
        if column >= data.columns.len() || cursor.pos >= data.row_count {
            sqlite3_result_null(context);
            return 0;
        }
        match &data.data[column][cursor.pos] {
            Value::Null => sqlite3_result_null(context),
            Value::Int64(value) => sqlite3_result_int64(context, *value),
            Value::Float64(value) => sqlite3_result_double(context, *value),
            Value::Text(value) | Value::Blob(value) => sqlite3_result_text(
                context,
                value.as_ptr().cast(),
                value.len() as c_int,
                SQLITE_TRANSIENT,
            ),
            Value::Ref(offset, len) => {
                // Ref offsets are arena-local; the row position identifies
                // the chunk whose arena holds the bytes.
                let chunk = data
                    .chunk_row_starts
                    .partition_point(|&start| start <= cursor.pos)
                    .saturating_sub(1);
                match data
                    .arenas
                    .get(chunk)
                    .and_then(|arena| arena.get(*offset as usize..*offset as usize + *len as usize))
                {
                    Some(bytes) => sqlite3_result_text(
                        context,
                        bytes.as_ptr().cast(),
                        *len as c_int,
                        SQLITE_TRANSIENT,
                    ),
                    None => sqlite3_result_null(context),
                }
            }
        }
        0
    }
}

unsafe extern "C" fn x_rowid(cursor: *mut Sqlite3VtabCursor, rowid: *mut i64) -> c_int {
    if cursor.is_null() || rowid.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: cursor points to a live Box<Cursor>; rowid is writable storage.
    let position = unsafe { (*cursor.cast::<Cursor>()).pos };
    // SAFETY: rowid points to SQLite's writable output slot.
    unsafe { *rowid = position as i64 + 1 };
    0
}

#[cfg(test)]
mod tests {
    use super::{Sink, VecBuilder};

    /// Regression: merging an already-merged builder (several arenas) into
    /// another builder must rebase every chunk start. Pushing a single start
    /// desynchronizes `arenas` from `chunk_row_starts`, which failed
    /// multi-DEX APK registration with a bookkeeping mismatch.
    #[test]
    fn merging_multi_arena_builders_keeps_bookkeeping() {
        let mut left = VecBuilder::new(2);
        for rows in 1..=3 {
            let mut part = VecBuilder::new(2);
            for row in 0..rows {
                part.bind_i64(1, row as i64).unwrap();
                part.bind_text(2, "text").unwrap();
                part.end_row().unwrap();
            }
            left.merge_from(part);
        }
        // Seed arena plus one per merged part.
        assert_eq!(left.arenas.len(), left.chunk_row_starts.len());
        assert_eq!(left.arenas.len(), 4);

        let mut right = VecBuilder::new(2);
        right.bind_i64(1, 9).unwrap();
        right.bind_text(2, "x").unwrap();
        right.end_row().unwrap();

        let mut target = VecBuilder::new(2);
        target.bind_i64(1, 0).unwrap();
        target.bind_text(2, "seed").unwrap();
        target.end_row().unwrap();
        target.merge_from(left);
        target.merge_from(right);
        let built = target.finish().unwrap();
        assert_eq!(built.arenas.len(), built.chunk_row_starts.len());
        assert_eq!(built.row_count, 8);
        assert!(
            built
                .chunk_row_starts
                .windows(2)
                .all(|pair| pair[0] <= pair[1])
        );
    }
}
