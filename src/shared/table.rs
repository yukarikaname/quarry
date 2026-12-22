//! The table-specification type shared by every format loader, plus the
//! name-keyed builder set single-threaded loaders build rows into.

use crate::error::{QuarryError, Result};
use crate::shared::sqlite::{Connection, Statement};
use crate::shared::vtab::{Sink, TableData, VecBuilder, built_table, register_table};
use std::sync::Arc;

/// Column specification for one relational table.
pub struct TableSpec {
    pub name: &'static str,
    pub columns: &'static str,
}

/// Name-keyed column builders for every table of one format, registered as
/// virtual tables in one call. Rows land in vectors instead of one SQLite
/// insert per row, which is what keeps a cold open cheap on symbol-heavy
/// inputs. Formats whose loader runs on a single thread use this directly;
/// the DEX loader keeps its own named-field builders because it chunks
/// class ranges across threads and swaps the sink backend for cache
/// streaming.
/// Name-keyed builders for every table of one format. `B` is the sink
/// backend: column vectors for the interactive and lazy paths, prepared
/// INSERT statements for the streaming cache path — the loaders bind cells
/// identically for either.
pub struct TableSet<B = VecBuilder> {
    specs: &'static [TableSpec],
    builders: Vec<B>,
}

impl TableSet {
    pub fn new(specs: &'static [TableSpec]) -> Self {
        Self {
            specs,
            builders: specs
                .iter()
                .map(|spec| VecBuilder::new(spec.columns.split(',').count()))
                .collect(),
        }
    }

    /// Finish every builder and register it as a virtual table. Tables the
    /// load options skipped stay registered, empty.
    pub fn register(self, connection: &Connection) -> Result<()> {
        for (spec, builder) in self.specs.iter().zip(self.builders) {
            let columns = spec.columns.split(',').collect::<Vec<_>>();
            register_table(connection, spec.name, &columns, builder.finish()?)?;
        }
        Ok(())
    }

    /// Finish every builder into registered data shape, in spec order —
    /// the lazy recipe's output.
    pub fn into_tables(self) -> Result<Vec<Arc<TableData>>> {
        let mut output = Vec::with_capacity(self.specs.len());
        for (spec, builder) in self.specs.iter().zip(self.builders) {
            let columns = spec.columns.split(',').collect::<Vec<_>>();
            output.push(built_table(&columns, builder.finish()?)?);
        }
        Ok(output)
    }
}

impl<B: Sink> TableSet<B> {
    /// The builder for `table`, or an error when the spec set lacks it.
    pub fn builder(&mut self, table: &str) -> Result<&mut B> {
        self.specs
            .iter()
            .position(|spec| spec.name == table)
            .map(|index| &mut self.builders[index])
            .ok_or_else(|| QuarryError(format!("no builder for table {table}")))
    }
}

impl TableSet<Statement> {
    /// One positional INSERT per table, bound by column position — rows
    /// stream straight into the file as the loaders decode them.
    pub fn streaming(connection: &Connection, specs: &'static [TableSpec]) -> Result<Self> {
        let mut builders = Vec::with_capacity(specs.len());
        for spec in specs {
            let column_count = spec.columns.split(',').count();
            let placeholders = (1..=column_count)
                .map(|index| format!("?{index}"))
                .collect::<Vec<_>>()
                .join(",");
            builders.push(connection.prepare(&format!(
                "INSERT INTO \"{}\" VALUES ({placeholders})",
                spec.name
            ))?);
        }
        Ok(Self { specs, builders })
    }
}
